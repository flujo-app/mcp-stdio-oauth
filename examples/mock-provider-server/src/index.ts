import { randomBytes } from "node:crypto";
import { createServer, type Server as HttpServer } from "node:http";

import { McpServer } from "@modelcontextprotocol/server";
import {
  serveStdio,
  StdioServerTransport,
} from "@modelcontextprotocol/server/stdio";
import { z } from "zod";

import {
  createUrlAuthorizationRequest,
  readUrlElicitationResult,
  registerStdioOAuthExtension,
  StdioOAuthServerTransport,
  type StdioOAuthServerImplementation,
} from "../../../src/server/index.js";

const AUTHORIZATION_ID = "mock-account";
const ATTEMPT_TTL_MS = 5 * 60_000;
const serverInfo = { name: "mcp-stdio-oauth-mock", version: "0.1.0" };

interface Attempt {
  id: string;
  state: string;
  url: string;
  expiresAt: number;
  listener: HttpServer;
  timer: NodeJS.Timeout;
}

let ready = false;
const attempts = new Map<string, Attempt>();

function closeAttempt(id: string): void {
  const attempt = attempts.get(id);
  if (!attempt) {
    return;
  }
  clearTimeout(attempt.timer);
  attempts.delete(id);
  attempt.listener.close();
}

async function createAttempt(): Promise<Attempt> {
  const id = randomBytes(24).toString("base64url");
  const state = randomBytes(32).toString("base64url");
  const listener = createServer((request, response) => {
    const requestUrl = new URL(request.url ?? "/", "http://127.0.0.1");

    if (requestUrl.pathname === "/authorize") {
      if (requestUrl.searchParams.get("state") !== state) {
        response.writeHead(400, {
          "content-type": "text/plain; charset=utf-8",
        });
        response.end("Invalid OAuth state.");
        return;
      }
      response.writeHead(302, {
        location: `/callback?code=mock-code&state=${encodeURIComponent(state)}`,
      });
      response.end();
      return;
    }

    if (requestUrl.pathname === "/callback") {
      const stateMatches = requestUrl.searchParams.get("state") === state;
      const codeMatches = requestUrl.searchParams.get("code") === "mock-code";
      if (!stateMatches || !codeMatches) {
        response.writeHead(400, {
          "content-type": "text/plain; charset=utf-8",
        });
        response.end("Invalid callback.");
        return;
      }

      ready = true;
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end(
        "<!doctype html><title>Authorized</title><h1>Mock account authorized</h1><p>You can close this tab.</p>",
      );
      setImmediate(() => closeAttempt(id));
      return;
    }

    response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    response.end("Not found.");
  });

  await new Promise<void>((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", () => {
      listener.off("error", reject);
      resolve();
    });
  });

  const address = listener.address();
  if (!address || typeof address === "string") {
    listener.close();
    throw new Error("Could not allocate a loopback callback port.");
  }

  const attempt: Attempt = {
    id,
    state,
    listener,
    url: `http://127.0.0.1:${address.port}/authorize?state=${encodeURIComponent(state)}`,
    expiresAt: Date.now() + ATTEMPT_TTL_MS,
    timer: setTimeout(() => closeAttempt(id), ATTEMPT_TTL_MS),
  };
  attempt.timer.unref();
  attempts.set(id, attempt);
  return attempt;
}

const implementation: StdioOAuthServerImplementation = {
  getStatus() {
    return {
      authorizations: [
        {
          id: AUTHORIZATION_ID,
          provider: "mock",
          label: "Mock Provider",
          state: ready ? "ready" : "authorization_required",
          message: ready
            ? "The mock provider is ready."
            : "Authorize before using the verification tool.",
        },
      ],
    };
  },

  async start({ authorizationId }, context) {
    if (ready) {
      return { authorizationId, state: "ready" };
    }

    const response = readUrlElicitationResult(context.inputResponses);
    const attemptId =
      typeof context.requestState === "string"
        ? context.requestState
        : undefined;

    if (response) {
      const attempt = attemptId ? attempts.get(attemptId) : undefined;
      if (response.action !== "accept") {
        if (attempt) {
          closeAttempt(attempt.id);
        }
        return { authorizationId, state: "authorization_required" };
      }
      if (!attempt || attempt.expiresAt <= Date.now()) {
        return {
          authorizationId,
          state: "authorization_required",
          message: "The authorization attempt expired.",
        };
      }
      return {
        authorizationId,
        state: ready ? "ready" : "authorization_pending",
      };
    }

    const attempt = await createAttempt();
    return createUrlAuthorizationRequest({
      url: attempt.url,
      message: "Authorize the local mock provider.",
      requestState: attempt.id,
    });
  },
};

const transport = new StdioOAuthServerTransport(
  new StdioServerTransport(),
  implementation,
  { serverInfo },
);

serveStdio(
  () => {
    const server = new McpServer(serverInfo, { capabilities: {} });
    registerStdioOAuthExtension(server, implementation);
    server.registerTool(
      "mock_whoami",
      {
        description: "Verify that the mock provider is authorized.",
        inputSchema: z.object({}),
      },
      async () => ({
        content: [
          {
            type: "text",
            text: ready
              ? "Authorized as mock@example.test."
              : "The mock provider is not authorized.",
          },
        ],
        isError: !ready,
      }),
    );
    return server;
  },
  {
    transport,
    onerror(error) {
      process.stderr.write(`${error.message}\n`);
    },
  },
);
