#!/usr/bin/env node

import { McpServer, ProtocolError } from "@modelcontextprotocol/server";
import {
  serveStdio,
  StdioServerTransport,
} from "@modelcontextprotocol/server/stdio";
import { z } from "zod";

import {
  createUrlAuthorizationRequest,
  createStdioOAuthToolErrorResult,
  readUrlElicitationResult,
  registerStdioOAuthExtension,
  StdioOAuthServerTransport,
  type StdioOAuthServerImplementation,
} from "../../../src/server/index.js";
import { GoogleOAuthManager } from "./google-oauth.js";
import { MemoryGoogleTokenStore } from "./token-store.js";
import {
  AuthorizationRequiredError,
  GmailLabelsService,
} from "./gmail-labels.js";

const AUTHORIZATION_ID = "gmail-account";
const DEFAULT_SCOPES = ["https://www.googleapis.com/auth/gmail.labels"];
const clientId = process.env.GOOGLE_CLIENT_ID?.trim();
if (!clientId) {
  throw new Error("Set GOOGLE_CLIENT_ID before starting the Gmail example.");
}

const configuredScopes =
  process.env.GOOGLE_SCOPES?.split(/[ ,]+/u).filter(Boolean);
const tokenStore = new MemoryGoogleTokenStore();
const oauth = new GoogleOAuthManager({
  clientId,
  ...(process.env.GOOGLE_CLIENT_SECRET
    ? { clientSecret: process.env.GOOGLE_CLIENT_SECRET }
    : {}),
  scopes:
    configuredScopes && configuredScopes.length > 0
      ? configuredScopes
      : DEFAULT_SCOPES,
  tokenStore,
});

const gmail = new GmailLabelsService(oauth);

const implementation: StdioOAuthServerImplementation = {
  async getStatus() {
    const ready = await oauth.isReady();
    return {
      authorizations: [
        {
          id: AUTHORIZATION_ID,
          provider: "google",
          label: "Gmail Account",
          state: ready ? "ready" : "authorization_required",
          message: ready
            ? "Gmail authorization is ready."
            : "Authorize Gmail before listing labels.",
        },
      ],
    };
  },

  async start({ authorizationId }, context) {
    if (await oauth.isReady()) {
      return { authorizationId, state: "ready" };
    }

    const response = readUrlElicitationResult(context.inputResponses);
    const attemptId =
      typeof context.requestState === "string"
        ? context.requestState
        : undefined;

    if (response) {
      if (response.action !== "accept") {
        if (attemptId) {
          oauth.closeAttempt(attemptId);
        }
        return {
          authorizationId,
          state: "authorization_required",
          message: "Gmail authorization was not accepted.",
        };
      }

      if (!attemptId) {
        return {
          authorizationId,
          state: "authorization_required",
          message: "The authorization attempt could not be resumed.",
        };
      }

      const attempt = oauth.getAttemptResult(attemptId);
      if (attempt.state === "ready") {
        oauth.closeAttempt(attemptId);
        return { authorizationId, state: "ready" };
      }
      if (attempt.state === "pending") {
        return {
          authorizationId,
          state: "authorization_pending",
          message: "Waiting for the Google authorization callback.",
        };
      }

      oauth.closeAttempt(attemptId);
      return {
        authorizationId,
        state: "authorization_required",
        message: attempt.message ?? "The authorization attempt expired.",
      };
    }

    context.signal?.throwIfAborted();
    const attempt = await oauth.createAuthorizationAttempt();
    if (context.signal?.aborted) {
      oauth.closeAttempt(attempt.id);
      context.signal.throwIfAborted();
    }
    return createUrlAuthorizationRequest({
      url: attempt.authorizationUrl,
      message: "Authorize this local server to list Gmail labels.",
      requestState: attempt.id,
    });
  },
};

const serverInfo = { name: "mcp-gmail-stdio-oauth", version: "0.1.0" };
const transport = new StdioOAuthServerTransport(
  new StdioServerTransport(),
  implementation,
  { serverInfo },
);

const serving = serveStdio(
  () => {
    const server = new McpServer(serverInfo, { capabilities: {} });
    registerStdioOAuthExtension(server, implementation);
    server.registerTool(
      "gmail_list_labels",
      {
        description: "List labels in the authorized Gmail account.",
        inputSchema: z.object({}),
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: true,
        },
      },
      async (_args, context) => {
        let labels;
        try {
          labels = await gmail.list(context.mcpReq.signal);
        } catch (error) {
          if (error instanceof AuthorizationRequiredError)
            return createStdioOAuthToolErrorResult(error.message, {
              authorizationId: AUTHORIZATION_ID,
              state: "authorization_required",
              message: error.message,
            });
          throw new ProtocolError(
            -32603,
            "Gmail request failed or was cancelled.",
          );
        }
        return {
          content: [
            {
              type: "text",
              text:
                labels.length === 0
                  ? "No Gmail labels were returned."
                  : labels.map((label) => label.name).join("\n"),
            },
          ],
          structuredContent: { labels },
          ttlMs: 0,
          cacheScope: "private",
        };
      },
    );
    return server;
  },
  {
    transport,
    legacy: "serve",
    onerror() {
      process.stderr.write("Gmail MCP transport error.\n");
    },
  },
);

let closing = false;
async function shutdown(): Promise<void> {
  if (closing) return;
  closing = true;
  gmail.close();
  oauth.close();
  await serving.close();
}
process.stdin.once("end", () => {
  void shutdown();
});
process.stdin.once("close", () => {
  void shutdown();
});
for (const signal of ["SIGINT", "SIGTERM"] as const)
  process.once(signal, () => {
    void shutdown();
  });
