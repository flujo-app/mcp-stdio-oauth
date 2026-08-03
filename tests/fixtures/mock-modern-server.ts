import { randomBytes } from "node:crypto";

import { McpServer } from "@modelcontextprotocol/server";
import {
  serveStdio,
  StdioServerTransport,
} from "@modelcontextprotocol/server/stdio";

import {
  createUrlAuthorizationRequest,
  readUrlElicitationResult,
  registerStdioOAuthExtension,
  StdioOAuthServerTransport,
  type StdioOAuthServerImplementation,
} from "../../src/server/index.js";

const serverInfo = {
  name: "mcp-stdio-oauth-modern-fixture",
  version: "0.1.0",
};
let ready = false;
const requestState = randomBytes(32).toString("base64url");
const implementation: StdioOAuthServerImplementation = {
  getStatus() {
    return {
      authorizations: [
        {
          id: "mock-account",
          provider: "mock",
          label: "Mock Account",
          state: ready ? "ready" : "authorization_required",
        },
      ],
    };
  },
  start({ authorizationId }, context) {
    if (ready) {
      return { authorizationId, state: "ready" };
    }

    const response = readUrlElicitationResult(context.inputResponses);
    if (response?.action === "accept") {
      ready = true;
      return { authorizationId, state: "ready" };
    }
    if (response) {
      return { authorizationId, state: "authorization_required" };
    }

    return createUrlAuthorizationRequest({
      url: "https://provider.example/authorize?state=opaque",
      message: "Authorize the mock account.",
      requestState,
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
    server.server.onerror = (error) => {
      process.stderr.write(`${error.stack ?? error.message}\n`);
    };
    registerStdioOAuthExtension(server, implementation);

    return server;
  },
  {
    transport,
    onerror(error) {
      process.stderr.write(`${error.stack ?? error.message}\n`);
    },
  },
);
