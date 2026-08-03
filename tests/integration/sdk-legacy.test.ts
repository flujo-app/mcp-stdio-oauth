import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { McpServer } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createStdioOAuthClient } from "../../src/client/index.js";
import {
  createUrlAuthorizationRequest,
  readUrlElicitationResult,
  registerStdioOAuthExtension,
} from "../../src/server/index.js";

describe("MCP SDK initialize-era integration", () => {
  const closeCallbacks: Array<() => Promise<void>> = [];

  afterEach(async () => {
    await Promise.all(closeCallbacks.splice(0).map((close) => close()));
  });

  it("runs discover, status, start, URL elicitation, and ready", async () => {
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    const server = new McpServer(
      { name: "mock-oauth-server", version: "0.1.0" },
      { capabilities: {} },
    );
    let ready = false;

    registerStdioOAuthExtension(server, {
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
          requestState: "server-bound-attempt",
        });
      },
    });

    const client = new Client(
      { name: "test-client", version: "0.1.0" },
      { versionNegotiation: { mode: "legacy" } },
    );
    const consent = vi.fn(async () => ({ action: "accept" as const }));
    const oauth = createStdioOAuthClient({
      mcpClient: client,
      onUrlElicitation: consent,
      installElicitationHandler: true,
    });

    await server.connect(serverTransport);
    await client.connect(clientTransport);
    closeCallbacks.push(
      () => client.close(),
      () => server.close(),
    );

    expect(client.getProtocolEra()).toBe("legacy");
    expect(oauth.isSupported()).toBe(true);
    await expect(oauth.getStatus()).resolves.toMatchObject({
      authorizations: [{ id: "mock-account", state: "authorization_required" }],
    });
    await expect(oauth.start("mock-account")).resolves.toEqual({
      authorizationId: "mock-account",
      state: "ready",
    });
    expect(consent).toHaveBeenCalledOnce();
  });
});
