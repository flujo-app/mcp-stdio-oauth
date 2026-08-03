import path from "node:path";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  createStdioOAuthClient,
  StdioOAuthClientTransport,
} from "../../src/client/index.js";

const testDirectory = path.dirname(fileURLToPath(import.meta.url));
const fixturePath = path.resolve(
  testDirectory,
  "..",
  "fixtures",
  "mock-modern-server.ts",
);

describe("MCP 2026-07-28 stdio integration", () => {
  const closeCallbacks: Array<() => Promise<void>> = [];

  afterEach(async () => {
    await Promise.allSettled(closeCallbacks.splice(0).map((close) => close()));
  });

  it("runs extension-defined MRTR on the custom start method", async () => {
    const childTransport = new StdioClientTransport({
      command: process.execPath,
      args: ["--import", "tsx", fixturePath],
      cwd: path.resolve(testDirectory, "..", ".."),
      stderr: "pipe",
    });
    const transport = new StdioOAuthClientTransport(childTransport);
    let serverStderr = "";
    childTransport.stderr?.on("data", (chunk) => {
      serverStderr += String(chunk);
    });
    const client = new Client(
      { name: "modern-test-client", version: "0.1.0" },
      { versionNegotiation: { mode: { pin: "2026-07-28" } } },
    );
    const consent = vi.fn(async () => ({ action: "accept" as const }));
    const oauth = createStdioOAuthClient({
      mcpClient: client,
      mrtrController: transport,
      onUrlElicitation: consent,
    });

    closeCallbacks.push(
      () => client.close(),
      () => transport.close(),
    );
    await client.connect(transport);

    expect(client.getProtocolEra()).toBe("modern");
    expect(oauth.isSupported()).toBe(true);
    await expect(oauth.getStatus()).resolves.toMatchObject({
      authorizations: [{ id: "mock-account", state: "authorization_required" }],
    });
    const startResult = await oauth.start("mock-account").catch((error) => {
      throw new Error(
        `Modern start failed: ${String(error)}\nServer stderr:\n${serverStderr}`,
      );
    });
    expect(startResult).toMatchObject({
      authorizationId: "mock-account",
      state: "ready",
    });
    expect(consent).toHaveBeenCalledOnce();
  });
});
