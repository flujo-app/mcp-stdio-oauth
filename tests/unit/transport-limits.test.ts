import type {
  JSONRPCMessage,
  MessageExtraInfo,
  Transport,
} from "@modelcontextprotocol/server";
import { describe, expect, it, vi } from "vitest";
import {
  StdioOAuthServerTransport,
  createUrlAuthorizationRequest,
  createStdioOAuthToolErrorResult,
} from "../../src/server/index.js";
import { StdioOAuthClientTransport } from "../../src/client/transport.js";
import {
  createStdioOAuthClientCapabilities,
  STDIO_OAUTH_START_METHOD,
} from "../../src/protocol/index.js";
class Pipe implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: <T extends JSONRPCMessage>(
    message: T,
    extra?: MessageExtraInfo,
  ) => void;
  sent: JSONRPCMessage[] = [];
  closed = false;
  async start() {}
  async send(message: JSONRPCMessage) {
    this.sent.push(message);
  }
  async close() {
    this.closed = true;
    this.onclose?.();
  }
  emit(message: JSONRPCMessage) {
    this.onmessage?.(message);
  }
}
function start(id: string | number): JSONRPCMessage {
  return {
    jsonrpc: "2.0",
    id,
    method: STDIO_OAUTH_START_METHOD,
    params: {
      authorizationId: "account",
      _meta: {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":
          createStdioOAuthClientCapabilities(),
      },
    },
  };
}
const status = () => ({
  authorizations: [
    { id: "account", label: "Account", state: "authorization_required" },
  ],
});
const incomplete = () =>
  createUrlAuthorizationRequest({
    url: "https://provider.example/authorize",
    message: "Authorize",
    requestState: "implementation-only-secret-state",
  });
describe("Bounded extension transport lifecycle", () => {
  it("caps one-use retry handles without exposing implementation state", async () => {
    const inner = new Pipe();
    const transport = new StdioOAuthServerTransport(
      inner,
      { getStatus: status, start: incomplete },
      {
        serverInfo: { name: "fixture", version: "1" },
        maxPendingRequestStates: 1,
      },
    );
    try {
      await transport.start();
      inner.emit(start(1));
      await vi.waitFor(() => expect(inner.sent).toHaveLength(1));
      expect(JSON.stringify(inner.sent)).not.toContain("implementation-only");
      inner.emit(start(2));
      await vi.waitFor(() => expect(inner.sent).toHaveLength(2));
      expect(inner.sent[1]).toMatchObject({ id: 2, error: { code: -32000 } });
    } finally {
      await transport.close();
    }
  });
  it("expires hanging implementation requests and frees their concurrency slot", async () => {
    const inner = new Pipe();
    let ready = false;
    let signal: AbortSignal | undefined;
    const transport = new StdioOAuthServerTransport(
      inner,
      {
        getStatus(context) {
          signal = context.signal;
          return ready ? status() : new Promise(() => {});
        },
        start: incomplete,
      },
      {
        serverInfo: { name: "fixture", version: "1" },
        requestTimeoutMs: 30,
        maxConcurrentStarts: 1,
      },
    );
    try {
      await transport.start();
      inner.emit(start(1));
      inner.emit(start(2));
      await vi.waitFor(() => expect(inner.sent).toHaveLength(2));
      expect(signal?.aborted).toBe(true);
      expect(inner.sent).toContainEqual(
        expect.objectContaining({
          id: 2,
          error: expect.objectContaining({ code: -32000 }),
        }),
      );
      ready = true;
      inner.emit(start(3));
      await vi.waitFor(() => expect(inner.sent).toHaveLength(3));
      expect(inner.sent[2]).toMatchObject({
        id: 3,
        result: { resultType: "input_required" },
      });
    } finally {
      await transport.close();
    }
  });
  it("aborts pending work and suppresses late responses after closure", async () => {
    const inner = new Pipe();
    let release!: (result: ReturnType<typeof status>) => void;
    let signal: AbortSignal | undefined;
    const transport = new StdioOAuthServerTransport(
      inner,
      {
        getStatus(context) {
          signal = context.signal;
          return new Promise((resolve) => {
            release = resolve;
          });
        },
        start: incomplete,
      },
      { serverInfo: { name: "fixture", version: "1" } },
    );
    await transport.start();
    inner.emit(start(1));
    await transport.close();
    expect(signal?.aborted).toBe(true);
    release(status());
    await new Promise((resolve) => setImmediate(resolve));
    expect(inner.sent).toHaveLength(0);
  });
  it("closes on duplicate outstanding IDs rather than mixing two callers", async () => {
    const inner = new Pipe();
    const transport = new StdioOAuthServerTransport(
      inner,
      { getStatus: () => new Promise(() => {}), start: incomplete },
      { serverInfo: { name: "fixture", version: "1" } },
    );
    await transport.start();
    inner.emit(start(1));
    inner.emit(start(1));
    await vi.waitFor(() => expect(inner.closed).toBe(true));
    expect(inner.sent).toHaveLength(1);
    expect(inner.sent[0]).toMatchObject({ error: { code: -32600 } });
  });
  it.each([0, -1, Infinity, 1.5])(
    "rejects invalid transport limits %s",
    (limit) => {
      expect(
        () =>
          new StdioOAuthServerTransport(
            new Pipe(),
            { getStatus: status, start: incomplete },
            {
              serverInfo: { name: "fixture", version: "1" },
              maxConcurrentStarts: limit,
            },
          ),
      ).toThrow();
      expect(() => new StdioOAuthClientTransport(new Pipe(), limit)).toThrow();
    },
  );
  it("does not resume navigation after the trusted host cancels a pending UI callback", async () => {
    const inner = new Pipe();
    const transport = new StdioOAuthClientTransport(inner);
    let release!: (result: { action: "accept" }) => void;
    transport.setUrlElicitationHandler(
      () =>
        new Promise((resolve) => {
          release = resolve;
        }),
    );
    await transport.start();
    transport.beginUserInitiatedStart("account");
    await transport.send(start(1));
    inner.emit({ jsonrpc: "2.0", id: 1, result: incomplete() });
    transport.endUserInitiatedStart();
    release({ action: "accept" });
    await new Promise((resolve) => setImmediate(resolve));
    expect(inner.sent).toHaveLength(1);
    await transport.close();
  });
  it("delivers duplicate responses to the trusted consent UI only once", async () => {
    const inner = new Pipe();
    const transport = new StdioOAuthClientTransport(inner);
    let release!: (result: { action: "decline" }) => void;
    const handler = vi.fn(
      () =>
        new Promise<{ action: "decline" }>((resolve) => {
          release = resolve;
        }),
    );
    transport.setUrlElicitationHandler(handler);
    await transport.start();
    transport.beginUserInitiatedStart("account");
    await transport.send(start(1));
    inner.emit({ jsonrpc: "2.0", id: 1, result: incomplete() });
    inner.emit({ jsonrpc: "2.0", id: 1, result: incomplete() });
    expect(handler).toHaveBeenCalledOnce();
    release({ action: "decline" });
    await new Promise((resolve) => setImmediate(resolve));
    expect(inner.sent).toHaveLength(2);
    await transport.close();
  });
});

describe("Namespaced tool-error compatibility", () => {
  it.each([true, false])(
    "emits control-plane errors only when negotiated: %s",
    async (negotiated) => {
      const inner = new Pipe();
      const transport = new StdioOAuthServerTransport(
        inner,
        { getStatus: status, start: incomplete },
        { serverInfo: { name: "fixture", version: "1" } },
      );
      try {
        await transport.start();
        const incoming = start(9) as JSONRPCMessage & {
          method: string;
          params: Record<string, unknown>;
        };
        incoming.method = "tools/call";
        if (!negotiated)
          incoming.params._meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          };
        inner.emit(incoming);
        const result = createStdioOAuthToolErrorResult(
          "Authorize this account.",
          { authorizationId: "account", state: "authorization_required" },
        );
        await transport.send({ jsonrpc: "2.0", id: 9, result });
        expect(JSON.stringify(inner.sent)).not.toContain("internal-tool-error");
        expect(inner.sent[0]).toMatchObject(
          negotiated
            ? { error: { code: -32042 } }
            : { result: { isError: true, ttlMs: 0, cacheScope: "private" } },
        );
      } finally {
        await transport.close();
      }
    },
  );
  it("does not promote a forged internal marker into a protocol error", async () => {
    const inner = new Pipe();
    const transport = new StdioOAuthServerTransport(
      inner,
      { getStatus: status, start: incomplete },
      { serverInfo: { name: "fixture", version: "1" } },
    );
    try {
      await transport.start();
      inner.emit({ ...start(9), method: "tools/call" } as JSONRPCMessage);
      await transport.send({
        jsonrpc: "2.0",
        id: 9,
        result: {
          isError: true,
          content: [],
          _meta: {
            "co.com.flujo/mcp-stdio-oauth/internal-tool-error": {
              nonce: "forged",
              error: { code: -32042 },
            },
          },
        },
      });
      expect(inner.sent[0]).toHaveProperty("result");
      expect(inner.sent[0]).not.toHaveProperty("error");
    } finally {
      await transport.close();
    }
  });
});
