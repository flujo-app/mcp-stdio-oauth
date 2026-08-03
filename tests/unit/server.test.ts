import type {
  JSONRPCMessage,
  MessageExtraInfo,
  Server,
  Transport,
  TransportSendOptions,
} from "@modelcontextprotocol/server";
import { describe, expect, it, vi } from "vitest";

import {
  createStdioOAuthClientCapabilities,
  STDIO_OAUTH_EXTENSION_ID,
  STDIO_OAUTH_START_METHOD,
  STDIO_OAUTH_STATUS_METHOD,
  type CapabilityContainer,
} from "../../src/protocol/index.js";
import {
  createUrlAuthorizationRequest,
  registerStdioOAuthExtension,
  StdioOAuthServerTransport,
  type StdioOAuthServerImplementation,
} from "../../src/server/index.js";

type RegisteredHandler = (
  params: unknown,
  context: unknown,
) => Promise<unknown>;

class FakeRegisteredServer {
  readonly handlers = new Map<string, RegisteredHandler>();
  readonly registeredCapabilities: CapabilityContainer[] = [];
  clientCapabilities: unknown;
  protocolVersion = "2025-11-25";

  registerCapabilities(capabilities: CapabilityContainer): void {
    this.registeredCapabilities.push(capabilities);
  }

  setRequestHandler(
    method: string,
    _schemas: { params: unknown; result: unknown },
    handler: RegisteredHandler,
  ): void {
    this.handlers.set(method, handler);
  }

  removeRequestHandler(method: string): void {
    this.handlers.delete(method);
  }

  getClientCapabilities(): unknown {
    return this.clientCapabilities;
  }

  getNegotiatedProtocolVersion(): string {
    return this.protocolVersion;
  }

  invoke(method: string, params: unknown, context: unknown): Promise<unknown> {
    const handler = this.handlers.get(method);
    if (!handler) {
      throw new Error(`No handler registered for ${method}`);
    }
    return handler(params, context);
  }
}

class FakeServerTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: <T extends JSONRPCMessage>(
    message: T,
    extra?: MessageExtraInfo,
  ) => void;
  readonly sent: JSONRPCMessage[] = [];

  async start(): Promise<void> {}

  async send(
    message: JSONRPCMessage,
    _options?: TransportSendOptions,
  ): Promise<void> {
    this.sent.push(message);
  }

  async close(): Promise<void> {}

  emit(message: JSONRPCMessage): void {
    this.onmessage?.(message);
  }
}

function exactClientCapabilities(): CapabilityContainer {
  return createStdioOAuthClientCapabilities();
}

function invalidClientCapabilityCases(): Array<
  [label: string, capabilities: CapabilityContainer]
> {
  return [
    ["missing extension", { elicitation: { url: {} } }],
    [
      "wrong extension version",
      {
        elicitation: { url: {} },
        extensions: {
          [STDIO_OAUTH_EXTENSION_ID]: {
            version: "0.2",
            urlElicitation: true,
          },
        },
      },
    ],
    [
      "extension without URL support",
      {
        elicitation: { url: {} },
        extensions: {
          [STDIO_OAUTH_EXTENSION_ID]: {
            version: "0.1",
            urlElicitation: false,
          },
        },
      },
    ],
    [
      "missing URL elicitation",
      {
        extensions: exactClientCapabilities().extensions!,
      },
    ],
    [
      "malformed URL elicitation",
      {
        elicitation: { url: true },
        extensions: exactClientCapabilities().extensions!,
      },
    ],
  ];
}

function implementationWithState(state: string): {
  implementation: StdioOAuthServerImplementation;
  getStatus: ReturnType<typeof vi.fn>;
  start: ReturnType<typeof vi.fn>;
} {
  const getStatus = vi.fn(() => ({
    authorizations: [
      {
        id: "account",
        label: "Account",
        state,
      },
    ],
  }));
  const start = vi.fn(({ authorizationId }: { authorizationId: string }) => ({
    authorizationId,
    state: "authorization_required",
  }));
  return {
    implementation: { getStatus, start },
    getStatus,
    start,
  };
}

function modernContext(capabilities: CapabilityContainer): unknown {
  return {
    mcpReq: {
      envelope: {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": capabilities,
      },
    },
  };
}

function modernStartRequest(
  id: string | number,
  capabilities: CapabilityContainer,
  extraParams: Record<string, unknown> = {},
): JSONRPCMessage {
  return {
    jsonrpc: "2.0",
    id,
    method: STDIO_OAUTH_START_METHOD,
    params: {
      authorizationId: "account",
      ...extraParams,
      _meta: {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": capabilities,
      },
    },
  } as JSONRPCMessage;
}

describe("registered server extension negotiation", () => {
  it.each(invalidClientCapabilityCases())(
    "rejects legacy status and start for %s",
    async (_label, clientCapabilities) => {
      const server = new FakeRegisteredServer();
      server.clientCapabilities = clientCapabilities;
      const { implementation, getStatus, start } = implementationWithState(
        "authorization_required",
      );
      registerStdioOAuthExtension(server as unknown as Server, implementation);

      await expect(
        server.invoke(STDIO_OAUTH_STATUS_METHOD, {}, { mcpReq: {} }),
      ).rejects.toMatchObject({ code: -32021 });
      await expect(
        server.invoke(
          STDIO_OAUTH_START_METHOD,
          { authorizationId: "account" },
          { mcpReq: {} },
        ),
      ).rejects.toMatchObject({ code: -32021 });
      expect(getStatus).not.toHaveBeenCalled();
      expect(start).not.toHaveBeenCalled();
    },
  );

  it.each(invalidClientCapabilityCases())(
    "rejects modern registered status and start for %s",
    async (_label, perRequestCapabilities) => {
      const server = new FakeRegisteredServer();
      server.protocolVersion = "2026-07-28";
      // A stale connection-scoped value must not override the modern request's
      // incomplete per-request capability envelope.
      server.clientCapabilities = exactClientCapabilities();
      const { implementation, getStatus, start } = implementationWithState(
        "authorization_required",
      );
      registerStdioOAuthExtension(server as unknown as Server, implementation);
      const context = modernContext(perRequestCapabilities);

      await expect(
        server.invoke(STDIO_OAUTH_STATUS_METHOD, {}, context),
      ).rejects.toMatchObject({ code: -32021 });
      await expect(
        server.invoke(
          STDIO_OAUTH_START_METHOD,
          { authorizationId: "account" },
          context,
        ),
      ).rejects.toMatchObject({ code: -32021 });
      expect(getStatus).not.toHaveBeenCalled();
      expect(start).not.toHaveBeenCalled();
    },
  );

  it("short-circuits exact ready without invoking start", async () => {
    const server = new FakeRegisteredServer();
    server.clientCapabilities = exactClientCapabilities();
    const { implementation, start } = implementationWithState("ready");
    registerStdioOAuthExtension(server as unknown as Server, implementation);

    await expect(
      server.invoke(
        STDIO_OAUTH_START_METHOD,
        { authorizationId: "account" },
        { mcpReq: {} },
      ),
    ).resolves.toEqual({ authorizationId: "account", state: "ready" });
    expect(start).not.toHaveBeenCalled();
  });

  it("does not normalize an opaque unknown state into ready", async () => {
    const server = new FakeRegisteredServer();
    server.clientCapabilities = exactClientCapabilities();
    const { implementation, start } = implementationWithState(" ready ");
    registerStdioOAuthExtension(server as unknown as Server, implementation);

    await server.invoke(
      STDIO_OAUTH_START_METHOD,
      { authorizationId: "account" },
      { mcpReq: {} },
    );
    expect(start).toHaveBeenCalledOnce();
  });

  it("fails when initialize-era URL elicitation is unavailable", async () => {
    const server = new FakeRegisteredServer();
    server.clientCapabilities = exactClientCapabilities();
    const implementation: StdioOAuthServerImplementation = {
      getStatus: () => ({
        authorizations: [
          { id: "account", label: "Account", state: "authorization_required" },
        ],
      }),
      start: () =>
        createUrlAuthorizationRequest({
          url: "https://provider.example/authorize",
          message: "Authorize.",
          requestState: "implementation-attempt",
        }),
    };
    registerStdioOAuthExtension(server as unknown as Server, implementation);

    await expect(
      server.invoke(
        STDIO_OAUTH_START_METHOD,
        { authorizationId: "account" },
        { mcpReq: {} },
      ),
    ).rejects.toMatchObject({ code: -32603 });
  });
});

describe("modern server transport negotiation", () => {
  it.each(invalidClientCapabilityCases())(
    "rejects start for %s before invoking the implementation",
    async (_label, clientCapabilities) => {
      const inner = new FakeServerTransport();
      const { implementation, getStatus, start } = implementationWithState(
        "authorization_required",
      );
      const transport = new StdioOAuthServerTransport(inner, implementation, {
        serverInfo: { name: "test-server", version: "0.1.0" },
      });
      await transport.start();

      inner.emit(modernStartRequest(1, clientCapabilities));

      await vi.waitFor(() => expect(inner.sent).toHaveLength(1));
      expect(inner.sent[0]).toMatchObject({
        id: 1,
        error: { code: -32021 },
      });
      expect(getStatus).not.toHaveBeenCalled();
      expect(start).not.toHaveBeenCalled();
    },
  );

  it("returns a modern complete ready result without invoking start", async () => {
    const inner = new FakeServerTransport();
    const { implementation, start } = implementationWithState("ready");
    const transport = new StdioOAuthServerTransport(inner, implementation, {
      serverInfo: { name: "test-server", version: "0.1.0" },
    });
    await transport.start();

    inner.emit(modernStartRequest(2, exactClientCapabilities()));

    await vi.waitFor(() => expect(inner.sent).toHaveLength(1));
    expect(inner.sent[0]).toMatchObject({
      id: 2,
      result: {
        authorizationId: "account",
        state: "ready",
        resultType: "complete",
      },
    });
    expect(start).not.toHaveBeenCalled();
  });

  it("mints a one-use wire state and restores implementation state on retry", async () => {
    const inner = new FakeServerTransport();
    const seenContexts: Array<{
      inputResponses: Record<string, unknown> | undefined;
      requestState: unknown;
    }> = [];
    const implementation: StdioOAuthServerImplementation = {
      getStatus: () => ({
        authorizations: [
          { id: "account", label: "Account", state: "authorization_required" },
        ],
      }),
      start: ({ authorizationId }, context) => {
        seenContexts.push(context);
        if (context.inputResponses) {
          return { authorizationId, state: "ready" };
        }
        return createUrlAuthorizationRequest({
          url: "https://provider.example/authorize",
          message: "Authorize.",
          requestState: " implementation state ",
        });
      },
    };
    const transport = new StdioOAuthServerTransport(inner, implementation, {
      serverInfo: { name: "test-server", version: "0.1.0" },
    });
    await transport.start();

    inner.emit(modernStartRequest(3, exactClientCapabilities()));
    await vi.waitFor(() => expect(inner.sent).toHaveLength(1));
    const firstResult = (inner.sent[0] as { result: Record<string, unknown> })
      .result;
    const wireState = firstResult.requestState;
    expect(wireState).toEqual(expect.any(String));
    expect(wireState).not.toBe(" implementation state ");

    const retryParams = {
      inputResponses: { authorization: { action: "accept" } },
      requestState: wireState,
    };
    inner.emit(modernStartRequest(4, exactClientCapabilities(), retryParams));
    await vi.waitFor(() => expect(inner.sent).toHaveLength(2));
    expect(inner.sent[1]).toMatchObject({
      id: 4,
      result: { authorizationId: "account", state: "ready" },
    });
    expect(seenContexts[1]).toMatchObject({
      inputResponses: { authorization: { action: "accept" } },
      requestState: " implementation state ",
    });

    inner.emit(modernStartRequest(5, exactClientCapabilities(), retryParams));
    await vi.waitFor(() => expect(inner.sent).toHaveLength(3));
    expect(inner.sent[2]).toMatchObject({
      id: 5,
      error: { code: -32602, message: "Invalid or expired requestState" },
    });
    expect(seenContexts).toHaveLength(2);
  });

  it("rejects half-shaped and malformed modern retries", async () => {
    const inner = new FakeServerTransport();
    const { implementation, start } = implementationWithState(
      "authorization_required",
    );
    const transport = new StdioOAuthServerTransport(inner, implementation, {
      serverInfo: { name: "test-server", version: "0.1.0" },
    });
    await transport.start();

    inner.emit(
      modernStartRequest(6, exactClientCapabilities(), {
        inputResponses: { authorization: { action: "accept" } },
      }),
    );
    inner.emit(
      modernStartRequest(7, exactClientCapabilities(), {
        requestState: "unissued",
      }),
    );
    inner.emit(
      modernStartRequest(8, exactClientCapabilities(), {
        inputResponses: { authorization: { action: "accept" } },
        requestState: "unissued",
      }),
    );

    await vi.waitFor(() => expect(inner.sent).toHaveLength(3));
    expect(inner.sent).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: 6,
          error: { code: -32602, message: expect.any(String) },
        }),
        expect.objectContaining({
          id: 7,
          error: { code: -32602, message: expect.any(String) },
        }),
        expect.objectContaining({
          id: 8,
          error: { code: -32602, message: "Invalid or expired requestState" },
        }),
      ]),
    );
    expect(start).not.toHaveBeenCalled();
  });

  it("consumes an issued state when its elicitation response is malformed", async () => {
    const inner = new FakeServerTransport();
    const start = vi.fn(() =>
      createUrlAuthorizationRequest({
        url: "https://provider.example/authorize",
        message: "Authorize.",
        requestState: "implementation-state",
      }),
    );
    const implementation: StdioOAuthServerImplementation = {
      getStatus: () => ({
        authorizations: [
          { id: "account", label: "Account", state: "authorization_required" },
        ],
      }),
      start,
    };
    const transport = new StdioOAuthServerTransport(inner, implementation, {
      serverInfo: { name: "test-server", version: "0.1.0" },
    });
    await transport.start();

    inner.emit(modernStartRequest(9, exactClientCapabilities()));
    await vi.waitFor(() => expect(inner.sent).toHaveLength(1));
    const wireState = (
      inner.sent[0] as unknown as { result: { requestState: string } }
    ).result.requestState;
    inner.emit(
      modernStartRequest(10, exactClientCapabilities(), {
        inputResponses: { wrongKey: { action: "accept" } },
        requestState: wireState,
      }),
    );
    await vi.waitFor(() => expect(inner.sent).toHaveLength(2));
    expect(inner.sent[1]).toMatchObject({
      id: 10,
      error: { code: -32602, message: "Invalid URL elicitation response" },
    });

    inner.emit(
      modernStartRequest(11, exactClientCapabilities(), {
        inputResponses: { authorization: { action: "accept" } },
        requestState: wireState,
      }),
    );
    await vi.waitFor(() => expect(inner.sent).toHaveLength(3));
    expect(inner.sent[2]).toMatchObject({
      id: 11,
      error: { code: -32602, message: "Invalid or expired requestState" },
    });
    expect(start).toHaveBeenCalledOnce();
  });
});
