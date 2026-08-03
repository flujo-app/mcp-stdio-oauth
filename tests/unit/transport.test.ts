import type {
  JSONRPCMessage,
  MessageExtraInfo,
  Transport,
  TransportSendOptions,
} from "@modelcontextprotocol/client";
import { describe, expect, it, vi } from "vitest";

import {
  attachStdioOAuthMrtrAdapter,
  StdioOAuthClientTransport,
  StdioOAuthDeferredMrtrController,
} from "../../src/client/index.js";
import { STDIO_OAUTH_START_METHOD } from "../../src/protocol/index.js";

class FakeTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: <T extends JSONRPCMessage>(
    message: T,
    extra?: MessageExtraInfo,
  ) => void;
  readonly sent: JSONRPCMessage[] = [];
  sendError: Error | undefined;

  async start(): Promise<void> {}

  async send(
    message: JSONRPCMessage,
    _options?: TransportSendOptions,
  ): Promise<void> {
    if (this.sendError) {
      throw this.sendError;
    }
    this.sent.push(message);
  }

  async close(): Promise<void> {}

  emit(message: JSONRPCMessage): void {
    this.onmessage?.(message);
  }
}

function modernStart(id: string | number): JSONRPCMessage {
  return {
    jsonrpc: "2.0",
    id,
    method: STDIO_OAUTH_START_METHOD,
    params: {
      authorizationId: "account",
      _meta: {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      },
    },
  };
}

describe("modern client transport decorator", () => {
  it("retries start with a new JSON-RPC ID and the exact opaque request state", async () => {
    const inner = new FakeTransport();
    const transport = new StdioOAuthClientTransport(inner);
    const responses: JSONRPCMessage[] = [];
    transport.onmessage = (message) => responses.push(message);
    transport.setUrlElicitationHandler(async () => ({ action: "decline" }));
    transport.beginUserInitiatedStart("account");
    await transport.start();
    await transport.send(modernStart(7));

    inner.emit({
      jsonrpc: "2.0",
      id: 7,
      result: {
        resultType: "input_required",
        inputRequests: {
          authorization: {
            method: "elicitation/create",
            params: {
              mode: "url",
              url: "https://provider.example/authorize?state=secret",
              message: "Authorize.",
            },
          },
        },
        requestState: " opaque-attempt ",
      },
    });

    await vi.waitFor(() => expect(inner.sent).toHaveLength(2));
    const retry = inner.sent[1] as {
      id: string | number;
      method: string;
      params: Record<string, unknown>;
    };
    expect(retry.id).not.toBe(7);
    expect(retry.method).toBe(STDIO_OAUTH_START_METHOD);
    expect(retry.params).toMatchObject({
      authorizationId: "account",
      inputResponses: { authorization: { action: "decline" } },
      requestState: " opaque-attempt ",
    });

    inner.emit({
      jsonrpc: "2.0",
      id: retry.id,
      result: {
        resultType: "complete",
        authorizationId: "account",
        state: "authorization_required",
      },
    });

    await vi.waitFor(() => expect(responses).toHaveLength(1));
    expect(responses[0]).toMatchObject({
      id: 7,
      result: {
        authorizationId: "account",
        state: "authorization_required",
      },
    });
  });

  it("turns a URL consent-handler failure into a response for the original request", async () => {
    const inner = new FakeTransport();
    const transport = new StdioOAuthClientTransport(inner);
    const responses: JSONRPCMessage[] = [];
    const transportError = vi.fn();
    transport.onmessage = (message) => responses.push(message);
    transport.onerror = transportError;
    transport.setUrlElicitationHandler(async () => {
      throw new Error("trusted UI unavailable");
    });
    transport.beginUserInitiatedStart("account");
    await transport.start();
    await transport.send(modernStart(7));

    inner.emit({
      jsonrpc: "2.0",
      id: 7,
      result: {
        resultType: "input_required",
        inputRequests: {
          authorization: {
            method: "elicitation/create",
            params: {
              mode: "url",
              url: "https://provider.example/authorize?state=secret",
              message: "Authorize.",
            },
          },
        },
        requestState: "opaque-attempt",
      },
    });

    await vi.waitFor(() => expect(responses).toHaveLength(1));
    expect(responses[0]).toEqual({
      jsonrpc: "2.0",
      id: 7,
      error: {
        code: -32603,
        message: "OAuth URL elicitation failed",
      },
    });
    expect(JSON.stringify(responses)).not.toContain("provider.example");
    expect(transportError).toHaveBeenCalledOnce();
  });

  it("settles the original request when sending the retry fails", async () => {
    const inner = new FakeTransport();
    const transport = new StdioOAuthClientTransport(inner);
    const responses: JSONRPCMessage[] = [];
    const transportError = vi.fn();
    transport.onmessage = (message) => responses.push(message);
    transport.onerror = transportError;
    transport.setUrlElicitationHandler(async () => ({ action: "accept" }));
    transport.beginUserInitiatedStart("account");
    await transport.start();
    await transport.send(modernStart(11));
    inner.sendError = new Error("pipe closed");

    inner.emit({
      jsonrpc: "2.0",
      id: 11,
      result: {
        resultType: "input_required",
        inputRequests: {
          authorization: {
            method: "elicitation/create",
            params: {
              mode: "url",
              url: "https://provider.example/authorize",
              message: "Authorize.",
            },
          },
        },
        requestState: "attempt",
      },
    });

    await vi.waitFor(() => expect(responses).toHaveLength(1));
    expect(responses[0]).toEqual({
      jsonrpc: "2.0",
      id: 11,
      error: {
        code: -32603,
        message: "OAuth URL elicitation failed",
      },
    });
    expect(transportError).toHaveBeenCalledWith(inner.sendError);
  });

  it("can attach after connect without replacing the stdio transport object", async () => {
    const transport = new FakeTransport();
    const responses: JSONRPCMessage[] = [];
    transport.onmessage = (message) => responses.push(message);
    const originalPrototype = Object.getPrototypeOf(transport);
    const controller = attachStdioOAuthMrtrAdapter(transport);
    expect(attachStdioOAuthMrtrAdapter(transport)).toBe(controller);
    expect(Object.getPrototypeOf(transport)).toBe(originalPrototype);

    controller.setUrlElicitationHandler(async () => ({ action: "accept" }));
    controller.beginUserInitiatedStart("account");
    await transport.send(modernStart(13));
    transport.emit({
      jsonrpc: "2.0",
      id: 13,
      result: {
        resultType: "input_required",
        inputRequests: {
          authorization: {
            method: "elicitation/create",
            params: {
              mode: "url",
              url: "https://provider.example/authorize",
              message: "Authorize.",
            },
          },
        },
        requestState: "attempt",
      },
    });

    await vi.waitFor(() => expect(transport.sent).toHaveLength(2));
    const retry = transport.sent[1] as { id: string | number };
    transport.emit({
      jsonrpc: "2.0",
      id: retry.id,
      result: {
        resultType: "complete",
        authorizationId: "account",
        state: "ready",
      },
    });

    await vi.waitFor(() => expect(responses).toHaveLength(1));
    expect(responses[0]).toMatchObject({ id: 13 });
    controller.dispose();
    expect(attachStdioOAuthMrtrAdapter(transport)).not.toBe(controller);
  });

  it("provides a stable pre-connect controller for deferred attachment", () => {
    const transport = new FakeTransport();
    const deferred = new StdioOAuthDeferredMrtrController();
    const handler = vi.fn(async () => ({ action: "cancel" as const }));
    deferred.setUrlElicitationHandler(handler);

    expect(() => deferred.beginUserInitiatedStart("account")).toThrow(
      /must be attached/i,
    );
    const attached = deferred.attach(transport);
    expect(deferred.attach(transport)).toBe(attached);
    expect(() => deferred.attach(new FakeTransport())).toThrow(
      /another transport/i,
    );
    deferred.dispose();
  });

  it("does not claim unrelated methods named start", async () => {
    const inner = new FakeTransport();
    const transport = new StdioOAuthClientTransport(inner);
    const messages: JSONRPCMessage[] = [];
    transport.onmessage = (message) => messages.push(message);
    await transport.start();

    await transport.send({
      jsonrpc: "2.0",
      id: 9,
      method: "com.example/start",
      params: {},
    });
    const response = {
      jsonrpc: "2.0" as const,
      id: 9,
      result: { resultType: "input_required" },
    };
    inner.emit(response);

    expect(messages).toEqual([response]);
  });
});
