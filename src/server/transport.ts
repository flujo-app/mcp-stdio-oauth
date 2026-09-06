import { randomBytes } from "node:crypto";

import type {
  JSONRPCMessage,
  MessageExtraInfo,
  Transport,
  TransportSendOptions,
} from "@modelcontextprotocol/server";
import { ProtocolError } from "@modelcontextprotocol/server";
import { z } from "zod";
import { decodeStdioOAuthToolError } from "./tool-error.js";
import { abortable } from "../protocol/abort.js";

import {
  createStdioOAuthClientCapabilities,
  supportsStdioOAuthClientCapabilities,
} from "../protocol/capabilities.js";
import { STDIO_OAUTH_START_METHOD } from "../protocol/constants.js";
import {
  StdioOAuthInputRequiredResultSchema,
  StdioOAuthStartParamsSchema,
  StdioOAuthStartResultSchema,
  StdioOAuthStatusResultSchema,
  UrlElicitationResultSchema,
} from "../protocol/schemas.js";
import type { StdioOAuthInputRequiredResult } from "../protocol/types.js";
import type { StdioOAuthServerImplementation } from "./register.js";

type RequestId = string | number;
const DEFAULT_REQUEST_STATE_TTL_MS = 10 * 60_000;

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: RequestId;
  method: string;
  params?: Record<string, unknown>;
}

function isRequest(
  message: JSONRPCMessage,
): message is JSONRPCMessage & JsonRpcRequest {
  return "id" in message && "method" in message;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function getEnvelope(params: Record<string, unknown> | undefined) {
  return asRecord(params?._meta);
}

function getClientCapabilities(params: Record<string, unknown> | undefined) {
  return asRecord(
    getEnvelope(params)?.["io.modelcontextprotocol/clientCapabilities"],
  );
}

function isModernStart(message: JsonRpcRequest): boolean {
  return (
    message.method === STDIO_OAUTH_START_METHOD &&
    getEnvelope(message.params)?.["io.modelcontextprotocol/protocolVersion"] ===
      "2026-07-28"
  );
}

export interface StdioOAuthServerTransportOptions {
  serverInfo: {
    name: string;
    version: string;
  };
  /** Maximum lifetime of one extension MRTR retry handle. */
  requestStateTtlMs?: number;
  /** Maximum pending one-use handles (default 256, at most 1024). */
  maxPendingRequestStates?: number;
  /** Maximum concurrent extension start requests (default 16, at most 128). */
  maxConcurrentStarts?: number;
  /** Deadline for implementation work (default 30 seconds, at most 120 seconds). */
  requestTimeoutMs?: number;
}

interface IssuedRequestState {
  authorizationId: string;
  implementationState: string;
  inputRequestKey: string;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Transport decorator that serves the negotiated extension's custom start
 * method as an additional MRTR-capable request under MCP 2026-07-28.
 */
export class StdioOAuthServerTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: <T extends JSONRPCMessage>(
    message: T,
    extra?: MessageExtraInfo,
  ) => void;

  private readonly issuedRequestStates = new Map<string, IssuedRequestState>();
  private readonly requestStateTtlMs: number;
  private readonly activeStarts = new Map<RequestId, AbortController>();
  private closed = false;
  private legacyToolErrors = false;
  private readonly toolRequests = new Map<RequestId, boolean>();

  constructor(
    private readonly inner: Transport,
    private readonly implementation: StdioOAuthServerImplementation,
    private readonly options: StdioOAuthServerTransportOptions,
  ) {
    this.requestStateTtlMs =
      options.requestStateTtlMs ?? DEFAULT_REQUEST_STATE_TTL_MS;
    if (
      !Number.isSafeInteger(this.requestStateTtlMs) ||
      this.requestStateTtlMs <= 0 ||
      this.requestStateTtlMs > 600_000
    ) {
      throw new TypeError("requestStateTtlMs must be between 1 and 600000.");
    }
    for (const [name, value, maximum] of [
      ["maxPendingRequestStates", options.maxPendingRequestStates ?? 256, 1024],
      ["maxConcurrentStarts", options.maxConcurrentStarts ?? 16, 128],
      ["requestTimeoutMs", options.requestTimeoutMs ?? 30_000, 120_000],
    ] as const) {
      if (!Number.isSafeInteger(value) || value < 1 || value > maximum)
        throw new TypeError(name + " is outside its supported range.");
    }
  }

  get sessionId(): string | undefined {
    return this.inner.sessionId;
  }

  setProtocolVersion(version: string): void {
    this.inner.setProtocolVersion?.(version);
  }

  setSupportedProtocolVersions(versions: string[]): void {
    this.inner.setSupportedProtocolVersions?.(versions);
  }

  async start(): Promise<void> {
    this.inner.onclose = () => {
      this.stop();
      this.onclose?.();
    };
    this.inner.onerror = (error) => this.onerror?.(error);
    this.inner.onmessage = (message, extra) => {
      if (isRequest(message) && message.method === "initialize") {
        this.legacyToolErrors = supportsStdioOAuthClientCapabilities(
          message.params?.capabilities,
        );
      }
      if (isRequest(message) && message.method === "tools/call") {
        if (
          this.toolRequests.size >= 128 ||
          this.toolRequests.has(message.id) ||
          (typeof message.id === "string" && message.id.length > 256)
        ) {
          this.onerror?.(
            new Error("Duplicate or excessive pending tool requests."),
          );
          void this.close().catch(() => {});
          return;
        }
        const modern =
          getEnvelope(message.params)?.[
            "io.modelcontextprotocol/protocolVersion"
          ] === "2026-07-28";
        this.toolRequests.set(
          message.id,
          modern
            ? supportsStdioOAuthClientCapabilities(
                getClientCapabilities(message.params),
              )
            : this.legacyToolErrors,
        );
      }
      if (isRequest(message) && isModernStart(message)) {
        void this.dispatchStart(message);
        return;
      }
      this.onmessage?.(message, extra);
    };
    await this.inner.start();
  }

  send(message: JSONRPCMessage, options?: TransportSendOptions): Promise<void> {
    if ("id" in message && message.id !== undefined && !("method" in message)) {
      const negotiated = this.toolRequests.get(message.id);
      this.toolRequests.delete(message.id);
      if ("result" in message) {
        const result = asRecord(message.result);
        const decoded = result ? decodeStdioOAuthToolError(result) : undefined;
        if (decoded) {
          const outbound =
            negotiated === true
              ? { jsonrpc: "2.0", id: message.id, error: decoded.error }
              : { ...message, result: decoded.cleaned };
          return this.inner.send(outbound as JSONRPCMessage, options);
        }
      }
    }
    return this.inner.send(message, options);
  }

  close(): Promise<void> {
    this.stop();
    return this.inner.close();
  }

  private stop(): void {
    this.closed = true;
    this.toolRequests.clear();
    this.clearIssuedRequestStates();
    for (const controller of this.activeStarts.values()) controller.abort();
    this.activeStarts.clear();
  }

  private async dispatchStart(request: JsonRpcRequest): Promise<void> {
    if (this.closed) return;
    if (
      this.activeStarts.has(request.id) ||
      (typeof request.id === "string" && request.id.length > 256)
    ) {
      try {
        await this.sendError(
          request.id,
          -32600,
          "Duplicate or oversized request ID",
        );
      } catch {
        /* The pipe may already be closed. */
      }
      await this.close().catch(() => {});
      return;
    }
    if (this.activeStarts.size >= (this.options.maxConcurrentStarts ?? 16)) {
      await this.sendError(
        request.id,
        -32000,
        "Too many pending OAuth requests",
      ).catch(() => {});
      return;
    }
    const controller = new AbortController();
    this.activeStarts.set(request.id, controller);
    const timer = setTimeout(
      () => controller.abort(),
      this.options.requestTimeoutMs ?? 30_000,
    );
    timer.unref?.();
    try {
      await this.handleStart(request, controller.signal);
    } catch (error) {
      if (!this.closed) {
        const protocolError = this.toProtocolError(error);
        await this.sendError(
          request.id,
          protocolError.code,
          protocolError.message,
          protocolError.data,
        ).catch(() => {});
        this.onerror?.(new Error("OAuth extension request failed."));
      }
    } finally {
      clearTimeout(timer);
      this.activeStarts.delete(request.id);
      controller.abort();
    }
  }

  private async handleStart(
    request: JsonRpcRequest,
    signal: AbortSignal,
  ): Promise<void> {
    const capabilities = getClientCapabilities(request.params);
    if (!supportsStdioOAuthClientCapabilities(capabilities)) {
      await this.sendError(
        request.id,
        -32021,
        "Missing required client capability",
        {
          requiredCapabilities: createStdioOAuthClientCapabilities(),
        },
      );
      return;
    }

    const params = StdioOAuthStartParamsSchema.parse(request.params ?? {});
    const rawInputResponses = request.params?.inputResponses;
    const rawRequestState = request.params?.requestState;
    const hasInputResponses = rawInputResponses !== undefined;
    const hasRequestState = rawRequestState !== undefined;

    if (hasInputResponses !== hasRequestState) {
      await this.sendError(
        request.id,
        -32602,
        "A retry must include both inputResponses and requestState.",
      );
      return;
    }

    let inputResponses: Record<string, unknown> | undefined;
    let implementationRequestState: string | undefined;
    if (hasInputResponses) {
      if (typeof rawRequestState !== "string" || rawRequestState.length === 0) {
        await this.sendError(
          request.id,
          -32602,
          "Invalid or expired requestState",
        );
        return;
      }

      const issued = this.consumeRequestState(
        rawRequestState,
        params.authorizationId,
      );
      if (!issued) {
        await this.sendError(
          request.id,
          -32602,
          "Invalid or expired requestState",
        );
        return;
      }

      inputResponses = asRecord(rawInputResponses);
      const entries = inputResponses ? Object.entries(inputResponses) : [];
      if (
        entries.length !== 1 ||
        entries[0]?.[0] !== issued.inputRequestKey ||
        !UrlElicitationResultSchema.safeParse(entries[0]?.[1]).success
      ) {
        await this.sendError(
          request.id,
          -32602,
          "Invalid URL elicitation response",
        );
        return;
      }
      implementationRequestState = issued.implementationState;
    }

    const implementationRequest: JsonRpcRequest =
      implementationRequestState === undefined
        ? request
        : {
            ...request,
            params: {
              ...request.params,
              requestState: implementationRequestState,
            },
          };

    const context = {
      mcpContext: implementationRequest,
      signal,
      protocolVersion: "2026-07-28",
      clientEnvelope: getEnvelope(request.params),
      inputResponses,
      requestState: implementationRequestState,
    };
    const status = StdioOAuthStatusResultSchema.parse(
      await abortable(
        Promise.resolve(this.implementation.getStatus(context)),
        signal,
      ),
    );
    const authorization = status.authorizations.find(
      (entry) => entry.id === params.authorizationId,
    );
    if (!authorization) {
      await this.sendError(
        request.id,
        -32602,
        `Unknown authorizationId: ${params.authorizationId}`,
      );
      return;
    }

    if (authorization.state === "ready") {
      await this.inner.send({
        jsonrpc: "2.0",
        id: request.id,
        result: this.withServerInfo({
          authorizationId: params.authorizationId,
          state: "ready",
          resultType: "complete",
        }),
      } as JSONRPCMessage);
      return;
    }

    const result = await abortable(
      Promise.resolve(this.implementation.start(params, context)),
      signal,
    );
    signal.throwIfAborted();
    const incomplete = StdioOAuthInputRequiredResultSchema.safeParse(result);
    if (incomplete.success) {
      const wireResult = this.issueRequestState(
        params.authorizationId,
        incomplete.data,
      );
      try {
        await this.inner.send({
          jsonrpc: "2.0",
          id: request.id,
          result: this.withServerInfo(wireResult),
        } as JSONRPCMessage);
      } catch (error) {
        this.revokeRequestState(wireResult.requestState);
        throw error;
      }
      return;
    }

    const complete = StdioOAuthStartResultSchema.parse(result);
    if (complete.authorizationId !== params.authorizationId) {
      await this.sendError(
        request.id,
        -32602,
        "The start result authorizationId must match the request.",
      );
      return;
    }

    await this.inner.send({
      jsonrpc: "2.0",
      id: request.id,
      result: this.withServerInfo({ ...complete, resultType: "complete" }),
    } as JSONRPCMessage);
  }

  private issueRequestState(
    authorizationId: string,
    result: StdioOAuthInputRequiredResult,
  ): StdioOAuthInputRequiredResult {
    if (
      this.issuedRequestStates.size >=
      (this.options.maxPendingRequestStates ?? 256)
    ) {
      throw new ProtocolError(-32000, "Too many pending OAuth retry handles");
    }
    let wireState: string;
    do {
      wireState = randomBytes(32).toString("base64url");
    } while (this.issuedRequestStates.has(wireState));

    const inputRequestKey = Object.keys(result.inputRequests)[0]!;
    const entry: IssuedRequestState = {
      authorizationId,
      implementationState: result.requestState,
      inputRequestKey,
      timer: setTimeout(() => {
        if (this.issuedRequestStates.get(wireState) === entry) {
          this.issuedRequestStates.delete(wireState);
        }
      }, this.requestStateTtlMs),
    };
    entry.timer.unref?.();
    this.issuedRequestStates.set(wireState, entry);

    return { ...result, requestState: wireState };
  }

  private consumeRequestState(
    wireState: string,
    authorizationId: string,
  ): IssuedRequestState | undefined {
    const entry = this.issuedRequestStates.get(wireState);
    if (!entry || entry.authorizationId !== authorizationId) {
      return undefined;
    }
    clearTimeout(entry.timer);
    this.issuedRequestStates.delete(wireState);
    return entry;
  }

  private revokeRequestState(wireState: string): void {
    const entry = this.issuedRequestStates.get(wireState);
    if (!entry) {
      return;
    }
    clearTimeout(entry.timer);
    this.issuedRequestStates.delete(wireState);
  }

  private clearIssuedRequestStates(): void {
    for (const entry of this.issuedRequestStates.values()) {
      clearTimeout(entry.timer);
    }
    this.issuedRequestStates.clear();
  }

  private withServerInfo<T extends Record<string, unknown>>(result: T): T {
    return {
      ...result,
      _meta: {
        ...asRecord(result._meta),
        "io.modelcontextprotocol/serverInfo": this.options.serverInfo,
      },
    };
  }

  private sendError(
    id: RequestId,
    code: number,
    message: string,
    data?: unknown,
  ): Promise<void> {
    return this.inner.send({
      jsonrpc: "2.0",
      id,
      error: {
        code,
        message,
        ...(data === undefined ? {} : { data }),
      },
    } as JSONRPCMessage);
  }

  private toProtocolError(error: unknown): {
    code: number;
    message: string;
    data?: unknown;
  } {
    if (ProtocolError.isInstance(error)) {
      return {
        code: error.code,
        message: error.message,
        ...(error.data === undefined ? {} : { data: error.data }),
      };
    }
    if (error instanceof z.ZodError) {
      return {
        code: -32602,
        message: "Invalid params",
        data: { issues: error.issues },
      };
    }
    return { code: -32603, message: "Internal error" };
  }
}
