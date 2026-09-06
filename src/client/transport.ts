import { randomUUID } from "node:crypto";

import type {
  JSONRPCMessage,
  MessageExtraInfo,
  Transport,
  TransportSendOptions,
} from "@modelcontextprotocol/client";

import { STDIO_OAUTH_START_METHOD } from "../protocol/constants.js";
import { StdioOAuthInputRequiredResultSchema } from "../protocol/schemas.js";
import type { UrlElicitationResult } from "../protocol/types.js";

type RequestId = string | number;
type UrlElicitationHandler = (
  request: unknown,
) => Promise<UrlElicitationResult>;
type SendMessage = (
  message: JSONRPCMessage,
  options?: TransportSendOptions,
) => Promise<void>;
type DeliverMessage = (
  message: JSONRPCMessage,
  extra?: MessageExtraInfo,
) => void;

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: RequestId;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: RequestId;
  result?: unknown;
  error?: unknown;
}

interface ActiveFlow {
  originalId: RequestId;
  request: JsonRpcRequest;
  rounds: number;
  handling?: boolean;
  sendOptions?: TransportSendOptions;
}

function isRequest(
  message: JSONRPCMessage,
): message is JSONRPCMessage & JsonRpcRequest {
  return "id" in message && "method" in message;
}

function isResponse(
  message: JSONRPCMessage,
): message is JSONRPCMessage & JsonRpcResponse {
  return "id" in message && ("result" in message || "error" in message);
}

function isModernStartRequest(message: JsonRpcRequest): boolean {
  if (message.method !== STDIO_OAUTH_START_METHOD) {
    return false;
  }
  const meta = message.params?._meta;
  if (!meta || typeof meta !== "object") {
    return false;
  }
  return (
    (meta as Record<string, unknown>)[
      "io.modelcontextprotocol/protocolVersion"
    ] === "2026-07-28"
  );
}

export interface StdioOAuthMrtrController {
  beginUserInitiatedStart(authorizationId: string): void;
  endUserInitiatedStart(): void;
  setUrlElicitationHandler(handler: UrlElicitationHandler | undefined): void;
}

export interface AttachedStdioOAuthMrtrController extends StdioOAuthMrtrController {
  /** Remove the in-place interception and restore the transport callbacks. */
  dispose(): void;
}

class StdioOAuthMrtrDriver implements StdioOAuthMrtrController {
  private readonly flows = new Map<RequestId, ActiveFlow>();
  private activeAuthorizationId: string | undefined;
  private urlHandler: UrlElicitationHandler | undefined;

  constructor(private readonly maxRounds: number) {
    if (!Number.isSafeInteger(maxRounds) || maxRounds < 1 || maxRounds > 32)
      throw new TypeError("maxRounds must be between 1 and 32.");
  }

  beginUserInitiatedStart(authorizationId: string): void {
    if (this.activeAuthorizationId) {
      throw new Error(
        "An OAuth start flow is already active on this transport.",
      );
    }
    this.activeAuthorizationId = authorizationId;
  }

  endUserInitiatedStart(): void {
    this.flows.clear();
    this.activeAuthorizationId = undefined;
  }

  setUrlElicitationHandler(handler: UrlElicitationHandler | undefined): void {
    this.urlHandler = handler;
  }

  clear(): void {
    this.flows.clear();
    this.activeAuthorizationId = undefined;
  }

  async send(
    message: JSONRPCMessage,
    options: TransportSendOptions | undefined,
    sendMessage: SendMessage,
  ): Promise<void> {
    let trackedId: RequestId | undefined;
    if (isRequest(message) && isModernStartRequest(message)) {
      const authorizationId = message.params?.authorizationId;
      if (
        this.activeAuthorizationId &&
        authorizationId === this.activeAuthorizationId
      ) {
        if (
          this.flows.size > 0 ||
          (typeof message.id === "string" && message.id.length > 256)
        ) {
          throw new Error(
            "An OAuth request is already pending or its ID exceeds the limit.",
          );
        }
        trackedId = message.id;
        this.flows.set(message.id, {
          originalId: message.id,
          request: message,
          rounds: 0,
          ...(options === undefined ? {} : { sendOptions: options }),
        });
      }
    }

    try {
      await sendMessage(message, options);
    } catch (error) {
      if (trackedId !== undefined) {
        this.flows.delete(trackedId);
      }
      throw error;
    }
  }

  async receive(
    message: JSONRPCMessage,
    extra: MessageExtraInfo | undefined,
    deliverMessage: DeliverMessage | undefined,
    sendMessage: SendMessage,
    reportError: ((error: Error) => void) | undefined,
  ): Promise<void> {
    try {
      await this.handleResponse(message, extra, deliverMessage, sendMessage);
    } catch (error: unknown) {
      const normalizedError =
        error instanceof Error ? error : new Error(String(error));
      if (isResponse(message)) {
        const flow = this.flows.get(message.id);
        if (flow) {
          this.flows.delete(message.id);
          deliverMessage?.(
            {
              jsonrpc: "2.0",
              id: flow.originalId,
              error: {
                code: -32603,
                message: "OAuth URL elicitation failed",
              },
            } as JSONRPCMessage,
            extra,
          );
        }
      }
      reportError?.(normalizedError);
    }
  }

  private async handleResponse(
    message: JSONRPCMessage,
    extra: MessageExtraInfo | undefined,
    deliverMessage: DeliverMessage | undefined,
    sendMessage: SendMessage,
  ): Promise<void> {
    if (!isResponse(message)) {
      deliverMessage?.(message, extra);
      return;
    }

    const flow = this.flows.get(message.id);
    if (!flow) {
      deliverMessage?.(message, extra);
      return;
    }

    if ("error" in message) {
      this.flows.delete(message.id);
      deliverMessage?.(
        { ...message, id: flow.originalId } as JSONRPCMessage,
        extra,
      );
      return;
    }

    const incomplete = StdioOAuthInputRequiredResultSchema.safeParse(
      message.result,
    );
    if (!incomplete.success) {
      this.flows.delete(message.id);
      deliverMessage?.(
        { ...message, id: flow.originalId } as JSONRPCMessage,
        extra,
      );
      return;
    }

    if (flow.rounds >= this.maxRounds) {
      throw new Error("OAuth start exceeded the maximum MRTR rounds.");
    }
    if (!this.urlHandler || !this.activeAuthorizationId) {
      throw new Error(
        "Received OAuth input_required without an active user-initiated start.",
      );
    }

    if (flow.handling) return;
    flow.handling = true;
    const inputResponses: Record<string, UrlElicitationResult> = {};
    for (const [key, inputRequest] of Object.entries(
      incomplete.data.inputRequests,
    )) {
      inputResponses[key] = await this.urlHandler(inputRequest);
      if (!this.activeAuthorizationId || this.flows.get(message.id) !== flow)
        return;
    }

    const retryId = `mcp-stdio-oauth:${randomUUID()}`;
    const retry: JsonRpcRequest = {
      ...flow.request,
      id: retryId,
      params: {
        ...flow.request.params,
        inputResponses,
        requestState: incomplete.data.requestState,
      },
    };

    // Keep the old response mapping until the retry write succeeds. If the
    // transport rejects the send, receive() can still settle the caller's
    // original request rather than leaking the flow until its timeout.
    this.flows.set(retryId, {
      ...flow,
      rounds: flow.rounds + 1,
      handling: false,
    });
    try {
      await sendMessage(retry as JSONRPCMessage, flow.sendOptions);
    } catch (error) {
      this.flows.delete(retryId);
      throw error;
    }
    this.flows.delete(message.id);
  }
}

/**
 * Transport decorator for callers that already know they are connecting with
 * a modern protocol revision (for example, pin mode). Hosts using automatic
 * stdio era negotiation should keep the SDK's exact StdioClientTransport for
 * connect and call attachStdioOAuthMrtrAdapter() after connect succeeds.
 */
export class StdioOAuthClientTransport
  implements Transport, StdioOAuthMrtrController
{
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: <T extends JSONRPCMessage>(
    message: T,
    extra?: MessageExtraInfo,
  ) => void;

  private readonly driver: StdioOAuthMrtrDriver;

  constructor(
    private readonly inner: Transport,
    maxRounds = 8,
  ) {
    this.driver = new StdioOAuthMrtrDriver(maxRounds);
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

  beginUserInitiatedStart(authorizationId: string): void {
    this.driver.beginUserInitiatedStart(authorizationId);
  }

  endUserInitiatedStart(): void {
    this.driver.endUserInitiatedStart();
  }

  setUrlElicitationHandler(handler: UrlElicitationHandler | undefined): void {
    this.driver.setUrlElicitationHandler(handler);
  }

  async start(): Promise<void> {
    this.inner.onclose = () => {
      this.driver.clear();
      this.onclose?.();
    };
    this.inner.onerror = (error) => this.onerror?.(error);
    this.inner.onmessage = (message, extra) => {
      void this.driver.receive(
        message,
        extra,
        this.onmessage,
        (outbound, options) => this.inner.send(outbound, options),
        this.onerror,
      );
    };
    await this.inner.start();
  }

  send(message: JSONRPCMessage, options?: TransportSendOptions): Promise<void> {
    return this.driver.send(message, options, (outbound, sendOptions) =>
      this.inner.send(outbound, sendOptions),
    );
  }

  async close(): Promise<void> {
    this.driver.clear();
    await this.inner.close();
  }
}

const attachedAdapters = new WeakMap<
  object,
  AttachedStdioOAuthMrtrController
>();

/**
 * Install MRTR interception on an already-connected transport without
 * replacing the transport object or its prototype. This is the safe form for
 * SDK clients using automatic stdio era negotiation: the SDK first receives
 * its exact StdioClientTransport and can perform disposable sibling probing,
 * then the extension adapter is attached before any OAuth start request.
 */
export function attachStdioOAuthMrtrAdapter(
  transport: Transport,
  maxRounds = 8,
): AttachedStdioOAuthMrtrController {
  const transportObject = transport as object;
  const existing = attachedAdapters.get(transportObject);
  if (existing) {
    return existing;
  }

  const driver = new StdioOAuthMrtrDriver(maxRounds);
  const originalSend = transport.send.bind(transport);
  const originalOnMessage = transport.onmessage;
  const originalOnClose = transport.onclose;
  const originalOnError = transport.onerror;
  let disposed = false;

  const patchedSend: Transport["send"] = (message, options) =>
    driver.send(message, options, originalSend);
  const patchedOnMessage: NonNullable<Transport["onmessage"]> = (
    message,
    extra,
  ) => {
    void driver.receive(
      message,
      extra,
      originalOnMessage,
      originalSend,
      originalOnError,
    );
  };
  const patchedOnClose = (): void => {
    driver.clear();
    originalOnClose?.();
  };

  transport.send = patchedSend;
  transport.onmessage = patchedOnMessage;
  transport.onclose = patchedOnClose;

  const controller: AttachedStdioOAuthMrtrController = {
    beginUserInitiatedStart: (authorizationId) =>
      driver.beginUserInitiatedStart(authorizationId),
    endUserInitiatedStart: () => driver.endUserInitiatedStart(),
    setUrlElicitationHandler: (handler) =>
      driver.setUrlElicitationHandler(handler),
    dispose() {
      if (disposed) {
        return;
      }
      disposed = true;
      driver.clear();
      if (transport.send === patchedSend) {
        transport.send = originalSend;
      }
      if (transport.onmessage === patchedOnMessage) {
        transport.onmessage = originalOnMessage;
      }
      if (transport.onclose === patchedOnClose) {
        transport.onclose = originalOnClose;
      }
      attachedAdapters.delete(transportObject);
    },
  };
  attachedAdapters.set(transportObject, controller);
  return controller;
}

/**
 * Stable controller that can be passed to createStdioOAuthClient before MCP
 * connect, then attached to the SDK's exact transport immediately after
 * connect. This is the convenient safe path for automatic stdio era
 * negotiation, where wrapping the base transport before connect would prevent
 * the SDK from recognizing it for disposable sibling probing.
 */
export class StdioOAuthDeferredMrtrController implements StdioOAuthMrtrController {
  private delegate: AttachedStdioOAuthMrtrController | undefined;
  private attachedTransport: Transport | undefined;
  private handler: UrlElicitationHandler | undefined;

  attach(
    transport: Transport,
    maxRounds = 8,
  ): AttachedStdioOAuthMrtrController {
    if (this.delegate) {
      if (transport !== this.attachedTransport) {
        throw new Error(
          "This deferred OAuth MRTR controller is already attached to another transport.",
        );
      }
      return this.delegate;
    }

    this.attachedTransport = transport;
    this.delegate = attachStdioOAuthMrtrAdapter(transport, maxRounds);
    this.delegate.setUrlElicitationHandler(this.handler);
    return this.delegate;
  }

  beginUserInitiatedStart(authorizationId: string): void {
    if (!this.delegate) {
      throw new Error(
        "The deferred OAuth MRTR controller must be attached after MCP connect before start is used.",
      );
    }
    this.delegate.beginUserInitiatedStart(authorizationId);
  }

  endUserInitiatedStart(): void {
    this.delegate?.endUserInitiatedStart();
  }

  setUrlElicitationHandler(handler: UrlElicitationHandler | undefined): void {
    this.handler = handler;
    this.delegate?.setUrlElicitationHandler(handler);
  }

  dispose(): void {
    this.delegate?.dispose();
    this.delegate = undefined;
    this.attachedTransport = undefined;
  }
}
