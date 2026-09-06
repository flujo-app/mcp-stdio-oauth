import { INVALID_PARAMS, ProtocolError } from "@modelcontextprotocol/server";
import type { McpServer, Server } from "@modelcontextprotocol/server";

import {
  createStdioOAuthClientCapabilities,
  createStdioOAuthServerCapabilities,
  supportsStdioOAuthClientCapabilities,
  type CapabilityContainer,
} from "../protocol/capabilities.js";
import {
  STDIO_OAUTH_START_METHOD,
  STDIO_OAUTH_STATUS_METHOD,
} from "../protocol/constants.js";
import {
  StdioOAuthInputRequiredResultSchema,
  StdioOAuthStartParamsSchema,
  StdioOAuthStartResultSchema,
  StdioOAuthStatusParamsSchema,
  StdioOAuthStatusResultSchema,
} from "../protocol/schemas.js";
import type {
  StdioOAuthInputRequiredResult,
  StdioOAuthStartParams,
  StdioOAuthStartResult,
  StdioOAuthStatusResultInput,
} from "../protocol/types.js";

interface McpRequestContextLike {
  mcpReq?: {
    signal?: AbortSignal;
    envelope?: unknown;
    inputResponses?: Record<string, unknown>;
    requestState?: <T = string>() => T | undefined;
    elicitInput?: (params: unknown) => Promise<unknown>;
  };
  [key: string]: unknown;
}

interface McpServerLike {
  registerCapabilities(capabilities: CapabilityContainer): void;
  setRequestHandler: unknown;
  removeRequestHandler?: unknown;
  getClientCapabilities?: () => unknown;
  getNegotiatedProtocolVersion?: () => string | undefined;
}

interface HighLevelMcpServerLike {
  server: McpServerLike;
}

export interface StdioOAuthServerContext {
  readonly mcpContext: unknown;
  readonly signal?: AbortSignal;
  readonly protocolVersion: string | undefined;
  readonly clientEnvelope: unknown;
  readonly inputResponses: Record<string, unknown> | undefined;
  readonly requestState: unknown;
}

export interface StdioOAuthServerImplementation {
  getStatus(
    context: StdioOAuthServerContext,
  ): Promise<StdioOAuthStatusResultInput> | StdioOAuthStatusResultInput;
  start(
    params: StdioOAuthStartParams,
    context: StdioOAuthServerContext,
  ):
    | Promise<StdioOAuthStartResult | StdioOAuthInputRequiredResult>
    | StdioOAuthStartResult
    | StdioOAuthInputRequiredResult;
}

export interface RegisteredStdioOAuthExtension {
  dispose(): void;
}

function unwrapServer(
  server: McpServerLike | HighLevelMcpServerLike,
): McpServerLike {
  return "server" in server ? server.server : server;
}

function toExtensionContext(
  server: McpServerLike,
  context: unknown,
): StdioOAuthServerContext {
  const mcpContext = (context ?? {}) as McpRequestContextLike;
  return {
    mcpContext: context,
    ...(mcpContext.mcpReq?.signal ? { signal: mcpContext.mcpReq.signal } : {}),
    protocolVersion: server.getNegotiatedProtocolVersion?.(),
    clientEnvelope: mcpContext.mcpReq?.envelope,
    inputResponses: mcpContext.mcpReq?.inputResponses,
    requestState: mcpContext.mcpReq?.requestState?.(),
  };
}

function isModernProtocolVersion(version: string | undefined): boolean {
  return version !== undefined && version >= "2026-07-28";
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object"
    ? (value as Record<string, unknown>)
    : undefined;
}

function clientCapabilitiesForRequest(
  server: McpServerLike,
  context: StdioOAuthServerContext,
): unknown {
  const envelope = asRecord(context.clientEnvelope);
  const perRequestCapabilities =
    envelope?.["io.modelcontextprotocol/clientCapabilities"];
  if (perRequestCapabilities !== undefined) {
    return perRequestCapabilities;
  }
  return server.getClientCapabilities?.();
}

function requireNegotiatedClientCapabilities(
  server: McpServerLike,
  context: StdioOAuthServerContext,
): void {
  if (
    supportsStdioOAuthClientCapabilities(
      clientCapabilitiesForRequest(server, context),
    )
  ) {
    return;
  }

  throw new ProtocolError(-32021, "Missing required client capability", {
    requiredCapabilities: createStdioOAuthClientCapabilities(),
  });
}

async function resolveLegacyUrlElicitation(
  implementation: StdioOAuthServerImplementation,
  params: StdioOAuthStartParams,
  context: StdioOAuthServerContext,
  result: StdioOAuthInputRequiredResult,
): Promise<StdioOAuthStartResult | StdioOAuthInputRequiredResult> {
  if (isModernProtocolVersion(context.protocolVersion)) {
    return result;
  }

  const rawMcpContext = context.mcpContext as McpRequestContextLike;
  const elicitInput = rawMcpContext.mcpReq?.elicitInput;
  if (!elicitInput) {
    throw new ProtocolError(
      -32603,
      "Initialize-era mcp-stdio-oauth start requires the standard elicitation/create request channel.",
    );
  }

  let current: StdioOAuthStartResult | StdioOAuthInputRequiredResult = result;
  for (let round = 0; round < 8; round += 1) {
    const incomplete = StdioOAuthInputRequiredResultSchema.safeParse(current);
    if (!incomplete.success) {
      return current;
    }

    const entries = Object.entries(incomplete.data.inputRequests);
    if (entries.length !== 1) {
      throw new ProtocolError(
        INVALID_PARAMS,
        "mcp-stdio-oauth start requires exactly one URL elicitation per round.",
      );
    }

    const [inputRequestKey, inputRequest] = entries[0]!;
    let response: unknown;
    try {
      response = await elicitInput.call(rawMcpContext.mcpReq, {
        ...inputRequest.params,
        elicitationId: incomplete.data.requestState,
      });
    } catch (error) {
      // Give the provider owner the same cleanup signal as a declined consent UI.
      await Promise.resolve(
        implementation.start(params, {
          ...context,
          inputResponses: { [inputRequestKey]: { action: "cancel" } },
          requestState: incomplete.data.requestState,
        }),
      ).catch(() => {});
      throw error;
    }
    const nextContext: StdioOAuthServerContext = {
      ...context,
      inputResponses: { [inputRequestKey]: response },
      requestState: incomplete.data.requestState,
    };
    current = await implementation.start(params, nextContext);
  }

  throw new ProtocolError(
    INVALID_PARAMS,
    "mcp-stdio-oauth start exceeded the maximum elicitation rounds.",
  );
}

function removeHandler(server: McpServerLike, method: string): void {
  if (typeof server.removeRequestHandler !== "function") {
    return;
  }
  const removeRequestHandler = server.removeRequestHandler as (
    method: string,
  ) => void;
  removeRequestHandler.call(server, method);
}

export function registerStdioOAuthExtension(
  mcpServer: McpServer | Server,
  implementation: StdioOAuthServerImplementation,
): RegisteredStdioOAuthExtension {
  const server = unwrapServer(
    mcpServer as unknown as McpServerLike | HighLevelMcpServerLike,
  );
  server.registerCapabilities(createStdioOAuthServerCapabilities());

  if (typeof server.setRequestHandler !== "function") {
    throw new TypeError("mcpServer does not provide setRequestHandler().");
  }

  const setRequestHandler = server.setRequestHandler as (
    method: string,
    schemas: { params: unknown; result: unknown },
    handler: (params: unknown, context: unknown) => Promise<unknown>,
  ) => void;

  setRequestHandler.call(
    server,
    STDIO_OAUTH_STATUS_METHOD,
    {
      params: StdioOAuthStatusParamsSchema,
      result: StdioOAuthStatusResultSchema,
    },
    async (_params: unknown, context: unknown) => {
      const extensionContext = toExtensionContext(server, context);
      requireNegotiatedClientCapabilities(server, extensionContext);
      const result = await implementation.getStatus(extensionContext);
      return StdioOAuthStatusResultSchema.parse(result);
    },
  );

  setRequestHandler.call(
    server,
    STDIO_OAUTH_START_METHOD,
    {
      params: StdioOAuthStartParamsSchema,
      result: StdioOAuthStartResultSchema.or(
        StdioOAuthInputRequiredResultSchema,
      ),
    },
    async (rawParams: unknown, context: unknown) => {
      const params = StdioOAuthStartParamsSchema.parse(rawParams);
      const extensionContext = toExtensionContext(server, context);
      requireNegotiatedClientCapabilities(server, extensionContext);
      const status = StdioOAuthStatusResultSchema.parse(
        await implementation.getStatus(extensionContext),
      );
      const authorization = status.authorizations.find(
        (entry) => entry.id === params.authorizationId,
      );

      if (!authorization) {
        throw new ProtocolError(
          INVALID_PARAMS,
          `Unknown authorizationId: ${params.authorizationId}`,
        );
      }

      if (authorization.state === "ready") {
        return {
          authorizationId: params.authorizationId,
          state: "ready",
        };
      }

      const result = await implementation.start(params, extensionContext);
      const incomplete = StdioOAuthInputRequiredResultSchema.safeParse(result);
      if (incomplete.success) {
        const resolved = await resolveLegacyUrlElicitation(
          implementation,
          params,
          extensionContext,
          incomplete.data,
        );
        const stillIncomplete =
          StdioOAuthInputRequiredResultSchema.safeParse(resolved);
        if (stillIncomplete.success) {
          return stillIncomplete.data;
        }
        const complete = StdioOAuthStartResultSchema.parse(resolved);
        if (complete.authorizationId !== params.authorizationId) {
          throw new ProtocolError(
            INVALID_PARAMS,
            "The start result authorizationId must match the request.",
          );
        }
        return complete;
      }

      const complete = StdioOAuthStartResultSchema.parse(result);
      if (complete.authorizationId !== params.authorizationId) {
        throw new ProtocolError(
          INVALID_PARAMS,
          "The start result authorizationId must match the request.",
        );
      }
      return complete;
    },
  );

  let disposed = false;
  return {
    dispose() {
      if (disposed) {
        return;
      }
      removeHandler(server, STDIO_OAUTH_STATUS_METHOD);
      removeHandler(server, STDIO_OAUTH_START_METHOD);
      disposed = true;
    },
  };
}
