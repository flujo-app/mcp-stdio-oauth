import { z } from "zod";

import {
  UrlElicitationRequestSchema,
  UrlElicitationResultSchema,
} from "../protocol/schemas.js";
import type {
  StdioOAuthStartResult,
  StdioOAuthStatusResult,
  UrlElicitationResult,
} from "../protocol/types.js";
import {
  advertiseStdioOAuthClient,
  type McpCapabilityClient,
  serverSupportsStdioOAuth,
} from "./discovery.js";
import { requestStdioOAuthStart } from "./start.js";
import {
  type McpExtensionRequester,
  requestStdioOAuthStatus,
} from "./status.js";
import {
  validateUrlElicitationRequest,
  type ValidatedUrlElicitationRequest,
} from "./url-policy.js";
import type { StdioOAuthMrtrController } from "./transport.js";

type ElicitationHandler = (request: unknown) => Promise<UrlElicitationResult>;

interface HandlerClient {
  setRequestHandler?: unknown;
  removeRequestHandler?: unknown;
}

export type StdioOAuthMcpClient = McpCapabilityClient &
  McpExtensionRequester &
  HandlerClient;

export interface CreateStdioOAuthClientOptions {
  mcpClient: StdioOAuthMcpClient;
  onUrlElicitation: (
    request: ValidatedUrlElicitationRequest,
  ) => Promise<UrlElicitationResult> | UrlElicitationResult;
  /**
   * Install this helper as the client's global `elicitation/create` handler.
   * Defaults to false so hosts with an existing elicitation dispatcher are
   * never overwritten implicitly. Enable only when this helper owns that
   * handler for the client.
   */
  installElicitationHandler?: boolean;
  mrtrController?: StdioOAuthMrtrController;
}

export interface StdioOAuthClient {
  isSupported(): boolean;
  getStatus(options?: unknown): Promise<StdioOAuthStatusResult>;
  start(
    authorizationId: string,
    options?: unknown,
  ): Promise<StdioOAuthStartResult>;
  handleUrlElicitation: ElicitationHandler;
  dispose(): void;
}

export class StdioOAuthUnsupportedError extends Error {
  readonly code = "STDIO_OAUTH_UNSUPPORTED";

  constructor() {
    super("The MCP server does not advertise the mcp-stdio-oauth extension.");
    this.name = "StdioOAuthUnsupportedError";
  }
}

export class StdioOAuthClientAdvertisementRequiredError extends Error {
  readonly code = "STDIO_OAUTH_CLIENT_ADVERTISEMENT_REQUIRED";

  constructor() {
    super(
      "The MCP client cannot advertise the mcp-stdio-oauth extension and URL elicitation capabilities.",
    );
    this.name = "StdioOAuthClientAdvertisementRequiredError";
  }
}

export class StdioOAuthUserActionRequiredError extends Error {
  readonly code = "STDIO_OAUTH_USER_ACTION_REQUIRED";

  constructor(message: string) {
    super(message);
    this.name = "StdioOAuthUserActionRequiredError";
  }
}

export class StdioOAuthModernAdapterRequiredError extends Error {
  readonly code = "STDIO_OAUTH_MODERN_ADAPTER_REQUIRED";

  constructor() {
    super(
      "MCP 2026-07-28 requires StdioOAuthClientTransport for the extension-defined start MRTR flow.",
    );
    this.name = "StdioOAuthModernAdapterRequiredError";
  }
}

function extractElicitationParams(request: unknown): unknown {
  if (request && typeof request === "object" && "params" in request) {
    return (request as { params: unknown }).params;
  }
  return request;
}

function installHandler(
  client: HandlerClient,
  handler: ElicitationHandler,
): boolean {
  if (typeof client.setRequestHandler !== "function") {
    return false;
  }

  const setRequestHandler = client.setRequestHandler as (
    method: string,
    handler: ElicitationHandler,
  ) => void;
  setRequestHandler.call(client, "elicitation/create", handler);
  return true;
}

function removeHandler(client: HandlerClient): void {
  if (typeof client.removeRequestHandler !== "function") {
    return;
  }
  const removeRequestHandler = client.removeRequestHandler as (
    method: string,
  ) => void;
  removeRequestHandler.call(client, "elicitation/create");
}

export function createStdioOAuthClient(
  options: CreateStdioOAuthClientOptions,
): StdioOAuthClient {
  const { mcpClient, onUrlElicitation } = options;
  let latestAuthorizationIds: ReadonlySet<string> | undefined;
  let activeStart: string | undefined;
  let disposed = false;

  const clientCapabilityAdvertised = advertiseStdioOAuthClient(mcpClient);

  const handleUrlElicitation: ElicitationHandler = async (request) => {
    if (!activeStart || disposed) {
      return { action: "cancel" };
    }

    const rawParams = extractElicitationParams(request);
    const parsedParams = UrlElicitationRequestSchema.parse(rawParams);
    const safeRequest = validateUrlElicitationRequest(parsedParams);
    const result = await onUrlElicitation(safeRequest);
    return UrlElicitationResultSchema.parse(result);
  };

  const handlerInstalled =
    options.installElicitationHandler === true &&
    installHandler(mcpClient, handleUrlElicitation);
  options.mrtrController?.setUrlElicitationHandler(handleUrlElicitation);

  const assertUsable = (): void => {
    if (disposed) {
      throw new Error("The mcp-stdio-oauth client has been disposed.");
    }
    if (!clientCapabilityAdvertised) {
      throw new StdioOAuthClientAdvertisementRequiredError();
    }
    if (!serverSupportsStdioOAuth(mcpClient)) {
      throw new StdioOAuthUnsupportedError();
    }
  };

  return {
    isSupported: () =>
      !disposed &&
      clientCapabilityAdvertised &&
      serverSupportsStdioOAuth(mcpClient),

    async getStatus(requestOptions) {
      assertUsable();
      const status = await requestStdioOAuthStatus(mcpClient, requestOptions);
      latestAuthorizationIds = new Set(
        status.authorizations.map((authorization) => authorization.id),
      );
      return status;
    },

    async start(authorizationId, requestOptions) {
      assertUsable();
      if (
        mcpClient.getProtocolEra?.() === "modern" &&
        !options.mrtrController
      ) {
        throw new StdioOAuthModernAdapterRequiredError();
      }
      const opaqueId = z
        .string()
        .min(1, "Expected a non-empty authorization ID")
        .parse(authorizationId);

      if (!latestAuthorizationIds?.has(opaqueId)) {
        throw new StdioOAuthUserActionRequiredError(
          "Start requires an authorizationId from the latest successful status result.",
        );
      }
      if (activeStart) {
        throw new StdioOAuthUserActionRequiredError(
          "Only one user-initiated authorization start may be active per client helper.",
        );
      }

      activeStart = opaqueId;
      options.mrtrController?.beginUserInitiatedStart(opaqueId);
      try {
        return await requestStdioOAuthStart(
          mcpClient,
          opaqueId,
          requestOptions,
        );
      } finally {
        options.mrtrController?.endUserInitiatedStart();
        activeStart = undefined;
      }
    },

    handleUrlElicitation,

    dispose() {
      if (!disposed && handlerInstalled) {
        removeHandler(mcpClient);
      }
      options.mrtrController?.setUrlElicitationHandler(undefined);
      disposed = true;
      activeStart = undefined;
      latestAuthorizationIds = undefined;
    },
  };
}
