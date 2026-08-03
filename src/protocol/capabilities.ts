import {
  STDIO_OAUTH_EXTENSION_CAPABILITY,
  STDIO_OAUTH_EXTENSION_ID,
} from "./constants.js";
import { StdioOAuthExtensionCapabilitySchema } from "./schemas.js";
import type { StdioOAuthExtensionCapability } from "./types.js";

export interface CapabilityContainer {
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export function getStdioOAuthCapability(
  capabilities: unknown,
): StdioOAuthExtensionCapability | undefined {
  if (!capabilities || typeof capabilities !== "object") {
    return undefined;
  }

  const extensions = (capabilities as CapabilityContainer).extensions;
  if (!extensions || typeof extensions !== "object") {
    return undefined;
  }

  const result = StdioOAuthExtensionCapabilitySchema.safeParse(
    extensions[STDIO_OAUTH_EXTENSION_ID],
  );
  return result.success ? result.data : undefined;
}

export function supportsStdioOAuth(capabilities: unknown): boolean {
  return getStdioOAuthCapability(capabilities) !== undefined;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * Whether a client advertised the exact extension capability together with
 * URL elicitation. Servers must check both before serving either extension
 * method; advertising only one half is not mutual negotiation.
 */
export function supportsStdioOAuthClientCapabilities(
  capabilities: unknown,
): boolean {
  if (!supportsStdioOAuth(capabilities)) {
    return false;
  }

  const elicitation = asRecord(asRecord(capabilities)?.elicitation);
  return asRecord(elicitation?.url) !== undefined;
}

export function withStdioOAuthCapability<T extends CapabilityContainer>(
  capabilities: T,
): T & { extensions: Record<string, unknown> } {
  return {
    ...capabilities,
    extensions: {
      ...capabilities.extensions,
      [STDIO_OAUTH_EXTENSION_ID]: {
        ...STDIO_OAUTH_EXTENSION_CAPABILITY,
      },
    },
  };
}

export function createStdioOAuthClientCapabilities(): CapabilityContainer {
  return withStdioOAuthCapability({
    elicitation: {
      url: {},
    },
  });
}

export function createStdioOAuthServerCapabilities(): CapabilityContainer {
  return withStdioOAuthCapability({});
}
