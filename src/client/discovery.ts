import {
  createStdioOAuthClientCapabilities,
  supportsStdioOAuth,
} from "../protocol/capabilities.js";

export interface McpCapabilityClient {
  getServerCapabilities?: () => unknown;
  getProtocolEra?: () => "legacy" | "modern" | undefined;
  registerCapabilities?: (capabilities: Record<string, unknown>) => void;
}

export function advertiseStdioOAuthClient(
  client: McpCapabilityClient,
): boolean {
  if (!client.registerCapabilities) {
    return false;
  }
  client.registerCapabilities(createStdioOAuthClientCapabilities());
  return true;
}

export function serverSupportsStdioOAuth(client: McpCapabilityClient): boolean {
  return supportsStdioOAuth(client.getServerCapabilities?.());
}
