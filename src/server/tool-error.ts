import { randomBytes } from "node:crypto";
import type { CallToolResult } from "@modelcontextprotocol/server";
import { createStdioOAuthProtocolError } from "../protocol/errors.js";
import {
  STDIO_OAUTH_ERROR_CODE,
  STDIO_OAUTH_EXTENSION_ID,
} from "../protocol/constants.js";
import { StdioOAuthRevocationDataSchema } from "../protocol/schemas.js";
import type {
  StdioOAuthProtocolError,
  StdioOAuthRevocationData,
} from "../protocol/types.js";
const marker = STDIO_OAUTH_EXTENSION_ID + "/internal-tool-error";
const nonce = randomBytes(32).toString("base64url");
/**
 * Return from a tool handler served through StdioOAuthServerTransport.
 * SDK 2 reserves -32042 for legacy URL elicitation and rewrites thrown modern
 * ProtocolErrors with that code. The decorator emits the negotiated extension
 * error after SDK result encoding, without starting an authorization flow.
 */
export function createStdioOAuthToolErrorResult(
  message: string,
  authorization: StdioOAuthRevocationData,
): CallToolResult {
  if (!message || message.length > 8192)
    throw new TypeError("Invalid authorization error message.");
  const data = StdioOAuthRevocationDataSchema.parse(authorization);
  return {
    isError: true,
    ttlMs: 0,
    cacheScope: "private",
    content: [{ type: "text", text: message }],
    _meta: {
      [marker]: {
        nonce,
        error: createStdioOAuthProtocolError(
          STDIO_OAUTH_ERROR_CODE,
          message,
          data,
        ),
      },
    },
  };
}
/** Internal decoder. The process-local nonce prevents user tool data forging a control-plane error. */
export function decodeStdioOAuthToolError(
  result: Record<string, unknown>,
):
  | { error: StdioOAuthProtocolError; cleaned: Record<string, unknown> }
  | undefined {
  const meta = result._meta;
  if (!meta || typeof meta !== "object") return undefined;
  const value = (meta as Record<string, unknown>)[marker] as
    { nonce?: unknown; error?: StdioOAuthProtocolError } | undefined;
  if (result.isError !== true || value?.nonce !== nonce || !value.error)
    return undefined;
  const { [marker]: _internal, ...remaining } = meta as Record<string, unknown>;
  return { error: value.error, cleaned: { ...result, _meta: remaining } };
}
