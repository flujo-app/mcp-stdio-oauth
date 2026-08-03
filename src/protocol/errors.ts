import { STDIO_OAUTH_EXTENSION_ID } from "./constants.js";
import { StdioOAuthRevocationDataSchema } from "./schemas.js";
import type {
  StdioOAuthProtocolError,
  StdioOAuthRevocationData,
} from "./types.js";

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object"
    ? (value as Record<string, unknown>)
    : undefined;
}

export function parseStdioOAuthRevocation(
  error: unknown,
): StdioOAuthRevocationData | undefined {
  const outer = asRecord(error);
  const protocolError = asRecord(outer?.error) ?? outer;
  const data = asRecord(protocolError?.data);
  const parsed = StdioOAuthRevocationDataSchema.safeParse(
    data?.[STDIO_OAUTH_EXTENSION_ID],
  );

  return parsed.success ? parsed.data : undefined;
}

export function createStdioOAuthProtocolError(
  code: number,
  message: string,
  authorization: StdioOAuthRevocationData,
): StdioOAuthProtocolError {
  return {
    code,
    message,
    data: {
      [STDIO_OAUTH_EXTENSION_ID]: authorization,
    },
  };
}
