import { STDIO_OAUTH_START_METHOD } from "../protocol/constants.js";
import {
  StdioOAuthStartParamsSchema,
  StdioOAuthStartResultSchema,
} from "../protocol/schemas.js";
import type { StdioOAuthStartResult } from "../protocol/types.js";
import type { McpExtensionRequester } from "./status.js";

export async function requestStdioOAuthStart(
  client: McpExtensionRequester,
  authorizationId: string,
  options?: unknown,
): Promise<StdioOAuthStartResult> {
  const params = StdioOAuthStartParamsSchema.parse({ authorizationId });
  const result = await client.request(
    { method: STDIO_OAUTH_START_METHOD, params },
    StdioOAuthStartResultSchema,
    options,
  );
  const parsed = StdioOAuthStartResultSchema.parse(result);

  if (parsed.authorizationId !== params.authorizationId) {
    throw new Error(
      `The server returned authorizationId ${parsed.authorizationId} for a request concerning ${params.authorizationId}.`,
    );
  }

  return parsed;
}
