import { STDIO_OAUTH_STATUS_METHOD } from "../protocol/constants.js";
import type { z } from "zod";
import {
  StdioOAuthStatusParamsSchema,
  StdioOAuthStatusResultSchema,
} from "../protocol/schemas.js";
import type { StdioOAuthStatusResult } from "../protocol/types.js";

export interface McpExtensionRequester {
  request: <TSchema extends z.ZodType>(
    request: { method: string; params?: Record<string, unknown> },
    resultSchema: TSchema,
    options?: unknown,
  ) => Promise<z.output<TSchema>>;
}

export async function requestStdioOAuthStatus(
  client: McpExtensionRequester,
  options?: unknown,
): Promise<StdioOAuthStatusResult> {
  const params = StdioOAuthStatusParamsSchema.parse({});
  const result = await client.request(
    { method: STDIO_OAUTH_STATUS_METHOD, params },
    StdioOAuthStatusResultSchema,
    options,
  );
  return StdioOAuthStatusResultSchema.parse(result);
}
