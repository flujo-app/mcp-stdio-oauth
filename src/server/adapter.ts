import { z } from "zod";

import { STDIO_OAUTH_INPUT_REQUEST_KEY } from "../protocol/constants.js";
import {
  StdioOAuthInputRequiredResultSchema,
  UrlElicitationResultSchema,
} from "../protocol/schemas.js";
import type {
  StdioOAuthInputRequiredResult,
  UrlElicitationResult,
} from "../protocol/types.js";

export interface CreateUrlAuthorizationRequest {
  url: string;
  message: string;
  requestState: string;
  inputRequestKey?: string;
}

export function createUrlAuthorizationRequest(
  options: CreateUrlAuthorizationRequest,
): StdioOAuthInputRequiredResult {
  const requestState = z.string().min(1).parse(options.requestState);
  const inputRequestKey = z
    .string()
    .min(1)
    .parse(options.inputRequestKey ?? STDIO_OAUTH_INPUT_REQUEST_KEY);

  return StdioOAuthInputRequiredResultSchema.parse({
    resultType: "input_required",
    inputRequests: {
      [inputRequestKey]: {
        method: "elicitation/create",
        params: {
          mode: "url",
          url: options.url,
          message: options.message,
        },
      },
    },
    requestState,
  });
}

export function readUrlElicitationResult(
  inputResponses: Record<string, unknown> | undefined,
  inputRequestKey = STDIO_OAUTH_INPUT_REQUEST_KEY,
): UrlElicitationResult | undefined {
  const parsed = UrlElicitationResultSchema.safeParse(
    inputResponses?.[inputRequestKey],
  );
  return parsed.success ? parsed.data : undefined;
}
