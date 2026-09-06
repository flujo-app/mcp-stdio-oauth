import { z } from "zod";

import {
  STDIO_OAUTH_EXTENSION_ID,
  STDIO_OAUTH_EXTENSION_VERSION,
} from "./constants.js";

// Wire values such as authorization IDs and states are opaque. Validation must
// never normalize them: trimming an ID changes the server-selected identifier,
// and trimming a state could turn an unknown value such as `" ready "` into the
// one state clients are required to trust as non-blocking.
const OpaqueNonEmptyStringSchema = z.string().min(1).max(8192);

export const StdioOAuthExtensionCapabilitySchema = z
  .object({
    version: z.literal(STDIO_OAUTH_EXTENSION_VERSION),
    urlElicitation: z.literal(true),
  })
  .loose();

export const StdioOAuthAuthorizationSchema = z
  .object({
    id: OpaqueNonEmptyStringSchema,
    provider: z.string().max(8192).optional(),
    label: z.string().max(8192),
    state: z.string().max(256),
    blocksUnattendedUse: z.boolean().default(true),
    message: z.string().max(8192).optional(),
  })
  .loose();

export const StdioOAuthStatusParamsSchema = z.object({}).loose();

export const StdioOAuthStatusResultSchema = z
  .object({
    authorizations: z.array(StdioOAuthAuthorizationSchema).max(128),
  })
  .loose()
  .superRefine((result, context) => {
    const seen = new Set<string>();

    result.authorizations.forEach((authorization, index) => {
      if (seen.has(authorization.id)) {
        context.addIssue({
          code: "custom",
          message: `Duplicate authorization id: ${authorization.id}`,
          path: ["authorizations", index, "id"],
        });
      }
      seen.add(authorization.id);
    });
  });

export const StdioOAuthStartParamsSchema = z
  .object({
    authorizationId: OpaqueNonEmptyStringSchema,
  })
  .loose();

export const StdioOAuthStartResultSchema = z
  .object({
    authorizationId: OpaqueNonEmptyStringSchema,
    state: z.string().max(256),
    message: z.string().max(8192).optional(),
  })
  .loose();

export const StdioOAuthRevocationDataSchema = z
  .object({
    authorizationId: OpaqueNonEmptyStringSchema,
    state: z.string().max(256),
    message: z.string().max(8192).optional(),
  })
  .loose();

export const StdioOAuthNamespacedErrorDataSchema = z
  .object({
    [STDIO_OAUTH_EXTENSION_ID]: StdioOAuthRevocationDataSchema,
  })
  .loose();

export const UrlElicitationRequestSchema = z
  .object({
    mode: z.literal("url"),
    url: z.string().min(1).max(8192),
    message: z.string().max(8192),
  })
  .loose();

export const UrlElicitationResultSchema = z
  .object({
    action: z.enum(["accept", "decline", "cancel"]),
  })
  .loose();

export const StdioOAuthInputRequiredResultSchema = z
  .object({
    resultType: z.literal("input_required"),
    inputRequests: z.record(
      z.string(),
      z
        .object({
          method: z.literal("elicitation/create"),
          params: UrlElicitationRequestSchema,
        })
        .loose(),
    ),
    requestState: OpaqueNonEmptyStringSchema,
  })
  .loose()
  .superRefine((result, context) => {
    if (Object.keys(result.inputRequests).length !== 1) {
      context.addIssue({
        code: "custom",
        message:
          "mcp-stdio-oauth input_required requires exactly one URL input request.",
        path: ["inputRequests"],
      });
    }
  });
