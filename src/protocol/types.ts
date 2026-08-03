import type { z } from "zod";

import type {
  StdioOAuthAuthorizationSchema,
  StdioOAuthExtensionCapabilitySchema,
  StdioOAuthInputRequiredResultSchema,
  StdioOAuthRevocationDataSchema,
  StdioOAuthStartParamsSchema,
  StdioOAuthStartResultSchema,
  StdioOAuthStatusParamsSchema,
  StdioOAuthStatusResultSchema,
  UrlElicitationRequestSchema,
  UrlElicitationResultSchema,
} from "./schemas.js";

export type StdioOAuthExtensionCapability = z.infer<
  typeof StdioOAuthExtensionCapabilitySchema
>;
export type StdioOAuthAuthorization = z.infer<
  typeof StdioOAuthAuthorizationSchema
>;
export type StdioOAuthAuthorizationInput = z.input<
  typeof StdioOAuthAuthorizationSchema
>;
export type StdioOAuthStatusParams = z.infer<
  typeof StdioOAuthStatusParamsSchema
>;
export type StdioOAuthStatusResult = z.infer<
  typeof StdioOAuthStatusResultSchema
>;
export type StdioOAuthStatusResultInput = z.input<
  typeof StdioOAuthStatusResultSchema
>;
export type StdioOAuthStartParams = z.infer<typeof StdioOAuthStartParamsSchema>;
export type StdioOAuthStartResult = z.infer<typeof StdioOAuthStartResultSchema>;
export type StdioOAuthRevocationData = z.infer<
  typeof StdioOAuthRevocationDataSchema
>;
export type StdioOAuthInputRequiredResult = z.infer<
  typeof StdioOAuthInputRequiredResultSchema
>;
export type UrlElicitationRequest = z.infer<typeof UrlElicitationRequestSchema>;
export type UrlElicitationResult = z.infer<typeof UrlElicitationResultSchema>;

export interface StdioOAuthProtocolError {
  code: number;
  message: string;
  data?: unknown;
}
