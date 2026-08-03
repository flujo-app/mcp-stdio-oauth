import { z } from "zod";

import { validateElicitationUrl } from "../client/url-policy.js";
import {
  StdioOAuthStartResultSchema,
  StdioOAuthStatusResultSchema,
} from "../protocol/schemas.js";
import type {
  StdioOAuthStartResult,
  StdioOAuthStatusResult,
} from "../protocol/types.js";

export interface UrlPolicyConformanceCase {
  readonly url: string;
  readonly accepted: boolean;
}

export const URL_POLICY_CONFORMANCE_CASES = Object.freeze([
  { url: "https://example.com/oauth", accepted: true },
  { url: "http://localhost:43123/callback", accepted: true },
  { url: "http://127.0.0.1:43123/callback", accepted: true },
  { url: "http://[::1]:43123/callback", accepted: true },
  { url: "http://example.com/oauth", accepted: false },
  { url: "ftp://example.com/oauth", accepted: false },
  { url: "https://user:secret@example.com/oauth", accepted: false },
  { url: "not a URL", accepted: false },
] satisfies readonly UrlPolicyConformanceCase[]);

export interface UrlPolicyConformanceFailure {
  readonly case: UrlPolicyConformanceCase;
  readonly actualAccepted: boolean;
}

export function checkUrlPolicyConformance(
  validator: (url: string) => unknown = validateElicitationUrl,
): UrlPolicyConformanceFailure[] {
  const failures: UrlPolicyConformanceFailure[] = [];
  for (const testCase of URL_POLICY_CONFORMANCE_CASES) {
    let actualAccepted = true;
    try {
      validator(testCase.url);
    } catch {
      actualAccepted = false;
    }
    if (actualAccepted !== testCase.accepted) {
      failures.push({ case: testCase, actualAccepted });
    }
  }
  return failures;
}

export function assertStatusConformance(
  value: unknown,
): StdioOAuthStatusResult {
  return StdioOAuthStatusResultSchema.parse(value);
}

export function assertStartConformance(
  value: unknown,
  expectedAuthorizationId: string,
): StdioOAuthStartResult {
  const result = StdioOAuthStartResultSchema.parse(value);
  if (result.authorizationId !== expectedAuthorizationId) {
    throw new z.ZodError([
      {
        code: "custom",
        message: "Start result authorizationId does not match the request.",
        path: ["authorizationId"],
        input: result.authorizationId,
      },
    ]);
  }
  return result;
}

const SENSITIVE_KEYS = new Set([
  "access_token",
  "accessToken",
  "refresh_token",
  "refreshToken",
  "authorization_code",
  "authorizationCode",
  "client_secret",
  "clientSecret",
]);

export interface SensitiveValueFinding {
  readonly path: string;
  readonly key: string;
}

export function findSensitiveProtocolValues(
  value: unknown,
): SensitiveValueFinding[] {
  const findings: SensitiveValueFinding[] = [];
  const visit = (current: unknown, path: string): void => {
    if (Array.isArray(current)) {
      current.forEach((entry, index) => visit(entry, `${path}[${index}]`));
      return;
    }
    if (!current || typeof current !== "object") {
      return;
    }
    for (const [key, entry] of Object.entries(current)) {
      const entryPath = path ? `${path}.${key}` : key;
      if (SENSITIVE_KEYS.has(key)) {
        findings.push({ path: entryPath, key });
      }
      visit(entry, entryPath);
    }
  };
  visit(value, "");
  return findings;
}
