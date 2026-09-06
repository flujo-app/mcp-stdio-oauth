import { z } from "zod";
import { GoogleOAuthManager } from "./google-oauth.js";
import { fetchProviderJson } from "./provider-http.js";
export class AuthorizationRequiredError extends Error {}
const LabelsSchema = z.object({
  labels: z
    .array(
      z.object({
        id: z.string().max(512),
        name: z.string().max(1024),
        type: z.string().max(64).optional(),
      }),
    )
    .max(10_000)
    .default([]),
});
/** Shared across all request-scoped MCP server instances. */
export class GmailLabelsService {
  private active = 0;
  private readonly shutdown = new AbortController();
  constructor(private readonly oauth: GoogleOAuthManager) {}
  close(): void {
    this.shutdown.abort();
  }
  async list(signal?: AbortSignal) {
    if (this.shutdown.signal.aborted)
      throw new Error("Gmail service is closed.");
    if (this.active >= 16)
      throw new Error("Too many concurrent Gmail requests.");
    const controller = new AbortController();
    const combined = AbortSignal.any([
      this.shutdown.signal,
      controller.signal,
      ...(signal ? [signal] : []),
    ]);
    const timer = setTimeout(() => controller.abort(), 60_000);
    this.active += 1;
    try {
      const grant = await this.oauth.getAccessGrant(combined);
      combined.throwIfAborted();
      if (!grant)
        throw new AuthorizationRequiredError(
          "Gmail authorization is missing, expired, or revoked.",
        );
      const { response, payload } = await fetchProviderJson(
        "https://gmail.googleapis.com/gmail/v1/users/me/labels",
        { headers: { authorization: "Bearer " + grant.accessToken } },
        { signal: combined, maxBytes: 4 * 1024 * 1024 },
      );
      if (response.status === 401) {
        await this.oauth.rejectAccessToken(grant);
        throw new AuthorizationRequiredError(
          "Google rejected the saved Gmail authorization.",
        );
      }
      if (!response.ok) throw new Error("Gmail labels request failed.");
      const parsed = LabelsSchema.safeParse(payload);
      if (!parsed.success)
        throw new Error("Google returned invalid Gmail labels.");
      return parsed.data.labels;
    } finally {
      this.active -= 1;
      clearTimeout(timer);
      controller.abort();
    }
  }
}
