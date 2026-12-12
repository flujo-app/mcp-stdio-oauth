import { request as httpRequest, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GoogleOAuthManager } from "../../examples/gmail-server/src/google-oauth.js";
import { GmailLabelsService } from "../../examples/gmail-server/src/gmail-labels.js";
import { MemoryGoogleTokenStore } from "../../examples/gmail-server/src/token-store.js";
import { fetchProviderJson } from "../../examples/gmail-server/src/provider-http.js";
import { validateElicitationUrl } from "../../src/client/url-policy.js";

const cleanup: Array<() => void> = [];
afterEach(() => {
  for (const close of cleanup.splice(0)) close();
  vi.unstubAllGlobals();
});
function manager(timeoutMs = 1000) {
  const tokenStore = new MemoryGoogleTokenStore();
  const oauth = new GoogleOAuthManager({
    clientId: "fixture.apps.googleusercontent.com",
    scopes: ["openid", "https://www.googleapis.com/auth/gmail.labels"],
    tokenStore,
    requestTimeoutMs: timeoutMs,
  });
  cleanup.push(() => oauth.close());
  return { oauth, tokenStore };
}
function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}
const stored = {
  accessToken: "fixture-access",
  refreshToken: "fixture-refresh",
  expiresAt: Date.now() + 3600_000,
  tokenType: "Bearer",
};
function callback(authorization: string) {
  const auth = new URL(authorization);
  const url = new URL(auth.searchParams.get("redirect_uri")!);
  url.searchParams.set("state", auth.searchParams.get("state")!);
  url.searchParams.set("code", "fixture-code");
  return url;
}
function request(
  url: URL,
  options: { method?: string; headers?: Record<string, string> } = {},
) {
  return new Promise<{
    status: number;
    headers: import("node:http").IncomingHttpHeaders;
  }>((resolve, reject) => {
    const req = httpRequest(url, options, (response) => {
      response.resume();
      response.on("end", () =>
        resolve({ status: response.statusCode!, headers: response.headers }),
      );
    });
    req.on("error", reject);
    req.end();
  });
}
describe("Google provider and callback boundaries", () => {
  it.each([
    { method: "POST", headers: {}, status: 405 },
    { method: "GET", headers: { host: "hostile.example" }, status: 403 },
    {
      method: "GET",
      headers: { origin: "https://hostile.example" },
      status: 403,
    },
    { method: "GET", headers: { origin: "null" }, status: 403 },
  ])(
    "rejects callback $method $status before token exchange",
    async ({ method, headers, status }) => {
      const { oauth } = manager();
      const attempt = await oauth.createAuthorizationAttempt();
      const provider = vi.fn();
      vi.stubGlobal("fetch", provider);
      const response = await request(callback(attempt.authorizationUrl), {
        method,
        headers: headers as Record<string, string>,
      });
      expect(response.status).toBe(status);
      expect(response.headers["cache-control"]).toBe("no-store");
      expect(response.headers["referrer-policy"]).toBe("no-referrer");
      expect(provider).not.toHaveBeenCalled();
      expect(oauth.getAttemptResult(attempt.id).state).toBe("pending");
    },
  );
  it("rejects ambiguous duplicate callback parameters without consuming state", async () => {
    const { oauth } = manager();
    const attempt = await oauth.createAuthorizationAttempt();
    const url = callback(attempt.authorizationUrl);
    url.searchParams.append("state", "other");
    expect((await request(url)).status).toBe(400);
    expect(oauth.getAttemptResult(attempt.id).state).toBe("pending");
  });
  it("closes a listener which was still starting when shutdown arrived", async () => {
    const { oauth } = manager();
    const pending = oauth.createAuthorizationAttempt();
    oauth.close();
    await expect(pending).rejects.toThrow(/superseded/);
    await expect(oauth.createAuthorizationAttempt()).rejects.toThrow(/closed/);
  });
  it("closes a pending callback listener on shutdown", async () => {
    const { oauth } = manager();
    const attempt = await oauth.createAuthorizationAttempt();
    oauth.close();
    await expect(request(callback(attempt.authorizationUrl))).rejects.toThrow();
  });
  it("bounds token refresh even when an adapter ignores AbortSignal", async () => {
    const { oauth, tokenStore } = manager(25);
    await tokenStore.save({ ...stored, expiresAt: 0 });
    let release!: (value: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            release = resolve;
          }),
      ),
    );
    await expect(oauth.getAccessToken()).rejects.toThrow(/Provider request/);
    release(
      json({ access_token: "late", expires_in: 3600, token_type: "Bearer" }),
    );
    await new Promise((resolve) => setImmediate(resolve));
    expect((await tokenStore.load())?.accessToken).toBe(stored.accessToken);
  });
  it("does not revoke a reconnected grant even if Google reused the same access token", async () => {
    const { oauth, tokenStore } = manager();
    await tokenStore.save(stored);
    const previous = await oauth.getAccessGrant();
    const attempt = await oauth.createAuthorizationAttempt();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          access_token: stored.accessToken,
          refresh_token: "new-refresh",
          expires_in: 3600,
          token_type: "Bearer",
        }),
      ),
    );
    expect((await request(callback(attempt.authorizationUrl))).status).toBe(
      200,
    );
    await oauth.rejectAccessToken(previous!);
    expect((await tokenStore.load())?.refreshToken).toBe("new-refresh");
  });
  it("deletes a rejected grant only when its generation and access token still match", async () => {
    const { oauth, tokenStore } = manager();
    await tokenStore.save(stored);
    await oauth.rejectAccessToken((await oauth.getAccessGrant())!);
    expect(await tokenStore.load()).toBeUndefined();
  });
  it.each(["bad\r\nAuthorization: value", "", "x".repeat(16385)])(
    "rejects unsafe persisted credentials",
    async (value) => {
      const { tokenStore } = manager();
      await expect(
        tokenStore.save({ ...stored, accessToken: value }),
      ).rejects.toThrow(/Invalid stored/);
    },
  );
  it.each([
    { token_type: "MAC" },
    { expires_in: 99999999999 },
    { access_token: "bad\r\nheader" },
  ])("rejects invalid token response fields", async (override) => {
    const { oauth, tokenStore } = manager();
    const attempt = await oauth.createAuthorizationAttempt();
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        json({
          access_token: "valid",
          expires_in: 3600,
          token_type: "Bearer",
          ...override,
        }),
      ),
    );
    expect((await request(callback(attempt.authorizationUrl))).status).toBe(
      500,
    );
    expect(await tokenStore.load()).toBeUndefined();
  });
  it("propagates tool cancellation to actual HTTP and closes its socket", async () => {
    let started!: () => void;
    let closed!: () => void;
    const seen = new Promise<void>((resolve) => {
      started = resolve;
    });
    const gone = new Promise<void>((resolve) => {
      closed = resolve;
    });
    const server = createServer((_req, res) => {
      res.on("close", closed);
      started();
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    cleanup.push(() => {
      server.closeAllConnections();
      server.close();
    });
    const controller = new AbortController();
    const pending = fetchProviderJson(
      "http://127.0.0.1:" + (server.address() as AddressInfo).port,
      {},
      { signal: controller.signal },
    );
    const rejected = expect(pending).rejects.toThrow(/cancelled/);
    await seen;
    controller.abort();
    await rejected;
    await gone;
  });
  it("rejects redirects before forwarding an authorization header", async () => {
    let targetRequests = 0;
    const server = createServer((req, res) => {
      if (req.url === "/target") {
        targetRequests += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      } else {
        res.writeHead(302, { location: "/target" });
        res.end();
      }
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    cleanup.push(() => {
      server.closeAllConnections();
      server.close();
    });
    await expect(
      fetchProviderJson(
        "http://127.0.0.1:" + (server.address() as AddressInfo).port,
        { headers: { authorization: "Bearer fixture" } },
      ),
    ).rejects.toThrow();
    expect(targetRequests).toBe(0);
  });
  it.each(["mime", "declared", "stream", "utf8"])(
    "bounds provider response %s",
    async (mode) => {
      vi.stubGlobal(
        "fetch",
        vi.fn(async () =>
          mode === "mime"
            ? new Response("{}")
            : mode === "declared"
              ? new Response("{}", {
                  headers: {
                    "content-type": "application/json",
                    "content-length": "5000",
                  },
                })
              : mode === "utf8"
                ? new Response(new Uint8Array([255]), {
                    headers: { "content-type": "application/json" },
                  })
                : new Response("x".repeat(5000), {
                    headers: { "content-type": "application/json" },
                  }),
        ),
      );
      await expect(
        fetchProviderJson("https://provider.example", {}, { maxBytes: 1024 }),
      ).rejects.toThrow(/Provider request/);
    },
  );
  it("stops stalled response-body reads at the deadline", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(new ReadableStream({ start() {} }), {
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    await expect(
      fetchProviderJson("https://provider.example", {}, { timeoutMs: 25 }),
    ).rejects.toThrow(/Provider request/);
  });
  it("limits concurrent labels calls and aborts active requests on shutdown", async () => {
    const { oauth, tokenStore } = manager();
    await tokenStore.save(stored);
    const service = new GmailLabelsService(oauth);
    cleanup.push(() => service.close());
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise<Response>(() => {})),
    );
    const pending = Array.from({ length: 16 }, () =>
      service.list().catch((error) => error),
    );
    await expect(service.list()).rejects.toThrow(/Too many/);
    service.close();
    expect(
      (await Promise.all(pending)).every((result) => result instanceof Error),
    ).toBe(true);
    await expect(service.list()).rejects.toThrow(/closed/);
  });
});
describe("Trusted URL presentation", () => {
  it.each([
    " https://example.com",
    "https://exam\nple.com",
    "https://example.com\\@hostile.example",
    "https://example.com/" + "x".repeat(8192),
  ])("rejects normalization hazards before presentation", (value) => {
    expect(() => validateElicitationUrl(value)).toThrow();
  });
});
