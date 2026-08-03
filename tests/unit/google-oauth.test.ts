import { get } from "node:http";

import { afterEach, describe, expect, it, vi } from "vitest";

import { GoogleOAuthManager } from "../../examples/gmail-server/src/google-oauth.js";
import { MemoryGoogleTokenStore } from "../../examples/gmail-server/src/token-store.js";

function requestStatus(url: string): Promise<number | undefined> {
  return new Promise((resolve, reject) => {
    const request = get(url, (response) => {
      response.resume();
      response.once("end", () => resolve(response.statusCode));
    });
    request.once("error", reject);
  });
}

function makeManager(attemptTtlMs = 1_000) {
  const tokenStore = new MemoryGoogleTokenStore();
  return {
    tokenStore,
    manager: new GoogleOAuthManager({
      clientId: "test.apps.googleusercontent.com",
      scopes: ["https://www.googleapis.com/auth/gmail.labels"],
      tokenStore,
      attemptTtlMs,
    }),
  };
}

function callbackUrl(
  authorizationUrl: string,
  code = "authorization-code",
): string {
  const authorization = new URL(authorizationUrl);
  const callback = new URL(authorization.searchParams.get("redirect_uri")!);
  callback.searchParams.set("state", authorization.searchParams.get("state")!);
  callback.searchParams.set("code", code);
  return callback.href;
}

function tokenResponse(accessToken: string): Response {
  return new Response(
    JSON.stringify({
      access_token: accessToken,
      expires_in: 3600,
      refresh_token: "refresh-token",
      token_type: "Bearer",
    }),
    { status: 200, headers: { "content-type": "application/json" } },
  );
}

describe("Gmail OAuth reference manager", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("creates a PKCE attempt on a loopback-only random port", async () => {
    const { manager } = makeManager();
    const first = await manager.createAuthorizationAttempt();

    try {
      const firstUrl = new URL(first.authorizationUrl);
      const firstRedirect = new URL(firstUrl.searchParams.get("redirect_uri")!);

      expect(firstUrl.origin).toBe("https://accounts.google.com");
      expect(firstUrl.searchParams.get("code_challenge_method")).toBe("S256");
      expect(firstUrl.searchParams.get("code_challenge")).toMatch(
        /^[\w-]{43}$/u,
      );
      expect(firstUrl.searchParams.get("state")).not.toBe(first.id);
      expect(firstRedirect.hostname).toBe("127.0.0.1");
      expect(firstRedirect.protocol).toBe("http:");

      const crossBoundCallback = new URL(firstRedirect);
      crossBoundCallback.searchParams.set("code", "not-exchanged");
      crossBoundCallback.searchParams.set("state", "another-attempt-state");
      await expect(requestStatus(crossBoundCallback.href)).resolves.toBe(400);
      expect(manager.getAttemptResult(first.id).state).toBe("pending");
    } finally {
      manager.closeAttempt(first.id);
    }
  });

  it("supersedes an older attempt for the single Gmail authorization slot", async () => {
    const { manager } = makeManager();
    const first = await manager.createAuthorizationAttempt();
    const firstRedirect = new URL(first.authorizationUrl).searchParams.get(
      "redirect_uri",
    )!;
    const second = await manager.createAuthorizationAttempt();

    try {
      expect(manager.getAttemptResult(first.id).state).toBe("expired");
      expect(manager.getAttemptResult(second.id).state).toBe("pending");
      await expect(requestStatus(firstRedirect)).rejects.toThrow();
    } finally {
      manager.closeAttempt(second.id);
    }
  });

  it("treats an expired access token as ready only when it can refresh", async () => {
    const { manager, tokenStore } = makeManager();
    await expect(manager.isReady()).resolves.toBe(false);

    await tokenStore.save({
      accessToken: "expired",
      expiresAt: 0,
      refreshToken: "server-only-refresh-token",
      tokenType: "Bearer",
    });
    await expect(manager.isReady()).resolves.toBe(true);

    await tokenStore.save({
      accessToken: "expired",
      expiresAt: 0,
      tokenType: "Bearer",
    });
    await expect(manager.isReady()).resolves.toBe(false);
  });

  it("expires pending attempts and closes their callback listener", async () => {
    const { manager } = makeManager(25);
    const attempt = await manager.createAuthorizationAttempt();
    const redirectUri = new URL(attempt.authorizationUrl).searchParams.get(
      "redirect_uri",
    )!;

    await expect
      .poll(() => manager.getAttemptResult(attempt.id).state)
      .toBe("expired");
    await expect(requestStatus(redirectUri)).rejects.toThrow();
  });

  it("exchanges a callback code at most once under duplicate callbacks", async () => {
    const { manager, tokenStore } = makeManager();
    const attempt = await manager.createAuthorizationAttempt();
    let releaseFetch!: (response: Response) => void;
    let markFetchStarted!: () => void;
    const fetchStarted = new Promise<void>((resolve) => {
      markFetchStarted = resolve;
    });
    const fetchResponse = new Promise<Response>((resolve) => {
      releaseFetch = resolve;
    });
    const fetchMock = vi.fn(async () => {
      markFetchStarted();
      return fetchResponse;
    });
    vi.stubGlobal("fetch", fetchMock);

    const firstCallback = requestStatus(callbackUrl(attempt.authorizationUrl));
    await fetchStarted;
    const duplicateCallback = requestStatus(
      callbackUrl(attempt.authorizationUrl, "duplicate-code"),
    );
    releaseFetch(tokenResponse("callback-access-token"));

    await expect(firstCallback).resolves.toBe(200);
    const duplicateResult = await Promise.allSettled([duplicateCallback]);
    if (duplicateResult[0]?.status === "fulfilled") {
      expect(duplicateResult[0].value).toBe(409);
    }
    expect(fetchMock).toHaveBeenCalledOnce();
    await expect(tokenStore.load()).resolves.toMatchObject({
      accessToken: "callback-access-token",
    });
    expect(manager.getAttemptResult(attempt.id).state).toBe("ready");
    manager.closeAttempt(attempt.id);
  });

  it("does not persist callback tokens after the attempt is cancelled", async () => {
    const { manager, tokenStore } = makeManager();
    const attempt = await manager.createAuthorizationAttempt();
    let markFetchStarted!: (signal: AbortSignal | null | undefined) => void;
    const fetchStarted = new Promise<AbortSignal | null | undefined>(
      (resolve) => {
        markFetchStarted = resolve;
      },
    );
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async (_input: URL | RequestInfo, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            markFetchStarted(init?.signal);
            init?.signal?.addEventListener(
              "abort",
              () => reject(new DOMException("Aborted", "AbortError")),
              { once: true },
            );
          }),
      ),
    );

    const callback = requestStatus(callbackUrl(attempt.authorizationUrl));
    const signal = await fetchStarted;
    manager.closeAttempt(attempt.id);

    expect(signal?.aborted).toBe(true);
    await expect(callback).resolves.toBe(409);
    await expect(tokenStore.load()).resolves.toBeUndefined();
    expect(manager.getAttemptResult(attempt.id).state).toBe("expired");
  });

  it("single-flights refresh and keeps revocation final", async () => {
    const { manager, tokenStore } = makeManager();
    await tokenStore.save({
      accessToken: "expired",
      refreshToken: "refresh-token",
      expiresAt: 0,
      tokenType: "Bearer",
    });
    let markFetchStarted!: (signal: AbortSignal | null | undefined) => void;
    const fetchStarted = new Promise<AbortSignal | null | undefined>(
      (resolve) => {
        markFetchStarted = resolve;
      },
    );
    const fetchMock = vi.fn(
      async (_input: URL | RequestInfo, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          markFetchStarted(init?.signal);
          init?.signal?.addEventListener(
            "abort",
            () => reject(new DOMException("Aborted", "AbortError")),
            { once: true },
          );
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const first = manager.getAccessToken();
    const second = manager.getAccessToken();
    const signal = await fetchStarted;
    await manager.revokeLocalAuthorization();

    expect(signal?.aborted).toBe(true);
    await expect(first).resolves.toBeUndefined();
    await expect(second).resolves.toBeUndefined();
    expect(fetchMock).toHaveBeenCalledOnce();
    await expect(tokenStore.load()).resolves.toBeUndefined();
  });
});
