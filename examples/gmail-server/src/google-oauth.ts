import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type Server as HttpServer } from "node:http";

import { z } from "zod";
import { abortable, fetchProviderJson } from "./provider-http.js";

import {
  StoredGoogleTokensSchema,
  type GoogleTokenStore,
  type StoredGoogleTokens,
} from "./token-store.js";

const GOOGLE_AUTHORIZATION_ENDPOINT =
  "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
const CALLBACK_PATH = "/oauth2/callback";
const ACCESS_TOKEN_SKEW_MS = 60_000;

const TokenResponseSchema = z.object({
  access_token: z
    .string()
    .min(1)
    .max(16_384)
    .regex(/^[\x21-\x7e]+$/u),
  expires_in: z.number().int().min(1).max(86_400),
  refresh_token: z
    .string()
    .min(1)
    .max(16_384)
    .regex(/^[\x21-\x7e]+$/u)
    .optional(),
  scope: z
    .string()
    .max(16_384)
    .regex(/^[\x20-\x7e]*$/u)
    .optional(),
  token_type: z.literal("Bearer").default("Bearer"),
});

const OAuthErrorSchema = z.object({
  error: z.string().optional(),
  error_description: z.string().optional(),
});

type AttemptState = "pending" | "processing" | "ready" | "failed";
type PublicAttemptState = Exclude<AttemptState, "processing">;

interface AuthorizationAttempt {
  id: string;
  oauthState: string;
  codeVerifier: string;
  redirectUri: string;
  authorizationUrl: string;
  expiresAt: number;
  state: AttemptState;
  message?: string;
  listener: HttpServer;
  timer: NodeJS.Timeout;
  abortController: AbortController;
  generation: number;
}

export interface GoogleOAuthConfig {
  clientId: string;
  clientSecret?: string;
  scopes: string[];
  tokenStore: GoogleTokenStore;
  attemptTtlMs?: number;
  requestTimeoutMs?: number;
}

export interface GoogleAuthorizationAttemptView {
  id: string;
  authorizationUrl: string;
  expiresAt: number;
}

export interface GoogleAuthorizationAttemptResult {
  state: PublicAttemptState | "expired";
  message?: string;
}

interface RefreshOperation {
  generation: number;
  controller: AbortController;
  promise: Promise<string | undefined>;
}

function secretsMatch(actual: string, expected: string): boolean {
  const actualBytes = Buffer.from(actual);
  const expectedBytes = Buffer.from(expected);
  return (
    actualBytes.length === expectedBytes.length &&
    timingSafeEqual(actualBytes, expectedBytes)
  );
}

function htmlPage(title: string, message: string): string {
  return `<!doctype html><meta charset="utf-8"><title>${title}</title><h1>${title}</h1><p>${message}</p>`;
}

export class GoogleOAuthManager {
  private readonly attempts = new Map<string, AuthorizationAttempt>();
  private readonly attemptTtlMs: number;
  private generation = 0;
  private closed = false;
  private pendingStarts = 0;
  private readonly shutdown = new AbortController();
  private readonly listeners = new Set<HttpServer>();
  private pendingStoreOperations = 0;
  private tokenLock: Promise<void> = Promise.resolve();
  private refreshOperation: RefreshOperation | undefined;

  constructor(private readonly config: GoogleOAuthConfig) {
    if (config.scopes.length === 0) {
      throw new TypeError("At least one Google OAuth scope is required.");
    }
    this.attemptTtlMs = config.attemptTtlMs ?? 5 * 60_000;
    if (
      !Number.isSafeInteger(this.attemptTtlMs) ||
      this.attemptTtlMs < 1 ||
      this.attemptTtlMs > 600_000 ||
      (config.requestTimeoutMs !== undefined &&
        (!Number.isSafeInteger(config.requestTimeoutMs) ||
          config.requestTimeoutMs < 1 ||
          config.requestTimeoutMs > 120_000)) ||
      !config.clientId ||
      config.clientId.length > 2048 ||
      /[\r\n]/u.test(config.clientId) ||
      config.scopes.some((scope) => !/^[\x21-\x7e]{1,2048}$/u.test(scope))
    ) {
      throw new TypeError("Invalid Google OAuth configuration.");
    }
  }

  async isReady(): Promise<boolean> {
    const generation = this.generation;
    const tokens = await this.loadTokens();
    return (
      !this.closed &&
      generation === this.generation &&
      tokens !== undefined &&
      (tokens.expiresAt > Date.now() + ACCESS_TOKEN_SKEW_MS ||
        tokens.refreshToken !== undefined)
    );
  }

  async createAuthorizationAttempt(): Promise<GoogleAuthorizationAttemptView> {
    if (this.closed) throw new Error("Google OAuth manager is closed.");
    if (this.pendingStarts >= 16)
      throw new Error("Too many pending OAuth listeners.");
    this.invalidateAuthorizationWork();
    const generation = this.generation;
    const id = randomBytes(24).toString("base64url");
    const oauthState = randomBytes(32).toString("base64url");
    const codeVerifier = randomBytes(32).toString("base64url");
    const codeChallenge = createHash("sha256")
      .update(codeVerifier)
      .digest("base64url");

    const listener = createServer({ maxHeaderSize: 8192 });
    listener.headersTimeout = 10_000;
    listener.requestTimeout = 15_000;
    listener.timeout = 15_000;
    this.listeners.add(listener);
    listener.once("close", () => this.listeners.delete(listener));
    this.pendingStarts += 1;
    try {
      await new Promise<void>((resolve, reject) => {
        listener.once("error", reject);
        listener.listen(0, "127.0.0.1", () => {
          listener.off("error", reject);
          resolve();
        });
      });
    } catch (error) {
      this.listeners.delete(listener);
      throw error;
    } finally {
      this.pendingStarts -= 1;
    }

    const address = listener.address();
    if (!address || typeof address === "string") {
      listener.close();
      throw new Error("Could not allocate a loopback callback port.");
    }
    if (generation !== this.generation) {
      listener.close();
      throw new Error("The authorization attempt was superseded.");
    }

    const redirectUri = `http://127.0.0.1:${address.port}${CALLBACK_PATH}`;
    const authorizationUrl = new URL(GOOGLE_AUTHORIZATION_ENDPOINT);
    authorizationUrl.search = new URLSearchParams({
      client_id: this.config.clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: this.config.scopes.join(" "),
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      state: oauthState,
      access_type: "offline",
      prompt: "consent",
    }).toString();

    const attempt: AuthorizationAttempt = {
      id,
      oauthState,
      codeVerifier,
      redirectUri,
      authorizationUrl: authorizationUrl.href,
      expiresAt: Date.now() + this.attemptTtlMs,
      state: "pending",
      listener,
      timer: setTimeout(() => this.expireAttempt(id), this.attemptTtlMs),
      abortController: new AbortController(),
      generation,
    };
    attempt.timer.unref();
    this.attempts.set(id, attempt);

    listener.on("request", (request, response) => {
      void this.handleCallbackRequest(attempt, request, response).catch(() => {
        response.destroy();
      });
    });

    return {
      id,
      authorizationUrl: attempt.authorizationUrl,
      expiresAt: attempt.expiresAt,
    };
  }

  getAttemptResult(id: string): GoogleAuthorizationAttemptResult {
    const attempt = this.attempts.get(id);
    if (!attempt || attempt.expiresAt <= Date.now()) {
      return { state: "expired" };
    }
    return {
      state: attempt.state === "processing" ? "pending" : attempt.state,
      ...(attempt.message === undefined ? {} : { message: attempt.message }),
    };
  }

  closeAttempt(id: string): void {
    const attempt = this.attempts.get(id);
    if (!attempt) {
      return;
    }
    if (
      attempt.generation === this.generation &&
      (attempt.state === "pending" || attempt.state === "processing")
    ) {
      this.generation += 1;
      this.refreshOperation?.controller.abort();
    }
    this.closeAttemptRecord(attempt);
  }

  async getAccessToken(signal?: AbortSignal): Promise<string | undefined> {
    if (this.closed) return undefined;
    signal?.throwIfAborted();
    const generation = this.generation;
    const stored = await this.loadTokens();
    if (!stored || generation !== this.generation) {
      return undefined;
    }
    if (stored.expiresAt > Date.now() + ACCESS_TOKEN_SKEW_MS) {
      return stored.accessToken;
    }
    if (!stored.refreshToken) {
      await this.deleteTokensIfCurrent(this.generation);
      return undefined;
    }

    if (this.refreshOperation?.generation === generation) {
      return signal
        ? abortable(this.refreshOperation.promise, signal)
        : this.refreshOperation.promise;
    }

    const controller = new AbortController();
    let promise: Promise<string | undefined>;
    promise = this.refreshAccessToken(
      stored,
      generation,
      controller.signal,
    ).finally(() => {
      if (this.refreshOperation?.promise === promise) {
        this.refreshOperation = undefined;
      }
    });
    this.refreshOperation = { generation, controller, promise };
    return signal ? abortable(promise, signal) : promise;
  }

  async getAccessGrant(
    signal?: AbortSignal,
  ): Promise<{ accessToken: string; generation: number } | undefined> {
    const generation = this.generation;
    const accessToken = await this.getAccessToken(signal);
    return accessToken && generation === this.generation && !this.closed
      ? { accessToken, generation }
      : undefined;
  }

  /** Reject a failed request's token only if it is still the active credential. */
  async rejectAccessToken(grant: {
    accessToken: string;
    generation: number;
  }): Promise<void> {
    await this.withTokenLock(async () => {
      const current = await this.config.tokenStore.load();
      if (
        grant.generation !== this.generation ||
        current?.accessToken !== grant.accessToken
      )
        return;
      this.invalidateAuthorizationWork();
      await this.config.tokenStore.delete();
    });
  }

  /** Close all loopback sockets and abort provider work without deleting saved tokens. */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.shutdown.abort();
    this.invalidateAuthorizationWork();
    for (const listener of this.listeners) {
      listener.closeAllConnections();
      if (listener.listening) listener.close();
    }
  }

  async revokeLocalAuthorization(): Promise<void> {
    this.invalidateAuthorizationWork();
    await this.withTokenLock(() => this.config.tokenStore.delete());
  }

  private expireAttempt(id: string): void {
    this.closeAttempt(id);
  }

  private finishAttempt(
    attempt: AuthorizationAttempt,
    state: "ready" | "failed",
    message?: string,
  ): boolean {
    if (!this.isActiveAttempt(attempt)) {
      return false;
    }
    attempt.state = state;
    if (message === undefined) {
      delete attempt.message;
    } else {
      attempt.message = message;
    }
    if (attempt.listener.listening) {
      attempt.listener.close();
    }
    return true;
  }

  private invalidateAuthorizationWork(): void {
    this.generation += 1;
    this.refreshOperation?.controller.abort();
    for (const attempt of [...this.attempts.values()]) {
      this.closeAttemptRecord(attempt);
    }
  }

  private closeAttemptRecord(attempt: AuthorizationAttempt): void {
    clearTimeout(attempt.timer);
    if (this.attempts.get(attempt.id) === attempt) {
      this.attempts.delete(attempt.id);
    }
    attempt.abortController.abort();
    if (attempt.listener.listening) {
      attempt.listener.close();
    }
  }

  private isActiveAttempt(attempt: AuthorizationAttempt): boolean {
    return (
      this.attempts.get(attempt.id) === attempt &&
      attempt.generation === this.generation &&
      attempt.expiresAt > Date.now() &&
      !attempt.abortController.signal.aborted
    );
  }

  private async withTokenLock<T>(operation: () => Promise<T>): Promise<T> {
    if (this.pendingStoreOperations >= 64)
      throw new Error("Too many pending token-store operations.");
    this.pendingStoreOperations += 1;
    const previous = this.tokenLock;
    let release!: () => void;
    this.tokenLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await operation();
    } finally {
      this.pendingStoreOperations -= 1;
      release();
    }
  }

  private loadTokens(): Promise<StoredGoogleTokens | undefined> {
    return this.withTokenLock(async () => {
      const saved = await this.config.tokenStore.load();
      if (!saved) return undefined;
      const parsed = StoredGoogleTokensSchema.safeParse(saved);
      if (!parsed.success)
        throw new Error("Invalid stored Google credentials.");
      return parsed.data;
    });
  }

  private deleteTokensIfCurrent(generation: number): Promise<void> {
    return this.withTokenLock(async () => {
      if (generation === this.generation) {
        await this.config.tokenStore.delete();
      }
    });
  }

  private persistTokensIfCurrent(
    tokens: StoredGoogleTokens,
    generation: number,
    isCurrent: () => boolean = () => generation === this.generation,
  ): Promise<boolean> {
    return this.withTokenLock(async () => {
      if (generation !== this.generation || !isCurrent()) {
        return false;
      }

      const previous = await this.config.tokenStore.load();
      await this.config.tokenStore.save(tokens);
      if (generation === this.generation && isCurrent()) {
        return true;
      }

      if (previous) {
        await this.config.tokenStore.save(previous);
      } else {
        await this.config.tokenStore.delete();
      }
      return false;
    });
  }

  private async handleCallbackRequest(
    attempt: AuthorizationAttempt,
    request: import("node:http").IncomingMessage,
    response: import("node:http").ServerResponse,
  ): Promise<void> {
    response.setHeader("cache-control", "no-store");
    response.setHeader("referrer-policy", "no-referrer");
    response.setHeader("x-content-type-options", "nosniff");
    response.setHeader(
      "content-security-policy",
      "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    );
    const fail = (status: number) => {
      response.writeHead(status);
      response.end("Invalid OAuth callback request.");
    };
    if (request.method !== "GET") {
      fail(405);
      return;
    }
    if (
      request.headers.host !== new URL(attempt.redirectUri).host ||
      request.headers.origin !== undefined
    ) {
      fail(403);
      return;
    }
    const requestTarget = request.url ?? "";
    if (
      !requestTarget.startsWith("/") ||
      requestTarget.startsWith("//") ||
      requestTarget.length > 8192 ||
      /[\\\r\n]/u.test(requestTarget)
    ) {
      fail(400);
      return;
    }
    let requestUrl: URL;
    try {
      requestUrl = new URL(requestTarget, attempt.redirectUri);
    } catch {
      fail(400);
      return;
    }
    if (
      [...requestUrl.searchParams.keys()].some(
        (key) => requestUrl.searchParams.getAll(key).length !== 1,
      )
    ) {
      fail(400);
      return;
    }
    if (requestUrl.pathname !== CALLBACK_PATH) {
      response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
      response.end("Not found.");
      return;
    }

    if (!this.isActiveAttempt(attempt) || attempt.state !== "pending") {
      response.writeHead(409, { "content-type": "text/html; charset=utf-8" });
      response.end(
        htmlPage(
          "Authorization not completed",
          "This authorization callback is no longer active.",
        ),
      );
      return;
    }

    const returnedState = requestUrl.searchParams.get("state") ?? "";
    if (!secretsMatch(returnedState, attempt.oauthState)) {
      response.writeHead(400, { "content-type": "text/html; charset=utf-8" });
      response.end(htmlPage("Authorization failed", "Invalid OAuth state."));
      return;
    }

    const providerError = requestUrl.searchParams.get("error");
    if (providerError) {
      this.finishAttempt(
        attempt,
        "failed",
        providerError === "access_denied"
          ? "Google authorization was declined."
          : "Google authorization failed.",
      );
      response.writeHead(400, { "content-type": "text/html; charset=utf-8" });
      response.end(
        htmlPage("Authorization not completed", "You can close this tab."),
      );
      return;
    }

    const code = requestUrl.searchParams.get("code");
    if (!code) {
      response.writeHead(400, { "content-type": "text/html; charset=utf-8" });
      response.end(
        htmlPage("Authorization failed", "The callback had no code."),
      );
      return;
    }

    attempt.state = "processing";
    if (attempt.listener.listening) {
      attempt.listener.close();
    }

    try {
      const tokens = await this.exchangeAuthorizationCode(attempt, code);
      const persisted = await this.persistTokensIfCurrent(
        tokens,
        attempt.generation,
        () => this.isActiveAttempt(attempt) && attempt.state === "processing",
      );
      if (!persisted || !this.finishAttempt(attempt, "ready")) {
        response.writeHead(409, {
          "content-type": "text/html; charset=utf-8",
        });
        response.end(
          htmlPage(
            "Authorization not completed",
            "This authorization attempt was cancelled or expired.",
          ),
        );
        return;
      }
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end(
        htmlPage(
          "Gmail authorized",
          "You can close this tab and return to your MCP client.",
        ),
      );
    } catch {
      const cancelled = !this.isActiveAttempt(attempt);
      if (!cancelled) {
        this.finishAttempt(
          attempt,
          "failed",
          "Google did not complete the token exchange.",
        );
      }
      response.writeHead(cancelled ? 409 : 500, {
        "content-type": "text/html; charset=utf-8",
      });
      response.end(
        htmlPage(
          cancelled ? "Authorization not completed" : "Authorization failed",
          cancelled
            ? "This authorization attempt was cancelled or expired."
            : "The token exchange did not complete.",
        ),
      );
    }
  }

  private async exchangeAuthorizationCode(
    attempt: AuthorizationAttempt,
    code: string,
  ): Promise<StoredGoogleTokens> {
    const body = new URLSearchParams({
      client_id: this.config.clientId,
      code,
      code_verifier: attempt.codeVerifier,
      grant_type: "authorization_code",
      redirect_uri: attempt.redirectUri,
    });
    if (this.config.clientSecret) {
      body.set("client_secret", this.config.clientSecret);
    }

    const { response, payload } = await fetchProviderJson(
      GOOGLE_TOKEN_ENDPOINT,
      {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body,
      },
      {
        signal: AbortSignal.any([
          attempt.abortController.signal,
          this.shutdown.signal,
        ]),
        ...(this.config.requestTimeoutMs === undefined
          ? {}
          : { timeoutMs: this.config.requestTimeoutMs }),
      },
    );
    if (!response.ok) {
      throw new Error("Google token exchange failed.");
    }
    const tokens = TokenResponseSchema.parse(payload);
    return {
      accessToken: tokens.access_token,
      ...(tokens.refresh_token === undefined
        ? {}
        : { refreshToken: tokens.refresh_token }),
      expiresAt: Date.now() + tokens.expires_in * 1000,
      ...(tokens.scope === undefined ? {} : { scope: tokens.scope }),
      tokenType: tokens.token_type,
    };
  }

  private async refreshAccessToken(
    stored: StoredGoogleTokens,
    generation: number,
    signal: AbortSignal,
  ): Promise<string | undefined> {
    const refreshToken = stored.refreshToken;
    if (!refreshToken) {
      await this.deleteTokensIfCurrent(generation);
      return undefined;
    }
    const body = new URLSearchParams({
      client_id: this.config.clientId,
      refresh_token: refreshToken,
      grant_type: "refresh_token",
    });
    if (this.config.clientSecret) {
      body.set("client_secret", this.config.clientSecret);
    }

    let response: Response;
    let payload: unknown;
    try {
      ({ response, payload } = await fetchProviderJson(
        GOOGLE_TOKEN_ENDPOINT,
        {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body,
        },
        {
          signal: AbortSignal.any([signal, this.shutdown.signal]),
          ...(this.config.requestTimeoutMs === undefined
            ? {}
            : { timeoutMs: this.config.requestTimeoutMs }),
        },
      ));
    } catch (error) {
      if (signal.aborted || generation !== this.generation) {
        return undefined;
      }
      throw error;
    }

    if (signal.aborted || generation !== this.generation) {
      return undefined;
    }
    if (!response.ok) {
      const error = OAuthErrorSchema.safeParse(payload);
      if (error.success && error.data.error === "invalid_grant") {
        await this.deleteTokensIfCurrent(generation);
        return undefined;
      }
      throw new Error("Google access-token refresh failed.");
    }

    const refreshed = TokenResponseSchema.parse(payload);
    const persisted = await this.persistTokensIfCurrent(
      {
        accessToken: refreshed.access_token,
        refreshToken: refreshed.refresh_token ?? refreshToken,
        expiresAt: Date.now() + refreshed.expires_in * 1000,
        ...(refreshed.scope === undefined && stored.scope === undefined
          ? {}
          : { scope: refreshed.scope ?? stored.scope }),
        tokenType: refreshed.token_type,
      },
      generation,
      () => !signal.aborted,
    );
    return persisted ? refreshed.access_token : undefined;
  }
}
