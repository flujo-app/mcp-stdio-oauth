export interface StoredGoogleTokens {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
  scope?: string;
  tokenType: string;
}

/**
 * Production servers should implement this with encrypted, OS-backed storage.
 * Tokens must never be returned through MCP resources, tools, logs, or errors.
 */
export interface GoogleTokenStore {
  load(): Promise<StoredGoogleTokens | undefined>;
  save(tokens: StoredGoogleTokens): Promise<void>;
  delete(): Promise<void>;
}

/** Demonstration-only store. All authorization is lost when the process exits. */
export class MemoryGoogleTokenStore implements GoogleTokenStore {
  private tokens: StoredGoogleTokens | undefined;

  async load(): Promise<StoredGoogleTokens | undefined> {
    return this.tokens === undefined ? undefined : { ...this.tokens };
  }

  async save(tokens: StoredGoogleTokens): Promise<void> {
    this.tokens = { ...tokens };
  }

  async delete(): Promise<void> {
    this.tokens = undefined;
  }
}
