import { z } from "zod";

export interface StoredGoogleTokens {
  accessToken: string;
  refreshToken?: string | undefined;
  expiresAt: number;
  scope?: string | undefined;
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
    const parsed = StoredGoogleTokensSchema.safeParse(tokens);
    if (!parsed.success) throw new Error("Invalid stored Google credentials.");
    this.tokens = parsed.data;
  }

  async delete(): Promise<void> {
    this.tokens = undefined;
  }
}

export const StoredGoogleTokensSchema = z.object({
  accessToken: z
    .string()
    .min(1)
    .max(16_384)
    .regex(/^[\x21-\x7e]+$/u),
  refreshToken: z
    .string()
    .min(1)
    .max(16_384)
    .regex(/^[\x21-\x7e]+$/u)
    .optional(),
  expiresAt: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  scope: z
    .string()
    .max(16_384)
    .regex(/^[\x20-\x7e]*$/u)
    .optional(),
  tokenType: z.literal("Bearer"),
});
