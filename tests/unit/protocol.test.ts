import { describe, expect, it } from "vitest";

import {
  createStdioOAuthClientCapabilities,
  createStdioOAuthProtocolError,
  createStdioOAuthServerCapabilities,
  parseStdioOAuthRevocation,
  STDIO_OAUTH_ERROR_CODE,
  STDIO_OAUTH_EXTENSION_ID,
  StdioOAuthAuthorizationSchema,
  StdioOAuthInputRequiredResultSchema,
  StdioOAuthStatusResultSchema,
  supportsStdioOAuth,
  supportsStdioOAuthClientCapabilities,
} from "../../src/protocol/index.js";

describe("protocol schemas", () => {
  it("defaults blocksUnattendedUse to true and preserves unknown fields", () => {
    const parsed = StdioOAuthAuthorizationSchema.parse({
      id: "google-workspace",
      label: "Google Workspace",
      state: "authorization_required",
      futureField: { enabled: true },
    });

    expect(parsed.blocksUnattendedUse).toBe(true);
    expect(parsed.futureField).toEqual({ enabled: true });
  });

  it("accepts an empty authorization list", () => {
    expect(StdioOAuthStatusResultSchema.parse({ authorizations: [] })).toEqual({
      authorizations: [],
    });
  });

  it("rejects empty and duplicate authorization IDs", () => {
    expect(() =>
      StdioOAuthStatusResultSchema.parse({
        authorizations: [{ id: "", label: "Empty", state: "ready" }],
      }),
    ).toThrow();

    expect(() =>
      StdioOAuthStatusResultSchema.parse({
        authorizations: [
          { id: "same", label: "One", state: "ready" },
          { id: "same", label: "Two", state: "authorization_required" },
        ],
      }),
    ).toThrow(/Duplicate authorization id/);
  });

  it("preserves opaque IDs and does not normalize unknown states into ready", () => {
    const parsed = StdioOAuthStatusResultSchema.parse({
      authorizations: [
        {
          id: " account ",
          label: "Account",
          state: " ready ",
        },
      ],
    });

    expect(parsed.authorizations[0]?.id).toBe(" account ");
    expect(parsed.authorizations[0]?.state).toBe(" ready ");
    expect(parsed.authorizations[0]?.state).not.toBe("ready");

    const whitespace = StdioOAuthAuthorizationSchema.parse({
      id: "   ",
      label: "",
      provider: "",
      state: "",
    });
    expect(whitespace).toMatchObject({
      id: "   ",
      label: "",
      provider: "",
      state: "",
    });
  });

  it("requires exactly one URL input request and a non-empty opaque request state", () => {
    const inputRequest = {
      method: "elicitation/create" as const,
      params: {
        mode: "url" as const,
        url: "https://provider.example/authorize",
        message: "Authorize.",
      },
    };
    const parsed = StdioOAuthInputRequiredResultSchema.parse({
      resultType: "input_required",
      inputRequests: { authorization: inputRequest },
      requestState: " opaque state ",
    });

    expect(parsed.requestState).toBe(" opaque state ");
    expect(() =>
      StdioOAuthInputRequiredResultSchema.parse({
        resultType: "input_required",
        inputRequests: {},
        requestState: "opaque",
      }),
    ).toThrow(/exactly one URL input request/);
    expect(() =>
      StdioOAuthInputRequiredResultSchema.parse({
        resultType: "input_required",
        inputRequests: {
          authorization: inputRequest,
          second: inputRequest,
        },
        requestState: "opaque",
      }),
    ).toThrow(/exactly one URL input request/);
    expect(() =>
      StdioOAuthInputRequiredResultSchema.parse({
        resultType: "input_required",
        inputRequests: { authorization: inputRequest },
      }),
    ).toThrow();
    expect(() =>
      StdioOAuthInputRequiredResultSchema.parse({
        resultType: "input_required",
        inputRequests: { authorization: inputRequest },
        requestState: "",
      }),
    ).toThrow();
    expect(
      StdioOAuthInputRequiredResultSchema.parse({
        resultType: "input_required",
        inputRequests: { authorization: inputRequest },
        requestState: "   ",
      }).requestState,
    ).toBe("   ");
  });
});

describe("capability negotiation", () => {
  it("advertises the extension on both sides and URL elicitation on the client", () => {
    const client = createStdioOAuthClientCapabilities();
    const server = createStdioOAuthServerCapabilities();

    expect(supportsStdioOAuth(client)).toBe(true);
    expect(supportsStdioOAuth(server)).toBe(true);
    expect(supportsStdioOAuthClientCapabilities(client)).toBe(true);
    expect(supportsStdioOAuthClientCapabilities(server)).toBe(false);
    expect(client.elicitation).toEqual({ url: {} });
  });

  it("requires the exact extension version and URL support", () => {
    expect(
      supportsStdioOAuth({
        extensions: {
          [STDIO_OAUTH_EXTENSION_ID]: {
            version: "0.2",
            urlElicitation: true,
          },
        },
      }),
    ).toBe(false);
    expect(
      supportsStdioOAuthClientCapabilities({
        extensions: createStdioOAuthServerCapabilities().extensions,
      }),
    ).toBe(false);
    expect(
      supportsStdioOAuthClientCapabilities({
        elicitation: { url: {} },
        extensions: {
          [STDIO_OAUTH_EXTENSION_ID]: {
            version: "0.2",
            urlElicitation: true,
          },
        },
      }),
    ).toBe(false);
  });
});

describe("structured authorization errors", () => {
  it("parses namespaced revocation data independent of numeric code", () => {
    const error = createStdioOAuthProtocolError(
      STDIO_OAUTH_ERROR_CODE,
      "Google Workspace authorization expired",
      {
        authorizationId: "google-workspace",
        state: "authorization_required",
        message: "Sign in again.",
      },
    );

    expect(parseStdioOAuthRevocation(error)).toEqual({
      authorizationId: "google-workspace",
      state: "authorization_required",
      message: "Sign in again.",
    });
    expect(parseStdioOAuthRevocation({ error })).toEqual(
      parseStdioOAuthRevocation(error),
    );
  });

  it("ignores unrelated and malformed errors", () => {
    expect(parseStdioOAuthRevocation(new Error("nope"))).toBeUndefined();
    expect(
      parseStdioOAuthRevocation({ data: { [STDIO_OAUTH_EXTENSION_ID]: {} } }),
    ).toBeUndefined();
  });
});
