import { describe, expect, it } from "vitest";

import {
  UnsafeElicitationUrlError,
  validateElicitationUrl,
} from "../../src/client/url-policy.js";

describe("URL elicitation policy", () => {
  it.each([
    "https://accounts.google.com/o/oauth2/v2/auth?client_id=test",
    "http://localhost:43123/callback",
    "http://127.0.0.1:43123/callback",
    "http://[::1]:43123/callback",
  ])("accepts %s", (url) => {
    expect(validateElicitationUrl(url).href).toBe(new URL(url).href);
  });

  it.each([
    "http://example.com/oauth",
    "ftp://example.com/oauth",
    "file:///tmp/oauth",
    "not a URL",
    "https://user:password@example.com/oauth",
  ])("rejects %s", (url) => {
    expect(() => validateElicitationUrl(url)).toThrow(
      UnsafeElicitationUrlError,
    );
  });

  it("does not confuse loopback-looking suffixes with loopback hosts", () => {
    expect(() =>
      validateElicitationUrl("http://localhost.example.com/oauth"),
    ).toThrow();
    expect(() =>
      validateElicitationUrl("http://127.0.0.1.example.com/oauth"),
    ).toThrow();
  });

  it("flags punycode for hosts to display a warning", () => {
    expect(
      validateElicitationUrl("https://xn--bcher-kva.example/oauth").hasPunycode,
    ).toBe(true);
  });
});
