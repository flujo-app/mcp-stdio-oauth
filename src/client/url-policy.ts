import { UrlElicitationRequestSchema } from "../protocol/schemas.js";
import type { UrlElicitationRequest } from "../protocol/types.js";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export interface ValidatedElicitationUrl {
  readonly url: URL;
  readonly href: string;
  readonly origin: string;
  readonly hostname: string;
  readonly isLoopback: boolean;
  readonly hasPunycode: boolean;
}

export class UnsafeElicitationUrlError extends Error {
  readonly code = "UNSAFE_ELICITATION_URL";

  constructor(message: string) {
    super(message);
    this.name = "UnsafeElicitationUrlError";
  }
}

export function validateElicitationUrl(value: string): ValidatedElicitationUrl {
  if (value.length > 8192 || /[\u0000-\u0020\u007f\\]/u.test(value)) {
    throw new UnsafeElicitationUrlError(
      "The elicitation URL contains unsafe characters or exceeds its limit.",
    );
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new UnsafeElicitationUrlError("The elicitation URL is malformed.");
  }

  if (url.username || url.password) {
    throw new UnsafeElicitationUrlError(
      "The elicitation URL must not contain embedded credentials.",
    );
  }

  const hostname = url.hostname.toLowerCase();
  const isLoopback = LOOPBACK_HOSTS.has(hostname);
  const isHttps = url.protocol === "https:";
  const isAllowedHttp = url.protocol === "http:" && isLoopback;

  if (!isHttps && !isAllowedHttp) {
    throw new UnsafeElicitationUrlError(
      "The elicitation URL must use HTTPS, except for HTTP loopback URLs.",
    );
  }

  return Object.freeze({
    url,
    href: url.href,
    origin: url.origin,
    hostname,
    isLoopback,
    hasPunycode: hostname.split(".").some((label) => label.startsWith("xn--")),
  });
}

export interface ValidatedUrlElicitationRequest extends UrlElicitationRequest {
  readonly target: ValidatedElicitationUrl;
}

export function validateUrlElicitationRequest(
  value: unknown,
): ValidatedUrlElicitationRequest {
  const request = UrlElicitationRequestSchema.parse(value);
  return Object.freeze({
    ...request,
    target: validateElicitationUrl(request.url),
  });
}
