export const STDIO_OAUTH_EXTENSION_ID = "co.com.flujo/mcp-stdio-oauth" as const;
export const STDIO_OAUTH_EXTENSION_VERSION = "0.1" as const;

export const STDIO_OAUTH_STATUS_METHOD =
  `${STDIO_OAUTH_EXTENSION_ID}/status` as const;
export const STDIO_OAUTH_START_METHOD =
  `${STDIO_OAUTH_EXTENSION_ID}/start` as const;

export const STDIO_OAUTH_ERROR_CODE = -32042 as const;
export const STDIO_OAUTH_INPUT_REQUEST_KEY = "authorization" as const;

export const STDIO_OAUTH_EXTENSION_CAPABILITY = Object.freeze({
  version: STDIO_OAUTH_EXTENSION_VERSION,
  urlElicitation: true,
});
