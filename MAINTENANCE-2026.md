# September 2026 maintenance review

This is an experimental **private stdio extension**. MCP 2 support means actual MCP 2026-07-28 discovery and initialize-era compatibility, verified against SDK 2.5.0 (server/client) and 2.1.2 (node). Hosts must implement this extension and obtain a user's separate navigation consent.

## Implemented boundaries

The Gmail reference server uses current Google authorization, token and Gmail endpoints, one authorization slot and one read-only labels tool. Provider requests reject redirects, use a 30-second deadline, check JSON MIME and UTF-8, and cap token responses at 64 KiB and labels at 4 MiB. A labels operation has a 60-second overall deadline and a shared limit of 16 calls. MCP cancellation and shutdown abort work. Cancelling a caller's wait does not abort another caller's shared refresh, which has its own deadline.

Callbacks require GET, the exact ephemeral Host, no Origin header, unique query parameters and the existing constant-time OAuth state check. Responses forbid caching and referrer disclosure. Pending listeners and sockets close on EOF or shutdown. A rejected API token can revoke only the same credential generation, even when a reconnect returns the same access-token value.

The extension transport defaults to 16 active starts, 256 one-use retry handles, a 30-second implementation deadline and ten-minute handle expiry. Limits are configurable within bounded ranges. Implementations receive an AbortSignal and must stop side effects when cancelled. Closing a transport invalidates pending work. The client permits one active consent flow, ignores duplicate input responses while its UI is pending, and prevents late UI completions from resuming a cancelled flow.

Token and URL fields have size and syntax bounds. Stored credentials never appear in protocol results or logs. Labels results have private cache scope and zero TTL.

## Storage and deployment gates

The included command deliberately uses MemoryGoogleTokenStore: authorization disappears on process exit. This is a demonstration server, not a production credential vault. Provider owners can import GoogleOAuthManager and the GoogleTokenStore interface from the published mcp-stdio-oauth/examples/gmail entry point and inject an encrypted OS-backed store. That adapter must serialize durable writes, protect encryption keys and bound its own I/O. No plaintext persistence fallback is added.

CIMD and HTTP OAuth authorization-server behavior do not apply to this stdio extension. Use a server implementing the current HTTP authorization specification for those.

Real Google consent, provider verification status, refresh longevity and mailbox acceptance require an operator-owned project/account. This review made no live account login, provider token exchange or Gmail send. Tests use synthetic credentials and local HTTP fixtures. No readiness guarantee covers future provider or protocol changes through December 2026.

## Verification

Node 22.19+ is supported. CI covers Node 22/24 on Linux and Windows and Node 24 on macOS. The release gate includes format/type checks, unit and SDK integration tests, and a tarball installed into an independent production-only consumer. Every published import and the installed executable are exercised. Raw modern and legacy wire checks cover discovery, annotations, authorization errors, callback lifecycle and EOF cleanup. Production dependency audit is required.

The LF checkout policy makes Prettier verification deterministic on Windows. The repository-specific release command is preserved; no npm release is performed by this remediation.

## Primary references

- [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [MCP TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk)
- [Google installed-app OAuth](https://developers.google.com/identity/protocols/oauth2/native-app)
- [Gmail scopes](https://developers.google.com/workspace/gmail/api/auth/scopes)
- [Gmail labels.list](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.labels/list)

Installed wire verification found and fixed the SDK 2 collision between the private extension error code and legacy URL-elicitation errors. A process-nonce marker carries an ordinary tool result through the SDK, and StdioOAuthServerTransport emits the private JSON-RPC error only for a tracked, negotiated request. The marker is removed from normal unnegotiated responses. Tests exercise both wire eras and forged-marker rejection.

Builds clean only the generated dist and dist-examples directories before compiling, so removed imports cannot leave obsolete modules in the published tarball. The independent installed-artifact gate exercises the result of that clean build.
