# Gmail reference server

This local stdio MCP server demonstrates the complete extension flow against Google OAuth. It discovers Gmail readiness before tool use, opens a loopback callback on a random `127.0.0.1` port, uses PKCE (`S256`) and OAuth state, keeps tokens inside the server, and exposes one harmless verification tool: `gmail_list_labels`.

The default scope is `https://www.googleapis.com/auth/gmail.labels`. Google currently classifies it as non-sensitive. It permits label editing as well as listing, but is the narrowest practical non-restricted scope for this example; the tool itself only performs `users.labels.list`.

## Google Cloud setup

1. Create or choose a Google Cloud project.
2. Enable the Gmail API.
3. Configure the OAuth consent screen.
4. Create an OAuth client with application type **Desktop app**.
5. Copy the client ID. A client secret may also be supplied when Google provides one for the desktop client.

Google desktop apps permit loopback redirects with a dynamically assigned port. Do not create a web-app OAuth client for this example.

## Run

PowerShell:

```powershell
$env:GOOGLE_CLIENT_ID = 'your-client-id.apps.googleusercontent.com'
$env:GOOGLE_CLIENT_SECRET = 'optional-desktop-client-secret'
npm run example:gmail
```

`GOOGLE_SCOPES` optionally accepts a space- or comma-separated scope list. Changing scopes can trigger a different Google verification requirement, so review Google's current scope classifications before doing so.

This example deliberately uses an in-memory token store: authorization disappears when the server exits. Replace `MemoryGoogleTokenStore` with an encrypted OS-backed implementation for production. Never put access tokens, refresh tokens, authorization codes, the client secret, or PKCE verifier into MCP messages or logs.

Because the executable exposes one Gmail authorization slot, starting a new attempt supersedes the previous attempt. Callback exchange is single-use, cancellation and timeout abort in-flight network work, refreshes are single-flighted, and generation checks keep stale exchanges or refreshes from overwriting newer credentials or restoring revoked credentials.

The authorization URL is delivered only through URL elicitation. The host must show the target and obtain separate consent before opening it; the server never launches a browser itself.

## Provider-owned integration

The published import mcp-stdio-oauth/examples/gmail exports GoogleOAuthManager, GmailLabelsService, MemoryGoogleTokenStore and the GoogleTokenStore/StoredGoogleTokens types without starting a process or browser. Supply a bounded, encrypted OS-backed store through GoogleOAuthManager({ clientId, scopes, tokenStore }) for a production host. The included command remains memory-only. Call both service and manager close() during host shutdown.

Provider fetches, response sizes and active calls are bounded. Callbacks enforce method, Host, Origin and unique parameters; EOF closes pending listeners. Current limits and the live Google deployment gate are documented in [the maintenance review](../../MAINTENANCE-2026.md).
