# `mcp-stdio-oauth` standalone repository plan

## 1. Objective

Create a standalone, reusable TypeScript package that lets MCP clients automatically discover whether a local stdio MCP server needs third-party OAuth, query its authorization readiness without invoking an ordinary tool, and initiate authorization through standard MCP URL elicitation after explicit user action.

The package name is `mcp-stdio-oauth`. The initial experimental MCP extension identifier is `co.com.flujo/mcp-stdio-oauth`.

The initial consumer is FLUJO. A Gmail MCP server will be the reference server implementation.

## 2. Problem being solved

MCP URL elicitation already supports third-party OAuth: the MCP server acts as the OAuth client, the user completes authorization outside the MCP client, and the server owns the resulting tokens. What MCP does not currently standardize is proactive OAuth readiness discovery for a local stdio server.

Without this extension, a client must either:

- know and invoke a server-specific setup tool;
- wait for an ordinary tool call to fail or elicit during foreground execution; or
- require the user to run a separate authentication command.

Those approaches do not safely support generic clients or background flows. This extension adds a small control plane around standard URL elicitation.

## 3. Scope

### In scope

- Experimental extension capability negotiation.
- A read-only status operation.
- A user-initiated start operation.
- Standard URL-mode elicitation for the OAuth browser handoff.
- Client and server helpers for supported MCP protocol eras.
- Runtime schemas and exported TypeScript types.
- A conformance test kit.
- A minimal Gmail reference example.
- FLUJO migration from its internal `external-authorization` implementation.

### Out of scope

- Authenticating an MCP client to an MCP server.
- Adding authentication to the stdio transport itself.
- Acting as a stdio-to-remote MCP OAuth proxy.
- Implementing Google, Microsoft, GitHub, or other provider SDKs.
- Owning OAuth client secrets, access tokens, refresh tokens, or token persistence.
- Opening a browser without explicit client-side user consent.
- Defining FLUJO UI, scheduling, or background-run policy in the library.
- Discovering OAuth support in servers that do not implement this extension.

## 4. Terminology

- **MCP transport authorization:** authorization between an MCP client and an MCP server. This library does not implement it.
- **Third-party OAuth:** authorization between the local MCP server and a downstream provider such as Google.
- **Authorization entry:** one independently reportable downstream OAuth connection, identified by an opaque server-defined ID.
- **Ready:** the only universally non-blocking authorization state.
- **Start:** an explicitly user-approved extension request that may return a standard URL elicitation.

## 5. Protocol contract

### 5.1 Identity and versioning

```text
NPM package:       mcp-stdio-oauth
Extension ID:      co.com.flujo/mcp-stdio-oauth
Extension version: 0.1
Status method:     co.com.flujo/mcp-stdio-oauth/status
Start method:      co.com.flujo/mcp-stdio-oauth/start
```

The extension ID is a wire-level API. Its version is independent of the npm package version. Breaking schema or method changes require a new negotiated extension version.

The README must prominently distinguish third-party OAuth from MCP transport authorization.

### 5.2 Capability advertisement

Client and server advertise the extension only when they implement the corresponding side of the contract:

```json
{
  "extensions": {
    "co.com.flujo/mcp-stdio-oauth": {
      "version": "0.1",
      "urlElicitation": true
    }
  }
}
```

The client must also advertise URL elicitation support using the mechanism required by the negotiated MCP protocol revision.

- For initialize-era protocols, negotiate through the initialize capability exchange.
- For MCP `2026-07-28`, use `server/discover` and the per-request client capability metadata defined by that revision.

No behavior may be inferred from server name, package name, tool names, or environment variables.

### 5.3 Status operation

Request:

```json
{
  "method": "co.com.flujo/mcp-stdio-oauth/status",
  "params": {}
}
```

Result:

```json
{
  "authorizations": [
    {
      "id": "google-workspace",
      "provider": "google",
      "label": "Google Workspace",
      "state": "authorization_required",
      "blocksUnattendedUse": true,
      "message": "Sign in before Gmail tools can run."
    }
  ]
}
```

Rules:

- `id` is an opaque, stable, non-empty identifier selected by the server.
- `label` is user-facing.
- `provider` is an optional display hint and must not drive security behavior.
- `state` is extensible. `ready` is the only state every client must treat as non-blocking.
- `blocksUnattendedUse` defaults to `true` when omitted.
- `message` is optional, user-facing context.
- Unknown properties must be preserved or ignored for forward compatibility.
- The operation must be read-only and must never open a listener, launch a browser, start OAuth, or return an elicitation.
- Clients may call it after discovery, before a tool call, and during background preflight.

### 5.4 Start operation

Request:

```json
{
  "method": "co.com.flujo/mcp-stdio-oauth/start",
  "params": {
    "authorizationId": "google-workspace"
  }
}
```

Rules:

- A client must call `start` only in response to an explicit user action.
- The ID must come from the latest successful status result.
- The server must reject an unknown ID.
- If already ready, the server returns a successful ready result without elicitation.
- If user interaction is required, the server returns a standard URL-mode elicitation.
- The public `0.1` contract does not invent a parallel `authorizationUrl` result. URL delivery uses MCP elicitation only.
- The server may start a loopback callback listener as part of this operation.

Example terminal result:

```json
{
  "authorizationId": "google-workspace",
  "state": "ready"
}
```

For MCP `2026-07-28`, the server returns an `InputRequiredResult` containing the URL elicitation, and the client retries the same start request with the response and echoed request state. For older supported revisions, the adapter uses the corresponding `elicitation/create` request flow.

Accepting a URL elicitation means the user consented to navigation; it does not prove OAuth completion. The retried start request and/or a subsequent forced status request determines readiness.

### 5.5 Revocation and tool-call failures

Tool handlers remain responsible for checking credentials. Preflight status is an orchestration aid, not an authorization boundary.

When a provider token is expired or revoked during a tool call, a server should return a structured MCP error containing the extension namespace:

```json
{
  "code": -32042,
  "message": "Google Workspace authorization expired",
  "data": {
    "co.com.flujo/mcp-stdio-oauth": {
      "authorizationId": "google-workspace",
      "state": "authorization_required",
      "message": "Sign in to Google Workspace again."
    }
  }
}
```

The numeric error code is not authoritative; clients detect the namespaced data member, invalidate cached readiness, and re-run status.

## 6. Security requirements

### Client requirements

- Never call `start` automatically or from an unattended worker.
- Never prefetch the elicitation URL or its metadata.
- Display the full URL and highlight its origin before navigation.
- Require a separate explicit consent action before returning `accept` and opening the browser.
- Allow decline and cancel.
- Accept HTTPS URLs. Permit HTTP only for loopback hosts used by local callback flows.
- Reject malformed URLs, embedded credentials, and unsupported schemes.
- Cancel unsolicited URL elicitations that are not tied to an active user-started extension request.
- Do not expose elicitation URLs to an LLM or treat them as tool content.

### Server requirements

- Use Authorization Code flow with PKCE where supported or required.
- Generate and validate cryptographically strong OAuth `state` values.
- Bind callback state to the exact pending authorization attempt.
- Use a loopback redirect listener safely: loopback-only binding, narrow lifetime, random state, and immediate shutdown after completion or timeout.
- Never send provider tokens, authorization codes, client secrets, or refresh tokens through MCP.
- Store provider tokens using platform-appropriate secure storage.
- Request the least provider scopes needed.
- Handle callback timeout, denial, provider error, revocation, and refresh failure.
- Ensure concurrent attempts and multiple configured accounts cannot cross-bind.

## 7. Repository structure

```text
mcp-stdio-oauth/
├─ .github/
│  └─ workflows/
│     ├─ ci.yml
│     └─ publish.yml
├─ examples/
│  ├─ mock-provider-server/
│  └─ gmail-server/
├─ src/
│  ├─ protocol/
│  │  ├─ constants.ts
│  │  ├─ schemas.ts
│  │  └─ types.ts
│  ├─ client/
│  │  ├─ discovery.ts
│  │  ├─ status.ts
│  │  ├─ start.ts
│  │  └─ url-policy.ts
│  ├─ server/
│  │  ├─ register.ts
│  │  └─ adapter.ts
│  └─ index.ts
├─ tests/
│  ├─ conformance/
│  ├─ integration/
│  └─ unit/
├─ CHANGELOG.md
├─ LICENSE
├─ README.md
├─ SECURITY.md
├─ SPEC.md
├─ package.json
└─ tsconfig.json
```

Use Node.js 22 or newer, TypeScript, Zod runtime validation, ESM output, npm, and an MIT license. Keep the protocol constants/types entry point independent of a particular MCP SDK where practical.

Recommended exports:

```json
{
  "exports": {
    ".": "./dist/index.js",
    "./protocol": "./dist/protocol/index.js",
    "./client": "./dist/client/index.js",
    "./server": "./dist/server/index.js"
  }
}
```

## 8. Public TypeScript API

The first release should expose a small API rather than leaking raw FLUJO implementation details.

```ts
import {
  STDIO_OAUTH_EXTENSION_ID,
  STDIO_OAUTH_EXTENSION_VERSION,
  StdioOAuthStatusResultSchema,
  type StdioOAuthAuthorization,
  type StdioOAuthStatusResult,
} from "mcp-stdio-oauth/protocol";
```

Client helper target:

```ts
const oauth = createStdioOAuthClient({
  mcpClient,
  onUrlElicitation: async (request) => host.requestUrlConsent(request),
});

if (oauth.isSupported()) {
  const status = await oauth.getStatus();
  await oauth.start(authorizationId);
}
```

Server helper target:

```ts
registerStdioOAuthExtension(mcpServer, {
  async getStatus(context) {
    return { authorizations: [...] };
  },
  async start({ authorizationId, inputResponses, requestState }, context) {
    // Return ready or the library's URL-elicitation helper.
  },
});
```

The client helper must not open a browser itself. It delegates presentation and navigation to a host callback so clients can enforce their own trusted UI and consent policy.

## 9. Conformance tests

Create reusable tests that can run against any client or server adapter.

### Discovery and status

- Both sides advertise the same supported version.
- No status request occurs when the server does not advertise the extension.
- Status is read-only and contains no elicitation.
- Empty authorization lists are valid.
- Invalid and duplicate IDs are rejected.
- Unknown fields do not break compatible clients.
- Only `ready` is universally non-blocking.

### Start and elicitation

- Start requires an ID returned by status.
- Unknown IDs return invalid params.
- Already-ready authorization completes without elicitation.
- Required authorization returns URL-mode elicitation.
- Decline and cancel terminate cleanly.
- Accept followed by incomplete OAuth remains non-ready.
- Successful callback and retry/status produce ready.
- Concurrent authorization attempts remain isolated.
- An unsolicited URL elicitation is rejected by the client adapter.

### Security

- Reject non-HTTPS non-loopback URLs.
- Accept HTTP only for `localhost`, `127.0.0.1`, and `::1`.
- Reject credentials embedded in URLs.
- Confirm the URL is not fetched before consent.
- Confirm tokens and authorization codes never appear in protocol messages or logs.
- Confirm timeout closes callback listeners and pending state.

### Protocol compatibility

- Initialize-era capability negotiation and `elicitation/create` path.
- MCP `2026-07-28` discovery, per-request capabilities, `InputRequiredResult`, retry, and request-state path.
- A shared server implementation behaves equivalently through both adapters.

## 10. Gmail reference server

Build the Gmail example only after the mock provider passes conformance tests.

The Gmail example should:

- run as a local stdio MCP server;
- advertise `co.com.flujo/mcp-stdio-oauth`;
- report a Google authorization entry from status;
- start Google Authorization Code + PKCE from the fixed extension start method;
- use a loopback redirect URI;
- keep Google tokens entirely inside the server;
- demonstrate secure persistence through a pluggable token-store interface;
- use minimal Gmail scopes and document how they can be changed;
- expose one harmless verification tool after authorization, such as listing mailbox labels;
- support revocation/expiry testing.

Do not bake a production Google OAuth client secret into the library repository. Document developer credentials and provide environment-variable configuration for the example.

## 11. FLUJO extraction and migration

Current FLUJO code uses `co.com.flujo/external-authorization` and lives primarily in:

- `src/backend/services/mcp/externalAuthorization.ts`
- `src/backend/services/mcp/elicitation.ts`
- `src/backend/services/mcp/connection.ts`
- `src/backend/services/mcp/tools.ts`
- `src/app/api/mcp/servers/[name]/external-authorization/`
- `src/frontend/components/mcp/MCPServerManager/ServerCard.tsx`
- `src/frontend/hooks/useServerStatus.ts`
- `src/shared/types/mcp/mcp.ts`
- `docs/features/mcp/external-authorization.md`
- `__tests__/mcp/externalAuthorization*.test.ts`

### Extraction boundary

Move to `mcp-stdio-oauth`:

- Extension ID, version, and method constants.
- Status/start schemas and types.
- Capability detection.
- Generic extension request wrappers.
- URL validation rules that are normative to the extension.
- Cross-version elicitation adapters.
- Structured revocation error parsing.

Keep in FLUJO:

- Server-name keyed caches.
- Pending UI session storage and expiration.
- REST routes used by the FLUJO frontend.
- Banner, dialog, origin display, and browser opening.
- Scheduled/background-flow blocking policy.
- FLUJO-specific logging and error messages.
- Refresh/polling behavior in the server manager.

### Migration sequence

1. Scaffold the standalone repository and implement `SPEC.md`, schemas, and constants.
2. Port FLUJO's existing protocol unit tests into package conformance tests.
3. Implement the client adapter and mock server integration tests.
4. Implement both initialize-era and `2026-07-28` elicitation adapters.
5. Publish `mcp-stdio-oauth@0.1.0` or temporarily consume it from a pinned Git commit during development.
6. Add the package to FLUJO.
7. Replace FLUJO's internal constants, schemas, capability checks, URL policy, and revocation parser with package imports.
8. Rename the negotiated extension from `co.com.flujo/external-authorization` to `co.com.flujo/mcp-stdio-oauth`.
9. Rename internal and UI-facing code where helpful, while keeping user-facing copy provider-specific, such as **Authenticate with Gmail**.
10. Keep temporary client support for the old extension ID only if existing external test servers already use it; otherwise remove it before release.
11. Keep FLUJO's raw `authorizationUrl`/`url` start-result fallback behind an explicitly deprecated compatibility path for one release, but require standard URL elicitation for the public package conformance suite.
12. Update FLUJO documentation and tests.
13. Run FLUJO type checking, MCP tests, focused authorization tests, and a production build.
14. Validate the Gmail reference server end to end in foreground and scheduled-flow scenarios.

## 12. Delivery phases

### Phase A: Contract freeze

- Finalize terminology: `authorization`, `authorizationId`, `authorizations`.
- Finalize version `0.1` schemas.
- Write `SPEC.md` and `SECURITY.md` before implementation.
- Record compatibility expectations for MCP protocol revisions.

Exit criterion: the contract can be implemented independently by a client and a server without referencing FLUJO source code.

### Phase B: Protocol package

- Scaffold repository, build, lint, tests, and CI.
- Implement constants, schemas, types, URL policy, and error parsing.
- Publish package entry points without FLUJO dependencies.

Exit criterion: protocol unit tests and package artifact smoke tests pass.

### Phase C: Adapters and conformance

- Implement client/server helpers.
- Implement initialize-era and `2026-07-28` paths.
- Build mock OAuth provider and stdio integration harness.
- Publish reusable conformance tests.

Exit criterion: the complete discover → status → start → elicit → callback → ready flow passes over an actual stdio process boundary.

### Phase D: FLUJO migration

- Replace internal protocol code with package imports.
- Preserve FLUJO UI and unattended gating.
- Rename extension identifiers and documentation.
- Remove duplicated schemas and constants.

Exit criterion: existing FLUJO behavior remains intact, background runs never create UI, and all focused plus production checks pass.

### Phase E: Gmail reference implementation

- Implement Google OAuth with PKCE and loopback callback.
- Add token-store abstraction and safe example configuration.
- Validate revocation, reauthorization, timeout, cancellation, and multiple attempts.

Exit criterion: a user can add the server through an `npx` stdio configuration, FLUJO automatically shows the Gmail authentication banner, and a completed browser flow changes status to ready without exposing tokens to FLUJO.

### Phase F: Public release

- Publish `mcp-stdio-oauth@0.1.0`.
- Tag the repository and publish generated API documentation.
- Add an extension implementation guide for other MCP clients and servers.
- Open a community discussion or experimental Extensions Track proposal after at least two independent implementations exist.

Exit criterion: the npm package, repository documentation, examples, conformance suite, and FLUJO consumer all reference the same tagged contract.

## 13. Versioning and compatibility policy

- Use semantic versioning for the npm package.
- Negotiate the extension protocol version independently.
- Treat method names, extension ID, required fields, and state semantics as wire compatibility concerns.
- Permit additive optional fields in a minor extension revision.
- Require a new negotiated extension version for breaking changes.
- Keep experimental status explicit until another client or server implements it independently.
- Do not use the `io.modelcontextprotocol` namespace unless the extension is accepted and assigned that namespace through MCP governance.

## 14. Definition of done

- A standalone public repository exists with an MIT license.
- `SPEC.md` clearly distinguishes stdio third-party OAuth from MCP transport authorization.
- `mcp-stdio-oauth` is installable and contains no FLUJO-specific runtime dependency.
- Clients can discover support without inspecting or invoking tools.
- Status is guaranteed read-only.
- Start is invoked only after explicit user action.
- OAuth URLs are delivered through standard URL elicitation.
- Both initialize-era and MCP `2026-07-28` flows are tested.
- Tokens never transit through MCP or FLUJO.
- FLUJO consumes the package instead of duplicating the wire contract.
- Background and scheduled runs preflight readiness and stop without creating interactive UI.
- The Gmail reference server works through `npx` stdio configuration.
- The mock and Gmail servers pass the conformance suite.

## 15. Immediate next actions

1. Create the `mcp-stdio-oauth` repository under the selected GitHub organization or user.
2. Reserve the npm package name before publishing implementation details.
3. Copy this plan into the new repository as `PLAN.md`.
4. Draft `SPEC.md` and `SECURITY.md` from Sections 5 and 6.
5. Scaffold the protocol-only package and conformance harness.
6. Do not modify FLUJO's negotiated ID until the new package contract and tests are ready.
