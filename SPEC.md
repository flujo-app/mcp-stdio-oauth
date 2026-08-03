# mcp-stdio-oauth extension specification

Status: Experimental  
Extension identifier: `co.com.flujo/mcp-stdio-oauth`  
Extension version: `0.1`

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, MAY, and OPTIONAL in this document are to be interpreted as described by BCP 14 when, and only when, they appear in all capitals.

## 1. Purpose

This extension lets an MCP client discover and orchestrate third-party authorization required by a local stdio MCP server. It does not authenticate the MCP client to the MCP server, add authentication to stdio, or transport downstream provider credentials.

The MCP server is the OAuth client to the downstream provider. It MUST retain all provider client secrets, authorization codes, access tokens, refresh tokens, and token persistence. Those values MUST NOT transit through MCP.

## 2. Negotiation

A client and server implementing this contract advertise:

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

The client MUST additionally advertise URL elicitation support. Under MCP `2026-07-28`, it declares `elicitation.url` in the per-request client capabilities. Under initialize-era protocols, it declares the corresponding initialize capability.

Both peers MUST advertise the exact extension version and `urlElicitation: true` before using extension methods. No behavior may be inferred from server names, package names, tool names, environment variables, or provider hints.

## 3. Authorization entries

An authorization entry has these fields:

```ts
interface StdioOAuthAuthorization {
  id: string;
  label: string;
  provider?: string;
  state: string;
  blocksUnattendedUse?: boolean;
  message?: string;
  [key: string]: unknown;
}
```

`id` MUST be a stable, non-empty, opaque server-selected identifier. IDs MUST be unique within one status result. `label` is user-facing. `provider` is an optional display hint and MUST NOT determine security behavior.

`state` is extensible. `ready` is the only state every client MUST treat as non-blocking. Unknown states are non-ready. `blocksUnattendedUse` defaults to `true` when omitted.

Clients and servers MUST ignore or preserve unknown properties for forward compatibility.

## 4. Status

Method: `co.com.flujo/mcp-stdio-oauth/status`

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

Status MUST be read-only. It MUST NOT launch a browser, open a callback listener, begin OAuth, refresh a token, or return an elicitation. Empty authorization lists are valid.

Clients MAY call status after discovery, before a tool call, after a structured revocation error, and during unattended preflight.

## 5. Start

Method: `co.com.flujo/mcp-stdio-oauth/start`

Request:

```json
{
  "method": "co.com.flujo/mcp-stdio-oauth/start",
  "params": {
    "authorizationId": "google-workspace"
  }
}
```

A client MUST call start only because of an explicit user action. `authorizationId` MUST come from the client's latest successful status result. A server MUST reject an unknown ID with Invalid Params.

If the authorization is ready, the server returns a complete result without elicitation:

```json
{
  "authorizationId": "google-workspace",
  "state": "ready"
}
```

If interaction is required, the server requests URL elicitation. The extension does not define an `authorizationUrl` result field.

Accepting a URL elicitation means the user consented to navigation. It does not prove OAuth completion. A complete start result or a subsequent status request determines readiness.

### 5.1 Initialize-era behavior

The server sends the standard `elicitation/create` request in URL mode while processing start. The URL-mode request MUST include the legacy `elicitationId` required by the negotiated protocol revision. The server then returns a complete extension start result.

### 5.2 MCP 2026-07-28 behavior

When both peers negotiate this extension, they additionally negotiate `co.com.flujo/mcp-stdio-oauth/start` as an extension-defined MRTR-capable request. This is an additive extension to the core MRTR supported-request set and applies only to this method while the `0.1` extension is active.

This contract does not reserve the unqualified name `start`, constrain other extensions, or change the result types of any other request. Implementations MUST key this behavior by the exact fully qualified method and the mutually negotiated extension capability.

The server MAY return `InputRequiredResult` from start containing exactly one standard URL-mode `elicitation/create` input request. `requestState` MUST be a non-empty opaque string. The client fulfils the request and retries the same start method with a new JSON-RPC ID, the elicitation response in `inputResponses`, and the exact opaque `requestState` supplied by the server.

Peers MUST NOT apply this additional result variant when the extension is not mutually negotiated. Generic MCP SDKs are not required to implement it; implementations use an extension-aware protocol or transport adapter.

The request state MUST be integrity protected whenever modification could influence authorization, resource access, or business behavior. It SHOULD bind the authorization ID, principal where available, originating method, expiry, and attempt identifier.

## 6. URL policy

Clients:

- MUST NOT prefetch the URL or its metadata.
- MUST show the full URL and highlight its origin before navigation.
- MUST require explicit consent before navigation and returning `accept`.
- MUST support decline and cancel.
- MUST accept HTTPS URLs.
- MAY accept HTTP only for `localhost`, `127.0.0.1`, and `::1` loopback flows.
- MUST reject malformed URLs, embedded credentials, and unsupported schemes.
- MUST cancel URL elicitations not associated with an active user-started extension request.
- MUST NOT expose the URL to an LLM or treat it as tool content.

## 7. Provider OAuth requirements

Servers MUST use Authorization Code flow with PKCE where supported or required, generate strong OAuth state, bind callback state to the exact attempt, use loopback-only callback listeners with narrow lifetimes, and stop listeners after completion or timeout.

Concurrent attempts and multiple accounts MUST remain isolated. Servers MUST request least privilege and handle denial, provider errors, callback timeout, revocation, refresh failure, and cancellation.

## 8. Revocation errors

Tool handlers remain responsible for credential checks. Status is an orchestration hint, not an authorization boundary.

When authorization becomes invalid during a tool call, servers SHOULD return a structured MCP error containing:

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

The numeric code is not authoritative. Clients detect the namespaced data, invalidate cached readiness, and request fresh status.

## 9. Versioning

The extension version is independent of the npm package version. Breaking method, schema, required-field, or state-semantics changes require a new negotiated extension version. Additive optional fields may be introduced compatibly.
