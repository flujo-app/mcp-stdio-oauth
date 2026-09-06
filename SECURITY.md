# Security policy and implementation requirements

## Reporting vulnerabilities

Do not open a public issue for a suspected vulnerability involving credential disclosure, OAuth state binding, callback listeners, or URL validation. Until a dedicated security contact is configured for the repository, contact the repository owner privately through the hosting platform's security-advisory feature.

## Trust boundary

This package coordinates authorization; it does not own provider credentials. Provider client secrets, authorization codes, access tokens, refresh tokens, and token persistence remain inside the MCP server. They must never be placed in MCP results, errors, tool content, URLs, logs, telemetry, or model context.

The MCP client treats server-provided URLs, messages, state strings, authorization IDs, and unknown fields as untrusted input.

## Client checklist

- Call `start` only from a direct user action; never from a model or unattended worker.
- Display the full URL and emphasize its origin before asking for consent.
- Keep URL display and navigation consent as a separate trusted host action.
- Never prefetch the URL, favicon, title, preview, or other metadata.
- Do not render the URL in model-visible content.
- Reject malformed URLs, credentials in authority components, unsupported schemes, and HTTP non-loopback hosts.
- Warn on ambiguous internationalized or Punycode hostnames.
- Cancel elicitations not tied to an active extension start.
- Treat `accept` as navigation consent only, not proof that OAuth completed.

## Server checklist

- Use Authorization Code flow and PKCE when supported or required.
- Generate OAuth state and PKCE verifiers with a cryptographically secure random generator.
- Bind state to one authorization ID, attempt, redirect URI, user/principal where available, and expiry.
- Treat echoed MRTR `requestState` as attacker-controlled. Authenticate it or make it an unguessable handle whose only effect when altered is lookup failure.
- The supplied modern server transport mints a one-use wire handle and keeps the implementation state server-side. Do not bypass that adapter for the extension-defined modern MRTR path.
- Bind loopback listeners only to loopback interfaces, use an ephemeral or dedicated port, set a short timeout, and close immediately after success, denial, error, or timeout.
- Never accept callback state from another attempt or account.
- Prevent replay after an attempt has completed.
- Serialize or isolate provider attempts and token writes per authorization entry. Cancellation, timeout, replacement, and revocation must invalidate in-flight exchanges before they can persist credentials.
- Request the smallest practical provider scopes.
- Use platform secure storage or an injected secret store for durable tokens. An in-memory example store is not durable production storage.
- Redact secrets and authorization codes from errors and logs.
- Re-check credentials in every provider-backed tool handler.

## URL policy scope

The package validates the scheme, loopback exception, embedded credentials, and hostname shape. Validation does not establish that the destination is trustworthy. The host must still present the URL and origin to the user and apply its own enterprise or allow-list policy if applicable.

## Dependency and release policy

Run `npm audit` or an equivalent dependency scanner in release automation even though local npm output is configured to be quiet. Publish from protected tags with npm provenance and require review for dependency updates affecting MCP framing, URL parsing, cryptography, or OAuth behavior.

## Resource and lifecycle limits

The extension transport bounds concurrent starts, one-use handles and implementation deadlines, and passes an AbortSignal to provider implementations. Implementations must honour cancellation before persisting credentials or performing other side effects. Provider-owned persistence adapters must bound their own I/O. The reference Gmail command remains memory-only; use its published building blocks with an encrypted OS-backed token store for production. See [the maintenance review](./MAINTENANCE-2026.md) for tested boundaries and live acceptance gates.
