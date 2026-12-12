# Changelog

All notable changes to this project will be documented here.

## 0.1.1 - 2026-12-12

- Harden the OAuth lifecycle: bounded provider requests, exact callback Host checks, cancellable flows and one active consent flow per client.
- Verify modern and legacy MCP wire behaviour against the installed package.
- Update the MCP SDK to server/client 2.5.0 and node 2.1.2, and zod to 4.6.6, for their security fixes.

## 0.1.0 - 2026-08-03

- Define experimental extension `co.com.flujo/mcp-stdio-oauth` version `0.1`.
- Add runtime schemas, TypeScript types, capability helpers, URL policy, and structured revocation parsing.
- Add initialize-era and MCP `2026-07-28` client/server adapters.
- Add extension-aware stdio MRTR transport decorators that keep authorization outside the tool surface.
- Preserve SDK stdio auto-negotiation with a deferred post-connect MRTR adapter.
- Add unit and real-process stdio integration coverage.
- Add mock-provider and Gmail Authorization Code + PKCE reference servers.
- Add one-use modern MRTR request-state handles, strict retry-shape validation, and replay rejection.
- Harden the Gmail reference against duplicate callbacks, stale token writes, concurrent refresh, cancellation, timeout, and revocation races.
