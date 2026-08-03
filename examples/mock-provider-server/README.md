# Mock provider server

This runnable stdio MCP server exercises the complete extension flow without external credentials. It creates a short-lived loopback-only HTTP listener and returns its URL through URL elicitation. Visiting the URL simulates provider authorization and redirects to a state-validated callback.

Run it from the repository root:

```sh
npm run example:mock
```

The server exposes one verification tool, `mock_whoami`. No token, authorization code, or client secret is sent through MCP.
