#!/usr/bin/env node

import { McpServer, ProtocolError } from "@modelcontextprotocol/server";
import {
  serveStdio,
  StdioServerTransport,
} from "@modelcontextprotocol/server/stdio";
import { z } from "zod";

import {
  createStdioOAuthProtocolError,
  STDIO_OAUTH_ERROR_CODE,
} from "../../../src/protocol/index.js";
import {
  createUrlAuthorizationRequest,
  readUrlElicitationResult,
  registerStdioOAuthExtension,
  StdioOAuthServerTransport,
  type StdioOAuthServerImplementation,
} from "../../../src/server/index.js";
import { GoogleOAuthManager } from "./google-oauth.js";
import { MemoryGoogleTokenStore } from "./token-store.js";

const AUTHORIZATION_ID = "gmail-account";
const DEFAULT_SCOPES = ["https://www.googleapis.com/auth/gmail.labels"];
const GmailLabelsResponseSchema = z.object({
  labels: z
    .array(
      z.object({
        id: z.string(),
        name: z.string(),
        type: z.string().optional(),
      }),
    )
    .default([]),
});

const clientId = process.env.GOOGLE_CLIENT_ID?.trim();
if (!clientId) {
  throw new Error("Set GOOGLE_CLIENT_ID before starting the Gmail example.");
}

const configuredScopes =
  process.env.GOOGLE_SCOPES?.split(/[ ,]+/u).filter(Boolean);
const tokenStore = new MemoryGoogleTokenStore();
const oauth = new GoogleOAuthManager({
  clientId,
  ...(process.env.GOOGLE_CLIENT_SECRET
    ? { clientSecret: process.env.GOOGLE_CLIENT_SECRET }
    : {}),
  scopes:
    configuredScopes && configuredScopes.length > 0
      ? configuredScopes
      : DEFAULT_SCOPES,
  tokenStore,
});

function authorizationRequired(message: string): ProtocolError {
  const protocolError = createStdioOAuthProtocolError(
    STDIO_OAUTH_ERROR_CODE,
    message,
    {
      authorizationId: AUTHORIZATION_ID,
      state: "authorization_required",
      message,
    },
  );
  return new ProtocolError(
    protocolError.code,
    protocolError.message,
    protocolError.data,
  );
}

const implementation: StdioOAuthServerImplementation = {
  async getStatus() {
    const ready = await oauth.isReady();
    return {
      authorizations: [
        {
          id: AUTHORIZATION_ID,
          provider: "google",
          label: "Gmail Account",
          state: ready ? "ready" : "authorization_required",
          message: ready
            ? "Gmail authorization is ready."
            : "Authorize Gmail before listing labels.",
        },
      ],
    };
  },

  async start({ authorizationId }, context) {
    if (await oauth.isReady()) {
      return { authorizationId, state: "ready" };
    }

    const response = readUrlElicitationResult(context.inputResponses);
    const attemptId =
      typeof context.requestState === "string"
        ? context.requestState
        : undefined;

    if (response) {
      if (response.action !== "accept") {
        if (attemptId) {
          oauth.closeAttempt(attemptId);
        }
        return {
          authorizationId,
          state: "authorization_required",
          message: "Gmail authorization was not accepted.",
        };
      }

      if (!attemptId) {
        return {
          authorizationId,
          state: "authorization_required",
          message: "The authorization attempt could not be resumed.",
        };
      }

      const attempt = oauth.getAttemptResult(attemptId);
      if (attempt.state === "ready") {
        oauth.closeAttempt(attemptId);
        return { authorizationId, state: "ready" };
      }
      if (attempt.state === "pending") {
        return {
          authorizationId,
          state: "authorization_pending",
          message: "Waiting for the Google authorization callback.",
        };
      }

      oauth.closeAttempt(attemptId);
      return {
        authorizationId,
        state: "authorization_required",
        message: attempt.message ?? "The authorization attempt expired.",
      };
    }

    const attempt = await oauth.createAuthorizationAttempt();
    return createUrlAuthorizationRequest({
      url: attempt.authorizationUrl,
      message: "Authorize this local server to list Gmail labels.",
      requestState: attempt.id,
    });
  },
};

const serverInfo = { name: "mcp-gmail-stdio-oauth", version: "0.1.0" };
const transport = new StdioOAuthServerTransport(
  new StdioServerTransport(),
  implementation,
  { serverInfo },
);

serveStdio(
  () => {
    const server = new McpServer(serverInfo, { capabilities: {} });
    registerStdioOAuthExtension(server, implementation);
    server.registerTool(
      "gmail_list_labels",
      {
        description: "List labels in the authorized Gmail account.",
        inputSchema: z.object({}),
      },
      async () => {
        const accessToken = await oauth.getAccessToken();
        if (!accessToken) {
          throw authorizationRequired(
            "Gmail authorization is missing, expired, or revoked.",
          );
        }

        const response = await fetch(
          "https://gmail.googleapis.com/gmail/v1/users/me/labels",
          { headers: { authorization: `Bearer ${accessToken}` } },
        );
        if (response.status === 401) {
          await oauth.revokeLocalAuthorization();
          throw authorizationRequired(
            "Google rejected the saved Gmail authorization.",
          );
        }
        if (!response.ok) {
          throw new ProtocolError(
            -32603,
            `Gmail labels request failed with HTTP ${response.status}.`,
          );
        }

        const result = GmailLabelsResponseSchema.parse(await response.json());
        const labels = result.labels.map(({ id, name, type }) => ({
          id,
          name,
          ...(type === undefined ? {} : { type }),
        }));
        return {
          content: [
            {
              type: "text",
              text:
                labels.length === 0
                  ? "No Gmail labels were returned."
                  : labels.map((label) => label.name).join("\n"),
            },
          ],
          structuredContent: { labels },
        };
      },
    );
    return server;
  },
  {
    transport,
    onerror(error) {
      process.stderr.write(`${error.message}\n`);
    },
  },
);
