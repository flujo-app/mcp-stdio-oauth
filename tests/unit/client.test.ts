import { describe, expect, it, vi } from "vitest";

import { createStdioOAuthClient } from "../../src/client/index.js";
import type {
  McpExtensionRequester,
  ValidatedUrlElicitationRequest,
} from "../../src/client/index.js";
import {
  createStdioOAuthServerCapabilities,
  STDIO_OAUTH_START_METHOD,
  STDIO_OAUTH_STATUS_METHOD,
} from "../../src/protocol/index.js";

function makeClient() {
  let handler: ((request: unknown) => Promise<unknown>) | undefined;
  const requestMock = vi.fn(async ({ method }: { method: string }) => {
    if (method === STDIO_OAUTH_STATUS_METHOD) {
      return {
        authorizations: [
          {
            id: "google-workspace",
            label: "Google Workspace",
            state: "authorization_required",
          },
        ],
      };
    }
    if (method === STDIO_OAUTH_START_METHOD) {
      await handler?.({
        method: "elicitation/create",
        params: {
          mode: "url",
          url: "https://accounts.google.com/o/oauth2/auth",
          message: "Sign in.",
        },
      });
      return { authorizationId: "google-workspace", state: "ready" };
    }
    throw new Error(`unexpected method ${method}`);
  });

  return {
    request: (async (request, resultSchema) =>
      resultSchema.parse(
        await requestMock(request),
      )) as McpExtensionRequester["request"],
    requestMock,
    getServerCapabilities: () => createStdioOAuthServerCapabilities(),
    registerCapabilities: vi.fn(),
    setRequestHandler: vi.fn(
      (_method: string, next: (request: unknown) => Promise<unknown>) => {
        handler = next;
      },
    ),
    removeRequestHandler: vi.fn(),
    invokeElicitation: (value: unknown) => handler?.(value),
  };
}

describe("client helper", () => {
  it("requires status before start and delegates safe URL consent", async () => {
    const mcpClient = makeClient();
    const consent = vi.fn(async (_request: ValidatedUrlElicitationRequest) => ({
      action: "accept" as const,
    }));
    const oauth = createStdioOAuthClient({
      mcpClient,
      onUrlElicitation: consent,
      installElicitationHandler: true,
    });

    await expect(oauth.start("google-workspace")).rejects.toThrow(
      /latest successful status/,
    );

    await oauth.getStatus();
    await expect(oauth.start("google-workspace")).resolves.toEqual({
      authorizationId: "google-workspace",
      state: "ready",
    });

    expect(consent).toHaveBeenCalledOnce();
    expect(consent.mock.calls[0]?.[0].target.origin).toBe(
      "https://accounts.google.com",
    );
  });

  it("cancels unsolicited URL elicitations without invoking the host", async () => {
    const mcpClient = makeClient();
    const consent = vi.fn(async (_request: ValidatedUrlElicitationRequest) => ({
      action: "accept" as const,
    }));
    createStdioOAuthClient({
      mcpClient,
      onUrlElicitation: consent,
      installElicitationHandler: true,
    });

    await expect(
      mcpClient.invokeElicitation({
        params: {
          mode: "url",
          url: "https://example.com/oauth",
          message: "Unexpected",
        },
      }),
    ).resolves.toEqual({ action: "cancel" });
    expect(consent).not.toHaveBeenCalled();
  });

  it("requires the exact opaque ID returned by status", async () => {
    const mcpClient = makeClient();
    mcpClient.requestMock.mockImplementationOnce(async () => ({
      authorizations: [
        { id: " account ", label: "Account", state: "authorization_required" },
      ],
    }));
    const oauth = createStdioOAuthClient({
      mcpClient,
      onUrlElicitation: async () => ({ action: "cancel" }),
    });

    await oauth.getStatus();
    await expect(oauth.start("account")).rejects.toThrow(
      /latest successful status/,
    );
  });

  it("accepts a whitespace-only opaque ID returned by status", async () => {
    const mcpClient = makeClient();
    mcpClient.requestMock.mockImplementationOnce(async () => ({
      authorizations: [
        { id: "   ", label: "Whitespace ID", state: "authorization_required" },
      ],
    }));
    const oauth = createStdioOAuthClient({
      mcpClient,
      onUrlElicitation: async () => ({ action: "cancel" }),
    });

    await oauth.getStatus();
    mcpClient.requestMock.mockImplementationOnce(async () => ({
      authorizationId: "   ",
      state: "authorization_required",
    }));
    await expect(oauth.start("   ")).resolves.toMatchObject({
      authorizationId: "   ",
    });
  });

  it("does not claim support when it could not advertise client capabilities", async () => {
    const mcpClient = makeClient();
    const {
      registerCapabilities: _registerCapabilities,
      ...withoutAdvertisement
    } = mcpClient;
    const oauth = createStdioOAuthClient({
      mcpClient: withoutAdvertisement,
      onUrlElicitation: async () => ({ action: "cancel" }),
    });

    expect(oauth.isSupported()).toBe(false);
    await expect(oauth.getStatus()).rejects.toMatchObject({
      code: "STDIO_OAUTH_CLIENT_ADVERTISEMENT_REQUIRED",
    });
    expect(mcpClient.requestMock).not.toHaveBeenCalled();
  });

  it("rejects an unsafe URL before the host sees it", async () => {
    const mcpClient = makeClient();
    mcpClient.requestMock.mockImplementationOnce(async () => ({
      authorizations: [
        { id: "google-workspace", label: "Google", state: "required" },
      ],
    }));

    const consent = vi.fn(async (_request: ValidatedUrlElicitationRequest) => ({
      action: "accept" as const,
    }));
    const oauth = createStdioOAuthClient({
      mcpClient,
      onUrlElicitation: consent,
      installElicitationHandler: true,
    });
    await oauth.getStatus();

    mcpClient.requestMock.mockImplementationOnce(async () => {
      await mcpClient.invokeElicitation({
        params: {
          mode: "url",
          url: "http://evil.example/oauth",
          message: "Unsafe",
        },
      });
      return { authorizationId: "google-workspace", state: "ready" };
    });

    await expect(oauth.start("google-workspace")).rejects.toThrow(/HTTPS/);
    expect(consent).not.toHaveBeenCalled();
  });

  it("does not install or remove the global elicitation handler by default", () => {
    const mcpClient = makeClient();
    const oauth = createStdioOAuthClient({
      mcpClient,
      onUrlElicitation: async () => ({ action: "cancel" }),
    });

    expect(mcpClient.setRequestHandler).not.toHaveBeenCalled();
    oauth.dispose();
    expect(mcpClient.removeRequestHandler).not.toHaveBeenCalled();
  });

  it("installs and removes the global elicitation handler only when opted in", () => {
    const mcpClient = makeClient();
    const oauth = createStdioOAuthClient({
      mcpClient,
      onUrlElicitation: async () => ({ action: "cancel" }),
      installElicitationHandler: true,
    });

    expect(mcpClient.setRequestHandler).toHaveBeenCalledOnce();
    oauth.dispose();
    expect(mcpClient.removeRequestHandler).toHaveBeenCalledWith(
      "elicitation/create",
    );
  });
});
