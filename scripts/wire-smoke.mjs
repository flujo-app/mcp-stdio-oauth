import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { createServer, request as httpRequest } from "node:http";

const extension = "co.com.flujo/mcp-stdio-oauth";
const capabilities = {
  extensions: { [extension]: { version: "0.1", urlElicitation: true } },
  elicitation: { url: {} },
};
const envelope = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": {
    name: "installed-artifact-smoke",
    version: "1.0.0",
  },
  "io.modelcontextprotocol/clientCapabilities": capabilities,
};
function urlIn(value) {
  if (!value || typeof value !== "object") return undefined;
  if (
    typeof value.url === "string" &&
    value.url.startsWith("https://accounts.google.com/")
  )
    return value.url;
  for (const item of Object.values(value)) {
    const found = urlIn(item);
    if (found) return found;
  }
}
function deadline(promise, ms, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

export async function exerciseCli(cli, cwd = process.cwd()) {
  const temporary = await mkdtemp(path.join(tmpdir(), "gmail-wire-"));
  try {
    for (const era of ["modern", "legacy"]) {
      const child = spawn(process.execPath, [cli], {
        cwd,
        stdio: ["pipe", "pipe", "pipe"],
        env: {
          ...process.env,
          GOOGLE_CLIENT_ID: "fixture.apps.googleusercontent.com",
          GOOGLE_CLIENT_SECRET: "",
          GOOGLE_SCOPES: "",
        },
      });
      let stderr = "";
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (text) => {
        stderr += text;
      });
      const exit = new Promise((resolve, reject) => {
        child.once("error", reject);
        child.once("exit", (code, signal) => resolve({ code, signal }));
      });
      const messages = [];
      const observers = new Set();
      const lines = createInterface({ input: child.stdout });
      lines.on("line", (line) => {
        const message = JSON.parse(line);
        messages.push(message);
        for (const notify of observers) notify();
      });
      const wait = (predicate) =>
        deadline(
          new Promise((resolve) => {
            const check = () => {
              const found = messages.find(predicate);
              if (found) {
                observers.delete(check);
                resolve(found);
              }
            };
            observers.add(check);
            check();
          }),
          20_000,
          era + " wire response timed out",
        );
      let nextId = 1;
      const send = (message) =>
        child.stdin.write(JSON.stringify(message) + "\n");
      const call = async (
        method,
        params = {},
        requestCapabilities = capabilities,
      ) => {
        const id = nextId++;
        send({
          jsonrpc: "2.0",
          id,
          method,
          params:
            era === "modern"
              ? {
                  ...params,
                  _meta: {
                    ...envelope,
                    "io.modelcontextprotocol/clientCapabilities":
                      requestCapabilities,
                  },
                }
              : params,
        });
        return wait((message) => message.id === id && !message.method);
      };
      try {
        if (era === "modern") {
          const discovery = await call("server/discover");
          assert.equal(
            discovery.result._meta["io.modelcontextprotocol/serverInfo"].name,
            "mcp-gmail-stdio-oauth",
          );
        } else {
          const initialized = await call("initialize", {
            protocolVersion: "2025-11-25",
            clientInfo: { name: "installed-artifact-smoke", version: "1.0.0" },
            capabilities,
          });
          assert.equal(initialized.result.protocolVersion, "2025-11-25");
          send({ jsonrpc: "2.0", method: "notifications/initialized" });
        }
        const listed = await call("tools/list");
        assert.equal(listed.result.tools.length, 1);
        assert.equal(listed.result.tools[0].annotations.readOnlyHint, true);
        const invalid = await call("tools/call", {
          name: "unregistered_tool",
          arguments: {},
        });
        assert.ok(invalid.error || invalid.result?.isError);
        const unavailable = await call("tools/call", {
          name: "gmail_list_labels",
          arguments: {},
        });
        assert.equal(unavailable.error.code, -32042);
        assert.equal(
          unavailable.error.data[extension].state,
          "authorization_required",
        );
        if (era === "modern") {
          const ordinary = await call(
            "tools/call",
            { name: "gmail_list_labels", arguments: {} },
            {},
          );
          assert.equal(ordinary.result.isError, true);
          assert.equal(ordinary.error, undefined);
          assert.ok(!JSON.stringify(ordinary).includes("internal-tool-error"));
        }
        let authorizationUrl;
        if (era === "modern") {
          const started = await call(extension + "/start", {
            authorizationId: "gmail-account",
          });
          assert.equal(started.result.resultType, "input_required");
          authorizationUrl = urlIn(started.result);
        } else {
          const starting = call(extension + "/start", {
            authorizationId: "gmail-account",
          });
          const elicitation = await wait(
            (message) => message.method === "elicitation/create",
          );
          authorizationUrl = elicitation.params.url;
          send({
            jsonrpc: "2.0",
            id: elicitation.id,
            result: { action: "accept" },
          });
          assert.equal((await starting).result.state, "authorization_pending");
        }
        assert.ok(authorizationUrl);
        const callback = new URL(authorizationUrl).searchParams.get(
          "redirect_uri",
        );
        assert.ok(callback?.startsWith("http://127.0.0.1:"));
        assert.equal(
          (
            await fetch(callback + "/unused", {
              signal: AbortSignal.timeout(2000),
            })
          ).status,
          404,
        );
        child.stdin.end();
        assert.deepEqual(
          await deadline(
            exit,
            7000,
            "CLI did not close pending OAuth on stdin EOF",
          ),
          { code: 0, signal: null },
        );
        await assert.rejects(
          fetch(callback, { signal: AbortSignal.timeout(1000) }),
        );
        assert.ok(
          !stderr.includes("accounts.google.com") &&
            !stderr.includes("code_verifier") &&
            !stderr.includes("refresh_token"),
        );
        console.log(
          era +
            ": 1 read-only tool, unknown tool, negotiated auth error, pending loopback and EOF cleanup passed",
        );
      } finally {
        if (child.exitCode === null) child.kill();
        lines.close();
        observers.clear();
        await exit;
      }
    }
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}
