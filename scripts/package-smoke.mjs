import assert from "node:assert/strict";
import { access, mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { exerciseCli } from "./wire-smoke.mjs";
const npmCli = process.env.npm_execpath;
assert.ok(npmCli, "Run through npm run test:package.");
function npm(args, cwd) {
  const result = spawnSync(process.execPath, [npmCli, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 180_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  assert.equal(
    result.status,
    0,
    "npm " + args[0] + " failed: " + (result.error?.message ?? result.stderr),
  );
  return result.stdout;
}
const root = process.cwd();
const temporary = await mkdtemp(path.join(tmpdir(), "stdio-oauth-installed-"));
try {
  const packed = JSON.parse(
    npm(["pack", "--json", "--pack-destination", temporary], root),
  )[0];
  assert.ok(packed.size < 300_000);
  assert.ok(
    !packed.files.some(
      (file) =>
        /(?:^|\/)(?:node_modules|tests)\//u.test(file.path) ||
        /\.(?:pem|key|sqlite)$/u.test(file.path),
    ),
  );
  await writeFile(
    path.join(temporary, "package.json"),
    JSON.stringify({
      name: "stdio-oauth-consumer",
      type: "module",
      private: true,
    }),
  );
  npm(
    [
      "install",
      "--omit=dev",
      "--no-audit",
      "--no-fund",
      path.join(temporary, packed.filename),
    ],
    temporary,
  );
  const installed = path.join(temporary, "node_modules", "mcp-stdio-oauth");
  const manifest = JSON.parse(
    await readFile(path.join(installed, "package.json"), "utf8"),
  );
  for (const dev of ["typescript", "tsx", "vitest"])
    await assert.rejects(access(path.join(temporary, "node_modules", dev)));
  for (const [entry, conditions] of Object.entries(manifest.exports)) {
    await access(path.join(installed, conditions.types));
    const api = await import(
      pathToFileURL(path.join(installed, conditions.import)).href
    );
    if (entry === "./protocol")
      assert.equal(
        api.STDIO_OAUTH_EXTENSION_ID,
        "co.com.flujo/mcp-stdio-oauth",
      );
    if (entry === "./examples/gmail") {
      const store = new api.MemoryGoogleTokenStore();
      const manager = new api.GoogleOAuthManager({
        clientId: "fixture",
        scopes: ["openid"],
        tokenStore: store,
      });
      assert.equal(await manager.isReady(), false);
      manager.close();
    }
  }
  const bin = manifest.bin["mcp-stdio-oauth-gmail"];
  await access(
    path.join(
      temporary,
      "node_modules",
      ".bin",
      process.platform === "win32"
        ? "mcp-stdio-oauth-gmail.cmd"
        : "mcp-stdio-oauth-gmail",
    ),
  );
  await exerciseCli(path.join(installed, bin), temporary);
  const audit = JSON.parse(npm(["audit", "--omit=dev", "--json"], temporary));
  assert.equal(audit.metadata.vulnerabilities.total, 0);
  console.log(
    "Installed production-only artifact: all exports, executable, modern/legacy wire, loopback EOF; " +
      packed.size +
      " bytes; audit 0.",
  );
} finally {
  await rm(temporary, { recursive: true, force: true });
}
