import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

const npmCliCandidates = [
  process.env.npm_execpath,
  process.env.APPDATA
    ? path.join(
        process.env.APPDATA,
        "npm",
        "node_modules",
        "npm",
        "bin",
        "npm-cli.js",
      )
    : undefined,
  path.join(
    path.dirname(process.execPath),
    "node_modules",
    "npm",
    "bin",
    "npm-cli.js",
  ),
].filter((candidate) => candidate && existsSync(candidate));

const npmCli = npmCliCandidates[0];
if (!npmCli) {
  throw new Error("Could not locate npm-cli.js for the release command.");
}

function run(args, { allowFailure = false } = {}) {
  const result = spawnSync(process.execPath, [npmCli, ...args], {
    stdio: "inherit",
  });
  if (result.error) {
    throw result.error;
  }
  const status = result.status ?? 1;
  if (status !== 0 && !allowFailure) {
    process.exit(status);
  }
  return status;
}

if (process.argv.includes("--check")) {
  run(["--version"]);
  process.stdout.write("npm release command self-check passed.\n");
  process.exit(0);
}

if (run(["whoami"], { allowFailure: true }) !== 0) {
  process.stdout.write(
    "npm authentication is required. Complete the login flow below.\n",
  );
  run(["login"]);
}

run(["run", "verify"]);
run(["publish", "--access", "public"]);
run(["view", "mcp-stdio-oauth@0.1.0", "version"]);
