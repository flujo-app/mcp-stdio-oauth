import { spawnSync } from "node:child_process";

const npmCommand = process.platform === "win32" ? "npm.cmd" : "npm";

function run(args, { allowFailure = false } = {}) {
  const result = spawnSync(npmCommand, args, { stdio: "inherit" });
  if (result.error) {
    throw result.error;
  }
  const status = result.status ?? 1;
  if (status !== 0 && !allowFailure) {
    process.exit(status);
  }
  return status;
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
