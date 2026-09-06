import assert from "node:assert/strict";
import { rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
for (const directory of ["dist", "dist-examples"]) {
  const target = path.resolve(root, directory);
  assert.equal(path.dirname(target), root);
  await rm(target, { recursive: true, force: true });
}
