import { access } from "node:fs/promises";

import packageJson from "../package.json" with { type: "json" };

for (const [entryPoint, conditions] of Object.entries(packageJson.exports)) {
  await access(new URL(`..${conditions.import.slice(1)}`, import.meta.url));
  await access(new URL(`..${conditions.types.slice(1)}`, import.meta.url));
  const module = await import(`..${conditions.import.slice(1)}`);
  if (entryPoint === "./protocol" && !module.STDIO_OAUTH_EXTENSION_ID) {
    throw new Error(
      "The protocol entry point did not export the extension ID.",
    );
  }
}

for (const target of Object.values(packageJson.bin)) {
  await access(new URL(`..${target.slice(1)}`, import.meta.url));
}
