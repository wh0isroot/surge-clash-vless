import { readFile, writeFile } from "node:fs/promises";
const root = new URL("../", import.meta.url);
const parts = await Promise.all(["vendor/js-yaml.min.js","src/core.js","src/surge-entry.js"].map(p => readFile(new URL(p, root), "utf8")));
const license = await readFile(new URL("vendor/LICENSE-js-yaml.txt", root), "utf8");
if (license.includes("*/")) throw new Error("Invalid license comment");
const generated = "/*\njs-yaml 4.1.1 — MIT license\n" + license + "\n*/\n" + parts.join("\n");
const target = new URL("surge-clash-vless.js", root);
if (process.argv.includes("--check")) {
  if (await readFile(target, "utf8") !== generated) {
    console.error("Generated bundle does not match source.");
    process.exitCode = 1;
  }
} else await writeFile(target, generated);
