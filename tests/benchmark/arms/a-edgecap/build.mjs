// Build driver: run the edgecap CLI (checker safe mode + manifest
// extractor + compiler emitWorker/validators + CLI bundler) from the
// monorepo TypeScript sources. Node's type stripping handles the .ts
// files; the resolve hook maps the packages' NodeNext ".js" relative
// specifiers onto the sibling ".ts" sources. No app logic lives here:
// check/build are the CLI's own commands, and bundle.js is a verbatim
// copy of the CLI's .edge/bundle.js output.
import { copyFileSync, existsSync } from "node:fs";
import { registerHooks } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (
      (specifier.startsWith("./") || specifier.startsWith("../")) &&
      specifier.endsWith(".js") &&
      context.parentURL
    ) {
      const candidate = new URL(
        specifier.replace(/\.js$/, ".ts"),
        context.parentURL,
      );
      if (existsSync(fileURLToPath(candidate))) {
        return { url: candidate.href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
});

const here = dirname(fileURLToPath(import.meta.url));
const cliUrl = pathToFileURL(
  join(here, "../../../../packages/cli/src/index.ts"),
).href;
const { runCli } = await import(cliUrl);

const command = process.argv[2] ?? "build";
if (command !== "check" && command !== "build") {
  console.error(`usage: node build.mjs [check|build]`);
  process.exit(2);
}
const code = await runCli([command, "--dir", here, "--json"]);
if (code === 0 && command === "build") {
  copyFileSync(join(here, ".edge/bundle.js"), join(here, "bundle.js"));
  console.log("copied .edge/bundle.js -> bundle.js");
}
process.exit(code);
