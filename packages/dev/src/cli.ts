#!/usr/bin/env node
/**
 * edgecap-dev-db — local D1 reset/export/import CLI.
 *
 *   edgecap-dev-db reset  --state-dir .edgecap [--migrations dir] [--seed file]
 *   edgecap-dev-db export --state-dir .edgecap [--out file]
 *   edgecap-dev-db import --state-dir .edgecap --in file
 *
 * Local only: the same production/token guard as createDev applies.
 * Seed credentials are never exported.
 */
import { readFile, writeFile } from "node:fs/promises";
import { createDev, loadMigrations, type DevOptions } from "./index.js";

const DUMMY_SCRIPT =
  "export default { fetch: () => new Response('edgecap dev db cli') };";

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
  env: Record<string, string | undefined>;
}

export function parseArgs(argv: string[]): {
  command: string;
  flags: Record<string, string>;
} {
  const [command, ...rest] = argv;
  const flags: Record<string, string> = {};
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (!arg?.startsWith("--")) throw new Error(`unexpected argument: ${arg}`);
    const value = rest[++i];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`flag ${arg} requires a value`);
    }
    flags[arg.slice(2)] = value;
  }
  return { command: command ?? "", flags };
}

export async function runCli(argv: string[], io: CliIo): Promise<number> {
  try {
    const { command, flags } = parseArgs(argv);
    if (!["reset", "export", "import"].includes(command)) {
      io.stderr(
        "usage: edgecap-dev-db reset|export|import --state-dir <dir> " +
          "[--migrations <dir>] [--seed <file>] [--out <file>] [--in <file>]\n",
      );
      return 2;
    }
    const stateDir = flags["state-dir"];
    if (!stateDir) throw new Error("--state-dir is required");
    const options: DevOptions = {
      script: DUMMY_SCRIPT,
      stateDir,
      env: io.env,
      ...(flags.migrations
        ? { migrations: await loadMigrations(flags.migrations) }
        : {}),
      ...(flags.seed
        ? { seedSql: await readFile(flags.seed, "utf8") }
        : {}),
    };
    const dev = await createDev(options);
    try {
      if (command === "reset") {
        const { ms } = await dev.reset();
        io.stdout(`reset ok in ${ms.toFixed(1)}ms (local D1 at ${stateDir})\n`);
      } else if (command === "export") {
        const sql = await dev.exportSql();
        if (flags.out) {
          await writeFile(flags.out, sql);
          io.stdout(`exported ${sql.length} bytes to ${flags.out}\n`);
        } else {
          io.stdout(sql);
        }
      } else {
        if (!flags.in) throw new Error("import requires --in <file>");
        await dev.importSql(await readFile(flags.in, "utf8"));
        io.stdout(`import ok from ${flags.in} (local D1 at ${stateDir})\n`);
      }
    } finally {
      await dev.dispose();
    }
    return 0;
  } catch (error) {
    io.stderr(`error: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (isMain) {
  process.exitCode = await runCli(process.argv.slice(2), {
    stdout: (t) => process.stdout.write(t),
    stderr: (t) => process.stderr.write(t),
    env: process.env,
  });
}
