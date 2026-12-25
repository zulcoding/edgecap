import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  LocalOnlyError,
  assertLocalOnly,
  createDev,
  loadMigrations,
  sortMigrations,
  type DevHandle,
} from "../packages/dev/src/index.js";
import { parseArgs, runCli } from "../packages/dev/src/cli.js";

const WORKER = `
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/api/items") {
      const { results } = await env.DB.prepare(
        "SELECT id, name FROM items ORDER BY id",
      ).all();
      return Response.json(results, { headers: { "x-worker": "1" } });
    }
    if (url.pathname === "/api/outbound") {
      const res = await fetch("https://example.com/");
      return new Response(String(res.status), { headers: { "x-worker": "1" } });
    }
    return new Response("worker:" + url.pathname, {
      headers: { "x-worker": "1" },
    });
  },
};
`;

const MIGRATIONS = [
  {
    name: "0002_add_note.sql",
    sql: "ALTER TABLE items ADD COLUMN note TEXT;",
  },
  {
    name: "0001_init.sql",
    sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);",
  },
];
const SEED =
  "INSERT OR REPLACE INTO items (id, name, note) VALUES " +
  "(1, 'kopi', NULL), (2, 'teh ''melati''', 'hangat');";

let dirs: string[] = [];
let handles: DevHandle[] = [];

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "edgecap-dev-"));
  dirs.push(dir);
  return dir;
}

afterEach(async () => {
  for (const h of handles) await h.dispose();
  handles = [];
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  dirs = [];
});

describe("local-only guard", () => {
  it("rejects production markers and Cloudflare credentials", () => {
    expect(() => assertLocalOnly({ NODE_ENV: "production" })).toThrow(
      LocalOnlyError,
    );
    expect(() => assertLocalOnly({ EDGECAP_ENV: "prod" })).toThrow(
      LocalOnlyError,
    );
    expect(() =>
      assertLocalOnly({ CLOUDFLARE_API_TOKEN: "secret" }),
    ).toThrow(/zero account\/token/);
    expect(() =>
      assertLocalOnly({ CLOUDFLARE_ACCOUNT_ID: "abc" }),
    ).toThrow(LocalOnlyError);
    expect(() => assertLocalOnly({}, { apiToken: "x" })).toThrow(
      LocalOnlyError,
    );
    expect(() => assertLocalOnly({ NODE_ENV: "development" })).not.toThrow();
  });

  it("createDev refuses before starting Miniflare", async () => {
    await expect(
      createDev({
        script: WORKER,
        stateDir: await tempDir(),
        env: { NODE_ENV: "production" },
        seedCredentials: { username: "admin", password: "local" },
      }),
    ).rejects.toThrow(LocalOnlyError);
  });
});

describe("migrations", () => {
  it("sorts deterministically and rejects duplicates/bad names", () => {
    expect(sortMigrations(MIGRATIONS).map((m) => m.name)).toEqual([
      "0001_init.sql",
      "0002_add_note.sql",
    ]);
    expect(() =>
      sortMigrations([MIGRATIONS[0]!, MIGRATIONS[0]!]),
    ).toThrow(/duplicate/);
    expect(() =>
      sortMigrations([{ name: "../evil.sql", sql: "" }]),
    ).toThrow(/invalid migration name/);
  });

  it("loads *.sql from a directory in name order", async () => {
    const dir = await tempDir();
    await writeFile(join(dir, "0002_b.sql"), "SELECT 2;");
    await writeFile(join(dir, "0001_a.sql"), "SELECT 1;");
    await writeFile(join(dir, "notes.txt"), "ignore me");
    const loaded = await loadMigrations(dir);
    expect(loaded.map((m) => m.name)).toEqual(["0001_a.sql", "0002_b.sql"]);
  });
});

describe("embedded Miniflare + local D1", () => {
  it(
    "migrates, seeds, serves Worker routes, bypasses assets, blocks outbound",
    async () => {
      const stateDir = await tempDir();
      const assetsDir = await tempDir();
      await writeFile(join(assetsDir, "hello.txt"), "hello-asset");
      const dev = await createDev({
        script: WORKER,
        stateDir,
        assetsDir,
        migrations: MIGRATIONS,
        seedSql: SEED,
        seedCredentials: { username: "admin", password: "local-only-pw" },
        env: {},
      });
      handles.push(dev);
      expect(dev.coldMs).toBeGreaterThan(0);

      const api = await dev.fetch("/api/items");
      expect(api.headers.get("x-worker")).toBe("1");
      expect(await api.json()).toEqual([
        { id: 1, name: "kopi" },
        { id: 2, name: "teh 'melati'" },
      ]);

      const asset = await dev.fetch("/hello.txt");
      expect(asset.status).toBe(200);
      expect(asset.headers.get("x-worker")).toBeNull();
      expect(await asset.text()).toBe("hello-asset");

      const outbound = await dev.fetch("/api/outbound");
      expect(await outbound.text()).toBe("403");
    },
    60_000,
  );

  it(
    "reset wipes data, re-seeds deterministically, and is measured",
    async () => {
      const dev = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        migrations: MIGRATIONS,
        seedSql: SEED,
        env: {},
      });
      handles.push(dev);
      await dev.db.exec("INSERT INTO items (id, name) VALUES (99, 'extra')");
      const { ms } = await dev.reset();
      console.log(`edgecap dev reset measured: ${ms.toFixed(1)}ms`);
      expect(ms).toBeLessThan(500);
      const rows = await dev.db
        .prepare("SELECT id FROM items ORDER BY id")
        .all<{ id: number }>();
      expect(rows.results.map((r) => r.id)).toEqual([1, 2]);
    },
    60_000,
  );

  it(
    "export is deterministic, excludes credentials, and round-trips via import",
    async () => {
      const dev = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        migrations: MIGRATIONS,
        seedSql: SEED,
        seedCredentials: { username: "admin", password: "local-only-pw" },
        env: {},
      });
      handles.push(dev);
      const first = await dev.exportSql();
      const second = await dev.exportSql();
      expect(second).toBe(first);
      expect(first).toContain("CREATE TABLE items");
      expect(first).toContain("teh ''melati''");
      expect(first).not.toContain("_edgecap_local_credentials");
      expect(first).not.toContain("local-only-pw");

      await dev.db.exec("DELETE FROM items");
      await dev.importSql(first);
      const rows = await dev.db
        .prepare("SELECT count(*) AS c FROM items")
        .first<{ c: number }>();
      expect(rows?.c).toBe(2);

      await expect(
        dev.importSql("ATTACH DATABASE 'x.db' AS x;"),
      ).rejects.toThrow(/ATTACH/);
    },
    60_000,
  );

  it(
    "changed applied migration is rejected on reopen",
    async () => {
      const stateDir = await tempDir();
      const dev = await createDev({
        script: WORKER,
        stateDir,
        migrations: MIGRATIONS,
        env: {},
      });
      await dev.dispose();
      await expect(
        createDev({
          script: WORKER,
          stateDir,
          migrations: [
            { name: "0001_init.sql", sql: "CREATE TABLE other (id INTEGER);" },
          ],
          env: {},
        }),
      ).rejects.toThrow(/changed after being applied/);
    },
    60_000,
  );
});

describe("db CLI", () => {
  it("parses flags and rejects missing values", () => {
    expect(parseArgs(["reset", "--state-dir", ".edgecap"])).toEqual({
      command: "reset",
      flags: { "state-dir": ".edgecap" },
    });
    expect(() => parseArgs(["reset", "--state-dir"])).toThrow(/requires/);
  });

  it(
    "reset/export/import round-trip through runCli",
    async () => {
      const root = await tempDir();
      const stateDir = join(root, "state");
      const migrationsDir = join(root, "migrations");
      await mkdir(migrationsDir);
      await writeFile(
        join(migrationsDir, "0001_init.sql"),
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);",
      );
      const seedFile = join(root, "seed.sql");
      await writeFile(seedFile, "INSERT INTO items VALUES (1, 'kopi');");
      const out: string[] = [];
      const io = {
        stdout: (t: string) => out.push(t),
        stderr: (t: string) => out.push(t),
        env: {},
      };
      expect(
        await runCli(
          [
            "reset",
            "--state-dir",
            stateDir,
            "--migrations",
            migrationsDir,
            "--seed",
            seedFile,
          ],
          io,
        ),
      ).toBe(0);
      const dump = join(root, "dump.sql");
      expect(
        await runCli(["export", "--state-dir", stateDir, "--out", dump], io),
      ).toBe(0);
      expect(
        await runCli(["import", "--state-dir", stateDir, "--in", dump], io),
      ).toBe(0);
      expect(out.join("")).toMatch(/reset ok in [\d.]+ms/);
      expect(
        await runCli(["reset", "--state-dir", stateDir], {
          ...io,
          env: { NODE_ENV: "production" },
        }),
      ).toBe(1);
    },
    60_000,
  );
});
