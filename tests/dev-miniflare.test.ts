import { createHash } from "node:crypto";
import { access, mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  LocalOnlyError,
  assertLocalOnly,
  createDev,
  loadMigrations,
  sortMigrations,
  splitSql,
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

      const attachBody = "ATTACH DATABASE 'x.db' AS x;\n";
      const attachDigest = createHash("sha256").update(attachBody).digest("hex");
      const attachBytes = new TextEncoder().encode(attachBody).length;
      await expect(
        dev.importSql(
          `-- edgecap-export v1 sha256:${attachDigest} bytes:${attachBytes}\n` +
            attachBody +
            `-- edgecap-export-end sha256:${attachDigest} bytes:${attachBytes}\n`,
        ),
      ).rejects.toThrow(/ATTACH/);
      // Arbitrary SQL without envelope is not a backup format.
      await expect(dev.importSql("SELECT 1;")).rejects.toThrow(/envelope/);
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
      // Repeat reset with plain-INSERT seed: reopen must not reseed
      // (duplicate key), reset itself reseeds cleanly.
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

describe("Dot R1 regressions", () => {
  it("splitSql handles quotes, comments, trigger and CASE bodies", () => {
    expect(
      splitSql(
        "INSERT INTO t VALUES ('a;--b'); -- comment ;\n" +
          "CREATE TRIGGER trg AFTER INSERT ON t BEGIN " +
          "UPDATE t SET x = CASE WHEN x > 1 THEN 2 ELSE 3 END; " +
          "INSERT INTO log VALUES ('done;'); END; SELECT 1;",
      ),
    ).toHaveLength(3);
  });

  it(
    "injected env cannot loosen the real-environment guard",
    async () => {
      const stateDir = join(await tempDir(), "state");
      const prior = process.env.NODE_ENV;
      process.env.NODE_ENV = "production";
      try {
        await expect(
          createDev({ script: WORKER, stateDir, env: {} }),
        ).rejects.toThrow(LocalOnlyError);
      } finally {
        if (prior === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = prior;
      }
      // Guard fires before mkdir/start.
      await expect(access(stateDir)).rejects.toThrow();
    },
    60_000,
  );

  it(
    "invalid import preserves prior rows and schema",
    async () => {
      const dev = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        migrations: MIGRATIONS,
        seedSql: SEED,
        env: {},
      });
      handles.push(dev);
      await expect(
        dev.importSql("CREATE TABLE items (id INTEGER PRIMARY KEY); INSERT INTO items VALUES (1); INSERT INTO items VALUES (1);"),
      ).rejects.toThrow(/existing local data unchanged/);
      await expect(dev.importSql("CREATE TABLE broken (")).rejects.toThrow(
        /unchanged/,
      );
      const rows = await dev.db
        .prepare("SELECT id, name FROM items ORDER BY id")
        .all<{ id: number; name: string }>();
      expect(rows.results).toEqual([
        { id: 1, name: "kopi" },
        { id: 2, name: "teh 'melati'" },
      ]);
    },
    60_000,
  );

  it(
    "export/import round-trips index, FK, view, trigger, WITHOUT ROWID",
    async () => {
      const schema = [
        {
          name: "0001_schema.sql",
          sql: [
            "CREATE TABLE parent (id INTEGER PRIMARY KEY, sku TEXT);",
            "CREATE UNIQUE INDEX parent_sku ON parent(sku);",
            "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id), label TEXT);",
            "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;",
            "CREATE TABLE audit (n INTEGER);",
            "CREATE VIEW parent_view AS SELECT id, sku FROM parent;",
            "CREATE TRIGGER child_ai AFTER INSERT ON child BEGIN INSERT INTO audit VALUES (NEW.id); END;",
          ].join("\n"),
        },
      ];
      const seed =
        "INSERT INTO parent VALUES (1, 'SKU-1');" +
        "INSERT INTO child VALUES (10, 1, 'anak');" +
        "INSERT INTO kv VALUES ('b', '2'), ('a', '1');";
      const dev = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        migrations: schema,
        seedSql: seed,
        env: {},
      });
      handles.push(dev);
      const dump = await dev.exportSql();
      expect(dump).toContain("CREATE UNIQUE INDEX parent_sku");
      expect(dump).toContain("CREATE VIEW parent_view");
      expect(dump).toContain("CREATE TRIGGER child_ai");
      expect(dump).toContain("WITHOUT ROWID");
      // Wipe via reset with no seed would lose schema; instead import
      // into a fresh dev and verify objects + rows + trigger behavior.
      const dev2 = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        env: {},
      });
      handles.push(dev2);
      await dev2.importSql(dump);
      const kv = await dev2.db
        .prepare("SELECT k, v FROM kv ORDER BY k")
        .all<{ k: string; v: string }>();
      expect(kv.results).toEqual([
        { k: "a", v: "1" },
        { k: "b", v: "2" },
      ]);
      const view = await dev2.db
        .prepare("SELECT sku FROM parent_view")
        .all<{ sku: string }>();
      expect(view.results).toEqual([{ sku: "SKU-1" }]);
      await dev2.db.exec("INSERT INTO child VALUES (11, 1, 'lagi')");
      const audit = await dev2.db
        .prepare("SELECT n FROM audit ORDER BY n")
        .all<{ n: number }>();
      // Seed child insert fired trigger pre-export (10), import must not
      // refire it, new insert fires once (11).
      expect(audit.results.map((r) => r.n)).toEqual([10, 11]);
      await expect(
        dev2.db.exec("INSERT INTO parent VALUES (2, 'SKU-1')"),
      ).rejects.toThrow();
    },
    60_000,
  );

  it(
    "reset clears views/triggers so migrations recreate them",
    async () => {
      const dev = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        migrations: [
          {
            name: "0001_view.sql",
            sql:
              "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);" +
              "CREATE VIEW item_names AS SELECT name FROM items;",
          },
        ],
        seedSql: "INSERT INTO items VALUES (1, 'kopi');",
        env: {},
      });
      handles.push(dev);
      await dev.reset();
      await dev.reset();
      const rows = await dev.db
        .prepare("SELECT name FROM item_names")
        .all<{ name: string }>();
      expect(rows.results).toEqual([{ name: "kopi" }]);
    },
    60_000,
  );

  it(
    "seed runs on fresh init and reset only, not on reopen",
    async () => {
      const stateDir = await tempDir();
      const plainSeed = "INSERT INTO items (id, name) VALUES (1, 'kopi');";
      const mig = [
        {
          name: "0001_init.sql",
          sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);",
        },
      ];
      const dev = await createDev({
        script: WORKER,
        stateDir,
        migrations: mig,
        seedSql: plainSeed,
        env: {},
      });
      await dev.db.exec("UPDATE items SET name = 'edited' WHERE id = 1");
      await dev.dispose();
      // Reopen: plain-INSERT seed must not rerun (no duplicate key,
      // edited row preserved).
      const reopened = await createDev({
        script: WORKER,
        stateDir,
        migrations: mig,
        seedSql: plainSeed,
        env: {},
      });
      handles.push(reopened);
      const rows = await reopened.db
        .prepare("SELECT name FROM items WHERE id = 1")
        .all<{ name: string }>();
      expect(rows.results).toEqual([{ name: "edited" }]);
      await reopened.reset();
      const afterReset = await reopened.db
        .prepare("SELECT name FROM items WHERE id = 1")
        .all<{ name: string }>();
      expect(afterReset.results).toEqual([{ name: "kopi" }]);
    },
    60_000,
  );

  it(
    "failed migration rolls back atomically and failed start disposes",
    async () => {
      const stateDir = await tempDir();
      await expect(
        createDev({
          script: WORKER,
          stateDir,
          migrations: [
            {
              name: "0001_bad.sql",
              sql: "CREATE TABLE t (id INTEGER); INSERT INTO missing VALUES (1);",
            },
          ],
          env: {},
        }),
      ).rejects.toThrow();
      // Same name, fixed SQL: ledger must have no partial entry and
      // table t must not exist from the rolled-back attempt.
      const dev = await createDev({
        script: WORKER,
        stateDir,
        migrations: [
          { name: "0001_bad.sql", sql: "CREATE TABLE t (id INTEGER);" },
        ],
        seedSql: "INSERT INTO t VALUES (7);",
        env: {},
      });
      handles.push(dev);
      const tables = await dev.db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type='table' AND name='t'",
        )
        .all<{ name: string }>();
      expect(tables.results).toEqual([{ name: "t" }]);
      // Init marker was absent after the failed first start, so the
      // retry actually seeds (ledger existence alone must not skip).
      const seeded = await dev.db
        .prepare("SELECT id FROM t")
        .all<{ id: number }>();
      expect(seeded.results).toEqual([{ id: 7 }]);
    },
    60_000,
  );
});

describe("Dot R2 regressions", () => {
  it(
    "statement-boundary truncation and tampering preserve old data",
    async () => {
      const dev = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        migrations: MIGRATIONS,
        seedSql: SEED,
        env: {},
      });
      handles.push(dev);
      const dump = await dev.exportSql();
      // Truncate exactly after the first complete CREATE TABLE:
      // syntactically valid, but envelope hash/length must reject.
      const cut = dump.indexOf(";", dump.indexOf("CREATE TABLE")) + 1;
      await expect(dev.importSql(dump.slice(0, cut))).rejects.toThrow(
        /unchanged/,
      );
      // Tamper one byte inside the body, keep envelope intact.
      const tampered = dump.replace("'kopi'", "'kopx'");
      await expect(dev.importSql(tampered)).rejects.toThrow(/unchanged/);
      const rows = await dev.db
        .prepare("SELECT id, name FROM items ORDER BY id")
        .all<{ id: number; name: string }>();
      expect(rows.results).toEqual([
        { id: 1, name: "kopi" },
        { id: 2, name: "teh 'melati'" },
      ]);
    },
    60_000,
  );

  it(
    "BLOB columns round-trip storage class and bytes incl zero/empty",
    async () => {
      const mig = [
        {
          name: "0001_blob.sql",
          sql: "CREATE TABLE files (id INTEGER PRIMARY KEY, data BLOB);",
        },
      ];
      const seed =
        "INSERT INTO files VALUES (1, X'00ff10'), (2, X''), (3, X'deadbeef');";
      const dev = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        migrations: mig,
        seedSql: seed,
        env: {},
      });
      handles.push(dev);
      const before = await dev.db
        .prepare("SELECT id, typeof(data) AS t, hex(data) AS h FROM files ORDER BY id")
        .all<{ id: number; t: string; h: string }>();
      expect(before.results).toEqual([
        { id: 1, t: "blob", h: "00FF10" },
        { id: 2, t: "blob", h: "" },
        { id: 3, t: "blob", h: "DEADBEEF" },
      ]);
      const dump = await dev.exportSql();
      expect(dump).toContain("X'00ff10'");
      const dev2 = await createDev({
        script: WORKER,
        stateDir: await tempDir(),
        env: {},
      });
      handles.push(dev2);
      await dev2.importSql(dump);
      const after = await dev2.db
        .prepare("SELECT id, typeof(data) AS t, hex(data) AS h FROM files ORDER BY id")
        .all<{ id: number; t: string; h: string }>();
      expect(after.results).toEqual(before.results);
    },
    60_000,
  );

  it(
    "failed initial seed retries and seeds once, then preserves edits",
    async () => {
      const stateDir = await tempDir();
      const mig = [
        {
          name: "0001_init.sql",
          sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);",
        },
      ];
      await expect(
        createDev({
          script: WORKER,
          stateDir,
          migrations: mig,
          seedSql: "INSERT INTO missing VALUES (1);",
          env: {},
        }),
      ).rejects.toThrow();
      const dev = await createDev({
        script: WORKER,
        stateDir,
        migrations: mig,
        seedSql: "INSERT INTO items VALUES (1, 'kopi');",
        env: {},
      });
      await dev.db.exec("UPDATE items SET name='edited' WHERE id=1");
      await dev.dispose();
      const reopened = await createDev({
        script: WORKER,
        stateDir,
        migrations: mig,
        seedSql: "INSERT INTO items VALUES (1, 'kopi');",
        env: {},
      });
      handles.push(reopened);
      const rows = await reopened.db
        .prepare("SELECT name FROM items WHERE id=1")
        .all<{ name: string }>();
      expect(rows.results).toEqual([{ name: "edited" }]);
    },
    60_000,
  );
});
