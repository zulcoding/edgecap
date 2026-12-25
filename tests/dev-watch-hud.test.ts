import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  SwapRestoreError,
  WatchSession,
  assertExpandOnlyMigration,
  createDev,
  escapeHtml,
  formatTimingReport,
  percentile,
  renderHudHtml,
  runAlternatingTiming,
  runTimingScenario,
  summarizeTiming,
  swapWorkerWithRestore,
  type BuildOutput,
  type DevHandle,
  type WatchSource,
} from "../packages/dev/src/index.js";

const worker = (label: string) => `
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/api/count") {
      const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM items").first();
      return Response.json({ label: ${JSON.stringify(label)}, n: row.n });
    }
    if (url.pathname === "/api/insert") {
      await env.DB.prepare("INSERT INTO items (name) VALUES (?)")
        .bind(url.searchParams.get("name") ?? "x").run();
      return new Response("inserted");
    }
    return new Response(${JSON.stringify(label)});
  },
};
`;

const MIGRATIONS = [
  {
    name: "0001_init.sql",
    sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);",
  },
];

let dev: DevHandle | undefined;
let stateDir: string | undefined;

async function makeDev(script = worker("v1")): Promise<DevHandle> {
  stateDir = await mkdtemp(join(tmpdir(), "edgecap-watch-"));
  dev = await createDev({
    script,
    stateDir,
    migrations: MIGRATIONS,
    seedSql: "INSERT INTO items (name) VALUES ('seed');",
  });
  return dev;
}

afterEach(async () => {
  await dev?.dispose();
  dev = undefined;
  if (stateDir) await rm(stateDir, { recursive: true, force: true });
  stateDir = undefined;
});

/** Manual fake FS: tests drive change events explicitly. */
function fakeSource(): {
  source: WatchSource;
  emit: (path: string) => void;
  unsubscribed: () => boolean;
} {
  let cb: ((path: string) => void) | null = null;
  let unsub = false;
  return {
    source: {
      subscribe(onChange) {
        cb = onChange;
        return () => {
          unsub = true;
          cb = null;
        };
      },
    },
    emit: (path) => cb?.(path),
    unsubscribed: () => unsub,
  };
}

describe("watcher debounce + build orchestration", () => {
  it("debounces a burst of saves into one build+swap", async () => {
    const fake = fakeSource();
    const builds: string[][] = [];
    const swaps: string[] = [];
    const session = new WatchSession({
      source: fake.source,
      debounceMs: 10,
      build: async (changed) => {
        builds.push([...changed]);
        return { script: worker("v2") };
      },
      swap: async (output) => {
        swaps.push(output.script);
        return { ms: 1 };
      },
    }).start();
    fake.emit("src/a.ts");
    fake.emit("src/b.ts");
    fake.emit("src/a.ts");
    const state = await session.flush();
    expect(builds).toEqual([["src/a.ts", "src/b.ts"]]);
    expect(swaps).toHaveLength(1);
    expect(state.swaps).toBe(1);
    expect(state.lastError).toBeNull();
    session.close();
    expect(fake.unsubscribed()).toBe(true);
  });

  it("error diagnostics keep last-good: no swap, overlay data kept", async () => {
    const fake = fakeSource();
    let swaps = 0;
    const session = new WatchSession({
      source: fake.source,
      debounceMs: 0,
      build: async () => ({
        script: worker("broken"),
        diagnostics: [
          {
            code: "EC101",
            severity: "error" as const,
            message: "auth route with public cache <script>",
            fix: "set cache: 'none'",
            file: "src/app.ts",
            line: 12,
            column: 3,
          },
        ],
      }),
      swap: async () => {
        swaps++;
        return { ms: 1 };
      },
    }).start();
    fake.emit("src/app.ts");
    const state = await session.flush();
    expect(swaps).toBe(0);
    expect(state.lastDiagnostics[0]?.code).toBe("EC101");
    expect(state.lastError).toContain("last-good");
    session.close();
  });

  it("throwing build records failure and never swaps", async () => {
    const fake = fakeSource();
    const session = new WatchSession({
      source: fake.source,
      debounceMs: 0,
      build: async () => {
        throw new Error("checker exploded");
      },
      swap: async () => ({ ms: 1 }),
    }).start();
    fake.emit("src/app.ts");
    const state = await session.flush();
    expect(state.swaps).toBe(0);
    expect(state.lastDiagnostics[0]?.code).toBe("BUILD_FAILED");
    expect(state.lastError).toContain("checker exploded");
    session.close();
  });

  it("discards a stale build when a newer save lands mid-build", async () => {
    const fake = fakeSource();
    const swapped: string[] = [];
    let releaseFirst!: () => void;
    let buildCount = 0;
    const session = new WatchSession({
      source: fake.source,
      debounceMs: 0,
      build: async () => {
        buildCount++;
        if (buildCount === 1) {
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
          return { script: "stale" };
        }
        return { script: "fresh" };
      },
      swap: async (output: BuildOutput) => {
        swapped.push(output.script);
        return { ms: 1 };
      },
    }).start();
    fake.emit("src/a.ts");
    // Let build 1 start, then save again before it finishes.
    await new Promise((resolve) => setTimeout(resolve, 5));
    fake.emit("src/a.ts");
    releaseFirst();
    const state = await session.flush();
    expect(swapped).toEqual(["fresh"]);
    expect(state.staleDiscards).toBe(1);
    expect(state.builds).toBe(2);
    session.close();
  });

  it("stale discard merges batch: edit A then B during A build rebuilds A+B", async () => {
    const fake = fakeSource();
    const builds: string[][] = [];
    const swapped: string[] = [];
    let releaseFirst!: () => void;
    const session = new WatchSession({
      source: fake.source,
      debounceMs: 0,
      build: async (changed) => {
        builds.push([...changed]);
        if (builds.length === 1) {
          await new Promise<void>((resolve) => {
            releaseFirst = resolve;
          });
          return { script: "stale-a-only" };
        }
        return { script: "fresh-a-plus-b" };
      },
      swap: async (output: BuildOutput) => {
        swapped.push(output.script);
        return { ms: 1 };
      },
    }).start();
    fake.emit("src/a.ts");
    await new Promise((resolve) => setTimeout(resolve, 5));
    fake.emit("src/b.ts");
    releaseFirst();
    const state = await session.flush();
    // Incremental fixture must receive A+B, never B alone.
    expect(builds).toEqual([["src/a.ts"], ["src/a.ts", "src/b.ts"]]);
    expect(swapped).toEqual(["fresh-a-plus-b"]);
    expect(state.staleDiscards).toBe(1);
    session.close();
  });

  it("swap restore failure is reported as preview-may-be-down, not last-good", async () => {
    const fake = fakeSource();
    const session = new WatchSession({
      source: fake.source,
      debounceMs: 0,
      build: async () => ({ script: "v2" }),
      swap: async () => {
        throw new SwapRestoreError(
          "reload failed and restoring the last-good worker also failed; preview may be down",
        );
      },
    }).start();
    fake.emit("src/a.ts");
    const state = await session.flush();
    expect(state.lastDiagnostics[0]?.fix).toContain("Preview may be down");
    expect(state.lastDiagnostics[0]?.fix).not.toContain("still serving");
    session.close();
  });
});

describe("hot-swap reload", () => {
  it("swaps handler code in place and preserves D1 rows", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    await handle.fetch("/api/insert?name=kept");
    const before = await (await handle.fetch("/api/count")).json();
    expect(before).toEqual({ label: "v1", n: 2 });

    const result = await handle.reload(worker("v2"));
    expect(result.kind).toBe("handler");
    expect(result.ms).toBeGreaterThan(0);

    const after = await (await handle.fetch("/api/count")).json();
    expect(after).toEqual({ label: "v2", n: 2 });
  });

  it("schema reload applies new migrations before swapping", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    const v2 = `
export default {
  async fetch(req, env) {
    const row = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM tags").first();
    const items = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM items").first();
    return Response.json({ tags: row.n, items: items.n });
  },
};`;
    const result = await handle.reload(v2, {
      migrations: [
        ...MIGRATIONS,
        {
          name: "0002_tags.sql",
          sql: "CREATE TABLE tags (id INTEGER PRIMARY KEY);",
        },
      ],
    });
    expect(result.kind).toBe("schema");
    // Schema-only hot migration: new table exists, no DML backfill.
    expect(await (await handle.fetch("/api/anything")).json()).toEqual({
      tags: 0,
      items: 1,
    });
    // Reset after schema reload re-applies current migrations.
    await handle.reset();
    expect(await (await handle.fetch("/api/anything")).json()).toEqual({
      tags: 0,
      items: 1,
    });
  });

  it("failed schema reload keeps last-good worker serving", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    await expect(
      handle.reload(worker("v2"), {
        migrations: [
          ...MIGRATIONS,
          { name: "0002_bad.sql", sql: "CREATE TABLE broken (" },
        ],
      }),
    ).rejects.toThrow();
    const res = await handle.fetch("/api/count");
    expect(await res.json()).toEqual({ label: "v1", n: 1 });
    expect(handle.hud().diagnostics?.[0]?.code).toBe("RELOAD_FAILED");
    // Retry with a fixed migration resumes (ledger-skips applied).
    const ok = await handle.reload(worker("v2"), {
      migrations: [
        ...MIGRATIONS,
        { name: "0002_bad.sql", sql: "CREATE TABLE fixed (id INTEGER);" },
      ],
    });
    expect(ok.kind).toBe("schema");
    expect(await (await handle.fetch("/api/count")).json()).toEqual({
      label: "v2",
      n: 1,
    });
  });

  it("syntax-broken reload rejects and last-good keeps serving", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    await expect(
      handle.reload("export default { async fetch( { syntax error"),
    ).rejects.toThrow();
    expect(await (await handle.fetch("/api/count")).json()).toEqual({
      label: "v1",
      n: 1,
    });
    // And a subsequent good reload still works.
    await handle.reload(worker("v2"));
    expect(await (await handle.fetch("/")).text()).toBe("v2");
  });

  it("fetch during reload waits out the swap, never half-swapped", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    const reloadPromise = handle.reload(worker("v2"));
    const fetchPromise = handle.fetch("/api/count");
    const [, res] = await Promise.all([reloadPromise, fetchPromise]);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(["v1", "v2"]).toContain(body.label);
    expect(body.n).toBe(1);
  });

  it("watch() rebuilds via injected build and swaps; bad build keeps v1", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    const fake = fakeSource();
    let next: BuildOutput = { script: worker("v2") };
    const session = handle.watch({
      source: fake.source,
      debounceMs: 0,
      build: async () => next,
    });
    fake.emit("src/app.ts");
    await session.flush();
    expect(await (await handle.fetch("/")).text()).toBe("v2");

    next = {
      script: worker("v3"),
      diagnostics: [
        { severity: "error", code: "EC103", message: "SQL interpolation" },
      ],
    };
    fake.emit("src/app.ts");
    await session.flush();
    expect(await (await handle.fetch("/")).text()).toBe("v2");
    const hud = await (await handle.fetch("/__edgecap/hud?format=json")).json();
    expect(hud.diagnostics[0].code).toBe("EC103");
    expect(hud.watch.swaps).toBe(1);
    session.close();
  });

  it("real fs watcher picks up a file change", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    const dir = await mkdtemp(join(tmpdir(), "edgecap-watch-src-"));
    try {
      const file = join(dir, "app.ts");
      await writeFile(file, "v1");
      let builds = 0;
      const session = handle.watch({
        paths: [dir],
        debounceMs: 10,
        build: async () => {
          builds++;
          return { script: worker(`build-${builds}`) };
        },
      });
      await writeFile(file, "v2");
      // Poll briefly: fs.watch delivery timing is OS-dependent.
      const deadline = Date.now() + 5_000;
      while (session.state().swaps === 0 && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      expect(session.state().swaps).toBeGreaterThanOrEqual(1);
      expect(await (await handle.fetch("/")).text()).toMatch(/^build-\d+$/);
      session.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("expand-only migration admission + swap boundary", () => {
  const mig = (sql: string) => ({ name: "0002_change.sql", sql });

  it("admits expand-only statements (strings/comments are not verbs)", () => {
    for (const sql of [
      "CREATE TABLE tags (id INTEGER PRIMARY KEY);",
      "CREATE UNIQUE INDEX tags_id ON tags(id); CREATE VIEW tag_ids AS SELECT id FROM tags;",
      "ALTER TABLE items ADD COLUMN note TEXT;",
      "ALTER TABLE items ADD COLUMN flag INTEGER NOT NULL DEFAULT 0;",
      "CREATE TABLE notes (body TEXT DEFAULT 'DROP TABLE items; DELETE'); -- DROP TABLE items",
    ]) {
      expect(() => assertExpandOnlyMigration(mig(sql)), sql).not.toThrow();
    }
  });

  it("rejects destructive/contract statements with diagnostics", () => {
    for (const sql of [
      "DROP TABLE items;",
      "DELETE FROM items;",
      "UPDATE items SET name = 'x';",
      "REPLACE INTO items (id, name) VALUES (1, 'x');",
      "INSERT INTO items (id, name) VALUES (1, 'x');",
      "INSERT INTO tags DEFAULT VALUES;",
      "INSERT OR IGNORE INTO tags (id) VALUES (1) ON CONFLICT(id) DO NOTHING;",
      "CREATE TABLE copy AS SELECT * FROM items;",
      "INSERT OR REPLACE INTO items (id, name) VALUES (1, 'x');",
      "INSERT INTO items (id, name) VALUES (1, 'x') ON CONFLICT(id) DO UPDATE SET name = 'y';",
      "ALTER TABLE items DROP COLUMN name;",
      "ALTER TABLE items RENAME TO things;",
      "ALTER TABLE items ADD COLUMN req TEXT NOT NULL;",
      "ALTER TABLE items ADD COLUMN code TEXT UNIQUE;",
      "CREATE TRIGGER trg AFTER INSERT ON items BEGIN DELETE FROM items; END;",
      "WITH gone AS (SELECT id FROM items) DELETE FROM items;",
      "PRAGMA foreign_keys=OFF;",
      "INSERT INTO _edgecap_migrations (name, sha256) VALUES ('x', 'y');",
      "CREATE VIRTUAL TABLE docs USING fts5(body);",
      "VACUUM;",
    ]) {
      expect(() => assertExpandOnlyMigration(mig(sql)), sql).toThrow(
        /0002_change\.sql statement 1 rejected before any migration write:.*expand-only.*reset\(\)/s,
      );
    }
  });

  it("refresh failure after setOptions restores last-good; restore failure is honest", async () => {
    const calls: string[] = [];
    let refreshes = 0;
    await expect(
      swapWorkerWithRestore({
        apply: async () => void calls.push("apply-new"),
        refresh: async () => {
          calls.push("refresh");
          if (++refreshes === 1) throw new Error("bindings refresh failed");
        },
        restore: async () => void calls.push("restore-last-good"),
      }),
    ).rejects.toThrow("bindings refresh failed");
    expect(calls).toEqual([
      "apply-new",
      "refresh",
      "restore-last-good",
      "refresh",
    ]);

    const down = swapWorkerWithRestore({
      apply: async () => {},
      refresh: async () => {
        throw new Error("refresh down");
      },
      restore: async () => {
        throw new Error("restore down");
      },
    });
    await expect(down).rejects.toBeInstanceOf(SwapRestoreError);
    await expect(down).rejects.toThrow(/preview may be down/);
  });

  it("destructive migration rejected before writes; failed swap keeps rows + last-good", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    await handle.fetch("/api/insert?name=kept");
    // Destructive later migration must not let the earlier expand
    // migration commit, and must not touch local rows or the worker.
    await expect(
      handle.reload(worker("v2"), {
        migrations: [
          ...MIGRATIONS,
          { name: "0002_extra.sql", sql: "CREATE TABLE extra (id INTEGER);" },
          { name: "0003_drop.sql", sql: "DROP TABLE items;" },
        ],
      }),
    ).rejects.toThrow(/0003_drop\.sql.*expand-only/s);
    expect(await (await handle.fetch("/api/count")).json()).toEqual({
      label: "v1",
      n: 2,
    });
    const extra = await handle.db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='extra'",
      )
      .first();
    expect(extra).toBeNull();
    expect(handle.hud().diagnostics?.[0]?.fix).toContain("still serving");

    // Expand migration + invalid script: migration may commit (safe
    // for last-good), rows survive, last-good keeps serving, and a
    // fixed retry ledger-skips the applied migration.
    const expand = [
      ...MIGRATIONS,
      {
        name: "0002_note.sql",
        sql: "ALTER TABLE items ADD COLUMN note TEXT;",
      },
    ];
    await expect(
      handle.reload("export default { async fetch( { broken", {
        migrations: expand,
      }),
    ).rejects.toThrow();
    expect(await (await handle.fetch("/api/count")).json()).toEqual({
      label: "v1",
      n: 2,
    });
    const ok = await handle.reload(worker("v2"), { migrations: expand });
    expect(ok.kind).toBe("schema");
    expect(await (await handle.fetch("/api/count")).json()).toEqual({
      label: "v2",
      n: 2,
    });
  });

  it("plain INSERT rejected: ON CONFLICT REPLACE policy / INSERT trigger cannot eat rows", { timeout: 30_000 }, async () => {
    // Existing schema where a plain duplicate INSERT would REPLACE
    // the pre-existing row, plus a trigger that deletes on INSERT
    // into another table. Hot migration INSERT + invalid script
    // must leave exact previous rows and last-good serving.
    stateDir = await mkdtemp(join(tmpdir(), "edgecap-watch-"));
    dev = await createDev({
      script: worker("v1"),
      stateDir,
      migrations: [
        {
          name: "0001_init.sql",
          sql:
            "CREATE TABLE items (id INTEGER PRIMARY KEY ON CONFLICT REPLACE, name TEXT NOT NULL);" +
            "CREATE TABLE audit (id INTEGER PRIMARY KEY);" +
            "CREATE TRIGGER audit_wipe AFTER INSERT ON audit " +
            "BEGIN DELETE FROM items; END;",
        },
      ],
      seedSql: "INSERT INTO items (id, name) VALUES (1, 'seed');",
    });
    const handle = dev;
    const rows = async () =>
      (
        await handle.db
          .prepare("SELECT id, name FROM items ORDER BY id")
          .all()
      ).results;
    expect(await rows()).toEqual([{ id: 1, name: "seed" }]);

    for (const sql of [
      // Duplicate PK: REPLACE policy would overwrite 'seed'.
      "INSERT INTO items (id, name) VALUES (1, 'overwritten');",
      // Trigger target: INSERT would delete every items row.
      "INSERT INTO audit (id) VALUES (1);",
    ]) {
      await expect(
        handle.reload("export default { async fetch( { broken", {
          migrations: [
            {
              name: "0001_init.sql",
              sql:
                "CREATE TABLE items (id INTEGER PRIMARY KEY ON CONFLICT REPLACE, name TEXT NOT NULL);" +
                "CREATE TABLE audit (id INTEGER PRIMARY KEY);" +
                "CREATE TRIGGER audit_wipe AFTER INSERT ON audit " +
                "BEGIN DELETE FROM items; END;",
            },
            { name: "0002_backfill.sql", sql },
          ],
        }),
        sql,
      ).rejects.toThrow(/0002_backfill\.sql.*INSERT.*schema-only/s);
      expect(await rows()).toEqual([{ id: 1, name: "seed" }]);
      expect(await (await handle.fetch("/api/count")).json()).toEqual({
        label: "v1",
        n: 1,
      });
    }
  });
});

describe("quota HUD", () => {
  it("serves escaped HTML with estimate label and request rows", { timeout: 30_000 }, async () => {
    const handle = await makeDev();
    await handle.fetch("/api/count");
    await handle.fetch("/%3Cscript%3Ealert(1)%3C/script%3E");
    const res = await handle.fetch("/__edgecap/hud");
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const html = await res.text();
    expect(html).toContain("not Cloudflare billing");
    expect(html).toContain("/api/count");
    expect(html).not.toContain("<script>alert(1)</script>");
    // HUD/quota endpoints themselves are not recorded as requests.
    const json = await (await handle.fetch("/__edgecap/hud?format=json")).json();
    expect(json.estimate).toBe(true);
    expect(json.notBilling).toBe(true);
    const paths = json.quota.lastRequests.map(
      (r: { path: string }) => r.path,
    );
    expect(paths).not.toContain("/__edgecap/hud");
    expect(json.timings[0].kind).toBe("cold");
    expect(json.timings[0].scope).toBe("reload-only");
    expect(json.timings[0].verdict).toBe("not-a-gate");
  });

  it("renderHudHtml escapes diagnostics and paths", () => {
    const html = renderHudHtml({
      quota: {
        estimate: true,
        limits: {
          workerRequestsPerDay: 100_000,
          externalSubrequestsPerRequest: 50,
          internalSubrequestsPerRequest: 1_000,
          kvWritesPerDay: 1_000,
          kvReadsPerDay: 100_000,
          d1RowsReadPerDay: 5_000_000,
          d1RowsWrittenPerDay: 100_000,
        },
        totals: {
          d1Queries: 0,
          d1RowsRead: 0,
          d1RowsWritten: 0,
          rowsReadPartial: false,
          kvReads: 0,
          kvWrites: 0,
          kvDeletes: 0,
          cacheApiCalls: 0,
          fetchCalls: 0,
          internalSubrequests: 0,
          externalSubrequests: 0,
          maxRepeatedSql: 0,
          backgroundTasks: 0,
          telemetryPartial: false,
          workerRequests: 1,
          staticFreeRequests: 0,
          kvWritesSession: 0,
        },
        lastRequests: [
          {
            id: 1,
            method: "GET",
            path: "/<img src=x onerror=alert(1)>",
            kind: "worker",
            status: 200,
            durationMs: 1,
            workerQuota: 1,
            counts: {
              d1Queries: 0,
              d1RowsRead: 0,
              d1RowsWritten: 0,
              rowsReadPartial: false,
              kvReads: 0,
              kvWrites: 0,
              kvDeletes: 0,
              cacheApiCalls: 0,
              fetchCalls: 0,
              internalSubrequests: 0,
              externalSubrequests: 0,
              maxRepeatedSql: 0,
              backgroundTasks: 0,
              telemetryPartial: false,
            },
            flags: [],
            budgetExceeded: [],
          },
        ],
      },
      diagnostics: [
        {
          code: "EC101",
          severity: "error",
          message: "<b>boom</b>",
          file: "src/<app>.ts",
          line: 3,
          column: 1,
        },
      ],
      timings: [
        summarizeTiming("handler", Array.from({ length: 10 }, () => 1), {
          scope: "reload-only",
        }),
      ],
    });
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<b>boom</b>");
    expect(html).toContain("src/&lt;app&gt;.ts:3:1");
    expect(html).toContain("reload-only");
    expect(html).toContain("not a PRD change-to-correct-response gate");
    expect(html).toContain("not-a-gate");
    expect(html).not.toContain(">pass<");
    expect(escapeHtml(`a&<>"'`)).toBe("a&amp;&lt;&gt;&quot;&#39;");
  });
});

describe("timing math + honest verdicts", () => {
  it("percentile is nearest-rank", () => {
    const sorted = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
    expect(percentile(sorted, 50)).toBe(50);
    expect(percentile(sorted, 95)).toBe(100);
    expect(percentile(sorted, 100)).toBe(100);
    expect(() => percentile([], 50)).toThrow();
  });

  it("fewer than 10 samples can never pass, however fast", () => {
    const s = summarizeTiming("handler", [1, 1, 1]);
    expect(s.verdict).toBe("insufficient-data");
    expect(formatTimingReport([s])).toContain("shared machine");
    expect(formatTimingReport([s])).toContain("need >=10 runs");
  });

  it("reload-only samples never produce a PRD gate verdict", () => {
    const fast = Array.from({ length: 10 }, () => 1);
    const reloadOnly = summarizeTiming("handler", fast, {
      scope: "reload-only",
    });
    expect(reloadOnly.scope).toBe("reload-only");
    expect(reloadOnly.verdict).toBe("not-a-gate");
    const report = formatTimingReport([reloadOnly]);
    expect(report).toContain("reload-only");
    expect(report).toContain("excludes FS watch/debounce/build/verified fetch");
    expect(report).toContain("not a PRD change-to-correct-response gate");
    expect(report).not.toContain("verdict=pass");
    // Same numbers as a verified scenario do gate.
    expect(summarizeTiming("handler", fast).verdict).toBe("pass");
    expect(summarizeTiming("handler", fast).scope).toBe("verified-scenario");
  });

  it("verdicts: stretch/pass/fail/kill against thresholds", () => {
    const ten = (v: number) => Array.from({ length: 10 }, () => v);
    expect(summarizeTiming("cold", ten(1_500)).verdict).toBe("stretch-pass");
    expect(summarizeTiming("cold", ten(2_200)).verdict).toBe("pass");
    expect(summarizeTiming("cold", ten(2_600)).verdict).toBe("fail");
    expect(summarizeTiming("handler", ten(299)).verdict).toBe("pass");
    expect(summarizeTiming("handler", ten(300)).verdict).toBe("fail");
    expect(summarizeTiming("handler", ten(801)).verdict).toBe("kill");
    expect(summarizeTiming("schema", ten(499)).verdict).toBe("pass");
    expect(summarizeTiming("schema", ten(900)).verdict).toBe("kill");
    const mixed = summarizeTiming(
      "handler",
      [10, 20, 30, 40, 50, 60, 70, 80, 90, 1_000],
    );
    expect(mixed.p50Ms).toBe(50);
    expect(mixed.p95Ms).toBe(1_000);
    expect(mixed.verdict).toBe("kill");
  });

  it("runTimingScenario + alternating interleave arms", async () => {
    const order: string[] = [];
    const result = await runAlternatingTiming(
      "handler",
      10,
      async () => {
        order.push("a");
      },
      async () => {
        order.push("b");
      },
    );
    expect(order.join("")).toBe("ab".repeat(10));
    expect(result.candidate.count).toBe(10);
    expect(result.baseline.count).toBe(10);
    expect(typeof result.worseThanBaseline).toBe("boolean");

    let runs = 0;
    const summary = await runTimingScenario("handler", 10, async (i) => {
      runs++;
      expect(i).toBe(runs - 1);
    });
    expect(summary.count).toBe(10);
    await expect(runTimingScenario("handler", 0, async () => {})).rejects.toThrow();
  });

  it("measured handler reload: alternating v1/v2, correct response each run", async () => {
    const handle = await makeDev();
    const summary = await runTimingScenario("handler", 10, async (i) => {
      const label = i % 2 === 0 ? "v2" : "v1";
      await handle.reload(worker(label));
      const body = await (await handle.fetch("/api/count")).json();
      // Correct-response proof: new label, seed row still there.
      expect(body).toEqual({ label, n: 1 });
    });
    // Report only: shared-machine numbers are not asserted as a gate.
    console.log(formatTimingReport([summary]));
    expect(summary.count).toBe(10);
    expect(summary.p95Ms).toBeGreaterThan(0);
    const hudTimings = handle.hud().timings ?? [];
    const handler = hudTimings.find((t) => t.kind === "handler");
    expect(handler?.count).toBe(10);
    // HUD samples are reload-only even at n=10: no PRD gate verdict.
    expect(handler?.scope).toBe("reload-only");
    expect(handler?.verdict).toBe("not-a-gate");
    // 10 real workerd reloads on a shared VM outlast the 5s default.
  }, 60_000);
});
