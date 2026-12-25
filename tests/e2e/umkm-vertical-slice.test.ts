/**
 * Local e2e vertical slice (issues #7/#13 context) — NO live Cloudflare.
 *
 * One deterministic pass through the whole local pipeline:
 *   fixture contract app (tests/fixtures/umkm-e2e)
 *     -> checker checkSourceFiles
 *     -> compiler extractManifest
 *     -> compiler emitWorker
 *     -> dev createDev (embedded Miniflare, local D1, template migrations+seed)
 *     -> HTTP catalog/search/product/inquiry-honeypot/admin-status/owner-denied
 *     -> quota diagnostics (handle.quota + GET /__edgecap/quota)
 *     -> export ZIP (sanitized) -> import into a fresh local DB
 *     -> catalog intact, sessions/hashes absent
 *
 * Known integration gaps are asserted EXPLICITLY (expected-failure
 * style) so this suite stays green while naming exactly what is not
 * yet true; when a gap closes, its assertion flips and forces an
 * update here:
 *
 * GAP-1 checker vs emitter handler form: checker safe mode requires
 *   inline route handlers (EC110); the emitter requires named
 *   exported handlers and rejects inline ones. No source form
 *   satisfies both today. This fixture uses the emitter form, so
 *   checker-safe-mode reports EC110 per route and nothing else.
 * GAP-2 CLOSED by issue #10: compiled validators serve
 *   search/detail/inquiry over HTTP; assertions below expect real
 *   200 bodies, unknown slug 404, honeypot fake-ok storing nothing.
 * GAP-3 dev single-script: createDev takes one script string; the
 *   generated worker imports handler/validator sibling modules.
 *   This harness assembles a single-file bundle (transpiled handlers
 *   + contract sql/fail + compiled validators + generated worker with
 *   import lines removed) — the bundling a CLI (#19) must own.
 * GAP-4 auth binding: dev has no way to provide env.EDGECAP_AUTH.
 *   Unauthenticated owner requests still 401 before the binding is
 *   consulted, but no authenticated session path can be exercised
 *   locally until dev accepts an auth resolver binding.
 * GAP-6 export manifest guard: assertSafeManifest rejects any key
 *   matching /password/i at any depth, including a schema field
 *   named passwordLogin. Fixture uses loginMode; a real app with
 *   such a field name cannot export its manifest today.
 * GAP-5 template factory: template-umkm exports createUmkmApp(repo)
 *   with inline handlers; the fixture mirrors its routes/schema in
 *   static form. Template migrations/seed shape are reused as-is.
 *
 * Timing is reported (console) but never gated: shared CI machines
 * make reload/cold numbers indicative only.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { checkSourceFiles } from "../../packages/checker/src/index.js";
import { emitWorker, extractManifest } from "../../packages/compiler/src/index.js";
import { createDev, type DevHandle } from "../../packages/dev/src/index.js";
import {
  EXPORTABLE_TABLES,
  exportAppZip,
  importAppZip,
  type SqlRow,
} from "../../packages/export/src/index.js";
import { CORE_MIGRATIONS } from "../../packages/template-umkm/src/index.js";

// Vitest runs from the repo root (pnpm test); CI does the same.
const repoRoot = process.cwd();
const fixtureDir = join(repoRoot, "tests/fixtures/umkm-e2e/src");

const SESSION_MARKER = "e2e-session-token-hash-marker";
const PASSWORD_MARKER = "e2e-password-hash-marker";

const SEED_SQL = `
INSERT INTO users (id, email, role, password_hash, created_at)
  VALUES ('owner-1', 'owner@local.test', 'owner', '${PASSWORD_MARKER}', 1700000000);
INSERT INTO sessions (token_hash, user_id, created_at, expires_at, revoked_at)
  VALUES ('${SESSION_MARKER}', 'owner-1', 1700000000, 1893456000, NULL);
INSERT INTO categories (id, slug, name, sort_order, created_at)
  VALUES ('cat-1', 'minuman', 'Minuman', 1, 1700000000);
INSERT INTO products
  (id, owner_id, category_id, slug, name, name_lower, description,
   price_minor, stock, status, media_id, created_at, updated_at)
  VALUES
  ('prod-1', 'owner-1', 'cat-1', 'kopi-arabika', 'Kopi Arabika', 'kopi arabika',
   'Biji kopi pilihan', 8500000, 12, 'published', NULL, 1700000100, 1700000100),
  ('prod-2', 'owner-1', 'cat-1', 'teh-melati', 'Teh Melati', 'teh melati',
   'Teh wangi melati', 2500000, 30, 'published', NULL, 1700000200, 1700000200),
  ('prod-3', 'owner-1', NULL, 'draft-rahasia', 'Draft Rahasia', 'draft rahasia',
   'Belum terbit', 1000, 1, 'draft', NULL, 1700000300, 1700000300);
INSERT INTO site_settings (key, value) VALUES ('site_name', 'Toko E2E');
`;

let handles: DevHandle[] = [];
let dirs: string[] = [];

afterEach(async () => {
  for (const h of handles) await h.dispose();
  handles = [];
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  dirs = [];
});

/** Fixture imports the contract by relative path for repo typecheck;
 *  checker/extractor key on the published specifier. Normalize like a
 *  bundler alias would. */
function normalizeSpecifier(source: string): string {
  return source.replaceAll(
    "../../../../packages/contract/src/index.js",
    "@edgecap/contract",
  );
}

function transpile(source: string): string {
  return ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
}

/** Strip import lines and export keywords for single-file assembly. */
function inlineModule(source: string): string {
  return transpile(source)
    .replace(/^import[\s\S]*?;\s*$/gm, "")
    .replace(/^export\s+(?=(?:async\s+)?function|const|let|class)/gm, "")
    .replace(/^export\s*\{[^}]*\};?\s*$/gm, "");
}

async function buildBundle(): Promise<{
  script: string;
  appSource: string;
  handlersSource: string;
  manifestJson: string;
}> {
  const appRaw = await readFile(join(fixtureDir, "app.ts"), "utf8");
  const handlersRaw = await readFile(join(fixtureDir, "handlers.ts"), "utf8");
  const appSource = normalizeSpecifier(appRaw);
  const handlersSource = normalizeSpecifier(handlersRaw);

  // --- checker (GAP-1 asserted, everything else must be clean) ---
  const checked = checkSourceFiles({
    files: [
      { path: "src/app.ts", source: appSource },
      { path: "src/handlers.ts", source: handlersSource },
    ],
  });
  const errors = checked.diagnostics.filter((d) => d.severity === "error");
  const warnings = checked.diagnostics.filter((d) => d.severity === "warning");
  // GAP-1: exactly the inline-handler EC110 per route, no other error.
  expect(errors.length).toBeGreaterThan(0);
  expect(errors.every((d) => d.code === "EC110")).toBe(true);
  expect(
    errors.every((d) => /inline function/.test(d.message)),
  ).toBe(true);
  // Only acceptable warning: EC201 public GET cache:none (admin status).
  expect(warnings.every((d) => d.code === "EC201")).toBe(true);
  // With safe mode off the same source is error-free: the EC110s are
  // the handler-form gap, not fixture defects.
  const relaxed = checkSourceFiles({
    safeMode: false,
    files: [
      { path: "src/app.ts", source: appSource },
      { path: "src/handlers.ts", source: handlersSource },
    ],
  });
  expect(relaxed.diagnostics.filter((d) => d.severity === "error")).toEqual([]);

  // --- extractor ---
  const extracted = extractManifest({
    entry: "src/app.ts",
    files: { "src/app.ts": appSource, "src/handlers.ts": handlersSource },
  });
  expect(extracted.diagnostics).toEqual([]);
  expect(extracted.ok).toBe(true);
  const manifest = extracted.manifest!;
  expect(manifest.routes.map((r) => `${r.method} ${r.path}`).sort()).toEqual([
    "GET /api/admin/status",
    "GET /api/products",
    "GET /api/products/:slug",
    "GET /api/search/:q",
    "POST /api/inquiries",
    "PUT /api/admin/products/:id",
  ]);
  expect(manifest.routes.every((r) => r.handler.name !== null)).toBe(true);

  // --- emitter ---
  const emitted = emitWorker(manifest);
  expect(emitted.routeCount).toBe(6);
  expect(emitted.code).toContain('from "../src/handlers.js"');
  expect(emitted.code).toContain('from "./validators.js"');

  // --- single-file assembly (GAP-3: CLI bundling does not exist yet) ---
  const sqlSource = await readFile(
    join(repoRoot, "packages/contract/src/sql.ts"),
    "utf8",
  );
  const failSource = await readFile(
    join(repoRoot, "packages/contract/src/fail.ts"),
    "utf8",
  );
  // Generated worker is TypeScript; dev/Miniflare script is JS.
  const workerBody = transpile(emitted.code).replace(
    /^import[\s\S]*?;\s*$/gm,
    "",
  );
  // Generated imports are `import { name as hN } from "../src/handlers.js"`.
  // Bind those aliases from a namespace-wrapped handler module so
  // inlined contract helpers (TITLES etc.) cannot collide with the
  // generated worker's own top-level names.
  const handlerImports = [
    ...emitted.code.matchAll(
      /import \{ (\w+) as (h\d+) \} from "\.\.\/src\/handlers\.js";/g,
    ),
  ].map((m) => ({ name: m[1]!, alias: m[2]! }));
  expect(handlerImports).toHaveLength(6);
  const handlerModule = [
    `const { ${handlerImports.map((h) => `${h.name}: ${h.alias}`).join(", ")} } = (() => {`,
    inlineModule(sqlSource),
    inlineModule(failSource),
    inlineModule(handlersRaw),
    `return { ${handlerImports.map((h) => h.name).join(", ")} };`,
    "})();",
  ].join("\n");
  // Validators and worker both declare ROUTES-style names; scope the
  // validators in an IIFE exposing only validateInput.
  const validatorsModule = [
    "const validateInput = (() => {",
    inlineModule(emitted.validators),
    "return validateInput;",
    "})();",
  ].join("\n");
  const script = [handlerModule, validatorsModule, workerBody].join("\n");
  // Assembly must not leave dangling module specifiers behind.
  expect(script).not.toMatch(/^import\s/m);
  expect(script).toContain("export default");

  return { script, appSource, handlersSource, manifestJson: extracted.manifestJson! };
}

async function startDev(script: string, seedSql?: string): Promise<DevHandle> {
  const stateDir = await mkdtemp(join(tmpdir(), "edgecap-e2e-"));
  dirs.push(stateDir);
  const handle = await createDev({
    script,
    stateDir,
    migrations: CORE_MIGRATIONS.map((m) => ({ name: m.name, sql: m.sql })),
    ...(seedSql === undefined ? {} : { seedSql }),
  });
  handles.push(handle);
  return handle;
}

describe("local e2e vertical slice: UMKM fixture (no live Cloudflare)", () => {
  it(
    "checker -> extractor -> emitter -> Miniflare HTTP -> quota -> export/import round-trip",
    async () => {
      const t0 = performance.now();
      const { script, appSource, handlersSource, manifestJson } =
        await buildBundle();
      const dev = await startDev(script, SEED_SQL);
      console.info(
        `[e2e] bundle+cold start ms=${Math.round(performance.now() - t0)} ` +
          `dev.coldMs=${Math.round(dev.coldMs)} (reported, not gated)`,
      );

      // --- catalog list: published only, cache headers present ---
      const list = await dev.fetch("/api/products");
      expect(list.status).toBe(200);
      expect(list.headers.get("cache-control")).toContain("max-age=60");
      expect(list.headers.get("x-content-type-options")).toBe("nosniff");
      const listBody = (await list.json()) as {
        items: { slug: string; priceMinor: number }[];
      };
      expect(listBody.items.map((i) => i.slug)).toEqual([
        "teh-melati",
        "kopi-arabika",
      ]);
      expect(listBody.items[1]?.priceMinor).toBe(8500000);

      // --- prefix search + product detail (compiled validators) ---
      const search = await dev.fetch("/api/search/kopi");
      expect(search.status).toBe(200);
      const searchBody = (await search.json()) as {
        items: { slug: string }[];
      };
      expect(searchBody.items.map((i) => i.slug)).toEqual(["kopi-arabika"]);
      const detail = await dev.fetch("/api/products/kopi-arabika");
      expect(detail.status).toBe(200);
      const detailBody = (await detail.json()) as {
        slug: string;
        priceMinor: number;
      };
      expect(detailBody.slug).toBe("kopi-arabika");
      expect(detailBody.priceMinor).toBe(8500000);
      const unknown = await dev.fetch("/api/products/tidak-ada");
      expect(unknown.status).toBe(404);
      expect(unknown.headers.get("content-type")).toContain(
        "application/problem+json",
      );
      expect(unknown.headers.get("cache-control")).toContain("no-store");

      // --- inquiry + honeypot (compiled validators) ---
      // Real inquiry stores exactly one row; honeypot fake-ok
      // stores nothing.
      const inquiry = await dev.fetch("/api/inquiries", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Budi",
          contact: "budi@example.test",
          message: "Masih ada stok kopi?",
          website: "",
        }),
      });
      expect(inquiry.status).toBe(200);
      expect(((await inquiry.json()) as { ok: boolean }).ok).toBe(true);
      const honeypot = await dev.fetch("/api/inquiries", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Bot",
          contact: "bot@example.test",
          message: "spam",
          website: "https://spam.example",
        }),
      });
      expect(honeypot.status).toBe(200);
      expect(((await honeypot.json()) as { ok: boolean }).ok).toBe(true);
      const stored = await dev.db
        .prepare("SELECT name, contact FROM inquiries ORDER BY id")
        .all<{ name: string; contact: string }>();
      expect(stored.results).toEqual([
        { name: "Budi", contact: "budi@example.test" },
      ]);

      // --- admin auth-off notice (password login OFF on free tier) ---
      const status = await dev.fetch("/api/admin/status");
      expect(status.status).toBe(200);
      expect(status.headers.get("cache-control")).toContain("no-store");
      const statusBody = (await status.json()) as {
        loginMode: string;
        notice: string;
      };
      expect(statusBody.loginMode).toBe("off");
      expect(statusBody.notice).toContain("passkey");

      // --- owner route denied unauthenticated (401; GAP-4: no auth
      //     binding in dev, so no authenticated path is exercisable) ---
      const owner = await dev.fetch("/api/admin/products/prod-1", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "Diganti" }),
      });
      expect(owner.status).toBe(401);
      const unchanged = await dev.db
        .prepare("SELECT name FROM products WHERE id = 'prod-1'")
        .first<{ name: string }>();
      expect(unchanged?.name).toBe("Kopi Arabika");

      // --- quota diagnostics: counts recorded, estimate-labeled ---
      const quota = dev.quota();
      expect(quota.estimate).toBe(true);
      expect(quota.totals.workerRequests).toBe(8);
      // Catalog+search+detail+unknown-slug+inquiry insert reached D1.
      expect(quota.totals.d1Queries).toBe(5);
      expect(quota.totals.externalSubrequests).toBe(0);
      expect(
        quota.lastRequests.some(
          (r) => r.path === "/api/products" && r.counts.d1Queries >= 1,
        ),
      ).toBe(true);
      const quotaHttp = await dev.fetch("/__edgecap/quota");
      expect(quotaHttp.status).toBe(200);
      const quotaBody = (await quotaHttp.json()) as { estimate: boolean };
      expect(quotaBody.estimate).toBe(true);
      const hud = await dev.fetch("/__edgecap/hud?format=json");
      expect(hud.status).toBe(200);
      const hudBody = (await hud.json()) as {
        estimate: boolean;
        quota: { totals: { workerRequests: number; d1Queries: number } };
      };
      expect(hudBody.estimate).toBe(true);
      expect(hudBody.quota.totals.workerRequests).toBe(8);
      expect(hudBody.quota.totals.d1Queries).toBe(5);

      // --- export ZIP: catalog in, sessions/hashes out ---
      const tables: Record<string, SqlRow[]> = {};
      for (const table of [...EXPORTABLE_TABLES, "users", "sessions"]) {
        const { results } = await dev.db
          .prepare(`SELECT * FROM ${table}`)
          .all<Record<string, unknown>>();
        tables[table] = results as SqlRow[];
      }
      const zip = exportAppZip({
        appName: "umkm-e2e",
        source: [
          { path: "src/app.ts", data: appSource },
          { path: "src/handlers.ts", data: handlersSource },
        ],
        manifest: manifestJson,
        migrations: CORE_MIGRATIONS.map((m) => ({
          path: `migrations/${m.name}`,
          data: m.sql,
        })),
        database: { schemaVersion: 1, tables },
      });
      const zipText = new TextDecoder("latin1").decode(zip);
      expect(zipText).not.toContain(SESSION_MARKER);
      expect(zipText).not.toContain(PASSWORD_MARKER);
      expect(zipText).not.toContain("owner@local.test");

      const imported = importAppZip(zip, { expectedSchemaVersion: 1 });
      expect(imported.appName).toBe("umkm-e2e");
      expect(imported.database?.products?.map((r) => r.slug).sort()).toEqual([
        "draft-rahasia",
        "kopi-arabika",
        "teh-melati",
      ]);
      expect(imported.database).not.toHaveProperty("users");
      expect(imported.database).not.toHaveProperty("sessions");

      // --- import into a fresh local DB, catalog intact over HTTP ---
      // products.owner_id references users(id): the sanitized export
      // deliberately carries no users, so the fresh DB needs a local
      // owner row re-created by the operator (documented seam: export
      // is catalog data, not identity). FK enforcement is Miniflare
      // D1's; insert owner first, then imported rows in table order.
      const fresh = await startDev(script);
      await fresh.db
        .prepare(
          "INSERT INTO users (id, email, role, password_hash, created_at) " +
            "VALUES ('owner-1', 'owner@local.test', 'owner', NULL, 1700000000)",
        )
        .run();
      for (const table of EXPORTABLE_TABLES) {
        for (const row of imported.database?.[table] ?? []) {
          const cols = Object.keys(row);
          if (cols.length === 0) continue;
          await fresh.db
            .prepare(
              `INSERT INTO ${table} (${cols.join(", ")}) ` +
                `VALUES (${cols.map(() => "?").join(", ")})`,
            )
            .bind(...cols.map((c) => row[c] ?? null))
            .run();
        }
      }
      const relist = await fresh.fetch("/api/products");
      expect(relist.status).toBe(200);
      const relistBody = (await relist.json()) as { items: { slug: string }[] };
      expect(relistBody.items.map((i) => i.slug)).toEqual([
        "teh-melati",
        "kopi-arabika",
      ]);
      const freshSessions = await fresh.db
        .prepare("SELECT COUNT(*) AS n FROM sessions")
        .first<{ n: number }>();
      expect(freshSessions?.n).toBe(0);
      const freshInquiries = await fresh.db
        .prepare("SELECT name FROM inquiries")
        .all<{ name: string }>();
      // The stored inquiry round-trips through export/import.
      expect(freshInquiries.results).toEqual([{ name: "Budi" }]);

      console.info(
        `[e2e] total ms=${Math.round(performance.now() - t0)} ` +
          `quota workerRequests=${quota.totals.workerRequests} ` +
          `d1Queries=${quota.totals.d1Queries} ` +
          `rowsRead=${quota.totals.d1RowsRead} (reported, not gated)`,
      );
    },
    120_000,
  );
});
