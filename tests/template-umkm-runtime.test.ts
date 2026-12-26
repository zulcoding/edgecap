/**
 * Six-route runtime proof for the actual template-umkm static app
 * (PR #41): template source -> extractor -> emitter -> Miniflare
 * (via @edgecap/dev createDev, local D1) -> HTTP + D1 assertions for
 * every route, owner/unauthenticated/wrong-owner, and capacity
 * boundaries. Local only: no live Cloudflare, deploy, publish, OAuth.
 *
 * Auth boundary, stated honestly: the generated Worker resolves
 * sessions through the host-provided env.EDGECAP_AUTH binding
 * (dev GAP-4: createDev cannot inject it yet). This harness wraps
 * the generated default export and supplies that one binding at the
 * env boundary — token-hash -> user, exactly the production shape —
 * so the generated auth code itself (401/403/role) and the owner
 * predicate in SQL are what run. Everything else (routing, body
 * streaming caps, validators, handlers, repository over ctx.db,
 * D1) is the unmodified generated Worker + template modules.
 *
 * Bundling seam (same as e2e GAP-3): createDev takes one script, so
 * the harness inlines the transpiled template modules
 * (search/media/repository/handlers + contract sql/fail) and the
 * compiled validators around the generated Worker.
 */
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { checkSourceFiles } from "../packages/checker/src/index.js";
import { emitWorker, extractManifest } from "../packages/compiler/src/index.js";
import { createDev, type DevHandle } from "../packages/dev/src/index.js";
import { CORE_MIGRATIONS } from "../packages/template-umkm/src/index.js";

const repoRoot = process.cwd();
const templateSrc = join(repoRoot, "packages/template-umkm/src");

const OWNER_TOKEN = "owner-token-0123456789abcdef";
const OTHER_OWNER_TOKEN = "other-owner-token-0123456789";
const CUSTOMER_TOKEN = "customer-token-0123456789abc";

function sha256Hex(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

let handles: DevHandle[] = [];
let dirs: string[] = [];

afterEach(async () => {
  for (const h of handles) await h.dispose();
  handles = [];
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  dirs = [];
});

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

async function buildScript(): Promise<string> {
  const names = ["app.ts", "handlers.ts", "repository.ts", "media.ts", "search.ts"];
  const supplied: Record<string, string> = {};
  for (const name of names) {
    supplied[`src/${name}`] = (await readFile(join(templateSrc, name), "utf8")).replaceAll(
      "../../contract/src/index.js",
      "@edgecap/contract",
    );
  }
  // The exact graph that runs below is checker-zero in safe mode.
  const checked = checkSourceFiles({
    files: Object.entries(supplied).map(([path, source]) => ({ path, source })),
  });
  expect(checked.diagnostics).toEqual([]);

  const extracted = extractManifest({ entry: "src/app.ts", files: supplied });
  expect(extracted.diagnostics).toEqual([]);
  const emitted = emitWorker(extracted.manifest!);
  expect(emitted.routeCount).toBe(6);

  const contract = join(repoRoot, "packages/contract/src");
  const handlerImports = [
    ...emitted.code.matchAll(/import \{ (\w+) as (h\d+) \} from "\.\.\/src\/handlers\.js";/g),
  ].map((m) => ({ name: m[1]!, alias: m[2]! }));
  expect(handlerImports).toHaveLength(6);

  const handlerModule = [
    `const { ${handlerImports.map((h) => `${h.name}: ${h.alias}`).join(", ")} } = (() => {`,
    inlineModule(await readFile(join(contract, "sql.ts"), "utf8")),
    inlineModule(await readFile(join(contract, "fail.ts"), "utf8")),
    inlineModule(await readFile(join(templateSrc, "search.ts"), "utf8")),
    inlineModule(await readFile(join(templateSrc, "media.ts"), "utf8")),
    inlineModule(await readFile(join(templateSrc, "repository.ts"), "utf8")),
    inlineModule(await readFile(join(templateSrc, "handlers.ts"), "utf8")),
    `return { ${handlerImports.map((h) => h.name).join(", ")} };`,
    "})();",
  ].join("\n");
  const validatorsModule = [
    "const validateInput = (() => {",
    inlineModule(emitted.validators),
    "return validateInput;",
    "})();",
  ].join("\n");
  const workerBody = transpile(emitted.code)
    .replace(/^import[\s\S]*?;\s*$/gm, "")
    .replace(/^export default \{/m, "const __edgecapTemplateWorker = {");
  // Host auth binding at the env boundary (see header): resolve the
  // session token hash the generated Worker computed to a user.
  const authWrapper = `
const __edgecapAuthUsers = {
  ${JSON.stringify(sha256Hex(OWNER_TOKEN))}: { id: "owner-1", role: "owner" },
  ${JSON.stringify(sha256Hex(OTHER_OWNER_TOKEN))}: { id: "owner-2", role: "owner" },
  ${JSON.stringify(sha256Hex(CUSTOMER_TOKEN))}: { id: "customer-1", role: "customer" },
};
export default {
  async fetch(request, env, exec) {
    return __edgecapTemplateWorker.fetch(request, {
      ...env,
      EDGECAP_AUTH: {
        resolve: async (tokenHash) => __edgecapAuthUsers[tokenHash] ?? null,
      },
    }, exec);
  },
};`;
  const script = [handlerModule, validatorsModule, workerBody, authWrapper].join("\n");
  expect(script).not.toMatch(/^import\s/m);
  return script;
}

function seedSql(): string {
  const bulk: string[] = [];
  for (let i = 0; i < 55; i++) {
    bulk.push(
      `('bulk-${i}', 'owner-1', NULL, 'bulk-${i}', 'Bulk ${i}', 'bulk ${i}', '', 1000, 1, 'published', NULL, ${1700001000 + i}, ${1700001000 + i})`,
    );
  }
  return `
INSERT INTO users (id, email, role, password_hash, created_at) VALUES
  ('owner-1', 'owner@local.test', 'owner', NULL, 1700000000),
  ('owner-2', 'other@local.test', 'owner', NULL, 1700000000);
INSERT INTO categories (id, slug, name, sort_order, created_at)
  VALUES ('cat-1', 'minuman', 'Minuman', 1, 1700000000);
INSERT INTO products
  (id, owner_id, category_id, slug, name, name_lower, description,
   price_minor, stock, status, media_id, created_at, updated_at)
  VALUES
  ('prod-1', 'owner-1', 'cat-1', 'kopi-arabika', 'Kopi Arabika', 'kopi arabika',
   'Biji kopi pilihan', 8500000, 12, 'published', NULL, 1700000100, 1700000100),
  ('prod-2', 'owner-2', NULL, 'teh-melati', 'Teh Melati', 'teh melati',
   'Teh wangi', 2500000, 30, 'published', NULL, 1700000200, 1700000200),
  ('prod-3', 'owner-1', NULL, 'draft-rahasia', 'Draft Rahasia', 'draft rahasia',
   'Belum terbit', 1000, 1, 'draft', NULL, 1700000300, 1700000300),
  ${bulk.join(",\n  ")};
`;
}

async function startDev(script: string): Promise<DevHandle> {
  const stateDir = await mkdtemp(join(tmpdir(), "edgecap-template-runtime-"));
  dirs.push(stateDir);
  const handle = await createDev({
    script,
    stateDir,
    migrations: CORE_MIGRATIONS.map((m) => ({ name: m.name, sql: m.sql })),
    seedSql: seedSql(),
  });
  handles.push(handle);
  return handle;
}

function bearer(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}`, "content-type": "application/json" };
}

/** Minimal structurally valid PNG (IHDR + IDAT padding + IEND) of an exact size. */
function pngOfSize(totalBytes: number, width = 800, height = 600): Uint8Array {
  const bytes = new Uint8Array(totalBytes);
  const view = new DataView(bytes.buffer);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  // IHDR chunk: length 13, type, width, height, depth/color/etc, CRC (unchecked).
  view.setUint32(8, 13);
  bytes.set([0x49, 0x48, 0x44, 0x52], 12); // IHDR
  view.setUint32(16, width);
  view.setUint32(20, height);
  bytes[24] = 8;
  bytes[25] = 2;
  // IDAT chunk filling everything up to the final IEND chunk (12 bytes).
  const idatLength = totalBytes - 8 - 25 - 12 - 12;
  view.setUint32(33, idatLength);
  bytes.set([0x49, 0x44, 0x41, 0x54], 37); // IDAT
  const iend = totalBytes - 12;
  view.setUint32(iend, 0);
  bytes.set([0x49, 0x45, 0x4e, 0x44], iend + 4); // IEND
  bytes.set([0xae, 0x42, 0x60, 0x82], iend + 8); // IEND CRC (validator tail)
  return bytes;
}

describe("template-umkm six routes over Miniflare HTTP + D1 (local only)", () => {
  it(
    "public catalog/search/detail, inquiry, owner update/delete/media, unauth + capacity",
    async () => {
      const dev = await startDev(await buildScript());

      // --- GET /api/products: published only, page clamp capacity ---
      const list = await dev.fetch("/api/products?limit=50");
      expect(list.status).toBe(200);
      expect(list.headers.get("cache-control")).toContain("max-age=60");
      const listBody = (await list.json()) as { items: { slug: string }[] };
      expect(listBody.items).toHaveLength(50); // 57 published, clamped to 50
      expect(listBody.items.map((i) => i.slug)).not.toContain("draft-rahasia");
      const listTwo = await dev.fetch("/api/products?limit=2");
      expect(((await listTwo.json()) as { items: unknown[] }).items).toHaveLength(2);
      const overLimit = await dev.fetch("/api/products?limit=999");
      expect(overLimit.status).toBe(422); // schema max 50, never silently served
      const search = await dev.fetch("/api/products?q=kopi");
      const searchBody = (await search.json()) as { items: { slug: string }[] };
      expect(searchBody.items.map((i) => i.slug)).toEqual(["kopi-arabika"]);

      // --- GET /api/products/:slug ---
      const detail = await dev.fetch("/api/products/kopi-arabika");
      expect(detail.status).toBe(200);
      expect(((await detail.json()) as { priceMinor: number }).priceMinor).toBe(8500000);
      expect((await dev.fetch("/api/products/draft-rahasia")).status).toBe(404);
      expect((await dev.fetch("/api/products/tidak-ada")).status).toBe(404);

      // --- POST /api/inquiries: stored once, honeypot stores nothing ---
      const inquiry = await dev.fetch("/api/inquiries", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: " Budi ", contact: "0812", message: " halo " }),
      });
      expect(inquiry.status).toBe(201);
      const honeypot = await dev.fetch("/api/inquiries", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: "Bot", contact: "bot", message: "spam", website: "https://spam.example",
        }),
      });
      // Honeypot fake-success keeps the declared 201: no oracle.
      expect(honeypot.status).toBe(201);
      const inquiries = await dev.db
        .prepare("SELECT name, contact, message FROM inquiries")
        .all<{ name: string; contact: string; message: string }>();
      expect(inquiries.results).toEqual([{ name: "Budi", contact: "0812", message: "halo" }]);
      // Capacity: inquiry body over budget.maxBytes=16384 streams to 413.
      const fatInquiry = await dev.fetch("/api/inquiries", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "x".repeat(20000), contact: "0812", message: "halo" }),
      });
      expect(fatInquiry.status).toBe(413);

      // --- Owner routes unauthenticated / wrong role: 401 / 403 ---
      const updateBody = JSON.stringify({
        name: "Kopi Robusta", description: "Baru", priceMinor: 9000000,
        stock: 5, status: "published",
      });
      for (const init of [
        { method: "PUT", headers: { "content-type": "application/json" }, body: updateBody },
        { method: "PUT", headers: bearer("wrong-token-0123456789ab"), body: updateBody },
      ]) {
        expect((await dev.fetch("/api/admin/products/prod-1", init)).status).toBe(401);
      }
      expect((await dev.fetch("/api/admin/products/prod-1", {
        method: "PUT", headers: bearer(CUSTOMER_TOKEN), body: updateBody,
      })).status).toBe(403);
      expect((await dev.fetch("/api/admin/products/prod-1", { method: "DELETE" })).status)
        .toBe(401);
      expect((await dev.fetch("/api/admin/media", {
        method: "POST", headers: { "content-type": "application/json" }, body: "{}",
      })).status).toBe(401);

      // --- PUT owner: other owner's product is 404, own product updates ---
      expect((await dev.fetch("/api/admin/products/prod-2", {
        method: "PUT", headers: bearer(OWNER_TOKEN), body: updateBody,
      })).status).toBe(404);
      const untouched = await dev.db
        .prepare("SELECT name FROM products WHERE id = 'prod-2'")
        .first<{ name: string }>();
      expect(untouched?.name).toBe("Teh Melati");
      const updated = await dev.fetch("/api/admin/products/prod-1", {
        method: "PUT", headers: bearer(OWNER_TOKEN), body: updateBody,
      });
      expect(updated.status).toBe(200);
      const afterUpdate = await dev.db
        .prepare("SELECT name, name_lower, price_minor, stock FROM products WHERE id = 'prod-1'")
        .first<{ name: string; name_lower: string; price_minor: number; stock: number }>();
      expect(afterUpdate).toEqual({
        name: "Kopi Robusta", name_lower: "kopi robusta", price_minor: 9000000, stock: 5,
      });

      // --- POST /api/admin/media: 200KiB valid PNG within wire cap ---
      const png200k = pngOfSize(200 * 1024);
      const mediaBody = JSON.stringify({
        file: {
          name: "kopi.png", type: "image/png",
          data: Buffer.from(png200k).toString("base64"),
        },
      });
      expect(mediaBody.length).toBeLessThanOrEqual(353624);
      const upload = await dev.fetch("/api/admin/media", {
        method: "POST", headers: bearer(OWNER_TOKEN), body: mediaBody,
      });
      expect(upload.status).toBe(201);
      const uploadBody = (await upload.json()) as { mediaId: string; mime: string };
      expect(uploadBody.mime).toBe("image/png");
      const storedMedia = await dev.db
        .prepare("SELECT id, byte_size, width, height FROM media_blobs")
        .all<{ id: string; byte_size: number; width: number; height: number }>();
      expect(storedMedia.results).toEqual([
        { id: uploadBody.mediaId, byte_size: 200 * 1024, width: 800, height: 600 },
      ]);
      // Identical re-upload dedupes by sha256 to the same media id.
      const reupload = await dev.fetch("/api/admin/media", {
        method: "POST", headers: bearer(OWNER_TOKEN), body: mediaBody,
      });
      expect(((await reupload.json()) as { mediaId: string }).mediaId).toBe(uploadBody.mediaId);
      // Capacity: decoded file over 262144 is validator-rejected as
      // true 413 (not collapsed to 422) while its wire form still
      // fits the streaming cap, and stores nothing...
      const oversized = JSON.stringify({
        file: {
          name: "big.png", type: "image/png",
          data: Buffer.from(pngOfSize(262145)).toString("base64"),
        },
      });
      expect(oversized.length).toBeLessThanOrEqual(353624);
      expect((await dev.fetch("/api/admin/media", {
        method: "POST", headers: bearer(OWNER_TOKEN), body: oversized,
      })).status).toBe(413);
      // ...and a body over the wire cap streams to 413 before validation.
      const fatWire = JSON.stringify({
        file: {
          name: "big.png", type: "image/png",
          data: Buffer.from(pngOfSize(300 * 1024)).toString("base64"),
        },
      });
      expect(fatWire.length).toBeGreaterThan(353624);
      expect((await dev.fetch("/api/admin/media", {
        method: "POST", headers: bearer(OWNER_TOKEN), body: fatWire,
      })).status).toBe(413);
      // Corrupt media (valid base64, not an image) is true 415
      // (magic mismatch), stores nothing.
      const corrupt = await dev.fetch("/api/admin/media", {
        method: "POST",
        headers: bearer(OWNER_TOKEN),
        body: JSON.stringify({
          file: {
            name: "x.png", type: "image/png",
            data: Buffer.from("not an image at all").toString("base64"),
          },
        }),
      });
      expect(corrupt.status).toBe(415);
      const mediaCount = await dev.db
        .prepare("SELECT COUNT(*) AS n FROM media_blobs")
        .first<{ n: number }>();
      expect(mediaCount?.n).toBe(1);

      // --- DELETE owner: other owner's 404, own 204, repeat 404 ---
      expect((await dev.fetch("/api/admin/products/prod-2", {
        method: "DELETE", headers: bearer(OWNER_TOKEN),
      })).status).toBe(404);
      const deleted = await dev.fetch("/api/admin/products/prod-1", {
        method: "DELETE", headers: bearer(OWNER_TOKEN),
      });
      expect(deleted.status).toBe(204);
      expect(await deleted.text()).toBe("");
      expect(deleted.headers.get("content-type")).toBeNull();
      expect((await dev.fetch("/api/products/kopi-arabika")).status).toBe(404);
      expect((await dev.fetch("/api/admin/products/prod-1", {
        method: "DELETE", headers: bearer(OWNER_TOKEN),
      })).status).toBe(404);

      // Quota diagnostics recorded the D1 work (estimate-labeled).
      const quota = dev.quota();
      expect(quota.estimate).toBe(true);
      expect(quota.totals.d1Queries).toBeGreaterThan(0);
      expect(quota.totals.externalSubrequests).toBe(0);
    },
    120_000,
  );
});
