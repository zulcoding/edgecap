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
import { expectMediaRowsUnchanged, mediaRows } from "./fixtures/media-rows.js";
import { pngOfSize } from "./fixtures/sized-png.js";

const repoRoot = process.cwd();
const templateSrc = join(repoRoot, "packages/template-umkm/src");

const OWNER_TOKEN = "owner-token-0123456789abcdef";
const OTHER_OWNER_TOKEN = "other-owner-token-0123456789";
const CUSTOMER_TOKEN = "customer-token-0123456789abc";

function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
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

// The draft is the newest row and matches the tested "kopi" prefix,
// so it would head both the catalog page and search results if the
// publication filter regressed.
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
  ('prod-3', 'owner-1', NULL, 'draft-rahasia', 'Kopi Draft Rahasia', 'kopi draft rahasia',
   'Belum terbit', 1000, 1, 'draft', NULL, 1700009999, 1700009999),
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

async function productRows(dev: DevHandle) {
  return (await dev.db.prepare("SELECT * FROM products ORDER BY id")
    .all<Record<string, unknown> & { id: string; updated_at: number }>()).results;
}

async function inquiryRows(dev: DevHandle) {
  return (await dev.db.prepare("SELECT * FROM inquiries ORDER BY id").all()).results;
}

async function expectProblem(res: Response, status: number, code: string, diagnostic?: string) {
  expect(res.status).toBe(status);
  expect(await res.json()).toMatchObject({ code, ...(diagnostic ? {
    diagnostics: [{ code: diagnostic, path: "body.file.data" }],
  } : {}) });
}

const MEDIA_WIRE_LIMIT = 353624;
const MEDIA_DECODED_LIMIT = 262144;
const jsonHeaders = { "content-type": "application/json" };
const encodeMedia = (data: string) => JSON.stringify({ file: { name: "kopi.png", type: "image/png", data } });

async function expectMediaStored(
  dev: DevHandle, res: Response, bytes: Buffer, before: Awaited<ReturnType<typeof mediaRows>>,
) {
  expect(res.status).toBe(200);
  const { mediaId, mime } = await res.json() as { mediaId: string; mime: string };
  expect(mediaId).toEqual(expect.any(String));
  expect(mediaId).not.toBe("");
  expect(mime).toBe("image/png");
  const rows = await mediaRows(dev);
  const row = rows.find((candidate) => candidate.id === mediaId);
  expect(row).toMatchObject({
    id: mediaId, sha256: sha256Hex(bytes), mime, byte_size: bytes.length,
    width: 800, height: 600, created_at: expect.any(Number),
  });
  expect(row!.created_at).toBeGreaterThan(1700000000);
  expect(row!.bytes_hex === bytes.toString("hex"), "stored PNG bytes differ from upload").toBe(true);
  expectMediaRowsUnchanged(rows.filter((candidate) => candidate !== row), before);
  return { rows, mediaId };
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

      // --- POST /api/inquiries: check the stored row before exercising rejections ---
      const inquiryInput = { name: " Budi ", contact: "0812", message: " halo " };
      const postInquiry = (body: string) => dev.fetch("/api/inquiries", {
        method: "POST", headers: jsonHeaders, body,
      });
      const inquiry = await postInquiry(JSON.stringify(inquiryInput));
      expect(inquiry.status).toBe(200);
      expect(await inquiry.json()).toEqual({ ok: true });
      const inquiries = await inquiryRows(dev);
      expect(inquiries).toEqual([{
        id: expect.any(String), name: "Budi", contact: "0812", message: "halo",
        status: "new", created_at: expect.any(Number),
      }]);
      expect(inquiries[0]!.id).not.toBe("");
      expect(inquiries[0]!.created_at).toBeGreaterThan(1700000000);
      const honeypot = await postInquiry(JSON.stringify({
        name: "Bot", contact: "bot", message: "spam", website: "https://spam.example",
      }));
      expect(honeypot.status).toBe(200);
      expect(await honeypot.json()).toEqual({ ok: true });
      expect(await inquiryRows(dev)).toEqual(inquiries);
      await expectProblem(await postInquiry("{not json"), 400, "invalid_json");
      expect(await inquiryRows(dev)).toEqual(inquiries);
      await expectProblem(await postInquiry(JSON.stringify({ ...inquiryInput, message: "" })),
        422, "validation_failed");
      expect(await inquiryRows(dev)).toEqual(inquiries);
      await expectProblem(await postInquiry(JSON.stringify({ ...inquiryInput, message: "   " })),
        422, "invalid_inquiry");
      expect(await inquiryRows(dev)).toEqual(inquiries);
      // Valid fields; only the wire body exceeds budget.maxBytes=16384.
      await expectProblem(await postInquiry(JSON.stringify(inquiryInput).padEnd(16385)),
        413, "body_too_large");
      expect(await inquiryRows(dev)).toEqual(inquiries);

      // --- Owner routes unauthenticated / wrong role: valid writes must be blocked ---
      const updateInput = {
        name: " Kopi Robusta ", description: "Baru", priceMinor: 9000000,
        stock: 5, status: "archived",
      };
      const ownProduct = "/api/admin/products/prod-1";
      const foreignProduct = "/api/admin/products/prod-2";
      const ownerHeaders = bearer(OWNER_TOKEN);
      const put = (path: string, headers: Record<string, string>, body = JSON.stringify(updateInput)) =>
        dev.fetch(path, { method: "PUT", headers, body });
      const remove = (path: string, headers: Record<string, string>) =>
        dev.fetch(path, { method: "DELETE", headers });
      const postMedia = (body: string, headers = ownerHeaders) =>
        dev.fetch("/api/admin/media", { method: "POST", headers, body });
      const beforeProducts = await productRows(dev);
      const beforeMedia = await mediaRows(dev);
      expectMediaRowsUnchanged(beforeMedia, []);
      const validMediaBody = encodeMedia(pngOfSize(1024).toString("base64"));
      const wrongToken = bearer("wrong-token-0123456789ab");
      await expectProblem(await put(ownProduct, wrongToken), 401, "unauthorized");
      expect(await productRows(dev)).toEqual(beforeProducts);
      for (const [headers, status, code] of [
        [jsonHeaders, 401, "unauthorized"], [bearer(CUSTOMER_TOKEN), 403, "forbidden"],
      ] as const) {
        await expectProblem(await put(ownProduct, headers), status, code);
        expect(await productRows(dev)).toEqual(beforeProducts);
        await expectProblem(await remove(ownProduct, headers), status, code);
        expect(await productRows(dev)).toEqual(beforeProducts);
        await expectProblem(await postMedia(validMediaBody, headers), status, code);
        expectMediaRowsUnchanged(await mediaRows(dev), beforeMedia);
      }

      await expectProblem(await put(foreignProduct, ownerHeaders), 404, "product_not_found");
      expect(await productRows(dev)).toEqual(beforeProducts);
      await expectProblem(await put(ownProduct, ownerHeaders, JSON.stringify({ ...updateInput, priceMinor: -1 })),
        422, "validation_failed");
      expect(await productRows(dev)).toEqual(beforeProducts);

      // --- POST /api/admin/media: check rows after every upload and rejection ---
      const png = (size: number, pixel = 0) => pngOfSize(size, { width: 800, height: 600, pixel });
      const mediaBody = (bytes: Buffer) => encodeMedia(bytes.toString("base64"));
      const png200k = png(200 * 1024);
      const firstBody = mediaBody(png200k);
      expect(firstBody.length).toBeLessThanOrEqual(MEDIA_WIRE_LIMIT);
      const first = await expectMediaStored(dev, await postMedia(firstBody), png200k, beforeMedia);
      const reupload = await postMedia(firstBody);
      expect(reupload.status).toBe(200);
      expect(await reupload.json()).toEqual({ mediaId: first.mediaId, mime: "image/png" });
      expectMediaRowsUnchanged(await mediaRows(dev), first.rows);
      // Same metadata and size, different pixels: only byte-identical files dedupe.
      const distinct = png(png200k.length, 255);
      const second = await expectMediaStored(dev, await postMedia(mediaBody(distinct)), distinct, first.rows);

      const atLimit = png(MEDIA_DECODED_LIMIT);
      const limitBody = mediaBody(atLimit);
      const oversized = mediaBody(png(MEDIA_DECODED_LIMIT + 1));
      expect(oversized).toHaveLength(limitBody.length);
      expect(oversized.length).toBeLessThanOrEqual(MEDIA_WIRE_LIMIT);
      const { rows: storedMedia } = await expectMediaStored(dev, await postMedia(limitBody), atLimit, second.rows);
      await expectProblem(await postMedia(oversized), 422, "validation_failed", "EC_VAL_FILE_SIZE");
      expectMediaRowsUnchanged(await mediaRows(dev), storedMedia);
      // Only the wire form exceeds the body cap; the PNG itself is valid.
      // Use an unseen PNG so a write is not hidden by dedupe.
      const fatWire = mediaBody(png(2048, 127)).padEnd(MEDIA_WIRE_LIMIT + 1);
      await expectProblem(await postMedia(fatWire), 413, "body_too_large");
      expectMediaRowsUnchanged(await mediaRows(dev), storedMedia);
      const corrupt = encodeMedia(Buffer.from("not an image at all").toString("base64"));
      await expectProblem(await postMedia(corrupt), 422, "validation_failed", "EC_VAL_FILE_MAGIC");
      expectMediaRowsUnchanged(await mediaRows(dev), storedMedia);
      await expectProblem(await postMedia(encodeMedia("!!!not-base64!!!")),
        422, "validation_failed", "EC_VAL_FORMAT");
      expectMediaRowsUnchanged(await mediaRows(dev), storedMedia);

      // --- PUT owner: all submitted columns change, all other rows stay unchanged ---
      const updated = await put(ownProduct, ownerHeaders, JSON.stringify({
        ...updateInput, mediaId: first.mediaId,
      }));
      expect(updated.status).toBe(200);
      expect(await updated.json()).toEqual({ ok: true });
      const afterUpdate = await productRows(dev);
      const updatedAt = afterUpdate.find((row) => row.id === "prod-1")?.updated_at;
      expect(updatedAt).toBeGreaterThan(beforeProducts.find((row) => row.id === "prod-1")!.updated_at);
      expect(afterUpdate).toEqual(beforeProducts.map((row) => row.id === "prod-1" ? {
        ...row, name: "Kopi Robusta", name_lower: "kopi robusta", description: "Baru",
        price_minor: 9000000, stock: 5, status: "archived", category_id: null,
        media_id: first.mediaId, updated_at: updatedAt,
      } : row));

      // --- Second owner: reciprocal foreign 404 + own mutation ---
      // The owner must come from the authenticated session: owner-2 is
      // foreign to prod-1 but can update its own prod-2. A regression
      // always binding owner-1 after auth fails the success half.
      const otherHeaders = bearer(OTHER_OWNER_TOKEN);
      await expectProblem(await put(ownProduct, otherHeaders), 404, "product_not_found");
      expect(await productRows(dev)).toEqual(afterUpdate);
      await expectProblem(await remove(ownProduct, otherHeaders), 404, "product_not_found");
      expect(await productRows(dev)).toEqual(afterUpdate);
      const otherUpdate = {
        name: "Teh Melati Baru", description: "Segar", priceMinor: 3000000,
        stock: 9, status: "published",
      };
      const otherUpdated = await put(foreignProduct, otherHeaders, JSON.stringify(otherUpdate));
      expect(otherUpdated.status).toBe(200);
      expect(await otherUpdated.json()).toEqual({ ok: true });
      const afterOtherUpdate = await productRows(dev);
      const otherUpdatedAt = afterOtherUpdate.find((row) => row.id === "prod-2")?.updated_at;
      expect(otherUpdatedAt).toBeGreaterThan(afterUpdate.find((row) => row.id === "prod-2")!.updated_at);
      expect(afterOtherUpdate).toEqual(afterUpdate.map((row) => row.id === "prod-2" ? {
        ...row, name: "Teh Melati Baru", name_lower: "teh melati baru",
        description: "Segar", price_minor: 3000000, stock: 9,
        status: "published", category_id: null, media_id: null, updated_at: otherUpdatedAt,
      } : row));

      // #45 deletion assertions remain, using a published sibling for the success case.
      await expectProblem(await remove(foreignProduct, ownerHeaders), 404, "product_not_found");
      expect(await productRows(dev)).toEqual(afterOtherUpdate);
      const deletePath = "/api/admin/products/bulk-0";
      const catalogPath = "/api/products/bulk-0";
      expect((await dev.fetch(catalogPath)).status).toBe(200);
      const deleted = await remove(deletePath, ownerHeaders);
      expect(deleted.status).toBe(200);
      expect(await deleted.json()).toEqual({ ok: true });
      const remaining = afterOtherUpdate.filter((row) => row.id !== "bulk-0");
      expect(await productRows(dev)).toEqual(remaining);
      await expectProblem(await dev.fetch(catalogPath), 404, "product_not_found");
      await expectProblem(await remove(deletePath, ownerHeaders), 404, "product_not_found");
      expect(await productRows(dev)).toEqual(remaining);
      expectMediaRowsUnchanged(await mediaRows(dev), storedMedia);
      // #45's response contract: successful delete is empty 204 with no content type.
      const legacyDelete = await remove("/api/admin/products/prod-1", ownerHeaders);
      expect(legacyDelete.status).toBe(204);
      expect(await legacyDelete.text()).toBe("");
      expect(legacyDelete.headers.get("content-type")).toBeNull();
      expect((await dev.fetch("/api/products/kopi-arabika")).status).toBe(404);
      expect((await remove("/api/admin/products/prod-1", ownerHeaders)).status).toBe(404);

      // Quota diagnostics recorded the D1 work (estimate-labeled).
      const quota = dev.quota();
      expect(quota.estimate).toBe(true);
      expect(quota.totals.d1Queries).toBeGreaterThan(0);
      expect(quota.totals.externalSubrequests).toBe(0);
    },
    120_000,
  );
});
