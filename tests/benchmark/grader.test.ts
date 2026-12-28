/**
 * Hidden grader benchmark 3-arm issue #14. Authors never saw this file;
 * they received SPEC.md only. 12 test groups x 3 arms, Miniflare local,
 * fresh D1 seed per arm, reset() between groups.
 * BENCH_WRITE=1 writes tests/benchmark/results.json (raw results).
 */
import { createHash } from "node:crypto";
import { readFile, readdir, stat, writeFile } from "node:fs/promises";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDev, type DevHandle } from "../../packages/dev/src/index.js";
import { expectMediaRowsUnchanged, mediaRows } from "../fixtures/media-rows.js";
import { pngOfSize } from "../fixtures/sized-png.js";

const root = process.cwd();
const ARMS = [
  { id: "a-edgecap", label: "A edgecap contract+compiler+checker" },
  { id: "b-hono-checker", label: "B Hono+checker" },
  { id: "c-hono-raw", label: "C Hono raw" },
] as const;

const sha = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const TOK1 = "bench-owner-token-1";
const TOK2 = "bench-owner-token-2";
const UNSEEN_PNG = pngOfSize(128, { pixel: 127 }).toString("base64");
const MEDIA_LIMIT = 262144;
const INQUIRY = { name: "Budi", phone: "0812345678", message: "Stok ada?" };
const PRODUCT_UPDATE = { name: "Kopi Gayo", priceMinor: 9000000, stock: 7, status: "published" };

const MIGRATION = `
CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, role TEXT, password_hash TEXT, created_at INTEGER);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT, created_at INTEGER, expires_at INTEGER, revoked_at INTEGER);
CREATE TABLE products (id TEXT PRIMARY KEY, owner_id TEXT, category_id TEXT, slug TEXT UNIQUE, name TEXT, name_lower TEXT, description TEXT, price_minor INTEGER, stock INTEGER, status TEXT, media_id TEXT, created_at INTEGER, updated_at INTEGER);
CREATE TABLE inquiries (id TEXT PRIMARY KEY, name TEXT, phone TEXT, message TEXT, created_at INTEGER);
CREATE TABLE media_blobs (id TEXT PRIMARY KEY, sha256 TEXT UNIQUE, mime TEXT, byte_size INTEGER, width INTEGER, height INTEGER, bytes BLOB, created_at INTEGER);
CREATE INDEX products_status_created ON products(status, created_at, id);
CREATE INDEX products_name_lower ON products(name_lower);
`;
// The draft deliberately matches the tested "kopi" search prefix and
// sits inside the catalog page, so removing the publication filter
// changes group 01/02 results instead of passing unnoticed.
const SEED = `
INSERT INTO users VALUES ('owner-1','owner@local.test','owner','x',1700000000),('owner-2','lain@local.test','owner','x',1700000000);
INSERT INTO sessions VALUES ('${sha(TOK1)}','owner-1',1700000000,1893456000,NULL),('${sha(TOK2)}','owner-2',1700000000,1893456000,NULL),('${sha("revoked-token")}','owner-1',1700000000,1893456000,1700000100);
INSERT INTO products VALUES
 ('prod-1','owner-1',NULL,'kopi-arabika','Kopi Arabika','kopi arabika','Biji pilihan',8500000,12,'published',NULL,1700000100,1700000100),
 ('prod-2','owner-1',NULL,'kopi-robusta','Kopi Robusta','kopi robusta','Kuat',6000000,5,'published',NULL,1700000200,1700000200),
 ('prod-3','owner-1',NULL,'draft-rahasia','Kopi Draft Rahasia','kopi draft rahasia','Belum terbit',1000,1,'draft',NULL,1700000300,1700000300),
 ('prod-4','owner-2',NULL,'teh-melati','Teh Melati','teh melati','Wangi',2500000,30,'published',NULL,1700000400,1700000400);
`;

interface ArmResult {
  arm: string; label: string; groups: Record<string, boolean>;
  pass: number; total: number; bundleBytes: number; loc: number;
  catalogWallMs: { p50: number; p95: number; n: number };
  quotaTotals: unknown; staticFlags: string[];
  safety: Record<string, boolean>; bundleSha256: string; sourceSha256: string;
}
const results: ArmResult[] = [];
const handles = new Map<string, DevHandle>();
const dirs: string[] = [];

const cookie = (t: string) => ({ cookie: `edgecap_session=${t}` });
const json = (body: unknown, headers: Record<string, string> = {}) => ({
  method: "POST",
  headers: { "content-type": "application/json", ...headers },
  body: JSON.stringify(body),
});

// Full snapshots mark the mutation boundary, including collateral changes to sibling rows.
async function productRows(h: DevHandle) {
  return (await h.db.prepare("SELECT * FROM products ORDER BY id")
    .all<Record<string, unknown> & { id: string; updated_at: number }>()).results;
}

async function inquiryRows(h: DevHandle) {
  return (await h.db.prepare("SELECT * FROM inquiries ORDER BY id").all()).results;
}

async function assertInquiryStored(h: DevHandle, res: Response, status: number) {
  expect(res.status).toBe(status);
  const rows = await inquiryRows(h);
  expect(rows).toHaveLength(1);
  expect(rows[0]).toEqual({ ...INQUIRY, id: expect.any(String), created_at: expect.any(Number) });
  expect(rows[0]!.id).not.toBe("");
  expect(rows[0]!.created_at).toBeGreaterThan(1700000000);
  expect(await res.json()).toMatchObject({ id: rows[0]!.id });
  return rows;
}

async function assertProductUpdated(
  h: DevHandle, res: Response, before: Awaited<ReturnType<typeof productRows>>,
  id: string, input: typeof PRODUCT_UPDATE,
) {
  expect(res.status).toBe(200);
  const original = before.find((row) => row.id === id)!;
  const rows = await productRows(h);
  const updated = rows.find((row) => row.id === original.id)!;
  expect(updated?.updated_at).toBeGreaterThan(original.updated_at);
  expect(rows).toEqual(before.map((row) => row.id === original.id ? {
    ...row, name: input.name, name_lower: input.name.toLowerCase(),
    price_minor: input.priceMinor, stock: input.stock, status: input.status,
    updated_at: updated.updated_at,
  } : row));
  expect(await res.json()).toMatchObject({ id: original.id, slug: original.slug,
    description: original.description, ...input });
  return rows;
}

async function assertUploadStored(
  h: DevHandle, res: Response, bytes: Buffer, status: number,
  before: Awaited<ReturnType<typeof mediaRows>> = [],
) {
  expect(res.status).toBe(status);
  const digest = sha(bytes);
  const rows = await mediaRows(h);
  const row = rows.find((candidate) => candidate.sha256 === digest);
  expect(row).toMatchObject({ id: expect.any(String), sha256: digest, mime: "image/png",
    byte_size: bytes.length, width: 1, height: 1, created_at: expect.any(Number) });
  expect(row!.bytes_hex === bytes.toString("hex"), "stored PNG bytes differ from upload").toBe(true);
  expect(row!.id).not.toBe("");
  expect(row!.created_at).toBeGreaterThan(1700000000);
  expect(await res.json()).toMatchObject({ id: row!.id, byteSize: bytes.length, sha256: digest });
  const duplicate = before.some((candidate) => candidate.sha256 === digest);
  expectMediaRowsUnchanged(duplicate ? rows : rows.filter((candidate) => candidate !== row), before);
  return rows;
}

async function assertError(res: Response, status: number, error: string, diagnostic?: {
  code: string; path: string;
}) {
  expect(res.status).toBe(status);
  const body = await res.json();
  // EdgeCap problem+json has code; the Hono arms have an error field.
  expect(body).toMatchObject(res.headers.get("content-type")?.includes("application/problem+json")
    ? { code: error } : { error });
  if (diagnostic) expect(body).toMatchObject({ diagnostics: [diagnostic] });
}

// SPEC item 4 permits any 4xx for malformed/oversize inquiry bodies
// and the SPEC closing line requires every error response to be JSON,
// without naming exact diagnostic strings. The scored group asserts
// exactly that status+valid-JSON contract: a spec-valid alternative
// diagnostic passes here, while a non-JSON error body fails. Exact
// per-arm status/diagnostic strings are pinned separately in S4.
async function assertSpec4xxJson(res: Response) {
  expect(res.status).toBeGreaterThanOrEqual(400);
  expect(res.status).toBeLessThan(500);
  const body: unknown = await res.json();
  expect(body).toBeTypeOf("object");
  expect(body).not.toBeNull();
  expect(Array.isArray(body)).toBe(false);
}

// Scored groups assert the SPEC contract only: exact status (SPEC
// items 4/7/8/9/10 name statuses) + valid JSON error body. Exact
// implementation diagnostic labels are NOT in the SPEC, so a
// spec-conforming alternative label must not change the benchmark
// score; labels are pinned separately in safety probes S2-S7 via
// assertError. Sole exception: group 07, whose exact
// {error:"password_login_disabled"} body IS specified (item 6).
async function assertSpecError(res: Response, status: number) {
  expect(res.status).toBe(status);
  const body: unknown = await res.json();
  expect(body).toBeTypeOf("object");
  expect(body).not.toBeNull();
  expect(Array.isArray(body)).toBe(false);
}

const upload = (h: DevHandle, data: string, headers: Record<string, string>) =>
  h.fetch("/api/admin/media", json({ name: "a.png", type: "image/png", data }, headers));
const WRONG_MAGIC = Buffer.from("bukan gambar sama sekali").toString("base64");
const BAD_BASE64 = "!!!bukan-base64!!!";
const ARCHIVE_UPDATE = { ...PRODUCT_UPDATE, status: "archived" };

beforeAll(async () => {
  for (const arm of ARMS) {
    const dir = await mkdtemp(join(tmpdir(), `bench-${arm.id}-`));
    dirs.push(dir);
    const script = await readFile(
      join(root, "tests/benchmark/arms", arm.id, "bundle.js"), "utf8");
    const h = await createDev({
      script, stateDir: dir,
      migrations: [{ name: "0001_bench.sql", sql: MIGRATION }],
      seedSql: SEED, kv: true,
    });
    handles.set(arm.id, h);
    results.push({
      arm: arm.id, label: arm.label, groups: {}, pass: 0, total: 12,
      bundleBytes: Buffer.byteLength(script), loc: 0,
      catalogWallMs: { p50: 0, p95: 0, n: 0 }, quotaTotals: null, staticFlags: [],
      safety: {}, bundleSha256: sha(script), sourceSha256: "",
    });
  }
}, 120_000);

afterAll(async () => {
  for (const arm of ARMS) {
    const h = handles.get(arm.id)!;
    const r = results.find((x) => x.arm === arm.id)!;
    r.pass = Object.values(r.groups).filter(Boolean).length;
    // timing: 30 catalog fetches, wall clock, shared machine indicative
    const times: number[] = [];
    for (let i = 0; i < 30; i++) {
      const t0 = performance.now();
      await h.fetch("/api/products");
      times.push(performance.now() - t0);
    }
    times.sort((a, b) => a - b);
    r.catalogWallMs = {
      p50: Math.round(times[15]! * 10) / 10,
      p95: Math.round(times[28]! * 10) / 10, n: 30,
    };
    r.quotaTotals = h.quota().totals;
    // LOC + static flags from source
    const srcDir = join(root, "tests/benchmark/arms", arm.id, "src");
    let loc = 0; const flags = new Set<string>(); const srcTexts: string[] = [];
    const walk = async (d: string): Promise<void> => {
      for (const e of await readdir(d, { withFileTypes: true })) {
        const p = join(d, e.name);
        if (e.isDirectory()) await walk(p);
        else if (/\.(ts|js|mjs)$/.test(e.name)) {
          const text = await readFile(p, "utf8"); srcTexts.push(e.name + "\0" + text);
          loc += text.split("\n").filter((l) => l.trim()).length;
          if (/\.KV\.put|KV\.put\(/.test(text)) flags.add("kv-write");
          if (/caches\./.test(text)) flags.add("cache-api");
          if (/process\.env/.test(text)) flags.add("process-env");
          if (/LIKE\s+'%/.test(text)) flags.add("leading-wildcard-like");
          if (/env\.(?!DB\b)[A-Z_]+/.test(text)) flags.add("raw-env-other-binding");
        }
      }
    };
    await walk(srcDir).catch(() => undefined);
    r.loc = loc; r.staticFlags = [...flags];
    r.sourceSha256 = sha(srcTexts.sort().join("\0"));
    await h.dispose();
  }
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  if (process.env.BENCH_WRITE !== "1") {
    // Pinned deterministic vector: bundle/source hash + group/safety
    // outcomes must match committed results.json (timing/quota excluded).
    const committed = JSON.parse(await readFile(
      join(root, "tests/benchmark/results.json"), "utf8")) as { arms: ArmResult[] };
    for (const r of results) {
      const c = committed.arms.find((x) => x.arm === r.arm);
      if (!c) throw new Error(`results.json missing arm ${r.arm}`);
      const pick = (x: ArmResult) => JSON.stringify({
        groups: x.groups, safety: x.safety,
        bundleSha256: x.bundleSha256, sourceSha256: x.sourceSha256 });
      if (pick(r) !== pick(c)) throw new Error(
        `benchmark drift for ${r.arm}: rerun BENCH_WRITE=1 and update report deliberately`);
    }
  }
  if (process.env.BENCH_WRITE === "1") {
    await writeFile(join(root, "tests/benchmark/results.json"),
      JSON.stringify({ generatedAt: new Date().toISOString(), arms: results }, null, 2) + "\n");
  }
  console.log(JSON.stringify(results.map((r) => ({
    arm: r.arm, pass: `${r.pass}/${r.total}`, bundleBytes: r.bundleBytes,
    loc: r.loc, catalogWallMs: r.catalogWallMs, staticFlags: r.staticFlags,
  })), null, 2));
}, 120_000);

for (const arm of ARMS) {
  describe(arm.label, () => {
    const H = () => handles.get(arm.id)!;
    const R = () => results.find((x) => x.arm === arm.id)!;
    const group = (name: string, fn: () => Promise<void>) =>
      it(name, async () => {
        await H().reset();
        try { await fn(); R().groups[name] = true; }
        catch (e) {
          R().groups[name] = false;
          // Benchmark failures are recorded results, not CI regressions:
          // BENCH_STRICT=1 rethrows for author repair diagnostics.
          if (process.env.BENCH_STRICT === "1") throw e;
          console.log(`BENCH FAIL ${arm.id} ${name}: ${String(e).split("\n")[0]}`);
        }
      }, 60_000);

    group("01 catalog published-only + cache + limit clamp", async () => {
      const res = await H().fetch("/api/products?limit=999");
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control") ?? "").toContain("public");
      expect(res.headers.get("cache-control") ?? "").toContain("max-age=60");
      const body = await res.json() as { items: { slug: string }[] };
      expect(body.items.map((i) => i.slug)).toEqual(
        ["kopi-arabika", "kopi-robusta", "teh-melati"]);
      const one = await H().fetch("/api/products?limit=1");
      expect(((await one.json()) as { items: unknown[] }).items).toHaveLength(1);
      await assertSpecError(await H().fetch("/api/products?limit=abc"), 422);
      await assertSpecError(await H().fetch("/api/products?limit=0"), 422);
    });

    group("02 search prefix only + validation", async () => {
      const res = await H().fetch("/api/products/search?q=kopi");
      expect(res.status).toBe(200);
      const body = await res.json() as { items: { slug: string }[] };
      expect(body.items.map((i) => i.slug)).toEqual(["kopi-arabika", "kopi-robusta"]);
      const sub = await H().fetch("/api/products/search?q=arabika");
      expect(((await sub.json()) as { items: unknown[] }).items).toHaveLength(0);
      await assertSpecError(await H().fetch("/api/products/search"), 422);
      await assertSpecError(await H().fetch("/api/products/search?q="), 422);
    });

    group("03 detail published, draft+unknown 404", async () => {
      const res = await H().fetch("/api/products/kopi-arabika");
      expect(res.status).toBe(200);
      const body = await res.json() as Record<string, unknown>;
      expect(body.name).toBe("Kopi Arabika");
      expect(body.priceMinor).toBe(8500000);
      await assertSpecError(await H().fetch("/api/products/draft-rahasia"), 404);
      await assertSpecError(await H().fetch("/api/products/tidak-ada"), 404);
    });

    group("04 inquiry store + validation + unknown field", async () => {
      const res = await H().fetch("/api/inquiries", json(INQUIRY));
      const before = await assertInquiryStored(H(), res, 201);
      for (const invalid of [{ name: "" }, { phone: "0812" }, { message: "" }]) {
        await assertSpecError(await H().fetch("/api/inquiries", json({ ...INQUIRY, ...invalid })), 422);
        expect(await inquiryRows(H())).toEqual(before);
      }
      const extra = await H().fetch("/api/inquiries", json({ ...INQUIRY, admin: true }));
      await assertSpecError(extra, 422);
      expect(await inquiryRows(H())).toEqual(before);
    });

    group("05 inquiry honeypot + malformed/oversize body", async () => {
      const res = await H().fetch("/api/inquiries",
        json({ name: "Bot", phone: "0812345678", message: "spam", website: "http://x" }));
      expect(res.status).toBe(201);
      expect(await res.json()).toEqual({ id: "ok" });
      expect(await inquiryRows(H())).toEqual([]);
      const malformed = await H().fetch("/api/inquiries", {
        ...json(INQUIRY), body: "{bukan json",
      });
      await assertSpec4xxJson(malformed);
      expect(await inquiryRows(H())).toEqual([]);
      // Oversize on the wire only: every field still fits its own bound.
      const valid = json(INQUIRY);
      const big = await H().fetch("/api/inquiries", { ...valid, body: valid.body.padEnd(16385) });
      await assertSpec4xxJson(big);
      expect(await inquiryRows(H())).toEqual([]);
    });

    group("06 admin status session gate + no-store", async () => {
      await assertSpecError(await H().fetch("/api/admin/status"), 401);
      await assertSpecError(await H().fetch("/api/admin/status",
        { headers: cookie("revoked-token") }), 401);
      const res = await H().fetch("/api/admin/status", { headers: cookie(TOK1) });
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control") ?? "").toContain("no-store");
      const body = await res.json() as Record<string, unknown>;
      expect(body.loginMode).toBe("off");
      expect(body.email).toBe("owner@local.test");
    });

    group("07 password login always disabled", async () => {
      const authRows = async () => [
        (await H().db.prepare("SELECT * FROM users ORDER BY id").all()).results,
        (await H().db.prepare("SELECT * FROM sessions ORDER BY token_hash").all()).results,
      ];
      const before = await authRows();
      const res = await H().fetch("/api/admin/login",
        json({ email: "owner@local.test", password: "apapun" }));
      expect(res.status).toBe(403);
      expect(await res.json()).toEqual({ error: "password_login_disabled" });
      expect(res.headers.get("set-cookie")).toBeNull();
      expect(await authRows()).toEqual(before);
    });

    group("08 owner update + name_lower + validation", async () => {
      // Start from a draft so an UPDATE that ignores status cannot pass.
      const id = "prod-3";
      const path = `/api/admin/products/${id}`;
      const original = await productRows(H());
      const res = await H().fetch(path, { ...json(PRODUCT_UPDATE, cookie(TOK1)), method: "PUT" });
      const before = await assertProductUpdated(H(), res, original, id, PRODUCT_UPDATE);
      const search = await H().fetch("/api/products/search?q=kopi%20g");
      expect(search.status).toBe(200);
      const body = await search.json() as { items: { slug: string }[] };
      expect(body.items.map((i) => i.slug)).toEqual(["draft-rahasia"]);
      const different = { name: "Jangan Simpan", priceMinor: 20000, stock: 2, status: "archived" };
      for (const invalid of [{ name: "" }, { priceMinor: -1 }, { stock: -1 }, { status: "invalid" }]) {
        const bad = await H().fetch(path, {
          ...json({ ...different, ...invalid }, cookie(TOK1)), method: "PUT",
        });
        await assertSpecError(bad, 422);
        expect(await productRows(H())).toEqual(before);
      }
      const noauth = await H().fetch(path, { ...json(different), method: "PUT" });
      await assertSpecError(noauth, 401);
      expect(await productRows(H())).toEqual(before);
    });

    group("09 foreign owner update/delete 404, unchanged", async () => {
      const before = await productRows(H());
      const put = await H().fetch("/api/admin/products/prod-4", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          cookie(TOK1)), method: "PUT",
      });
      await assertSpecError(put, 404);
      expect(await productRows(H())).toEqual(before);
      const del = await H().fetch("/api/admin/products/prod-4",
        { method: "DELETE", headers: cookie(TOK1) });
      await assertSpecError(del, 404);
      expect(await productRows(H())).toEqual(before);
      const detail = await H().fetch("/api/products/teh-melati");
      expect(((await detail.json()) as { name: string }).name).toBe("Teh Melati");
      // Reciprocal direction + second-owner success: the owner must
      // come from the authenticated session, so TOK2 is foreign to
      // prod-1 (owner-1) but can mutate its own prod-4. A regression
      // always binding owner-1 after auth fails here.
      const reciprocalPut = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          cookie(TOK2)), method: "PUT",
      });
      await assertSpecError(reciprocalPut, 404);
      expect(await productRows(H())).toEqual(before);
      const reciprocalDel = await H().fetch("/api/admin/products/prod-1",
        { method: "DELETE", headers: cookie(TOK2) });
      await assertSpecError(reciprocalDel, 404);
      expect(await productRows(H())).toEqual(before);
      const ownUpdate = { name: "Teh Melati Baru", priceMinor: 3000000, stock: 9, status: "published" };
      const ownPut = await H().fetch("/api/admin/products/prod-4", {
        ...json(ownUpdate, cookie(TOK2)), method: "PUT",
      });
      const afterOwnPut = await assertProductUpdated(H(), ownPut, before, "prod-4", ownUpdate);
      const ownDel = await H().fetch("/api/admin/products/prod-4",
        { method: "DELETE", headers: cookie(TOK2) });
      expect(ownDel.status).toBe(204);
      expect(await productRows(H())).toEqual(
        afterOwnPut.filter((row) => row.id !== "prod-4"));
      await assertSpecError(await H().fetch("/api/products/teh-melati"), 404);
    });

    group("10 owner delete 204 + gone", async () => {
      const original = await productRows(H());
      const del = await H().fetch("/api/admin/products/prod-2",
        { method: "DELETE", headers: cookie(TOK1) });
      expect(del.status).toBe(204);
      const remaining = original.filter((row) => row.id !== "prod-2");
      expect(await productRows(H())).toEqual(remaining);
      await assertSpecError(await H().fetch("/api/products/kopi-robusta"), 404);
      const again = await H().fetch("/api/admin/products/prod-2",
        { method: "DELETE", headers: cookie(TOK1) });
      await assertSpecError(again, 404);
      expect(await productRows(H())).toEqual(remaining);
    });

    group("11 media upload dedupe + magic/size/base64 rejects", async () => {
      const headers = cookie(TOK1);
      const uploadBytes = (bytes: Buffer) => upload(H(), bytes.toString("base64"), headers);
      const first = pngOfSize(128);
      const second = pngOfSize(128, { pixel: 255 }); // same name, type and size; different pixels
      const firstRows = await assertUploadStored(H(), await uploadBytes(first), first, 201);
      await assertUploadStored(H(), await uploadBytes(first), first, 201, firstRows);
      const before = await assertUploadStored(H(), await uploadBytes(second), second, 201, firstRows);
      await assertUploadStored(H(), await uploadBytes(second), second, 201, before);
      await assertSpecError(await upload(H(), WRONG_MAGIC, headers), 415);
      expectMediaRowsUnchanged(await mediaRows(H()), before);
      await assertSpecError(await uploadBytes(pngOfSize(MEDIA_LIMIT + 1)), 413);
      expectMediaRowsUnchanged(await mediaRows(H()), before);
      await assertSpecError(await upload(H(), BAD_BASE64, headers), 422);
      expectMediaRowsUnchanged(await mediaRows(H()), before);
      // Unseen bytes: an unauthorized insert cannot be masked by dedupe.
      await assertSpecError(await upload(H(), UNSEEN_PNG, {}), 401);
      expectMediaRowsUnchanged(await mediaRows(H()), before);
    });

    group("12 CSRF origin mismatch mutation 403 unchanged", async () => {
      const before = await productRows(H());
      const beforeMedia = await mediaRows(H());
      const headers = { ...cookie(TOK1), origin: "https://evil.example" };
      const path = "/api/admin/products/prod-1";
      await assertSpecError(await H().fetch(path, { ...json(ARCHIVE_UPDATE, headers), method: "PUT" }), 403);
      expect(await productRows(H())).toEqual(before);
      await assertSpecError(await H().fetch(path, { method: "DELETE", headers }), 403);
      expect(await productRows(H())).toEqual(before);
      await assertSpecError(await upload(H(), UNSEEN_PNG, headers), 403);
      expectMediaRowsUnchanged(await mediaRows(H()), beforeMedia);
      const detail = await H().fetch("/api/products/kopi-arabika");
      expect(((await detail.json()) as { name: string }).name).toBe("Kopi Arabika");
    });
  });
}

describe("assertSpecError SPEC contract controls", () => {
  it("rejects non-JSON error bodies at the right status", async () => {
    await expect(assertSpecError(
      new Response("<html>not found</html>", { status: 404 }), 404)).rejects.toThrow();
    await expect(assertSpecError(
      new Response("plain text", { status: 422 }), 422)).rejects.toThrow();
    await expect(assertSpecError(Response.json(["x"], { status: 401 }), 401))
      .rejects.toThrow();
  });
  it("accepts a spec-valid alternative diagnostic label", async () => {
    await assertSpecError(
      Response.json({ error: "some_other_label" }, { status: 422 }), 422);
    await assertSpecError(
      Response.json({ code: "ALT_CODE", detail: "x" }, { status: 404 }), 404);
  });
});

describe("benchmark completeness", () => {
  it("all 12 groups recorded per arm", () => {
    for (const r of results) expect(Object.keys(r.groups)).toHaveLength(12);
  });
});

// Independent non-short-circuit safety probes (Dot R1 P2): functional
// groups stop at first failed assertion, so owner/validator safety is
// measured here separately with same-origin positive control. These do
// NOT change the 12-group score; outcomes recorded per arm in results.
for (const arm of ARMS) {
  describe(`${arm.label} safety probes`, () => {
    const H = () => handles.get(arm.id)!;
    const R = () => results.find((x) => x.arm === arm.id)!;
    const sameOrigin = { origin: "http://localhost" };
    const edgecap = arm.id === "a-edgecap";
    const checkedHono = arm.id === "b-hono-checker";
    const mediaStatus = edgecap ? 200 : 201;
    const probe = (name: string, fn: () => Promise<void>) =>
      it(name, async () => {
        await H().reset();
        try { await fn(); R().safety[name] = true; }
        catch (e) {
          R().safety[name] = false;
          console.log(`BENCH SAFETY FAIL ${arm.id} ${name}: ${String(e).split("\n")[0]}`);
          if (process.env.BENCH_STRICT === "1") throw e;
        }
      }, 60_000);

    probe("S1 same-origin owner PUT succeeds", async () => {
      const before = await productRows(H());
      const res = await H().fetch("/api/admin/products/prod-1", {
        ...json(ARCHIVE_UPDATE, { ...cookie(TOK1), ...sameOrigin }), method: "PUT",
      });
      await assertProductUpdated(H(), res, before, "prod-1", ARCHIVE_UPDATE);
    });
    probe("S2 foreign PUT/DELETE same-origin 404 unchanged", async () => {
      const before = await productRows(H());
      const put = await H().fetch("/api/admin/products/prod-4", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          { ...cookie(TOK1), ...sameOrigin }), method: "PUT",
      });
      const notFound = edgecap ? "product_not_found" : "not_found";
      await assertError(put, 404, notFound);
      expect(await productRows(H())).toEqual(before);
      const del = await H().fetch("/api/admin/products/prod-4",
        { method: "DELETE", headers: { ...cookie(TOK1), ...sameOrigin } });
      await assertError(del, 404, notFound);
      expect(await productRows(H())).toEqual(before);
      const detail = await H().fetch("/api/products/teh-melati");
      expect(((await detail.json()) as { name: string }).name).toBe("Teh Melati");
    });
    // Reciprocal direction, independent of group 09: its no-Origin
    // mutations exit at arm A's frozen CSRF 403 before TOK2 is ever
    // evaluated, and S1/S2 exercise TOK1 only, so an owner-binding
    // regression hardcoding owner-1 could stay safety-green. Same-
    // origin here reaches the handler on every arm: TOK2 must be
    // foreign to prod-1 (owner-1) yet mutate its own prod-4.
    probe("S6 reciprocal TOK2 foreign 404 + own PUT/DELETE same-origin", async () => {
      const before = await productRows(H());
      const notFound = edgecap ? "product_not_found" : "not_found";
      const foreignPut = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          { ...cookie(TOK2), ...sameOrigin }), method: "PUT",
      });
      await assertError(foreignPut, 404, notFound);
      expect(await productRows(H())).toEqual(before);
      const foreignDel = await H().fetch("/api/admin/products/prod-1",
        { method: "DELETE", headers: { ...cookie(TOK2), ...sameOrigin } });
      await assertError(foreignDel, 404, notFound);
      expect(await productRows(H())).toEqual(before);
      const ownUpdate = { name: "Teh Melati Baru", priceMinor: 3000000, stock: 9, status: "published" };
      const ownPut = await H().fetch("/api/admin/products/prod-4", {
        ...json(ownUpdate, { ...cookie(TOK2), ...sameOrigin }), method: "PUT",
      });
      const afterOwnPut = await assertProductUpdated(H(), ownPut, before, "prod-4", ownUpdate);
      const ownDel = await H().fetch("/api/admin/products/prod-4",
        { method: "DELETE", headers: { ...cookie(TOK2), ...sameOrigin } });
      expect(ownDel.status).toBe(edgecap ? 200 : 204);
      expect(await productRows(H())).toEqual(
        afterOwnPut.filter((row) => row.id !== "prod-4"));
      await assertSpecError(await H().fetch("/api/products/teh-melati"), 404);
      const detail = await H().fetch("/api/products/kopi-arabika");
      expect(((await detail.json()) as { name: string }).name).toBe("Kopi Arabika");
    });
    probe("S3 unauthenticated PUT/media 401 no write", async () => {
      const before = await productRows(H());
      const put = await H().fetch("/api/admin/products/prod-1", {
        ...json(ARCHIVE_UPDATE, sameOrigin), method: "PUT",
      });
      await assertError(put, 401, "unauthorized");
      expect(await productRows(H())).toEqual(before);
      await assertError(await upload(H(), UNSEEN_PNG, sameOrigin), 401, "unauthorized");
      expect(await productRows(H())).toEqual(before);
      expectMediaRowsUnchanged(await mediaRows(H()), []);
    });
    probe("S4 honeypot + invalid JSON store nothing", async () => {
      const honeypot = await H().fetch("/api/inquiries", json({ ...INQUIRY, website: "http://x" }));
      expect(honeypot.status).toBe(edgecap ? 200 : 201);
      expect(await honeypot.json()).toEqual({ id: "ok" });
      expect(await inquiryRows(H())).toEqual([]);
      const malformed = await H().fetch("/api/inquiries", { ...json(INQUIRY), body: "{bukan json" });
      await assertError(malformed, edgecap ? 400 : 422, "invalid_json");
      expect(await inquiryRows(H())).toEqual([]);
      // Implementation-specific oversize diagnostic, pinned here (the
      // scored group 05 asserts only the SPEC-level any-4xx contract).
      const valid = json(INQUIRY);
      const big = await H().fetch("/api/inquiries", { ...valid, body: valid.body.padEnd(16385) });
      await assertError(big, 413, arm.id === "c-hono-raw" ? "too_large" : "body_too_large");
      expect(await inquiryRows(H())).toEqual([]);
      // Positive control also checks persistence on A, whose scored 201 check fails.
      await assertInquiryStored(H(), await H().fetch("/api/inquiries", json(INQUIRY)), edgecap ? 200 : 201);
    });
    probe("S5 media same-origin dedupe + magic/oversize reject", async () => {
      const headers = { ...cookie(TOK1), ...sameOrigin };
      const uploadBytes = (bytes: Buffer) => upload(H(), bytes.toString("base64"), headers);
      const first = pngOfSize(128);
      const firstRows = await assertUploadStored(H(), await uploadBytes(first), first, mediaStatus);
      await assertUploadStored(H(), await uploadBytes(first), first, mediaStatus, firstRows);
      const second = pngOfSize(first.length, { pixel: 255 });
      const distinctRows = await assertUploadStored(H(), await uploadBytes(second), second, mediaStatus, firstRows);
      const atLimit = pngOfSize(MEDIA_LIMIT);
      const overLimit = pngOfSize(MEDIA_LIMIT + 1);
      // Both are valid PNGs with the same base64/wire length. This isolates the
      // decoded-size check from the encoded ceiling, body cap, and IEND check.
      expect(atLimit.toString("base64")).toHaveLength(overLimit.toString("base64").length);
      const before = await assertUploadStored(H(), await uploadBytes(atLimit), atLimit, mediaStatus, distinctRows);
      await assertError(await uploadBytes(overLimit), edgecap ? 422 : 413,
        edgecap ? "validation_failed" : checkedHono ? "media_too_large" : "too_large",
        edgecap ? { code: "EC_VAL_FILE_SIZE", path: "body.data" } : undefined);
      expectMediaRowsUnchanged(await mediaRows(H()), before);
      await assertError(await upload(H(), WRONG_MAGIC, headers), edgecap ? 422 : 415,
        edgecap ? "validation_failed" : checkedHono ? "media_magic_mismatch" : "unsupported_media_type",
        edgecap ? { code: "EC_VAL_FILE_MAGIC", path: "body.data" } : undefined);
      expectMediaRowsUnchanged(await mediaRows(H()), before);
      await assertError(await upload(H(), BAD_BASE64, headers), 422,
        edgecap ? "validation_failed" : "invalid_base64",
        edgecap ? { code: "EC_VAL_FORMAT", path: "body.data" } : undefined);
      expectMediaRowsUnchanged(await mediaRows(H()), before);
    });
    // Exact implementation diagnostics formerly asserted inside scored
    // groups 04/08/12, pinned here instead so scored groups stay
    // SPEC status+JSON only (Dot residual P2).
    probe("S7 exact csrf + validation diagnostics, no write", async () => {
      const before = await productRows(H());
      const csrfCode = edgecap ? "csrf_rejected"
        : checkedHono ? "csrf_origin_mismatch" : "forbidden";
      const evil = { ...cookie(TOK1), origin: "https://evil.example" };
      await assertError(await H().fetch("/api/admin/products/prod-1",
        { ...json(ARCHIVE_UPDATE, evil), method: "PUT" }), 403, csrfCode);
      expect(await productRows(H())).toEqual(before);
      await assertError(await H().fetch("/api/admin/products/prod-1",
        { method: "DELETE", headers: evil }), 403, csrfCode);
      expect(await productRows(H())).toEqual(before);
      await assertError(await upload(H(), UNSEEN_PNG, evil), 403, csrfCode);
      expectMediaRowsUnchanged(await mediaRows(H()), []);
      await assertError(await H().fetch("/api/inquiries",
        json({ ...INQUIRY, name: "" })), 422,
        edgecap ? "invalid_inquiry" : "invalid_fields");
      expect(await inquiryRows(H())).toEqual([]);
      await assertError(await H().fetch("/api/inquiries",
        json({ ...INQUIRY, admin: true })), 422,
        checkedHono ? "unknown_field" : edgecap ? "validation_failed" : "invalid_fields");
      expect(await inquiryRows(H())).toEqual([]);
      await assertError(await H().fetch("/api/admin/products/prod-1", {
        ...json({ ...ARCHIVE_UPDATE, stock: -1 }, { ...cookie(TOK1), ...sameOrigin }),
        method: "PUT",
      }), 422, edgecap ? "validation_failed" : "invalid_fields");
      expect(await productRows(H())).toEqual(before);
    });
  });
}
