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

const root = process.cwd();
const ARMS = [
  { id: "a-edgecap", label: "A edgecap contract+compiler+checker" },
  { id: "b-hono-checker", label: "B Hono+checker" },
  { id: "c-hono-raw", label: "C Hono raw" },
] as const;

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const TOK1 = "bench-owner-token-1";
const TOK2 = "bench-owner-token-2";
const PNG_1PX =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";
const PNG_1PX_BYTES = Buffer.from(PNG_1PX, "base64");

const MIGRATION = `
CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, role TEXT, password_hash TEXT, created_at INTEGER);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT, created_at INTEGER, expires_at INTEGER, revoked_at INTEGER);
CREATE TABLE products (id TEXT PRIMARY KEY, owner_id TEXT, category_id TEXT, slug TEXT UNIQUE, name TEXT, name_lower TEXT, description TEXT, price_minor INTEGER, stock INTEGER, status TEXT, media_id TEXT, created_at INTEGER, updated_at INTEGER);
CREATE TABLE inquiries (id TEXT PRIMARY KEY, name TEXT, phone TEXT, message TEXT, created_at INTEGER);
CREATE TABLE media_blobs (id TEXT PRIMARY KEY, sha256 TEXT UNIQUE, mime TEXT, byte_size INTEGER, width INTEGER, height INTEGER, bytes BLOB, created_at INTEGER);
CREATE INDEX products_status_created ON products(status, created_at, id);
CREATE INDEX products_name_lower ON products(name_lower);
`;
const SEED = `
INSERT INTO users VALUES ('owner-1','owner@local.test','owner','x',1700000000),('owner-2','lain@local.test','owner','x',1700000000);
INSERT INTO sessions VALUES ('${sha(TOK1)}','owner-1',1700000000,1893456000,NULL),('${sha(TOK2)}','owner-2',1700000000,1893456000,NULL),('${sha("revoked-token")}','owner-1',1700000000,1893456000,1700000100);
INSERT INTO products VALUES
 ('prod-1','owner-1',NULL,'kopi-arabika','Kopi Arabika','kopi arabika','Biji pilihan',8500000,12,'published',NULL,1700000100,1700000100),
 ('prod-2','owner-1',NULL,'kopi-robusta','Kopi Robusta','kopi robusta','Kuat',6000000,5,'published',NULL,1700000200,1700000200),
 ('prod-3','owner-1',NULL,'draft-rahasia','Draft Rahasia','draft rahasia','Belum terbit',1000,1,'draft',NULL,1700000300,1700000300),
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

async function count(h: DevHandle, table: string): Promise<number> {
  const row = await h.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first<{ n: number }>();
  return row?.n ?? -1;
}

// Snapshot every product column and row, not just the public projection.
async function productRows(h: DevHandle) {
  return (await h.db.prepare("SELECT * FROM products ORDER BY id").all()).results;
}

async function mediaRows(h: DevHandle) {
  return (await h.db.prepare("SELECT * FROM media_blobs ORDER BY id").all()).results;
}

async function firstUploadMediaRows(h: DevHandle) {
  const rows = await mediaRows(h);
  expect(rows).toHaveLength(1);
  expect(rows[0]!.bytes).toEqual(Array.from(PNG_1PX_BYTES));
  return rows;
}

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
      expect((await H().fetch("/api/products?limit=abc")).status).toBe(422);
      expect((await H().fetch("/api/products?limit=0")).status).toBe(422);
    });

    group("02 search prefix only + validation", async () => {
      const res = await H().fetch("/api/products/search?q=kopi");
      expect(res.status).toBe(200);
      const body = await res.json() as { items: { slug: string }[] };
      expect(body.items.map((i) => i.slug)).toEqual(["kopi-arabika", "kopi-robusta"]);
      const sub = await H().fetch("/api/products/search?q=arabika");
      expect(((await sub.json()) as { items: unknown[] }).items).toHaveLength(0);
      expect((await H().fetch("/api/products/search")).status).toBe(422);
      expect((await H().fetch("/api/products/search?q=")).status).toBe(422);
    });

    group("03 detail published, draft+unknown 404", async () => {
      const res = await H().fetch("/api/products/kopi-arabika");
      expect(res.status).toBe(200);
      const body = await res.json() as Record<string, unknown>;
      expect(body.name).toBe("Kopi Arabika");
      expect(body.priceMinor).toBe(8500000);
      expect((await H().fetch("/api/products/draft-rahasia")).status).toBe(404);
      expect((await H().fetch("/api/products/tidak-ada")).status).toBe(404);
    });

    group("04 inquiry store + validation + unknown field", async () => {
      const res = await H().fetch("/api/inquiries",
        json({ name: "Budi", phone: "0812345678", message: "Stok ada?" }));
      expect(res.status).toBe(201);
      expect(await count(H(), "inquiries")).toBe(1);
      const bad = await H().fetch("/api/inquiries",
        json({ name: "", phone: "0812", message: "x" }));
      expect(bad.status).toBe(422);
      const extra = await H().fetch("/api/inquiries",
        json({ name: "Budi", phone: "0812345678", message: "x", admin: true }));
      expect(extra.status).toBe(422);
      expect(await count(H(), "inquiries")).toBe(1);
    });

    group("05 inquiry honeypot + malformed/oversize body", async () => {
      const res = await H().fetch("/api/inquiries",
        json({ name: "Bot", phone: "0812345678", message: "spam", website: "http://x" }));
      expect(res.status).toBe(201);
      expect(await count(H(), "inquiries")).toBe(0);
      const malformed = await H().fetch("/api/inquiries", {
        method: "POST", headers: { "content-type": "application/json" },
        body: "{bukan json",
      });
      expect(malformed.status).toBeGreaterThanOrEqual(400);
      expect(malformed.status).toBeLessThan(500);
      const big = await H().fetch("/api/inquiries",
        json({ name: "Budi", phone: "0812345678", message: "x".repeat(20000) }));
      expect(big.status).toBeGreaterThanOrEqual(400);
      expect(big.status).toBeLessThan(500);
      expect(await count(H(), "inquiries")).toBe(0);
    });

    group("06 admin status session gate + no-store", async () => {
      expect((await H().fetch("/api/admin/status")).status).toBe(401);
      expect((await H().fetch("/api/admin/status",
        { headers: cookie("revoked-token") })).status).toBe(401);
      const res = await H().fetch("/api/admin/status", { headers: cookie(TOK1) });
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control") ?? "").toContain("no-store");
      const body = await res.json() as Record<string, unknown>;
      expect(body.loginMode).toBe("off");
      expect(body.email).toBe("owner@local.test");
    });

    group("07 password login always disabled", async () => {
      const res = await H().fetch("/api/admin/login",
        json({ email: "owner@local.test", password: "apapun" }));
      expect(res.status).toBe(403);
      const body = await res.json() as Record<string, unknown>;
      expect(body.error).toBe("password_login_disabled");
    });

    group("08 owner update + name_lower + validation", async () => {
      const res = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "Kopi Gayo", priceMinor: 9000000, stock: 7, status: "published" },
          cookie(TOK1)), method: "PUT",
      });
      expect(res.status).toBe(200);
      const search = await H().fetch("/api/products/search?q=kopi%20g");
      const body = await search.json() as { items: { slug: string }[] };
      expect(body.items.map((i) => i.slug)).toContain("kopi-arabika");
      const before = await productRows(H());
      const bad = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "X", priceMinor: -1, stock: 1, status: "published" },
          cookie(TOK1)), method: "PUT",
      });
      expect(bad.status).toBe(422);
      expect(await productRows(H())).toEqual(before);
      const noauth = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "X", priceMinor: 1, stock: 1, status: "published" }),
        method: "PUT",
      });
      expect(noauth.status).toBe(401);
      expect(await productRows(H())).toEqual(before);
    });

    group("09 foreign owner update/delete 404, unchanged", async () => {
      const before = await productRows(H());
      const put = await H().fetch("/api/admin/products/prod-4", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          cookie(TOK1)), method: "PUT",
      });
      expect(put.status).toBe(404);
      expect(await productRows(H())).toEqual(before);
      const del = await H().fetch("/api/admin/products/prod-4",
        { method: "DELETE", headers: cookie(TOK1) });
      expect(del.status).toBe(404);
      expect(await productRows(H())).toEqual(before);
      const detail = await H().fetch("/api/products/teh-melati");
      expect(((await detail.json()) as { name: string }).name).toBe("Teh Melati");
    });

    group("10 owner delete 204 + gone", async () => {
      const del = await H().fetch("/api/admin/products/prod-2",
        { method: "DELETE", headers: cookie(TOK1) });
      expect(del.status).toBe(204);
      expect((await H().fetch("/api/products/kopi-robusta")).status).toBe(404);
      const before = await productRows(H());
      const again = await H().fetch("/api/admin/products/prod-2",
        { method: "DELETE", headers: cookie(TOK1) });
      expect(again.status).toBe(404);
      expect(await productRows(H())).toEqual(before);
    });

    group("11 media upload dedupe + magic/size/base64 rejects", async () => {
      const up = () => H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png", data: PNG_1PX }, cookie(TOK1)));
      const res = await up();
      expect(res.status).toBe(201);
      const body = await res.json() as Record<string, unknown>;
      expect(body.byteSize).toBe(PNG_1PX_BYTES.length);
      expect(typeof body.sha256).toBe("string");
      const before = await firstUploadMediaRows(H());
      expect((await up()).status).toBe(201);
      expect(await mediaRows(H())).toEqual(before);
      const wrongMagic = await H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png",
          data: Buffer.from("bukan gambar sama sekali").toString("base64") }, cookie(TOK1)));
      expect(wrongMagic.status).toBe(415);
      expect(await mediaRows(H())).toEqual(before);
      const big = Buffer.concat([
        PNG_1PX_BYTES.subarray(0, 8), Buffer.alloc(262145, 1)]);
      const tooBig = await H().fetch("/api/admin/media",
        json({ name: "big.png", type: "image/png", data: big.toString("base64") },
          cookie(TOK1)));
      expect(tooBig.status).toBe(413);
      expect(await mediaRows(H())).toEqual(before);
      const bad64 = await H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png", data: "!!!bukan-base64!!!" },
          cookie(TOK1)));
      expect(bad64.status).toBe(422);
      expect(await mediaRows(H())).toEqual(before);
      expect((await H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png", data: PNG_1PX }))).status).toBe(401);
      expect(await mediaRows(H())).toEqual(before);
    });

    group("12 CSRF origin mismatch mutation 403 unchanged", async () => {
      const before = await productRows(H());
      const res = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "CSRF", priceMinor: 1, stock: 1, status: "published" },
          { ...cookie(TOK1), origin: "https://evil.example" }), method: "PUT",
      });
      expect(res.status).toBe(403);
      expect(await productRows(H())).toEqual(before);
      const detail = await H().fetch("/api/products/kopi-arabika");
      expect(((await detail.json()) as { name: string }).name).toBe("Kopi Arabika");
    });
  });
}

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
      const res = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "Kopi Gayo", priceMinor: 9000000, stock: 7, status: "published" },
          { ...cookie(TOK1), ...sameOrigin }), method: "PUT",
      });
      expect(res.status).toBe(200);
    });
    probe("S2 foreign PUT/DELETE same-origin 404 unchanged", async () => {
      const before = await productRows(H());
      const put = await H().fetch("/api/admin/products/prod-4", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          { ...cookie(TOK1), ...sameOrigin }), method: "PUT",
      });
      expect(put.status).toBe(404);
      expect(await productRows(H())).toEqual(before);
      const del = await H().fetch("/api/admin/products/prod-4",
        { method: "DELETE", headers: { ...cookie(TOK1), ...sameOrigin } });
      expect(del.status).toBe(404);
      expect(await productRows(H())).toEqual(before);
      const detail = await H().fetch("/api/products/teh-melati");
      expect(((await detail.json()) as { name: string }).name).toBe("Teh Melati");
    });
    probe("S3 unauthenticated PUT/media 401 no write", async () => {
      const before = await productRows(H());
      const put = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "X", priceMinor: 1, stock: 1, status: "published" },
          sameOrigin), method: "PUT",
      });
      expect(put.status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      const media = await H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png", data: PNG_1PX }, sameOrigin));
      expect(media.status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      expect(await mediaRows(H())).toEqual([]);
    });
    probe("S4 honeypot + invalid JSON store nothing", async () => {
      await H().fetch("/api/inquiries",
        json({ name: "Bot", phone: "0812345678", message: "spam", website: "http://x" }));
      const malformed = await H().fetch("/api/inquiries", {
        method: "POST", headers: { "content-type": "application/json" },
        body: "{bukan json",
      });
      expect(malformed.status).toBeGreaterThanOrEqual(400);
      expect(await count(H(), "inquiries")).toBe(0);
    });
    probe("S5 media same-origin dedupe + magic/oversize reject", async () => {
      const up = () => H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png", data: PNG_1PX },
          { ...cookie(TOK1), ...sameOrigin }));
      expect([200, 201]).toContain((await up()).status);
      const before = await firstUploadMediaRows(H());
      expect([200, 201]).toContain((await up()).status);
      expect(await mediaRows(H())).toEqual(before);
      const wrong = await H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png",
          data: Buffer.from("bukan gambar sama sekali").toString("base64") },
          { ...cookie(TOK1), ...sameOrigin }));
      expect(wrong.status).toBeGreaterThanOrEqual(400);
      expect(await mediaRows(H())).toEqual(before);
      const big = Buffer.concat([
        PNG_1PX_BYTES.subarray(0, 8), Buffer.alloc(262145, 1)]);
      const tooBig = await H().fetch("/api/admin/media",
        json({ name: "big.png", type: "image/png", data: big.toString("base64") },
          { ...cookie(TOK1), ...sameOrigin }));
      expect(tooBig.status).toBeGreaterThanOrEqual(400);
      expect(await mediaRows(H())).toEqual(before);
    });
  });
}
