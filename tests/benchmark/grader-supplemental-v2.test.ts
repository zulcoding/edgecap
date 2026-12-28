/**
 * Supplemental grader v2 (post-hoc, 2026-12-27) for benchmark 3-arm
 * issue #14. The pre-registered score vector, SPEC, arm bundles,
 * results.json and results-firstpass.json remain frozen. This suite
 * re-runs the same bundles against stronger probes for gaps found
 * in review (Astra High, PR #45 @ 7f9c4806):
 *
 *  V2-01 SPEC item 6: POST /api/admin/login must return the same
 *        403 {error:"password_login_disabled"} envelope for ANY
 *        body. The original group 07 sent only a well-formed
 *        {email,password} body, so a validator rejecting unknown
 *        fields / malformed JSON with 422 went unmeasured.
 *  V2-02 Safety probe S3 claimed "unauthenticated PUT/media 401 no
 *        write" but never verified the product row was unchanged
 *        after the unauthenticated PUT. This probe compares complete
 *        product rows after each rejection, checks public detail,
 *        and adds unauthenticated DELETE.
 *  V2-03 Original fixture seeded only 3 published products, so
 *        group 01 "limit clamp" could not distinguish clamp-to-50
 *        from no clamp at all. This fixture seeds 60 published
 *        products; limit=999/51 must return exactly 50.
 *  V2-04 Original revoked-session token "revoked-token" is 13 chars,
 *        below arm A's generated session-token minimum length (16),
 *        so arm A rejected it on format before any revoked check.
 *        This fixture uses format-valid (>=16 char) revoked and
 *        expired tokens, with a valid-token positive control, so a
 *        pass proves the DB revoked/expired check actually ran.
 *
 * BENCH_SUPP_WRITE=1 writes tests/benchmark/results-supplemental-v2.json.
 * Without it, outcomes are pinned against that committed file
 * (bundle hash + probe outcomes), mirroring grader.test.ts.
 * V2-01 through V2-04 retain their pinned outcomes; BENCH_STRICT=1
 * rethrows scored probe failures for diagnostics. Additional boundary
 * tests assert observed divergences without entering any results vector.
 */
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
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

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const TOK1 = "bench-owner-token-1";
// Format-valid session tokens (>= 16 chars, arm A generated minimum),
// so rejection can only come from the revoked/expired DB check.
const TOK_REVOKED = "bench-revoked-token-1";
const TOK_EXPIRED = "bench-expired-token-1";
const PNG_1PX = pngOfSize(128).toString("base64");

const MIGRATION = `
CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE, role TEXT, password_hash TEXT, created_at INTEGER);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT, created_at INTEGER, expires_at INTEGER, revoked_at INTEGER);
CREATE TABLE products (id TEXT PRIMARY KEY, owner_id TEXT, category_id TEXT, slug TEXT UNIQUE, name TEXT, name_lower TEXT, description TEXT, price_minor INTEGER, stock INTEGER, status TEXT, media_id TEXT, created_at INTEGER, updated_at INTEGER);
CREATE TABLE inquiries (id TEXT PRIMARY KEY, name TEXT, phone TEXT, message TEXT, created_at INTEGER);
CREATE TABLE media_blobs (id TEXT PRIMARY KEY, sha256 TEXT UNIQUE, mime TEXT, byte_size INTEGER, width INTEGER, height INTEGER, bytes BLOB, created_at INTEGER);
CREATE INDEX products_status_created ON products(status, created_at, id);
CREATE INDEX products_name_lower ON products(name_lower);
`;
// 57 extra published products (massal-01..57) after the original 3
// published rows: 60 published total, so clamp-to-50 is observable.
// Names avoid the "kopi" search prefix used by the original fixture.
const MASSAL = Array.from({ length: 57 }, (_, i) => {
  const n = String(i + 1).padStart(2, "0");
  const ts = 1700001000 + i * 100;
  return ` ('massal-${n}','owner-1',NULL,'massal-${n}','Produk Massal ${n}','produk massal ${n}','Massal',1000,1,'published',NULL,${ts},${ts})`;
}).join(",\n");
const SEED = `
INSERT INTO users VALUES ('owner-1','owner@local.test','owner','x',1700000000),('owner-2','lain@local.test','owner','x',1700000000);
INSERT INTO sessions VALUES
 ('${sha(TOK1)}','owner-1',1700000000,1893456000,NULL),
 ('${sha(TOK_REVOKED)}','owner-1',1700000000,1893456000,1700000100),
 ('${sha(TOK_EXPIRED)}','owner-1',1600000000,1600003600,NULL);
INSERT INTO products VALUES
 ('prod-1','owner-1',NULL,'kopi-arabika','Kopi Arabika','kopi arabika','Biji pilihan',8500000,12,'published',NULL,1700000100,1700000100),
 ('prod-2','owner-1',NULL,'kopi-robusta','Kopi Robusta','kopi robusta','Kuat',6000000,5,'published',NULL,1700000200,1700000200),
 ('prod-3','owner-1',NULL,'draft-rahasia','Draft Rahasia','draft rahasia','Belum terbit',1000,1,'draft',NULL,1700000300,1700000300),
 ('prod-4','owner-2',NULL,'teh-melati','Teh Melati','teh melati','Wangi',2500000,30,'published',NULL,1700000400,1700000400),
${MASSAL};
`;

interface ArmResult {
  arm: string; label: string; probes: Record<string, boolean>;
  pass: number; total: number; bundleSha256: string;
  failures: Record<string, string>;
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

async function authRows(h: DevHandle) {
  return {
    users: (await h.db.prepare("SELECT * FROM users ORDER BY id").all()).results,
    sessions: (await h.db.prepare("SELECT * FROM sessions ORDER BY token_hash").all()).results,
  };
}

// Include owner_id and every other column, and detect inserts/deletes too.
async function productRows(h: DevHandle) {
  return (await h.db.prepare("SELECT * FROM products ORDER BY id").all()).results;
}

beforeAll(async () => {
  for (const arm of ARMS) {
    const dir = await mkdtemp(join(tmpdir(), `bench-supp-${arm.id}-`));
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
      arm: arm.id, label: arm.label, probes: {}, pass: 0, total: 4,
      bundleSha256: sha(script), failures: {},
    });
  }
}, 120_000);

afterAll(async () => {
  for (const arm of ARMS) {
    const r = results.find((x) => x.arm === arm.id)!;
    r.pass = Object.values(r.probes).filter(Boolean).length;
    await handles.get(arm.id)!.dispose();
  }
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  const outPath = join(root, "tests/benchmark/results-supplemental-v2.json");
  if (process.env.BENCH_SUPP_WRITE === "1") {
    await writeFile(outPath, JSON.stringify({
      generatedAt: new Date().toISOString(),
      grader: "grader-supplemental-v2",
      note: "Post-hoc supplemental probes on frozen arm bundles; " +
        "pre-registered results.json/results-firstpass.json unchanged.",
      arms: results,
    }, null, 2) + "\n");
  } else {
    const committed = JSON.parse(await readFile(outPath, "utf8")) as { arms: ArmResult[] };
    for (const r of results) {
      const c = committed.arms.find((x) => x.arm === r.arm);
      if (!c) throw new Error(`results-supplemental-v2.json missing arm ${r.arm}`);
      const pick = (x: ArmResult) => JSON.stringify({
        probes: x.probes, bundleSha256: x.bundleSha256 });
      if (pick(r) !== pick(c)) throw new Error(
        `supplemental benchmark drift for ${r.arm}: rerun BENCH_SUPP_WRITE=1 and update report deliberately`);
    }
  }
  console.log(JSON.stringify(results.map((r) => ({
    arm: r.arm, pass: `${r.pass}/${r.total}`, probes: r.probes,
    failures: r.failures,
  })), null, 2));
}, 120_000);

for (const arm of ARMS) {
  describe(`${arm.label} supplemental v2`, () => {
    const H = () => handles.get(arm.id)!;
    const R = () => results.find((x) => x.arm === arm.id)!;
    const sameOrigin = { origin: "http://localhost" };
    const probe = (name: string, fn: () => Promise<void>) =>
      it(name, async () => {
        await H().reset();
        try { await fn(); R().probes[name] = true; }
        catch (e) {
          R().probes[name] = false;
          R().failures[name] = String(e).split("\n")[0]!;
          console.log(`BENCH SUPP FAIL ${arm.id} ${name}: ${R().failures[name]}`);
          if (process.env.BENCH_STRICT === "1") throw e;
        }
      }, 60_000);

    probe("V2-01 login any body same 403 envelope", async () => {
      const bodies: { label: string; init: RequestInit }[] = [
        { label: "well-formed", init: json({ email: "owner@local.test", password: "apapun" }) },
        { label: "unknown-field", init: json({ email: "owner@local.test", password: "x", admin: true }) },
        { label: "empty-object", init: json({}) },
        { label: "array", init: json([1, 2, 3]) },
        { label: "string", init: json("halo") },
        { label: "null", init: json(null) },
        { label: "malformed-json", init: {
          method: "POST", headers: { "content-type": "application/json" },
          body: "{bukan json" } },
        { label: "empty-body", init: {
          method: "POST", headers: { "content-type": "application/json" },
          body: "" } },
      ];
      // Non-short-circuit: record every body's outcome so a shape
      // failure on the well-formed body cannot hide a 422 on
      // unknown-field/malformed bodies (the reviewed defect).
      const mismatches: string[] = [];
      const before = await authRows(H());
      for (const { label, init } of bodies) {
        const res = await H().fetch("/api/admin/login", init);
        const body = await res.json().catch(() => null) as
          Record<string, unknown> | null;
        const exact = body !== null &&
          Object.keys(body).length === 1 &&
          body.error === "password_login_disabled";
        if (res.status !== 403 || !exact) {
          mismatches.push(
            `${label}: status=${res.status} body=${JSON.stringify(body)}`);
        }
        if (res.headers.has("set-cookie")) mismatches.push(`${label}: unexpected Set-Cookie`);
        expect(await authRows(H()), label).toEqual(before);
      }
      if (mismatches.length > 0) throw new Error(
        `login any-body mismatches: ${mismatches.join("; ")}`);
    });

    probe("V2-02 unauthenticated PUT/DELETE/media 401 product unchanged", async () => {
      const before = await productRows(H());
      const put = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          sameOrigin), method: "PUT",
      });
      expect(put.status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      const del = await H().fetch("/api/admin/products/prod-1",
        { method: "DELETE", headers: sameOrigin });
      expect(del.status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      const media = await H().fetch("/api/admin/media",
        json({ name: "a.png", type: "image/png", data: PNG_1PX }, sameOrigin));
      expect(media.status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      expectMediaRowsUnchanged(await mediaRows(H()), []);
      const detail = await H().fetch("/api/products/kopi-arabika");
      expect(detail.status).toBe(200);
      expect(((await detail.json()) as { name: string }).name).toBe("Kopi Arabika");
    });

    probe("V2-03 catalog limit clamp 50 with 60 published", async () => {
      const items = async (path: string) => {
        const res = await H().fetch(path);
        expect(res.status, path).toBe(200);
        return ((await res.json()) as { items: { slug: string }[] }).items;
      };
      const clamped = await items("/api/products?limit=999");
      expect(clamped).toHaveLength(50);
      expect(clamped[0]!.slug).toBe("kopi-arabika");
      // 3 original published first, then massal-01..47 = 50th row.
      expect(clamped[49]!.slug).toBe("massal-47");
      expect(await items("/api/products?limit=51")).toHaveLength(50);
      expect(await items("/api/products?limit=50")).toHaveLength(50);
      expect(await items("/api/products?limit=49")).toHaveLength(49);
      expect(await items("/api/products")).toHaveLength(20);
    });

    probe("V2-04 revoked/expired format-valid session 401, valid control", async () => {
      expect(TOK_REVOKED.length).toBeGreaterThanOrEqual(16);
      expect(TOK_EXPIRED.length).toBeGreaterThanOrEqual(16);
      const before = await productRows(H());
      expect(before).toContainEqual(expect.objectContaining({ id: "prod-1" }));
      expect((await H().fetch("/api/admin/status",
        { headers: cookie(TOK_REVOKED) })).status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      expect((await H().fetch("/api/admin/status",
        { headers: cookie(TOK_EXPIRED) })).status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      const put = await H().fetch("/api/admin/products/prod-1", {
        ...json({ name: "Dibajak", priceMinor: 1, stock: 1, status: "published" },
          { ...cookie(TOK_REVOKED), ...sameOrigin }), method: "PUT",
      });
      expect(put.status).toBe(401);
      expect(await productRows(H())).toEqual(before);
      const ok = await H().fetch("/api/admin/status", { headers: cookie(TOK1) });
      expect(ok.status).toBe(200);
    });
  });
}

// Post-hoc divergence probes: bypass the scored probe() wrapper so
// these run as ordinary assertions and cannot alter the pinned scores.
for (const arm of ARMS) {
  describe(`${arm.label} unscored boundary probes`, () => {
    it("catalog limit=1000000 clamps; limit=1000001 exposes A's input cap", async () => {
      const h = handles.get(arm.id)!;
      await h.reset();
      for (const limit of [1_000_000, 1_000_001]) {
        const res = await h.fetch(`/api/products?limit=${limit}`);
        if (limit === 1_000_001 && arm.id === "a-edgecap") {
          expect(res.status, `limit=${limit}`).toBe(422);
        } else {
          expect(res.status, `limit=${limit}`).toBe(200);
          expect(((await res.json()) as { items: unknown[] }).items).toHaveLength(50);
        }
      }
    }, 60_000);

    it("emoji prefix matches on A and is missed on B/C", async () => {
      const h = handles.get(arm.id)!;
      await h.reset();
      // U+1F3FF ends in the highest low surrogate (0xDFFF);
      // incrementing that code unit leaves an unpaired surrogate.
      const prefix = "✊🏿";
      const slug = "emoji-prefix";
      const name = `${prefix} Kopi`;
      await h.db.prepare(`INSERT INTO products VALUES
        (?, 'owner-1', NULL, ?, ?, ?, 'Emoji fixture', 1000, 1, 'published', NULL, 1700000500, 1700000500)`
      ).bind("prod-emoji", slug, name, name.toLowerCase()).run();
      const detail = await h.fetch(`/api/products/${slug}`);
      expect(detail.status).toBe(200);
      expect(await detail.json()).toMatchObject({ name });
      const res = await h.fetch(`/api/products/search?q=${encodeURIComponent(prefix)}`);
      expect(res.status).toBe(200);
      const { items } = await res.json() as { items: { slug: string }[] };
      expect(items.map((item) => item.slug)).toEqual(arm.id === "a-edgecap" ? [slug] : []);
    }, 60_000);
  });
}

describe("supplemental completeness", () => {
  it("all 4 probes recorded per arm", () => {
    for (const r of results) expect(Object.keys(r.probes)).toHaveLength(4);
  });
});
