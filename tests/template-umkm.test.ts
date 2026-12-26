import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  assertNotSeedCredential,
  assertSeedAllowed,
  bootstrapAllowed,
  createUmkmApp,
  hashPassword,
  hashSessionToken,
  loginThrottle,
  loginWithPassword,
  MAX_MEDIA_BYTES,
  MEDIA_WIRE_MAX_BYTES,
  MIGRATION_0001,
  normalizeName,
  PBKDF2_ITERATIONS,
  prefixRange,
  QUERIES,
  resolveAuthMode,
  sessionCookie,
  sessionIsValid,
  validateMedia,
  verifyPassword,
  type UmkmRepository,
} from "../packages/template-umkm/src/index.js";

function png(width: number, height: number, trailing = 0): Uint8Array {
  const bytes = new Uint8Array(8 + 25 + 12 + 12 + trailing);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  const view = new DataView(bytes.buffer);
  view.setUint32(8, 13);
  bytes.set([0x49, 0x48, 0x44, 0x52], 12); // IHDR
  view.setUint32(16, width);
  view.setUint32(20, height);
  view.setUint32(33, 0);
  bytes.set([0x49, 0x44, 0x41, 0x54], 37); // IDAT (empty payload)
  view.setUint32(45, 0);
  bytes.set([0x49, 0x45, 0x4e, 0x44], 49); // IEND
  return bytes;
}

function jpeg(width: number, height: number, trailing = 0): Uint8Array {
  // SOI, APP0(len 4), SOF0(len 11: precision, h, w, components...), EOI
  const bytes = new Uint8Array([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00, 0xff, 0xc0, 0x00, 0x0b, 0x08,
    (height >> 8) & 0xff, height & 0xff, (width >> 8) & 0xff, width & 0xff, 0x01, 0x01, 0x11,
    0x00, 0xff, 0xd9,
  ]);
  if (trailing === 0) return bytes;
  const out = new Uint8Array(bytes.length + trailing);
  out.set(bytes, 0);
  out.fill(0x3c, bytes.length); // '<' script-ish trailing payload
  return out;
}

function webpLossless(width: number, height: number): Uint8Array {
  const bytes = new Uint8Array(25);
  bytes.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  new DataView(bytes.buffer).setUint32(4, bytes.length - 8, true);
  bytes.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  bytes.set([0x56, 0x50, 0x38, 0x4c], 12); // VP8L
  bytes[20] = 0x2f;
  new DataView(bytes.buffer).setUint32(21, (width - 1) | ((height - 1) << 14), true);
  return bytes;
}

describe("media validation", () => {
  it("accepts PNG/JPEG/WebP with parsed dimensions", () => {
    expect(validateMedia(png(800, 600))).toMatchObject({ ok: true, mime: "image/png", width: 800, height: 600 });
    expect(validateMedia(jpeg(1024, 768))).toMatchObject({ ok: true, mime: "image/jpeg", width: 1024, height: 768 });
    expect(validateMedia(webpLossless(320, 240))).toMatchObject({ ok: true, mime: "image/webp", width: 320, height: 240 });
  });

  it("rejects SVG/PDF/GIF/HTML as 415 and oversize as 413", () => {
    const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>');
    const pdf = new TextEncoder().encode("%PDF-1.7\n");
    const gif = new TextEncoder().encode("GIF89a");
    for (const bad of [svg, pdf, gif]) {
      expect(validateMedia(bad)).toMatchObject({ ok: false, status: 415 });
    }
    const big = png(10, 10);
    const oversized = new Uint8Array(MAX_MEDIA_BYTES + 1);
    oversized.set(big, 0);
    expect(validateMedia(oversized)).toMatchObject({ ok: false, status: 413, code: "media_too_large" });
    expect(validateMedia(new Uint8Array(0))).toMatchObject({ ok: false, status: 415 });
  });

  it("rejects trailing-data polyglots and declared-type mismatch", () => {
    expect(validateMedia(png(10, 10, 8))).toMatchObject({ ok: false, code: "media_trailing_data" });
    expect(validateMedia(jpeg(10, 10, 4))).toMatchObject({ ok: false, code: "media_trailing_data" });
    expect(validateMedia(png(10, 10), "image/jpeg")).toMatchObject({ ok: false, code: "media_type_mismatch" });
    expect(validateMedia(png(10, 10), "image/png")).toMatchObject({ ok: true });
  });

  it("caps dimensions and total pixels (decompression bomb)", () => {
    expect(validateMedia(png(8193, 10))).toMatchObject({ ok: false, code: "media_dimensions" });
    expect(validateMedia(png(8192, 8192))).toMatchObject({ ok: false, code: "media_dimensions" });
    expect(validateMedia(png(0, 10))).toMatchObject({ ok: false, code: "media_dimensions" });
  });
});

describe("auth core", () => {
  it("hashes at the OWASP floor and verifies; wrong password fails", async () => {
    const stored = await hashPassword("correct horse battery staple");
    expect(stored.startsWith(`pbkdf2-sha256$${PBKDF2_ITERATIONS}$`)).toBe(true);
    await expect(verifyPassword("correct horse battery staple", stored)).resolves.toBe(true);
    await expect(verifyPassword("wrong password here", stored)).resolves.toBe(false);
    await expect(hashPassword("short")).rejects.toThrow(RangeError);
  });

  it("fails closed on stored hashes below the secure floor", async () => {
    const weak = `pbkdf2-sha256$100000$${"A".repeat(22)}$${"A".repeat(43)}`;
    await expect(verifyPassword("whatever-password", weak)).resolves.toBe(false);
    await expect(verifyPassword("whatever-password", "bcrypt$2y$10$abcdef")).resolves.toBe(false);
    await expect(verifyPassword("whatever-password", "garbage")).resolves.toBe(false);
  });

  it("password login is off unless explicitly enabled with CPU acknowledgement", () => {
    expect(resolveAuthMode({}).mode).toBe("disabled");
    expect(resolveAuthMode({ passwordLoginEnabled: true }).mode).toBe("disabled");
    expect(
      resolveAuthMode({ passwordLoginEnabled: true, acknowledgePasswordCpuCost: true }).mode,
    ).toBe("password");
  });

  it("throttles after 5 failures in the window and unlocks after the lock", () => {
    const now = 10_000_000;
    const four = [now - 4000, now - 3000, now - 2000, now - 1000];
    expect(loginThrottle(four, now).allowed).toBe(true);
    const five = [...four, now - 500];
    const locked = loginThrottle(five, now);
    expect(locked.allowed).toBe(false);
    expect(locked.retryAfterMs).toBeGreaterThan(0);
    expect(loginThrottle(five, now + 16 * 60 * 1000).allowed).toBe(true);
    // Failures older than the window do not lock.
    const old = Array.from({ length: 6 }, (_, i) => now - 20 * 60 * 1000 - i * 1000);
    expect(loginThrottle(old, now).allowed).toBe(true);
  });

  it("seed credentials are local-only and bootstrap is one-time", () => {
    expect(() => assertSeedAllowed("local")).not.toThrow();
    expect(() => assertSeedAllowed("production")).toThrow(/local-only/);
    expect(() => assertNotSeedCredential("admin@local.test", "x".repeat(20), "production")).toThrow();
    expect(() => assertNotSeedCredential("owner@shop.id", "local-admin-1234", "production")).toThrow();
    expect(() => assertNotSeedCredential("owner@shop.id", "a-real-long-password", "production")).not.toThrow();
    const secret = "s".repeat(40);
    expect(bootstrapAllowed({ userCount: 0, bootstrapConsumed: false, providedSecret: secret, expectedSecret: secret })).toBe(true);
    expect(bootstrapAllowed({ userCount: 1, bootstrapConsumed: false, providedSecret: secret, expectedSecret: secret })).toBe(false);
    expect(bootstrapAllowed({ userCount: 0, bootstrapConsumed: true, providedSecret: secret, expectedSecret: secret })).toBe(false);
    expect(bootstrapAllowed({ userCount: 0, bootstrapConsumed: false, providedSecret: "wrong", expectedSecret: secret })).toBe(false);
    expect(bootstrapAllowed({ userCount: 0, bootstrapConsumed: false, providedSecret: "short", expectedSecret: "short" })).toBe(false);
  });

  it("sessions hash before storage and expire/revoke correctly", async () => {
    const hash = await hashSessionToken("token-value");
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toContain("token-value");
    expect(sessionCookie("abc")).toContain("HttpOnly; Secure; SameSite=Lax");
    expect(sessionIsValid({ userId: "u1", expiresAtMs: 2000, revokedAtMs: null }, 1000)).toBe(true);
    expect(sessionIsValid({ userId: "u1", expiresAtMs: 1000, revokedAtMs: null }, 1000)).toBe(false);
    expect(sessionIsValid({ userId: "u1", expiresAtMs: 2000, revokedAtMs: 500 }, 1000)).toBe(false);
    expect(sessionIsValid(null, 1000)).toBe(false);
  });
});

describe("prefix search", () => {
  it("normalizes case/diacritics and builds a half-open range", () => {
    expect(normalizeName("  Kopi   Susu ")).toBe("kopi susu");
    expect(normalizeName("Café")).toBe("cafe");
    expect(prefixRange("Kopi")).toEqual(["kopi", "kopj"]);
    expect(prefixRange("")).toBeNull();
    expect(prefixRange("   ")).toBeNull();
  });
});

describe("schema and queries", () => {
  it("migration creates core tables; sessions in D1, media CHECK caps bytes/mime", () => {
    const db = new DatabaseSync(":memory:");
    db.exec(MIGRATION_0001);
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
      .all()
      .map((row) => (row as { name: string }).name);
    for (const table of ["users", "sessions", "categories", "products", "orders", "inquiries", "media_blobs", "site_settings"]) {
      expect(tables).toContain(table);
    }
    expect(() =>
      db.prepare(
        "INSERT INTO media_blobs (id, sha256, mime, byte_size, width, height, bytes, created_at) VALUES ('m1','h','image/svg+xml',10,1,1,x'00',0)",
      ).run(),
    ).toThrow();
    expect(() =>
      db.prepare(
        "INSERT INTO media_blobs (id, sha256, mime, byte_size, width, height, bytes, created_at) VALUES ('m1','h','image/png',262145,1,1,x'00',0)",
      ).run(),
    ).toThrow();
    db.close();
  });

  it("list/search/session queries are index SEARCH, never SCAN (zero-SCAN AC)", () => {
    const db = new DatabaseSync(":memory:");
    db.exec(MIGRATION_0001);
    const cases: [string, string, unknown[]][] = [
      ["list", QUERIES.listPublishedProducts, [null, null, null, 20]],
      ["listCategoryCursor", QUERIES.listPublishedProducts, ["c1", 100, "p9", 20]],
      ["search", QUERIES.searchPublishedProducts, ["kopi", "kopj", 20, null]],
      ["bySlug", QUERIES.getPublishedProductBySlug, ["kopi-susu"]],
      ["ownerList", QUERIES.listOwnerProducts, ["u1", null, 20]],
      ["session", QUERIES.getSession, ["hash"]],
      ["failures", QUERIES.recentLoginFailures, ["hash", 0]],
      ["mediaBySha", QUERIES.getMediaBySha, ["sha"]],
    ];
    for (const [name, sql, params] of cases) {
      const plan = db
        .prepare(`EXPLAIN QUERY PLAN ${sql}`)
        .all(...(params as never[]))
        .map((row) => (row as { detail: string }).detail)
        .join(" | ");
      expect(plan, name).not.toMatch(/\bSCAN\b(?!.*USING)/);
      expect(plan, name).toContain("SEARCH");
      expect(plan, name).not.toContain("TEMP B-TREE");
    }
    db.close();
  });

  it("queries use bound params, bounded LIMIT, owner predicate; no LIKE", () => {
    for (const [name, sql] of Object.entries(QUERIES)) {
      expect(sql.toUpperCase(), name).not.toContain(" LIKE ");
      expect(sql, name).not.toContain("${");
    }
    expect(QUERIES.updateOwnerProduct).toContain("owner_id = ?2");
    expect(QUERIES.deleteOwnerProduct).toContain("owner_id = ?2");
    expect(QUERIES.listPublishedProducts).toContain("LIMIT ?4");
    expect(QUERIES.searchPublishedProducts).toContain("name_lower >= ?1 AND name_lower < ?2");
  });
});

function fakeRepo(overrides: Partial<UmkmRepository> = {}): UmkmRepository {
  return {
    listPublishedProducts: async () => [],
    searchPublishedProducts: async () => [],
    getPublishedProductBySlug: async () => null,
    insertInquiry: async () => undefined,
    updateOwnerProduct: async () => 1,
    deleteOwnerProduct: async () => 1,
    putMedia: async (input) => input.id,
    getUserByEmail: async () => null,
    recentLoginFailures: async () => [],
    reserveLoginAttempt: async () => ({ id: 1, atMs: 0 }),
    completeLoginAttempt: async () => undefined,
    insertSession: async () => undefined,
    ...overrides,
  };
}

describe("app contract + login service", () => {
  it("declares public catalog cached, admin/media uncached, bounded budgets", () => {
    const app = createUmkmApp(fakeRepo(), { now: () => 0, newId: () => "id1" });
    const byPath = new Map(app.routes.map((r) => [`${r.method} ${r.path}`, r]));
    expect(byPath.get("GET /api/products")?.cache).toMatchObject({ browser: 60 });
    expect(byPath.get("PUT /api/admin/products/:id")?.cache).toBe("none");
    expect(byPath.get("PUT /api/admin/products/:id")?.auth).toEqual({ role: "owner" });
    // Wire budget covers base64 envelope; decoded limit stays MAX_MEDIA_BYTES.
    expect(byPath.get("POST /api/admin/media")?.budget.maxBytes).toBe(MEDIA_WIRE_MAX_BYTES);
    expect(MEDIA_WIRE_MAX_BYTES).toBeGreaterThanOrEqual(4 * Math.ceil(MAX_MEDIA_BYTES / 3) + 4096);
    for (const r of app.routes) expect(r.budget.external).toBe(0);
  });

  it("login refuses when disabled, locks before KDF, same 401 unknown vs wrong", async () => {
    const repo = fakeRepo();
    await expect(
      loginWithPassword(repo, {}, { email: "a@b.id", password: "x".repeat(20), nowMs: 1000 }),
    ).resolves.toMatchObject({ ok: false, status: 503, code: "password_login_disabled" });

    const enabled = { passwordLoginEnabled: true, acknowledgePasswordCpuCost: true };
    const lockedRepo = fakeRepo({
      reserveLoginAttempt: async () => null,
      recentLoginFailures: async () => [100, 200, 300, 400, 500],
      getUserByEmail: async () => {
        throw new Error("must not reach user lookup/KDF while locked");
      },
    });
    await expect(
      loginWithPassword(lockedRepo, enabled, { email: "a@b.id", password: "x".repeat(20), nowMs: 1000 }),
    ).resolves.toMatchObject({ ok: false, status: 429, code: "login_locked" });

    await expect(
      loginWithPassword(repo, enabled, { email: "ghost@b.id", password: "x".repeat(20), nowMs: 1000 }),
    ).resolves.toMatchObject({ ok: false, status: 401, code: "invalid_credentials" });
  });

  it("login success stores only the session hash", async () => {
    const passwordHash = await hashPassword("owner-long-password-1");
    let storedHash = "";
    const repo = fakeRepo({
      getUserByEmail: async () => ({ id: "u1", role: "owner", passwordHash }),
      insertSession: async (input) => {
        storedHash = input.tokenHash;
      },
    });
    const result = await loginWithPassword(
      repo,
      { passwordLoginEnabled: true, acknowledgePasswordCpuCost: true },
      { email: "Owner@Shop.id", password: "owner-long-password-1", nowMs: 5000 },
    );
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(storedHash).toBe(await hashSessionToken(result.sessionToken));
      expect(storedHash).not.toBe(result.sessionToken);
    }
  });

  it("whitespace/case email variants share one throttle bucket (Dot/Gemini P2)", async () => {
    const enabled = { passwordLoginEnabled: true, acknowledgePasswordCpuCost: true };
    // In-memory repo with the same atomic check-and-insert semantics as
    // QUERIES.reserveLoginAttempt (synchronous body = no interleave).
    const attempts = new Map<string, { atMs: number; succeeded: boolean }[]>();
    let nextId = 1;
    const byId = new Map<number, { atMs: number; succeeded: boolean }>();
    let userLookups = 0;
    let dbNowMs = 100_000;
    const repo = fakeRepo({
      getUserByEmail: async () => {
        userLookups++;
        return null;
      },
      // DB-authoritative clock: reservation time comes from the repo,
      // never from the caller's captured nowMs.
      reserveLoginAttempt: async ({ identifierHash, windowMs, maxFailures }) => {
        const rows = attempts.get(identifierHash) ?? [];
        const inWindow = rows.filter((r) => !r.succeeded && r.atMs > dbNowMs - windowMs);
        if (inWindow.length >= maxFailures) return null;
        const row = { atMs: dbNowMs, succeeded: false };
        rows.push(row);
        attempts.set(identifierHash, rows);
        byId.set(nextId, row);
        return { id: nextId++, atMs: dbNowMs };
      },
      completeLoginAttempt: async (id, succeeded) => {
        const row = byId.get(id);
        if (row) row.succeeded = succeeded;
      },
      recentLoginFailures: async (identifierHash, sinceMs) =>
        (attempts.get(identifierHash) ?? []).filter((r) => !r.succeeded && r.atMs > sinceMs).map((r) => r.atMs),
    });
    const variants = [
      "owner@shop.id",
      "owner@shop.id ",
      " owner@shop.id",
      "OWNER@SHOP.ID",
      "\tOwner@Shop.id  ",
    ];
    for (const [i, email] of variants.entries()) {
      dbNowMs = 100_000 + i * 1000;
      await expect(
        loginWithPassword(repo, enabled, {
          email,
          password: "x".repeat(20),
          nowMs: 100_000 + i * 1000,
          clientKey: " 1.2.3.4 ",
        }),
      ).resolves.toMatchObject({ ok: false, status: 401 });
    }
    // Sixth variant: same bucket, locked before user lookup/KDF. Its
    // captured nowMs is deliberately OLDER than the reservations
    // (out-of-order arrival) and must not mint an extra attempt.
    dbNowMs = 106_000;
    await expect(
      loginWithPassword(repo, enabled, {
        email: "owner@shop.id   ",
        password: "x".repeat(20),
        nowMs: 99_000,
        clientKey: "1.2.3.4",
      }),
    ).resolves.toMatchObject({ ok: false, status: 429, code: "login_locked" });
    expect(userLookups).toBe(5);
    expect(attempts.size).toBe(1);
  });

  it("concurrent attempts cannot all pass the pre-KDF bound", async () => {
    const enabled = { passwordLoginEnabled: true, acknowledgePasswordCpuCost: true };
    const passwordHash = await hashPassword("owner-long-password-1");
    const rows: { atMs: number; succeeded: boolean }[] = [];
    let nextId = 1;
    let userLookups = 0;
    const repo = fakeRepo({
      getUserByEmail: async () => {
        userLookups++;
        return { id: "u1", role: "owner", passwordHash };
      },
      // Atomic reservation: check+insert in one synchronous step, like
      // the single-statement SQL. A read-then-record repo would let
      // all 20 through to the KDF.
      reserveLoginAttempt: async ({ windowMs, maxFailures }) => {
        const dbNowMs = 200_000;
        const inWindow = rows.filter((r) => !r.succeeded && r.atMs > dbNowMs - windowMs);
        if (inWindow.length >= maxFailures) return null;
        rows.push({ atMs: dbNowMs, succeeded: false });
        return { id: nextId++, atMs: dbNowMs };
      },
      recentLoginFailures: async (_hash, sinceMs) =>
        rows.filter((r) => !r.succeeded && r.atMs > sinceMs).map((r) => r.atMs),
    });
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        loginWithPassword(repo, enabled, {
          email: i % 2 === 0 ? "owner@shop.id" : "owner@shop.id ",
          password: "wrong-password-123",
          // Distinct, nonmonotonic caller capture times.
          nowMs: 200_000 - i * 1000,
          clientKey: "1.2.3.4",
        }),
      ),
    );
    // At most LOGIN_MAX_FAILURES attempts reach user lookup + KDF.
    expect(userLookups).toBe(5);
    expect(results.filter((r) => !r.ok && r.status === 401)).toHaveLength(5);
    expect(results.filter((r) => !r.ok && r.status === 429)).toHaveLength(15);
  });

  it("reserveLoginAttempt SQL: DB-time cap, out-of-order/future rows, success frees slot", () => {
    const db = new DatabaseSync(":memory:");
    db.exec(MIGRATION_0001);
    const reserve = db.prepare(QUERIES.reserveLoginAttempt);
    const window = 15 * 60 * 1000;
    const dbNow = (
      db.prepare("SELECT CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) AS t").get() as { t: number }
    ).t;
    const ids: number[] = [];
    for (let i = 0; i < 20; i++) {
      const row = reserve.get("hash-a", window, 5) as { id: number; attempted_at: number } | undefined;
      if (row) {
        ids.push(row.id);
        // Timestamp is DB-authoritative, near real now — not caller input.
        expect(Math.abs(row.attempted_at - dbNow)).toBeLessThan(60_000);
      }
    }
    expect(ids).toHaveLength(5);
    // A different identifier has its own bucket.
    expect(reserve.get("hash-b", window, 5)).toBeDefined();
    // Completing one as success frees exactly one slot.
    db.prepare(QUERIES.completeLoginAttempt).run(ids[0] as number, 1);
    expect(reserve.get("hash-a", window, 5)).toBeDefined();
    expect(reserve.get("hash-a", window, 5)).toBeUndefined();
    // Out-of-order execution (Dot R2): five future-dated reservations
    // already in the DB (newer-time requests landed first / skewed
    // writer) still block a later reservation — no caller upper bound
    // can exclude them.
    const insert = db.prepare(
      "INSERT INTO login_attempts (identifier_hash, attempted_at, succeeded) VALUES (?, ?, 0)",
    );
    for (let i = 0; i < 5; i++) insert.run("hash-future", dbNow + 60_000 + i * 1000);
    expect(reserve.get("hash-future", window, 5)).toBeUndefined();
    // Rows older than the window do not block.
    for (let i = 0; i < 5; i++) insert.run("hash-old", dbNow - window - 1000 - i);
    expect(reserve.get("hash-old", window, 5)).toBeDefined();
    db.close();
  });

  it("spaces-only required text is rejected after normalization, never stored empty", async () => {
    const inserted: unknown[] = [];
    const updated: unknown[] = [];
    const repo = fakeRepo({
      insertInquiry: async (input) => {
        inserted.push(input);
      },
      updateOwnerProduct: async (_owner, _id, write) => {
        updated.push(write);
        return 1;
      },
    });
    const app = createUmkmApp(repo, { now: () => 0, newId: () => "id1" });
    const handler = (method: string, path: string) =>
      app.routes.find((r) => r.method === method && r.path === path)?.handler as (
        ctx: unknown,
      ) => Promise<unknown>;
    const inquiry = handler("POST", "/api/inquiries");
    for (const body of [
      { name: "   ", contact: "0812", message: "halo" },
      { name: "Budi", contact: "  ", message: "halo" },
      { name: "Budi", contact: "08", message: "halo" },
      { name: "Budi", contact: "0812", message: " \t " },
    ]) {
      await expect(inquiry({ user: null, input: { body } })).resolves.toMatchObject({
        status: 422,
        body: { code: "invalid_inquiry" },
      });
    }
    expect(inserted).toHaveLength(0);
    // Padded valid values are stored trimmed.
    await expect(
      inquiry({ user: null, input: { body: { name: " Budi ", contact: " 0812 ", message: " halo " } } }),
    ).resolves.toEqual({ ok: true });
    expect(inserted[0]).toMatchObject({ name: "Budi", contact: "0812", message: "halo" });

    const update = handler("PUT", "/api/admin/products/:id");
    const base = { description: "", priceMinor: 1000, stock: 1, status: "draft" };
    await expect(
      update({ user: { id: "u1", role: "owner" }, input: { params: { id: "p1" }, body: { ...base, name: "   " } } }),
    ).resolves.toMatchObject({ status: 422, body: { code: "invalid_product" } });
    expect(updated).toHaveLength(0);
    await expect(
      update({
        user: { id: "u1", role: "owner" },
        input: { params: { id: "p1" }, body: { ...base, name: " Kopi ", categoryId: "  ", mediaId: " m1 " } },
      }),
    ).resolves.toEqual({ ok: true });
    expect(updated[0]).toMatchObject({ name: "Kopi", categoryId: null, mediaId: "m1" });
  });
});
