/**
 * UMKM template contract definition + handler logic.
 *
 * Routes are declared with the edgecap contract (defineApp/route/s) so
 * the checker/compiler see auth, cache, budget, and bounded input/output
 * schemas statically. Handlers depend on a narrow repository interface;
 * the D1 adapter that runs QUERIES lands with the generated-worker slice
 * (#9/#13), which is also where session-cookie wiring belongs — the
 * contract context intentionally carries no raw env/DB capability.
 *
 * Cache discipline: only public GET catalog routes carry a browser cache
 * policy; every authenticated or mutating route is cache:"none"
 * (enforced by the contract types, checker EC101).
 */
import { defineApp, fail, route, s } from "../../contract/src/index.js";
import {
  hashIdentifier,
  hashSessionToken,
  LOGIN_MAX_FAILURES,
  LOGIN_WINDOW_MS,
  loginIdentifierKey,
  loginThrottle,
  normalizeEmail,
  resolveAuthMode,
  SESSION_TTL_SECONDS,
  createSessionToken,
  verifyPassword,
  type AuthConfig,
} from "./auth.js";
import { mediaSha256, validateMedia, type MediaMime } from "./media.js";
import { clampPageSize } from "./queries.js";
import { normalizeName, prefixRange } from "./search.js";

export interface ProductRow {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly description: string;
  readonly priceMinor: number;
  readonly stock: number;
  readonly categoryId: string | null;
  readonly mediaId: string | null;
  readonly createdAt: number;
}

export interface ProductWrite {
  readonly name: string;
  readonly nameLower: string;
  readonly description: string;
  readonly priceMinor: number;
  readonly stock: number;
  readonly status: "draft" | "published" | "archived";
  readonly categoryId: string | null;
  readonly mediaId: string | null;
}

export interface UmkmRepository {
  listPublishedProducts(input: {
    readonly categoryId: string | null;
    readonly cursorCreatedAt: number | null;
    readonly cursorId: string | null;
    readonly limit: number;
  }): Promise<readonly ProductRow[]>;
  searchPublishedProducts(input: {
    readonly lo: string;
    readonly hi: string;
    readonly categoryId: string | null;
    readonly limit: number;
  }): Promise<readonly ProductRow[]>;
  getPublishedProductBySlug(slug: string): Promise<ProductRow | null>;
  insertInquiry(input: {
    readonly id: string;
    readonly name: string;
    readonly contact: string;
    readonly message: string;
    readonly createdAt: number;
  }): Promise<void>;
  /** Returns affected rows; 0 = not found or not owned (caller 404s). */
  updateOwnerProduct(ownerId: string, id: string, write: ProductWrite): Promise<number>;
  deleteOwnerProduct(ownerId: string, id: string): Promise<number>;
  /** Insert-or-ignore by sha256; returns the stored media id. */
  putMedia(input: {
    readonly id: string;
    readonly sha256: string;
    readonly mime: MediaMime;
    readonly width: number;
    readonly height: number;
    readonly bytes: Uint8Array;
    readonly createdAt: number;
  }): Promise<string>;
  getUserByEmail(email: string): Promise<{
    readonly id: string;
    readonly role: string;
    readonly passwordHash: string | null;
  } | null>;
  recentLoginFailures(identifierHash: string, sinceMs: number): Promise<readonly number[]>;
  /**
   * Atomically reserve one pre-KDF login attempt (QUERIES.reserveLoginAttempt).
   * Returns the attempt id and the DB-authoritative reservation time,
   * or null when maxFailures failed/reserved attempts already exist
   * in the window — null means locked and the caller must not look up
   * the user or run the KDF. There is deliberately no caller timestamp
   * parameter: per-request capture times are nonmonotonic under
   * scheduling/network delay, so implementations must timestamp and
   * window-count from one authoritative clock (the DB's) in one
   * atomic check-and-insert step; a read-then-insert or
   * caller-timestamp implementation reopens the concurrent bypass.
   */
  reserveLoginAttempt(input: {
    readonly identifierHash: string;
    readonly windowMs: number;
    readonly maxFailures: number;
  }): Promise<{ readonly id: number; readonly atMs: number } | null>;
  /** Mark a reserved attempt succeeded; failures remain counted. */
  completeLoginAttempt(attemptId: number, succeeded: boolean): Promise<void>;
  insertSession(input: {
    readonly tokenHash: string;
    readonly userId: string;
    readonly createdAt: number;
    readonly expiresAt: number;
  }): Promise<void>;
}

const productOut = s.obj({
  id: s.str({ max: 64 }),
  slug: s.str({ max: 120 }),
  name: s.str({ max: 160 }),
  description: s.str({ max: 2000 }),
  priceMinor: s.int({ min: 0 }),
  stock: s.int({ min: 0 }),
  categoryId: s.opt(s.str({ max: 64 })),
  mediaId: s.opt(s.str({ max: 64 })),
  createdAt: s.int({ min: 0 }),
});

function toOut(row: ProductRow) {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    priceMinor: row.priceMinor,
    stock: row.stock,
    ...(row.categoryId === null ? {} : { categoryId: row.categoryId }),
    ...(row.mediaId === null ? {} : { mediaId: row.mediaId }),
    createdAt: row.createdAt,
  };
}

const publicBudget = { internal: 60, external: 0, maxBytes: 1024 } as const;
const writeBudget = { internal: 60, external: 0, maxBytes: 16_384 } as const;

export function createUmkmApp(repo: UmkmRepository, deps: { readonly now: () => number; readonly newId: () => string }) {
  return defineApp({
    routes: [
      route({
        method: "GET",
        path: "/api/products",
        auth: "public",
        cache: { browser: 60, swr: 300 },
        budget: publicBudget,
        input: {
          query: s.obj({
            q: s.opt(s.str({ max: 80 })),
            categoryId: s.opt(s.str({ max: 64 })),
            limit: s.opt(s.int({ min: 1, max: 50 })),
          }),
        },
        output: s.obj({ items: s.arr(productOut, { max: 50 }) }),
        handler: async (ctx) => {
          const limit = clampPageSize(ctx.input.query.limit);
          const range = ctx.input.query.q === undefined ? null : prefixRange(ctx.input.query.q);
          const rows =
            range !== null
              ? await repo.searchPublishedProducts({ lo: range[0], hi: range[1], categoryId: ctx.input.query.categoryId ?? null, limit })
              : await repo.listPublishedProducts({
                  categoryId: ctx.input.query.categoryId ?? null,
                  cursorCreatedAt: null,
                  cursorId: null,
                  limit,
                });
          return { items: rows.slice(0, limit).map(toOut) };
        },
      }),
      route({
        method: "GET",
        path: "/api/products/:slug",
        auth: "public",
        cache: { browser: 60, swr: 300 },
        budget: publicBudget,
        input: { params: s.obj({ slug: s.str({ max: 120, min: 1 }) }) },
        output: productOut,
        handler: async (ctx) => {
          const row = await repo.getPublishedProductBySlug(ctx.input.params.slug);
          if (row === null) return fail(404, "product_not_found");
          return toOut(row);
        },
      }),
      route({
        method: "POST",
        path: "/api/inquiries",
        auth: "public",
        cache: "none",
        budget: writeBudget,
        input: {
          body: s.obj({
            name: s.str({ max: 80, min: 1 }),
            contact: s.str({ max: 120, min: 3 }),
            message: s.str({ max: 1000, min: 1 }),
            // Honeypot: humans leave it empty; filled means bot. The
            // generated validator bounds it, the handler rejects filled.
            website: s.opt(s.str({ max: 200 })),
          }),
        },
        output: s.obj({ ok: s.bool() }),
        handler: async (ctx) => {
          if (ctx.input.body.website !== undefined && ctx.input.body.website.trim().length > 0) {
            // Honeypot filled: pretend success, store nothing, so the
            // bot learns nothing from the response.
            return { ok: true };
          }
          // Validate the normalized values that will be stored: the
          // schema bounds raw length, so spaces-only input would
          // otherwise pass min-length and persist as empty strings.
          const name = ctx.input.body.name.trim();
          const contact = ctx.input.body.contact.trim();
          const message = ctx.input.body.message.trim();
          if (name.length < 1 || contact.length < 3 || message.length < 1) {
            return fail(422, "invalid_inquiry");
          }
          await repo.insertInquiry({
            id: deps.newId(),
            name,
            contact,
            message,
            createdAt: deps.now(),
          });
          return { ok: true };
        },
      }),
      route({
        method: "PUT",
        path: "/api/admin/products/:id",
        auth: { role: "owner" },
        cache: "none",
        budget: writeBudget,
        input: {
          params: s.obj({ id: s.str({ max: 64, min: 1 }) }),
          body: s.obj({
            name: s.str({ max: 160, min: 1 }),
            description: s.str({ max: 2000 }),
            priceMinor: s.int({ min: 0, max: 1_000_000_000_000 }),
            stock: s.int({ min: 0, max: 1_000_000 }),
            status: s.enum(["draft", "published", "archived"]),
            categoryId: s.opt(s.str({ max: 64 })),
            mediaId: s.opt(s.str({ max: 64 })),
          }),
        },
        output: s.obj({ ok: s.bool() }),
        handler: async (ctx) => {
          // Same normalized-value rule as inquiries: spaces-only name
          // passes the raw min-length schema but must not persist empty.
          const name = ctx.input.body.name.trim();
          if (name.length < 1) return fail(422, "invalid_product");
          const changed = await repo.updateOwnerProduct(ctx.user.id, ctx.input.params.id, {
            name,
            nameLower: normalizeName(ctx.input.body.name),
            description: ctx.input.body.description,
            priceMinor: ctx.input.body.priceMinor,
            stock: ctx.input.body.stock,
            status: ctx.input.body.status,
            // Optional ids normalize like required text: spaces-only
            // means absent, never a stored blank foreign key.
            categoryId: ctx.input.body.categoryId?.trim() || null,
            mediaId: ctx.input.body.mediaId?.trim() || null,
          });
          // Owner predicate lives in the UPDATE; 0 rows is 404 whether
          // the id is unknown or belongs to someone else.
          if (changed === 0) return fail(404, "product_not_found");
          return { ok: true };
        },
      }),
      route({
        method: "DELETE",
        path: "/api/admin/products/:id",
        auth: { role: "owner" },
        cache: "none",
        budget: writeBudget,
        input: { params: s.obj({ id: s.str({ max: 64, min: 1 }) }) },
        output: s.obj({ ok: s.bool() }),
        handler: async (ctx) => {
          const changed = await repo.deleteOwnerProduct(ctx.user.id, ctx.input.params.id);
          if (changed === 0) return fail(404, "product_not_found");
          return { ok: true };
        },
      }),
      route({
        method: "POST",
        path: "/api/admin/media",
        auth: { role: "owner" },
        cache: "none",
        budget: { internal: 60, external: 0, maxBytes: 262_144 },
        input: {
          body: s.obj({
            file: s.file({ max: 262_144, types: ["image/jpeg", "image/png", "image/webp"] }),
          }),
        },
        output: s.obj({ mediaId: s.str({ max: 64 }), mime: s.enum(["image/jpeg", "image/png", "image/webp"]) }),
        handler: async (ctx) => {
          const file = ctx.input.body.file;
          const validation = validateMedia(file.bytes, file.type);
          if (!validation.ok) {
            // validateMedia carries the true 413/415; the contract
            // problem-status set has no 413/415 yet, so the generated
            // worker (#9) maps these codes to 413/415 on the wire and
            // the streaming body cap already rejects >256 KiB as 413
            // before this handler runs.
            return fail(422, validation.code);
          }
          const mediaId = await repo.putMedia({
            id: deps.newId(),
            sha256: await mediaSha256(file.bytes),
            mime: validation.mime,
            width: validation.width,
            height: validation.height,
            bytes: file.bytes,
            createdAt: deps.now(),
          });
          return { mediaId, mime: validation.mime };
        },
      }),
    ],
  });
}

export type LoginResult =
  | { readonly ok: true; readonly sessionToken: string; readonly userId: string; readonly role: string }
  | { readonly ok: false; readonly status: 401 | 429 | 503; readonly code: string; readonly retryAfterMs?: number };

/**
 * Password login service. Throttle is checked before the KDF so lockout
 * actually saves CPU; unknown email and wrong password return the same
 * 401 code. Unknown-email attempts do not run a dummy KDF: at ~150 ms
 * per attempt on a 10 ms budget that would be a self-DoS, and the
 * throttle + identical response already bound enumeration; the timing
 * side channel is documented rather than papered over. Callers set the
 * session cookie from `sessionToken`; only its hash reaches D1.
 */
export async function loginWithPassword(
  repo: UmkmRepository,
  config: AuthConfig,
  input: { readonly email: string; readonly password: string; readonly nowMs: number; readonly clientKey?: string },
): Promise<LoginResult> {
  const mode = resolveAuthMode(config);
  if (mode.mode === "disabled") return { ok: false, status: 503, code: "password_login_disabled" };
  // One normalization for throttle key and account lookup, composed
  // unambiguously; whitespace/case variants share one throttle bucket.
  const email = normalizeEmail(input.email);
  const identifierHash = await hashIdentifier(loginIdentifierKey(email, input.clientKey));
  // Reserve atomically BEFORE user lookup/KDF: concurrent attempts
  // cannot all observe "not locked" — at most LOGIN_MAX_FAILURES
  // reservations exist in the window, the rest are refused here.
  const reservation = await repo.reserveLoginAttempt({
    identifierHash,
    windowMs: LOGIN_WINDOW_MS,
    maxFailures: LOGIN_MAX_FAILURES,
  });
  if (reservation === null) {
    const failures = await repo.recentLoginFailures(identifierHash, input.nowMs - LOGIN_WINDOW_MS);
    // Failures may carry DB times ahead of this request's captured
    // nowMs (out-of-order arrival); derive retry from the latest
    // failure so retryAfterMs never understates the lock.
    const lastFailure = failures.length > 0 ? Math.max(...failures) : input.nowMs;
    const throttle = loginThrottle(failures, Math.max(input.nowMs, lastFailure));
    return {
      ok: false,
      status: 429,
      code: "login_locked",
      retryAfterMs: throttle.allowed
        ? Math.max(LOGIN_WINDOW_MS, lastFailure + LOGIN_WINDOW_MS - input.nowMs)
        : throttle.retryAfterMs + Math.max(0, lastFailure - input.nowMs),
    };
  }
  const user = await repo.getUserByEmail(email);
  const verified =
    user !== null && user.passwordHash !== null
      ? await verifyPassword(input.password, user.passwordHash)
      : false;
  await repo.completeLoginAttempt(reservation.id, verified);
  if (!verified || user === null) return { ok: false, status: 401, code: "invalid_credentials" };
  const sessionToken = createSessionToken();
  await repo.insertSession({
    tokenHash: await hashSessionToken(sessionToken),
    userId: user.id,
    createdAt: input.nowMs,
    expiresAt: input.nowMs + SESSION_TTL_SECONDS * 1000,
  });
  return { ok: true, sessionToken, userId: user.id, role: user.role };
}
