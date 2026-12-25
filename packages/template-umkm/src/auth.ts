/**
 * Admin auth core for the UMKM template.
 *
 * Secure floor (Dot R4/R5.1, non-negotiable): PBKDF2-HMAC-SHA256 at the
 * OWASP-recommended 600,000 iterations. Weaker iteration counts are
 * rejected when parsing a stored hash, never silently accepted to fit a
 * CPU budget.
 *
 * Measured cost (Node v24.22.1 x64, WebCrypto deriveBits, 7 runs):
 * 600k/SHA-256 median ~156 ms (min 152, max 191); node:crypto median
 * ~150 ms. That is ~15x the entire 10 ms CPU budget of a Cloudflare Free
 * Worker invocation, so password login CANNOT fit the free tier. Per the
 * design amendment the options are vetted identity/passkey owner-auth or
 * deferring login — never weakening the KDF. Accordingly password login
 * is OFF by default here and only runs when the operator explicitly
 * enables it while acknowledging the CPU cost (paid plan, or local dev
 * where CPU is not metered). Session verification itself is one SHA-256
 * plus one indexed D1 lookup and fits the budget easily.
 *
 * Sessions: 32 random bytes, only the SHA-256 hash is stored in D1
 * (never KV), so a database leak does not leak usable tokens and
 * revocation is a single indexed UPDATE.
 */

export const PBKDF2_ITERATIONS = 600_000;
export const PBKDF2_SALT_BYTES = 16;
export const PBKDF2_HASH_BYTES = 32;
export const SESSION_TOKEN_BYTES = 32;
export const SESSION_COOKIE = "bpai_sess";
export const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;

/** Local-only seed identity for `edgecap dev`; rejected in production. */
export const LOCAL_SEED_EMAIL = "admin@local.test";
export const LOCAL_SEED_PASSWORD = "local-admin-1234";

const encoder = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  try {
    const binary = atob(padded);
    return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

export function toHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Constant-time equality for equal-length inputs; length leak is public. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] as number) ^ (b[i] as number);
  return diff === 0;
}

async function derive(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: salt as BufferSource, iterations, hash: "SHA-256" },
    key,
    PBKDF2_HASH_BYTES * 8,
  );
  return new Uint8Array(bits);
}

/** Hash a password at the secure floor. Format: pbkdf2-sha256$iter$salt$hash. */
export async function hashPassword(password: string): Promise<string> {
  if (password.length < 12 || password.length > 1024) {
    throw new RangeError("admin password must be 12..1024 characters");
  }
  const salt = crypto.getRandomValues(new Uint8Array(PBKDF2_SALT_BYTES));
  const hash = await derive(password, salt, PBKDF2_ITERATIONS);
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${toBase64Url(salt)}$${toBase64Url(hash)}`;
}

/**
 * Verify against a stored hash. Any stored value below the secure floor
 * (fewer iterations, short salt, wrong hash length, unknown algorithm)
 * fails closed instead of being honored.
 */
export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  if (password.length > 1024) return false;
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2-sha256") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < PBKDF2_ITERATIONS || iterations > 2_000_000) return false;
  const salt = fromBase64Url(parts[2] as string);
  const expected = fromBase64Url(parts[3] as string);
  if (salt === null || salt.length < PBKDF2_SALT_BYTES) return false;
  if (expected === null || expected.length !== PBKDF2_HASH_BYTES) return false;
  const actual = await derive(password, salt, iterations);
  return timingSafeEqual(actual, expected);
}

export interface AuthConfig {
  /** Explicit operator opt-in; default off (see CPU note above). */
  readonly passwordLoginEnabled?: boolean;
  /** Operator acknowledges ~150 ms CPU per login attempt. */
  readonly acknowledgePasswordCpuCost?: boolean;
}

export type AuthMode =
  | { readonly mode: "password" }
  | { readonly mode: "disabled"; readonly reason: string };

/** Password login runs only on explicit opt-in + CPU-cost acknowledgement. */
export function resolveAuthMode(config: AuthConfig): AuthMode {
  if (config.passwordLoginEnabled !== true) {
    return {
      mode: "disabled",
      reason:
        "password login is off by default: PBKDF2-600k costs ~150 ms CPU, " +
        "over the 10 ms Cloudflare Free budget; use passkey/identity auth " +
        "or explicitly enable password login on a plan that fits it",
    };
  }
  if (config.acknowledgePasswordCpuCost !== true) {
    return {
      mode: "disabled",
      reason: "password login requires acknowledgePasswordCpuCost: true (~150 ms CPU per attempt)",
    };
  }
  return { mode: "password" };
}

export interface LoginThrottleState {
  /** Failure timestamps (ms) inside the trailing window, ascending. */
  readonly recentFailures: readonly number[];
  readonly lockedUntil: number | null;
}

export const LOGIN_WINDOW_MS = 15 * 60 * 1000;
export const LOGIN_MAX_FAILURES = 5;
export const LOGIN_LOCK_MS = 15 * 60 * 1000;

/**
 * Pure throttle decision. After LOGIN_MAX_FAILURES failures inside the
 * window the identifier locks for LOGIN_LOCK_MS; the lock is derived
 * from the most recent failure, so no extra state column
 * can drift from the attempts log. Callers must reserve the attempt
 * atomically BEFORE running the KDF (QUERIES.reserveLoginAttempt: one
 * INSERT..SELECT guarded by the in-window count), otherwise concurrent
 * attempts all read "not locked" and all burn KDF CPU; this pure
 * decision only derives retryAfterMs once a reservation is refused.
 * A reserved row counts as a failure until completeLoginAttempt flips
 * it on success, so a crash mid-KDF fails closed.
 */
export function loginThrottle(
  failureTimestampsMs: readonly number[],
  nowMs: number,
): { readonly allowed: boolean; readonly retryAfterMs: number } {
  const inWindow = failureTimestampsMs
    .filter((t) => t > nowMs - LOGIN_WINDOW_MS && t <= nowMs)
    .sort((a, b) => a - b);
  if (inWindow.length < LOGIN_MAX_FAILURES) return { allowed: true, retryAfterMs: 0 };
  const lastFailure = inWindow[inWindow.length - 1] as number;
  const lockedUntil = lastFailure + LOGIN_LOCK_MS;
  if (nowMs >= lockedUntil) return { allowed: true, retryAfterMs: 0 };
  return { allowed: false, retryAfterMs: lockedUntil - nowMs };
}

/** New opaque session token; store only `hashSessionToken(token)` in D1. */
export function createSessionToken(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(SESSION_TOKEN_BYTES)));
}

export async function hashSessionToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(token));
  return toHex(new Uint8Array(digest));
}

/** Canonical account identifier: the one normalization used for lookup AND throttle keying. */
export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * Unambiguous throttle key for one account + client. Each component is
 * normalized BEFORE composing, and JSON array encoding keeps component
 * boundaries exact — a raw `${email}|${clientKey}` join let trailing
 * whitespace in the email mint a fresh throttle bucket per attempt
 * (same account, new bucket) and let `|` inside a component shift the
 * boundary between account and client.
 */
export function loginIdentifierKey(email: string, clientKey?: string): string {
  return JSON.stringify([normalizeEmail(email), (clientKey ?? "").trim().toLowerCase()]);
}

/**
 * Hash a login identifier before logging attempts. Hashes the exact
 * string given: callers must pass an already-normalized key (see
 * loginIdentifierKey); normalizing the composed string here cannot fix
 * whitespace inside a component.
 */
export async function hashIdentifier(identifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(identifier));
  return toHex(new Uint8Array(digest));
}

export function sessionCookie(token: string, maxAgeSeconds = SESSION_TTL_SECONDS): string {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

export function clearedSessionCookie(): string {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

export interface SessionRecord {
  readonly userId: string;
  readonly expiresAtMs: number;
  readonly revokedAtMs: number | null;
}

export function sessionIsValid(record: SessionRecord | null, nowMs: number): boolean {
  return record !== null && record.revokedAtMs === null && record.expiresAtMs > nowMs;
}

/**
 * Seed credentials exist for local dev only. Anything that is not an
 * explicit local environment refuses them, and the well-known local seed
 * password is refused as a real admin password everywhere else.
 */
export function assertSeedAllowed(environment: string): void {
  if (environment !== "local" && environment !== "dev" && environment !== "test") {
    throw new Error(
      `seed credentials are local-only; refusing to seed in environment "${environment}"`,
    );
  }
}

export function assertNotSeedCredential(email: string, password: string, environment: string): void {
  if (environment === "local" || environment === "dev" || environment === "test") return;
  if (normalizeEmail(email) === LOCAL_SEED_EMAIL || password === LOCAL_SEED_PASSWORD) {
    throw new Error("local seed credential must never be used outside local dev");
  }
}

/**
 * Bootstrap gate: first-owner setup is allowed only while no user exists
 * and the one-time bootstrap secret matches. The caller must consume the
 * bootstrap row and insert the owner in ONE D1 batch/transaction guarded
 * by `consumed_at IS NULL`, so two concurrent setups cannot both win;
 * this pure check is the pre-flight, not the atomicity mechanism.
 */
export function bootstrapAllowed(input: {
  readonly userCount: number;
  readonly bootstrapConsumed: boolean;
  readonly providedSecret: string;
  readonly expectedSecret: string;
}): boolean {
  if (input.userCount > 0 || input.bootstrapConsumed) return false;
  if (input.expectedSecret.length < 32) return false;
  return timingSafeEqual(encoder.encode(input.providedSecret), encoder.encode(input.expectedSecret));
}
