/**
 * Password login service (separate from the static app entry so the
 * extractor's reachable graph never pulls auth/KDF code into the
 * contract module graph; password login stays OFF by default on
 * Cloudflare Free — PBKDF2-600k measured ~156ms vs the 10ms CPU
 * budget, passkey/identity is the free-tier owner-auth path).
 */
import {
  createSessionToken,
  hashIdentifier,
  hashSessionToken,
  LOGIN_MAX_FAILURES,
  LOGIN_WINDOW_MS,
  loginIdentifierKey,
  loginThrottle,
  normalizeEmail,
  resolveAuthMode,
  SESSION_TTL_SECONDS,
  verifyPassword,
  type AuthConfig,
} from "./auth.js";
import type { UmkmRepository } from "./repository.js";

export type LoginResult =
  | { readonly ok: true; readonly sessionToken: string; readonly userId: string; readonly role: string }
  | { readonly ok: false; readonly status: 401 | 429 | 503; readonly code: string; readonly retryAfterMs?: number };

/**
 * Throttle is checked before the KDF so lockout actually saves CPU;
 * unknown email and wrong password return the same 401 code.
 * Unknown-email attempts do not run a dummy KDF: at ~150 ms per
 * attempt on a 10 ms budget that would be a self-DoS, and the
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
