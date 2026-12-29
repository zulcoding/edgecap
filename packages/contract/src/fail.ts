/**
 * Typed failure descriptor returned by route handlers via `fail(...)`.
 * The generated Worker serializes this as RFC 9457
 * `application/problem+json` by default, or as `{ error: code, ... }`
 * when the app/route declares `errorShape: "error"` (see route.ts);
 * either way `Cache-Control: no-store` and the contract itself
 * performs no I/O. Descriptors are branded so forged structural
 * problem objects are not accepted where a `FailResult` is expected.
 */

const failBrand: unique symbol = Symbol("edgecap.fail");

/**
 * Handler failure statuses. Deliberately an allowlist, not `number`:
 * every entry has a generated title and a coherent API meaning.
 * 413/415 let media/body handlers report the true status instead of
 * collapsing to 422; 405/406/408/410/412/428/431 cover the other
 * standard client-error cases an API handler can legitimately decide,
 * and 502/504 cover upstream failures. Teapot-style or redirect
 * statuses stay inexpressible.
 */
export type ProblemStatus =
  | 400 | 401 | 403 | 404 | 405 | 406 | 408 | 409 | 410 | 412
  | 413 | 415 | 422 | 428 | 429 | 431 | 500 | 502 | 503 | 504;

export interface ProblemBody<Status extends ProblemStatus, Code extends string> {
  readonly type: "about:blank";
  readonly title: string;
  readonly status: Status;
  readonly code: Code;
  readonly detail?: string;
}

export interface FailResult<Status extends ProblemStatus = ProblemStatus, Code extends string = string> {
  readonly [failBrand]: true;
  readonly kind: "problem";
  readonly status: Status;
  readonly body: ProblemBody<Status, Code>;
}

const TITLES: Readonly<Record<ProblemStatus, string>> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  406: "Not Acceptable",
  408: "Request Timeout",
  409: "Conflict",
  410: "Gone",
  412: "Precondition Failed",
  413: "Content Too Large",
  415: "Unsupported Media Type",
  422: "Unprocessable Content",
  428: "Precondition Required",
  429: "Too Many Requests",
  431: "Request Header Fields Too Large",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

/**
 * Build a typed problem result. `code` is the stable machine-readable
 * identifier clients branch on; `detail` is human-readable and must never
 * contain secrets or stack traces. One code format everywhere —
 * construction, checker (EC115 on literals), and the generated Worker
 * all enforce `[A-Za-z0-9_-]{1,64}` — so a code that constructs here
 * can never collapse to a Worker 500 on the wire.
 */
export function fail<const Status extends ProblemStatus, const Code extends string>(
  status: Status,
  code: Code,
  detail?: string,
): FailResult<Status, Code> {
  if (typeof status !== "number") throw new TypeError("fail status must be a number");
  if (!Object.prototype.hasOwnProperty.call(TITLES, status)) {
    throw new RangeError(`fail status must be one of ${Object.keys(TITLES).join(", ")}, got ${status}`);
  }
  if (typeof code !== "string") throw new TypeError("fail code must be a string");
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(code)) {
    throw new RangeError(
      `fail code must match [A-Za-z0-9_-]{1,64}, got ${JSON.stringify(code)}`);
  }
  const body: ProblemBody<Status, Code> = {
    type: "about:blank",
    title: TITLES[status],
    status,
    code,
    ...(detail === undefined ? {} : { detail }),
  };
  const created = { kind: "problem" as const, status, body: Object.freeze(body) };
  Object.defineProperty(created, failBrand, { value: true, enumerable: false });
  return Object.freeze(created) as FailResult<Status, Code>;
}
