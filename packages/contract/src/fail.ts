/**
 * RFC 9457 problem descriptor returned by route handlers via `fail(...)`.
 * The generated Worker serializes this as `application/problem+json` with
 * `Cache-Control: no-store`; the contract itself performs no I/O.
 * Descriptors are branded so forged structural problem objects are not
 * accepted where a `FailResult` is expected.
 */

const failBrand: unique symbol = Symbol("edgecap.fail");

export type ProblemStatus = 400 | 401 | 403 | 404 | 409 | 422 | 429 | 500 | 503;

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
  409: "Conflict",
  422: "Unprocessable Content",
  429: "Too Many Requests",
  500: "Internal Server Error",
  503: "Service Unavailable",
};

/**
 * Build a typed problem result. `code` is the stable machine-readable
 * identifier clients branch on; `detail` is human-readable and must never
 * contain secrets or stack traces.
 */
export function fail<const Status extends ProblemStatus, const Code extends string>(
  status: Status,
  code: Code,
  detail?: string,
): FailResult<Status, Code> {
  if (!(status in TITLES)) {
    throw new RangeError(`fail status must be one of ${Object.keys(TITLES).join(", ")}, got ${status}`);
  }
  if (code.length === 0) {
    throw new RangeError("fail code must be a non-empty string");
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
