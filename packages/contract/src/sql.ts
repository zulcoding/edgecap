/**
 * Parameterized SQL descriptor built through the `sql` tagged template.
 * Interpolated values never enter the query text: each one becomes a `?`
 * placeholder plus an entry in `params`, in order. There is no
 * string-call form in the typed API.
 *
 * Honest boundary: JavaScript cannot authenticate that a
 * `TemplateStringsArray` came from a genuine tagged template — a manually
 * constructed (and frozen) equivalent is indistinguishable at runtime.
 * The runtime guard below rejects obvious fakes (non-frozen template or
 * `raw`, wrong arity) as defense-in-depth only; it is NOT a security
 * proof. Before any SQL execution exists, the checker/compiler MUST
 * require a syntactic `TaggedTemplateExpression` with literal source
 * segments in safe mode and reject dynamic/direct `sql(...)` calls
 * statically. Descriptors are branded so forged structural query objects
 * are not accepted where a `SqlQuery` is expected.
 */

const sqlBrand: unique symbol = Symbol("edgecap.sql");

export type SqlParam = string | number | boolean | null | Uint8Array;

export interface SqlQuery {
  readonly [sqlBrand]: true;
  readonly kind: "sql";
  readonly query: string;
  readonly params: readonly SqlParam[];
}

function assertParam(value: unknown, index: number): asserts value is SqlParam {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    value instanceof Uint8Array
  ) {
    return;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return;
  }
  throw new TypeError(
    `sql parameter ${index} must be string | finite number | boolean | null | Uint8Array, got ${typeof value}`,
  );
}

export function sql(strings: TemplateStringsArray, ...params: readonly SqlParam[]): SqlQuery {
  if (
    !Array.isArray(strings) ||
    !("raw" in strings) ||
    !Array.isArray(strings.raw) ||
    strings.length !== params.length + 1 ||
    strings.raw.length !== strings.length ||
    // Genuine template arrays and their `raw` are frozen by the engine.
    // A hand-built equivalent usually is not; rejecting it is
    // defense-in-depth, not proof of a genuine tagged template (see above).
    !Object.isFrozen(strings) ||
    !Object.isFrozen(strings.raw)
  ) {
    throw new TypeError("sql must be used as a tagged template: sql`SELECT ... WHERE id = ${id}`");
  }
  params.forEach(assertParam);
  const created = {
    kind: "sql" as const,
    query: strings.join("?"),
    params: Object.freeze([...params]),
  };
  Object.defineProperty(created, sqlBrand, { value: true, enumerable: false });
  return Object.freeze(created) as SqlQuery;
}
