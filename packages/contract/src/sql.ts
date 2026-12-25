/**
 * Parameterized SQL descriptor built only through the `sql` tagged
 * template. Interpolated values never enter the query text: each one
 * becomes a `?` placeholder plus an entry in `params`, in order. There is
 * intentionally no string-call form, so identifier/value interpolation
 * into SQL text is not expressible through this API.
 */

export type SqlParam = string | number | boolean | null | Uint8Array;

export interface SqlQuery {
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
  if (!Array.isArray(strings) || !("raw" in strings) || strings.length !== params.length + 1) {
    throw new TypeError("sql must be used as a tagged template: sql`SELECT ... WHERE id = ${id}`");
  }
  params.forEach(assertParam);
  return Object.freeze({
    kind: "sql",
    query: strings.join("?"),
    params: Object.freeze([...params]),
  });
}
