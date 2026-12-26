/**
 * Catalog listing helpers: prefix search over `products.name_lower`
 * plus the page-size clamp every list query applies.
 *
 * A leading-wildcard `LIKE '%q%'` cannot use an index and scans every row
 * D1 reads (rows *scanned* count against the free quota, not rows
 * returned). Instead the normalized query becomes a half-open range
 * `name_lower >= lo AND name_lower < hi`, which the
 * `products_status_name` index serves directly.
 *
 * This module is the single canonical implementation handlers import
 * (no local copies): it has no top-level calls, so it stays inside
 * the extractor's reachable static graph, and checker safe mode
 * proves handler delegation from these supplied bodies. queries.ts
 * re-exports the clamp for its existing consumers; importing
 * queries.ts itself would pull the frozen QUERIES table (a top-level
 * call) into the extractor graph.
 */

export const MAX_PAGE_SIZE = 50;

/** Clamp a requested page size to [1, MAX_PAGE_SIZE], default 20. */
export function clampPageSize(requested: number | undefined): number {
  if (requested === undefined || !Number.isFinite(requested)) return 20;
  return Math.min(MAX_PAGE_SIZE, Math.max(1, Math.floor(requested)));
}

/** Lowercase, strip diacritics, collapse whitespace. Stored in name_lower. */
export function normalizeName(value: string): string {
  return value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim()
    .replace(/\s+/g, " ");
}

/**
 * Half-open range [lo, hi) matching every string with `prefix`.
 * Returns null for an empty prefix (caller should list, not search) and
 * for a prefix consisting solely of U+FFFF (no finite upper bound).
 */
export function prefixRange(prefix: string): readonly [string, string] | null {
  const lo = normalizeName(prefix);
  if (lo.length === 0) return null;
  const chars = [...lo];
  let end = chars.length;
  while (end > 0 && chars[end - 1] === "\uffff") end--;
  if (end === 0) return null;
  const last = chars[end - 1] as string;
  const hi =
    chars.slice(0, end - 1).join("") + String.fromCodePoint((last.codePointAt(0) as number) + 1);
  return [lo, hi] as const;
}
