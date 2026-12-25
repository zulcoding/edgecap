/**
 * Prefix search over `products.name_lower`.
 *
 * A leading-wildcard `LIKE '%q%'` cannot use an index and scans every row
 * D1 reads (rows *scanned* count against the free quota, not rows
 * returned). Instead the normalized query becomes a half-open range
 * `name_lower >= lo AND name_lower < hi`, which the
 * `products_status_name` index serves directly.
 */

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
  while (chars.length > 0 && chars[chars.length - 1] === "\uffff") chars.pop();
  if (chars.length === 0) return null;
  const last = chars[chars.length - 1] as string;
  const hi =
    chars.slice(0, -1).join("") + String.fromCodePoint((last.codePointAt(0) as number) + 1);
  return [lo, hi] as const;
}
