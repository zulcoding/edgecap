/**
 * Quota HUD rendering (issue #7 part 2): the HTML/JSON behind
 * GET /__edgecap/hud, fed by the quota tracker's ring buffer plus
 * the watch session's diagnostics overlay data.
 *
 * Every interpolated value is HTML-escaped — request paths, checker
 * messages and file names are attacker/user-controlled text, and a
 * dev HUD that XSSes its own developer would be a poor joke.
 * Numbers are formatted, never interpolated raw from strings.
 *
 * The HUD is a local estimate, not Cloudflare billing; that label is
 * part of the rendered output, not just the docs.
 */
import type { QuotaDiagnostics } from "./quota.js";
import { RELOAD_ONLY_LABEL, type TimingSummary } from "./timing.js";
import type { BuildDiagnostic, WatchState } from "./watch.js";

export interface HudState {
  quota: QuotaDiagnostics;
  /** Latest build/checker diagnostics for the overlay (may be []). */
  diagnostics?: readonly BuildDiagnostic[];
  watch?: WatchState | null;
  /**
   * Reload timing summaries measured this session, if any. These are
   * reload-only samples (see TimingScope): labeled as such and never
   * a PRD change-to-correct-response gate verdict.
   */
  timings?: readonly TimingSummary[];
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function num(value: number): string {
  return Number.isFinite(value) ? String(Math.round(value * 10) / 10) : "—";
}

function diagnosticLocation(d: BuildDiagnostic): string {
  if (!d.file) return "";
  const line = d.line !== undefined ? `:${d.line}` : "";
  const column = d.column !== undefined ? `:${d.column}` : "";
  return `${d.file}${line}${column}`;
}

/** Machine-readable HUD payload (GET /__edgecap/hud?format=json). */
export function hudJson(state: HudState): Record<string, unknown> {
  return {
    estimate: true,
    notBilling: true,
    quota: state.quota,
    diagnostics: [...(state.diagnostics ?? [])],
    watch: state.watch ?? null,
    timings: [...(state.timings ?? [])],
  };
}

export function renderHudHtml(state: HudState): string {
  const { quota } = state;
  const totals = quota.totals;
  const limits = quota.limits;
  const diagnostics = state.diagnostics ?? [];
  const watch = state.watch ?? null;
  const timings = state.timings ?? [];

  const diagnosticRows = diagnostics
    .map((d) => {
      const loc = diagnosticLocation(d);
      return (
        `<li class="diag diag-${escapeHtml(d.severity)}">` +
        `<strong>${escapeHtml(d.code ?? d.severity)}</strong> ` +
        (loc ? `<code>${escapeHtml(loc)}</code> ` : "") +
        `${escapeHtml(d.message)}` +
        (d.fix ? `<div class="fix">Fix: ${escapeHtml(d.fix)}</div>` : "") +
        `</li>`
      );
    })
    .join("\n");

  const requestRows = [...quota.lastRequests]
    .reverse()
    .map((r) => {
      const flags = r.flags.join(", ");
      const exceeded = r.budgetExceeded
        .map((b) => `${b.field} ${b.actual}>${b.limit}`)
        .join(", ");
      return (
        `<tr><td>${r.id}</td><td>${escapeHtml(r.method)}</td>` +
        `<td><code>${escapeHtml(r.path)}</code></td>` +
        `<td>${escapeHtml(r.kind)}</td><td>${r.status}</td>` +
        `<td>${num(r.durationMs)}</td>` +
        `<td>${r.counts.d1RowsRead}${r.counts.rowsReadPartial ? "+" : ""}</td>` +
        `<td>${r.counts.d1RowsWritten}</td>` +
        `<td>${r.counts.kvWrites}</td>` +
        `<td>${r.counts.internalSubrequests}/${r.counts.externalSubrequests}</td>` +
        `<td>${escapeHtml([flags, exceeded].filter(Boolean).join("; "))}</td></tr>`
      );
    })
    .join("\n");

  const timingRows = timings
    .map(
      (t) =>
        `<tr><td>${escapeHtml(t.kind)} (${escapeHtml(t.scope)})</td><td>${t.count}</td>` +
        `<td>${num(t.p50Ms)}</td><td>${num(t.p95Ms)}</td>` +
        `<td>${escapeHtml(t.verdict)}</td></tr>`,
    )
    .join("\n");

  const watchLine = watch
    ? `<p>Watcher: ${watch.closed ? "closed" : watch.building ? "building" : "idle"}` +
      ` · builds ${watch.builds} · swaps ${watch.swaps}` +
      (watch.lastSwapMs !== null
        ? ` · last swap ${num(watch.lastSwapMs)}ms`
        : "") +
      (watch.lastError
        ? ` · <span class="diag-error">${escapeHtml(watch.lastError)}</span>`
        : "") +
      `</p>`
    : "";

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>edgecap dev HUD</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;max-width:72rem}
table{border-collapse:collapse;width:100%;font-size:.85rem}
th,td{border:1px solid #ccc;padding:.25rem .5rem;text-align:left}
.diag-error{color:#b00020}.diag-warning{color:#8a6d00}
.fix{color:#555}.banner{background:#fff8e1;border:1px solid #e0c36a;padding:.5rem 1rem}
</style></head><body>
<h1>edgecap dev HUD</h1>
<p class="banner">Local quota <strong>estimate</strong> from the dev proxy —
not Cloudflare billing. Static assets are <code>static_free</code>
(zero Worker quota). Partial telemetry is flagged, never exact.</p>
${watchLine}
<h2>Session totals vs Cloudflare Free limits</h2>
<table><tr><th>Metric</th><th>Session</th><th>Free limit</th></tr>
<tr><td>Worker requests</td><td>${totals.workerRequests}</td><td>${limits.workerRequestsPerDay}/day</td></tr>
<tr><td>Static-free requests</td><td>${totals.staticFreeRequests}</td><td>unlimited (assets)</td></tr>
<tr><td>D1 rows read (scanned)</td><td>${totals.d1RowsRead}</td><td>${limits.d1RowsReadPerDay}/day</td></tr>
<tr><td>D1 rows written</td><td>${totals.d1RowsWritten}</td><td>${limits.d1RowsWrittenPerDay}/day</td></tr>
<tr><td>KV writes</td><td>${totals.kvWritesSession}</td><td>${limits.kvWritesPerDay}/day</td></tr>
<tr><td>KV reads</td><td>${totals.kvReads}</td><td>${limits.kvReadsPerDay}/day</td></tr>
</table>
${
  diagnostics.length
    ? `<h2>Diagnostics (${diagnostics.length})</h2><ul>\n${diagnosticRows}\n</ul>`
    : `<h2>Diagnostics</h2><p>None — last build clean.</p>`
}
${
  timings.length
    ? `<h2>Reload timing — ${escapeHtml(RELOAD_ONLY_LABEL)}; shared machine, indicative only</h2>
<table><tr><th>Kind</th><th>n</th><th>p50 ms</th><th>p95 ms</th><th>Verdict</th></tr>
${timingRows}</table>`
    : ""
}
<h2>Last ${quota.lastRequests.length} requests (newest first)</h2>
<table><tr><th>#</th><th>Method</th><th>Path</th><th>Kind</th><th>Status</th>
<th>ms</th><th>Rows read</th><th>Rows written</th><th>KV writes</th>
<th>Subreq int/ext</th><th>Flags</th></tr>
${requestRows}
</table>
</body></html>`;
}
