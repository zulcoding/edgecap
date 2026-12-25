/**
 * Reload timing measurement + honest threshold verdicts (issue #7).
 *
 * Thresholds from the PRD/Dot R4 amendments, measured FS-change to
 * correct response: cold start p95 < 2.5s (stretch < 2s), handler
 * reload p95 < 300ms, schema reload p95 < 500ms, kill criterion
 * p95 > 800ms on reload (or worse than the Hono+Wrangler baseline).
 *
 * Honesty rules enforced here, not by convention:
 * - Scope is explicit: only "verified-scenario" samples (the scenario
 *   callback proved the correct new response, FS-change to response)
 *   may carry a PRD gate verdict. "reload-only" samples (e.g. the HUD's
 *   reload() start -> setOptions/bindings, excluding FS watch,
 *   debounce, build, and the verified fetch) always verdict
 *   "not-a-gate", however fast or numerous.
 * - Fewer than MIN_TIMING_RUNS samples can never produce a pass:
 *   the verdict is "insufficient-data" however fast the samples are.
 * - Every report carries a machine label; the default says shared
 *   machine / indicative only, because that is where these numbers
 *   are produced in CI and on the dev VM.
 * - The scenario callback must itself verify the response is the
 *   *correct* new response; timing a stale/wrong reply is the
 *   caller's bug this module cannot detect, so the contract is
 *   explicit in the types' docs.
 */

export type TimingKind = "cold" | "handler" | "schema";

/** Minimum samples before any pass/fail verdict is allowed. */
export const MIN_TIMING_RUNS = 10;

export interface TimingThreshold {
  /** p95 must be strictly below this to pass. */
  p95Ms: number;
  /** p95 strictly below this is the stretch goal, when defined. */
  stretchP95Ms?: number;
  /** p95 strictly above this trips the kill criterion, when defined. */
  killP95Ms?: number;
}

export const TIMING_THRESHOLDS: Record<TimingKind, TimingThreshold> = {
  cold: { p95Ms: 2_500, stretchP95Ms: 2_000 },
  handler: { p95Ms: 300, killP95Ms: 800 },
  schema: { p95Ms: 500, killP95Ms: 800 },
};

export type TimingVerdict =
  | "stretch-pass"
  | "pass"
  | "fail"
  | "kill"
  | "insufficient-data"
  /** Reload-only samples: informative, never a PRD gate verdict. */
  | "not-a-gate";

/**
 * What a sample actually spans. "verified-scenario": change ->
 * correct verified response (PRD gate-eligible). "reload-only":
 * reload start -> swapped/bindings refreshed only; excludes FS
 * watch, debounce, build, and the verified fetch.
 */
export type TimingScope = "verified-scenario" | "reload-only";

export const RELOAD_ONLY_LABEL =
  "reload-only (excludes FS watch/debounce/build/verified fetch) — " +
  "not a PRD change-to-correct-response gate";

export interface TimingSummary {
  kind: TimingKind;
  scope: TimingScope;
  count: number;
  samplesMs: number[];
  minMs: number;
  meanMs: number;
  p50Ms: number;
  p95Ms: number;
  maxMs: number;
  threshold: TimingThreshold;
  verdict: TimingVerdict;
}

/** Nearest-rank percentile of an ascending-sorted non-empty array. */
export function percentile(sortedAsc: readonly number[], p: number): number {
  if (!sortedAsc.length) throw new Error("percentile of empty samples");
  if (!(p > 0 && p <= 100)) throw new Error(`invalid percentile ${p}`);
  const rank = Math.ceil((p / 100) * sortedAsc.length);
  return sortedAsc[Math.min(rank, sortedAsc.length) - 1]!;
}

export function summarizeTiming(
  kind: TimingKind,
  samplesMs: readonly number[],
  options?: { scope?: TimingScope },
): TimingSummary {
  const scope = options?.scope ?? "verified-scenario";
  if (!samplesMs.length) throw new Error("summarizeTiming needs samples");
  for (const s of samplesMs) {
    if (!Number.isFinite(s) || s < 0) {
      throw new Error(`invalid timing sample: ${s}`);
    }
  }
  const sorted = [...samplesMs].sort((a, b) => a - b);
  const threshold = TIMING_THRESHOLDS[kind];
  const p95Ms = percentile(sorted, 95);
  let verdict: TimingVerdict;
  if (scope === "reload-only") verdict = "not-a-gate";
  else if (sorted.length < MIN_TIMING_RUNS) verdict = "insufficient-data";
  else if (threshold.killP95Ms !== undefined && p95Ms > threshold.killP95Ms) {
    verdict = "kill";
  } else if (
    threshold.stretchP95Ms !== undefined &&
    p95Ms < threshold.stretchP95Ms
  ) {
    verdict = "stretch-pass";
  } else if (p95Ms < threshold.p95Ms) verdict = "pass";
  else verdict = "fail";
  return {
    kind,
    scope,
    count: sorted.length,
    samplesMs: [...samplesMs],
    minMs: sorted[0]!,
    meanMs: sorted.reduce((a, b) => a + b, 0) / sorted.length,
    p50Ms: percentile(sorted, 50),
    p95Ms,
    maxMs: sorted[sorted.length - 1]!,
    threshold,
    verdict,
  };
}

/**
 * Run one scenario `runs` times sequentially. `fn` performs the
 * change + reload + fetch and MUST throw unless the response is the
 * correct new one; only then is the sample recorded.
 */
export async function runTimingScenario(
  kind: TimingKind,
  runs: number,
  fn: (run: number) => Promise<void>,
): Promise<TimingSummary> {
  if (!Number.isInteger(runs) || runs < 1) {
    throw new Error(`runs must be a positive integer, got ${runs}`);
  }
  const samples: number[] = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    await fn(i);
    samples.push(performance.now() - t0);
  }
  return summarizeTiming(kind, samples);
}

export interface AlternatingTiming {
  candidate: TimingSummary;
  baseline: TimingSummary;
  /** candidate p95 / baseline p95; > 1 means slower than baseline. */
  p95Ratio: number;
  /** Kill-criterion input: candidate p95 worse than baseline p95. */
  worseThanBaseline: boolean;
}

/**
 * Candidate vs baseline (e.g. edgecap reload vs Hono+Wrangler),
 * interleaved A,B,A,B... so machine drift hits both arms instead of
 * whichever ran second. Each arm gets `runs` samples.
 */
export async function runAlternatingTiming(
  kind: TimingKind,
  runs: number,
  candidate: (run: number) => Promise<void>,
  baseline: (run: number) => Promise<void>,
): Promise<AlternatingTiming> {
  if (!Number.isInteger(runs) || runs < 1) {
    throw new Error(`runs must be a positive integer, got ${runs}`);
  }
  const a: number[] = [];
  const b: number[] = [];
  for (let i = 0; i < runs; i++) {
    let t0 = performance.now();
    await candidate(i);
    a.push(performance.now() - t0);
    t0 = performance.now();
    await baseline(i);
    b.push(performance.now() - t0);
  }
  const candidateSummary = summarizeTiming(kind, a);
  const baselineSummary = summarizeTiming(kind, b);
  return {
    candidate: candidateSummary,
    baseline: baselineSummary,
    p95Ratio: candidateSummary.p95Ms / baselineSummary.p95Ms,
    worseThanBaseline: candidateSummary.p95Ms > baselineSummary.p95Ms,
  };
}

export const SHARED_MACHINE_LABEL =
  "shared machine — indicative only, not a product claim";

export function formatTimingReport(
  summaries: readonly TimingSummary[],
  machineLabel: string = SHARED_MACHINE_LABEL,
): string {
  const lines = [`Reload timing (${machineLabel}):`];
  for (const s of summaries) {
    const stretch =
      s.threshold.stretchP95Ms !== undefined
        ? ` stretch<${s.threshold.stretchP95Ms}ms`
        : "";
    const kill =
      s.threshold.killP95Ms !== undefined
        ? ` kill>${s.threshold.killP95Ms}ms`
        : "";
    lines.push(
      `- ${s.kind} [${s.scope}]: n=${s.count} p50=${s.p50Ms.toFixed(1)}ms ` +
        `p95=${s.p95Ms.toFixed(1)}ms max=${s.maxMs.toFixed(1)}ms ` +
        (s.scope === "reload-only"
          ? `(${RELOAD_ONLY_LABEL}) `
          : `(gate p95<${s.threshold.p95Ms}ms${stretch}${kill}) `) +
        `verdict=${s.verdict}` +
        (s.scope !== "reload-only" && s.count < MIN_TIMING_RUNS
          ? ` (need >=${MIN_TIMING_RUNS} runs for a verdict)`
          : ""),
    );
  }
  return lines.join("\n");
}
