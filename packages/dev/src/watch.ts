/**
 * File watcher + rebuild orchestration for local preview (issue #7
 * part 2).
 *
 * The rebuild itself is an injected callback: the caller wires the
 * checker/compiler (or any bundler) and returns the new Worker script
 * plus structural diagnostics. `@edgecap/dev` deliberately takes no
 * dependency on `@edgecap/checker`/`@edgecap/compiler` — the compiler
 * emitter is not on main yet, and a dev server must also work with a
 * hand-written script. Diagnostics are structurally compatible with
 * the checker's `Diagnostic` (code/severity/message/fix/file/line/
 * column), so checker output can be passed through unchanged.
 *
 * Safety contract:
 * - A build with any `error` diagnostic never swaps; the last-good
 *   Worker keeps serving and the diagnostics are exposed for the HUD
 *   overlay.
 * - A build/swap that throws never swaps (the swap callback owns
 *   rollback of a failed hot-swap); the error is recorded, not hidden.
 * - Changes arriving during a build make that build's result stale:
 *   it is discarded and a fresh build runs for the newer change set,
 *   so an out-of-order completion can never install older code. The
 *   discarded batch is merged back into the pending set first, so an
 *   incremental build still receives every path changed since the
 *   last successful swap (edit A, then B during A's build, rebuilds
 *   A+B — never B alone). The same merge applies when a build/swap
 *   fails while newer paths are pending.
 * - Builds are serialized and debounced; a burst of saves is one
 *   rebuild.
 */
import { watch as fsWatch } from "node:fs";

/** Structural subset of the checker/compiler diagnostic shape. */
export interface BuildDiagnostic {
  code?: string;
  severity: "error" | "warning";
  message: string;
  fix?: string;
  file?: string;
  line?: number;
  column?: number;
}

export interface BuildOutput {
  /** New Worker module source (ES module, default fetch export). */
  script: string;
  /** Full migration list after the change, if schema may have moved. */
  migrations?: readonly { name: string; sql: string }[];
  diagnostics?: readonly BuildDiagnostic[];
}

/** Injected rebuild: checker+compiler in the caller, or anything. */
export type BuildFn = (
  changedPaths: readonly string[],
) => Promise<BuildOutput>;

/** Change feed. Tests inject a fake; production uses nodeWatchSource. */
export interface WatchSource {
  subscribe(onChange: (path: string) => void): () => void;
}

export interface WatchState {
  closed: boolean;
  building: boolean;
  /** Changed paths waiting for the debounce/build loop. */
  pendingPaths: string[];
  builds: number;
  swaps: number;
  /** Builds discarded because a newer change arrived mid-build. */
  staleDiscards: number;
  lastDiagnostics: BuildDiagnostic[];
  lastError: string | null;
  lastSwapMs: number | null;
  lastBuildMs: number | null;
}

export interface WatchSessionOptions {
  source: WatchSource;
  build: BuildFn;
  /** Hot-swap the built output into the running preview. */
  swap: (output: BuildOutput) => Promise<{ ms: number }>;
  /** Quiet period after the last change before building. Default 75. */
  debounceMs?: number;
  onState?: (state: WatchState) => void;
}

const IGNORED_SEGMENTS = new Set([
  "node_modules",
  ".git",
  ".edgecap",
  ".wrangler",
]);

/**
 * Real filesystem source over `fs.watch` (recursive where the
 * platform supports it; Node >= 22 on Linux/macOS/Windows does).
 * VCS/dependency/state directories never trigger rebuilds — notably
 * the dev stateDir, whose SQLite writes would otherwise loop.
 */
export function nodeWatchSource(paths: readonly string[]): WatchSource {
  return {
    subscribe(onChange) {
      const watchers = paths.map((root) =>
        fsWatch(root, { recursive: true }, (_event, filename) => {
          const rel = filename ? String(filename) : "";
          const segments = rel.split(/[\\/]/);
          if (segments.some((s) => IGNORED_SEGMENTS.has(s))) return;
          onChange(rel ? `${root}/${rel}` : root);
        }),
      );
      return () => {
        for (const w of watchers) w.close();
      };
    },
  };
}

export class WatchSession {
  readonly #opts: WatchSessionOptions;
  readonly #debounceMs: number;
  #unsubscribe: (() => void) | null = null;
  #timer: ReturnType<typeof setTimeout> | null = null;
  #changed = new Set<string>();
  #loop: Promise<void> | null = null;
  #state: WatchState = {
    closed: false,
    building: false,
    pendingPaths: [],
    builds: 0,
    swaps: 0,
    staleDiscards: 0,
    lastDiagnostics: [],
    lastError: null,
    lastSwapMs: null,
    lastBuildMs: null,
  };

  constructor(options: WatchSessionOptions) {
    this.#opts = options;
    this.#debounceMs = options.debounceMs ?? 75;
    if (!(this.#debounceMs >= 0)) {
      throw new Error("debounceMs must be a non-negative number");
    }
  }

  start(): this {
    if (this.#unsubscribe || this.#state.closed) return this;
    this.#unsubscribe = this.#opts.source.subscribe((path) =>
      this.notify(path),
    );
    return this;
  }

  /** Record a change (also the fake-FS entry point for tests). */
  notify(path: string): void {
    if (this.#state.closed) return;
    this.#changed.add(path);
    this.#syncPending();
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = setTimeout(() => {
      this.#timer = null;
      void this.#runLoop();
    }, this.#debounceMs);
    this.#timer.unref?.();
  }

  /**
   * Run any pending build now and wait for the loop to drain.
   * Resolves immediately when nothing is pending or building.
   */
  async flush(): Promise<WatchState> {
    if (this.#timer) {
      clearTimeout(this.#timer);
      this.#timer = null;
    }
    await this.#runLoop();
    return this.state();
  }

  state(): WatchState {
    return {
      ...this.#state,
      pendingPaths: [...this.#state.pendingPaths],
      lastDiagnostics: [...this.#state.lastDiagnostics],
    };
  }

  close(): void {
    this.#state.closed = true;
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = null;
    this.#unsubscribe?.();
    this.#unsubscribe = null;
    this.#emit();
  }

  /**
   * Merge a batch that produced no successful swap back into the
   * pending set (discarded batch first, then newer arrivals,
   * de-duplicated), so no changed path is dropped uncovered.
   */
  #requeue(changedPaths: readonly string[]): void {
    this.#changed = new Set([...changedPaths, ...this.#changed]);
    this.#syncPending();
  }

  #syncPending(): void {
    this.#state.pendingPaths = [...this.#changed];
    this.#emit();
  }

  #emit(): void {
    this.#opts.onState?.(this.state());
  }

  #runLoop(): Promise<void> {
    if (this.#loop) return this.#loop;
    if (!this.#changed.size || this.#state.closed) return Promise.resolve();
    this.#loop = (async () => {
      try {
        while (this.#changed.size && !this.#state.closed) {
          const changedPaths = [...this.#changed];
          this.#changed.clear();
          this.#syncPending();
          this.#state.building = true;
          this.#state.builds++;
          this.#emit();
          const t0 = performance.now();
          let output: BuildOutput;
          try {
            output = await this.#opts.build(changedPaths);
          } catch (error) {
            this.#state.lastBuildMs = performance.now() - t0;
            this.#recordFailure("BUILD_FAILED", error);
            if (this.#changed.size) this.#requeue(changedPaths);
            continue;
          }
          this.#state.lastBuildMs = performance.now() - t0;
          if (this.#state.closed) break;
          if (this.#changed.size) {
            // A newer save landed while building: this result may
            // already be stale. Discard it and rebuild instead of
            // installing older code — with the discarded batch merged
            // back in, so the incremental rebuild covers A+B, not
            // only the paths that arrived during the build.
            this.#state.staleDiscards++;
            this.#requeue(changedPaths);
            continue;
          }
          const diagnostics = [...(output.diagnostics ?? [])];
          this.#state.lastDiagnostics = diagnostics;
          if (diagnostics.some((d) => d.severity === "error")) {
            // Last-good Worker keeps serving; overlay shows why.
            this.#state.lastError =
              "build has error diagnostics; keeping last-good worker";
            this.#emit();
            if (this.#changed.size) this.#requeue(changedPaths);
            continue;
          }
          try {
            const { ms } = await this.#opts.swap(output);
            this.#state.swaps++;
            this.#state.lastSwapMs = ms;
            this.#state.lastError = null;
          } catch (error) {
            this.#recordFailure("SWAP_FAILED", error);
            if (this.#changed.size) this.#requeue(changedPaths);
          }
        }
      } finally {
        this.#state.building = false;
        this.#loop = null;
        this.#syncPending();
      }
    })();
    return this.#loop;
  }

  #recordFailure(code: string, error: unknown): void {
    const message = error instanceof Error ? error.message : String(error);
    // A swap whose last-good restore also failed must not claim the
    // last-good worker is serving (structural flag from the dev
    // swap transaction, no import cycle).
    const previewMayBeDown =
      typeof error === "object" &&
      error !== null &&
      (error as { previewMayBeDown?: unknown }).previewMayBeDown === true;
    this.#state.lastError = message;
    this.#state.lastDiagnostics = [
      {
        code,
        severity: "error",
        message,
        fix: previewMayBeDown
          ? "Preview may be down: dispose and recreate the dev handle."
          : "Fix the error and save again; the last-good worker is still serving.",
      },
    ];
    this.#emit();
  }
}
