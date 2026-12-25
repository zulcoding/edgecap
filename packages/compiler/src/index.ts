/**
 * @edgecap/compiler — fail-closed manifest extraction (issue #8) and
 * deterministic zero-runtime Worker emission (issue #9). Nothing here
 * serves HTTP, executes app code, or touches the network/credentials;
 * emission returns source text for the pipeline to write to
 * `.edge/worker.ts`.
 */
export const PACKAGE_NAME = "@edgecap/compiler" as const;
export {
  COMPILER_RULES,
  extractManifest,
  stableStringify,
  type CompilerDiagnostic,
  type CompilerDiagnosticCode,
  type CompilerRuleInfo,
  type ExtractInput,
  type ExtractResult,
  type Manifest,
  type ManifestAuth,
  type ManifestCache,
  type ManifestRoute,
  type ManifestSchema,
} from "./manifest.js";
export {
  EmitError,
  emitWorker,
  type EmitOptions,
  type EmitResult,
} from "./emit.js";
