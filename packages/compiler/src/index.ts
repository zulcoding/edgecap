/**
 * @edgecap/compiler — fail-closed manifest extraction (issue #8),
 * deterministic zero-runtime Worker emission (issue #9), and inline
 * validators + generated typed client (issue #10). Nothing here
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
  type ManifestCsrfPolicy,
  type ManifestErrorShape,
  type ManifestSuccessStatus,
  type ManifestRoute,
  type ManifestSchema,
} from "./manifest.js";
export {
  EmitError,
  emitWorker,
  type EmitOptions,
  type EmitResult,
} from "./emit.js";
export {
  emitValidators,
  schemaHasFile,
  ValidatorsError,
  type ValidatorsResult,
} from "./validators.js";
export { emitClient, type ClientResult } from "./client.js";
