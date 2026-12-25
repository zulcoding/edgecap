/**
 * @edgecap/compiler — fail-closed manifest extraction (issue #8).
 * Worker/client emission lands in issue #9; nothing here serves HTTP,
 * executes app code, or touches the network/credentials.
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
