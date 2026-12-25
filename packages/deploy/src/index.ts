/**
 * @edgecap/deploy — deploy state machine + Cloudflare REST boundary (issue #15).
 *
 * Pure, offline, mocked: this module never calls the Cloudflare network,
 * never reads credentials from disk, and never builds app code. The deployer
 * is a trusted REST client over a verified immutable manifest only
 * (Dot R4 amendment 3). A real REST adapter is a later, separately approved
 * slice (#16 Temporary, #17 OAuth/token); here the client is an interface
 * exercised exclusively through mocks in tests.
 *
 * Safety invariants (Dot R4 amendments 2 + C, issue #15 AC):
 * - Tenant fence: once an account id is bound to a deployment record, every
 *   event/step carrying a different account id is refused. Resource identity
 *   is by actual id (D1 UUID, worker version id), never by name/prefix
 *   alone; names must still carry the `bpai-` prefix for this app slug, and
 *   non-`bpai-` resources are refused.
 * - No duplicate D1: provisioning lists first and adopts the existing
 *   `bpai-<slug>-db`; creation uses a deterministic idempotency key.
 * - Unknown outcome: a non-idempotent step whose result is unknown is
 *   reconciled by reading actual state before any retry. Blind retry of a
 *   possibly-applied write never happens; a redo reuses the same
 *   idempotency key and happens only on proof of non-application. For the
 *   worker upload, proof means the exact desired deployment identity
 *   (manifest digest + bundle + compatibility date + bindings + assets),
 *   never the bundle hash alone: a same-bundle worker with old bindings is
 *   a different deployment. An identity read that cannot prove either way
 *   HOLDs in `reconciling` with the pending-step crash marker retained —
 *   including when the redo itself ends unknown. The marker is cleared
 *   only after the step result is persisted (DEPLOYED_LIVE / D1_READY),
 *   never on bare client success.
 * - AUTH_EXPIRED (401) parks the deployment in `auth_expired` with its
 *   resume state; re-auth resumes without orphaning resources.
 * - Rollback is Worker-version rollback ONLY, on top of forward-compatible
 *   expand migrations. There is deliberately no client method for D1 Time
 *   Travel restore, remote DB push/import, or destructive schema change:
 *   automatic DB restore is impossible by construction, not by convention.
 * - Paid-plan refusal: a non-free account plan is refused outright (no
 *   upsell), and creating an 11th D1 database on a free account is refused
 *   before any write.
 * - Logs are scrubbed: secret values and bearer/token-shaped strings never
 *   reach the log sink; the manifest carries secret NAMES only.
 */
import { createHash } from "node:crypto";

export const PACKAGE_NAME = "@edgecap/deploy" as const;

/** Cloudflare Free plan: at most 10 D1 databases per account. */
export const FREE_D1_DATABASE_LIMIT = 10;
/** Every resource this deployer may touch carries this prefix. */
export const RESOURCE_PREFIX = "bpai-" as const;

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

export type DeployErrorCode =
  | "ILLEGAL_TRANSITION"
  | "WRONG_ACCOUNT"
  | "MANIFEST_MISMATCH"
  | "MANIFEST_INVALID"
  | "RESOURCE_FENCE"
  | "LEASE_HELD"
  | "CONCURRENT_WRITE"
  | "PAID_PLAN_REFUSED"
  | "D1_LIMIT_REFUSED"
  | "AUTH_EXPIRED"
  | "UNKNOWN_OUTCOME"
  | "NO_ROLLBACK_TARGET"
  | "RECORD_INVALID";

export class DeployError extends Error {
  readonly code: DeployErrorCode;
  constructor(code: DeployErrorCode, message: string) {
    super(message);
    this.name = "DeployError";
    this.code = code;
  }
}

/** Error shape a Cloudflare REST adapter must throw; mocks throw this too. */
export class CfApiError extends Error {
  readonly status: number;
  readonly cfCode: string;
  /** True when the request may have been applied but the reply was lost. */
  readonly outcomeUnknown: boolean;
  constructor(status: number, cfCode: string, message: string, outcomeUnknown = false) {
    super(message);
    this.name = "CfApiError";
    this.status = status;
    this.cfCode = cfCode;
    this.outcomeUnknown = outcomeUnknown;
  }
  get isAuthExpired(): boolean {
    return this.status === 401 || this.cfCode === "AUTH_EXPIRED";
  }
}

/* ------------------------------------------------------------------ */
/* Immutable deploy manifest                                           */
/* ------------------------------------------------------------------ */

export interface ManifestMigration {
  id: string;
  /** sha256 hex of the migration SQL; SQL itself never travels in logs. */
  sqlSha256: string;
  /**
   * Forward-compatible expand only. Contract/destructive phases are not
   * representable in v1, so Worker rollback always lands on a schema the
   * previous version can read.
   */
  phase: "expand";
}

export interface ManifestBinding {
  binding: string;
  /** D1 database name (must be `bpai-<slug>-db`) for kind "d1". */
  databaseName?: string;
  kind: "d1" | "assets" | "var" | "secret";
  /** For kind "secret"/"var": the NAME only. Values never enter a manifest. */
  name?: string;
}

export interface DeployManifestInput {
  appSlug: string;
  /** sha256 hex of the exact worker bundle bytes. */
  bundleSha256: string;
  /** sha256 hex of the static-assets manifest, when the app ships assets. */
  assetsSha256?: string;
  compatibilityDate: string;
  migrations: readonly ManifestMigration[];
  bindings: readonly ManifestBinding[];
}

export interface DeployManifest extends DeployManifestInput {
  workerName: string;
  databaseName: string;
  /** sha256 of the canonical manifest JSON; the pinned deploy identity. */
  digest: string;
}

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

export const workerNameFor = (appSlug: string): string => `${RESOURCE_PREFIX}${appSlug}`;
export const databaseNameFor = (appSlug: string): string => `${RESOURCE_PREFIX}${appSlug}-db`;

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

export const sha256Hex = (text: string): string =>
  createHash("sha256").update(text, "utf8").digest("hex");

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

function manifestInvalid(message: string): never {
  throw new DeployError("MANIFEST_INVALID", message);
}

/**
 * Validate + pin a deploy manifest. The returned object is deep-frozen;
 * `digest` covers bundle, assets, migrations and bindings, so deploying a
 * different artifact under an approved digest is impossible without
 * detection. Secret/var bindings carry names only — an input smuggling a
 * `value` field is rejected, not silently dropped.
 */
export function createDeployManifest(input: DeployManifestInput): DeployManifest {
  if (!SLUG_RE.test(input.appSlug)) manifestInvalid(`invalid app slug: ${input.appSlug}`);
  if (!SHA256_RE.test(input.bundleSha256)) manifestInvalid("bundleSha256 must be sha256 hex");
  if (input.assetsSha256 !== undefined && !SHA256_RE.test(input.assetsSha256)) {
    manifestInvalid("assetsSha256 must be sha256 hex");
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(input.compatibilityDate)) {
    manifestInvalid("compatibilityDate must be YYYY-MM-DD");
  }
  const seenMigrations = new Set<string>();
  for (const m of input.migrations) {
    if (!m.id || seenMigrations.has(m.id)) manifestInvalid(`duplicate/empty migration id: ${m.id}`);
    seenMigrations.add(m.id);
    if (!SHA256_RE.test(m.sqlSha256)) manifestInvalid(`migration ${m.id}: sqlSha256 must be sha256 hex`);
    if (m.phase !== "expand") {
      manifestInvalid(`migration ${m.id}: only forward-compatible expand migrations may deploy`);
    }
  }
  const databaseName = databaseNameFor(input.appSlug);
  let d1Count = 0;
  for (const b of input.bindings) {
    const extra = Object.keys(b).filter(
      (k) => !["binding", "databaseName", "kind", "name"].includes(k),
    );
    if (extra.length > 0) {
      manifestInvalid(`binding ${b.binding}: unexpected fields ${extra.join(",")} (values never enter a manifest)`);
    }
    if (b.kind === "d1") {
      d1Count += 1;
      if (b.databaseName !== databaseName) {
        manifestInvalid(`d1 binding must target ${databaseName}, got ${b.databaseName ?? "(none)"}`);
      }
    }
    if ((b.kind === "secret" || b.kind === "var") && !b.name) {
      manifestInvalid(`${b.kind} binding ${b.binding} needs a name`);
    }
  }
  if (d1Count > 1) manifestInvalid("v1 is exactly one D1 database per app");

  const body = {
    appSlug: input.appSlug,
    assetsSha256: input.assetsSha256,
    bindings: [...input.bindings],
    bundleSha256: input.bundleSha256,
    compatibilityDate: input.compatibilityDate,
    databaseName,
    migrations: [...input.migrations],
    workerName: workerNameFor(input.appSlug),
  };
  const digest = sha256Hex(canonicalJson(body));
  return deepFreeze({
    ...input,
    migrations: [...input.migrations],
    bindings: [...input.bindings],
    workerName: body.workerName,
    databaseName,
    digest,
  });
}

/** Recompute and compare; a tampered or swapped manifest fails closed. */
export function verifyDeployManifest(manifest: DeployManifest): boolean {
  try {
    const rebuilt = createDeployManifest({
      appSlug: manifest.appSlug,
      bundleSha256: manifest.bundleSha256,
      ...(manifest.assetsSha256 !== undefined ? { assetsSha256: manifest.assetsSha256 } : {}),
      compatibilityDate: manifest.compatibilityDate,
      migrations: manifest.migrations,
      bindings: manifest.bindings,
    });
    return rebuilt.digest === manifest.digest && rebuilt.workerName === manifest.workerName;
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* State machine                                                       */
/* ------------------------------------------------------------------ */

export type DeployState =
  | "draft"
  | "checking"
  | "preview_temp"
  | "claimed"
  | "oauth_connected"
  | "provisioning"
  | "deploying"
  | "live"
  | "auth_expired"
  | "reconciling"
  | "failed"
  | "rolling_back"
  | "rolled_back";

export type DeployStep = "ensure_d1" | "apply_migrations" | "upload_worker" | "health_check";

export interface DeployLease {
  holder: string;
  expiresAt: number;
}

export interface DeployResources {
  d1DatabaseId?: string;
  /** Version proven live by DEPLOYED_LIVE. */
  workerVersionId?: string;
  previousWorkerVersionId?: string;
  /**
   * Durable upload receipt: version returned/proven for the pinned
   * manifest before health/live. Kept separate from workerVersionId so
   * DEPLOYED_LIVE can still derive the rollback target, and so a retry
   * after health failure can prove exact identity instead of re-uploading.
   * Cleared by DEPLOYED_LIVE / ROLLBACK_DONE.
   */
  uploadedWorkerVersionId?: string;
  subdomain?: string;
}

export interface DeployFailure {
  code: string;
  message: string;
  retryable: boolean;
  resumeState: DeployState;
}

export interface DeployHistoryEntry {
  from: DeployState;
  to: DeployState;
  event: string;
  at: number;
}

export interface DeploymentRecord {
  version: 1;
  deploymentId: string;
  appSlug: string;
  /** Bound tenant account; null until claim/OAuth. Immutable once set. */
  accountId: string | null;
  state: DeployState;
  manifestDigest: string;
  /** Deterministic per deployment+manifest; step keys derive from it. */
  idempotencyKey: string;
  revision: number;
  lease: DeployLease | null;
  resources: DeployResources;
  /** Step whose client call is in flight / may have applied (crash marker). */
  pendingStep: DeployStep | null;
  /** State to return to from auth_expired / failed / reconciling. */
  resumeState: DeployState | null;
  failure: DeployFailure | null;
  attempts: number;
  history: DeployHistoryEntry[];
  createdAt: number;
  updatedAt: number;
}

export type DeployEvent =
  | { type: "START_CHECK"; manifestDigest: string }
  | { type: "CHECK_PASSED_TEMP" }
  | { type: "CHECK_PASSED_OAUTH"; accountId: string }
  | { type: "CHECK_FAILED"; message: string }
  | { type: "CLAIM_CONFIRMED"; accountId: string }
  | { type: "OAUTH_CONNECTED"; accountId: string }
  | { type: "START_PROVISIONING"; accountId: string }
  | { type: "D1_READY"; accountId: string; d1DatabaseId: string; databaseName: string }
  | { type: "START_DEPLOYING"; accountId: string }
  | { type: "DEPLOYED_LIVE"; accountId: string; workerVersionId: string; subdomain?: string }
  | { type: "REDEPLOY"; manifestDigest: string }
  | { type: "AUTH_EXPIRED" }
  | { type: "AUTH_RESTORED"; accountId: string }
  | { type: "STEP_UNKNOWN_OUTCOME"; step: DeployStep }
  | { type: "RECONCILED"; applied: boolean }
  | { type: "STEP_FAILED"; code: string; message: string; retryable: boolean }
  | { type: "RETRY" }
  | { type: "START_ROLLBACK" }
  | { type: "ROLLBACK_DONE"; workerVersionId: string };

/** Legal non-dynamic transitions; dynamic targets resolved in transition(). */
const TRANSITIONS: Readonly<
  Record<DeployState, Readonly<Partial<Record<DeployEvent["type"], DeployState>>>>
> = {
  draft: { START_CHECK: "checking" },
  checking: {
    CHECK_PASSED_TEMP: "preview_temp",
    CHECK_PASSED_OAUTH: "oauth_connected",
    CHECK_FAILED: "failed",
  },
  preview_temp: { CLAIM_CONFIRMED: "claimed", AUTH_EXPIRED: "auth_expired", STEP_FAILED: "failed" },
  claimed: { OAUTH_CONNECTED: "oauth_connected", AUTH_EXPIRED: "auth_expired" },
  oauth_connected: {
    START_PROVISIONING: "provisioning",
    AUTH_EXPIRED: "auth_expired",
    STEP_FAILED: "failed",
  },
  provisioning: {
    D1_READY: "provisioning",
    START_DEPLOYING: "deploying",
    AUTH_EXPIRED: "auth_expired",
    STEP_UNKNOWN_OUTCOME: "reconciling",
    STEP_FAILED: "failed",
  },
  deploying: {
    DEPLOYED_LIVE: "live",
    AUTH_EXPIRED: "auth_expired",
    STEP_UNKNOWN_OUTCOME: "reconciling",
    STEP_FAILED: "failed",
  },
  live: { REDEPLOY: "deploying", START_ROLLBACK: "rolling_back" },
  auth_expired: { AUTH_RESTORED: "oauth_connected" }, // dynamic: resumeState
  reconciling: { RECONCILED: "provisioning" }, // dynamic: resumeState
  failed: { RETRY: "provisioning", START_ROLLBACK: "rolling_back" }, // RETRY dynamic
  rolling_back: { ROLLBACK_DONE: "rolled_back", STEP_FAILED: "failed", AUTH_EXPIRED: "auth_expired" },
  rolled_back: { REDEPLOY: "deploying" },
};

export function createDeployment(input: {
  deploymentId: string;
  manifest: DeployManifest;
  now: number;
}): DeploymentRecord {
  if (!verifyDeployManifest(input.manifest)) {
    throw new DeployError("MANIFEST_INVALID", "manifest digest does not verify");
  }
  return {
    version: 1,
    deploymentId: input.deploymentId,
    appSlug: input.manifest.appSlug,
    accountId: null,
    state: "draft",
    manifestDigest: input.manifest.digest,
    idempotencyKey: sha256Hex(`${input.deploymentId}:${input.manifest.digest}`),
    revision: 0,
    lease: null,
    resources: {},
    pendingStep: null,
    resumeState: null,
    failure: null,
    attempts: 0,
    history: [],
    createdAt: input.now,
    updatedAt: input.now,
  };
}

/** Deterministic per-step idempotency key; a redo reuses the exact key. */
export const stepIdempotencyKey = (record: DeploymentRecord, step: DeployStep): string =>
  sha256Hex(`${record.idempotencyKey}:${step}`);

function fenceAccount(record: DeploymentRecord, accountId: string | undefined): void {
  if (accountId === undefined) return;
  if (record.accountId !== null && record.accountId !== accountId) {
    throw new DeployError(
      "WRONG_ACCOUNT",
      `deployment is fenced to account ${record.accountId}; refusing account ${accountId}`,
    );
  }
}

/**
 * Pure transition: returns a new record, never mutates the input. Illegal
 * transitions, wrong-account events, manifest swaps and resource-fence
 * violations throw DeployError and leave the caller's record untouched.
 */
export function transition(
  record: DeploymentRecord,
  event: DeployEvent,
  now: number,
): DeploymentRecord {
  const legal = TRANSITIONS[record.state][event.type];
  if (legal === undefined) {
    throw new DeployError("ILLEGAL_TRANSITION", `${event.type} is not legal from ${record.state}`);
  }
  if ("accountId" in event) fenceAccount(record, event.accountId);

  const next: DeploymentRecord = {
    ...record,
    resources: { ...record.resources },
    history: [...record.history],
    revision: record.revision + 1,
    updatedAt: now,
  };
  let to: DeployState = legal;

  switch (event.type) {
    case "START_CHECK":
    case "REDEPLOY":
      if (event.manifestDigest !== record.manifestDigest) {
        throw new DeployError(
          "MANIFEST_MISMATCH",
          "event manifest digest differs from the pinned deployment manifest",
        );
      }
      if (event.type === "REDEPLOY") next.attempts = record.attempts + 1;
      next.failure = null;
      break;
    case "CHECK_PASSED_OAUTH":
    case "CLAIM_CONFIRMED":
    case "OAUTH_CONNECTED":
      next.accountId = event.accountId; // first bind, or same account reaffirmed
      break;
    case "CHECK_FAILED":
      next.failure = { code: "CHECK_FAILED", message: event.message, retryable: false, resumeState: "draft" };
      next.resumeState = "draft";
      break;
    case "D1_READY": {
      if (event.databaseName !== databaseNameFor(record.appSlug)) {
        throw new DeployError("RESOURCE_FENCE", `refusing non-app database ${event.databaseName}`);
      }
      const bound = record.resources.d1DatabaseId;
      if (bound !== undefined && bound !== event.d1DatabaseId) {
        throw new DeployError(
          "RESOURCE_FENCE",
          `D1 already bound to ${bound}; refusing different id ${event.d1DatabaseId}`,
        );
      }
      next.resources.d1DatabaseId = event.d1DatabaseId;
      break;
    }
    case "START_DEPLOYING":
      if (record.resources.d1DatabaseId === undefined) {
        throw new DeployError("RESOURCE_FENCE", "cannot deploy before D1 is bound by actual id");
      }
      break;
    case "DEPLOYED_LIVE": {
      const prior = record.resources.workerVersionId;
      if (prior !== undefined && prior !== event.workerVersionId) {
        next.resources.previousWorkerVersionId = prior;
      }
      next.resources.workerVersionId = event.workerVersionId;
      delete next.resources.uploadedWorkerVersionId;
      if (event.subdomain !== undefined) next.resources.subdomain = event.subdomain;
      next.pendingStep = null;
      next.failure = null;
      next.resumeState = null;
      break;
    }
    case "AUTH_EXPIRED":
      next.resumeState = record.state;
      break;
    case "AUTH_RESTORED":
      to = record.resumeState ?? "oauth_connected";
      next.resumeState = null;
      break;
    case "STEP_UNKNOWN_OUTCOME":
      next.pendingStep = event.step;
      next.resumeState = record.state;
      break;
    case "RECONCILED":
      // Applied or not, return to the interrupted state; the orchestrator
      // re-derives progress from actual resource ids, and any redo reuses
      // the same idempotency key. pendingStep clears only on proof.
      to = record.resumeState ?? "provisioning";
      next.resumeState = null;
      if (!event.applied) next.pendingStep = null;
      break;
    case "STEP_FAILED":
      next.failure = {
        code: event.code,
        message: event.message,
        retryable: event.retryable,
        resumeState: record.state,
      };
      next.resumeState = record.state;
      next.pendingStep = null;
      break;
    case "RETRY":
      if (record.failure === null || !record.failure.retryable) {
        throw new DeployError("ILLEGAL_TRANSITION", "RETRY requires a retryable failure");
      }
      to = record.failure.resumeState;
      next.failure = null;
      next.resumeState = null;
      next.attempts = record.attempts + 1;
      break;
    case "START_ROLLBACK":
      if (record.resources.previousWorkerVersionId === undefined) {
        throw new DeployError(
          "NO_ROLLBACK_TARGET",
          "no previous worker version recorded; nothing to roll back to",
        );
      }
      break;
    case "ROLLBACK_DONE": {
      const current = record.resources.workerVersionId;
      next.resources.workerVersionId = event.workerVersionId;
      delete next.resources.uploadedWorkerVersionId;
      if (current !== undefined && current !== event.workerVersionId) {
        next.resources.previousWorkerVersionId = current;
      }
      next.pendingStep = null;
      break;
    }
    default:
      break;
  }

  next.state = to;
  next.history.push({ from: record.state, to, event: event.type, at: now });
  return next;
}

/* ------------------------------------------------------------------ */
/* Lease (concurrent writers)                                          */
/* ------------------------------------------------------------------ */

export function acquireLease(
  record: DeploymentRecord,
  holder: string,
  now: number,
  ttlMs: number,
): DeploymentRecord {
  const lease = record.lease;
  if (lease !== null && lease.holder !== holder && lease.expiresAt > now) {
    throw new DeployError("LEASE_HELD", `deploy lease held by ${lease.holder} until ${lease.expiresAt}`);
  }
  return {
    ...record,
    lease: { holder, expiresAt: now + ttlMs },
    revision: record.revision + 1,
    updatedAt: now,
  };
}

export function releaseLease(
  record: DeploymentRecord,
  holder: string,
  now: number,
): DeploymentRecord {
  if (record.lease === null || record.lease.holder !== holder) return record;
  return { ...record, lease: null, revision: record.revision + 1, updatedAt: now };
}

/* ------------------------------------------------------------------ */
/* Persistence (crash recovery)                                        */
/* ------------------------------------------------------------------ */

export interface DeployStore {
  load(deploymentId: string): Promise<DeploymentRecord | null>;
  /** Compare-and-swap on revision; stale writers get CONCURRENT_WRITE. */
  save(record: DeploymentRecord, expectedRevision: number): Promise<void>;
}

export class InMemoryDeployStore implements DeployStore {
  private readonly records = new Map<string, DeploymentRecord>();
  async load(deploymentId: string): Promise<DeploymentRecord | null> {
    const found = this.records.get(deploymentId);
    return found === undefined ? null : structuredClone(found);
  }
  async save(record: DeploymentRecord, expectedRevision: number): Promise<void> {
    const current = this.records.get(record.deploymentId);
    if (current !== undefined && current.revision !== expectedRevision) {
      throw new DeployError(
        "CONCURRENT_WRITE",
        `record at revision ${current.revision}, writer expected ${expectedRevision}`,
      );
    }
    this.records.set(record.deploymentId, structuredClone(record));
  }
}

const STATES: readonly DeployState[] = [
  "draft", "checking", "preview_temp", "claimed", "oauth_connected", "provisioning",
  "deploying", "live", "auth_expired", "reconciling", "failed", "rolling_back", "rolled_back",
];

export const serializeRecord = (record: DeploymentRecord): string => JSON.stringify(record);

/** Parse a persisted record; anything malformed fails closed. */
export function deserializeRecord(json: string): DeploymentRecord {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new DeployError("RECORD_INVALID", "persisted deployment record is not JSON");
  }
  const r = parsed as Partial<DeploymentRecord>;
  if (
    r.version !== 1 ||
    typeof r.deploymentId !== "string" ||
    typeof r.appSlug !== "string" ||
    !SLUG_RE.test(r.appSlug) ||
    (r.accountId !== null && typeof r.accountId !== "string") ||
    r.state === undefined ||
    !STATES.includes(r.state) ||
    typeof r.manifestDigest !== "string" ||
    !SHA256_RE.test(r.manifestDigest) ||
    typeof r.revision !== "number"
  ) {
    throw new DeployError("RECORD_INVALID", "persisted deployment record failed validation");
  }
  return r as DeploymentRecord;
}

/* ------------------------------------------------------------------ */
/* Preflight guards                                                    */
/* ------------------------------------------------------------------ */

export interface PreflightInput {
  plan: string;
  d1DatabaseCount: number;
  needsNewD1: boolean;
  accountId: string;
  expectedAccountId: string | null;
}

export interface PreflightResult {
  ok: boolean;
  refusals: { code: DeployErrorCode; message: string }[];
}

/**
 * Refuse before any write: wrong account, paid plan (explicit refusal, no
 * upsell path), or an 11th D1 database on the free account.
 */
export function evaluatePreflight(input: PreflightInput): PreflightResult {
  const refusals: PreflightResult["refusals"] = [];
  if (input.expectedAccountId !== null && input.accountId !== input.expectedAccountId) {
    refusals.push({
      code: "WRONG_ACCOUNT",
      message: `client is authenticated to ${input.accountId}, deployment is fenced to ${input.expectedAccountId}`,
    });
  }
  if (input.plan !== "free") {
    refusals.push({
      code: "PAID_PLAN_REFUSED",
      message: `account plan is "${input.plan}"; edgecap deploys to Cloudflare Free only and will not use a paid plan`,
    });
  }
  if (input.needsNewD1 && input.d1DatabaseCount >= FREE_D1_DATABASE_LIMIT) {
    refusals.push({
      code: "D1_LIMIT_REFUSED",
      message: `account already has ${input.d1DatabaseCount} D1 databases (free limit ${FREE_D1_DATABASE_LIMIT}); refusing to create another`,
    });
  }
  return { ok: refusals.length === 0, refusals };
}

/* ------------------------------------------------------------------ */
/* Log scrubbing                                                       */
/* ------------------------------------------------------------------ */

const TOKEN_PATTERNS: readonly RegExp[] = [
  /Bearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\b(?:api[_-]?token|access[_-]?token|refresh[_-]?token|secret|password|authorization)\b\s*[:=]\s*\S+/gi,
  /claim[_-]?url\s*[:=]\s*\S+/gi,
];

/** Remove known secret values and token-shaped strings from a log line. */
export function scrubSecrets(text: string, secretValues: readonly string[] = []): string {
  let out = text;
  for (const secret of secretValues) {
    if (secret.length >= 4) out = out.split(secret).join("[redacted]");
  }
  for (const pattern of TOKEN_PATTERNS) out = out.replace(pattern, "[redacted]");
  return out;
}

/* ------------------------------------------------------------------ */
/* Cloudflare REST boundary (mocked in tests; no live adapter yet)     */
/* ------------------------------------------------------------------ */

/**
 * Exact deployment identity of the live worker version, as read back from
 * the platform. `manifestDigest` is the receipt stamped at upload time;
 * bundle/compatibility/bindings/assets are the live config. Bindings carry
 * names only, exactly like the manifest — never secret values. Every field
 * is required for proof: an adapter that cannot supply the full identity
 * must still return what it has, and reconciliation HOLDs as unknown
 * rather than guessing from the bundle hash alone (Dot PR30 P1-1).
 */
export interface WorkerDeploymentIdentity {
  versionId: string;
  bundleSha256: string;
  assetsSha256?: string;
  compatibilityDate: string;
  bindings: readonly ManifestBinding[];
  manifestDigest: string;
}

export type WorkerIdentityVerdict = "applied" | "not_applied" | "unknown";

/**
 * Classify a getWorker read against the desired manifest:
 * - "applied": complete identity, every field exactly the desired one.
 * - "not_applied": no worker, or a complete identity that differs — proof
 *   the desired deployment is not live, so a redo cannot duplicate it.
 * - "unknown": a worker exists but its identity is incomplete/malformed
 *   (e.g. bundle hash only), so neither conclusion is provable. HOLD.
 */
export function classifyWorkerIdentity(
  worker: WorkerDeploymentIdentity | null,
  manifest: DeployManifest,
): WorkerIdentityVerdict {
  if (worker === null) return "not_applied";
  const w = worker as Partial<WorkerDeploymentIdentity>;
  if (
    typeof w.versionId !== "string" || w.versionId.length === 0 ||
    typeof w.bundleSha256 !== "string" || !SHA256_RE.test(w.bundleSha256) ||
    typeof w.compatibilityDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(w.compatibilityDate) ||
    typeof w.manifestDigest !== "string" || !SHA256_RE.test(w.manifestDigest) ||
    !Array.isArray(w.bindings) ||
    w.bindings.some(
      (b) =>
        b === null || typeof b !== "object" ||
        typeof (b as ManifestBinding).binding !== "string" ||
        typeof (b as ManifestBinding).kind !== "string" ||
        Object.keys(b).some((k) => !["binding", "databaseName", "kind", "name"].includes(k)),
    ) ||
    (w.assetsSha256 !== undefined &&
      (typeof w.assetsSha256 !== "string" || !SHA256_RE.test(w.assetsSha256)))
  ) {
    return "unknown";
  }
  const sortedBindings = (bindings: readonly ManifestBinding[]): string =>
    canonicalJson(bindings.map((b) => canonicalJson(b)).sort());
  const exact =
    w.manifestDigest === manifest.digest &&
    w.bundleSha256 === manifest.bundleSha256 &&
    w.compatibilityDate === manifest.compatibilityDate &&
    w.assetsSha256 === manifest.assetsSha256 &&
    sortedBindings(w.bindings as readonly ManifestBinding[]) ===
      sortedBindings(manifest.bindings);
  return exact ? "applied" : "not_applied";
}

/**
 * The complete write surface the deployer may use. Note what is absent:
 * no database restore/delete, no remote data push, no resource deletion,
 * no billing/plan change. Rollback safety is enforced by this shape.
 */
export interface CloudflareDeployClient {
  getAccount(): Promise<{ accountId: string; plan: string }>;
  listD1Databases(): Promise<readonly { id: string; name: string }[]>;
  createD1Database(name: string, idempotencyKey: string): Promise<{ id: string; name: string }>;
  listAppliedMigrations(databaseId: string): Promise<readonly string[]>;
  applyMigrations(
    databaseId: string,
    migrations: readonly ManifestMigration[],
    idempotencyKey: string,
  ): Promise<{ appliedIds: readonly string[] }>;
  getWorker(name: string): Promise<WorkerDeploymentIdentity | null>;
  uploadWorker(request: {
    name: string;
    bundleSha256: string;
    assetsSha256?: string;
    compatibilityDate: string;
    bindings: readonly ManifestBinding[];
    /**
     * Pinned manifest digest. The adapter stamps it on the uploaded worker
     * version (annotation/tag) so a later getWorker can prove WHICH
     * deployment is live, and echoes it back as the operation receipt.
     */
    manifestDigest: string;
    idempotencyKey: string;
  }): Promise<{ versionId: string; manifestDigest: string }>;
  rollbackWorker(
    name: string,
    versionId: string,
    idempotencyKey: string,
  ): Promise<{ versionId: string }>;
  healthCheck(workerName: string): Promise<{ ok: boolean; status: number }>;
}

/* ------------------------------------------------------------------ */
/* Orchestrator                                                        */
/* ------------------------------------------------------------------ */

export interface DeployRunOptions {
  holder: string;
  store: DeployStore;
  now: () => number;
  leaseTtlMs?: number;
  /** Secret values to scrub from logs/errors; never persisted. */
  secretValues?: readonly string[];
  log?: (line: string) => void;
}

/**
 * Tri-state reconciliation verdict. "unknown" is a first-class outcome:
 * the read could not prove application or non-application, so the run
 * HOLDs in reconciling instead of redoing or concluding.
 */
export type ReconcileVerdict<T> =
  | { kind: "applied"; value: T }
  | { kind: "not_applied" }
  | { kind: "unknown" };

export interface DeployRunResult {
  status: "live" | "auth_expired" | "failed" | "reconciling" | "rolled_back";
  record: DeploymentRecord;
  error?: { code: string; message: string };
}

const DEFAULT_LEASE_TTL_MS = 5 * 60_000;

class Runner {
  /** Set on resume when reconciliation proves a pending write already applied. */
  private skipMigrations = false;
  private reconciledUploadVersionId: string | null = null;
  private record: DeploymentRecord;
  private readonly manifest: DeployManifest;
  private readonly client: CloudflareDeployClient;
  private readonly opts: DeployRunOptions;

  constructor(
    record: DeploymentRecord,
    manifest: DeployManifest,
    client: CloudflareDeployClient,
    opts: DeployRunOptions,
  ) {
    this.record = record;
    this.manifest = manifest;
    this.client = client;
    this.opts = opts;
  }

  private log(line: string): void {
    this.opts.log?.(scrubSecrets(line, this.opts.secretValues ?? []));
  }

  private async persist(next: DeploymentRecord): Promise<void> {
    await this.opts.store.save(next, this.record.revision);
    this.record = next;
  }

  private async apply(event: DeployEvent): Promise<void> {
    await this.persist(transition(this.record, event, this.opts.now()));
  }

  /** Mark a step in flight BEFORE the client call: the crash marker. */
  private async beginStep(step: DeployStep): Promise<void> {
    await this.persist({
      ...this.record,
      pendingStep: step,
      revision: this.record.revision + 1,
      updatedAt: this.opts.now(),
    });
  }

  private async endStep(): Promise<void> {
    if (this.record.pendingStep === null) return;
    await this.persist({
      ...this.record,
      pendingStep: null,
      revision: this.record.revision + 1,
      updatedAt: this.opts.now(),
    });
  }

  private result(
    status: DeployRunResult["status"],
    error?: { code: string; message: string },
  ): DeployRunResult {
    const scrubbed = error
      ? { code: error.code, message: scrubSecrets(error.message, this.opts.secretValues ?? []) }
      : undefined;
    return scrubbed
      ? { status, record: this.record, error: scrubbed }
      : { status, record: this.record };
  }

  /**
   * Run one client step with the full failure taxonomy:
   * 401 -> auth_expired park (pending marker retained for resume);
   * unknown outcome -> reconcile by reading actual state, redo once with
   * the same idempotency key ONLY on proof of non-application; a reconcile
   * read that proves neither way HOLDs in reconciling; a redo that itself
   * ends unknown re-enters reconciling with the marker persisted, never
   * failed/retryable (Dot PR30 P1-2). Other API errors -> failed
   * (retryable by status). Non-CfApiError throws propagate untouched:
   * that is the crash path, and the persisted pendingStep marker drives
   * resume reconciliation.
   *
   * The pending marker is NOT cleared on bare client success: the caller
   * persists the step result first (D1_READY, upload receipt, ultimately
   * DEPLOYED_LIVE), and only that persisted record may clear it. A crash
   * between client success and caller persist therefore resumes into
   * reconciliation instead of a blind duplicate write. Read-only steps
   * (health_check) pass trackPending:false so they never overwrite the
   * upload marker they are verifying.
   */
  private async step<T>(
    step: DeployStep,
    call: () => Promise<T>,
    reconcile: () => Promise<ReconcileVerdict<T>>,
    opts: { trackPending?: boolean } = {},
  ): Promise<{ ok: true; value: T } | { ok: false; result: DeployRunResult }> {
    const track = opts.trackPending !== false;
    if (track) await this.beginStep(step);
    try {
      const value = await call();
      return { ok: true, value };
    } catch (err) {
      if (!(err instanceof CfApiError)) throw err; // crash: marker stays persisted
      if (err.isAuthExpired) {
        await this.apply({ type: "AUTH_EXPIRED" });
        this.log(`deploy ${this.record.deploymentId} auth expired during ${step}; parked for re-auth`);
        return {
          ok: false,
          result: this.result("auth_expired", { code: "AUTH_EXPIRED", message: err.message }),
        };
      }
      if (err.outcomeUnknown && track) {
        await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step });
        let verdict: ReconcileVerdict<T>;
        try {
          verdict = await reconcile();
        } catch (reconcileErr) {
          if (reconcileErr instanceof CfApiError && reconcileErr.isAuthExpired) {
            // Stay in reconciling; the pending step must not be lost.
            return {
              ok: false,
              result: this.result("reconciling", { code: "AUTH_EXPIRED", message: reconcileErr.message }),
            };
          }
          return {
            ok: false,
            result: this.result("reconciling", {
              code: "UNKNOWN_OUTCOME",
              message: `outcome of ${step} unknown and reconciliation read failed; not retrying blind`,
            }),
          };
        }
        if (verdict.kind === "applied") {
          await this.apply({ type: "RECONCILED", applied: true });
          this.log(
            `deploy ${this.record.deploymentId} ${step} reconciled: already applied, no duplicate write`,
          );
          return { ok: true, value: verdict.value };
        }
        if (verdict.kind === "unknown") {
          // Identity read proves neither application nor non-application
          // (e.g. bundle hash without bindings/digest): HOLD reconciling
          // with the marker retained; never guess, never redo blind.
          return {
            ok: false,
            result: this.result("reconciling", {
              code: "UNKNOWN_OUTCOME",
              message: `outcome of ${step} unknown and remote identity is incomplete; holding for exact-identity proof`,
            }),
          };
        }
        await this.apply({ type: "RECONCILED", applied: false });
        // Proven not applied: exactly one redo, same idempotency key (the
        // call closure derives it deterministically from the record).
        await this.beginStep(step);
        try {
          const value = await call();
          return { ok: true, value };
        } catch (redoErr) {
          if (!(redoErr instanceof CfApiError)) throw redoErr;
          if (redoErr.isAuthExpired) {
            await this.apply({ type: "AUTH_EXPIRED" });
            return {
              ok: false,
              result: this.result("auth_expired", { code: "AUTH_EXPIRED", message: redoErr.message }),
            };
          }
          if (redoErr.outcomeUnknown) {
            // The redo may have applied remotely with the reply lost.
            // Persist unknown + marker and HOLD reconciling; resume must
            // reconcile exact identity before any further write. Marking
            // this failed/retryable would blind-retry on the next run.
            await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step });
            return {
              ok: false,
              result: this.result("reconciling", {
                code: "UNKNOWN_OUTCOME",
                message: `redo of ${step} ended unknown; holding reconciling until exact-identity proof`,
              }),
            };
          }
          return { ok: false, result: await this.failStep(step, redoErr) };
        }
      }
      return { ok: false, result: await this.failStep(step, err) };
    }
  }

  private async failStep(
    step: string,
    err: CfApiError,
    opts: { retryable?: boolean } = {},
  ): Promise<DeployRunResult> {
    const deploySteps: readonly string[] = [
      "ensure_d1", "apply_migrations", "upload_worker", "health_check",
    ];
    if (
      err.outcomeUnknown &&
      deploySteps.includes(step) &&
      (this.record.state === "provisioning" || this.record.state === "deploying")
    ) {
      // Defence in depth: an unknown-outcome error must never become a
      // retryable failure with the crash marker cleared, whatever path
      // produced it. Persist reconciling + pending step instead.
      await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step: step as DeployStep });
      return this.result("reconciling", {
        code: "UNKNOWN_OUTCOME",
        message: `outcome of ${step} unknown; holding reconciling until exact-identity proof`,
      });
    }
    const retryable = opts.retryable ?? (err.status === 429 || err.status >= 500 || err.outcomeUnknown);
    await this.apply({
      type: "STEP_FAILED",
      code: err.cfCode,
      message: scrubSecrets(err.message, this.opts.secretValues ?? []),
      retryable,
    });
    this.log(`deploy ${this.record.deploymentId} ${step} failed: ${err.cfCode} ${err.message}`);
    return this.result("failed", { code: err.cfCode, message: err.message });
  }

  private async failGuard(code: DeployErrorCode, message: string): Promise<DeployRunResult> {
    await this.apply({ type: "STEP_FAILED", code, message, retryable: false });
    this.log(`deploy ${this.record.deploymentId} refused: ${code} ${message}`);
    return this.result("failed", { code, message });
  }

  async run(): Promise<DeployRunResult> {
    const { manifest } = this;
    if (!verifyDeployManifest(manifest) || manifest.digest !== this.record.manifestDigest) {
      throw new DeployError("MANIFEST_MISMATCH", "manifest does not match the pinned deployment digest");
    }
    if (manifest.appSlug !== this.record.appSlug) {
      throw new DeployError("RESOURCE_FENCE", "manifest app slug differs from deployment record");
    }
    await this.persist(
      acquireLease(
        this.record,
        this.opts.holder,
        this.opts.now(),
        this.opts.leaseTtlMs ?? DEFAULT_LEASE_TTL_MS,
      ),
    );
    let outcome: DeployRunResult;
    try {
      outcome = await this.runLeased();
    } catch (err) {
      await this.releaseQuietly();
      throw err;
    }
    await this.releaseQuietly();
    return { ...outcome, record: this.record };
  }

  private async releaseQuietly(): Promise<void> {
    const released = releaseLease(this.record, this.opts.holder, this.opts.now());
    if (released !== this.record) {
      try {
        await this.persist(released);
      } catch {
        // Lease expiry is the backstop; never mask the run outcome.
      }
    }
  }

  /** Park auth_expired from a state where AUTH_EXPIRED is legal. */
  private async parkAuthExpired(err: CfApiError): Promise<DeployRunResult> {
    await this.apply({ type: "AUTH_EXPIRED" });
    this.log(`deploy ${this.record.deploymentId} auth expired; parked for re-auth`);
    return this.result("auth_expired", { code: "AUTH_EXPIRED", message: err.message });
  }

  /**
   * Resume reconciliation: a persisted pendingStep means a write may have
   * applied before a crash / lost response. Read actual remote state and
   * mark proven-applied steps to skip; only proof of non-application lets
   * the step redo (same idempotency key). A failed read keeps the record
   * in/returning to reconciling — never a blind retry.
   * Returns a terminal result, or null to continue the run.
   */
  private async reconcilePendingOnResume(): Promise<DeployRunResult | null> {
    const step = this.record.pendingStep;
    if (step === null) {
      if (this.record.state === "reconciling") {
        await this.apply({ type: "RECONCILED", applied: false });
      }
      return null;
    }
    const { client, manifest } = this;
    let applied = false;
    let identityUnknown = false;
    try {
      if (step === "ensure_d1") {
        const databases = await client.listD1Databases();
        applied = databases.some((db) => db.name === manifest.databaseName);
        // Adoption in provisioning binds the actual id; no create redo.
      } else if (step === "apply_migrations") {
        const databaseId = this.record.resources.d1DatabaseId;
        if (databaseId !== undefined) {
          const done = new Set(await client.listAppliedMigrations(databaseId));
          applied = manifest.migrations.every((m) => done.has(m.id));
          this.skipMigrations = applied;
        }
      } else if (step === "upload_worker") {
        const worker = await client.getWorker(manifest.workerName);
        const verdict = classifyWorkerIdentity(worker, manifest);
        if (verdict === "unknown") {
          identityUnknown = true;
        } else if (verdict === "applied" && worker !== null) {
          applied = true;
          this.reconciledUploadVersionId = worker.versionId;
        }
        // "not_applied" (absent, or complete identity of a DIFFERENT
        // deployment — e.g. same bundle, old bindings/digest) is proof
        // the desired upload is not live; the flow below redoes it once.
      } else {
        applied = false; // health_check is read-only; safe to redo
      }
    } catch (err) {
      if (!(err instanceof CfApiError)) throw err;
      if (this.record.state === "reconciling") {
        return this.result("reconciling", {
          code: err.isAuthExpired ? "AUTH_EXPIRED" : "UNKNOWN_OUTCOME",
          message: `resume reconciliation read for ${step} failed; not retrying blind`,
        });
      }
      if (err.isAuthExpired) return this.parkAuthExpired(err);
      await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step });
      return this.result("reconciling", {
        code: "UNKNOWN_OUTCOME",
        message: `resume reconciliation read for ${step} failed; not retrying blind`,
      });
    }
    if (identityUnknown) {
      // A worker exists but its identity cannot prove which deployment is
      // live (bundle-only read). HOLD reconciling, marker retained; a
      // later resume with a complete identity read decides. Never mark
      // live, never redo blind over a possibly-applied upload.
      if (this.record.state !== "reconciling") {
        await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step });
      }
      return this.result("reconciling", {
        code: "UNKNOWN_OUTCOME",
        message: `resume: live worker identity incomplete for ${step}; holding for exact-identity proof`,
      });
    }
    if (this.record.state === "reconciling") {
      await this.apply({ type: "RECONCILED", applied });
    }
    if (applied && step === "upload_worker" && this.reconciledUploadVersionId !== null) {
      // Persist the upload receipt BEFORE any marker clearing; the marker
      // itself stays until DEPLOYED_LIVE, so a crash before health/live
      // resumes into this same exact-identity proof, not a re-upload.
      await this.persistUploadReceipt(this.reconciledUploadVersionId);
    } else if (applied && step === "apply_migrations") {
      // Keep the marker until upload beginStep overwrites it; the
      // migrations pre-check in runLeased also proves applied ids, so a
      // crash anywhere here cannot re-apply blind.
    } else {
      await this.endStep();
    }
    if (applied) {
      this.log(
        `deploy ${this.record.deploymentId} resume: ${step} already applied remotely, skipping duplicate write`,
      );
    }
    return null;
  }

  /** Persist worker version receipt; pending marker intentionally retained. */
  private async persistUploadReceipt(versionId: string): Promise<void> {
    if (this.record.resources.uploadedWorkerVersionId === versionId) return;
    await this.persist({
      ...this.record,
      resources: { ...this.record.resources, uploadedWorkerVersionId: versionId },
      revision: this.record.revision + 1,
      updatedAt: this.opts.now(),
    });
  }

  private async runLeased(): Promise<DeployRunResult> {
    const { client, manifest } = this;

    if (this.record.state === "auth_expired") {
      // Caller re-authenticated out of band; confirm the account fence with
      // a read before resuming any write.
      let account: { accountId: string; plan: string };
      try {
        account = await client.getAccount();
      } catch (err) {
        if (err instanceof CfApiError && err.isAuthExpired) {
          return this.result("auth_expired", { code: "AUTH_EXPIRED", message: err.message });
        }
        throw err;
      }
      fenceAccount(this.record, account.accountId);
      await this.apply({ type: "AUTH_RESTORED", accountId: account.accountId });
    }
    if (this.record.state === "reconciling" || this.record.pendingStep !== null) {
      const terminal = await this.reconcilePendingOnResume();
      if (terminal !== null) return terminal;
    }
    if (this.record.state === "failed") {
      if (this.record.failure?.retryable !== true) {
        return this.result("failed", {
          code: this.record.failure?.code ?? "FAILED",
          message: this.record.failure?.message ?? "deployment failed non-retryably",
        });
      }
      await this.apply({ type: "RETRY" });
    }
    if (this.record.state === "oauth_connected") {
      const accountId = this.record.accountId;
      if (accountId === null) {
        throw new DeployError("WRONG_ACCOUNT", "oauth_connected without a bound account");
      }
      await this.apply({ type: "START_PROVISIONING", accountId });
    }
    if (this.record.state !== "provisioning" && this.record.state !== "deploying") {
      throw new DeployError(
        "ILLEGAL_TRANSITION",
        `runDeploy requires oauth_connected/provisioning/deploying (or resumable auth_expired/reconciling/failed-retryable), got ${this.record.state}`,
      );
    }

    /* Preflight reads: account fence, paid-plan refusal, D1 inventory.
       A 401 here parks auth_expired exactly like a mid-step 401. */
    let account: { accountId: string; plan: string };
    let databases: readonly { id: string; name: string }[];
    try {
      account = await client.getAccount();
      databases = await client.listD1Databases();
    } catch (err) {
      if (!(err instanceof CfApiError)) throw err;
      if (err.isAuthExpired) return this.parkAuthExpired(err);
      return this.failStep("preflight", err);
    }
    const existing = databases.find((db) => db.name === manifest.databaseName);
    const preflight = evaluatePreflight({
      plan: account.plan,
      d1DatabaseCount: databases.length,
      needsNewD1: existing === undefined && this.record.resources.d1DatabaseId === undefined,
      accountId: account.accountId,
      expectedAccountId: this.record.accountId,
    });
    if (!preflight.ok) {
      const refusal = preflight.refusals[0] as { code: DeployErrorCode; message: string };
      return this.failGuard(refusal.code, refusal.message);
    }
    const accountId = account.accountId;

    /* Actual-ID D1 fence in EVERY state: a bound database that now
       resolves to a different id, or no longer exists, refuses before
       migrations/upload — including redeploy and deploying resumes. */
    const boundD1 = this.record.resources.d1DatabaseId;
    if (boundD1 !== undefined && (existing === undefined || existing.id !== boundD1)) {
      return this.failGuard(
        "RESOURCE_FENCE",
        existing === undefined
          ? `bound database ${manifest.databaseName} (${boundD1}) no longer exists; refusing`
          : `database ${manifest.databaseName} now resolves to ${existing.id}, deployment is bound to ${boundD1}; refusing`,
      );
    }

    /* Provisioning: adopt-or-create D1 by actual id, never duplicate. */
    if (this.record.state === "provisioning") {
      if (this.record.resources.d1DatabaseId === undefined) {
        if (existing !== undefined) {
          await this.apply({
            type: "D1_READY",
            accountId,
            d1DatabaseId: existing.id,
            databaseName: existing.name,
          });
          this.log(`deploy ${this.record.deploymentId} adopted existing D1 ${existing.id}`);
        } else {
          const created = await this.step<{ id: string; name: string }>(
            "ensure_d1",
            () =>
              client.createD1Database(
                manifest.databaseName,
                stepIdempotencyKey(this.record, "ensure_d1"),
              ),
            async () => {
              const after = await client.listD1Databases();
              const found = after.find((db) => db.name === manifest.databaseName);
              return found
                ? { kind: "applied" as const, value: found }
                : { kind: "not_applied" as const };
            },
          );
          if (!created.ok) return created.result;
          await this.apply({
            type: "D1_READY",
            accountId,
            d1DatabaseId: created.value.id,
            databaseName: created.value.name,
          });
          // Result persisted above; only now may the crash marker clear.
          await this.endStep();
        }
      } else if (existing !== undefined && existing.id !== this.record.resources.d1DatabaseId) {
        return this.failGuard(
          "RESOURCE_FENCE",
          `database ${manifest.databaseName} now resolves to ${existing.id}, deployment is bound to ${this.record.resources.d1DatabaseId}; refusing`,
        );
      }
      await this.apply({ type: "START_DEPLOYING", accountId });
    }

    /* Deploying: expand migrations, worker upload, health check. */
    const databaseId = this.record.resources.d1DatabaseId as string;
    if (manifest.migrations.length > 0 && !this.skipMigrations) {
      // Read-before-write proof on every run: a previous run may have
      // applied migrations and crashed after the marker moved on to
      // upload; never re-apply blind when the ids already prove applied.
      let already: Set<string>;
      try {
        already = new Set(await client.listAppliedMigrations(databaseId));
      } catch (err) {
        if (!(err instanceof CfApiError)) throw err;
        if (err.isAuthExpired) return this.parkAuthExpired(err);
        return this.failStep("apply_migrations", err, { retryable: true });
      }
      if (manifest.migrations.every((m) => already.has(m.id))) {
        this.skipMigrations = true;
      } else {
        const migrated = await this.step<{ appliedIds: readonly string[] }>(
          "apply_migrations",
          () =>
            client.applyMigrations(
              databaseId,
              manifest.migrations,
              stepIdempotencyKey(this.record, "apply_migrations"),
            ),
          async () => {
            const applied = new Set(await client.listAppliedMigrations(databaseId));
            return manifest.migrations.every((m) => applied.has(m.id))
              ? {
                  kind: "applied" as const,
                  value: { appliedIds: manifest.migrations.map((m) => m.id) },
                }
              : { kind: "not_applied" as const };
          },
        );
        if (!migrated.ok) return migrated.result;
      }
    }

    /* Upload receipt proof: a previous run may have uploaded the exact
       desired deployment and then failed health / crashed before live.
       Prove exact identity by read before any new upload write; an
       incomplete identity HOLDs reconciling instead of guessing. */
    if (
      this.reconciledUploadVersionId === null &&
      this.record.resources.uploadedWorkerVersionId !== undefined
    ) {
      let worker: WorkerDeploymentIdentity | null;
      try {
        worker = await client.getWorker(manifest.workerName);
      } catch (err) {
        if (!(err instanceof CfApiError)) throw err;
        if (err.isAuthExpired) return this.parkAuthExpired(err);
        await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step: "upload_worker" });
        return this.result("reconciling", {
          code: "UNKNOWN_OUTCOME",
          message: "upload receipt exists but identity read failed; not re-uploading blind",
        });
      }
      const verdict = classifyWorkerIdentity(worker, manifest);
      if (verdict === "applied" && worker !== null) {
        this.reconciledUploadVersionId = worker.versionId;
        await this.beginStep("upload_worker");
        await this.persistUploadReceipt(worker.versionId);
      } else if (verdict === "unknown") {
        await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step: "upload_worker" });
        return this.result("reconciling", {
          code: "UNKNOWN_OUTCOME",
          message: "upload receipt exists but live worker identity is incomplete; holding for exact-identity proof",
        });
      }
      // not_applied: complete identity of a different deployment (or no
      // worker) proves the desired upload is not live; upload below.
    }

    const uploaded =
      this.reconciledUploadVersionId !== null
        ? {
            ok: true as const,
            value: {
              versionId: this.reconciledUploadVersionId,
              manifestDigest: manifest.digest,
            },
          }
        : await this.step<{ versionId: string; manifestDigest: string }>(
            "upload_worker",
            () =>
              client.uploadWorker({
                name: manifest.workerName,
                bundleSha256: manifest.bundleSha256,
                ...(manifest.assetsSha256 !== undefined
                  ? { assetsSha256: manifest.assetsSha256 }
                  : {}),
                compatibilityDate: manifest.compatibilityDate,
                bindings: manifest.bindings,
                manifestDigest: manifest.digest,
                idempotencyKey: stepIdempotencyKey(this.record, "upload_worker"),
              }),
            async () => {
              const worker = await client.getWorker(manifest.workerName);
              const verdict = classifyWorkerIdentity(worker, manifest);
              if (verdict === "applied" && worker !== null) {
                return {
                  kind: "applied" as const,
                  value: { versionId: worker.versionId, manifestDigest: manifest.digest },
                };
              }
              return verdict === "unknown"
                ? { kind: "unknown" as const }
                : { kind: "not_applied" as const };
            },
          );
    if (!uploaded.ok) return uploaded.result;
    if (uploaded.value.manifestDigest !== manifest.digest) {
      // Receipt does not prove the pinned deployment was uploaded. HOLD
      // reconciling with the marker retained; resume decides by exact
      // identity read. Never health-check/mark live on a wrong receipt.
      await this.apply({ type: "STEP_UNKNOWN_OUTCOME", step: "upload_worker" });
      return this.result("reconciling", {
        code: "UNKNOWN_OUTCOME",
        message: "upload receipt manifest digest mismatch; holding for exact-identity proof",
      });
    }
    // Persist receipt before health; marker stays until DEPLOYED_LIVE.
    await this.persistUploadReceipt(uploaded.value.versionId);

    const health = await this.step<{ ok: boolean; status: number }>(
      "health_check",
      () => client.healthCheck(manifest.workerName),
      async () => ({ kind: "applied" as const, value: await client.healthCheck(manifest.workerName) }),
      // Read-only: must not overwrite the upload crash marker it verifies.
      { trackPending: false },
    );
    if (!health.ok) return health.result;
    if (!health.value.ok) {
      await this.apply({
        type: "STEP_FAILED",
        code: "HEALTH_CHECK_FAILED",
        message: `worker health check returned status ${health.value.status}`,
        retryable: true,
      });
      return this.result("failed", {
        code: "HEALTH_CHECK_FAILED",
        message: `status ${health.value.status}`,
      });
    }

    await this.apply({
      type: "DEPLOYED_LIVE",
      accountId,
      workerVersionId: uploaded.value.versionId,
    });
    this.log(
      `deploy ${this.record.deploymentId} live worker=${manifest.workerName} version=${uploaded.value.versionId}`,
    );
    return this.result("live");
  }

  async rollback(): Promise<DeployRunResult> {
    if (!verifyDeployManifest(this.manifest) || this.manifest.digest !== this.record.manifestDigest) {
      throw new DeployError("MANIFEST_MISMATCH", "manifest does not match the pinned deployment digest");
    }
    if (this.manifest.appSlug !== this.record.appSlug) {
      throw new DeployError("RESOURCE_FENCE", "manifest app slug differs from deployment record");
    }
    await this.persist(
      acquireLease(
        this.record,
        this.opts.holder,
        this.opts.now(),
        this.opts.leaseTtlMs ?? DEFAULT_LEASE_TTL_MS,
      ),
    );
    let outcome: DeployRunResult;
    try {
      outcome = await this.rollbackLeased();
    } catch (err) {
      await this.releaseQuietly();
      throw err;
    }
    await this.releaseQuietly();
    return { ...outcome, record: this.record };
  }

  private async rollbackLeased(): Promise<DeployRunResult> {
    {
      // Tenant fence is unconditional before any mutating rollback write:
      // the client must prove it is authenticated to the bound account.
      let account: { accountId: string; plan: string };
      try {
        account = await this.client.getAccount();
      } catch (err) {
        if (err instanceof CfApiError && err.isAuthExpired) {
          // AUTH_EXPIRED transition is legal only from active states; from
          // live/failed the record stays put and rollback retries post-reauth.
          if (this.record.state === "rolling_back") return this.parkAuthExpired(err);
          return this.result("auth_expired", { code: "AUTH_EXPIRED", message: err.message });
        }
        throw err;
      }
      fenceAccount(this.record, account.accountId);
      if (account.plan !== "free") {
        throw new DeployError(
          "PAID_PLAN_REFUSED",
          `account plan is "${account.plan}"; edgecap deploys to Cloudflare Free only`,
        );
      }
      if (this.record.state === "auth_expired") {
        await this.apply({ type: "AUTH_RESTORED", accountId: account.accountId });
      }
      const target = this.record.resources.previousWorkerVersionId;
      if (target === undefined) {
        throw new DeployError("NO_ROLLBACK_TARGET", "no previous worker version recorded");
      }
      const resumingRollback = this.record.state === "rolling_back";
      if (!resumingRollback) {
        await this.apply({ type: "START_ROLLBACK" });
      } else {
        // Resume after a crash/unknown rollback: read actual version
        // before any repeat write. Already at target = applied, skip the
        // duplicate rollback write; unreadable = HOLD rolling_back.
        let current: WorkerDeploymentIdentity | null;
        try {
          current = await this.client.getWorker(workerNameFor(this.record.appSlug));
        } catch (err) {
          if (!(err instanceof CfApiError)) throw err;
          if (err.isAuthExpired) return this.parkAuthExpired(err);
          return this.result("reconciling", {
            code: "UNKNOWN_OUTCOME",
            message: "rollback resume identity read failed; not repeating rollback blind",
          });
        }
        if (current !== null && current.versionId === target) {
          await this.apply({ type: "ROLLBACK_DONE", workerVersionId: target });
          this.log(
            `deploy ${this.record.deploymentId} rollback resume: already at version ${target}, no duplicate write`,
          );
          return this.result("rolled_back");
        }
      }
      // Worker-version rollback only. Expand migrations stay in place; the
      // previous worker version reads the expanded schema by design. No
      // database restore/push exists on the client surface.
      let rolled: { versionId: string };
      try {
        rolled = await this.client.rollbackWorker(
          workerNameFor(this.record.appSlug),
          target,
          sha256Hex(`${this.record.idempotencyKey}:rollback:${target}`),
        );
      } catch (err) {
        if (err instanceof CfApiError && err.isAuthExpired) {
          return this.parkAuthExpired(err);
        }
        if (err instanceof CfApiError && err.outcomeUnknown) {
          // Reconcile by reading actual worker version before concluding.
          let worker: WorkerDeploymentIdentity | null;
          try {
            worker = await this.client.getWorker(workerNameFor(this.record.appSlug));
          } catch (readErr) {
            if (!(readErr instanceof CfApiError)) throw readErr;
            if (readErr.isAuthExpired) return this.parkAuthExpired(readErr);
            // Stay rolling_back; resume pre-read decides. Never conclude
            // failed/retryable from an unknown rollback outcome.
            return this.result("reconciling", {
              code: "UNKNOWN_OUTCOME",
              message: "rollback outcome unknown and identity read failed; holding rolling_back",
            });
          }
          if (worker !== null && worker.versionId === target) {
            rolled = { versionId: target };
          } else {
            // Complete read proves target not live: retryable failure is
            // now proof-based, and START_ROLLBACK from failed re-reads
            // only after a fresh tenant-fence check.
            return this.failStep("rollback", err, { retryable: true });
          }
        } else if (err instanceof CfApiError) {
          return this.failStep("rollback", err);
        } else {
          throw err;
        }
      }
      await this.apply({ type: "ROLLBACK_DONE", workerVersionId: rolled.versionId });
      this.log(
        `deploy ${this.record.deploymentId} rolled back to worker version ${rolled.versionId}; database untouched`,
      );
      return this.result("rolled_back");
    }
  }
}

/**
 * Drive a deployment from oauth_connected (or a resumable state) to live.
 * All Cloudflare interaction goes through the injected client; tests inject
 * mocks, production adapters arrive in #16/#17 behind Rizky's gates.
 */
export async function runDeploy(
  record: DeploymentRecord,
  manifest: DeployManifest,
  client: CloudflareDeployClient,
  opts: DeployRunOptions,
): Promise<DeployRunResult> {
  return new Runner(record, manifest, client, opts).run();
}

/** Worker-version-only rollback; never touches the database. */
export async function runRollback(
  record: DeploymentRecord,
  manifest: DeployManifest,
  client: CloudflareDeployClient,
  opts: DeployRunOptions,
): Promise<DeployRunResult> {
  return new Runner(record, manifest, client, opts).rollback();
}
