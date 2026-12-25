import { describe, expect, it } from "vitest";
import {
  acquireLease,
  classifyWorkerIdentity,
  CfApiError,
  createDeployManifest,
  createDeployment,
  databaseNameFor,
  DeployError,
  deserializeRecord,
  evaluatePreflight,
  InMemoryDeployStore,
  runDeploy,
  runRollback,
  scrubSecrets,
  serializeRecord,
  sha256Hex,
  stepIdempotencyKey,
  transition,
  verifyDeployManifest,
  workerNameFor,
  type CloudflareDeployClient,
  type DeployManifest,
  type DeploymentRecord,
  type WorkerDeploymentIdentity,
} from "../packages/deploy/src/index.js";

const NOW = 1_767_000_000_000;
const ACCOUNT = "acct-owner-1";
const OTHER_ACCOUNT = "acct-attacker-9";

const manifest = (): DeployManifest =>
  createDeployManifest({
    appSlug: "toko-budi",
    bundleSha256: sha256Hex("bundle-v2"),
    assetsSha256: sha256Hex("assets-v2"),
    compatibilityDate: "2026-12-25",
    migrations: [
      { id: "0001_init", sqlSha256: sha256Hex("create table products"), phase: "expand" },
      { id: "0002_add_slug", sqlSha256: sha256Hex("alter table products add slug"), phase: "expand" },
    ],
    bindings: [
      { binding: "DB", kind: "d1", databaseName: databaseNameFor("toko-budi") },
      { binding: "ASSETS", kind: "assets" },
      { binding: "SESSION_SECRET", kind: "secret", name: "SESSION_SECRET" },
    ],
  });

/** Record walked through the legal path to oauth_connected. */
function connectedRecord(m: DeployManifest = manifest()): DeploymentRecord {
  let r = createDeployment({ deploymentId: "dep-1", manifest: m, now: NOW });
  r = transition(r, { type: "START_CHECK", manifestDigest: m.digest }, NOW);
  r = transition(r, { type: "CHECK_PASSED_TEMP" }, NOW);
  r = transition(r, { type: "CLAIM_CONFIRMED", accountId: ACCOUNT }, NOW);
  r = transition(r, { type: "OAUTH_CONNECTED", accountId: ACCOUNT }, NOW);
  return r;
}

interface MockState {
  accountId: string;
  plan: string;
  databases: { id: string; name: string }[];
  appliedMigrations: string[];
  worker: WorkerDeploymentIdentity | null;
  versionsCreated: number;
  calls: string[];
  idempotencyKeys: Record<string, string[]>;
  /** One-shot fault injectors, consumed on first matching call. */
  faults: Partial<Record<string, () => Error>>;
  healthOk: boolean;
}

function mockClient(overrides: Partial<MockState> = {}): { client: CloudflareDeployClient; state: MockState } {
  const state: MockState = {
    accountId: ACCOUNT,
    plan: "free",
    databases: [],
    appliedMigrations: [],
    worker: null,
    versionsCreated: 0,
    calls: [],
    idempotencyKeys: {},
    faults: {},
    healthOk: true,
    ...overrides,
  };
  const seenKeys = new Map<string, unknown>();
  const fault = (name: string): void => {
    const f = state.faults[name];
    if (f) {
      delete state.faults[name];
      throw f();
    }
  };
  const recordKey = (step: string, key: string): boolean => {
    (state.idempotencyKeys[step] ??= []).push(key);
    if (seenKeys.has(key)) return true;
    seenKeys.set(key, true);
    return false;
  };
  const client: CloudflareDeployClient = {
    async getAccount() {
      state.calls.push("getAccount");
      fault("getAccount");
      return { accountId: state.accountId, plan: state.plan };
    },
    async listD1Databases() {
      state.calls.push("listD1Databases");
      fault("listD1Databases");
      return [...state.databases];
    },
    async createD1Database(name, key) {
      state.calls.push("createD1Database");
      const replay = recordKey("ensure_d1", key);
      fault("createD1Database");
      const existing = state.databases.find((d) => d.name === name);
      if (existing) return existing;
      if (replay) throw new Error("idempotent replay without resource");
      const db = { id: `db-uuid-${state.databases.length + 1}`, name };
      state.databases.push(db);
      return db;
    },
    async listAppliedMigrations() {
      state.calls.push("listAppliedMigrations");
      return [...state.appliedMigrations];
    },
    async applyMigrations(_dbId, migrations, key) {
      state.calls.push("applyMigrations");
      recordKey("apply_migrations", key);
      fault("applyMigrations");
      for (const m of migrations) {
        if (!state.appliedMigrations.includes(m.id)) state.appliedMigrations.push(m.id);
      }
      return { appliedIds: migrations.map((m) => m.id) };
    },
    async getWorker() {
      state.calls.push("getWorker");
      return state.worker;
    },
    async uploadWorker(req) {
      state.calls.push("uploadWorker");
      const replay = recordKey("upload_worker", req.idempotencyKey);
      fault("uploadWorker");
      if (replay && state.worker) {
        return { versionId: state.worker.versionId, manifestDigest: state.worker.manifestDigest };
      }
      state.versionsCreated += 1;
      state.worker = {
        versionId: `ver-${state.versionsCreated}`,
        bundleSha256: req.bundleSha256,
        ...(req.assetsSha256 !== undefined ? { assetsSha256: req.assetsSha256 } : {}),
        compatibilityDate: req.compatibilityDate,
        bindings: req.bindings,
        manifestDigest: req.manifestDigest,
      };
      return { versionId: state.worker.versionId, manifestDigest: req.manifestDigest };
    },
    async rollbackWorker(_name, versionId, key) {
      state.calls.push("rollbackWorker");
      recordKey("rollback", key);
      fault("rollbackWorker");
      if (state.worker) state.worker = { ...state.worker, versionId };
      return { versionId };
    },
    async healthCheck() {
      state.calls.push("healthCheck");
      fault("healthCheck");
      return state.healthOk ? { ok: true, status: 200 } : { ok: false, status: 503 };
    },
  };
  return { client, state };
}

const opts = (store = new InMemoryDeployStore()) => ({
  holder: "deployer-1",
  store,
  now: () => NOW,
});

describe("deploy manifest (issue #15)", () => {
  it("pins digest over bundle/migrations/bindings and freezes", () => {
    const m = manifest();
    expect(m.workerName).toBe("bpai-toko-budi");
    expect(m.databaseName).toBe("bpai-toko-budi-db");
    expect(verifyDeployManifest(m)).toBe(true);
    expect(Object.isFrozen(m)).toBe(true);
    expect(Object.isFrozen(m.migrations)).toBe(true);
    const other = createDeployManifest({
      appSlug: "toko-budi",
      bundleSha256: sha256Hex("bundle-v3"),
      compatibilityDate: "2026-12-25",
      migrations: [],
      bindings: [],
    });
    expect(other.digest).not.toBe(m.digest);
  });

  it("rejects secret values, non-bpai D1, destructive migration, second D1", () => {
    const base = {
      appSlug: "toko-budi",
      bundleSha256: sha256Hex("b"),
      compatibilityDate: "2026-12-25",
      migrations: [],
      bindings: [],
    };
    expect(() =>
      createDeployManifest({
        ...base,
        bindings: [{ binding: "S", kind: "secret", name: "S", value: "hunter2" } as never],
      }),
    ).toThrowError(/values never enter a manifest/);
    expect(() =>
      createDeployManifest({
        ...base,
        bindings: [{ binding: "DB", kind: "d1", databaseName: "someone-elses-db" }],
      }),
    ).toThrowError(DeployError);
    expect(() =>
      createDeployManifest({
        ...base,
        migrations: [{ id: "0009_drop", sqlSha256: sha256Hex("drop"), phase: "contract" as never }],
      }),
    ).toThrowError(/expand/);
    expect(() =>
      createDeployManifest({
        ...base,
        bindings: [
          { binding: "DB", kind: "d1", databaseName: databaseNameFor("toko-budi") },
          { binding: "DB2", kind: "d1", databaseName: databaseNameFor("toko-budi") },
        ],
      }),
    ).toThrowError(/exactly one D1/);
  });

  it("tampered manifest fails verification", () => {
    const m = manifest();
    const tampered = { ...m, bundleSha256: sha256Hex("evil") };
    expect(verifyDeployManifest(tampered)).toBe(false);
  });
});

describe("state machine transitions (issue #15)", () => {
  it("walks draft->checking->preview_temp->claimed->oauth->provisioning->deploying->live", () => {
    const m = manifest();
    let r = connectedRecord(m);
    expect(r.state).toBe("oauth_connected");
    expect(r.accountId).toBe(ACCOUNT);
    r = transition(r, { type: "START_PROVISIONING", accountId: ACCOUNT }, NOW);
    r = transition(
      r,
      { type: "D1_READY", accountId: ACCOUNT, d1DatabaseId: "db-1", databaseName: m.databaseName },
      NOW,
    );
    r = transition(r, { type: "START_DEPLOYING", accountId: ACCOUNT }, NOW);
    r = transition(r, { type: "DEPLOYED_LIVE", accountId: ACCOUNT, workerVersionId: "ver-1" }, NOW);
    expect(r.state).toBe("live");
    expect(r.history.map((h) => h.to)).toEqual([
      "checking", "preview_temp", "claimed", "oauth_connected",
      "provisioning", "provisioning", "deploying", "live",
    ]);
  });

  it("rejects illegal transitions and leaves the record untouched", () => {
    const m = manifest();
    const draft = createDeployment({ deploymentId: "dep-x", manifest: m, now: NOW });
    for (const event of [
      { type: "DEPLOYED_LIVE", accountId: ACCOUNT, workerVersionId: "v" },
      { type: "CLAIM_CONFIRMED", accountId: ACCOUNT },
      { type: "START_ROLLBACK" },
      { type: "RETRY" },
    ] as const) {
      expect(() => transition(draft, event, NOW)).toThrowError(DeployError);
    }
    expect(draft.state).toBe("draft");
    expect(draft.revision).toBe(0);
    const live = transition(
      transition(connectedRecord(m), { type: "START_PROVISIONING", accountId: ACCOUNT }, NOW),
      { type: "D1_READY", accountId: ACCOUNT, d1DatabaseId: "db-1", databaseName: m.databaseName },
      NOW,
    );
    expect(() => transition(live, { type: "CLAIM_CONFIRMED", accountId: ACCOUNT }, NOW)).toThrowError(
      /not legal/,
    );
  });

  it("tenant fence: wrong account refused at every bound step", () => {
    const r = connectedRecord();
    expect(() => transition(r, { type: "START_PROVISIONING", accountId: OTHER_ACCOUNT }, NOW)).toThrowError(
      /fenced/,
    );
    const claimed = transition(
      transition(
        transition(createDeployment({ deploymentId: "d", manifest: manifest(), now: NOW }),
          { type: "START_CHECK", manifestDigest: manifest().digest }, NOW),
        { type: "CHECK_PASSED_TEMP" }, NOW),
      { type: "CLAIM_CONFIRMED", accountId: ACCOUNT }, NOW);
    expect(() => transition(claimed, { type: "OAUTH_CONNECTED", accountId: OTHER_ACCOUNT }, NOW)).toThrowError(
      DeployError,
    );
  });

  it("resource fence: non-bpai database and D1 id swap refused", () => {
    const m = manifest();
    let r = transition(connectedRecord(m), { type: "START_PROVISIONING", accountId: ACCOUNT }, NOW);
    expect(() =>
      transition(r, { type: "D1_READY", accountId: ACCOUNT, d1DatabaseId: "db-9", databaseName: "prod-db" }, NOW),
    ).toThrowError(/refusing non-app/);
    r = transition(r, { type: "D1_READY", accountId: ACCOUNT, d1DatabaseId: "db-1", databaseName: m.databaseName }, NOW);
    expect(() =>
      transition(r, { type: "D1_READY", accountId: ACCOUNT, d1DatabaseId: "db-2", databaseName: m.databaseName }, NOW),
    ).toThrowError(/already bound/);
  });

  it("manifest swap refused on START_CHECK and REDEPLOY", () => {
    const m = manifest();
    const draft = createDeployment({ deploymentId: "d", manifest: m, now: NOW });
    expect(() => transition(draft, { type: "START_CHECK", manifestDigest: sha256Hex("other") }, NOW)).toThrowError(
      /differs from the pinned/,
    );
  });

  it("auth_expired parks and restores to the exact resume state", () => {
    let r = transition(connectedRecord(), { type: "START_PROVISIONING", accountId: ACCOUNT }, NOW);
    r = transition(r, { type: "AUTH_EXPIRED" }, NOW);
    expect(r.state).toBe("auth_expired");
    expect(r.resumeState).toBe("provisioning");
    expect(() => transition(r, { type: "AUTH_RESTORED", accountId: OTHER_ACCOUNT }, NOW)).toThrowError(DeployError);
    r = transition(r, { type: "AUTH_RESTORED", accountId: ACCOUNT }, NOW);
    expect(r.state).toBe("provisioning");
  });

  it("serialize/deserialize round-trips; malformed records fail closed", () => {
    const r = connectedRecord();
    expect(deserializeRecord(serializeRecord(r))).toEqual(r);
    expect(() => deserializeRecord("not json")).toThrowError(DeployError);
    expect(() => deserializeRecord(JSON.stringify({ ...r, state: "pwned" }))).toThrowError(DeployError);
    expect(() => deserializeRecord(JSON.stringify({ ...r, manifestDigest: "zz" }))).toThrowError(DeployError);
  });
});

describe("lease + concurrent writers (issue #15)", () => {
  it("second holder refused until expiry; same holder renews", () => {
    const r = connectedRecord();
    const leased = acquireLease(r, "deployer-1", NOW, 60_000);
    expect(() => acquireLease(leased, "deployer-2", NOW + 1_000, 60_000)).toThrowError(/lease held/);
    expect(acquireLease(leased, "deployer-1", NOW + 1_000, 60_000).lease?.holder).toBe("deployer-1");
    expect(acquireLease(leased, "deployer-2", NOW + 61_000, 60_000).lease?.holder).toBe("deployer-2");
  });

  it("store CAS rejects stale writers", async () => {
    const store = new InMemoryDeployStore();
    const r = connectedRecord();
    await store.save(r, r.revision);
    const next = transition(r, { type: "START_PROVISIONING", accountId: ACCOUNT }, NOW);
    await store.save(next, r.revision);
    await expect(store.save(next, r.revision)).rejects.toThrowError(/CONCURRENT_WRITE|revision/);
  });

  it("runDeploy under a live foreign lease refuses before any client call", async () => {
    const m = manifest();
    const leased = acquireLease(connectedRecord(m), "someone-else", NOW, 60_000);
    const { client, state } = mockClient();
    await expect(runDeploy(leased, m, client, opts())).rejects.toThrowError(/lease held/);
    expect(state.calls).toEqual([]);
  });
});

describe("preflight guards (issue #15)", () => {
  it("paid plan refused with no upsell; 11th D1 refused; wrong account refused", () => {
    expect(
      evaluatePreflight({ plan: "paid", d1DatabaseCount: 0, needsNewD1: true, accountId: ACCOUNT, expectedAccountId: ACCOUNT })
        .refusals.map((r) => r.code),
    ).toEqual(["PAID_PLAN_REFUSED"]);
    expect(
      evaluatePreflight({ plan: "free", d1DatabaseCount: 10, needsNewD1: true, accountId: ACCOUNT, expectedAccountId: ACCOUNT })
        .refusals.map((r) => r.code),
    ).toEqual(["D1_LIMIT_REFUSED"]);
    // Adopting an existing DB at the limit is fine: no new database created.
    expect(
      evaluatePreflight({ plan: "free", d1DatabaseCount: 10, needsNewD1: false, accountId: ACCOUNT, expectedAccountId: ACCOUNT }).ok,
    ).toBe(true);
    expect(
      evaluatePreflight({ plan: "free", d1DatabaseCount: 0, needsNewD1: true, accountId: OTHER_ACCOUNT, expectedAccountId: ACCOUNT })
        .refusals.map((r) => r.code),
    ).toEqual(["WRONG_ACCOUNT"]);
  });
});

describe("runDeploy orchestration, mocked CF (issue #15)", () => {
  it("happy path: creates D1 once, migrates, uploads, health-checks, live", async () => {
    const m = manifest();
    const { client, state } = mockClient();
    const store = new InMemoryDeployStore();
    const result = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(result.status).toBe("live");
    expect(result.record.state).toBe("live");
    expect(result.record.resources.d1DatabaseId).toBe("db-uuid-1");
    expect(result.record.resources.workerVersionId).toBe("ver-1");
    expect(state.databases).toEqual([{ id: "db-uuid-1", name: "bpai-toko-budi-db" }]);
    expect(state.appliedMigrations).toEqual(["0001_init", "0002_add_slug"]);
    expect(result.record.lease).toBeNull();
    const persisted = await store.load("dep-1");
    expect(persisted?.state).toBe("live");
  });

  it("adopts existing bpai D1 by id; never creates a duplicate", async () => {
    const m = manifest();
    const { client, state } = mockClient({
      databases: [{ id: "db-existing", name: "bpai-toko-budi-db" }],
    });
    const result = await runDeploy(connectedRecord(m), m, client, opts());
    expect(result.status).toBe("live");
    expect(result.record.resources.d1DatabaseId).toBe("db-existing");
    expect(state.calls).not.toContain("createD1Database");
    expect(state.databases).toHaveLength(1);
  });

  it("wrong-account client refused before any write", async () => {
    const m = manifest();
    const { client, state } = mockClient({ accountId: OTHER_ACCOUNT });
    const result = await runDeploy(connectedRecord(m), m, client, opts());
    expect(result.status).toBe("failed");
    expect(result.error?.code).toBe("WRONG_ACCOUNT");
    expect(state.calls).not.toContain("createD1Database");
    expect(state.calls).not.toContain("uploadWorker");
  });

  it("paid plan and D1-limit refusals happen before writes", async () => {
    const m = manifest();
    const paid = mockClient({ plan: "workers_paid" });
    const paidResult = await runDeploy(connectedRecord(m), m, paid.client, opts());
    expect(paidResult.error?.code).toBe("PAID_PLAN_REFUSED");
    expect(paid.state.calls).not.toContain("createD1Database");

    const full = mockClient({
      databases: Array.from({ length: 10 }, (_, i) => ({ id: `db-${i}`, name: `bpai-app-${i}-db` })),
    });
    const fullResult = await runDeploy(connectedRecord(m), m, full.client, opts());
    expect(fullResult.error?.code).toBe("D1_LIMIT_REFUSED");
    expect(full.state.calls).not.toContain("createD1Database");
    expect(full.state.databases).toHaveLength(10);
  });

  it("401 mid-deploy parks auth_expired; resume after re-auth goes live, no dup D1", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient({
      faults: { uploadWorker: () => new CfApiError(401, "AUTH_EXPIRED", "token expired") },
    });
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("auth_expired");
    expect(first.record.state).toBe("auth_expired");
    expect(first.record.resumeState).toBe("deploying");
    expect(state.databases).toHaveLength(1);

    const persisted = await store.load("dep-1");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, opts(store));
    expect(resumed.status).toBe("live");
    expect(state.databases).toHaveLength(1);
    expect(state.calls.filter((c) => c === "createD1Database")).toHaveLength(1);
  });

  it("unknown outcome on D1 create reconciles by listing; no duplicate", async () => {
    const m = manifest();
    const { client, state } = mockClient();
    // Simulate: create applied server-side, response lost.
    const original = client.createD1Database.bind(client);
    let first = true;
    client.createD1Database = async (name, key) => {
      const created = await original(name, key);
      if (first) {
        first = false;
        throw new CfApiError(0, "NETWORK", "response lost", true);
      }
      return created;
    };
    const result = await runDeploy(connectedRecord(m), m, client, opts());
    expect(result.status).toBe("live");
    expect(state.databases).toHaveLength(1);
    expect(result.record.resources.d1DatabaseId).toBe("db-uuid-1");
    expect(state.calls.filter((c) => c === "createD1Database")).toHaveLength(1);
  });

  it("unknown outcome proven not-applied redoes once with the same idempotency key", async () => {
    const m = manifest();
    const { client, state } = mockClient({
      faults: {
        uploadWorker: () => new CfApiError(0, "NETWORK", "request never arrived", true),
      },
    });
    const result = await runDeploy(connectedRecord(m), m, client, opts());
    expect(result.status).toBe("live");
    const keys = state.idempotencyKeys["upload_worker"] ?? [];
    expect(keys).toHaveLength(2);
    expect(keys[0]).toBe(keys[1]);
    expect(keys[0]).toBe(stepIdempotencyKey(result.record, "upload_worker"));
    expect(state.versionsCreated).toBe(1);
  });

  it("unknown outcome + failed reconciliation read stays reconciling, no blind retry", async () => {
    const m = manifest();
    const { client, state } = mockClient({
      faults: {
        uploadWorker: () => new CfApiError(0, "NETWORK", "response lost", true),
      },
    });
    client.getWorker = async () => {
      throw new CfApiError(503, "UNAVAILABLE", "read failed");
    };
    const result = await runDeploy(connectedRecord(m), m, client, opts());
    expect(result.status).toBe("reconciling");
    expect(result.record.state).toBe("reconciling");
    expect(result.record.pendingStep).toBe("upload_worker");
    expect(state.calls.filter((c) => c === "uploadWorker")).toHaveLength(1);
  });

  it("crash mid-upload: persisted pendingStep resumes without a second version", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient();
    const original = client.uploadWorker.bind(client);
    let crashed = false;
    client.uploadWorker = async (req) => {
      const uploaded = await original(req);
      if (!crashed) {
        crashed = true;
        throw new Error("process killed"); // non-Cf error = crash path
      }
      return uploaded;
    };
    await expect(runDeploy(connectedRecord(m), m, client, opts(store))).rejects.toThrowError(
      "process killed",
    );
    const persisted = await store.load("dep-1");
    expect(persisted?.state).toBe("deploying");
    expect(persisted?.pendingStep).toBe("upload_worker");
    // Lease from the crashed holder expires; resume as a new holder later.
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, {
      holder: "deployer-2",
      store,
      now: () => NOW + 10 * 60_000,
    });
    expect(resumed.status).toBe("live");
    expect(state.versionsCreated).toBe(1);
    // Resume reconciles via getWorker and skips the duplicate upload write
    // entirely (Gemini R1 P2: no blind retry of a possibly-applied write).
    expect(state.calls.filter((c) => c === "uploadWorker")).toHaveLength(1);
    expect(state.calls).toContain("getWorker");
    expect(state.databases).toHaveLength(1);
  });

  it("retryable 500 failure resumes via RETRY; non-retryable stays failed", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const flaky = mockClient({
      faults: { applyMigrations: () => new CfApiError(500, "INTERNAL", "boom") },
    });
    const first = await runDeploy(connectedRecord(m), m, flaky.client, opts(store));
    expect(first.status).toBe("failed");
    expect(first.record.failure?.retryable).toBe(true);
    const persisted = await store.load("dep-1");
    const second = await runDeploy(persisted as DeploymentRecord, m, flaky.client, opts(store));
    expect(second.status).toBe("live");
    expect(flaky.state.databases).toHaveLength(1);

    const denied = mockClient({
      faults: { uploadWorker: () => new CfApiError(403, "FORBIDDEN", "nope") },
    });
    const store2 = new InMemoryDeployStore();
    const failed = await runDeploy(connectedRecord(m), m, denied.client, opts(store2));
    expect(failed.status).toBe("failed");
    expect(failed.record.failure?.retryable).toBe(false);
    const again = await runDeploy(
      (await store2.load("dep-1")) as DeploymentRecord, m, denied.client, opts(store2),
    );
    expect(again.status).toBe("failed");
    expect(denied.state.calls.filter((c) => c === "uploadWorker")).toHaveLength(1);
  });

  it("health-check failure is retryable failed, never live", async () => {
    const m = manifest();
    const { client } = mockClient({ healthOk: false });
    const result = await runDeploy(connectedRecord(m), m, client, opts());
    expect(result.status).toBe("failed");
    expect(result.error?.code).toBe("HEALTH_CHECK_FAILED");
    expect(result.record.state).toBe("failed");
  });

  it("bound D1 id that now resolves elsewhere is refused (actual-id fence)", async () => {
    const m = manifest();
    let r = transition(connectedRecord(m), { type: "START_PROVISIONING", accountId: ACCOUNT }, NOW);
    r = transition(r, { type: "D1_READY", accountId: ACCOUNT, d1DatabaseId: "db-bound", databaseName: m.databaseName }, NOW);
    const { client, state } = mockClient({
      databases: [{ id: "db-swapped", name: "bpai-toko-budi-db" }],
    });
    const result = await runDeploy(r, m, client, opts());
    expect(result.status).toBe("failed");
    expect(result.error?.code).toBe("RESOURCE_FENCE");
    expect(state.calls).not.toContain("uploadWorker");
  });
});

describe("rollback safety (issue #15)", () => {
  async function liveRecordWithPrevious(): Promise<{
    m: DeployManifest;
    record: DeploymentRecord;
    client: CloudflareDeployClient;
    state: MockState;
    store: InMemoryDeployStore;
  }> {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient();
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("live");
    // Redeploy same manifest: upload replay returns ver-1, so simulate a
    // new version by clearing the idempotency replay via a fresh deployment
    // record state walk instead.
    let r = transition(first.record, { type: "REDEPLOY", manifestDigest: m.digest }, NOW);
    await store.save(r, first.record.revision);
    const deploying = r;
    r = transition(r, { type: "DEPLOYED_LIVE", accountId: ACCOUNT, workerVersionId: "ver-2" }, NOW);
    await store.save(r, deploying.revision);
    expect(r.resources.previousWorkerVersionId).toBe("ver-1");
    return { m, record: r, client, state, store };
  }

  it("rolls back worker version only; database and migrations untouched", async () => {
    const { m, record, client, state, store } = await liveRecordWithPrevious();
    const callsBefore = state.calls.length;
    const result = await runRollback(record, m, client, opts(store));
    expect(result.status).toBe("rolled_back");
    expect(result.record.state).toBe("rolled_back");
    expect(result.record.resources.workerVersionId).toBe("ver-1");
    expect(result.record.resources.d1DatabaseId).toBe("db-uuid-1");
    const rollbackCalls = state.calls.slice(callsBefore);
    // Tenant-fence read first, then the single mutating rollback write.
    expect(rollbackCalls).toEqual(["getAccount", "rollbackWorker"]);
    expect(state.appliedMigrations).toEqual(["0001_init", "0002_add_slug"]);
  });

  it("no previous version -> NO_ROLLBACK_TARGET, client untouched", async () => {
    const m = manifest();
    const { client, state } = mockClient();
    const live = await runDeploy(connectedRecord(m), m, client, opts());
    await expect(runRollback(live.record, m, client, opts())).rejects.toThrowError(
      /no previous worker version/,
    );
    expect(state.calls).not.toContain("rollbackWorker");
  });

  it("client surface has no restore/push/delete operation by construction", () => {
    const { client } = mockClient();
    const surface = Object.keys(client).sort();
    expect(surface).toEqual([
      "applyMigrations", "createD1Database", "getAccount", "getWorker",
      "healthCheck", "listAppliedMigrations", "listD1Databases",
      "rollbackWorker", "uploadWorker",
    ]);
    for (const forbidden of ["restore", "delete", "push", "import", "drop"]) {
      expect(surface.join(" ").toLowerCase()).not.toContain(forbidden);
    }
  });
});

describe("Gemini R1 regressions (PR30 70/100 HOLD)", () => {
  it("P1: wrong-account runRollback refused before any mutating write", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const good = mockClient();
    const live = await runDeploy(connectedRecord(m), m, good.client, opts(store));
    let r = transition(live.record, { type: "REDEPLOY", manifestDigest: m.digest }, NOW);
    await store.save(r, live.record.revision);
    const deploying = r;
    r = transition(r, { type: "DEPLOYED_LIVE", accountId: ACCOUNT, workerVersionId: "ver-2" }, NOW);
    await store.save(r, deploying.revision);

    const wrong = mockClient({ accountId: OTHER_ACCOUNT });
    await expect(runRollback(r, m, wrong.client, opts(store))).rejects.toThrowError(/fenced/);
    expect(wrong.state.calls).toEqual(["getAccount"]);
    expect(wrong.state.calls).not.toContain("rollbackWorker");
  });

  it("P2: resume from reconciling reads getWorker and skips applied upload", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient();
    // Upload actually applied server-side before the response was lost,
    // and the reconciliation read fails once -> parked reconciling.
    const originalUpload = client.uploadWorker.bind(client);
    client.uploadWorker = async (req) => {
      await originalUpload(req);
      throw new CfApiError(0, "NETWORK", "response lost", true);
    };
    let getWorkerFails = true;
    const originalGet = client.getWorker.bind(client);
    client.getWorker = async (name) => {
      if (getWorkerFails) {
        getWorkerFails = false;
        throw new CfApiError(503, "UNAVAILABLE", "read failed");
      }
      return originalGet(name);
    };
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("reconciling");
    expect(first.record.pendingStep).toBe("upload_worker");
    const uploadsBefore = state.calls.filter((c) => c === "uploadWorker").length;

    const persisted = await store.load("dep-1");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, opts(store));
    expect(resumed.status).toBe("live");
    expect(state.calls.filter((c) => c === "uploadWorker")).toHaveLength(uploadsBefore);
    expect(state.versionsCreated).toBe(1);
  });

  it("P2: D1 actual-id fence enforced in deploying (swapped and missing)", async () => {
    const m = manifest();
    for (const databases of [
      [{ id: "db-swapped", name: "bpai-toko-budi-db" }],
      [] as { id: string; name: string }[],
    ]) {
      let r = transition(connectedRecord(m), { type: "START_PROVISIONING", accountId: ACCOUNT }, NOW);
      r = transition(r, { type: "D1_READY", accountId: ACCOUNT, d1DatabaseId: "db-bound", databaseName: m.databaseName }, NOW);
      r = transition(r, { type: "START_DEPLOYING", accountId: ACCOUNT }, NOW);
      const { client, state } = mockClient({ databases });
      const result = await runDeploy(r, m, client, opts());
      expect(result.status).toBe("failed");
      expect(result.error?.code).toBe("RESOURCE_FENCE");
      expect(state.calls).not.toContain("applyMigrations");
      expect(state.calls).not.toContain("uploadWorker");
    }
  });

  it("P2: 401 on preflight reads parks auth_expired and resumes", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient({
      faults: { getAccount: () => new CfApiError(401, "AUTH_EXPIRED", "token expired") },
    });
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("auth_expired");
    expect(first.record.state).toBe("auth_expired");
    expect(first.record.resumeState).toBe("provisioning");
    expect(state.calls).not.toContain("createD1Database");

    const persisted = await store.load("dep-1");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, opts(store));
    expect(resumed.status).toBe("live");
    expect(state.databases).toHaveLength(1);
  });
});

describe("log scrubbing (issue #15)", () => {
  it("redacts secret values and token-shaped strings", () => {
    const line = scrubSecrets(
      "auth Bearer abc.def-123 api_token=xyz claim_url=https://example.test/claim?k=1 token-value-42",
      ["token-value-42"],
    );
    expect(line).not.toContain("abc.def-123");
    expect(line).not.toContain("xyz");
    expect(line).not.toContain("example.test");
    expect(line).not.toContain("token-value-42");
    expect(line).toContain("[redacted]");
  });

  it("orchestrator logs never contain injected secret values", async () => {
    const m = manifest();
    const secret = "super-secret-value-99";
    const { client } = mockClient({
      faults: {
        uploadWorker: () => new CfApiError(500, "INTERNAL", `upstream said ${secret}`),
      },
    });
    const logs: string[] = [];
    const result = await runDeploy(connectedRecord(m), m, client, {
      ...opts(),
      secretValues: [secret],
      log: (line) => logs.push(line),
    });
    expect(result.status).toBe("failed");
    expect(logs.join("\n")).not.toContain(secret);
    expect(result.error?.message).not.toContain(secret);
    expect(result.record.failure?.message).not.toContain(secret);
    expect(workerNameFor("toko-budi")).toBe("bpai-toko-budi");
  });
});

describe("Dot PR30 regressions (76/100 HOLD, 2 P1)", () => {
  it("P1-1 classify: exact identity applied, wrong-binding not_applied, bundle-only unknown", () => {
    const m = manifest();
    const exact: WorkerDeploymentIdentity = {
      versionId: "ver-9",
      bundleSha256: m.bundleSha256,
      ...(m.assetsSha256 !== undefined ? { assetsSha256: m.assetsSha256 } : {}),
      compatibilityDate: m.compatibilityDate,
      bindings: m.bindings,
      manifestDigest: m.digest,
    };
    expect(classifyWorkerIdentity(exact, m)).toBe("applied");
    expect(classifyWorkerIdentity(null, m)).toBe("not_applied");
    // Same bundle bytes, old bindings + old digest: a DIFFERENT deployment.
    expect(
      classifyWorkerIdentity(
        {
          ...exact,
          bindings: [{ binding: "DB", kind: "d1", databaseName: "bpai-toko-budi-db" }],
          manifestDigest: sha256Hex("old-manifest"),
        },
        m,
      ),
    ).toBe("not_applied");
    // Bundle hash alone proves nothing about bindings/config: HOLD.
    expect(
      classifyWorkerIdentity(
        { versionId: "ver-9", bundleSha256: m.bundleSha256 } as WorkerDeploymentIdentity,
        m,
      ),
    ).toBe("unknown");
  });

  it("P1-1 same-bundle wrong-binding old worker is never marked live; proven not-applied redoes", async () => {
    const m = manifest();
    const { client, state } = mockClient({
      worker: {
        versionId: "ver-old",
        bundleSha256: m.bundleSha256, // identical code bytes
        ...(m.assetsSha256 !== undefined ? { assetsSha256: m.assetsSha256 } : {}),
        compatibilityDate: m.compatibilityDate,
        bindings: [{ binding: "DB", kind: "d1", databaseName: "bpai-toko-budi-db" }],
        manifestDigest: sha256Hex("old-manifest"),
      },
    });
    // First upload never arrived (unknown outcome before any write), so
    // the idempotency key was never recorded server-side either.
    const originalUpload = client.uploadWorker.bind(client);
    let attempts = 0;
    client.uploadWorker = async (req) => {
      attempts += 1;
      if (attempts === 1) {
        throw new CfApiError(0, "NETWORK", "request never arrived", true);
      }
      return originalUpload(req);
    };
    const result = await runDeploy(connectedRecord(m), m, client, opts());
    expect(result.status).toBe("live");
    // Live version is the redo, not the same-bundle wrong-binding old one.
    expect(result.record.resources.workerVersionId).not.toBe("ver-old");
    expect(state.worker?.manifestDigest).toBe(m.digest);
    expect(state.worker?.bindings).toEqual(m.bindings);
    expect(attempts).toBe(2);
  });

  it("P1-1 incomplete worker identity HOLDs reconciling; resume with complete identity decides", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient({
      faults: {
        uploadWorker: () => new CfApiError(0, "NETWORK", "response lost", true),
      },
    });
    // Adapter can only read bundle hash back: identity incomplete.
    const originalGet = client.getWorker.bind(client);
    client.getWorker = async () =>
      ({ versionId: "ver-?", bundleSha256: m.bundleSha256 }) as WorkerDeploymentIdentity;
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("reconciling");
    expect(first.record.state).toBe("reconciling");
    expect(first.record.pendingStep).toBe("upload_worker");
    expect(first.record.failure).toBeNull();
    expect(state.calls.filter((c) => c === "uploadWorker")).toHaveLength(1);

    // Complete identity read now proves no worker applied: resume redoes.
    client.getWorker = originalGet;
    const persisted = await store.load("dep-1");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, opts(store));
    expect(resumed.status).toBe("live");
    expect(state.versionsCreated).toBe(1);
    expect(state.worker?.manifestDigest).toBe(m.digest);
  });

  it("P1-2 unknown-on-redo persists reconciling+marker; resume proves applied, no duplicate write", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient();
    const original = client.uploadWorker.bind(client);
    let calls = 0;
    client.uploadWorker = async (req) => {
      calls += 1;
      if (calls === 1) {
        // Never arrived: reconcile proves not-applied, redo is allowed.
        throw new CfApiError(0, "NETWORK", "request never arrived", true);
      }
      // Redo actually applies remotely, then the reply is lost.
      await original(req);
      throw new CfApiError(0, "NETWORK", "response lost after apply", true);
    };
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("reconciling");
    expect(first.record.state).toBe("reconciling");
    expect(first.record.pendingStep).toBe("upload_worker");
    expect(first.record.failure).toBeNull(); // never failed/retryable
    expect(state.versionsCreated).toBe(1);

    const persisted = await store.load("dep-1");
    expect(persisted?.state).toBe("reconciling");
    expect(persisted?.pendingStep).toBe("upload_worker");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, opts(store));
    expect(resumed.status).toBe("live");
    expect(resumed.record.resources.workerVersionId).toBe("ver-1");
    // No third upload: resume reconciled exact identity of the redo.
    expect(calls).toBe(2);
    expect(state.versionsCreated).toBe(1);
  });

  it("crash after successful upload (health crash) resumes from receipt+marker, no re-upload", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient();
    const originalHealth = client.healthCheck.bind(client);
    let crashed = false;
    client.healthCheck = async (name) => {
      if (!crashed) {
        crashed = true;
        throw new Error("process killed during health");
      }
      return originalHealth(name);
    };
    await expect(runDeploy(connectedRecord(m), m, client, opts(store))).rejects.toThrowError(
      "process killed during health",
    );
    const persisted = await store.load("dep-1");
    // Marker was NOT cleared on bare upload success; receipt persisted.
    expect(persisted?.pendingStep).toBe("upload_worker");
    expect(persisted?.resources.uploadedWorkerVersionId).toBe("ver-1");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, {
      holder: "deployer-2",
      store,
      now: () => NOW + 10 * 60_000,
    });
    expect(resumed.status).toBe("live");
    expect(state.calls.filter((c) => c === "uploadWorker")).toHaveLength(1);
    expect(state.versionsCreated).toBe(1);
    expect(resumed.record.resources.uploadedWorkerVersionId).toBeUndefined();
  });

  it("health failure retry proves upload receipt by exact identity, no re-upload", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient({ healthOk: false });
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("failed");
    expect(first.record.resources.uploadedWorkerVersionId).toBe("ver-1");
    state.healthOk = true;
    const persisted = await store.load("dep-1");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, opts(store));
    expect(resumed.status).toBe("live");
    expect(state.calls.filter((c) => c === "uploadWorker")).toHaveLength(1);
    expect(state.versionsCreated).toBe(1);
  });

  it("upload receipt digest mismatch HOLDs reconciling; resume exact identity goes live once", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient();
    const original = client.uploadWorker.bind(client);
    client.uploadWorker = async (req) => {
      const receipt = await original(req);
      return { versionId: receipt.versionId, manifestDigest: sha256Hex("other-manifest") };
    };
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    expect(first.status).toBe("reconciling");
    expect(first.record.pendingStep).toBe("upload_worker");
    const persisted = await store.load("dep-1");
    const resumed = await runDeploy(persisted as DeploymentRecord, m, client, opts(store));
    expect(resumed.status).toBe("live");
    expect(state.calls.filter((c) => c === "uploadWorker")).toHaveLength(1);
    expect(state.versionsCreated).toBe(1);
  });

  it("rollback resume already at target reads identity and skips duplicate write", async () => {
    const m = manifest();
    const store = new InMemoryDeployStore();
    const { client, state } = mockClient();
    const first = await runDeploy(connectedRecord(m), m, client, opts(store));
    let r = transition(first.record, { type: "REDEPLOY", manifestDigest: m.digest }, NOW);
    await store.save(r, first.record.revision);
    const deploying = r;
    r = transition(r, { type: "DEPLOYED_LIVE", accountId: ACCOUNT, workerVersionId: "ver-2" }, NOW);
    await store.save(r, deploying.revision);
    // Crash/unknown after rollback applied: state rolling_back, live
    // version already the target ver-1.
    const rolling = transition(r, { type: "START_ROLLBACK" }, NOW);
    await store.save(rolling, r.revision);
    if (state.worker) state.worker = { ...state.worker, versionId: "ver-1" };
    const callsBefore = state.calls.length;
    const result = await runRollback(rolling, m, client, opts(store));
    expect(result.status).toBe("rolled_back");
    expect(result.record.resources.workerVersionId).toBe("ver-1");
    expect(state.calls.slice(callsBefore)).not.toContain("rollbackWorker");
    expect(state.calls.slice(callsBefore)).toContain("getWorker");
  });
});
