/**
 * e2e GAP-5 closure: template-umkm itself is now a static named-export
 * app (`umkmApp`) the extractor/emitter consume directly — no mirror
 * fixture needed for the template routes. Local only: no live
 * Cloudflare, deploy, publish, or OAuth anywhere in this path.
 *
 * Checker dependency, stated honestly: on current main, checker safe
 * mode still requires inline handlers (EC110 per named route); PR #37
 * (feat/checker-named-handler-form, open at writing) teaches it named
 * exported handlers with supplied bodies. The checker assertion below
 * is therefore conditional: every error must be EC110 of the
 * handler-form / capability-delegation family, plus exactly one
 * EC111 for the media route budget (353624 wire streaming cap for the
 * bounded file schema; checker EC111 has no file-route exemption
 * yet, its own fix text allows uploads <=512KiB via file schema).
 * No EC101 cache, EC103 SQL, EC106 N+1, or EC109 KV errors. When #37
 * merges, the named-handler EC110s disappear; the remaining EC110s
 * are `ctx.repo.*` / adapter-factory member delegation, which needs
 * a checker capability allowlist for the repository ctx — tracked
 * as the follow-up, not hidden here.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkSourceFiles } from "../packages/checker/src/index.js";
import { emitWorker, extractManifest } from "../packages/compiler/src/index.js";
import {
  createUmkmApp,
  listProducts,
  normalizeName,
  prefixRange,
  umkmApp,
  type UmkmDbCapability,
  type UmkmRepository,
  type UmkmSqlQuery,
} from "../packages/template-umkm/src/index.js";

const templateSrc = join(process.cwd(), "packages/template-umkm/src");

/** Template imports the contract by relative path for repo typecheck;
 *  checker/extractor key on the published specifier. Normalize like a
 *  bundler alias would (same as the e2e harness). */
function suppliedSources(): Record<string, string> {
  const files: Record<string, string> = {};
  for (const name of ["app.ts", "handlers.ts", "repository.ts", "media.ts"]) {
    files[`src/${name}`] = readFileSync(join(templateSrc, name), "utf8").replaceAll(
      "../../contract/src/index.js",
      "@edgecap/contract",
    );
  }
  return files;
}

const EXPECTED_ROUTES = [
  "DELETE /api/admin/products/:id",
  "GET /api/products",
  "GET /api/products/:slug",
  "POST /api/admin/media",
  "POST /api/inquiries",
  "PUT /api/admin/products/:id",
];

describe("template static app (GAP-5)", () => {
  it("extractor builds the manifest from template source: 6 named-handler routes", () => {
    const extracted = extractManifest({ entry: "src/app.ts", files: suppliedSources() });
    expect(extracted.diagnostics).toEqual([]);
    expect(extracted.ok).toBe(true);
    const manifest = extracted.manifest!;
    expect(manifest.routes.map((r) => `${r.method} ${r.path}`).sort()).toEqual(EXPECTED_ROUTES);
    expect(manifest.routes.every((r) => r.handler.file === "src/handlers.ts")).toBe(true);
    expect(manifest.routes.map((r) => r.handler.name).sort()).toEqual([
      "createInquiry",
      "deleteProduct",
      "getProduct",
      "listProducts",
      "updateProduct",
      "uploadMedia",
    ]);
    // Static descriptor and manifest agree route-for-route.
    expect(umkmApp.routes.map((r) => `${r.method} ${r.path}`).sort()).toEqual(EXPECTED_ROUTES);
  });

  it("emitter bundle is deterministic and imports the named handlers", () => {
    const extracted = extractManifest({ entry: "src/app.ts", files: suppliedSources() });
    const first = emitWorker(extracted.manifest!);
    const second = emitWorker(extracted.manifest!);
    expect(first.routeCount).toBe(6);
    expect(second.code).toBe(first.code);
    expect(second.sha256).toBe(first.sha256);
    expect(first.code).toContain('from "../src/handlers.js"');
    for (const name of ["listProducts", "getProduct", "createInquiry", "updateProduct", "deleteProduct", "uploadMedia"]) {
      expect(first.code).toContain(name);
    }
  });

  it("checker safe mode: no errors beyond the EC110 handler-form family (PR #37 dependency)", () => {
    const files = Object.entries(suppliedSources()).map(([path, source]) => ({ path, source }));
    const checked = checkSourceFiles({ files });
    const errors = checked.diagnostics.filter((d) => d.severity === "error");
    // PR #37 merged: named handlers accepted; remaining pinned tuples
    // are ctx.repo/adapter member-delegation EC110s in handlers.ts
    // + 1 EC111 media wire budget. Any new, moved, or
    // extra diagnostic fails here instead of hiding in a generic
    // pattern; replace with zero once #37 + repository-capability
    // checker + EC111 file-route exemption land.
    expect(errors.map((d) => [d.code, d.path, d.line])).toEqual([
      ["EC111", "src/app.ts:135:54", 135],
      ["EC110", "src/handlers.ts:149:16", 149],
      ["EC110", "src/handlers.ts:155:15", 155],
      ["EC110", "src/handlers.ts:161:15", 161],
      ["EC110", "src/handlers.ts:171:16", 171],
      ["EC110", "src/handlers.ts:173:21", 173],
      ["EC110", "src/handlers.ts:179:16", 179],
      ["EC110", "src/handlers.ts:196:9", 196],
      ["EC110", "src/handlers.ts:197:9", 197],
      ["EC110", "src/handlers.ts:201:16", 201],
      ["EC110", "src/handlers.ts:207:16", 207],
      ["EC110", "src/handlers.ts:213:25", 213],
      ["EC110", "src/handlers.ts:232:16", 232],
      ["EC110", "src/handlers.ts:234:25", 234],
      ["EC110", "src/handlers.ts:240:16", 240],
      ["EC110", "src/handlers.ts:244:22", 244],
      ["EC110", "src/handlers.ts:253:25", 253],
      ["EC110", "src/handlers.ts:254:9", 254],
      ["EC110", "src/handlers.ts:255:19", 255],
      ["EC110", "src/handlers.ts:260:16", 260],
    ]);
    expect(errors.find((d) => d.code === "EC111")!.message).toContain(
      "budget.maxBytes=353624",
    );
    expect(checked.diagnostics.filter((d) => d.severity === "warning")).toEqual([]);
  });

  it("createUmkmApp wrapper injects repo/deps into the same named handlers", async () => {
    const inserted: unknown[] = [];
    const repo = {
      insertInquiry: async (input: unknown) => {
        inserted.push(input);
      },
    } as unknown as UmkmRepository;
    const app = createUmkmApp(repo, { now: () => 42, newId: () => "inq-1" });
    expect(app.routes.map((r) => `${r.method} ${r.path}`).sort()).toEqual(EXPECTED_ROUTES);
    const inquiry = app.routes.find((r) => r.method === "POST" && r.path === "/api/inquiries")!
      .handler as (ctx: unknown) => Promise<unknown>;
    await expect(
      inquiry({
        user: null,
        input: { params: {}, query: {}, body: { name: " Budi ", contact: " 0812 ", message: " halo " } },
      }),
    ).resolves.toEqual({ ok: true });
    expect(inserted).toEqual([
      { id: "inq-1", name: "Budi", contact: "0812", message: "halo", createdAt: 42 },
    ]);
  });

  it("named handler resolves repository from ctx.db capability (generated Worker path)", async () => {
    const queries: UmkmSqlQuery[] = [];
    const db: UmkmDbCapability = {
      query: async <T>(q: UmkmSqlQuery): Promise<T[]> => {
        queries.push(q);
        return [
          {
            id: "p1",
            slug: "kopi",
            name: "Kopi",
            description: "",
            price_minor: 1000,
            stock: 3,
            category_id: null,
            media_id: null,
            created_at: 7,
          },
        ] as T[];
      },
      first: async () => null,
      run: async () => ({ changes: 1 }),
    };
    const result = await listProducts({
      user: null,
      input: { params: {}, query: { q: "Köpi", limit: 999 }, body: undefined },
      db,
    });
    expect(result).toEqual({
      items: [
        {
          id: "p1",
          slug: "kopi",
          name: "Kopi",
          description: "",
          priceMinor: 1000,
          stock: 3,
          createdAt: 7,
        },
      ],
    });
    // Bound params only: search range + clamped limit ride in params,
    // never interpolated into query text. Local prefix/clamp copies
    // stay behavior-identical to search.ts/queries.ts semantics.
    expect(queries).toHaveLength(1);
    expect(queries[0]!.query).not.toContain("kopi");
    const range = prefixRange("Köpi")!;
    expect(normalizeName("Köpi")).toBe(range[0]);
    expect(queries[0]!.params).toEqual([range[0], range[1], null, null, 50]);
  });

  it("media wire budget covers base64 envelope; decoded limit stays 262144 (Dot R1 P2)", () => {
    const media = umkmApp.routes.find(
      (r) => r.method === "POST" && r.path === "/api/admin/media",
    )!;
    // Generated Worker streams JSON {file:{name,type,data:base64}} and
    // enforces budget.maxBytes before the validator decodes: a valid
    // max-size image must fit the wire, not just the decoded schema.
    const decodedMax = 262144;
    const base64Ceiling = 4 * Math.ceil(decodedMax / 3);
    expect(media.budget.maxBytes).toBe(base64Ceiling + 4096);
    const envelope = JSON.stringify({
      file: {
        name: "x".repeat(255),
        type: "image/jpeg",
        data: "A".repeat(base64Ceiling),
      },
    });
    expect(envelope.length).toBeLessThanOrEqual(media.budget.maxBytes);
    // 200KiB valid image example from Dot R1: 273068 base64 chars.
    expect(4 * Math.ceil((200 * 1024) / 3)).toBe(273068);
    expect(273068).toBeLessThan(media.budget.maxBytes);
    const extracted = extractManifest({ entry: "src/app.ts", files: suppliedSources() });
    const manifestMedia = extracted.manifest!.routes.find(
      (r) => r.method === "POST" && r.path === "/api/admin/media",
    )!;
    expect(manifestMedia.budget.maxBytes).toBe(353624);
    expect(manifestMedia.input.body?.shape?.file?.max).toBe(decodedMax);
  });

  it("handler fails closed 503 when neither repo nor db capability is present", async () => {
    await expect(
      listProducts({ user: null, input: { params: {}, query: {}, body: undefined } }),
    ).resolves.toMatchObject({ status: 503, body: { code: "repository_unavailable" } });
  });
});
