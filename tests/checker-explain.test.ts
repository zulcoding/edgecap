import { describe, expect, it } from "vitest";
import {
  checkExplainPlans,
  formatDiagnostic,
  MAX_LIST_LIMIT,
  RULES,
  type ExplainCheckInput,
  type ExplainQueryInput,
} from "../packages/checker/src/index.js";

const codes = (input: ExplainCheckInput): string[] =>
  checkExplainPlans(input).diagnostics.map((d) => `${d.code}:${d.severity}`);

/** Positive fixture: indexed owner-scoped list, bounded LIMIT, sane meta. */
const indexedList: ExplainQueryInput = {
  name: "listProducts",
  statement: "select",
  limit: 50,
  filterColumns: ["owner_id"],
  orderByColumns: ["created_at", "id"],
  plan: [{ detail: "SEARCH products USING INDEX idx_products_owner (owner_id=?)" }],
  meta: { rowsRead: 50, rowsWritten: 0 },
};

describe("checker EXPLAIN gate EC104/EC105 (issue #5)", () => {
  it("accepts an indexed, LIMIT-bounded list with zero diagnostics", () => {
    const result = checkExplainPlans({ queries: [indexedList] });
    expect(result.ok).toBe(true);
    expect(result.diagnostics).toEqual([]);
    expect(RULES.find((r) => r.code === "EC104")?.severity).toBe("error");
    expect(RULES.find((r) => r.code === "EC105")?.severity).toBe("error");
  });

  it("EC104: unindexed list SCAN is an error with a concrete suggested index", () => {
    const result = checkExplainPlans({
      queries: [{ ...indexedList, plan: [{ detail: "SCAN products" }] }],
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC104"]);
    expect(result.diagnostics[0]?.path).toBe("listProducts");
    expect(result.diagnostics[0]?.fix).toContain(
      "CREATE INDEX idx_products_owner_id_created_at_id ON products(owner_id, created_at, id)",
    );
    expect(formatDiagnostic(result.diagnostics[0]!)).toContain("EC104 error listProducts");
  });

  it("EC104: SCAN on a declared tiny bounded table is a warning, not an error", () => {
    const tiny: ExplainQueryInput = {
      name: "listCategories",
      statement: "select",
      limit: 50,
      boundedTables: [{ table: "categories", maxRows: 24 }],
      plan: [{ detail: "SCAN categories" }],
    };
    const result = checkExplainPlans({ queries: [tiny] });
    expect(result.ok).toBe(true);
    expect(codes({ queries: [tiny] })).toEqual(["EC104:warning"]);
    // Bound above the tiny threshold, malformed bound, or bound for a
    // different table does not excuse the scan.
    for (const boundedTables of [
      [{ table: "categories", maxRows: 101 }],
      [{ table: "categories", maxRows: -1 }],
      [{ table: "categories", maxRows: 2.5 }],
      [{ table: "products", maxRows: 10 }],
    ]) {
      expect(codes({ queries: [{ ...tiny, boundedTables }] })).toEqual(["EC104:error"]);
    }
  });

  it("EC104: covering-index scan, AUTOMATIC index, temp B-tree, unknown step warn", () => {
    const base = { name: "q", statement: "select", limit: 10 } satisfies ExplainQueryInput;
    for (const detail of [
      "SCAN products USING COVERING INDEX idx_products_name",
      "SEARCH products USING AUTOMATIC COVERING INDEX (owner_id=?)",
      "USE TEMP B-TREE FOR ORDER BY",
      "SCAN SUBQUERY 1",
      "CORRELATED SCALAR SUBQUERY 1",
      "SEARCH products",
    ]) {
      const result = checkExplainPlans({ queries: [{ ...base, plan: [{ detail }] }] });
      expect(result.ok, detail).toBe(true);
      expect(result.diagnostics.map((d) => `${d.code}:${d.severity}`), detail).toEqual([
        "EC104:warning",
      ]);
    }
    // Recognized indexed forms and constant rows are clean.
    for (const detail of [
      "SEARCH products USING INTEGER PRIMARY KEY (rowid=?)",
      "SEARCH products USING COVERING INDEX idx_p (owner_id=?)",
      "SCAN CONSTANT ROW",
      "MULTI-INDEX OR",
    ]) {
      expect(codes({ queries: [{ ...base, plan: [{ detail }] }] }), detail).toEqual([]);
    }
  });

  it("EC104: missing/empty/malformed plan fails closed as UNVERIFIED", () => {
    const base = { name: "q", statement: "select", limit: 10 } satisfies ExplainQueryInput;
    expect(codes({ queries: [base] })).toEqual(["EC104:error"]);
    expect(codes({ queries: [{ ...base, plan: [] }] })).toEqual(["EC104:error"]);
    expect(
      codes({ queries: [{ ...base, plan: [{ detail: "" }] }] }),
    ).toEqual(["EC104:error"]);
    expect(
      checkExplainPlans({ queries: [base] }).diagnostics[0]?.message,
    ).toContain("UNVERIFIED");
    expect(codes(null as unknown as ExplainCheckInput)).toEqual(["EC104:error"]);
    expect(checkExplainPlans({ queries: [] }).ok).toBe(true);
  });

  it("EC104: unsafe identifiers never enter the suggested CREATE INDEX", () => {
    const result = checkExplainPlans({
      queries: [
        {
          name: "q",
          statement: "select",
          limit: 10,
          filterColumns: ["owner_id); DROP TABLE products; --"],
          plan: [{ detail: "SCAN products" }],
        },
      ],
    });
    expect(result.diagnostics[0]?.code).toBe("EC104");
    expect(result.diagnostics[0]?.fix).not.toContain("DROP TABLE");
    expect(result.diagnostics[0]?.fix).not.toContain("CREATE INDEX idx_");
  });

  it("EC105: SELECT requires integer LIMIT 1..50", () => {
    const plan = [{ detail: "SEARCH products USING INDEX idx_p (owner_id=?)" }];
    for (const limit of [undefined, null, 0, MAX_LIST_LIMIT + 1, 2.5, Number.NaN]) {
      const q: ExplainQueryInput = { name: "q", statement: "select", plan };
      if (limit !== undefined) q.limit = limit;
      expect(codes({ queries: [q] }), String(limit)).toEqual(["EC105:error"]);
    }
    for (const limit of [1, MAX_LIST_LIMIT]) {
      expect(codes({ queries: [{ name: "q", statement: "SELECT", limit, plan }] })).toEqual([]);
    }
  });

  it("EC105: UPDATE/DELETE require a proven owner predicate; indexed owner write is green", () => {
    const plan = [{ detail: "SEARCH products USING INDEX idx_p (id=? AND owner_id=?)" }];
    for (const statement of ["update", "delete"]) {
      expect(
        codes({ queries: [{ name: "w", statement, ownerPredicate: true, plan }] }),
      ).toEqual([]);
      for (const ownerPredicate of [false, undefined]) {
        const q: ExplainQueryInput = { name: "w", statement, plan };
        if (ownerPredicate !== undefined) q.ownerPredicate = ownerPredicate;
        expect(codes({ queries: [q] }), `${statement}/${ownerPredicate}`).toEqual([
          "EC105:error",
        ]);
      }
    }
    // Unscoped delete over a scan reports both the scan and the bound.
    expect(
      codes({
        queries: [{ name: "w", statement: "delete", plan: [{ detail: "SCAN products" }] }],
      }),
    ).toEqual(["EC104:error", "EC105:error"]);
  });

  it("EC105: unsupported statement fails closed instead of presumed bounded", () => {
    expect(
      codes({
        queries: [
          {
            name: "ins",
            statement: "insert",
            plan: [{ detail: "SEARCH products USING INTEGER PRIMARY KEY (rowid=?)" }],
          },
        ],
      }),
    ).toEqual(["EC105:error"]);
  });

  it("EC105: leading-wildcard LIKE is an error, prefix LIKE is clean", () => {
    const base: ExplainQueryInput = {
      name: "search",
      statement: "select",
      limit: 20,
      plan: [{ detail: "SEARCH products USING INDEX idx_p_name (name>? AND name<?)" }],
    };
    expect(codes({ queries: [{ ...base, likePatterns: ["%kopi%"] }] })).toEqual([
      "EC105:error",
    ]);
    expect(codes({ queries: [{ ...base, likePatterns: ["_opi%"] }] })).toEqual([
      "EC105:error",
    ]);
    expect(codes({ queries: [{ ...base, likePatterns: ["kopi%"] }] })).toEqual([]);
  });

  it("EC105: actual meta rowsRead over budget errors even when the plan is indexed", () => {
    expect(
      codes({ queries: [{ ...indexedList, meta: { rowsRead: 1001 } }] }),
    ).toEqual(["EC105:error"]);
    expect(codes({ queries: [{ ...indexedList, meta: { rowsRead: 1000 } }] })).toEqual([]);
    // Explicit measured budget override, and malformed budget/meta fail closed.
    expect(
      codes({ queries: [{ ...indexedList, meta: { rowsRead: 5000 } }], maxRowsRead: 5000 }),
    ).toEqual([]);
    expect(codes({ queries: [indexedList], maxRowsRead: 0 })).toEqual(["EC105:error"]);
    expect(
      codes({ queries: [{ ...indexedList, meta: { rowsRead: -1 } }] }),
    ).toEqual(["EC105:error"]);
    expect(
      codes({ queries: [{ ...indexedList, meta: { rowsWritten: 1.5 } }] }),
    ).toEqual(["EC105:error"]);
  });

  it("EC105: supplied malformed meta fails closed; truly omitted meta is allowed (raw JSON)", () => {
    // Raw caller JSON, not typed fixtures: Dot R1 P2 — meta: [] / string /
    // number / null used to be reclassified as absent and pass ok.
    const raw = (metaJson: string): ExplainCheckInput =>
      JSON.parse(
        `{"queries":[{"name":"q","statement":"select","limit":20,` +
          `"plan":[{"detail":"SEARCH products USING INDEX idx_p (owner_id=?)"}]` +
          (metaJson === "" ? "" : `,"meta":${metaJson}`) +
          `}]}`,
      ) as ExplainCheckInput;
    for (const metaJson of ["[]", '"rows"', "42", "null", "true", '{"rowsRead":"50"}']) {
      const result = checkExplainPlans(raw(metaJson));
      expect(result.ok, metaJson).toBe(false);
      expect(result.diagnostics.map((d) => `${d.code}:${d.severity}`), metaJson).toEqual([
        "EC105:error",
      ]);
      expect(result.diagnostics[0]?.message, metaJson).toContain("meta");
    }
    // Omitted meta (no local run yet) and an empty record stay clean.
    expect(codes(raw(""))).toEqual([]);
    expect(codes(raw("{}"))).toEqual([]);
    expect(codes(raw('{"rowsRead":20,"rowsWritten":0}'))).toEqual([]);
  });

  it("EC104: non-array column evidence returns a diagnostic instead of throwing (raw JSON)", () => {
    // Dot R1 P2 sibling seam: suggestedIndexFix spread optional column
    // arrays unchecked, so non-iterable raw JSON crashed the checker and
    // a string iterated per character into nonsense index columns.
    const raw = (extraJson: string): ExplainCheckInput =>
      JSON.parse(
        `{"queries":[{"name":"q","statement":"select","limit":20,` +
          `"plan":[{"detail":"SCAN products"}],${extraJson}}]}`,
      ) as ExplainCheckInput;
    for (const extraJson of [
      '"filterColumns":42',
      '"filterColumns":{}',
      '"filterColumns":"owner_id"',
      '"filterColumns":true',
      '"filterColumns":null',
      '"filterColumns":["owner_id"],"orderByColumns":42',
      '"orderByColumns":"created_at"',
    ]) {
      let result: ReturnType<typeof checkExplainPlans> | undefined;
      expect(() => {
        result = checkExplainPlans(raw(extraJson));
      }, extraJson).not.toThrow();
      expect(result?.ok, extraJson).toBe(false);
      expect(
        result?.diagnostics.map((d) => `${d.code}:${d.severity}`),
        extraJson,
      ).toEqual(["EC104:error"]);
      // No concrete index is guessed from malformed column evidence.
      expect(result?.diagnostics[0]?.fix, extraJson).not.toContain("CREATE INDEX idx_");
      expect(result?.diagnostics[0]?.fix, extraJson).toContain("malformed");
    }
  });

  it("EC105: malformed likePatterns fails closed instead of hiding a wildcard (raw JSON)", () => {
    const raw = (likeJson: string): ExplainCheckInput =>
      JSON.parse(
        `{"queries":[{"name":"q","statement":"select","limit":20,` +
          `"plan":[{"detail":"SEARCH products USING INDEX idx_p (owner_id=?)"}],` +
          `"likePatterns":${likeJson}}]}`,
      ) as ExplainCheckInput;
    for (const likeJson of ['"%kopi%"', "42", "null", "[42]", '["kopi%",null]']) {
      expect(codes(raw(likeJson)), likeJson).toEqual(["EC105:error"]);
    }
    expect(codes(raw('["kopi%"]'))).toEqual([]);
    expect(codes(raw("[]"))).toEqual([]);
  });

  it("deterministic order across queries; warnings do not fail the gate", () => {
    const result = checkExplainPlans({
      queries: [
        {
          name: "a",
          statement: "select",
          limit: 10,
          boundedTables: [{ table: "categories", maxRows: 5 }],
          plan: [{ detail: "SCAN categories" }],
        },
        { name: "b", statement: "delete", plan: [{ detail: "SCAN products" }] },
        indexedList,
      ],
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => `${d.path}:${d.code}:${d.severity}`)).toEqual([
      "a:EC104:warning",
      "b:EC104:error",
      "b:EC105:error",
    ]);
  });
});
