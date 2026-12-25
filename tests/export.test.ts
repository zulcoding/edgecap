import { describe, expect, it } from "vitest";
import {
  crc32,
  exportAppZip,
  exportDatabaseSql,
  importAppZip,
  importDatabaseSql,
  readZip,
  writeZip,
  type AppExportInput,
} from "../packages/export/src/index.js";

const baseInput = (): AppExportInput => ({
  appName: "toko-uji",
  source: [
    { path: "src/app.ts", data: "export const app = 1;\n" },
    { path: "src/routes.ts", data: "export const routes = [];\n" },
  ],
  manifest: { name: "toko-uji", routes: [{ method: "GET", path: "/products" }] },
  migrations: [
    { path: "migrations/0001_init.sql", data: "CREATE TABLE products (id INTEGER);\n" },
  ],
  assets: [{ path: "assets/logo.txt", data: "logo-bytes" }],
  database: {
    schemaVersion: 1,
    tables: {
      products: [
        { id: 2, name: "Kopi 'Aceh'", price: 15000, password_hash: "SHOULD-NOT-LEAK" },
        { id: 1, name: "Teh", price: 8000, image: new Uint8Array([1, 2, 255]) },
      ],
      categories: [{ id: 1, name: "Minuman" }],
      users: [{ id: 1, email: "admin@local.test", password_hash: "HASHLEAK" }],
      sessions: [{ id: "s1", token_hash: "TOKENLEAK" }],
      login_attempts: [{ id: 1, email: "a@b.c" }],
      bootstrap_tokens: [{ token: "BOOTLEAK" }],
    },
  },
});

/** Minimal hand-crafted zip for malicious-entry tests (bypasses writeZip guards). */
function craftZip(name: string, data: string, extAttrs = 0o100644 << 16): Uint8Array {
  const nameBuf = Buffer.from(name);
  const payload = Buffer.from(data);
  const crc = crc32(new Uint8Array(payload));
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(0x0800, 6);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(payload.length, 18);
  local.writeUInt32LE(payload.length, 22);
  local.writeUInt16LE(nameBuf.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt16LE((3 << 8) | 20, 4);
  central.writeUInt16LE(20, 6);
  central.writeUInt16LE(0x0800, 8);
  central.writeUInt32LE(crc, 16);
  central.writeUInt32LE(payload.length, 20);
  central.writeUInt32LE(payload.length, 24);
  central.writeUInt16LE(nameBuf.length, 28);
  central.writeUInt32LE(extAttrs >>> 0, 38);
  central.writeUInt32LE(0, 42);
  const cdOffset = local.length + nameBuf.length + payload.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(central.length + nameBuf.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  return new Uint8Array(Buffer.concat([local, nameBuf, payload, central, nameBuf, eocd]));
}

describe("exportAppZip determinism + round-trip", () => {
  it("shuffled input produces byte-identical archive", () => {
    const a = exportAppZip(baseInput());
    const shuffled = baseInput();
    const b = exportAppZip({
      ...shuffled,
      source: [...shuffled.source].reverse(),
      manifest: { routes: [{ path: "/products", method: "GET" }], name: "toko-uji" },
      database: {
        schemaVersion: 1,
        tables: {
          ...shuffled.database!.tables,
          products: [...shuffled.database!.tables.products!].reverse(),
        },
      },
    });
    expect(Buffer.from(b).equals(Buffer.from(a))).toBe(true);
  });

  it("round-trips files and database; re-export data.sql is byte-stable", () => {
    const zip = exportAppZip(baseInput());
    const imported = importAppZip(zip, { expectedSchemaVersion: 1 });
    expect(imported.appName).toBe("toko-uji");
    expect(imported.schemaVersion).toBe(1);
    expect(new TextDecoder().decode(imported.files.get("src/app.ts"))).toContain("app = 1");
    expect(imported.database?.products).toHaveLength(2);
    expect(imported.database?.categories).toEqual([{ id: 1, name: "Minuman" }]);
    const dataSql = new TextDecoder().decode(imported.files.get("db/data.sql"));
    const reExported = exportDatabaseSql(1, imported.database!);
    expect(reExported).toBe(dataSql);
  });

  it("README carries plain Hono/Wrangler escape instructions", () => {
    const files = readZip(exportAppZip(baseInput()));
    const readme = new TextDecoder().decode(files.get("README-EXPORT.md"));
    expect(readme).toContain("Hono");
    expect(readme).toContain("wrangler d1 execute");
    expect(readme).toContain("no lock-in");
  });
});

describe("secret exclusion", () => {
  it("never exports users/sessions/hashes/tokens/bootstrap/login attempts", () => {
    const files = readZip(exportAppZip(baseInput()));
    const allText = [...files.values()]
      .map((d) => new TextDecoder().decode(d)).join("\n");
    for (const leak of ["SHOULD-NOT-LEAK", "HASHLEAK", "TOKENLEAK", "BOOTLEAK",
      "admin@local.test", "password_hash", "token_hash"])
      expect(allText).not.toContain(leak);
    const dataSql = new TextDecoder().decode(files.get("db/data.sql"));
    for (const table of ["users", "sessions", "login_attempts", "bootstrap_tokens"])
      expect(dataSql).not.toContain(`INSERT INTO ${table}`);
    const sql = exportDatabaseSql(1, baseInput().database!.tables);
    expect(sql).toContain("INSERT INTO products");
    expect(sql).not.toContain("INSERT INTO users");
    expect(sql).not.toContain("INSERT INTO sessions");
  });

  it("refuses secret-like source paths and private key material", () => {
    expect(() => exportAppZip({
      ...baseInput(),
      source: [{ path: "src/.env", data: "SECRET=1" }],
    })).toThrow(/secret-like|outside/);
    expect(() => exportAppZip({
      ...baseInput(),
      source: [{ path: "src/key.ts", data: "-----BEGIN PRIVATE KEY-----\nabc" }],
    })).toThrow(/credential-bearing/);
    expect(() => exportAppZip({
      ...baseInput(),
      source: [{ path: "../escape.ts", data: "x" }],
    })).toThrow(/traversal|outside/);
  });
});

describe("credential-bearing artifacts refused (Dot R1 P1)", () => {
  // Assembled at runtime so no credential-shaped literal lands in git history
  // (gitleaks scans full history); value is synthetic, never a real secret.
  const dummy = ["dummy", "secret", "123"].join("-");
  it("rejects template-shaped demo credential constants in source", () => {
    expect(() => exportAppZip({
      ...baseInput(),
      source: [{
        path: "src/auth.ts",
        data: 'export const DEMO_ADMIN_PASSWORD = "' + dummy + '";\n' +
          'export const DEMO_ADMIN_EMAIL = "admin@local.test";\n',
      }],
    })).toThrow(/credential-bearing|seed\/demo-only/);
    expect(() => exportAppZip({
      ...baseInput(),
      source: [{ path: "src/seed.ts", data: "export const seed = 1;\n" }],
    })).toThrow(/seed\/demo-only/);
    expect(() => exportAppZip({
      ...baseInput(),
      migrations: [{
        path: "migrations/0002_seed.sql",
        data: "INSERT INTO users (email, password) VALUES ('a@b.c', 'dummy');\n",
      }],
    })).toThrow(/credential-bearing|seed\/demo-only/);
  });

  it("rejects manifest secrets and non-allowlisted top-level keys", () => {
    expect(() => exportAppZip({
      ...baseInput(),
      manifest: { name: "x", bootstrapSecret: dummy },
    })).toThrow(/not allowlisted|sensitive/);
    expect(() => exportAppZip({
      ...baseInput(),
      manifest: { name: "x", routes: [{ path: "/login", token: "dummy" }] },
    })).toThrow(/sensitive manifest key/);
    expect(() => exportAppZip({
      ...baseInput(),
      manifest: { name: "x", anythingElse: true },
    })).toThrow(/not allowlisted/);
  });

  it("site_settings only exports/imports allowlisted public keys", () => {
    const ok = exportDatabaseSql(1, {
      site_settings: [{ key: "site_name", value: "Toko Uji" }],
    });
    expect(ok).toContain("site_name");
    expect(() => exportDatabaseSql(1, {
      site_settings: [{ key: "smtp_password", value: dummy }],
    })).toThrow(/not allowlisted/);
    expect(() => exportDatabaseSql(1, {
      site_settings: [{ key: "api_token", value: "dummy" }],
    })).toThrow(/not allowlisted/);
    expect(() => importDatabaseSql(
      "-- edgecap-schema-version: 1\n" +
      "INSERT INTO site_settings (key, value) VALUES ('smtp_password', 'dummy');"))
      .toThrow(/not allowlisted/);
  });

  it("README marks edgecap dev/dry-run pending the CLI slice", () => {
    const files = readZip(exportAppZip(baseInput()));
    const readme = new TextDecoder().decode(files.get("README-EXPORT.md"));
    expect(readme).toContain("pending CLI slice");
    expect(readme).toContain("issue #19");
    expect(readme).not.toContain("edgecap deploy --dry-run\n```");
  });
});

describe("importDatabaseSql fail-closed", () => {
  const head = "-- edgecap-schema-version: 1\n";
  it("accepts literal inserts incl. escaped quotes and blobs", () => {
    const { tables } = importDatabaseSql(
      head + "INSERT INTO products (id, name, image) VALUES (1, 'Kopi ''Aceh''', X'01ff');\n");
    expect(tables.products?.[0]?.name).toBe("Kopi 'Aceh'");
    expect(tables.products?.[0]?.image).toEqual(new Uint8Array([1, 255]));
  });

  it.each([
    "DROP TABLE products;",
    "DELETE FROM products;",
    "UPDATE products SET price = 0;",
    "REPLACE INTO products (id) VALUES (1);",
    "ATTACH DATABASE 'x.db' AS x;",
    "PRAGMA writable_schema = ON;",
    "CREATE TRIGGER t AFTER INSERT ON products BEGIN SELECT 1; END;",
    "INSERT INTO users (id, email) VALUES (1, 'a@b.c');",
    "INSERT INTO sessions (id) VALUES ('s');",
    "INSERT INTO products (id, password_hash) VALUES (1, 'x');",
    "INSERT INTO products (id) VALUES ((SELECT 1));",
    "INSERT INTO products (id) VALUES (abs(-1));",
    "INSERT INTO products (id) VALUES (1), (2);",
    "INSERT INTO products (id) SELECT 1;",
    "INSERT INTO products (id) VALUES (1); DROP TABLE products;",
  ])("rejects: %s", (stmt) => {
    expect(() => importDatabaseSql(head + stmt)).toThrow();
  });

  it("requires schema-version header and matching expected version", () => {
    expect(() => importDatabaseSql("INSERT INTO products (id) VALUES (1);"))
      .toThrow(/schema-version/);
    expect(() => importDatabaseSql(head, { expectedSchemaVersion: 2 }))
      .toThrow(/schema version/);
  });
});

describe("readZip / importAppZip fail-closed", () => {
  it("rejects zip-slip and absolute paths", () => {
    expect(() => readZip(craftZip("../evil.txt", "x"))).toThrow(/traversal/);
    expect(() => readZip(craftZip("/etc/passwd", "x"))).toThrow(/absolute/);
    expect(() => readZip(craftZip("a\\b.txt", "x"))).toThrow(/backslash/);
  });

  it("rejects symlink entries", () => {
    expect(() => readZip(craftZip("link", "/etc/passwd", 0o120777 << 16)))
      .toThrow(/non-regular/);
  });

  it("rejects duplicate paths on write", () => {
    expect(() => writeZip([
      { path: "a.txt", data: new Uint8Array([1]) },
      { path: "a.txt", data: new Uint8Array([2]) },
    ])).toThrow(/duplicate/);
  });

  it("rejects tampered archive content via manifest hash", () => {
    const zip = Buffer.from(exportAppZip(baseInput()));
    const at = zip.indexOf("export const app");
    zip[at] = zip[at]! ^ 0xff;
    expect(() => importAppZip(new Uint8Array(zip))).toThrow(/CRC|hash|inflate/);
  });

  it("rejects archives without the export manifest", () => {
    const zip = writeZip([{ path: "src/app.ts", data: new TextEncoder().encode("x") }]);
    expect(() => importAppZip(zip)).toThrow(/missing edgecap-export/);
  });
});
