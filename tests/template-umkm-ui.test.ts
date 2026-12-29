import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  APP_CSS,
  APP_JS,
  createUmkmApp,
  encodeCursor,
  estimateTokens,
  formatIdr,
  generateLlmsMd,
  MESSAGES,
  PAGE_ROUTES,
  pageSlice,
  parseCursor,
  renderAdminProduct,
  renderCatalog,
  renderNotFound,
  renderProduct,
  resolveLocale,
  STATIC_ASSETS,
  translate,
  UMKM_API_ROUTES,
  type ProductRow,
  type UmkmRepository,
} from "../packages/template-umkm/src/index.js";

const XSS = `<script>alert("x")</script><img src=x onerror='pwn'>&"'`;

function product(over: Partial<ProductRow> = {}): ProductRow {
  return {
    id: "p1",
    slug: "kopi-arabika",
    name: "Kopi Arabika",
    description: "Biji kopi pilihan",
    priceMinor: 150_000_00,
    stock: 7,
    categoryId: "c1",
    mediaId: "m1",
    createdAt: 1_700_000_000_000,
    ...over,
  };
}

describe("escaping / XSS", () => {
  it("escapes product name/description/shop/category everywhere", () => {
    const html = renderCatalog({
      locale: "id",
      shopName: XSS,
      products: [product({ name: XSS, description: XSS, slug: 'a"b<c>' })],
      categories: [{ id: 'c"><svg', name: XSS }],
      query: XSS,
    });
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("onerror='pwn'>");
    expect(html).not.toContain("<svg");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&quot;");
    // slug is URL-encoded, never raw in href
    expect(html).toContain("/products/a%22b%3Cc%3E");
  });

  it("escapes admin values and product page", () => {
    const admin = renderAdminProduct({
      locale: "en",
      shopName: "Shop",
      product: { ...product({ name: XSS, description: XSS }), status: "draft" },
    });
    expect(admin).not.toContain("<script>alert");
    expect(admin).toContain("&lt;script&gt;");
    const page = renderProduct({ locale: "id", shopName: XSS, product: product({ name: XSS }) });
    expect(page).not.toContain("<script>alert");
  });

  it("has no inline script/style/handlers and no external URLs", () => {
    for (const html of [
      renderCatalog({ locale: "id", shopName: "S", products: [product()] }),
      renderProduct({ locale: "en", shopName: "S", product: product() }),
      renderAdminProduct({
        locale: "id",
        shopName: "S",
        product: { ...product(), status: "published" },
      }),
      renderNotFound({ locale: "id", shopName: "S" }),
    ]) {
      expect(html).not.toMatch(/<script(?![^>]*src="\/assets\/app\.js")/);
      expect(html).not.toContain("<style");
      expect(html).not.toMatch(/\son\w+=/);
      expect(html).not.toMatch(/https?:\/\//);
      expect(html).not.toContain("style=");
    }
    expect(APP_JS).not.toContain("innerHTML");
    expect(APP_JS).not.toMatch(/https?:\/\//);
    expect(APP_CSS).not.toMatch(/https?:\/\/|@import|url\(/);
  });
});

describe("i18n", () => {
  it("defaults to Indonesian, resolves en variants, falls back safely", () => {
    expect(resolveLocale(undefined)).toBe("id");
    expect(resolveLocale("")).toBe("id");
    expect(resolveLocale("en")).toBe("en");
    expect(resolveLocale("EN-us")).toBe("en");
    expect(resolveLocale("en-GB,en;q=0.9")).toBe("en");
    expect(resolveLocale("fr")).toBe("id");
    expect(resolveLocale("id-ID")).toBe("id");
    expect(resolveLocale(XSS)).toBe("id");
    expect(resolveLocale("x".repeat(200))).toBe("id");
    expect(resolveLocale(42)).toBe("id");
    expect(resolveLocale(null)).toBe("id");
  });

  it("both dictionaries complete and non-empty; render uses locale", () => {
    const idKeys = Object.keys(MESSAGES.id).sort();
    expect(Object.keys(MESSAGES.en).sort()).toEqual(idKeys);
    for (const locale of ["id", "en"] as const) {
      for (const key of idKeys) {
        expect(translate(locale, key as keyof typeof MESSAGES.id).length).toBeGreaterThan(0);
      }
    }
    expect(renderCatalog({ locale: "id", shopName: "S", products: [] })).toContain('lang="id"');
    expect(renderCatalog({ locale: "id", shopName: "S", products: [] })).toContain("Cari produk");
    expect(renderCatalog({ locale: "en", shopName: "S", products: [] })).toContain("Search products");
  });
});

describe("pagination bounds", () => {
  const rows = Array.from({ length: 60 }, (_, i) =>
    product({ id: `p${i}`, createdAt: 1_700_000_000_000 - i }),
  );

  it("clamps limit to [1,50] and never renders the probe row", () => {
    expect(pageSlice(rows, undefined).limit).toBe(20);
    expect(pageSlice(rows, 0).limit).toBe(1);
    expect(pageSlice(rows, -5).limit).toBe(1);
    expect(pageSlice(rows, 9999).limit).toBe(50);
    expect(pageSlice(rows, Number.NaN).limit).toBe(20);
    const page = pageSlice(rows, 20);
    expect(page.items).toHaveLength(20);
    expect(page.nextCursor).toBe(encodeCursor(rows[19] as ProductRow));
    expect(pageSlice(rows.slice(0, 20), 20).nextCursor).toBeNull();
    expect(pageSlice([], 20)).toEqual({ items: [], limit: 20, nextCursor: null });
  });

  it("cursor round-trips and rejects malformed/hostile cursors", () => {
    const row = product();
    expect(parseCursor(encodeCursor(row))).toEqual({
      cursorCreatedAt: row.createdAt,
      cursorId: row.id,
    });
    for (const bad of [undefined, "", "abc", "1:", ":p1", "-1:p1", "1.5:p1", "1:p 1", "1:p/1", "9999999999999999:p1", `1:${"x".repeat(65)}`]) {
      expect(parseCursor(bad)).toBeNull();
    }
  });

  it("catalog next link carries encoded cursor only when present", () => {
    const withNext = renderCatalog({
      locale: "id",
      shopName: "S",
      products: [product()],
      nextCursor: "1700000000000:p1",
    });
    expect(withNext).toContain('rel="next"');
    expect(withNext).toContain("cursor=1700000000000%3Ap1");
    const filtered = renderCatalog({
      locale: "en",
      shopName: "S",
      products: [product()],
      query: "kopi & teh",
      categoryId: "c1",
      nextCursor: "1700000000000:p1",
    });
    expect(filtered).toContain("q=kopi+%26+teh");
    expect(filtered).toContain("categoryId=c1");
    expect(filtered).toContain("lang=en");
    expect(filtered).toContain("cursor=1700000000000%3Ap1");
    const without = renderCatalog({ locale: "id", shopName: "S", products: [product()] });
    expect(without).not.toContain('rel="next"');
  });
});

describe("formatIdr", () => {
  it("formats sen as grouped rupiah deterministically", () => {
    expect(formatIdr(0)).toBe("Rp0");
    expect(formatIdr(100)).toBe("Rp1");
    expect(formatIdr(150_000_00)).toBe("Rp150.000");
    expect(formatIdr(1_500_000_50)).toBe("Rp1.500.000,50");
    expect(formatIdr(99)).toBe("Rp0,99");
    expect(formatIdr(-100)).toBe("Rp0");
    expect(formatIdr(Number.NaN)).toBe("Rp0");
    expect(formatIdr(Number.POSITIVE_INFINITY)).toBe("Rp0");
  });
});

describe("admin + inquiry wiring", () => {
  it("admin form targets contract API with owner id encoded; login off notice", () => {
    const html = renderAdminProduct({
      locale: "id",
      shopName: "S",
      product: { ...product({ id: "p/1 x" }), status: "archived" },
    });
    expect(html).toContain('data-edgecap-method="PUT"');
    expect(html).toContain('data-edgecap-action="/api/admin/products/p%2F1%20x"');
    expect(html).toContain('data-edgecap-method="DELETE"');
    expect(html).toContain('data-edgecap-redirect="/admin"');
    expect(html).toContain("Login kata sandi nonaktif");
    expect(html).not.toContain('type="password"');
    const enabled = renderAdminProduct({
      locale: "id",
      shopName: "S",
      product: { ...product(), status: "draft" },
      passwordLoginEnabled: true,
    });
    expect(enabled).not.toContain("Login kata sandi nonaktif");
  });

  it("inquiry honeypot is hidden from humans, present for bots", () => {
    const html = renderCatalog({ locale: "id", shopName: "S", products: [] });
    expect(html).toContain('data-edgecap-action="/api/inquiries"');
    expect(html).toContain('name="website"');
    expect(html).toContain('tabindex="-1"');
    expect(html).toContain('aria-hidden="true"');
    expect(html).toContain('maxlength="1000"');
  });

  it("a11y landmarks, labels, alt, skip link, focus style", () => {
    const html = renderCatalog({
      locale: "id",
      shopName: "Toko",
      products: [product()],
      categories: [{ id: "c1", name: "Kopi" }],
    });
    for (const marker of ["<header>", "<nav", '<main id="main">', "<footer>", 'href="#main"', "<h1>", 'alt="Kopi Arabika"']) {
      expect(html).toContain(marker);
    }
    const labelFors = [...html.matchAll(/<label for="([^"]+)"/g)].map((m) => m[1]);
    expect(labelFors.length).toBeGreaterThan(3);
    for (const id of labelFors) expect(html).toContain(`id="${id}"`);
    expect(APP_CSS).toContain(":focus-visible");
  });

  it("CSS color variables meet WCAG AA contrast (>=4.5)", () => {
    const vars = new Map(
      [...APP_CSS.matchAll(/--([\w-]+):(#[0-9a-f]{6})/g)].map((m) => [m[1], m[2] as string]),
    );
    const luminance = (hex: string): number => {
      const channel = (i: number): number => {
        const c = parseInt(hex.slice(i, i + 2), 16) / 255;
        return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
    };
    const ratio = (a: string, b: string): number => {
      const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
      return (hi + 0.05) / (lo + 0.05);
    };
    const pairs: [string, string][] = [
      ["fg", "bg"],
      ["muted", "bg"],
      ["link", "bg"],
      ["btn-fg", "btn-bg"],
    ];
    for (const [fg, bg] of pairs) {
      expect(ratio(vars.get(fg) as string, vars.get(bg) as string)).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("static assets manifest: two same-origin assets, no immutable lie", () => {
    expect(STATIC_ASSETS.map((a) => a.path)).toEqual(["/assets/app.css", "/assets/app.js"]);
    for (const asset of STATIC_ASSETS) {
      expect(asset.body.length).toBeGreaterThan(100);
      expect(asset.cacheControl).not.toContain("immutable");
    }
    expect(PAGE_ROUTES.filter((r) => r.auth === "owner").every((r) => r.cache === "none")).toBe(true);
  });
});

describe("admin save round-trip + locale preservation (Dot PR33 findings)", () => {
  // Execute the shipped app.js field conversion, not a copy of it.
  const fieldValue = new Function(
    `${APP_JS.slice(0, APP_JS.indexOf("document."))}; return fieldValue;`,
  )() as (name: string, value: string) => [string, unknown];
  const field = (html: string, name: string): string | null =>
    new RegExp(`name="${name}"[^>]*value="([^"]*)"`).exec(html)?.[1] ??
    new RegExp(`value="([^"]*)"[^>]*name="${name}"`).exec(html)?.[1] ??
    null;

  it("no-op save retains exact sen: Rp1.500,50 stays priceMinor 150050", () => {
    const html = renderAdminProduct({
      locale: "id",
      shopName: "S",
      product: { ...product({ priceMinor: 150_050 }), status: "published" },
      categories: [{ id: "c1", name: "Kopi" }],
    });
    expect(html).toContain('step="0.01"');
    const price = field(html, "priceRupiah");
    expect(price).toBe("1500.50");
    expect(fieldValue("priceRupiah", price as string)).toEqual(["priceMinor", 150_050]);
    // Whole-rupiah and sub-rupiah edges round-trip too.
    for (const minor of [0, 1, 99, 100, 150_000_00, 999_999_999_99]) {
      const page = renderAdminProduct({
        locale: "id",
        shopName: "S",
        product: { ...product({ priceMinor: minor }), status: "draft" },
      });
      expect(fieldValue("priceRupiah", field(page, "priceRupiah") as string)).toEqual([
        "priceMinor",
        minor,
      ]);
    }
  });

  it("edit form carries existing mediaId; absent media stays absent", () => {
    const withMedia = renderAdminProduct({
      locale: "id",
      shopName: "S",
      product: { ...product({ mediaId: "m-42" }), status: "published" },
    });
    // PUT maps omitted mediaId -> null, so the hidden field is what
    // keeps a stock/name-only save from clearing the image.
    expect(withMedia).toContain('<input type="hidden" name="mediaId" value="m-42">');
    expect(fieldValue("mediaId", field(withMedia, "mediaId") as string)).toEqual([
      "mediaId",
      "m-42",
    ]);
    const without = renderAdminProduct({
      locale: "id",
      shopName: "S",
      product: { ...product({ mediaId: null }), status: "draft" },
    });
    expect(without).not.toContain('name="mediaId"');
  });

  it("en locale survives search submit, product links, and back/brand nav", () => {
    const catalog = renderCatalog({ locale: "en", shopName: "S", products: [product()] });
    expect(catalog).toContain('<input type="hidden" name="lang" value="en">');
    expect(catalog.match(/href="\/products\/kopi-arabika\?lang=en"/g)).toHaveLength(2);
    expect(catalog).toContain('<a class="brand" href="/?lang=en">');
    const page = renderProduct({ locale: "en", shopName: "S", product: product() });
    expect(page).toContain('<a href="/?lang=en">');
    expect(renderNotFound({ locale: "en", shopName: "S" })).toContain('<a href="/?lang=en">');
    const admin = renderAdminProduct({
      locale: "en",
      shopName: "S",
      product: { ...product(), status: "draft" },
    });
    expect(admin).toContain('data-edgecap-redirect="/admin?lang=en"');
  });

  it("default id locale stays bare (no lang field, canonical links)", () => {
    const catalog = renderCatalog({ locale: "id", shopName: "S", products: [product()] });
    expect(catalog).not.toContain('name="lang"');
    expect(catalog.match(/href="\/products\/kopi-arabika"/g)).toHaveLength(2);
    expect(catalog).toContain('<a class="brand" href="/">');
    expect(renderProduct({ locale: "id", shopName: "S", product: product() })).toContain(
      '<a href="/">',
    );
  });
});

describe("LLMS.md drift", () => {
  it("API route summary equals the real contract descriptor", () => {
    const repo = {} as UmkmRepository;
    const app = createUmkmApp(repo, { now: () => 0, newId: () => "x" });
    const actual = app.routes.map((r) => ({
      method: r.method,
      path: r.path,
      auth: typeof r.auth === "object" ? r.auth.role : r.auth,
      cache: r.cache === "none" ? "none" : "browser",
      status: r.status ?? 200,
    }));
    expect(actual).toEqual(UMKM_API_ROUTES.map((r) => ({ ...r })));
  });

  it("committed LLMS.md equals generated, lists every route, <1500 tokens", () => {
    const committed = readFileSync(
      join(process.cwd(), "packages/template-umkm/LLMS.md"),
      "utf8",
    );
    expect(committed).toBe(generateLlmsMd());
    for (const r of [...UMKM_API_ROUTES, ...PAGE_ROUTES]) {
      expect(committed).toContain(`${r.method} ${r.path}`);
    }
    expect(estimateTokens(committed)).toBeLessThan(1500);
    expect(committed).toContain("OFF by");
    expect(committed).not.toMatch(/https?:\/\//);
  });
});
