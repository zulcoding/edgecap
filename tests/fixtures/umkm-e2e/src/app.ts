/**
 * UMKM e2e fixture app: static defineApp contract mirroring the
 * template-umkm routes (issue #12/#13) in the form the extractor and
 * emitter consume. The template package itself exports a factory
 * (createUmkmApp(repo)) with inline handlers, which the extractor
 * cannot statically extract and the emitter cannot import — that
 * template/compiler seam is a documented integration gap; this
 * fixture is the static form a generated app would carry.
 *
 * Schemas are declared as the template declares them (params are
 * extractor-required EC005; a body schema is what makes the
 * generated worker read a body at all). Compiled validators are
 * issue #10 and the emitter's fail-closed stub answers 422 for any
 * route carrying an input schema — so search/detail/inquiry
 * currently 422 at runtime (asserted as GAP-2 in the harness).
 * Catalog declares no query schema (fixed list), so it serves.
 * When #10 lands the gap assertions flip to real responses.
 */
import { defineApp, route, s } from "../../../../packages/contract/src/index.js";
import {
  adminStatus,
  createInquiry,
  getProduct,
  listProducts,
  searchProducts,
  updateProduct,
} from "./handlers.js";

const productOut = s.obj({
  id: s.str({ max: 64 }),
  slug: s.str({ max: 120 }),
  name: s.str({ max: 160 }),
  description: s.str({ max: 2000 }),
  priceMinor: s.int({ min: 0 }),
  stock: s.int({ min: 0 }),
  categoryId: s.opt(s.str({ max: 64 })),
  createdAt: s.int({ min: 0 }),
});

export default defineApp({
  routes: [
    route({
      method: "GET",
      path: "/api/products",
      auth: "public",
      cache: { browser: 60, swr: 300 },
      budget: { internal: 60, external: 0, maxBytes: 1024 },
      input: {},
      output: s.obj({ items: s.arr(productOut, { max: 50 }) }),
      handler: listProducts,
    }),
    route({
      method: "GET",
      path: "/api/search/:q",
      auth: "public",
      cache: { browser: 60, swr: 300 },
      budget: { internal: 60, external: 0, maxBytes: 1024 },
      input: { params: s.obj({ q: s.str({ max: 80, min: 1 }) }) },
      output: s.obj({ items: s.arr(productOut, { max: 50 }) }),
      handler: searchProducts,
    }),
    route({
      method: "GET",
      path: "/api/products/:slug",
      auth: "public",
      cache: { browser: 60, swr: 300 },
      budget: { internal: 60, external: 0, maxBytes: 1024 },
      input: { params: s.obj({ slug: s.str({ max: 120, min: 1 }) }) },
      output: productOut,
      handler: getProduct,
    }),
    route({
      method: "POST",
      path: "/api/inquiries",
      auth: "public",
      cache: "none",
      budget: { internal: 60, external: 0, maxBytes: 16384 },
      input: {
        body: s.obj({
          name: s.str({ max: 80, min: 1 }),
          contact: s.str({ max: 120, min: 3 }),
          message: s.str({ max: 1000, min: 1 }),
          website: s.opt(s.str({ max: 200 })),
        }),
      },
      output: s.obj({ ok: s.bool() }),
      status: 201,
      handler: createInquiry,
    }),
    route({
      method: "GET",
      path: "/api/admin/status",
      auth: "public",
      cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: {},
      output: s.obj({
        loginMode: s.str({ max: 16 }),
        notice: s.str({ max: 200 }),
      }),
      handler: adminStatus,
    }),
    route({
      method: "PUT",
      path: "/api/admin/products/:id",
      auth: { role: "owner" },
      cache: "none",
      budget: { internal: 60, external: 0, maxBytes: 16384 },
      input: {
        params: s.obj({ id: s.str({ max: 64, min: 1 }) }),
        body: s.obj({
          name: s.str({ max: 160, min: 1 }),
          description: s.str({ max: 2000 }),
          priceMinor: s.int({ min: 0 }),
          stock: s.int({ min: 0 }),
          status: s.enum(["draft", "published", "archived"]),
        }),
      },
      output: s.obj({ ok: s.bool() }),
      handler: updateProduct,
    }),
  ],
});
