/**
 * Benchmark arm A: edgecap contract app (SPEC.md, issue #14).
 * Static defineApp consumed by checker -> extractor -> emitter ->
 * CLI bundle. Schema bounds are deliberately looser than the spec's
 * trimmed-value limits where trimming matters; handlers enforce the
 * exact spec limits on the normalized value.
 */
import { defineApp, route, s } from "@edgecap/contract";
import {
  adminStatus,
  createInquiry,
  deleteProduct,
  getProduct,
  listProducts,
  passwordLoginDisabled,
  searchProducts,
  updateProduct,
  uploadMedia,
} from "./handlers.js";

const itemOut = s.obj({
  id: s.str({ max: 128 }),
  slug: s.str({ max: 512 }),
  name: s.str({ max: 500 }),
  priceMinor: s.int({ min: 0 }),
  stock: s.int({ min: 0 }),
});

export default defineApp({
  routes: [
    route({
      method: "GET",
      path: "/api/products",
      auth: "public",
      cache: { browser: 60 },
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: {
        query: s.obj({ limit: s.opt(s.int({ min: 1, max: 1000000 })) }),
      },
      output: s.obj({ items: s.arr(itemOut, { max: 50 }) }),
      handler: listProducts,
    }),
    route({
      method: "GET",
      path: "/api/products/search",
      auth: "public",
      cache: { browser: 60 },
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: { query: s.obj({ q: s.str({ max: 500 }) }) },
      output: s.obj({ items: s.arr(itemOut, { max: 50 }) }),
      handler: searchProducts,
    }),
    route({
      method: "GET",
      path: "/api/products/:slug",
      auth: "public",
      cache: { browser: 60 },
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: { params: s.obj({ slug: s.str({ max: 512, min: 1 }) }) },
      output: s.obj({
        id: s.str({ max: 128 }),
        slug: s.str({ max: 512 }),
        name: s.str({ max: 500 }),
        description: s.str({ max: 5000 }),
        priceMinor: s.int({ min: 0 }),
        stock: s.int({ min: 0 }),
      }),
      handler: getProduct,
    }),
    route({
      method: "POST",
      path: "/api/inquiries",
      auth: "public",
      cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 16384 },
      input: {
        body: s.obj({
          name: s.opt(s.str({ max: 500 })),
          phone: s.opt(s.str({ max: 100 })),
          message: s.opt(s.str({ max: 5000 })),
          website: s.opt(s.str({ max: 1000 })),
        }),
      },
      output: s.obj({ id: s.str({ max: 128 }) }),
      handler: createInquiry,
    }),
    route({
      method: "GET",
      path: "/api/admin/status",
      auth: "session",
      cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: {},
      output: s.obj({
        loginMode: s.str({ max: 16 }),
        email: s.str({ max: 320 }),
        role: s.str({ max: 64 }),
      }),
      handler: adminStatus,
    }),
    route({
      method: "POST",
      path: "/api/admin/login",
      auth: "public",
      cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 16384 },
      input: {
        body: s.obj({
          email: s.opt(s.str({ max: 320 })),
          username: s.opt(s.str({ max: 320 })),
          password: s.opt(s.str({ max: 1024 })),
        }),
      },
      output: s.obj({ ok: s.bool() }),
      handler: passwordLoginDisabled,
    }),
    route({
      method: "PUT",
      path: "/api/admin/products/:id",
      auth: "session",
      cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 16384 },
      input: {
        params: s.obj({ id: s.str({ max: 512, min: 1 }) }),
        body: s.obj({
          name: s.str({ max: 500 }),
          priceMinor: s.int({ min: 0 }),
          stock: s.int({ min: 0 }),
          status: s.enum(["draft", "published", "archived"]),
        }),
      },
      output: s.obj({
        id: s.str({ max: 128 }),
        slug: s.str({ max: 512 }),
        name: s.str({ max: 500 }),
        description: s.str({ max: 5000 }),
        priceMinor: s.int({ min: 0 }),
        stock: s.int({ min: 0 }),
        status: s.enum(["draft", "published", "archived"]),
      }),
      handler: updateProduct,
    }),
    route({
      method: "DELETE",
      path: "/api/admin/products/:id",
      auth: "session",
      cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: { params: s.obj({ id: s.str({ max: 512, min: 1 }) }) },
      output: s.obj({ ok: s.bool() }),
      handler: deleteProduct,
    }),
    route({
      method: "POST",
      path: "/api/admin/media",
      auth: "session",
      cache: "none",
      // Base64 ceiling of 262144 decoded bytes (349528) + 4096 envelope.
      budget: { internal: 10, external: 0, maxBytes: 353624 },
      input: {
        body: s.file({
          max: 262144,
          types: ["image/jpeg", "image/png", "image/webp"],
        }),
      },
      output: s.obj({
        id: s.str({ max: 128 }),
        byteSize: s.int({ min: 0 }),
        sha256: s.str({ max: 64 }),
      }),
      handler: uploadMedia,
    }),
  ],
});
