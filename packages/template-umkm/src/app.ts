/**
 * UMKM template static contract app (e2e GAP-5 closed).
 *
 * `umkmApp` is the extractable named-export form: one static
 * `defineApp({...})` whose routes reference named exported handlers
 * (handlers.ts), so the compiler extractor can build the manifest
 * from this source and the emitter can import the handlers into the
 * generated Worker. Handlers resolve their repository from the
 * capability ctx (injected `ctx.repo`, else the D1 adapter over the
 * generated Worker's `ctx.db`); `createUmkmApp(repo, deps)` in
 * factory.ts remains as a compatibility wrapper over this app.
 *
 * Cache discipline: only public GET catalog routes carry a browser
 * cache policy; every authenticated or mutating route is cache:"none"
 * (enforced by the contract types, checker EC101). Success statuses
 * are declared where they differ from 200: inquiry/media creation is
 * 201, product deletion is 204 with no body. Error shape and CSRF
 * keep the safe defaults (RFC 9457 problem, strict). Password login
 * is not a route here and stays OFF by default (login.ts).
 */
import { defineApp, route, s } from "../../contract/src/index.js";
import {
  createInquiry,
  deleteProduct,
  getProduct,
  listProducts,
  updateProduct,
  uploadMedia,
} from "./handlers.js";

export type {
  ProductRow,
  ProductWrite,
  UmkmCapabilityContext,
  UmkmDbCapability,
  UmkmHandlerDeps,
  UmkmRepository,
} from "./repository.js";

const productOut = s.obj({
  id: s.str({ max: 64 }),
  slug: s.str({ max: 120 }),
  name: s.str({ max: 160 }),
  description: s.str({ max: 2000 }),
  priceMinor: s.int({ min: 0 }),
  stock: s.int({ min: 0 }),
  categoryId: s.opt(s.str({ max: 64 })),
  mediaId: s.opt(s.str({ max: 64 })),
  createdAt: s.int({ min: 0 }),
});

export const umkmApp = defineApp({
  routes: [
    route({
      method: "GET",
      path: "/api/products",
      auth: "public",
      cache: { browser: 60, swr: 300 },
      budget: { internal: 60, external: 0, maxBytes: 1024 },
      input: {
        query: s.obj({
          q: s.opt(s.str({ max: 80 })),
          categoryId: s.opt(s.str({ max: 64 })),
          limit: s.opt(s.int({ min: 1, max: 50 })),
        }),
      },
      output: s.obj({ items: s.arr(productOut, { max: 50 }) }),
      handler: listProducts,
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
      budget: { internal: 60, external: 0, maxBytes: 16_384 },
      input: {
        body: s.obj({
          name: s.str({ max: 80, min: 1 }),
          contact: s.str({ max: 120, min: 3 }),
          message: s.str({ max: 1000, min: 1 }),
          // Honeypot: humans leave it empty; filled means bot. The
          // generated validator bounds it, the handler rejects filled.
          website: s.opt(s.str({ max: 200 })),
        }),
      },
      output: s.obj({ ok: s.bool() }),
      status: 201,
      handler: createInquiry,
    }),
    route({
      method: "PUT",
      path: "/api/admin/products/:id",
      auth: { role: "owner" },
      cache: "none",
      budget: { internal: 60, external: 0, maxBytes: 16_384 },
      input: {
        params: s.obj({ id: s.str({ max: 64, min: 1 }) }),
        body: s.obj({
          name: s.str({ max: 160, min: 1 }),
          description: s.str({ max: 2000 }),
          priceMinor: s.int({ min: 0, max: 1_000_000_000_000 }),
          stock: s.int({ min: 0, max: 1_000_000 }),
          status: s.enum(["draft", "published", "archived"]),
          categoryId: s.opt(s.str({ max: 64 })),
          mediaId: s.opt(s.str({ max: 64 })),
        }),
      },
      output: s.obj({ ok: s.bool() }),
      handler: updateProduct,
    }),
    route({
      method: "DELETE",
      path: "/api/admin/products/:id",
      auth: { role: "owner" },
      cache: "none",
      budget: { internal: 60, external: 0, maxBytes: 16_384 },
      input: { params: s.obj({ id: s.str({ max: 64, min: 1 }) }) },
      output: s.obj({}),
      status: 204,
      handler: deleteProduct,
    }),
    route({
      method: "POST",
      path: "/api/admin/media",
      auth: { role: "owner" },
      cache: "none",
      // Wire cap, not decoded limit: base64 ceiling of a 256KiB file
      // (349528) + bounded JSON envelope (4096) = MEDIA_WIRE_MAX_BYTES.
      // s.file max below stays the decoded 262144 limit.
      budget: { internal: 60, external: 0, maxBytes: 353624 },
      input: {
        body: s.obj({
          file: s.file({ max: 262_144, types: ["image/jpeg", "image/png", "image/webp"] }),
        }),
      },
      output: s.obj({ mediaId: s.str({ max: 64 }), mime: s.enum(["image/jpeg", "image/png", "image/webp"]) }),
      status: 201,
      handler: uploadMedia,
    }),
  ],
});
