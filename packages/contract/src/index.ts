/**
 * @edgecap/contract — the complete public surface is exactly these five
 * exports. No runtime dependencies, no Node/wrangler/miniflare imports,
 * no validators or dispatch: the compiler generates that code from these
 * declarative descriptors.
 */
export { defineApp, route } from "./route.js";
export { s } from "./schema.js";
export { fail } from "./fail.js";
export { sql } from "./sql.js";
