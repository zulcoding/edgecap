/**
 * createUmkmApp(repo, deps) compatibility wrapper over the static
 * `umkmApp`. The static named-export form is the canonical app the
 * extractor/emitter consume; this wrapper keeps the pre-static
 * factory API working for tests/local tooling by re-declaring the
 * same routes with handlers that inject `repo`/`deps` into the
 * capability ctx. Route policy/schemas are copied from the static
 * descriptors, so the two forms cannot drift in method/path/auth/
 * cache/budget/input/output/status/errorShape/csrf and the app-level
 * errorShape/csrf — only the repository source differs
 * (injected repo here, `ctx.db` D1 adapter in the generated Worker).
 */
import { defineApp, route } from "../../contract/src/index.js";
import { umkmApp } from "./app.js";
import type { UmkmHandlerDeps, UmkmRepository } from "./repository.js";

export function createUmkmApp(
  repo: UmkmRepository,
  deps: UmkmHandlerDeps,
): typeof umkmApp {
  const routes = umkmApp.routes.map((descriptor) => {
    const handler = descriptor.handler as (ctx: unknown) => unknown;
    return route({
      ...(descriptor as unknown as Record<string, unknown>),
      handler: (ctx: unknown) =>
        handler({ ...(ctx as Record<string, unknown>), repo, deps }),
    } as never);
  });
  return defineApp({
    routes: routes as never,
    ...(umkmApp.errorShape === undefined ? {} : { errorShape: umkmApp.errorShape }),
    ...(umkmApp.csrf === undefined ? {} : { csrf: umkmApp.csrf }),
  }) as typeof umkmApp;
}
