/**
 * Static assets as data: one stylesheet, one script, zero CDN, zero
 * framework. The deploy slice publishes these as Cloudflare static
 * assets (run_worker_first only for /api/*), which is what makes
 * public asset hits cost zero Worker requests; until that wiring is
 * proven live, treat that as design intent, not measured fact.
 *
 * Colors are CSS variables so the AA contrast test can parse the exact
 * shipped values and compute ratios instead of trusting a comment.
 */

export const APP_CSS = `:root{
--fg:#1a1a1a;--bg:#ffffff;--muted:#444444;--link:#0b4ea2;
--btn-bg:#0b4ea2;--btn-fg:#ffffff;--border:#767676;
}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,sans-serif;color:var(--fg);background:var(--bg);line-height:1.5}
header,main,footer{max-width:64rem;margin:0 auto;padding:1rem}
nav{display:flex;gap:1rem;align-items:baseline;flex-wrap:wrap}
.brand{font-weight:700;font-size:1.25rem}
a{color:var(--link)}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:3px solid var(--link);outline-offset:2px}
.skip{position:absolute;left:-9999px}
.skip:focus{position:static}
.grid{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(14rem,1fr));gap:1rem}
.grid article{border:1px solid var(--border);border-radius:.5rem;padding:1rem}
.grid img{max-width:100%;height:auto}
.price{font-weight:700}
label{display:block;margin-top:.75rem;font-weight:600}
input,select,textarea{width:100%;max-width:32rem;padding:.5rem;border:1px solid var(--border);border-radius:.25rem;color:var(--fg);background:var(--bg)}
button{margin-top:1rem;padding:.5rem 1rem;border:0;border-radius:.25rem;background:var(--btn-bg);color:var(--btn-fg);cursor:pointer}
.honeypot{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
footer{color:var(--muted)}
`;

/**
 * Progressive enhancement only: turns data-edgecap forms into JSON
 * calls to the contract API. Field typing is explicit (priceRupiah ->
 * priceMinor sen, stock -> int, empty categoryId -> omitted); server
 * validation remains authoritative. Status text goes through
 * textContent, never innerHTML. No external requests, no storage.
 */
export const APP_JS = `"use strict";
function fieldValue(name, value) {
  if (name === "priceRupiah") return ["priceMinor", Math.round(Number(value) * 100)];
  if (name === "stock") return ["stock", Math.trunc(Number(value))];
  return [name, value];
}
document.querySelectorAll("form[data-edgecap-method]").forEach(function (form) {
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var status = form.querySelector("[data-edgecap-status]");
    var method = form.getAttribute("data-edgecap-method");
    var action = form.getAttribute("data-edgecap-action");
    var init = { method: method, credentials: "same-origin", headers: {} };
    if (method !== "DELETE") {
      var body = {};
      new FormData(form).forEach(function (value, name) {
        if (typeof value !== "string") return;
        if (name === "categoryId" && value === "") return;
        var pair = fieldValue(name, value);
        body[pair[0]] = pair[1];
      });
      init.headers["content-type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    fetch(action, init).then(function (res) {
      if (status) status.textContent = res.ok ? "OK" : "Error " + res.status;
      var redirect = form.getAttribute("data-edgecap-redirect");
      if (res.ok && redirect) window.location.assign(redirect);
      else if (res.ok && method !== "POST") window.location.reload();
      if (res.ok && method === "POST") form.reset();
    }).catch(function () {
      if (status) status.textContent = "Network error";
    });
  });
});
`;

export interface StaticAsset {
  readonly path: string;
  readonly contentType: string;
  readonly body: string;
  readonly cacheControl: string;
}

export const STATIC_ASSETS: readonly StaticAsset[] = Object.freeze([
  Object.freeze({
    path: "/assets/app.css",
    contentType: "text/css; charset=utf-8",
    body: APP_CSS,
    // Not content-hashed filenames, so no immutable claim.
    cacheControl: "public, max-age=3600",
  }),
  Object.freeze({
    path: "/assets/app.js",
    contentType: "text/javascript; charset=utf-8",
    body: APP_JS,
    cacheControl: "public, max-age=3600",
  }),
]);
