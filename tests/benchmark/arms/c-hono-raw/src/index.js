import { Hono } from 'hono';

const app = new Hono();

const PUBLIC_CACHE = 'public, max-age=60';
const NO_STORE = 'no-store';

function json(c, body, status = 200, cache = NO_STORE) {
  c.header('cache-control', cache);
  return c.json(body, status);
}
function err(c, status, error = 'error') {
  return json(c, { error }, status, NO_STORE);
}

async function sha256Hex(data) {
  const buf = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function sessionToken(c) {
  const cookie = c.req.header('cookie') || '';
  for (const part of cookie.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === 'edgecap_session') {
      const v = part.slice(i + 1).trim();
      try { return decodeURIComponent(v); } catch { return v; }
    }
  }
  return null;
}

async function auth(c) {
  const token = sessionToken(c);
  if (!token) return null;
  const hash = await sha256Hex(token);
  const row = await c.env.DB.prepare(
    'SELECT u.id AS id, u.email AS email, u.role AS role, s.expires_at AS expires_at, s.revoked_at AS revoked_at ' +
    'FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? LIMIT 1'
  ).bind(hash).first();
  if (!row) return null;
  if (row.revoked_at !== null && row.revoked_at !== undefined && Number(row.revoked_at) !== 0) return null;
  if (row.expires_at !== null && row.expires_at !== undefined) {
    const exp = Number(row.expires_at);
    const expMs = exp > 1e11 ? exp : exp * 1000;
    if (!(expMs > Date.now())) return null;
  }
  return row;
}

function csrfOk(c) {
  const origin = c.req.header('origin');
  if (!origin) return true;
  try {
    return new URL(origin).host === new URL(c.req.url).host;
  } catch {
    return false;
  }
}

// Read body as text with a byte cap. Returns null if over cap.
async function readBody(c, cap) {
  const len = Number(c.req.header('content-length') || 0);
  if (len > cap) return null;
  const text = await c.req.text();
  if (new TextEncoder().encode(text).length > cap) return null;
  return text;
}

function parseObject(text) {
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  return v;
}
function onlyKeys(obj, allowed) {
  return Object.keys(obj).every((k) => allowed.includes(k));
}
function strLen(v, min, max) {
  return typeof v === 'string' && v.trim().length >= min && v.trim().length <= max;
}

function productSummary(r) {
  return { id: r.id, slug: r.slug, name: r.name, priceMinor: r.price_minor, stock: r.stock };
}

function prefixUpper(s) {
  for (let i = s.length - 1; i >= 0; i--) {
    const code = s.charCodeAt(i);
    if (code < 0xffff) return s.slice(0, i) + String.fromCharCode(code + 1);
  }
  return null;
}

app.get('/api/products', async (c) => {
  const raw = c.req.query('limit');
  let limit = 20;
  if (raw !== undefined) {
    if (!/^[0-9]+$/.test(raw)) return err(c, 422, 'invalid_limit');
    limit = Number(raw);
    if (!Number.isSafeInteger(limit) || limit <= 0) return err(c, 422, 'invalid_limit');
    if (limit > 50) limit = 50;
  }
  const { results } = await c.env.DB.prepare(
    "SELECT id, slug, name, price_minor, stock FROM products WHERE status = 'published' ORDER BY created_at ASC, id ASC LIMIT ?"
  ).bind(limit).all();
  return json(c, { items: (results || []).map(productSummary) }, 200, PUBLIC_CACHE);
});

app.get('/api/products/search', async (c) => {
  const qRaw = c.req.query('q');
  if (qRaw === undefined) return err(c, 422, 'invalid_query');
  const q = qRaw.trim();
  if (q.length < 1 || q.length > 50) return err(c, 422, 'invalid_query');
  const lower = q.toLowerCase();
  const upper = prefixUpper(lower);
  let stmt;
  if (upper === null) {
    stmt = c.env.DB.prepare(
      "SELECT id, slug, name, price_minor, stock FROM products WHERE status = 'published' AND name_lower >= ? ORDER BY created_at ASC, id ASC LIMIT ?"
    ).bind(lower, 50);
  } else {
    stmt = c.env.DB.prepare(
      "SELECT id, slug, name, price_minor, stock FROM products WHERE status = 'published' AND name_lower >= ? AND name_lower < ? ORDER BY created_at ASC, id ASC LIMIT ?"
    ).bind(lower, upper, 50);
  }
  const { results } = await stmt.all();
  return json(c, { items: (results || []).map(productSummary) }, 200, PUBLIC_CACHE);
});

app.get('/api/products/:slug', async (c) => {
  const row = await c.env.DB.prepare(
    "SELECT id, slug, name, description, price_minor, stock FROM products WHERE slug = ? AND status = 'published' LIMIT 1"
  ).bind(c.req.param('slug')).first();
  if (!row) return err(c, 404, 'not_found');
  return json(c, {
    id: row.id, slug: row.slug, name: row.name, description: row.description,
    priceMinor: row.price_minor, stock: row.stock,
  }, 200, PUBLIC_CACHE);
});

app.post('/api/inquiries', async (c) => {
  const text = await readBody(c, 16384);
  if (text === null) return err(c, 413, 'too_large');
  const body = parseObject(text);
  if (!body) return err(c, 422, 'invalid_json');
  if (!onlyKeys(body, ['name', 'phone', 'message', 'website'])) return err(c, 422, 'invalid_fields');
  if (body.website !== undefined && typeof body.website !== 'string') return err(c, 422, 'invalid_fields');
  if (typeof body.website === 'string' && body.website.trim().length > 0) {
    return json(c, { id: 'ok' }, 201, NO_STORE);
  }
  if (!strLen(body.name, 1, 80) || !strLen(body.phone, 5, 20) || !strLen(body.message, 1, 1000)) {
    return err(c, 422, 'invalid_fields');
  }
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    'INSERT INTO inquiries (id, name, phone, message, created_at) VALUES (?, ?, ?, ?, ?)'
  ).bind(id, body.name.trim(), body.phone.trim(), body.message.trim(), Date.now()).run();
  return json(c, { id }, 201, NO_STORE);
});

app.get('/api/admin/status', async (c) => {
  const user = await auth(c);
  if (!user) return err(c, 401, 'unauthorized');
  return json(c, { loginMode: 'off', email: user.email, role: user.role }, 200, NO_STORE);
});

app.post('/api/admin/login', async (c) => {
  return json(c, { error: 'password_login_disabled' }, 403, NO_STORE);
});

app.put('/api/admin/products/:id', async (c) => {
  const user = await auth(c);
  if (!user) return err(c, 401, 'unauthorized');
  if (!csrfOk(c)) return err(c, 403, 'forbidden');
  const text = await readBody(c, 16384);
  if (text === null) return err(c, 413, 'too_large');
  const body = parseObject(text);
  if (!body) return err(c, 422, 'invalid_json');
  if (!onlyKeys(body, ['name', 'priceMinor', 'stock', 'status'])) return err(c, 422, 'invalid_fields');
  if (!strLen(body.name, 1, 120)) return err(c, 422, 'invalid_fields');
  if (!Number.isInteger(body.priceMinor) || body.priceMinor < 0) return err(c, 422, 'invalid_fields');
  if (!Number.isInteger(body.stock) || body.stock < 0) return err(c, 422, 'invalid_fields');
  if (!['draft', 'published', 'archived'].includes(body.status)) return err(c, 422, 'invalid_fields');
  const name = body.name.trim();
  const res = await c.env.DB.prepare(
    'UPDATE products SET name = ?, name_lower = ?, price_minor = ?, stock = ?, status = ?, updated_at = ? WHERE id = ? AND owner_id = ?'
  ).bind(name, name.toLowerCase(), body.priceMinor, body.stock, body.status, Date.now(), c.req.param('id'), user.id).run();
  if (!res || !res.meta || res.meta.changes === 0) return err(c, 404, 'not_found');
  const row = await c.env.DB.prepare(
    'SELECT id, slug, name, description, price_minor, stock, status FROM products WHERE id = ? AND owner_id = ? LIMIT 1'
  ).bind(c.req.param('id'), user.id).first();
  if (!row) return err(c, 404, 'not_found');
  return json(c, {
    id: row.id, slug: row.slug, name: row.name, description: row.description,
    priceMinor: row.price_minor, stock: row.stock, status: row.status,
  }, 200, NO_STORE);
});

app.delete('/api/admin/products/:id', async (c) => {
  const user = await auth(c);
  if (!user) return err(c, 401, 'unauthorized');
  if (!csrfOk(c)) return err(c, 403, 'forbidden');
  const res = await c.env.DB.prepare(
    'DELETE FROM products WHERE id = ? AND owner_id = ?'
  ).bind(c.req.param('id'), user.id).run();
  if (!res || !res.meta || res.meta.changes === 0) return err(c, 404, 'not_found');
  c.header('cache-control', NO_STORE);
  return c.body(null, 204);
});

const MAGIC = {
  jpeg: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
  png: (b) => b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 &&
    b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a,
  webp: (b) => b.length >= 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
    b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50,
};

app.post('/api/admin/media', async (c) => {
  const user = await auth(c);
  if (!user) return err(c, 401, 'unauthorized');
  if (!csrfOk(c)) return err(c, 403, 'forbidden');
  const text = await readBody(c, 1048576);
  if (text === null) return err(c, 413, 'too_large');
  const body = parseObject(text);
  if (!body) return err(c, 422, 'invalid_json');
  if (!onlyKeys(body, ['name', 'type', 'data'])) return err(c, 422, 'invalid_fields');
  if (!strLen(body.name, 1, 255) || typeof body.type !== 'string' || typeof body.data !== 'string') {
    return err(c, 422, 'invalid_fields');
  }
  let kind = body.type.trim().toLowerCase();
  if (kind.startsWith('image/')) kind = kind.slice('image/'.length);
  if (kind === 'jpg') kind = 'jpeg';
  if (!Object.prototype.hasOwnProperty.call(MAGIC, kind)) return err(c, 415, 'unsupported_media_type');

  let b64 = body.data.trim();
  const dataUrl = /^data:[^;,]+;base64,(.*)$/s.exec(b64);
  if (dataUrl) b64 = dataUrl[1];
  b64 = b64.replace(/\s+/g, '');
  if (b64.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 === 1) {
    return err(c, 422, 'invalid_base64');
  }
  const padding = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  const approxSize = Math.floor((b64.length * 3) / 4) - padding;
  if (approxSize > 262144) return err(c, 413, 'too_large');
  let bytes;
  try {
    const bin = atob(b64);
    bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  } catch {
    return err(c, 422, 'invalid_base64');
  }
  if (bytes.length > 262144) return err(c, 413, 'too_large');
  if (!MAGIC[kind](bytes)) return err(c, 415, 'unsupported_media_type');

  const sha256 = await sha256Hex(bytes);
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    'INSERT OR IGNORE INTO media_blobs (id, sha256, mime, byte_size, width, height, bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind(id, sha256, 'image/' + kind, bytes.length, 1, 1, bytes, Date.now()).run();
  const row = await c.env.DB.prepare(
    'SELECT id FROM media_blobs WHERE sha256 = ? LIMIT 1'
  ).bind(sha256).first();
  return json(c, { id: row ? row.id : id, byteSize: bytes.length, sha256 }, 201, NO_STORE);
});

app.notFound((c) => err(c, 404, 'not_found'));
app.onError((e, c) => err(c, 500, 'internal_error'));

export default {
  fetch: (request, env, ctx) => app.fetch(request, env, ctx),
};
