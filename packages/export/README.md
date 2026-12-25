# @edgecap/export

Deterministic ZIP export and sanitized local-database export/import for
edgecap apps (issue #18). Anti-lock-in by design: the archive contains plain
source, the app manifest, SQL migrations, assets, a sanitized `db/data.sql`
(catalog tables only — never users, sessions, password hashes, tokens,
bootstrap secrets, login attempts, or seed/demo credentials), a sha256
manifest (`edgecap-export.json`), and `README-EXPORT.md` with plain
Hono + Wrangler escape instructions.

Import is fail-closed: zip-slip paths, symlinks, duplicates, zip64,
encryption, oversize entries, manifest hash mismatches, and any SQL statement
other than literal `INSERT` into allowlisted catalog tables are rejected.

Remote database push/pull is explicitly **deferred** beyond the MVP
(Dot R4 amendment) and is not implemented here.
