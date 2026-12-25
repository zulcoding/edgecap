# Contributing

edgecap is pre-alpha. The design and sequencing live in `docs/PRD.md` and
`docs/ARCHITECTURE.md`; work is tracked in issues #1-#20 (23 planned PRs).
Please discuss larger changes in an issue before opening a PR.

## Development

- Node.js 22+, pnpm 10 (`packageManager` field pins the version).
- `pnpm install`, `pnpm typecheck`, `pnpm test`.
- No Cloudflare account, token, or network access is needed for local work,
  and none may be required by tests.

## Developer Certificate of Origin (DCO)

All contributions must be signed off under the
[Developer Certificate of Origin 1.1](https://developercertificate.org/):

```
Signed-off-by: Your Name <your.email@example.com>
```

Use `git commit -s`. By signing off you certify you have the right to submit
the contribution under the project's Apache-2.0 license.

## Rules

- Never commit secrets or real account/tenant data; synthetic fixtures only.
- Fail closed on security checks; never weaken auth or validators to fit a
  quota. See the superseding acceptance criteria in `docs/PRD.md`.
- Keep PRs scoped to one issue slice with exact-head CI green.
