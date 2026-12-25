# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub Private Vulnerability
Reporting: https://github.com/zulcoding/edgecap/security/advisories/new

Do not open a public issue for a suspected vulnerability, and never include
real secrets, tokens, account IDs, or customer data in a report. Use synthetic
reproductions only.

## Supported versions

edgecap is pre-alpha (0.0.0). No release is supported yet; fixes land on
`main` only.

## Secrets hygiene

Never commit tokens, OAuth secrets, account IDs, `.dev.vars`, `.env`,
keystores, tenant databases, or production data. CI runs gitleaks on every
push and pull request, including a synthetic-secret negative test proving
the scanner fails closed.
