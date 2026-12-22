# Secure Learning Platform — architecture sample

A fictional online learning platform (clearly labelled demo; no real
clients, reviews, ratings or invented statistics) demonstrating
production security architecture end to end: a phone-first Vite + React
client driving a typed action API on Vercel serverless functions
(`api/actions.js`). Every protected action
runs the real server-side pipeline — the denials you can trigger in the
UI are the controls working, not theatre.

## Request pipeline

```
Client → AuthN → Rate limit → RBAC → CSRF → Validation → Handler → Audit
```

Each stage can short-circuit with a precise status (401 / 429 / 403 /
400), and **every** attempt — allowed, denied, throttled — is written to
an append-only `audit_log` with request id, actor, decision, reason and
latency. Responses carry the security headers a production edge would
set (HSTS, CSP, nosniff, frame-deny, no-referrer, no-store, rate-limit
budget).

## Controls

| Threat | Control |
| --- | --- |
| Token theft | Demo-session + CSRF tokens stored only as SHA-256 hashes; 15-minute TTL; server-side revocation |
| Privilege escalation | Server-side RBAC (student / teacher / admin), least privilege — teachers cannot enroll, students cannot read audit |
| CSRF | Double-submit token required on all mutations; safe reads exempt |
| Abuse / scraping | Sliding 60s rate-limit window per session, per-role budget (30/30/40), `X-RateLimit-*` + `Retry-After` |
| Injection / bad input | Strict zod schemas at the boundary — unknown fields (e.g. `"admin": true`) rejected, non-JSON bodies never reflected |
| Answer-key leakage | Quiz questions ship without answers; grading happens server-side |
| Clickjacking / sniffing | HSTS, `Content-Security-Policy: default-src 'none'` (API), `X-Frame-Options: DENY`, `nosniff` |
| Forensics | Append-only audit trail; denials recorded with the exact control that fired |

## Operations

| Method | Path | Scope | Roles |
| --- | --- | --- | --- |
| POST | `/v1/enrollments` | `enroll:create` | student, admin |
| POST | `/v1/progress` | `progress:write` | student, admin |
| POST | `/v1/quiz/attempts` | `quiz:submit` | student, admin |
| POST | `/v1/lessons` | `lessons:create` | teacher, admin |
| GET | `/v1/audit` | `audit:read` | admin |
| POST | `/v1/admin/reset` | `demo:reset` | admin |

All mutations additionally require the CSRF double-submit token.

## Tests

The in-app test suite runs assertions against the real pipeline units:
RBAC matrix, enrollment/lesson validation (bad email, missing consent,
unknown field, non-JSON, range caps), rate-limit window sliding, token
hashing, constant-time comparison, hardening headers, server-side quiz
grading, and audit-on-denial.

## Run it

```bash
npm install
npm run typecheck   # tsc --noEmit
npm test            # node --test: RBAC, validation, rate limit, full pipeline
npm run build       # vite build -> dist/
npm run dev         # client only; use `vercel dev` for client + /api
```

## Deployment shape (GitHub → Vercel)

GitHub Actions (`.github/workflows/ci.yml`) runs typecheck, tests and
build on every push/PR; Vercel deploys `main` to production and gives
each PR a preview URL. Secrets would live in platform environment
variables — never in the repo, never in the client bundle. This demo
needs no environment variables at all.

## Honest demo limits

- No real login/password/payment: roles are picked to exercise controls.
- Fictional catalogue; counters shown are live demo-database counts.
- State is in-memory per warm serverless instance: a cold start reseeds
  the catalogue and drops sessions, progress and the audit trail. The
  pipeline shape is production; the storage is deliberately demo-grade.
- Production would add real identity (OIDC), a durable database with
  per-user ownership checks on every row, a shared rate-limit store,
  and edge/WAF rules in front of the same pipeline.
