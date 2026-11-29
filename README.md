# tenant-api-platform

[![ci](https://github.com/aditya0si/tenant-api-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/aditya0si/tenant-api-platform/actions/workflows/ci.yml)

A multi-tenant billing API in Go. Many tenants share one Postgres database and their data cannot
mix: isolation is enforced in the application's type system, and again by row-level security inside
the database. It implements the parts of a billing backend that are hard to get right — idempotent
writes, distributed rate limiting, an append-only audit trail, compare-and-set state transitions,
and webhook delivery that survives a crash between committing a change and announcing it.

The design documents came first: [`docs/DESIGN.md`](docs/DESIGN.md) states the requirements, data
model, request flows, and failure table; [`docs/adr/`](docs/adr/) records the fourteen decisions
that shaped the code.

## What it covers

| Area | Implemented |
|---|---|
| Tenancy | Tenants, users, memberships, `owner > admin > member`, permission map in code |
| Auth | argon2id passwords; 10-minute HS256 access tokens; refresh tokens in rotating families with reuse detection; `ak_` API keys stored as SHA-256 |
| Billing | Invoices with line items; money as `int64` minor units; `draft → open → paid` and `void` transitions guarded by compare-and-set; append-only invoice events |
| Cross-cutting | HMAC-signed keyset pagination; `Idempotency-Key` protocol; Redis Lua rate limiting; append-only audit log; webhooks via transactional outbox with retries, a dead-letter queue, and replay; a hand-written [OpenAPI spec](docs/openapi.yaml) checked against the router |

## Architecture

```mermaid
flowchart LR
    C[Client] -->|JWT or API key| API["cmd/api"]
    API -->|tenant-scoped transactions| PG[(Postgres, RLS forced)]
    API -->|rate limits and idempotency locks| R[(Redis)]
    API -->|outbox row in the same transaction| OB[(webhook_outbox)]
    W["cmd/worker"] -->|FOR UPDATE SKIP LOCKED| OB
    W -->|signed POST| RX[Tenant receiver]
```

- `cmd/api` — the HTTP service.
- `cmd/worker` — delivers outbox rows. Same image, different entrypoint, so the two cannot drift.
- `cmd/migrate` — embedded forward-only migrations (twelve of them): `up`, `status`, `seed`, `sweep`.
- `internal/…` — one package per concern; 25 packages under `internal/`, 29 in the module.

## Isolation, enforced twice

Every repository method takes a `tenant.Authorized` — a value type constructible only from an
authenticated principal — so an unscoped query does not compile into the happy path. Underneath,
each tenant table carries `FORCE ROW LEVEL SECURITY` with policies keyed on a transaction-scoped
`app.current_tenant_id`, set with `set_config(..., true)` so a pooled connection cannot carry one
tenant's identity into the next request. Cross-tenant access answers 404, never 403.

The suite contains the control that makes those tests mean something: it asserts the connection
role is neither superuser nor `BYPASSRLS`, and `cmd/api` refuses to boot on a privileged role —
because a superuser makes every isolation test pass while proving nothing.

## Running it

```bash
docker compose up --build   # postgres, redis, migrations, api, worker
```

Or against a Postgres and Redis you already run:

```bash
go run ./cmd/migrate up
go run ./cmd/api          # DATABASE_URL, REDIS_URL, JWT_SECRET — see .env.example
go run ./cmd/worker
```

`make up`, `make migrate`, `make seed`, and `make sweep` wrap the same commands.

## Deployed instance

**URL:** `$HOST` — placeholder for the deployed service URL (current instance: https://tenant-api-w6g0.onrender.com).
The blueprint is [`render.yaml`](render.yaml): one Docker web service on Render's free plan in
Singapore, deployed from this repository. Postgres is a Neon project (`tenant-api`), and the
database is migrated out-of-band before each deploy.

**Cold start is expected.** The free tier sleeps after 15 minutes without traffic. The first request after that may take **30–60 seconds** while the instance wakes, and `/readyz` returns 503 during that window. A slow first response is the plan, not a broken deployment.

**What `/readyz` actually reports.** `200` with `"redis":"unreachable","status":"degraded"` when
the database is reachable and Redis is not — this deployment currently has no Redis, so rate
limiting is advertised as degraded in the `X-RateLimit-Degraded: true` response header rather
than silently absent. It reports `503` only when Postgres itself cannot be reached.

**Migrations run out-of-band, before deploy.** `cmd/migrate up` runs as a separate step with owner
credentials (`MIGRATE_DATABASE_URL`); it is never invoked by the web service. The running service
receives only `DATABASE_URL`, which must authenticate as `app_rw` — a role with no ownership of
the tables and no DDL rights. That is a provisioning requirement, not something the process can
grant itself: the startup assertion can prove the role is neither superuser nor `BYPASSRLS`, but
it cannot prove every grant was withheld, so treat the role's privileges as part of the deploy
checklist. With `APP_ENV=prod`,
`config.Load` refuses to start if `MIGRATE_DATABASE_URL` is present at all, so the owner credential
cannot be added "just in case". The same startup checks refuse a privileged role and any table
that has lost `ENABLE`/`FORCE ROW LEVEL SECURITY` or has no policy at all. They verify presence,
not policy semantics: a policy that permits everything would still pass, so the isolation tests —
which execute the real queries — remain the authority on behaviour.

### Review sequence

Requires `curl` and `jq`.

```bash
HOST='https://tenant-api-w6g0.onrender.com'
SUFFIX=$(date +%s)
```

Register two tenants. Registration creates a personal tenant and normally returns a session. When
the first login cannot be completed the same endpoint returns `201` with the tenant and a `note`
instead of tokens — the snippet below falls back to `POST /v1/auth/login` in that case.

```bash
for who in a b; do
  curl -sS -X POST "$HOST/v1/auth/register" \
    -H 'Content-Type: application/json' \
    -d "{\"email\":\"reviewer-$who-$SUFFIX@example.com\",\"password\":\"correct-horse-battery-staple\",\"tenant_name\":\"Reviewer $who\"}" \
    > "/tmp/tenant-$who.json"
done

# Falls back to /v1/auth/login when register returns no session.
for who in a b; do
  TOKEN=$(jq -r '.data.access_token // empty' "/tmp/tenant-$who.json")
  if [ -z "$TOKEN" ]; then
    TOKEN=$(curl -sS -X POST "$HOST/v1/auth/login" \
      -H 'Content-Type: application/json' \
      -d "{\"email\":\"reviewer-$who-$SUFFIX@example.com\",\"password\":\"correct-horse-battery-staple\"}" \
      | jq -r '.data.access_token')
  fi
  echo "$TOKEN" > "/tmp/token-$who"
done

TOKEN_A=$(cat /tmp/token-a)
TOKEN_B=$(cat /tmp/token-b)
TENANT_A=$(jq -r '.data.tenants[0].tenant_id' /tmp/tenant-a.json)
TENANT_B=$(jq -r '.data.tenants[0].tenant_id' /tmp/tenant-b.json)
```

List tenant A's projects — `200`:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  "$HOST/v1/tenants/$TENANT_A/projects" \
  -H "Authorization: Bearer $TOKEN_A"
# 200
```

Cross-tenant probe: A's token against B's tenant id — **404 by design, not 403**. A 403 would
confirm that the tenant exists; 404 leaves a non-member unable to tell.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' \
  "$HOST/v1/tenants/$TENANT_B/projects" \
  -H "Authorization: Bearer $TOKEN_A"
# 404
```

Idempotent replay: send the same `Idempotency-Key` and body twice. The first creates the project
(`201`); the second returns the recorded response with `Idempotent-Replay: true` and creates no
second project.

```bash
KEY="review-$SUFFIX"
for i in 1 2; do
  curl -sS -D - -o /dev/null -X POST \
    "$HOST/v1/tenants/$TENANT_A/projects" \
    -H "Authorization: Bearer $TOKEN_A" \
    -H 'Content-Type: application/json' \
    -H "Idempotency-Key: $KEY" \
    -d '{"name":"Reviewer Probe"}' \
    | grep -i '^idempotent-replay:' || true
done
# first call: no header; second call: idempotent-replay: true
# Render terminates TLS and lowercases header names, so match case-insensitively.
```

## Tests

```bash
export TEST_DATABASE_URL='postgres://app_rw:app_rw@localhost:5432/tenant_platform_test?sslmode=disable'
export TEST_MIGRATE_DATABASE_URL='postgres://postgres:postgres@localhost:5432/tenant_platform_test?sslmode=disable'
export TEST_REDIS_URL='redis://localhost:6379/1'
go test -race ./...
```

- 304 test functions across 15 packages, against a real Postgres and a real Redis — the isolation
  tests measure the policies Postgres actually applies, not a fake.
- Statement coverage is 51.5% module-wide; the request-path packages carry it — `httpx` 76%,
  `project` 85%, `ratelimit` 89%, `ssrf` 84%. The wiring packages (`cmd/…`, `config`, `db`, `audit`)
  report 0% here because the compose smoke test exercises them as binaries, not through Go tests.
- No test is skipped because a required dependency is missing: the suite fails and names the
  variable to set. Silently skipping an isolation suite is worse than a red build. The one
  conditional family is loud and by name — eighteen assertions verify the controls by reading the
  database as the owner (the negative control for RLS, the append-only trigger, and the migration
  runner) and skip with a reason when `TEST_MIGRATE_DATABASE_URL` is absent.
- `.github/workflows/ci.yml` is the reference run: `gofmt`, `go vet`, the migrations, the full suite
  under `-race`, `docker compose config`, and — in a third job — the deployed stack itself, started
  and exercised by the smoke script below.
- `scripts/smoke_compose.py` drives the deployed stack end to end: probes on both processes, a
  session, the rate-limit headers, an idempotent retry, the SSRF guard, tenant boundaries, and the
  metrics each process exposes. It runs against `docker compose up` and found three defects the Go
  suite did not — a blocked webhook target answered 500 instead of 400, session responses carried
  no permissions, and the worker's outbox-depth gauge did not exist while the queue was empty.
  Its tests are the regression tests for those; the script is what proves the wiring in the
  deployed binary.

## Measured, not asserted

`load/api.js` is a [k6](https://k6.io) workload and `load/results.json` is the run it produced. The
figures below come from that file, not from a console scroll.

**Workload:** 30 tenants, one virtual user each, four reads per iteration paced to 7 requests/second
per tenant — 210 rps nominal, **192 rps achieved** across a 30-second window. Writes run afterward in
a separate 20-second window at ~24 rps, so their latency cannot contaminate the read figures.

| Endpoint | avg | p95 | p99 |
|---|---:|---:|---:|
| `GET /v1/tenants/{id}/projects` | 20.4 ms | 38.5 ms | 46.2 ms |
| `POST /v1/tenants/{id}/projects` | 36.0 ms | 49.0 ms | 60.1 ms |
| `GET /v1/tenants/{id}/invoices` | 16.4 ms | 25.6 ms | 31.1 ms |
| `GET /v1/tenants/{id}/api-keys` | 13.1 ms | 18.8 ms | 22.5 ms |
| `GET /v1/me` | 11.2 ms | 22.4 ms | 31.5 ms |

6,250 requests, **0 failures**, every threshold in the script passed. `docs/DESIGN.md` targets
p95 < 150 ms for CRUD at 200 rps; the measured p95 is 38.5 ms at 192 rps.

**What this is not.** Every component ran on one 13th-gen i7 laptop: the API as a native Windows
binary, Postgres 16 and Redis 7 in Docker Desktop, all on loopback with no TLS and no network hop. It
bounds this application's own overhead and says nothing about a distributed deployment. The rate
limiter was held at 70% of each tenant's ceiling (7 of 10 rps) so no request was throttled — the
numbers measure the endpoints, not the limiter.

Reproduce with `make load-seed && make load` — or, where `make` is not installed, the two commands
those targets run:

```bash
go run ./cmd/loadseed -tenants 30 -out load/sessions.json
k6 run load/api.js
```

Seeding writes bearer tokens for the tenants it creates, so it is separate from the run: the
sessions expire with the access-token TTL, and `load/sessions.json` stays out of git.

## Decisions worth arguing about

| Decision | Why |
|---|---|
| [Transactional outbox, not a broker](docs/adr/ADR-001-transactional-outbox.md) | A broker client cannot join a Postgres transaction, so every arrangement either loses events or announces changes that rolled back. |
| [RLS as defence in depth](docs/adr/ADR-003-tenancy-and-rls.md) | The scope type is primary; RLS is the second gate that survives an application bug. |
| [Idempotency is database-primary](docs/adr/ADR-004-idempotency.md) | Redis is a lock, never the record: a cache that loses keys must not duplicate a payment. |
| [Signed keyset cursors](docs/adr/ADR-014-cursor-pagination.md) | `OFFSET` is silently wrong on a live table, and costs more the deeper a client pages. |
| [No token denylist](docs/adr/ADR-012-short-lived-tokens.md) | Access tokens carry identity only, so there is nothing per-request to revoke. |
| [Static RBAC map](docs/adr/ADR-009-static-authorization.md) | The role hierarchy is a property of the product, not tenant data. |

## Status

M0–M8 are implemented, tested, and committed: tenancy, authentication, projects, invoices,
idempotency, rate limiting, audit, webhooks, and API-key management. CI is green on `main`.

Deployment configuration is defined in [`render.yaml`](render.yaml) and the reviewer flow is
above; the instance URL is parameterized as `$HOST`, so the same sequence works after a redeploy.
Tracing is correlation-id propagation, not OpenTelemetry — no span is created or exported, and
[`docs/DESIGN.md`](docs/DESIGN.md) says so rather than implying otherwise.

Cost per request and uptime are deliberately absent: the placeholder has no traffic to measure,
and an invented number would be worse than a missing one.

## License

MIT — see [LICENSE](LICENSE).
