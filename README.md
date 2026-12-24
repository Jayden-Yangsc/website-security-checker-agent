# Website Security Checker — Agent Edition

[![CI](https://github.com/Jayden-Yangsc/website-security-checker-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Jayden-Yangsc/website-security-checker-agent/actions/workflows/ci.yml)

A full-stack, defensive website security checker upgraded to an **agent
architecture**: instead of a fixed pipeline, a model decides which checks
to run, calls them as tools, reads the observations, and writes the final
summary. The score itself always comes from deterministic rules — the
model never invents numbers.

> Defensive only: this tool reads public response headers and the TLS
> certificate. It does not
> perform vulnerability scanning, port scanning, login attempts or any
> bypass. Only scan sites you own or are authorised to check.

## Classic edition vs agent edition

| | Classic ([website-security-checker](https://github.com/Jayden-Yangsc/website-security-checker)) | Agent (this repo) |
|---|---|---|
| Flow | Fixed pipeline: fetch once, evaluate everything | Agent loop: model picks tools step by step |
| Endpoint | `POST /api/scan` | `POST /api/agent-scan` (classic endpoint kept for comparison) |
| Output | Score + per-check results | Tool-call **trace** + report (score, grade, checks, recommendations, model summary) |
| Model | None | Mock model out of the box; Anthropic or OpenAI with an API key |
| Scoring | Deterministic rules | Same deterministic rules, assembled from tool observations |

## How the agent works

```text
User submits URL
      |
      v
SSRF guard (fail fast on private/reserved targets)
      |
      v
+---------------------------------------------------------------+
| Agent loop (max 8 steps, 60s deadline)                        |
|                                                               |
|   model.decide(history, tools)                                |
|        |                                                      |
|        +-- tool_call --> execute tool --> observation --+     |
|        |                                                |     |
|        +-- final ------> summary                        v     |
|                                              history += obs   |
+---------------------------------------------------------------+
      |
      v
Report assembled from observations + full trace returned to the UI
```

Tools (each one reuses the classic scanner, so the SSRF guard runs on the
initial URL and every redirect hop; the underlying fetch is cached per
run, so five tool calls cost one request plus one TLS handshake):

- `check_https` — final URL served over HTTPS?
- `check_tls_certificate` — certificate expiry, days remaining, issuer and
  hostname validation
- `check_redirects` — redirect chain, HTTP → HTTPS?
- `check_security_headers` — HSTS, CSP, clickjacking protection,
  X-Content-Type-Options, Referrer-Policy (+ overall score/grade)
- `check_cookies` — Secure / HttpOnly / SameSite flags

Safety boundaries that hold regardless of what the model asks:

- Tools only inspect the **exact URL the user submitted**; a tool call
  naming any other URL is refused and the refusal is fed back as an
  observation.
- SSRF guard rejects localhost, `.local`/`.internal`, and any hostname
  resolving to a private/reserved IP (including `169.254.169.254` and
  IPv4-mapped IPv6); redirects are followed manually (max 5), re-validated
  per hop, timed out after 8s, body discarded unread.
- The scanner's own HTTP request does not enforce TLS validation, so a
  site with an expired or self-signed certificate still gets a full report
  (with the TLS check failed) instead of a connection error.
- Loop guardrails: max steps (`AGENT_MAX_STEPS`, default 8), overall
  deadline (`AGENT_TIMEOUT_MS`, default 60000), unknown tools and tool
  errors become observations instead of crashes.
- Per-IP rate limiting and concurrency caps (agent scans capped hardest —
  10 / 15 min / IP by default — because they can spend real LLM tokens;
  429 + `Retry-After`, configurable via `*_RATE_LIMIT_*` env vars).
  Counters are in-memory per instance; `TRUST_PROXY` must only be enabled
  behind a proxy you control.

## Tech stack

- Frontend: React + Vite (agent/classic mode toggle, trace timeline)
- Backend: Node.js + Express
- Agent: hand-rolled loop, no framework; provider adapters for Anthropic
  and OpenAI tool-calling APIs, plus a deterministic mock model
- Database: MySQL (optional scan history incl. agent traces; schema in
  `server/database/schema.sql`)
- Tests: Node.js built-in test runner (`node --test`)

## Setup

Prerequisites: Node.js 20+.

```bash
# Backend
cd server
cp .env.example .env   # optional: add an API key (see below)
npm install
npm run dev            # http://localhost:5000

# Frontend (new terminal)
cd client
cp .env.example .env
npm install
npm run dev            # http://localhost:5173
```

### Mock mode (default, zero config)

With no API key configured, a deterministic mock model drives the full
loop — same trace shape, same report. Clone, install, scan. This is also
what the test suite runs against.

### Real model mode

Set one key in `server/.env`:

```bash
ANTHROPIC_API_KEY=sk-ant-...     # uses ANTHROPIC_MODEL (default claude-sonnet-4-5)
# or
OPENAI_API_KEY=sk-...            # uses OPENAI_MODEL (default gpt-4o-mini)
```

`AGENT_PROVIDER=auto|mock|anthropic|openai` forces a provider; `auto`
prefers Anthropic, then OpenAI, then mock. Keys stay server-side and are
never sent to the browser.

## API

```bash
# Agent scan: trace + report
curl -X POST http://localhost:5000/api/agent-scan \
  -H 'content-type: application/json' \
  -d '{"url":"https://example.com"}'

# Classic scan (kept for comparison)
curl -X POST http://localhost:5000/api/scan \
  -H 'content-type: application/json' \
  -d '{"url":"https://example.com"}'
```

When MySQL history is configured (apply `server/database/schema.sql`, then
uncomment the `DB_*` settings in `server/.env`), both endpoints store the
scan — agent scans include the full tool-call trace — and the response
carries `historyId`/`historySaved`. Recent scans are listed in the UI and
via `GET /api/history?limit=10`; `GET /api/history/:id` returns one stored
scan. Without a database everything still runs, and a database failure
never fails a scan.

## Tests

```bash
cd server && npm test     # agent loop, step cap, timeout, SSRF, scoring
cd client && npm run build
```

GitHub Actions CI runs the backend tests (forced mock mode, so it never
calls a real LLM API), builds the frontend and applies the MySQL schema
twice on every push to `main` and on pull requests. 28 backend tests pass
without a database; a MySQL integration test runs when TEST_DB_* is set.

## Project structure

```text
client/   React frontend (Vite)
server/   Express API
  agent/    agent loop, tool definitions/executors, model adapters
  routes/   /api/scan, /api/agent-scan and /api/history
  db/       MySQL scan-history layer
  middleware/ rate limiting and concurrency caps
  utils/    SSRF guard, defensive scanner, deterministic checks
  tests/    unit tests (mock model, no network dependency)
  database/ MySQL schema
docs/     database design
```

## Roadmap

1. Streaming trace to the UI (SSE) so steps appear live
