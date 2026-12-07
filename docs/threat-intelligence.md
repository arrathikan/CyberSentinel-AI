# Threat intelligence enrichment

Authorized local analysts can look up a verified public IP from the Threat
Intelligence page or open that page from an alert, incident, or the Investigation
Center. The current inference and diagnostics paths keep pseudonymous correlation
or flow identifiers. The trained feature vector does not include recoverable IPs
or domains. The analyst enters an IP from an authorized source and decides
whether to link the resulting observation to a security record. Domain lookups
and automatic enrichment are outside the current implementation.

## Providers and interpretation

| Provider | Supported indicators | Saved fields | Local outbound budget |
| --- | --- | --- | --- |
| AbuseIPDB Check | Public IPv4 and IPv6 | Abuse confidence score, number of reports, 30-day report window | 250 per rolling 24 hours |
| GreyNoise Community | Routable public IPv4 | Classification, Noise and RIOT flags. A validated missing-record response is saved separately. | 40 per rolling 7 days |

AbuseIPDB summarizes community reports. GreyNoise summarizes its own observations
and classifications. Coverage, collection windows, and report freshness vary.
A reputation result is contextual evidence. A missing record does not establish
that an address is safe, and a high score does not establish a particular
security event. Review provider account and data-use terms before enabling
their keys. Keep observations and reports within the authorized account's
permitted use and audience. The Community quota includes GreyNoise Visualizer
use, so the upstream provider may throttle requests below the local cap.
GreyNoise requires an eligible account for a Community API key.
[AbuseIPDB API](https://docs.abuseipdb.com/), [AbuseIPDB terms](https://www.abuseipdb.com/legal),
[GreyNoise Community API](https://docs.greynoise.io/docs/using-the-greynoise-community-api),
[GreyNoise terms](https://www.greynoise.io/terms).

## macOS setup

From the repository root, with Docker Desktop ready and the repository's
selected model available:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
docker compose up -d --wait postgres
export APP_ENV=development DEBUG=false THREAT_INTEL_ENABLED=true
export THREAT_INTEL_OPERATOR_TOKEN="$(openssl rand -hex 32)"
python -m alembic upgrade head
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

Set the database variables in your ignored `.env` if using customized Compose
credentials. Set `ABUSEIPDB_API_KEY` and/or `GREYNOISE_API_KEY` in that backend
environment before starting FastAPI. Set `THREAT_INTEL_DENY_CIDRS` to a
comma-separated list of internal address ranges that use globally routed
space. Use the generated operator token from the backend terminal in the
dashboard's analyst form. Provider keys belong in the backend environment
only. Keep both services bound to loopback for this local operator workflow.
The bearer token grants shared access to all retained observations. It does
not identify individual analysts or provide tenant isolation.

Start the dashboard in a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open [the local dashboard](http://127.0.0.1:5173/threat-intelligence). Connect the
analyst view, select a configured provider, enter one public IP, and confirm
disclosure. Open **Threat intelligence for this alert** or **Threat
intelligence for this incident** to link a lookup to that record. Incident
history includes observations attached to its member alerts. When a new
investigation report is saved, it can include up to ten linked observations
with provider, retrieval time and evidence reference. The deterministic
LangGraph workflow and MCP calls do not initiate external lookups. The report
omits the lookup IP and keeps its evidence summary as a point-in-time finding.

## API and storage

All routes require development mode, the explicit enable flag, a dedicated
bearer token and a local connection.

| Method and route under `/api/v1/threat-intelligence` | Purpose |
| --- | --- |
| `GET /providers` | Provider capabilities and configured status |
| `POST /lookups` | Submit `indicator`, `provider` and boolean `authorize_external_lookup`. Optional `context` contains `kind` (`alert` or `incident`) and numeric `id`. |
| `GET /observations` | List retained results with `limit`, `offset` and optional paired `context_kind`, `context_id` |
| `GET /observations/{observation_id}` | Read one retained observation by its ID |

A provider outcome can be `found`, `no_record`, `rate_limited`,
`provider_auth`, `unavailable` or `invalid_response`.
Only the first two produce an evidence record. The lookup response also
reports cache use and an available retry interval.

Migration `0012_threat_intelligence` adds `threat_intel_observations` for
normalized results, timestamps, and budget reservations, and
`threat_intel_links` for deduplicated alert or incident links. Successful
lookups cache for one hour and validated missing records for 15 minutes.
History distinguishes cache freshness from retrieval time. It hides records
after 30 days, and subsequent valid lookup attempts prune those rows and their
links. Failed calls and abandoned attempts keep no indicator in the budget
ledger. The database keeps saved public IPs in plaintext for authorized
analyst access. Treat the database and its backups as sensitive. Previously
saved reports keep their redacted summaries and evidence references under the
investigation retention policy. A reference may outlive the source row.

Only the normalized, approved public IP is disclosed to the selected
provider. The backend rejects private, loopback, shared, link-local,
multicast, reserved, scoped, and embedded addresses. Fixed HTTPS endpoints,
disabled redirects, a seven-second provider deadline, a 64 KiB response
ceiling, and a 2 KiB request ceiling limit each lookup. PostgreSQL coordinates
one outstanding lookup per provider, rolling budgets, and a short-term burst
limit. These limits are per database. A cache hit does not send a request.
Lookups neither modify model inputs nor trigger security actions.

## Verification

The backend suite uses documented provider response fixtures and a disposable
PostgreSQL database. It exercises address and access policy, fixed HTTPS
request shapes, caching, cooldown, context links, retention, and persistence
in an actual investigation report. Playwright covers the approval form,
the unavailable state, and an optional loopback connection with both provider
keys unset. An authenticated external lookup requires an account key and an
indicator authorized for disclosure.

```bash
python -m pytest -q backend/tests/test_threat_intelligence.py
cd frontend
npm run test:e2e -- tests/threat-intelligence.spec.ts
```

Provide `STEP9C_TEST_DATABASE_URL` pointing at a migrated disposable
PostgreSQL database to exercise the actual PostgreSQL locking and persistence
paths.
