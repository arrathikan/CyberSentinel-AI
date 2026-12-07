# Threat intelligence enrichment

Authorized local analysts can look up a verified public IP or eligible domain
from **Threat Intelligence**, or open that page from an alert, incident, or
the Investigation Center. Predictions retain model features and pseudonymous
flow or correlation identifiers. The analyst obtains the indicator from an
authorized source and optionally links the result to the security record.

## Providers

| Provider | Indicators | Stored provider data | Default outbound budget |
| --- | --- | --- | --- |
| AbuseIPDB Check v2 | Public IPv4 and IPv6 | Abuse confidence, report count, distinct reporters, report window, last report time, country, ISP and usage type when present | 250 per rolling day |
| VirusTotal v3 | Public IPv4, IPv6 and exactly allowlisted domains | Community reputation, analysis counts, last analysis time and bounded categorization when present | 250 per rolling day and four per minute |
| GreyNoise Community | Routable public IPv4 | Classification, Noise and RIOT flags | 40 per rolling week |

Provider counts and scores describe their own datasets. They remain contextual
evidence and should be corroborated. A missing record leaves reputation
unknown. Every observation carries provider and fetch timestamps where
available, a local source reference and a provider report link.

VirusTotal documents that report queries can scan an indicator and place it
in the public dataset. Both a deployment opt-in and an explicit per-query
publication confirmation are required. The adapter sends only GET report
requests. It never calls file submission, URL submission, or rescan endpoints.
The Public API is for eligible research use under VirusTotal's restrictions.
Check the license and account quotas for the intended use before enabling the
key. GreyNoise Community quotas are shared with its Visualizer.
[AbuseIPDB API](https://docs.abuseipdb.com/), [AbuseIPDB terms](https://www.abuseipdb.com/legal),
[VirusTotal IP reports](https://docs.virustotal.com/reference/ip-info),
[VirusTotal domain reports](https://docs.virustotal.com/reference/domain-info),
[VirusTotal account restrictions](https://docs.virustotal.com/reference/public-vs-premium-api),
[GreyNoise Community API](https://docs.greynoise.io/docs/using-the-greynoise-community-api),
[GreyNoise terms](https://www.greynoise.io/terms).

## macOS setup

From the repository root with Docker Desktop running and the selected model
available:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
docker compose up -d --wait postgres
export APP_ENV=development DEBUG=false THREAT_INTEL_ENABLED=true
export THREAT_INTEL_OPERATOR_TOKEN="$(openssl rand -hex 32)"
python -m alembic upgrade head
```

Store provider keys in your ignored backend `.env` or export them in the
backend terminal. Set `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY` or
`VIRUSTOTAL_API_KEY` for your eligible provider account. For VirusTotal
add `VIRUSTOTAL_ALLOW_PUBLICATION=true` and set `VIRUSTOTAL_ACCOUNT_MODE`
to `research` or `licensed` as permitted by the account. To enable domain
queries, set `THREAT_INTEL_PUBLIC_DOMAINS` to a comma-separated list of exact
public hostnames authorized for sharing. Wildcards are unsupported. Set
`THREAT_INTEL_DENY_CIDRS` for internal IPv4 or IPv6 ranges that use public space.
The application does not resolve domain inputs. Administrators must verify
that approved domains are public and eligible for disclosure.

Use the generated operator token from the backend terminal when prompted by
the dashboard. It is a shared local credential with access to the entire
retained history. Configure individualized authorization and tenant scoping
before exposing such a capability outside the local operator setup.

```bash
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open [the local dashboard](http://127.0.0.1:5173/threat-intelligence). Connect the
analyst view, choose a configured provider, enter an indicator, and confirm
disclosure. Open **Threat intelligence for this alert** or **Threat
intelligence for this incident** to attach the result to that record.
Incident history includes observations linked to member alerts.

## API and storage

All routes require development mode, the explicit enable flag, a dedicated
bearer token and a local connection.

| Method and route under `/api/v1/threat-intelligence` | Purpose |
| --- | --- |
| `GET /providers` | Provider capabilities, configuration and known cooldown |
| `POST /lookup` | Lookup with `indicator`, `provider`, and `authorize_external_lookup`. For VirusTotal also supply `authorize_publication`. Optional `context` has `kind` (`alert` or `incident`) and numeric `id`. Supply a unique `providers` list instead of `provider` for explicit multi-provider requests and individual outcomes. |
| `GET /indicators/{indicator_id}` | Page of observations for a stored indicator |
| `GET /incidents/{incident_id}` | Paginated observations for an incident and its alerts |
| `GET /observations` | Paginated global or context-filtered history |
| `GET /observations/{observation_id}` | One retained observation |

Provider outcomes include `found`, `no_record`, `rate_limited`,
`provider_auth`, `unavailable` and `invalid_response`. Invalid indicator and
consent requests are rejected before outbound lookup. A multi-provider
request retains completed results even when another provider is unavailable.

Migration `0012_threat_intelligence` adds `threat_indicators` for unique
normalized values, `threat_intel_observations` for provider results and budget
reservations, and `threat_intel_links` for alert or incident associations.
Positive and negative cache TTLs are configurable through
`THREAT_INTEL_CACHE_SECONDS` and `THREAT_INTEL_NEGATIVE_CACHE_SECONDS`.
Defaults are one hour and 15 minutes. History retains stale results and hides
observations after 30 days. Subsequent valid lookup attempts prune expired
rows and orphan indicators. Failed calls keep budget accounting without
saving the indicator. Saved public values remain sensitive database records.

Each provider has one concurrent request lease per database, provider-specific
rolling budgets and a per-minute ceiling. The
`THREAT_INTEL_*_MAX_REQUESTS` and `THREAT_INTEL_VIRUSTOTAL_REQUESTS_PER_MINUTE`
settings in `.env.example` let deployments apply lower account limits or
licensed VirusTotal allowances. Provider `Retry-After` values set a cooldown,
with bounded fallback behavior. The adapters use fixed HTTPS destinations
and a seven-second deadline. They do not follow redirects, retry requests
automatically, or request connections to submitted indicators. Audit events
record outcome and context type without keys or raw values. Treat retained
results and provider labels as untrusted evidence.

## MCP and LangGraph

Follow the [MCP reader setup](mcp-security-tools.md) and grant the optional
scope and table permissions below. Only grant the scope to authorized clients
permitted to view stored provider data.

```sql
GRANT SELECT ON threat_indicators, threat_intel_observations, threat_intel_links
TO cyberagent_mcp;
```

```bash
export SECURITY_MCP_SCOPES=incidents,threat_intelligence
```

`lookup_ip_reputation` and `lookup_domain_reputation` read up to ten retained
observations. `get_incident_threat_intelligence` reads a bounded page of
linked records. These tools only read PostgreSQL and cannot consume external
provider quotas. With the scope enabled, the
[LangGraph workflow](langgraph-investigation.md) adds up to ten timestamped
summaries and local references to its report. It does not include raw
indicator values and can finish when the MCP capability returns no evidence
or is unavailable. Investigation reports keep point-in-time summaries, so
their references may outlive the cached records.

## Verification

Automated tests use mocked provider responses with no real quota consumption.
The PostgreSQL tests cover migrations, indicator deduplication, caching,
incident associations, and scoped MCP and LangGraph reads. Playwright covers
approval, provider availability, and rendering saved results.

```bash
python -m pytest -q backend/tests/test_threat_intelligence.py \
  backend/tests/test_security_mcp.py backend/tests/test_investigations.py
cd frontend
npm run test:e2e -- tests/threat-intelligence.spec.ts
```

Set `STEP9C_TEST_DATABASE_URL` to a migrated disposable PostgreSQL database
with permission to provision an MCP test role for database integration tests.
An authenticated real-provider demonstration needs a suitable account key and
an indicator approved for disclosure. The integration performs no automatic
lookup on CSV or capture ingestion and never triggers a security response.
