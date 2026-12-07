# Read-only MCP security tools

The Model Context Protocol (MCP) lets a local client discover typed tools and
read structured results. CyberSentinel uses it to give analysts and future
agent integrations access to the same persisted records used by FastAPI.
The server uses the official Python SDK 2.3.0 over stdio. The client launches
a child process, negotiates the protocol, validates arguments and structured
outputs, and closes the session and process. FastAPI remains a separate app.

## Tools

| Tool | Inputs | Structured result | Scope |
| --- | --- | --- | --- |
| `get_incident` | `incident_id` | Incident status, severity, UTC times, alert count, source URNs | `incidents` |
| `list_incident_alerts` | `incident_id`, `limit`, `offset` | Page of original alerts, prediction IDs and scores, observed times, correlation reasons, and source URNs | `incidents` |
| `get_alert` | `alert_id` | Original alert, prediction summary, optional incident, and source URNs | `incidents` |
| `search_incidents` | `start`, `end`, optional `status`, `severity`, `limit`, `offset` | Paginated incident summaries by last-seen time | `incidents` |
| `get_model_info` | None | Local selected model name, version, artifact SHA-256, feature count and threshold | `models` |
| `get_prediction` | `prediction_id` | Stored label, score, threshold, model metadata, and creation time | `models` |
| `get_drift_summary` | None | Latest stored aggregate report and warnings for the selected artifact and configured drift source | `models` |
| `lookup_ip_reputation` | `ip` | Up to ten saved public IP observations and evidence references | `threat_intelligence` |
| `lookup_domain_reputation` | `domain` | Up to ten saved domain observations and evidence references | `threat_intelligence` |
| `get_incident_threat_intelligence` | `incident_id`, `limit`, `offset` | Saved observations linked to an incident and its alerts | `threat_intelligence` |

IDs are positive 32-bit integers. Pages default to 20 and allow 1–50 rows and
offsets up to 10,000. Searches require a half-open ISO 8601 window with timezone
offsets, up to 31 days. Tool discovery includes machine-readable input and
output schemas. Source URNs identify database records and carry no file or
network-fetch semantics.

The tools `get_incident_timeline`, `get_incident_evidence`,
`search_evidence`, `get_recent_logs`, `get_related_flows`,
`summarize_log_statistics`, and `get_prediction_explanation` return
`{"status":"unsupported","message":"…"}`. The repository has no persisted
investigation timeline, evidence, SHAP explanation store, or authorized live
log source. A test-only synthetic log adapter in `test_security_mcp.py`
exercises host, time, and size bounds. The operational server never calls it.

## Access and PostgreSQL

Run under a trusted local account. The launching process and OS account define
the stdio trust boundary. Scopes default to disabled and are operator
configuration, with no per-user or per-tenant access model. Give subprocess
access only to clients authorized to read the configured scopes. PostgreSQL
tools require a separate `SECURITY_MCP_DATABASE_URL` and open an explicit
read-only transaction. Connections time out after three seconds, statements
after two seconds, and the client defaults to a ten-second read timeout.
Audit records use stderr and include tool name and outcome. Tool results and
arguments, credentials, and internal database errors are excluded from audit
records. Treat descriptions, reasons, and other structured result fields as
untrusted data when presenting them to an agent.

From the repository root on macOS, with Docker Desktop running:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
docker compose up -d --wait postgres
python -m alembic upgrade head
docker compose exec postgres psql -U cyberagent -d cyberagent_db
```

As the local database administrator, create a dedicated role. Adjust the
database and role names for your environment. Choose a URL-safe password
and enter it at the password prompt.

```sql
CREATE ROLE cyberagent_mcp LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
\password cyberagent_mcp
GRANT CONNECT ON DATABASE cyberagent_db TO cyberagent_mcp;
GRANT USAGE ON SCHEMA public TO cyberagent_mcp;
GRANT SELECT ON predictions, security_alerts, incidents, incident_alerts,
    drift_references, drift_reports, drift_feature_results TO cyberagent_mcp;
ALTER ROLE cyberagent_mcp SET default_transaction_read_only = on;
\q
```

Check inherited grants on your deployment as well. The MCP role needs only
the listed reads. It requires no drift sample access, migrations, ownership,
or write grants. Configure the URL privately through environment variables
or the ignored `.env` file.

```bash
read -rs 'mcp_password?MCP database password: '
printf '\n'
export SECURITY_MCP_DATABASE_URL="postgresql+psycopg://cyberagent_mcp:${mcp_password}@127.0.0.1:5433/cyberagent_db"
unset mcp_password
export SECURITY_MCP_SCOPES=incidents,models
python -m backend.app.mcp_client.security_client
python -m backend.app.mcp_client.security_client --incident-id 10
```

Use an existing incident ID from this database. The demo command manages its
own server process. To configure another trusted MCP host, point its stdio
command at the project interpreter with these arguments, using the repo root
as its working directory and providing the same environment:

```bash
python -m backend.mcp_servers.server
```

A successful example from disposable PostgreSQL returns the following fields:

```json
{
  "id": 10,
  "title": "Synthetic fixture",
  "severity": "critical",
  "status": "open",
  "related_alert_count": 1,
  "source_references": ["urn:cybersentinel:incident:10"]
}
```

Run `python -m pytest -q` for local tests. Set
`STEP9C_TEST_DATABASE_URL` to a migrated, disposable PostgreSQL database with
permission to provision a test role to cover PostgreSQL tool reads, denied
writes, and statement timeout. The fixture inserts explicitly synthetic
records and verifies the read-only tools leave them intact.

The optional `threat_intelligence` scope requires the table grants in the
[threat intelligence guide](threat-intelligence.md). These tools read saved
records only. LangGraph can reference linked observations through this scope
without sending indicators to external providers.
