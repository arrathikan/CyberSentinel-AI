# LangGraph security investigation

CyberSentinel runs a bounded deterministic review of one stored incident with
LangGraph 1.2.25. The workflow works without a model provider, AI API key, or
external tracing service. Optional LLM reasoning remains planned.

```mermaid
flowchart LR
    S[Start] --> T[Triage]
    T -->|Incident verified| E[Collect evidence]
    T -->|Incident unavailable| F[Persist failure]
    E --> C[Correlate stored alerts]
    C --> A[Analyze observations]
    A --> R[Generate and persist report]
    F --> Z[End]
    R --> Z
```

| Stage | Behavior |
| --- | --- |
| Triage | Read the incident over MCP and verify its identity. Use stored incident severity to assign urgent review for high and critical incidents. |
| Evidence | Read up to 20 ordered members, their detection scores and observation times. Verify one representative prediction through the original alert. Check live logs, timeline and evidence capabilities. |
| Correlation | Cite persisted membership. The workflow makes no additional host or cross-incident association claims. |
| Analysis | Record what the stored detections establish, with prediction URNs. Keep generated interpretations, limitations and recommended analyst actions distinct. |
| Report | Save the structured result, evidence gaps, source URNs, and generation timestamp. |

The typed LangGraph state holds the investigation and incident IDs, normalized
incident and alert evidence, optional representative prediction, findings, gaps,
and the final report or a safe failure message. It excludes raw telemetry,
arbitrary log text, secrets and MCP response payloads. Each observed finding
cites original records. Detection scores express model output. Independent
telemetry is needed to confirm an attack.

## Persistence and execution

Migration `0007_investigations` adds `investigations` with an incident foreign key,
status, request key, timestamps, events, failure message and structured report.
The execution event list is a timeline of stages that actually completed.
External incident event timelines, evidence metadata, and stored SHAP explanations
remain unavailable. A partial unique index enforces one running investigation per
incident. The report and its terminal event commit together.

The start request runs the graph inline with a 24-second execution deadline,
an eight-step recursion limit, a four-second per-tool timeout, and one retry
for transient reads. It returns the persisted state when execution finishes.
Another authorized request can read progress as stages commit. This is a
bounded request-driven workflow. Completed stages persist across process exits.
A process stop can leave a running row until the next start request after its
two-minute lease, which marks the old run failed. Replay the same UUID to read
its outcome or use a fresh UUID to explicitly start another run. In-flight
graph state is not resumed. There is no background worker or human-response stage.

## Protected endpoints

Every route requires `Authorization: Bearer <operator-token>`. The feature is
disabled until a 32–128 character URL-safe operator token is configured. This
shared operator credential is scoped to investigation routes and grants access
to every investigation in the current deployment. Use loopback development or
an authenticated HTTPS gateway for operator identity, distribution, rotation,
rate limiting and auditing. The browser holds the supplied credential only
while the selected incident's investigation view is open.

| Route | Result |
| --- | --- |
| `POST /api/v1/incidents/{incident_id}/investigate` | Starts a bounded run. Supply a UUID `Idempotency-Key`. Returns 201 for a new execution or 200 for the same key. A different key while an execution is active returns 409. |
| `GET /api/v1/investigations/{investigation_id}` | Status, executed stages and optional structured report. |
| `GET /api/v1/investigations/{investigation_id}/report` | Report, or 409 while unavailable. |
| `GET /api/v1/incidents/{incident_id}/investigations?limit=20&offset=0` | Paginated summaries, newest first. |

PostgreSQL reads use the existing local stdio MCP client with only the
`incidents` scope, a separately configured reader role, and query timeouts.
The MCP role needs SELECT on `incidents`, `incident_alerts`, `security_alerts`,
and `predictions`. The workflow makes fixed, validated calls. Tool output
cannot select a tool or execute an action. LangSmith tracing is disabled for
the graph. With the optional `threat_intelligence` reader scope, an enrichment
node reads up to ten [analyst-attached reputation observations](threat-intelligence.md)
for the incident or its alerts. The report includes timestamped summaries and
local references, with the indicator values omitted. The graph continues
when observations are missing or the capability is unavailable. It makes no
external provider lookup.

## macOS setup and verification

Run from the repository root with Docker Desktop running. Supply a private
`SECURITY_MCP_DATABASE_URL` following the [reader role setup](mcp-security-tools.md).
Use an operator token kept in your shell or ignored `.env`. For a new local
test token, use `openssl rand -hex 32`. The following backend terminal reads
both values without echoing them:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
docker compose up -d --wait postgres
python -m alembic upgrade head
read -rs 'SECURITY_MCP_DATABASE_URL?MCP reader URL: '; printf '\n'
read -rs 'INVESTIGATION_ADMIN_TOKEN?Operator token: '; printf '\n'
export SECURITY_MCP_DATABASE_URL INVESTIGATION_ADMIN_TOKEN
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

Start the dashboard in a second terminal:

```bash
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev
```

Open `http://127.0.0.1:5173/investigation`, select an authorized existing
incident, connect with the operator token, and select **Start investigation**.
The page shows execution events, observed member alerts, sourced findings,
gaps and guidance for human review.

Run `python -m pytest -q` from the repository root. To include PostgreSQL and
stdio integration tests, set `STEP9C_TEST_DATABASE_URL` to a disposable,
migrated database that can provision an isolated reader role. Frontend checks
use `npm run typecheck`, `npm run lint`, `npm test`, and `npm run build` from
the frontend directory. For the live browser test, use the disposable services
and set `DASHBOARD_EXTERNAL_SERVER=1` and
`DASHBOARD_INVESTIGATION_TOKEN_FILE` to a private file containing the test
credential. A single seeded incident with a related alert is expected by the
live test. Run `npm run test:e2e`.

The verified browser demonstration used validation-set flow replays on
disposable PostgreSQL. The deployed 78-feature XGBoost model generated the
persisted detections. The graph read the grouped incident via MCP, saved an
execution timeline and a source-referenced report with status
`completed_with_gaps`, and the dashboard displayed the stored report. The run
reviewed 12 alerts, cited 25 source references, and recorded six execution events.
