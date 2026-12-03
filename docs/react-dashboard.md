# React security dashboard

The dashboard uses React and TypeScript with Vite, Tailwind CSS, React Router,
TanStack Query, Recharts, and Lucide React. It renders the project's FastAPI
data. Browser test fixtures are confined to test files.

![Security Overview from disposable PostgreSQL verification data](dashboard-preview.jpg)

The screenshot shows the live app using a disposable database populated with
validation-set replays. These records demonstrate the workflow.

## Start locally on macOS

Use Node.js 22.12 or newer, the Python backend virtual environment, the
existing trusted model artifacts, and Docker Desktop. From the repository root:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
docker compose up -d --wait postgres
python -m alembic upgrade head
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001
```

In a second terminal, from the repository root:

```bash
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev
```

Open the printed local URL (normally `http://127.0.0.1:5173`).
`VITE_API_BASE_URL` sets the loopback development and preview proxy target.
The browser uses relative same-origin URLs through Vite, so FastAPI requires
no CORS changes. For another backend port, update `frontend/.env` and
restart Vite. For production, serve `frontend/dist` behind an authenticated
gateway that forwards `/api/v1`, `/health`, `/docs`, and `/openapi.json` to FastAPI and falls back to
`index.html` for client-side routes. Keep credentials out of Vite variables.
FastAPI does not currently implement analyst authentication, so bind both
development services to loopback and restrict access at the gateway.

## Pages and API coverage

| Page | Integration |
| --- | --- |
| Dashboard | Prediction, alert, incident and health APIs. Totals use server-side counts. Active alerts are open or investigating. The activity chart covers the latest 100 predictions. |
| Predictions | Model schema, single-record prediction submission and history. All 78 XGBoost inputs are supported in the form and JSON entry. |
| Network Traffic Analysis | CSV upload, PCAP diagnostics, manual prediction, API integration examples, and live collector availability. See the [CSV batch guide](csv-batch-prediction.md) and [PCAP guide](pcap-diagnostics.md). |
| Security Alerts | Filter and paginate the queue, look up an ID, inspect its prediction and status history, and follow incident links. Status editing awaits authorized analyst access. |
| Incidents | Filter and paginate incidents, inspect observed times and associated alert counts, and read correlation reasons. Host values and pseudonymous keys are excluded from the API. |
| Investigation Center | Select an incident and inspect its original alerts in observation order. Persisted evidence, investigation timelines and analyst notes are unavailable. |
| Explainable AI | Read the selected model identity, schema size and threshold. Stored SHAP explanations are unavailable in FastAPI. |
| Model Drift | Latest report, warning, source label, historical reports, and paginated PSI and KS comparisons. The API has no raw distribution bins. |
| Security Tools | Catalog of locally installed read-only MCP capabilities. The browser has no MCP transport or connection-health endpoint. |
| Settings | Model and database health and the development API configuration. |

The frontend lives in `frontend/src`. The API module defines typed responses
and an abortable request client. Shared table, badge, pagination, and error
components are used across the pages. The overview chart is loaded with the
overview route. The feature adds a backward-compatible optional
`prediction=0|1` filter to `GET /api/v1/predictions` for exact class totals.

## Verify

```bash
cd frontend
npm run typecheck
npm run lint
npm run format:check
npm test
npm run build
npx playwright install chromium
npm run test:e2e
```

For a live verification run, start the local services against a disposable,
migrated PostgreSQL database. Prepare an incident with related alerts and a
drift report, and set `DASHBOARD_LIVE_FLOW` to a local JSON file containing the
ordered feature object for one prepared row. Use
`DASHBOARD_EXTERNAL_SERVER=1 npm run test:e2e` with both servers already
running. Set `DASHBOARD_TEST_BASE_URL` if Vite uses a port other than 5173. The
live tests write prediction and batch records. The responsive keyboard test
uses controlled fixtures and runs without the live fixture paths.
