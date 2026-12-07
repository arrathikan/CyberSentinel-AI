# Live traffic diagnostics

CyberSentinel supports a local, operator-controlled passive collector. It uses
the system libpcap in a separate Python subprocess. The browser displays
recorded status, packet counters, recent completed flows, and session history.
Capture-based XGBoost inference is blocked. The saved artifact requires 78
historical CIC-IDS2017 features and the [PCAP compatibility findings](pcap-diagnostics.md#model-compatibility)
apply to live capture as well. CSV and manual predictions still run through
the existing model and security-event policies.

```mermaid
flowchart LR
    A["Authorized Ethernet or loopback interface"] --> B["Passive libpcap process"]
    B --> C["Bounded bidirectional flow table"]
    C --> D["Status, counters and flow diagnostics"]
    D --> E["FastAPI supervisor and PostgreSQL"]
    E --> F["Operator dashboard polling"]
    C --> G["Compatibility gate"]
    G --> H["Historical feature parity required"]
```

## Capture and aggregation

The collector supports Ethernet links and native DLT_NULL loopback framing
for direct IPv4 or IPv6 with TCP or UDP. The decoder shares the PCAP transport
parser and per-direction counters. VLANs, IP fragments, extension headers,
tunnels, and other protocols are outside scope. The first accepted packet sets
forward direction, and the unordered endpoint pair and transport protocol
identify the flow. RST or FIN in both directions closes TCP. A monotonic clock
tracks idle and active expiration. Final flow timestamps and durations are
derived from capture timestamps. New observations can begin another flow on
the same tuple after expiration or closure.

The dashboard reports packet counts, link-layer byte totals, duration,
termination, and directional completeness. Historical CIC feature values for
packet-length distributions, inter-arrival and active/idle distributions,
TCP flags, and bulk/subflow statistics have no verified live mapping. The
collector reports no ML scores, security alerts, incidents, SHAP explanations,
or inference latency for these observations. Live diagnostics do not create
prediction rows or insert samples into ML drift reports.

The worker requires a maintained system libpcap on macOS or Linux. The
permitted interface list is the intersection of explicit server configuration
and OS interface names. The capture process uses non-promiscuous mode and a
server-side capture filter. A 96-byte snapshot may include a packet prefix
beyond the headers. No packet bytes, addresses, or ports leave the subprocess
or enter the database. The collector uses no injection APIs. The backend
remains unprivileged and passes no application or database credentials to
the child. [libpcap](https://github.com/the-tcpdump-group/libpcap) ·
[libpcap capture statistics](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap_stats.3pcap)

## Run on macOS

Use the [macOS ChmodBPF guidance](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html)
if the approved operator lacks access to macOS BPF devices. Applying that
permission requires a system administrator. Keep the FastAPI process under
its regular account. The commands below limit verification to local TCP
traffic between loopback endpoints on a test port you control. Adjust the
allowlist and filter only for a network you are authorized to monitor.

From the repository root, with Docker Desktop running and the existing
trusted model artifacts under `models/`:

```zsh
test -d .venv || python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
test -f .env || cp .env.example .env
docker compose up -d --wait postgres
python -m alembic upgrade head
export APP_ENV=development
export LIVE_CAPTURE_INTERFACES=lo0
export LIVE_CAPTURE_EXPRESSION='tcp and host 127.0.0.1 and port 45671'
export LIVE_CAPTURE_TOKEN="$(openssl rand -hex 32)"
printf '%s' "$LIVE_CAPTURE_TOKEN" | pbcopy
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

In a second terminal:

```zsh
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev
```

Open [Live Monitoring](http://127.0.0.1:5173/traffic-analysis/live), paste the
operator token, choose the authorized interface, and click **Start monitoring**.
For a permission-enabled loopback check, start a local server in a separate terminal:

```zsh
fixture_dir=$(mktemp -d)
printf 'CyberSentinel loopback verification\n' > "$fixture_dir/index.html"
python3.13 -m http.server 45671 --bind 127.0.0.1 --directory "$fixture_dir"
```

Issue `curl --output /dev/null http://127.0.0.1:45671/` on the same host.
Then click **Stop monitoring** and end the test server. A denied capture
appears as a failed session with a permission message. The dashboard uses
authenticated polling every two seconds, recovers after a connection returns,
and keeps prior sessions available after Stop or an automatic time limit.

## API and storage

All endpoints are under `/api/v1/monitoring`. Capture requires development mode,
a separate bearer token, and loopback. Use one local API worker. A session
belongs to the configured credential that created it. Rotating that token
removes access to prior sessions from the new credential. The dashboard
keeps the token in memory for the current view.

| Route | Operation |
| --- | --- |
| `GET /interfaces` | List configured interfaces available on the host. |
| `POST /start` | Start with `{"interface":"lo0"}`. A duplicate start for the same active interface returns the existing session. |
| `POST /stop` | Stop with `{"session_id":1}`. |
| `GET /status` | Read the latest session and the model compatibility decision. |
| `GET /sessions` | List monitoring history using `limit` and `offset`. |
| `GET /sessions/{session_id}` | Retrieve the operator's persisted diagnostic session. |
| `GET /events?session_id=1` | Page through recent completed flow diagnostics. |

Migration `0011_monitoring_sessions` creates a single table with a unique
active capture slot, operator identity hash, session timestamps and status,
model and extractor identity, cumulative stats, and bounded sample history.
The worker emits roughly one sample per second. Each row holds up to 60 recent
interval samples and 20 recent completed flows. Logs audit start and stop by
session ID. History is pruned on start by age and to a maximum of 200 total
sessions. A crashed or disconnected worker closes or expires its session.
Worker output is a bounded diagnostic pipe. If the consumer slows down, the
pipe applies backpressure and libpcap can report kernel drops when supported.

| Setting | Default |
| --- | --- |
| `LIVE_CAPTURE_INTERFACES` | Empty, capture disabled |
| `LIVE_CAPTURE_EXPRESSION` | `tcp or udp` |
| `LIVE_CAPTURE_IDLE` | 30 seconds |
| `LIVE_CAPTURE_ACTIVE` | 120 seconds |
| `LIVE_CAPTURE_DURATION` | 300 seconds, maximum 900 |
| `LIVE_CAPTURE_BATCH` | 128 packets per loop, maximum 256 |
| `LIVE_CAPTURE_RETENTION_HOURS` | 168 hours |

The active table is capped at 512 flows. At capacity, packets requiring new
entries are counted separately. Each batch yields for 20 ms. New sessions
are limited to six per minute across the deployment. Kernel drop counters
depend on the platform and are separate from application flow-table drops.
The worker closes on Stop, standard-input closure, or its deadline. The
supervisor stops stalled children and expires abandoned reservations.

## Verification and limits

Local verification loaded the existing XGBoost artifact with 78 features.
The real macOS test listed the authorized `lo0` interface, attempted to open
it, and persisted the `capture_permission_denied` status. Live packet rate,
flow coverage, and successful real capture-to-diagnostics processing remain
unverified on this host. Recorded packet fixtures test bidirectional grouping,
time units and flow expiration. The lifecycle test substitutes a controlled
subprocess and the browser fixture verifies sample display and reconnect.
In a local CPU-only benchmark, 40,000 replayed reference frames processed
in 0.123 seconds with 20 recent summaries retained. This excludes live
capture, kernel drops, IPC, and database I/O.

Run `python -m pytest -q` from the repository root with a fresh migrated
`STEP9C_TEST_DATABASE_URL` for PostgreSQL coverage. From `frontend` run
`npm test`, `npm run lint`, `npm run format:check`, `npm run typecheck`,
`npm run build`, and `npm run test:e2e`. For the actual loopback browser check,
set `DASHBOARD_EXTERNAL_SERVER=1` and `DASHBOARD_MONITORING_TOKEN_FILE` to a
private file with the current token, and run `npm run test:e2e -- monitoring.spec.ts`.
