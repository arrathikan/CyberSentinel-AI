# PCAP capture diagnostics

Choose **Network Traffic Analysis → PCAP File Upload** to inspect an authorized
capture. Version 1.0.0 of the CyberSentinel capture inspector runs on macOS
and Linux with the existing Python environment. Uploads produce a persisted
`incompatible` analysis with packet counts, paginated flow diagnostics, and
an export. This release supports capture inspection only.

## Model compatibility

The configuration selects XGBoost, and the saved artifact and estimator agree
on all 78 ordered inputs. `GET /api/v1/model-info` returns their exact names,
order, and threshold. The repository's preprocessing report records
`Wednesday-workingHours.pcap_ISCX.csv` as the data source, and the artifact
feature order matches that report. This is CIC-IDS2017. The preprocessing
script tries the CSE-CIC-IDS2018 file first when available. The prepared splits
used for this artifact came from its CIC-IDS2017 fallback.
[Preprocessing report](../reports/preprocessing_report.json) ·
[CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) ·
[CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html)

XGBoost expects one row of measured, ordered numerical flow features. A PCAP
contains frame records and timestamps. Turning those records into model
inputs requires the same flow boundaries, units, counters, and missing-value
policy that generated the training columns. The training pipeline excluded
labels and identifying metadata, converted nonnumeric and non-finite values
to missing values, and filled supported columns with training-only medians.
That missing-value policy presupposes a known feature definition.

| Feature family | Evidence and remaining validation |
| --- | --- |
| Direction and termination | The capture inspector uses the first observed packet to orient each five-tuple. The exact training behavior for reversed, midstream, or reused five-tuples and FIN/RST and timeout boundaries needs paired raw captures and reference rows. |
| Durations and inter-arrival times | The historical CIC features use microseconds. Match aggregation, sample standard deviation and empty-direction behavior, along with overall and per-direction inter-arrival statistics. The inspector reports only the first-to-last timestamp delta for its own flow boundaries. |
| Packet lengths, header bytes, and rates | The inspector reports recorded link-layer bytes. The training packet lengths, transport header accounting, directional rates, and duplicated `Fwd Header Length.1` require separate parity tests. |
| TCP flags and initial window | Historical flag counts can differ from full-flow counts. The inspector reads FIN and RST for segmentation and exports neither model flag counts nor window-size features. |
| Active and idle, bulk, and subflows | Reproducing legacy boundaries, window initialization, bulk counters, and subflow aggregation requires the historical extractor configuration and paired outputs. The inspector supplies none of these inputs. |

Engelen, Rimmer and Joosen documented duplicated headers, first-packet flag
counting, and behavioral differences in the active/idle and termination logic
across releases. The versioned [extractor manifest](../backend/app/services/pcap_manifest.json)
lists diagnostic units and an empty approval list for model artifacts and
features. Each job records the selected artifact digest and its ordered input
schema. A future implementation can approve an exact extractor and model pair
after comparing matched flows with trusted raw-capture reference outputs.
[Published reproduction findings](https://intrusion-detection.distrinet-research.be/WTMC2021/extended_doc.html)

### Extractors evaluated

| Option | Compatibility and deployment findings |
| --- | --- |
| Java CICFlowMeter and the research fork | The original project ships a legacy native jNetPcap dependency documented for Linux and Windows. The current code and research fork differ from the historical CSV generator. Validate the exact commit, license terms, native build, and outputs before onboarding. |
| Python CICFlowMeter (hieulw) | MIT-licensed Python and Scapy tool with cross-platform file input. Its repository describes limited active maintenance. Its bulk, idle, and timeout implementation lacks validated parity with this artifact. |
| NFStream | LGPLv3 framework with Python and native components. Its default active and idle timeouts are 1,800 and 120 seconds and its byte accounting mode is configurable. Its schema and aggregation are different from the trained CIC inputs. |
| CyberSentinel inspector 1.0.0 | A scoped Python standard-library reader for TCP and UDP diagnostics. It validates format boundaries without invoking an external dissector, and stays outside the ML pipeline. |

[Java CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter) ·
[Research fork and corrected dataset](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html) ·
[Python CICFlowMeter source](https://github.com/hieulw/cicflowmeter) ·
[NFStream API](https://github.com/nfstream/nfstream.github.io/blob/master/docs/api.md)

## Capture formats and flow rules

- Classic PCAP 2.4 with Ethernet, in either byte order, at microsecond or
  nanosecond resolution. PCAPNG 1.0 with one section and one Ethernet interface
  using timestamped Enhanced Packet Blocks. Supported interface timestamp
  options include decimal or binary resolution and the seconds offset.
- Ethernet carrying unfragmented IPv4 or IPv6 with a direct TCP or UDP header.
  Tagged VLANs, tunnels, fragments, IPv6 extension headers, and other EtherTypes
  or transports are counted as unsupported. Structural truncation rejects a
  capture. Intentional snap-length truncation is counted separately and marks
  the associated flow incomplete when headers can be decoded.
- The first observed direction determines source and destination within each
  segment. A segment closes after RST, after observing FIN in both directions,
  or at the end of the capture. The next packet for the same five-tuple starts
  a new segment at or beyond 30 seconds idle or 120 seconds since the first
  packet. The active cutoff takes precedence when both apply. Regressive
  timestamps on an open flow are counted and skipped. One-direction flows and
  flows with skipped regressive timestamps or truncated frames can be incomplete.
- The export reports original frame bytes as recorded by the capture, forward
  and reverse packet counts, UTC timestamps, integer microsecond duration, and
  closure reason. Pseudonyms persist within one analysis. A new submission
  uses fresh pseudonyms. Zero supported flows can still produce packet counters.

[PCAP format](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/) ·
[PCAPNG format](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/)

## Start on macOS

Start Docker Desktop and supply the existing trusted `models/selected_model.json`
and `models/xgboost_model.joblib`. From the repository root:

```zsh
test -d .venv || python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
test -f .env || cp .env.example .env
docker compose up -d --wait postgres
python -m alembic upgrade head
export APP_ENV=development
export PCAP_ANALYSIS_TOKEN="$(openssl rand -hex 32)"
printf '%s' "$PCAP_ANALYSIS_TOKEN" | pbcopy
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

In another terminal from the repository root:

```zsh
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev
```

Open [PCAP File Upload](http://127.0.0.1:5173/traffic-analysis/pcap), paste the
PCAP operator token, and choose or drop a supported file. The progress indicator
reflects the bounded upload and inspection request. The saved ID can be reopened
after reconnecting. Use **Export diagnostics** for a CSV of the complete flow
table. Two small public reference captures are available in
[the fixture directory](../backend/tests/fixtures/pcap/README.md). Operational
captures must come from a network and timeframe you are authorized to inspect.

## API and storage

All routes use `Authorization: Bearer <pcap-operator-token>` on an explicitly
configured local development connection. The browser keeps the token in memory
for the current view. A token grants access to all PCAP analyses in that
deployment. Keep the frontend and backend on loopback and configure
`--no-proxy-headers` for local use. The operator token is separate from the CSV
upload and investigation tokens.

| Route under `/api/v1/traffic/pcap` | Response |
| --- | --- |
| `GET /capabilities` | Formats, limits, manifest, model schema, and compatibility decision. |
| `POST /upload` | Multipart field `file` and UUID `Idempotency-Key`. A saved analysis returns 201. The same key, format, and capture return 200. Different bytes or format under an existing key return 409. |
| `GET /{analysis_id}` | Persisted packet and flow counts, processing time, version, model identity, and blocked prediction status. |
| `GET /{analysis_id}/flows` | Paged diagnostics. Supports `protocol=tcp` or `protocol=udp`. |
| `GET /{analysis_id}/results` | Empty prediction page with `status=incompatible`. |
| `GET /{analysis_id}/export` | CSV of derived flow diagnostics. No capture bytes, raw IP addresses, or uploaded filenames are exported. |

Migration `0010_pcap_diagnostics` creates `pcap_analyses` and `pcap_flows`.
A job and its one-based flow IDs publish in one transaction, after inspection.
Idempotency is scoped to a client UUID and a capture digest. No prediction,
alert, incident, drift sample, or investigation is created from an unapproved
capture. The tables retain the sanitized basename, the digest, and derived
diagnostics. Ports and timestamps remain sensitive. The database operator can
remove expired analyses under the deployment's retention policy, which also
removes their flow rows.

| Environment variable | Default | Hard ceiling |
| --- | ---: | ---: |
| `PCAP_MAX_BYTES` | 2 MiB | 8 MiB |
| `PCAP_MAX_PACKETS` | 20,000 | 50,000 |
| `PCAP_MAX_FLOWS` | 1,000 | 4,000 |
| `PCAP_MAX_SAVED_ANALYSES` | 250 | 1,000 |

The endpoint accepts one upload per API worker at a time and limits receipt
to 15 seconds. An isolated subprocess reads the capture from memory through
standard input, with a four-second CPU ceiling, six-second wall deadline,
Linux address-space limit, and bounded output file in a private temporary
directory. Cleanup covers normal completion, parser errors, and timeouts.
The subprocess receives no application credentials, runs only the shipped
Python module, and performs passive parsing without transmitting packets.
Invalid and excessive captures return structured errors without partial
database records. The analysis is a short, synchronous request with an atomic
final record. A retry can recover the committed result by reusing the key.
Larger and durable queued jobs require a separate worker design.

## Verification

Run the Python suite against a fresh migrated PostgreSQL test database by
setting `STEP9C_TEST_DATABASE_URL` and running `python -m pytest -q`. The
capture tests cover both formats, parser rejection, bidirectional grouping,
timeouts, backend authorization, persistence, and export. The reference
frames were cross-checked with tcpdump for timestamp, direction, and
packet lengths. This verifies diagnostic semantics. Model feature parity
remains unverified.

Run `npm test`, `npm run lint`, `npm run format:check`, `npm run typecheck`,
and `npm run build` from `frontend`. For the live Playwright test, start the
app against a disposable PostgreSQL database and save the PCAP operator token
in a private file. Then run `DASHBOARD_EXTERNAL_SERVER=1
DASHBOARD_PCAP_TOKEN_FILE=/path/to/token npm run test:e2e -- pcap.spec.ts`.
The test checks the blocked prediction state, the real flow table and CSV
export. Live capture and PCAP-based ML remain separate roadmap items.

The local verification run passed 82 Python tests on PostgreSQL, 13 Vitest
tests, and all five Playwright tests. The live reference upload produced a
two-packet TCP flow with a 349-microsecond duration and zero PCAP predictions.
