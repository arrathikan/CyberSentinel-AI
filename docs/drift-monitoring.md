# Network behavior drift monitoring

Input drift measures how the distribution of network-flow features changes
relative to training. A warning can help identify a traffic mix change, a
collector configuration problem, or a change in the environment. Model
accuracy requires labeled performance evidence. Drift warnings have their own
API and never trigger an attack alert or a model update.

## Training reference

Run `python -m ml_training.scripts.build_drift_reference` with the existing
trained artifact, model selection, and verified `data/processed/train.csv`.
The command reads only that partition, selects and orders exactly the model
features, and excludes labels and other columns. It creates the ignored file
`models/drift_reference.json`. The reference records format version, generation
time, training file digest, model name and version, artifact SHA-256, and the
ordered feature schema. Create a new reference when the artifact or its input
schema changes. Keep files from different deployments in their respective
model directories.

Per feature, the reference stores empirical decile quantiles, deduplicated
interior edges, counts for below-range, in-range, above-range and missing
observations, and a deterministic sample of up to 4,096 finite training values
for KS. Nearest-observation quantiles avoid interpolating extreme values.
Constant features use one in-range bin and separate below/above bins. An
entirely nonfinite training feature is reported as a baseline error. The
preprocessed training CSV was already imputed. Its observed missing count
describes the saved partition. Live null inputs are counted before imputation
and can flag missingness changes, but the original training missingness is
unavailable from this reference.

## Capture, policy, and persistence

With `DRIFT_COLLECT=true`, successful prediction requests perform one
best-effort upsert after the prediction transaction commits. No statistical
work runs on that path. Collection keeps the ordered numeric vector and its
null indicators. It excludes IP addresses, request metadata, and labels.
The 4,096-slot database buffer replaces older entries, protects newer slots
from delayed writers, and evaluates only the prior 24 hours. Busy deployments
may retain fewer than 24 hours of samples. Each analysis prunes samples older
than 24 hours and reports older than 90 days. For a deployment that collects
continuously without analysis, use a trusted database maintenance job for
physical time-based deletion of expired sample rows. The slot limit applies
even without that job.

Samples are keyed by the deployed artifact and labeled `incoming` or
`synthetic` through `DRIFT_SOURCE`. These sources never mix within a report.
As numeric vectors and reference samples can contain sensitive statistics,
restrict file and database access and use the existing internal gateway on
read routes. The application has no built-in administrator authentication.
The analysis endpoint is disabled by default and requires
`APP_ENV=development`, `DRIFT_LOCAL_ANALYSIS=true`, and a loopback peer.
Run local analysis on a loopback server with proxy headers disabled and
without a forwarding proxy.

| Setting | Initial value | Decision |
| --- | --- | --- |
| `DRIFT_MINIMUM_SAMPLES` | 100 | Minimum training and live rows for PSI, and minimum finite samples per side for KS. |
| `DRIFT_PSI_THRESHOLD` | 0.25 | Flag PSI at or above this threshold using fixed training bins and half-count smoothing. |
| `DRIFT_ALPHA` | 0.05 | Two-sided KS p-value threshold after Holm correction across tested features in the report. |
| `DRIFT_MINIMUM_KS_EFFECT` | 0.10 | Minimum KS statistic required alongside the corrected p-value. |

The report is `drifted` if any feature crosses either rule, `stable` if at
least one distribution was evaluated and none crossed, or
`insufficient_data` otherwise. PSI is descriptive and sensitive to bins and
sample size. KS uses empirical distributions and an asymptotic p-value for
continuous features. Ties or insufficient finite samples skip KS. Correlated
flows and repeated monitoring windows can invalidate independence assumptions
or inflate false alarms across reports. Calibrate initial thresholds on
representative traffic and investigate sampling and missingness before drawing
conclusions. Monitoring compares individual feature marginals.

Alembic revision `0006_drift_monitoring` creates the bounded sample buffer,
reference identity metadata, reports, and ordered feature results. References
contain provenance in PostgreSQL and distribution statistics in the local
reference artifact. Reports and results commit atomically. The migration
does not update existing predictions, alerts or incidents.

## API

| Method and path | Behavior |
| --- | --- |
| `GET /api/v1/model/drift` | Latest report for the deployed model and configured source, with warning details when applicable. |
| `GET /api/v1/model/drift/history?limit=20&offset=0` | Paginated reports across deployments, optionally filtered by report window end using inclusive `start` and exclusive `end`. |
| `GET /api/v1/model/drift/features?report_id=1&status=drifted` | Paginated feature comparisons and window timestamps. Defaults to the latest compatible report. |
| `POST /api/v1/model/drift/analyze` | Persist and return a comparison for a completed, half-open UTC window within the preceding 24 hours. |

Supply ISO 8601 timestamps with explicit offsets, for example
`{"start":"2026-12-02T10:00:00Z","end":"2026-12-02T11:00:00Z"}` while that window
is within the preceding 24 hours. A warning includes the report ID, affected
features and metrics, time window, reason, and investigation action.
An incompatible baseline returns 409 and a missing or invalid artifact returns
503. Empty or sparse windows still persist an `insufficient_data` report.

## macOS setup and synthetic demonstration

Use the same Python environment as the backend and start Docker Desktop.
From the repository root, run the following with a fresh disposable
development database configured in `DATABASE_URL`. The demonstration sends
3,000 prediction requests, which persist predictions and any resulting alerts.
Keep that data separate from genuine monitoring.

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
docker compose up -d --wait postgres
python -m alembic upgrade head
python -m ml_training.scripts.build_drift_reference
APP_ENV=development DRIFT_COLLECT=true DRIFT_LOCAL_ANALYSIS=true DRIFT_SOURCE=synthetic \
  PREDICTION_POSTS_PER_MINUTE=0 \
  python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers
```

In a second terminal at the repository root:

```bash
source .venv/bin/activate
python -m ml_training.scripts.demo_drift
curl --fail http://127.0.0.1:8000/api/v1/model/drift
curl --fail 'http://127.0.0.1:8000/api/v1/model/drift/history?limit=2'
python -m pytest -q
```

The demo bootstraps a fixed training-derived replay, then sends the same
records with destination port set to 65535. The verified XGBoost run persisted both windows to PostgreSQL as `synthetic`:

| Window | Rows | Status | Drifted features |
| --- | ---: | --- | ---: |
| Training-derived replay | 1,500 | stable | 0 |
| Destination port changed to 65535 | 1,500 | drifted | 1 |

The changed feature's PSI was 18.0287. The training reference used 41,562
rows across the selected model's 78 features. These results describe the
synthetic demonstration. Set `STEP9C_TEST_DATABASE_URL` to a separate migrated
disposable PostgreSQL database to exercise database integration tests.
