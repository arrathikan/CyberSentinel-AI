# CSV batch prediction

**Network Traffic Analysis** uploads prepared numeric network-flow features to
the model selected in `models/selected_model.json`. The existing single-record
API and form remain available. Batch inference uses the same feature order,
training medians and decision threshold, with one vectorized model call.

## CSV contract

- Upload one `.csv` file using the multipart field `file`. UTF-8 with an
  optional BOM and quoted comma-separated fields are supported.
- Include all required model feature headers in the exact order returned by
  `GET /api/v1/model-info`. The deployed XGBoost model requires 78 features.
  The dashboard lists the order under **Required feature order**. Match
  spelling, spacing and case. Duplicate and unexpected columns are rejected.
- Use finite decimal numbers or scientific notation. Blank and `null`
  feature cells use saved training medians. Values outside the supported
  float32 range are rejected. Each data row must have the header's width.
- Optional `binary_label` values can be blank, 0 or 1 and are ignored during
  inference. Optional `source_ip`, `destination_ip`, `source_port`,
  `destination_port`, `protocol` and `observed_at` follow the existing
  flow metadata contract. For example, supply an explicit timezone on
  `observed_at` and `tcp` or `udp` for `protocol`. Metadata and labels stay
  separate from the model vector. They may be appended after the features.
- Default limits are **256 KiB** and **500 data rows**. Set
  `BATCH_MAX_BYTES` and `BATCH_MAX_ROWS` on the backend if needed. Hard ceilings
  are 2 MiB and 1,000 rows. The full multipart envelope is also bounded.

A header starts with feature names such as `Destination Port,Flow Duration`.
Use the complete deployed header from model info. PCAP files require a
separate packet-to-flow extraction pipeline. Real-time packet collection
remains planned.

## Persistence and API

Migration `0008_prediction_batches` adds `prediction_batches` and
`batch_prediction_rows`. Each completed batch links its 1-based source row
numbers to original predictions. The API validates the complete file before
inference. One invalid row rejects the batch with a row-specific message.
A database error rolls back the batch, predictions, new alerts, and any
incident associations. Successful batches publish atomically. The dashboard
shows indeterminate progress during the bounded inline request and displays
completion when the backend confirms persistence.

Attack predictions use the existing severity policy. Complete trusted flow
metadata can group alerts using the existing incident policy. Missing metadata
leaves alerts ungrouped. Bounded drift capture runs after commit when enabled.
The feature stores a sanitized basename and file digest for identification and
idempotency. Raw uploads, original labels and raw IP addresses are excluded
from batch records. A batch prediction is a model classification that needs
independent evidence for confirmation.

All batch routes require `Authorization: Bearer <batch-operator-token>` on
an explicitly configured loopback development server. Keep the token local,
private, and separate from the investigation token. Run without a forwarding
proxy and use `--no-proxy-headers`. The browser holds the token in memory for
the open view. This shared token grants access to all local batch results.

| Route | Behavior |
| --- | --- |
| `POST /api/v1/predict/batch` | Accepts `file` and a UUID `Idempotency-Key`. Creates a completed batch with HTTP 201. Replaying the same file with that key returns 200 and the original batch. Different data with a reused key returns 409. |
| `GET /api/v1/predict/batches` | Paginate prior batches with `limit` and `offset`. |
| `GET /api/v1/predict/batches/{batch_id}` | Read counts, model metadata, duration, and timestamps. |
| `GET /api/v1/predict/batches/{batch_id}/results` | Paginate results in source order. Filter by `prediction=0\|1` or `row_number`. |
| `GET /api/v1/predict/batches/{batch_id}/export` | Download all authorized batch results in source order. Exports omit feature vectors and flow metadata and neutralize formula-like text fields. |

A validation rejection has no batch ID or partial results. Uploads have a
15-second receive deadline. Computation is synchronous and bounded by the
size and row limits. There is no background queue, cancellation, or resume.

## Run on macOS

Start Docker Desktop, then run from the repository root using a local
development database:

```zsh
source .venv/bin/activate
python -m pip install -r requirements.txt
docker compose up -d --wait postgres
python -m alembic upgrade head
read -rs 'BATCH_PREDICTION_TOKEN?Batch operator token: '; printf '\n'
export APP_ENV=development BATCH_PREDICTION_TOKEN
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001 --no-proxy-headers
```

Use a private 32–128 character URL-safe token. Generate one with
`openssl rand -hex 32` and enter the same value in the dashboard. In a second
terminal from the repository root:

```bash
cd frontend
test -f .env || cp .env.example .env
npm ci
npm run dev
```

Open `http://127.0.0.1:5173/traffic-analysis`, connect with the token, select a
prepared CSV, and choose **Analyze CSV**. Review the persisted summary and
row results, then use **Export results**. Use a disposable database for demo
traffic.

Run `python -m pytest -q` from the repository root. Set
`STEP9C_TEST_DATABASE_URL` to a migrated disposable PostgreSQL instance to
exercise concurrency and other integration tests. In `frontend/`, use
`npm test`, `npm run lint`, `npm run build`, and `npm run test:e2e`. The live
browser upload test requires running disposable services, a compatible
eight-row CSV in `DASHBOARD_BATCH_CSV`, and the path to a private token file
in `DASHBOARD_BATCH_TOKEN_FILE`.

The verified live example replayed eight local validation rows. XGBoost
persisted four benign and four attack predictions, generated four alerts,
and matched all eight corresponding single-record results. The browser
downloaded an eight-row export. The measured batch duration was 34 ms in
that run.
