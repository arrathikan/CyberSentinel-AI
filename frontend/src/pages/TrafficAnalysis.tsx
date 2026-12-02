import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { Download, Upload } from "lucide-react";
import { api, type Model, type Page, paged, request, useApi } from "../api";
import {
  Badge,
  DataTable,
  Heading,
  Pagination,
  Panel,
  QueryState,
  State,
  date,
  score,
} from "../components";

type Batch = {
  id: number;
  original_filename: string;
  model_name: string;
  model_version: string | null;
  threshold: number;
  total_rows: number;
  processed_rows: number;
  attack_count: number;
  benign_count: number;
  failed_rows: number;
  status: "completed";
  duration_ms: number;
  created_at: string;
  completed_at: string;
};
type BatchRow = {
  row_number: number;
  prediction_id: number;
  alert_id: number | null;
  label: string;
  attack_score: number;
};
const size = 20;
const base = `${api}/predict/batches`;

export function TrafficAnalysis() {
  const [access, setAccess] = useState<{ token: string; id: string }>();
  const cache = useQueryClient();
  const model = useApi<Model>(`${api}/model-info`);
  const sessionId = access?.id;
  useEffect(
    () => () => {
      if (sessionId)
        cache.removeQueries({ queryKey: ["csv-batch", sessionId] });
    },
    [cache, sessionId],
  );
  return (
    <>
      <Heading
        title="Network Traffic Analysis"
        description="Run batch predictions on prepared network-flow CSV records."
      />
      <Panel title="Batch access">
        <div className="panel-body">
          {access ? (
            <button
              type="button"
              className="secondary"
              onClick={() => setAccess(undefined)}
            >
              Clear session credential
            </button>
          ) : (
            <form
              className="stack"
              method="post"
              action={`${api}/predict/batch`}
              onSubmit={(event) => {
                event.preventDefault();
                const token = new FormData(event.currentTarget).get("token");
                setAccess({ token: String(token), id: crypto.randomUUID() });
              }}
            >
              <label>
                Batch operator token
                <input
                  type="password"
                  name="token"
                  required
                  minLength={32}
                  maxLength={128}
                  pattern="[A-Za-z0-9_\-]{32,128}"
                  autoComplete="current-password"
                  aria-describedby="batch-access-help"
                />
              </label>
              <p id="batch-access-help">
                Use the token configured on your local development server.
              </p>
              <div>
                <button type="submit" className="secondary">
                  Connect to batch analysis
                </button>
              </div>
            </form>
          )}
        </div>
      </Panel>
      {access && (
        <BatchWorkspace key={access.id} access={access} model={model.data} />
      )}
    </>
  );
}

function BatchWorkspace({
  access,
  model,
}: {
  access: { token: string; id: string };
  model?: Model;
}) {
  const cache = useQueryClient();
  const [file, setFile] = useState<File>();
  const [batchId, setBatchId] = useState<number>();
  const [historyOffset, setHistoryOffset] = useState(0);
  const [resultOffset, setResultOffset] = useState(0);
  const [prediction, setPrediction] = useState("");
  const [rowNumber, setRowNumber] = useState("");
  const [inputError, setInputError] = useState("");
  const key = useRef<string>(undefined);
  const inFlight = useRef(false);
  const error = useRef<HTMLDivElement>(null);
  const prefix = ["csv-batch", access.id];
  const headers = { Authorization: `Bearer ${access.token}` };
  const query = { headers, cache: "no-store" as const };

  const upload = useMutation({
    gcTime: 0,
    mutationFn: (input: File) => {
      const body = new FormData();
      body.set("file", input);
      key.current ??= crypto.randomUUID();
      return request<Batch>(
        `${api}/predict/batch`,
        {
          ...query,
          headers: { ...headers, "Idempotency-Key": key.current },
          method: "POST",
          body,
        },
        75_000,
      );
    },
    onSuccess: (batch) => {
      setBatchId(batch.id);
      setHistoryOffset(0);
      setResultOffset(0);
      setRowNumber("");
      setPrediction("");
      void cache.invalidateQueries();
    },
    onError: () => requestAnimationFrame(() => error.current?.focus()),
    onSettled: () => {
      inFlight.current = false;
    },
  });
  const history = useQuery({
    queryKey: [...prefix, "history", historyOffset],
    queryFn: ({ signal }) =>
      request<Page<Batch>>(paged("/predict/batches", historyOffset, size), {
        ...query,
        signal,
      }),
  });
  const detail = useQuery({
    queryKey: [...prefix, "detail", batchId],
    queryFn: ({ signal }) =>
      request<Batch>(`${base}/${batchId}`, { ...query, signal }),
    enabled: Boolean(batchId),
  });
  const results = useQuery({
    queryKey: [
      ...prefix,
      "results",
      batchId,
      resultOffset,
      prediction,
      rowNumber,
    ],
    queryFn: ({ signal }) =>
      request<Page<BatchRow>>(
        paged(`/predict/batches/${batchId}/results`, resultOffset, size, {
          prediction,
          row_number: rowNumber,
        }),
        { ...query, signal },
      ),
    enabled: Boolean(batchId),
  });
  const download = useMutation({
    gcTime: 0,
    mutationFn: (id: number) =>
      request<Blob>(`${base}/${id}/export`, query, 15_000, "csv"),
    onSuccess: (blob, id) => {
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `batch-${id}-results.csv`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 0);
    },
  });

  function acceptFile(selected: File | undefined) {
    if (inFlight.current) return;
    setFile(selected);
    key.current = undefined;
    setInputError("");
    upload.reset();
  }

  return (
    <>
      <Panel
        title="Upload prepared CSV"
        detail={
          model
            ? `${model.model} · ${model.feature_count} required input features`
            : undefined
        }
      >
        <form
          className="panel-body stack"
          method="post"
          action={`${api}/predict/batch`}
          encType="multipart/form-data"
          onSubmit={(event) => {
            event.preventDefault();
            if (inFlight.current) return;
            const problem =
              !file || !file.name.toLowerCase().endsWith(".csv")
                ? "Choose a .csv file."
                : file.size > 2_097_152
                  ? "CSV files cannot exceed 2 MiB."
                  : "";
            setInputError(problem);
            if (problem || !file) {
              requestAnimationFrame(() => error.current?.focus());
              return;
            }
            inFlight.current = true;
            upload.mutate(file);
          }}
        >
          <div
            className="upload"
            onDragOver={(event) => event.preventDefault()}
            onDrop={(event) => {
              event.preventDefault();
              if (event.dataTransfer.files.length !== 1) {
                setInputError("Drop exactly one CSV file.");
                return;
              }
              acceptFile(event.dataTransfer.files[0]);
            }}
          >
            <Upload size={23} aria-hidden="true" />
            <div className="grid gap-1">
              <label htmlFor="batch-file">Network-flow CSV</label>
              <input
                id="batch-file"
                type="file"
                name="file"
                accept=".csv,text/csv"
                disabled={upload.isPending}
                aria-invalid={Boolean(inputError)}
                aria-describedby="batch-file-help"
                onChange={(event) => acceptFile(event.target.files?.[0])}
              />
              <small id="batch-file-help">
                Drop one UTF-8 CSV or choose a file. Use the required model
                feature order.
              </small>
            </div>
          </div>
          {file && (
            <p>
              {file.name} · {Math.ceil(file.size / 1024).toLocaleString()} KiB
            </p>
          )}
          {model && (
            <details>
              <summary>Required feature order</summary>
              <p>
                <code>{model.required_features.join(", ")}</code>
              </p>
            </details>
          )}
          {(inputError || upload.error) && (
            <div ref={error} tabIndex={-1}>
              <State
                kind="error"
                message={
                  inputError || upload.error?.message || "Upload failed."
                }
              />
            </div>
          )}
          {upload.isPending && (
            <div role="status" className="stack">
              <progress
                aria-label="CSV upload and processing"
                className="w-full"
              />
              <span>Uploading and processing CSV…</span>
            </div>
          )}
          {upload.data && (
            <p role="status">
              Batch #{upload.data.id} completed. {upload.data.processed_rows}{" "}
              rows persisted.
            </p>
          )}
          <div>
            <button
              type="submit"
              className="primary"
              disabled={upload.isPending}
            >
              Analyze CSV
            </button>
          </div>
        </form>
      </Panel>

      <Panel title="Batch history">
        {history.data ? (
          <>
            {history.data.items.length ? (
              <DataTable
                name="Batch history"
                headers={["Batch", "File", "Status", "Rows", "Created"]}
                rows={history.data.items.map((batch) => ({
                  key: batch.id,
                  cells: [
                    <button
                      type="button"
                      className="text-button"
                      aria-pressed={batch.id === batchId}
                      onClick={() => {
                        setBatchId(batch.id);
                        setResultOffset(0);
                        setRowNumber("");
                        setPrediction("");
                      }}
                    >
                      #{batch.id}
                    </button>,
                    batch.original_filename,
                    <Badge value={batch.status} />,
                    batch.total_rows,
                    date(batch.created_at),
                  ],
                }))}
              />
            ) : (
              <State message="No completed batches yet." />
            )}
            <Pagination
              offset={historyOffset}
              limit={size}
              total={history.data.total}
              setOffset={setHistoryOffset}
            />
          </>
        ) : (
          <QueryState query={history} empty="No completed batches yet." />
        )}
      </Panel>

      {batchId && (
        <Panel
          title={`Batch #${batchId} summary`}
          action={
            <button
              type="button"
              className="secondary"
              disabled={!detail.data || download.isPending}
              onClick={() => download.mutate(batchId)}
            >
              <Download size={16} aria-hidden="true" /> Export results
            </button>
          }
        >
          {detail.data ? (
            <BatchOverview batch={detail.data} />
          ) : (
            <QueryState query={detail} empty="Batch not found." />
          )}
          {download.error && (
            <State kind="error" message={download.error.message} />
          )}
        </Panel>
      )}

      {batchId && (
        <Panel title="Batch prediction results">
          <div className="toolbar">
            <label>
              Classification
              <select
                value={prediction}
                onChange={(event) => {
                  setPrediction(event.target.value);
                  setResultOffset(0);
                }}
              >
                <option value="">All classifications</option>
                <option value="0">Benign</option>
                <option value="1">Predicted attack</option>
              </select>
            </label>
            <form
              className="filters"
              method="get"
              onSubmit={(event) => {
                event.preventDefault();
                const value = new FormData(event.currentTarget).get("row");
                setRowNumber(String(value ?? ""));
                setResultOffset(0);
              }}
              key={batchId}
            >
              <label>
                Source row
                <input name="row" type="number" min={1} max={1000} step={1} />
              </label>
              <button type="submit" className="secondary">
                Find row
              </button>
            </form>
          </div>
          {results.data ? (
            <>
              {results.data.items.length ? (
                <DataTable
                  name="Batch prediction results"
                  headers={[
                    "Source row",
                    "Prediction",
                    "Classification",
                    "Attack score",
                    "Alert",
                  ]}
                  rows={results.data.items.map((row) => ({
                    key: row.row_number,
                    cells: [
                      row.row_number,
                      `#${row.prediction_id}`,
                      <Badge value={row.label} />,
                      score(row.attack_score),
                      row.alert_id ? (
                        <Link to={`/alerts/${row.alert_id}`}>
                          #{row.alert_id}
                        </Link>
                      ) : (
                        "—"
                      ),
                    ],
                  }))}
                />
              ) : (
                <State message="No records match the current filters." />
              )}
              <Pagination
                offset={resultOffset}
                limit={size}
                total={results.data.total}
                setOffset={setResultOffset}
              />
            </>
          ) : (
            <QueryState query={results} empty="No predictions found." />
          )}
        </Panel>
      )}
    </>
  );
}

function BatchOverview({ batch }: { batch: Batch }) {
  const percentage = batch.processed_rows
    ? (batch.attack_count / batch.processed_rows) * 100
    : 0;
  return (
    <>
      <dl className="facts">
        <div>
          <dt>Model</dt>
          <dd>
            {batch.model_name}
            {batch.model_version ? ` · ${batch.model_version}` : ""}
          </dd>
        </div>
        <div>
          <dt>Total rows</dt>
          <dd>{batch.total_rows}</dd>
        </div>
        <div>
          <dt>Processed</dt>
          <dd>{batch.processed_rows}</dd>
        </div>
        <div>
          <dt>Failed</dt>
          <dd>{batch.failed_rows}</dd>
        </div>
        <div>
          <dt>Predicted attack share</dt>
          <dd>{percentage.toFixed(1)}%</dd>
        </div>
        <div>
          <dt>Processing duration</dt>
          <dd>{batch.duration_ms.toLocaleString()} ms</dd>
        </div>
        <div>
          <dt>Alerts generated</dt>
          <dd>{batch.attack_count}</dd>
        </div>
        <div>
          <dt>Decision threshold</dt>
          <dd>{score(batch.threshold)}</dd>
        </div>
      </dl>
      <div className="panel-body stack">
        <h3>Prediction classifications</h3>
        <div
          className="flex h-3 overflow-hidden rounded-full border border-slate-600"
          aria-hidden="true"
        >
          <div
            style={{ width: `${100 - percentage}%`, background: "#69aaff" }}
          />
          <div style={{ width: `${percentage}%`, background: "#f99967" }} />
        </div>
        <div className="flex flex-wrap gap-4">
          <span>Benign · {batch.benign_count}</span>
          <span>Predicted attack · {batch.attack_count}</span>
        </div>
      </div>
    </>
  );
}
