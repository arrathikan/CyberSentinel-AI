import { useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Crosshair, Upload } from "lucide-react";
import { Link } from "react-router-dom";
import {
  api,
  type Features,
  type Model,
  type Page,
  type Prediction,
  type PredictionResult,
  request,
  paged,
  useApi,
} from "../api";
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
import {
  maxFileSize,
  maxRows,
  parseCsv,
  parseJson,
  parseNumber,
} from "../prediction-input";

const size = 20;
const modes = ["Form", "JSON", "CSV"] as const;
type Mode = (typeof modes)[number];

export function Predictions() {
  const model = useApi<Model>(`${api}/model-info`);
  const [mode, setMode] = useState<Mode>("Form");
  const [offset, setOffset] = useState(0);
  const [values, setValues] = useState<Record<string, string>>({});
  const [json, setJson] = useState("");
  const [file, setFile] = useState<File>();
  const [error, setError] = useState("");
  const [results, setResults] = useState<PredictionResult[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const inFlight = useRef(false);
  const errorSummary = useRef<HTMLParagraphElement>(null);
  const client = useQueryClient();
  const history = useApi<Page<Prediction>>(paged("/predictions", offset, size));
  const mutation = useMutation({
    mutationFn: (features: Features) =>
      request<PredictionResult>(`${api}/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ features }),
      }),
  });
  const names = model.data?.required_features ?? [];

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!names.length || inFlight.current) return;
    inFlight.current = true;
    setSubmitting(true);
    setError("");
    setResults([]);
    let sent = 0;
    try {
      let rows: Features[];
      if (mode === "Form")
        rows = [
          Object.fromEntries(
            names.map((name) => [name, parseNumber(values[name] ?? "", name)]),
          ),
        ];
      else if (mode === "JSON") rows = [parseJson(json, names)];
      else {
        if (!file) throw new Error("Choose a CSV file first.");
        if (file.size > maxFileSize)
          throw new Error("CSV files must be at most 256 KB.");
        rows = parseCsv(await file.text(), names);
      }
      for (const row of rows) {
        const result = await mutation.mutateAsync(row);
        sent++;
        setResults((previous) => [...previous, result]);
      }
    } catch (failure) {
      const message =
        failure instanceof Error ? failure.message : "Prediction failed.";
      setError(
        sent ? `Completed ${sent} rows before stopping. ${message}` : message,
      );
      requestAnimationFrame(() => errorSummary.current?.focus());
    } finally {
      if (sent) void client.invalidateQueries();
      setSubmitting(false);
      inFlight.current = false;
    }
  }

  return (
    <>
      <Heading
        title="Predictions"
        description="Submit prepared network-flow features to the deployed model."
      />
      <Panel
        title="Run a prediction"
        detail={
          model.data
            ? `${model.data.model} · ${model.data.feature_count} input features · Threshold ${score(model.data.threshold)}`
            : undefined
        }
      >
        {names.length ? (
          <form
            className="panel-body stack"
            method="post"
            action="/api/v1/predict"
            onSubmit={(event) => void submit(event)}
          >
            <div className="segmented" role="group" aria-label="Input method">
              {modes.map((item) => (
                <button
                  type="button"
                  key={item}
                  disabled={submitting}
                  aria-pressed={mode === item}
                  onClick={() => {
                    setMode(item);
                    setError("");
                  }}
                >
                  {item}
                </button>
              ))}
            </div>
            {mode === "Form" && (
              <>
                <p className="muted">
                  Use finite numbers. Blank fields use the model’s training
                  medians.
                </p>
                <div className="feature-inputs">
                  {names.map((name) => (
                    <label key={name}>
                      {name}
                      <input
                        name={name}
                        inputMode="decimal"
                        autoComplete="off"
                        value={values[name] ?? ""}
                        onChange={(event) => {
                          setValues({ ...values, [name]: event.target.value });
                          setError("");
                        }}
                      />
                    </label>
                  ))}
                </div>
              </>
            )}
            {mode === "JSON" && (
              <label>
                Feature JSON
                <textarea
                  name="features"
                  rows={9}
                  value={json}
                  required
                  spellCheck={false}
                  aria-describedby={error ? "prediction-error" : undefined}
                  aria-invalid={Boolean(error)}
                  onChange={(event) => {
                    setJson(event.target.value);
                    setError("");
                  }}
                />
                <small>
                  Paste a feature object or an object containing a features
                  field.
                </small>
              </label>
            )}
            {mode === "CSV" && (
              <div className="upload">
                <Upload aria-hidden="true" size={24} />
                <label>
                  Network-flow CSV
                  <input
                    type="file"
                    name="csv"
                    accept=".csv,text/csv"
                    onChange={(event) => {
                      setFile(event.target.files?.[0]);
                      setError("");
                    }}
                  />
                  <small>
                    Up to {maxRows} rows and 256 KB. Columns must match the
                    model schema in order. Rows are submitted sequentially.
                  </small>
                </label>
              </div>
            )}
            {error && (
              <p
                id="prediction-error"
                role="alert"
                className="error-text"
                ref={errorSummary}
                tabIndex={-1}
              >
                {error}
              </p>
            )}
            <div>
              <button type="submit" disabled={submitting} className="primary">
                <Crosshair size={17} />
                {submitting ? "Running prediction…" : "Run prediction"}
              </button>
            </div>
          </form>
        ) : (
          <QueryState
            query={model}
            empty="The model feature schema is unavailable."
          />
        )}
      </Panel>
      {results.length > 0 && (
        <Panel title="Prediction results">
          <p role="status" className="sr-only">
            {results.length} predictions persisted.
          </p>
          <DataTable
            name="Prediction results"
            headers={[
              "Prediction",
              "Classification",
              "Attack score",
              "Threshold",
              "Model",
              "Alert",
            ]}
            rows={results.map((row) => ({
              key: row.prediction_id,
              cells: [
                `#${row.prediction_id}`,
                <Badge value={row.label} />,
                score(row.attack_score),
                score(row.threshold),
                row.model,
                row.alert_id ? (
                  <Link to={`/alerts/${row.alert_id}`}>#{row.alert_id}</Link>
                ) : (
                  "—"
                ),
              ],
            }))}
          />
        </Panel>
      )}
      <Panel title="Prediction history">
        {history.data && !history.error ? (
          <>
            {history.data.items.length ? (
              <DataTable
                name="Prediction history"
                headers={[
                  "Prediction",
                  "Classification",
                  "Attack score",
                  "Threshold",
                  "Model",
                  "Created",
                ]}
                rows={history.data.items.map((row) => ({
                  key: row.id,
                  cells: [
                    `#${row.id}`,
                    <Badge value={row.label} />,
                    score(row.attack_score),
                    score(row.threshold),
                    row.model_name,
                    date(row.created_at),
                  ],
                }))}
              />
            ) : (
              <State message="No predictions recorded yet." />
            )}
            <Pagination
              offset={offset}
              setOffset={setOffset}
              limit={size}
              total={history.data.total}
            />
          </>
        ) : (
          <QueryState query={history} empty="No predictions recorded yet." />
        )}
      </Panel>
    </>
  );
}
