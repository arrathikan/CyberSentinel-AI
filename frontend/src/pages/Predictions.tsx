import { useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Crosshair } from "lucide-react";
import { Link, useParams } from "react-router-dom";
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
  titleCase,
  date,
  score,
} from "../components";
import benchmark from "../examples/benchmark-flow.json";
import { benchmarkFeatures, parseJson, parseNumber } from "../prediction-input";
import { PredictionTable } from "../PredictionTable";

const size = 20;
const modes = ["Form", "JSON"] as const;
type Mode = (typeof modes)[number];

function featureGroup(name: string) {
  if (/idle|active/i.test(name)) return "Active and idle periods";
  if (/iat|time|duration/i.test(name)) return "Timing and duration";
  if (/flag|(?:syn|ack|fin|rst|psh|urg|ece|cwe)/i.test(name))
    return "Protocol flags";
  if (/packet|pkt|length|byte|bulk|segment|seg/i.test(name))
    return "Packets and bytes";
  return "Flow attributes";
}

function featureHint(name: string) {
  if (name === "Destination Port")
    return "Port number on the receiving endpoint.";
  if (name === "Flow Duration")
    return "Elapsed time from the first packet to the last, in microseconds.";
  if (/\bIAT\b/.test(name))
    return "Inter-arrival time between packets, in microseconds.";
  if (/\/s$/.test(name)) return "Rate per second over the flow duration.";
  return undefined;
}

export function Predictions({ embedded = false }: { embedded?: boolean }) {
  const model = useApi<Model>(`${api}/model-info`);
  const [mode, setMode] = useState<Mode>("Form");
  const [offset, setOffset] = useState(0);
  const [values, setValues] = useState<Record<string, string>>({});
  const [json, setJson] = useState("");
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");
  const [results, setResults] = useState<PredictionResult[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const inFlight = useRef(false);
  const errorSummary = useRef<HTMLParagraphElement>(null);
  const client = useQueryClient();
  const history = useApi<Page<Prediction>>(paged("/predictions", offset, size));
  const mutation = useMutation({
    mutationFn: (features: Features) =>
      request<PredictionResult>(`${api}/predict/manual`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ features }),
      }),
  });
  const names = model.data?.required_features ?? [];
  const example = benchmarkFeatures(names);
  const groups = new Map<string, string[]>();
  for (const name of names) {
    if (!name.toLowerCase().includes(search.trim().toLowerCase())) continue;
    const group = featureGroup(name);
    groups.set(group, [...(groups.get(group) ?? []), name]);
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!names.length || inFlight.current) return;
    inFlight.current = true;
    setSubmitting(true);
    setError("");
    setResults([]);
    try {
      const features =
        mode === "Form"
          ? Object.fromEntries(
              names.map((name) => [
                name,
                parseNumber(values[name] ?? "", name),
              ]),
            )
          : parseJson(json, names);
      setResults([await mutation.mutateAsync(features)]);
      void client.invalidateQueries();
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : "Prediction failed.",
      );
      requestAnimationFrame(() => errorSummary.current?.focus());
    } finally {
      setSubmitting(false);
      inFlight.current = false;
    }
  }

  return (
    <>
      {!embedded && (
        <Heading
          title="Predictions"
          description="Submit prepared network-flow features to the deployed model."
          actions={
            <Link to="/traffic-analysis" className="secondary">
              Analyze a CSV
            </Link>
          }
        />
      )}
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
            action="/api/v1/predict/manual"
            noValidate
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
                <p className="muted" id="manual-feature-help">
                  All {names.length} model features are required. Enter finite
                  numbers. Search narrows the fields shown.
                </p>
                <label>
                  Find a feature
                  <input
                    type="search"
                    name="feature-search"
                    value={search}
                    onChange={(event) => setSearch(event.target.value)}
                  />
                </label>
                {groups.size ? (
                  <div className="feature-groups">
                    {[...groups].map(([group, features]) => (
                      <fieldset key={group}>
                        <legend>{group}</legend>
                        <div className="feature-fields">
                          {features.map((name) => {
                            const id = `feature-${names.indexOf(name)}`;
                            const hint = featureHint(name);
                            return (
                              <div key={name} className="feature-field">
                                <label htmlFor={id}>{name}</label>
                                <input
                                  id={id}
                                  name={name}
                                  inputMode="decimal"
                                  autoComplete="off"
                                  required
                                  aria-describedby={
                                    hint ? `${id}-hint` : undefined
                                  }
                                  disabled={submitting}
                                  value={values[name] ?? ""}
                                  onChange={(event) => {
                                    setValues({
                                      ...values,
                                      [name]: event.target.value,
                                    });
                                    setError("");
                                  }}
                                />
                                {hint && (
                                  <small id={`${id}-hint`} className="muted">
                                    {hint}
                                  </small>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </fieldset>
                    ))}
                  </div>
                ) : (
                  <State message="No features match your search." />
                )}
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
                  field. Provide a finite number for every feature.
                </small>
              </label>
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
            <div className="flex flex-wrap gap-2">
              <button type="submit" disabled={submitting} className="primary">
                <Crosshair size={17} />
                {submitting ? "Running prediction…" : "Run prediction"}
              </button>
              {example && (
                <button
                  type="button"
                  className="secondary"
                  disabled={submitting}
                  aria-describedby="benchmark-flow-source"
                  onClick={() => {
                    setValues(
                      Object.fromEntries(
                        Object.entries(example).map(([name, value]) => [
                          name,
                          String(value),
                        ]),
                      ),
                    );
                    setJson(JSON.stringify(example, null, 2));
                    setSearch("");
                    setError("");
                    setResults([]);
                  }}
                >
                  Load example flow
                </button>
              )}
              <button
                type="button"
                className="secondary"
                disabled={submitting}
                onClick={() => {
                  setValues({});
                  setJson("");
                  setSearch("");
                  setError("");
                  setResults([]);
                }}
              >
                Clear input
              </button>
            </div>
            {example && (
              <small id="benchmark-flow-source" className="muted">
                {benchmark.name}. <a href={benchmark.source}>Dataset source</a>
              </small>
            )}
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
          <PredictionTable name="Prediction results" results={results} />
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
                  "Source",
                  "Created",
                ]}
                rows={history.data.items.map((row) => ({
                  key: row.id,
                  cells: [
                    <Link to={`/predictions/${row.id}`}>#{row.id}</Link>,
                    <Badge value={row.label} />,
                    score(row.attack_score),
                    score(row.threshold),
                    row.model_name,
                    row.input_source ? titleCase(row.input_source) : "—",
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

export function PredictionDetails() {
  const { id } = useParams();
  const validId = Boolean(
    id &&
    /^[0-9]{1,10}$/.test(id) &&
    Number(id) > 0 &&
    Number(id) <= 2_147_483_647,
  );
  const detail = useApi<Prediction & { alert_id: number | null }>(
    `${api}/predictions/${id}`,
    validId,
  );
  const record = detail.data;
  return (
    <>
      <Heading
        title="Prediction details"
        description={
          validId
            ? `Persisted prediction #${id}`
            : "Select a prediction from history."
        }
        actions={
          <Link className="secondary" to="/predictions">
            Back to predictions
          </Link>
        }
      />
      <Panel title="Model result">
        {!validId ? (
          <State kind="error" message="Invalid prediction ID." />
        ) : record ? (
          <>
            <dl className="facts">
              <div>
                <dt>Classification</dt>
                <dd>
                  <Badge value={record.label} />
                </dd>
              </div>
              <div>
                <dt>Model</dt>
                <dd>{record.model_name}</dd>
              </div>
              <div>
                <dt>Attack score</dt>
                <dd>{score(record.attack_score)}</dd>
              </div>
              <div>
                <dt>Threshold</dt>
                <dd>{score(record.threshold)}</dd>
              </div>
              <div>
                <dt>Source</dt>
                <dd>
                  {record.input_source
                    ? titleCase(record.input_source)
                    : "Unknown (historical)"}
                </dd>
              </div>
              <div>
                <dt>Submitted</dt>
                <dd>{date(record.created_at)}</dd>
              </div>
              <div>
                <dt>Alert</dt>
                <dd>
                  {record.alert_id ? (
                    <Link to={`/alerts/${record.alert_id}`}>
                      #{record.alert_id}
                    </Link>
                  ) : (
                    "None"
                  )}
                </dd>
              </div>
            </dl>
            <div className="panel-body muted">
              An attack prediction is a model classification. Independent
              evidence is required to confirm malicious activity.
            </div>
          </>
        ) : (
          <QueryState query={detail} empty="Prediction not found." />
        )}
      </Panel>
    </>
  );
}
