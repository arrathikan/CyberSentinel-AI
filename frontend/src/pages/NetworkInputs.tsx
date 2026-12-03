import { Activity, Code2, FileSearch, FileUp, Keyboard } from "lucide-react";
import { NavLink, Route, Routes } from "react-router-dom";
import { api, type Model, useApi } from "../api";
import { Heading, Panel, QueryState, State, score } from "../components";
import benchmark from "../examples/benchmark-flow.json";
import { benchmarkFeatures } from "../prediction-input";
import { Predictions } from "./Predictions";
import { PcapAnalysis } from "./PcapAnalysis";
import { TrafficAnalysis } from "./TrafficAnalysis";

const methods = [
  {
    name: "CSV Upload",
    path: "/traffic-analysis",
    icon: FileUp,
    description: "Upload prepared flow records for batch prediction.",
  },
  {
    name: "PCAP File Upload",
    path: "/traffic-analysis/pcap",
    icon: FileSearch,
    description:
      "Inspect authorized packet captures and review flow diagnostics.",
  },
  {
    name: "Manual Input",
    path: "/traffic-analysis/manual",
    icon: Keyboard,
    description: "Enter model features for an individual prediction.",
  },
  {
    name: "API Integration",
    path: "/traffic-analysis/api",
    icon: Code2,
    description: "Submit prepared flows from another application.",
  },
  {
    name: "Live Monitoring",
    path: "/traffic-analysis/live",
    icon: Activity,
    description:
      "Analyze authorized network traffic through a compatible collector.",
  },
];

export function NetworkInputs() {
  return (
    <>
      <Heading
        title="Network Traffic Analysis"
        description="Submit prepared flows for prediction or inspect a saved packet capture."
      />
      <nav className="input-method-grid" aria-label="Network input methods">
        {methods.map(({ name, path, icon: Icon, description }) => (
          <NavLink className="input-method panel" key={path} to={path} end>
            <Icon aria-hidden="true" size={21} />
            <strong>{name}</strong>
            <span>{description}</span>
          </NavLink>
        ))}
      </nav>
      <Routes>
        <Route index element={<TrafficAnalysis />} />
        <Route path="pcap" element={<PcapAnalysis />} />
        <Route path="manual" element={<Predictions embedded />} />
        <Route path="api" element={<ApiIntegration />} />
        <Route path="live" element={<LiveMonitoring />} />
        <Route
          path="*"
          element={
            <State
              kind="unavailable"
              message="Select an available input method."
            />
          }
        />
      </Routes>
    </>
  );
}

function ApiIntegration() {
  const model = useApi<Model>(`${api}/model-info`);
  const origin = import.meta.env.DEV
    ? new URL(import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8001")
        .origin
    : window.location.origin;
  const names = model.data?.required_features ?? [];
  const prepared = benchmarkFeatures(names);
  const example = JSON.stringify(
    {
      features:
        prepared ?? Object.fromEntries(names.map((feature) => [feature, null])),
    },
    null,
    2,
  );
  return (
    <>
      <Panel
        title="API integration"
        action={
          <a href="/docs" target="_blank" rel="noreferrer">
            Open FastAPI docs
          </a>
        }
      >
        <div className="panel-body stack">
          <p>
            API base URL <code>{origin}</code>
          </p>
          <ul className="plain-list">
            <li>
              <code>GET /api/v1/model-info</code> returns the ordered model
              schema and threshold.
            </li>
            <li>
              <code>POST /api/v1/predict</code> accepts one prepared flow as
              JSON.
            </li>
            <li>
              <code>POST /api/v1/predict/manual</code> accepts a complete flow
              with numeric values for every feature.
            </li>
            <li>
              <code>GET /api/v1/predictions</code> lists persisted predictions.
            </li>
            <li>
              <code>GET /api/v1/predictions/{"{prediction_id}"}</code> returns a
              prediction and its alert link when available.
            </li>
            <li>
              <code>POST /api/v1/predict/batch</code> accepts authorized
              multipart CSV uploads with a bearer token and a UUID{" "}
              <code>Idempotency-Key</code>. Read batch history, rows, and
              exports under <code>/api/v1/predict/batches</code>.
            </li>
          </ul>
          <h3>Single-flow response</h3>
          <dl className="facts">
            <div>
              <dt>Classification</dt>
              <dd>
                <code>prediction</code> (0 or 1), <code>label</code> (Benign or
                Attack)
              </dd>
            </div>
            <div>
              <dt>Model and cutoff</dt>
              <dd>
                <code>model</code>, <code>attack_score</code>,{" "}
                <code>threshold</code>
              </dd>
            </div>
            <div>
              <dt>Persistence</dt>
              <dd>
                <code>prediction_id</code>, <code>created_at</code> (UTC),{" "}
                <code>input_source</code>, <code>alert_id</code> (nullable)
              </dd>
            </div>
          </dl>
          <h3>Common errors</h3>
          <ul className="plain-list">
            <li>
              <code>401 / 403</code> Batch token or connection rejected.
            </li>
            <li>
              <code>408 / 413</code> Upload timed out or exceeded the configured
              size or row limit.
            </li>
            <li>
              <code>409 / 415</code> Batch idempotency key reused with different
              data or incorrect upload content type.
            </li>
            <li>
              <code>422</code> Input failed validation. Read the response’s{" "}
              <code>detail</code>.
            </li>
            <li>
              <code>429</code> Submission limit reached. Wait the number of
              seconds in <code>Retry-After</code>.
            </li>
            <li>
              <code>503</code> Database unavailable or batch access disabled.
            </li>
          </ul>
        </div>
      </Panel>
      <Panel
        title="Request examples"
        detail={
          model.data
            ? `${model.data.model} · ${model.data.feature_count} required features · Threshold ${score(model.data.threshold)}`
            : undefined
        }
      >
        {model.data ? (
          <div className="panel-body stack">
            <p>
              Save the JSON as <code>flow.json</code>. Include every key in
              <code> features</code>. The external API accepts finite numbers or
              explicit nulls, which use saved training medians.
            </p>
            {prepared && (
              <p>
                {benchmark.name}. <a href={benchmark.source}>Dataset source</a>
              </p>
            )}
            <details>
              <summary>
                {prepared ? "Example JSON request" : "JSON template"}
              </summary>
              <pre className="code-block">{example}</pre>
            </details>
            <h3>cURL</h3>
            <pre className="code-block">{`curl --fail-with-body "${origin}/api/v1/predict" \\\n  -H "Content-Type: application/json" --data-binary @flow.json`}</pre>
            <h3>Python</h3>
            <pre className="code-block">{`import json
import httpx

with open("flow.json", encoding="utf-8") as source:
    payload = json.load(source)

response = httpx.post("${origin}/api/v1/predict", json=payload, timeout=15)
response.raise_for_status()
print(response.json())`}</pre>
          </div>
        ) : (
          <QueryState
            query={model}
            empty="The deployed input schema is unavailable."
          />
        )}
      </Panel>
    </>
  );
}

function LiveMonitoring() {
  const model = useApi<Model>(`${api}/model-info`);
  return (
    <Panel title="Live Monitoring">
      {model.data ? (
        <State
          kind="unavailable"
          message={
            model.data.live_monitoring?.reason === "collector_not_configured"
              ? "Collector not configured. Live monitoring is unavailable."
              : "The connected backend does not report a live collector."
          }
        />
      ) : (
        <QueryState
          query={model}
          empty="Collector availability could not be verified."
        />
      )}
      <div className="panel-body stack">
        <h3>Connection requirements</h3>
        <ul className="plain-list">
          <li>
            Use a collector approved for the network and interface you operate.
          </li>
          <li>
            Run a separate flow exporter or capture service with operator
            authorization for the selected interface.
          </li>
          <li>
            Validate the exporter’s feature names, units, directions, and
            aggregation against the deployed model’s schema and known flows.
          </li>
          <li>
            Connect the collector to <code>POST /api/v1/predict</code> using a
            trusted network and authenticated gateway. Completed records
            submitted through this endpoint are recorded as API submissions.
          </li>
        </ul>
        <p>
          For saved captures, use PCAP File Upload to inspect flow diagnostics.
          Live capture requires a separately configured collector.
        </p>
      </div>
    </Panel>
  );
}
