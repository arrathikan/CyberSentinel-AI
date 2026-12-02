import { type Health, type Model, api, useApi } from "../api";
import { Badge, Heading, Panel, QueryState, State, score } from "../components";

const tools = [
  ["get_incident", "Read a stored incident and related alert count."],
  [
    "list_incident_alerts",
    "Read the original alerts associated with an incident.",
  ],
  ["get_alert", "Read an alert, its prediction, and its linked incident."],
  ["search_incidents", "Find incidents within a bounded time window."],
  ["get_model_info", "Read the local model identity and decision threshold."],
  ["get_prediction", "Read a persisted prediction."],
  ["get_drift_summary", "Read the latest stored drift summary."],
];

export function Explainability() {
  const model = useApi<Model>(`${api}/model-info`);
  return (
    <>
      <Heading
        title="Explainable AI"
        description="Review model identity and prediction explanation availability."
      />
      <Panel title="Selected model">
        {model.data ? (
          <dl className="facts">
            <div>
              <dt>Model</dt>
              <dd>{model.data.model}</dd>
            </div>
            <div>
              <dt>Input features</dt>
              <dd>{model.data.feature_count}</dd>
            </div>
            <div>
              <dt>Decision threshold</dt>
              <dd>{score(model.data.threshold)}</dd>
            </div>
          </dl>
        ) : (
          <QueryState query={model} empty="No model information available." />
        )}
      </Panel>
      <Panel title="Feature contributions">
        <State
          kind="unavailable"
          message="The backend does not expose a SHAP explanation endpoint."
        />
      </Panel>
    </>
  );
}

export function SecurityTools() {
  return (
    <>
      <Heading
        title="Security Tools"
        description="Read-only capabilities provided by the local MCP server."
      />
      <Panel title="MCP connection">
        <State
          kind="unavailable"
          message="Connection health is unavailable in the dashboard. MCP uses a local stdio client."
        />
      </Panel>
      <Panel
        title="Read-only tool catalog"
        detail="Capabilities of the installed server"
      >
        <ul className="summary-list">
          {tools.map(([name, description]) => (
            <li key={name}>
              <div>
                <code>{name}</code>
                <small>{description}</small>
              </div>
            </li>
          ))}
        </ul>
      </Panel>
    </>
  );
}

export function Settings() {
  const health = useApi<Health>("/health");
  return (
    <>
      <Heading
        title="Settings"
        description="Inspect the dashboard’s connection and local deployment configuration."
      />
      <Panel title="API connection">
        {health.data ? (
          <dl className="facts">
            <div>
              <dt>API</dt>
              <dd>
                <Badge value="Connected" />
              </dd>
            </div>
            <div>
              <dt>Database</dt>
              <dd>
                <Badge value={health.data.database.status} />
              </dd>
            </div>
            <div>
              <dt>Model</dt>
              <dd>
                <Badge
                  value={health.data.model_loaded ? "Loaded" : "Unavailable"}
                />
              </dd>
            </div>
          </dl>
        ) : (
          <QueryState query={health} empty="No health information available." />
        )}
        <div className="panel-body">
          The development proxy target is configured with{" "}
          <code>VITE_API_BASE_URL</code>.
        </div>
      </Panel>
    </>
  );
}
