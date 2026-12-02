import { useState } from "react";
import {
  api,
  type DriftFeature,
  type Model,
  type LatestDrift,
  type Page,
  type Report,
  useApi,
  paged,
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

const size = 20;

export function Drift() {
  const latest = useApi<LatestDrift>(`${api}/model/drift`);
  const model = useApi<Model>(`${api}/model-info`);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [featureOffset, setFeatureOffset] = useState(0);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<Report>();
  const history = useApi<Page<Report>>(
    paged("/model/drift/history", historyOffset, size),
  );
  const report = selected ?? latest.data?.report;
  const features = useApi<Page<DriftFeature>>(
    paged("/model/drift/features", featureOffset, size, {
      report_id: report ? String(report.id) : "",
      status: filter,
    }),
    Boolean(report),
  );
  return (
    <>
      <Heading
        title="Model Drift"
        description="Compare monitored feature statistics with the training reference."
      />
      <Panel title="Latest report">
        {latest.data ? (
          <>
            <dl className="facts">
              <div>
                <dt>Deployed model</dt>
                <dd>{model.data?.model ?? "—"}</dd>
              </div>
              <div>
                <dt>Status</dt>
                <dd>
                  <Badge value={latest.data.report.status} />
                </dd>
              </div>
              <div>
                <dt>Samples</dt>
                <dd>{latest.data.report.sample_count.toLocaleString()}</dd>
              </div>
              <div>
                <dt>Drifted features</dt>
                <dd>{latest.data.report.drifted_feature_count}</dd>
              </div>
              <div>
                <dt>Source</dt>
                <dd>
                  <Badge value={latest.data.report.source} />
                </dd>
              </div>
              <div>
                <dt>Window</dt>
                <dd>
                  {date(latest.data.report.window_start)} –{" "}
                  {date(latest.data.report.window_end)}
                </dd>
              </div>
              <div>
                <dt>Reference ID</dt>
                <dd className="break-all">{latest.data.report.reference_id}</dd>
              </div>
            </dl>
            {latest.data.warning && (
              <div className="warning">
                <h3>Monitoring warning</h3>
                <p>{latest.data.warning.reason}</p>
                <p>{latest.data.warning.action}</p>
              </div>
            )}
          </>
        ) : (
          <QueryState
            query={latest}
            empty="No drift report exists for the deployed model."
          />
        )}
        <div className="panel-body muted">
          Drift measures distribution change. Assessing model accuracy or
          confirming an attack requires separate evidence.
        </div>
      </Panel>
      <Panel title="Report history">
        {history.data && !history.error ? (
          <>
            {history.data.items.length ? (
              <DataTable
                name="Drift report history"
                headers={[
                  "Report",
                  "Status",
                  "Source",
                  "Samples",
                  "Drifted",
                  "Window end",
                ]}
                rows={history.data.items.map((row) => ({
                  key: row.id,
                  cells: [
                    <button
                      type="button"
                      className="text-button"
                      aria-pressed={report?.id === row.id}
                      onClick={() => {
                        setSelected(row);
                        setFeatureOffset(0);
                      }}
                    >
                      #{row.id}
                    </button>,
                    <Badge value={row.status} />,
                    <Badge value={row.source} />,
                    row.sample_count,
                    row.drifted_feature_count,
                    date(row.window_end),
                  ],
                }))}
              />
            ) : (
              <State message="No drift reports recorded." />
            )}
            <Pagination
              offset={historyOffset}
              setOffset={setHistoryOffset}
              limit={size}
              total={history.data.total}
            />
          </>
        ) : (
          <QueryState query={history} empty="No drift reports recorded." />
        )}
      </Panel>
      <Panel
        title={
          report ? `Feature metrics · report #${report.id}` : "Feature metrics"
        }
        action={
          selected && (
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setSelected(undefined);
                setFeatureOffset(0);
              }}
            >
              Return to latest
            </button>
          )
        }
      >
        {report ? (
          <>
            <div className="toolbar">
              <label>
                Feature status
                <select
                  name="status"
                  value={filter}
                  onChange={(event) => {
                    setFilter(event.target.value);
                    setFeatureOffset(0);
                  }}
                >
                  <option value="">All feature statuses</option>
                  <option value="drifted">Drifted</option>
                  <option value="stable">Stable</option>
                  <option value="insufficient_data">Insufficient data</option>
                </select>
              </label>
            </div>
            {features.data && !features.error ? (
              <>
                {features.data.items.length ? (
                  <DataTable
                    name="Drift features"
                    headers={[
                      "Feature",
                      "Status",
                      "PSI",
                      "KS statistic",
                      "Adjusted p-value",
                      "Reference / recent",
                      "Warnings",
                    ]}
                    rows={features.data.items.map((row) => ({
                      key: row.feature_name,
                      cells: [
                        row.feature_name,
                        <Badge value={row.status} />,
                        score(row.psi_score),
                        score(row.ks_statistic),
                        row.adjusted_p_value == null
                          ? "—"
                          : row.adjusted_p_value.toPrecision(3),
                        `${row.reference_sample_count.toLocaleString()} / ${row.current_sample_count.toLocaleString()}`,
                        <span className="wrapped-cell">
                          {row.warnings.join(" ") || "—"}
                        </span>,
                      ],
                    }))}
                  />
                ) : (
                  <State message="No features match this filter." />
                )}
                <Pagination
                  offset={featureOffset}
                  setOffset={setFeatureOffset}
                  limit={size}
                  total={features.data.total}
                />
              </>
            ) : (
              <QueryState
                query={features}
                empty="No feature comparisons recorded."
              />
            )}
          </>
        ) : (
          <State message="Select a report to inspect individual features." />
        )}
      </Panel>
      <Panel title="Reference and recent distributions">
        <State
          kind="unavailable"
          message="The API provides comparison statistics and sample counts. Distribution bins are unavailable."
        />
      </Panel>
    </>
  );
}
