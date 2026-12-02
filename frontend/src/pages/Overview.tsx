import {
  Activity,
  Crosshair,
  Database,
  Layers3,
  Radar,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import { Link } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  api,
  type Alert,
  type Health,
  type Incident,
  type Model,
  type Page,
  type Prediction,
  paged,
  request,
  severities,
  useApi,
} from "../api";
import {
  Badge,
  DataTable,
  Heading,
  Panel,
  QueryState,
  State,
  date,
  score,
  titleCase,
} from "../components";
import { useQuery } from "@tanstack/react-query";

const count = async (
  path: string,
  signal: AbortSignal,
  filters: Record<string, string> = {},
) =>
  (await request<Page<unknown>>(paged(path, 0, 1, filters), { signal })).total;

function activity(predictions: Prediction[]) {
  const hours = new Map<
    number,
    { time: string; Benign: number; Attack: number }
  >();
  for (const row of [...predictions].reverse()) {
    const hour = Math.floor(new Date(row.created_at).getTime() / 3_600_000);
    if (!hours.has(hour))
      hours.set(hour, {
        time: new Date(hour * 3_600_000).toLocaleString(undefined, {
          month: "short",
          day: "numeric",
          hour: "2-digit",
        }),
        Benign: 0,
        Attack: 0,
      });
    hours.get(hour)![row.prediction === 1 ? "Attack" : "Benign"]++;
  }
  return [...hours.values()];
}

export function Overview() {
  const client = useQueryClient();
  const recent = useApi<Page<Prediction>>(paged("/predictions", 0, 100));
  const incidents = useApi<Page<Incident>>(paged("/incidents", 0, 5));
  const health = useApi<Health>("/health");
  const model = useApi<Model>(`${api}/model-info`);
  const counts = useQuery({
    queryKey: ["overview-counts"],
    queryFn: async ({ signal }) => {
      const [attacks, openAlerts, investigating, openIncidents] =
        await Promise.all([
          count("/predictions", signal, { prediction: "1" }),
          count("/alerts", signal, { status: "open" }),
          count("/alerts", signal, { status: "investigating" }),
          count("/incidents", signal, { status: "open" }),
        ]);
      return { attacks, active: openAlerts + investigating, openIncidents };
    },
  });
  const distribution = useQuery({
    queryKey: ["alert-distribution"],
    queryFn: ({ signal }) =>
      Promise.all(
        severities.map(async (severity) => ({
          severity,
          value: (
            await request<Page<Alert>>(paged("/alerts", 0, 1, { severity }), {
              signal,
            })
          ).total,
        })),
      ),
  });
  const stats = [
    {
      label: "Total predictions",
      value: recent.data?.total,
      icon: Crosshair,
      accent: "blue",
      detail: "Persisted detections",
    },
    {
      label: "Attack predictions",
      value: counts.data?.attacks,
      icon: Radar,
      accent: "orange",
      detail: "Classified as attacks",
    },
    {
      label: "Active alerts",
      value: counts.data?.active,
      icon: ShieldAlert,
      accent: "red",
      detail: "Open or investigating",
    },
    {
      label: "Open incidents",
      value: counts.data?.openIncidents,
      icon: Layers3,
      accent: "teal",
      detail: "Awaiting triage",
    },
  ];
  const trend = activity(recent.data?.items ?? []);
  const severityTotal =
    distribution.data?.reduce((sum, item) => sum + item.value, 0) ?? 0;
  return (
    <>
      <Heading
        title="Security Overview"
        description="Monitor predictions, security alerts, and correlated incidents."
        actions={
          <button
            type="button"
            className="secondary"
            onClick={() => void client.invalidateQueries()}
          >
            <RefreshCw size={16} /> Refresh data
          </button>
        }
      />
      <section className="metric-grid" aria-label="Key metrics">
        {stats.map(({ label, value, icon: Icon, accent, detail }, index) => (
          <article className="panel metric" key={label}>
            <div className="metric-top">
              <span>{label}</span>
              <div className={`metric-icon ${accent}`}>
                <Icon aria-hidden="true" size={19} />
              </div>
            </div>
            <strong>{value?.toLocaleString() ?? "—"}</strong>
            <small>
              {value === undefined
                ? (index === 0 ? recent : counts).isPending
                  ? "Loading…"
                  : "Data unavailable"
                : detail}
            </small>
          </article>
        ))}
      </section>

      <div className="split">
        <Panel
          title="Prediction activity"
          detail="Hourly counts across the latest 100 records"
        >
          {trend.length > 0 ? (
            <>
              <div className="legend">
                <span>
                  <i />
                  Benign
                </span>
                <span>
                  <i />
                  Attack
                </span>
              </div>
              <div className="chart">
                <ResponsiveContainer
                  width="100%"
                  height="100%"
                  initialDimension={{ width: 600, height: 225 }}
                >
                  <BarChart
                    data={trend}
                    margin={{ top: 12, left: -18, right: 14, bottom: 0 }}
                  >
                    <CartesianGrid
                      vertical={false}
                      stroke="#27354b"
                      strokeDasharray="4 5"
                    />
                    <XAxis
                      dataKey="time"
                      tick={{ fill: "#a3b3ca", fontSize: 12 }}
                      tickLine={false}
                      axisLine={false}
                      minTickGap={32}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#a3b3ca", fontSize: 12 }}
                      tickLine={false}
                      axisLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        background: "#141f32",
                        border: "1px solid #354762",
                      }}
                    />
                    <Bar
                      dataKey="Benign"
                      fill="#69aaff"
                      maxBarSize={28}
                      radius={[3, 3, 0, 0]}
                      isAnimationActive={false}
                    />
                    <Bar
                      dataKey="Attack"
                      fill="#f99967"
                      maxBarSize={28}
                      radius={[3, 3, 0, 0]}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </>
          ) : (
            <QueryState query={recent} empty="No predictions recorded yet." />
          )}
        </Panel>
        <Panel
          title="Alert severity"
          detail="Distribution across all stored alerts"
        >
          {distribution.data ? (
            <div className="severity-chart">
              {distribution.data.map(({ severity, value }) => (
                <div key={severity} className="severity-row">
                  <div>
                    <Badge value={severity} />
                    <strong>{value.toLocaleString()}</strong>
                  </div>
                  <div
                    className="bar"
                    aria-label={`${titleCase(severity)} alerts: ${value}`}
                  >
                    <div
                      className={`bar-${severity}`}
                      style={{
                        width: `${severityTotal ? (value / severityTotal) * 100 : 0}%`,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <QueryState
              query={distribution}
              empty="No alert counts available."
            />
          )}
        </Panel>
      </div>

      <div className="split records-split">
        <Panel
          title="Recent predictions"
          action={<Link to="/predictions">View predictions</Link>}
        >
          {recent.data?.items.length ? (
            <DataTable
              name="Recent predictions"
              headers={["Prediction", "Result", "Score", "Created"]}
              rows={recent.data.items.slice(0, 5).map((row) => ({
                key: row.id,
                cells: [
                  `#${row.id}`,
                  <Badge value={row.label} />,
                  score(row.attack_score),
                  date(row.created_at),
                ],
              }))}
            />
          ) : (
            <QueryState query={recent} empty="No predictions recorded yet." />
          )}
        </Panel>
        <Panel
          title="Recent incidents"
          detail="Ordered by last observation"
          action={<Link to="/incidents">View incidents</Link>}
        >
          {incidents.data?.items.length ? (
            <ul className="summary-list">
              {incidents.data.items.map((row) => (
                <li key={row.id}>
                  <div>
                    <Link to={`/incidents/${row.id}`}>
                      #{row.id} · {row.title}
                    </Link>
                    <small>{date(row.last_seen_at)}</small>
                  </div>
                  <Badge value={row.severity} />
                </li>
              ))}
            </ul>
          ) : (
            <QueryState query={incidents} empty="No incidents recorded yet." />
          )}
        </Panel>
      </div>
      <div className="split">
        <Panel title="System health">
          <ul className="summary-list">
            <li>
              <span>
                <Database size={16} /> PostgreSQL
              </span>
              <Badge
                value={
                  health.isPending
                    ? "Checking"
                    : health.error
                      ? "Unavailable"
                      : (health.data?.database.status ?? "Unavailable")
                }
              />
            </li>
            <li>
              <span>
                <Activity size={16} /> {model.data?.model ?? "Prediction model"}
              </span>
              <Badge
                value={
                  model.isPending
                    ? "Checking"
                    : model.data
                      ? "Loaded"
                      : "Unavailable"
                }
              />
            </li>
          </ul>
        </Panel>
        <Panel title="Investigation events">
          <State
            kind="unavailable"
            message="Investigation timeline data is unavailable."
          />
        </Panel>
      </div>
    </>
  );
}
