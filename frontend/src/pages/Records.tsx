import { InvestigationWorkflow } from "./InvestigationWorkflow";
import { useState } from "react";
import {
  Link,
  useNavigate,
  useParams,
  useSearchParams,
} from "react-router-dom";
import {
  api,
  type Alert,
  type AlertDetail,
  type Incident,
  type Member,
  type Membership,
  type Page,
  paged,
  severities,
  statuses,
  useApi,
  ApiError,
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
  titleCase,
} from "../components";

const size = 20;
const validId = (id: string | undefined) =>
  Boolean(
    id &&
    /^\d{1,10}$/.test(id) &&
    Number(id) > 0 &&
    Number(id) <= 2_147_483_647,
  );

function RecordFilters({
  status,
  severity,
  onStatus,
  onSeverity,
}: {
  status: string;
  severity: string;
  onStatus: (value: string) => void;
  onSeverity: (value: string) => void;
}) {
  return (
    <search className="filters" aria-label="Record filters">
      <label>
        Status
        <select
          name="status"
          value={status}
          onChange={(event) => onStatus(event.target.value)}
        >
          <option value="">All statuses</option>
          {statuses.map((value) => (
            <option key={value} value={value}>
              {titleCase(value)}
            </option>
          ))}
        </select>
      </label>
      <label>
        Severity
        <select
          name="severity"
          value={severity}
          onChange={(event) => onSeverity(event.target.value)}
        >
          <option value="">All severities</option>
          {severities.map((value) => (
            <option key={value} value={value}>
              {titleCase(value)}
            </option>
          ))}
        </select>
      </label>
    </search>
  );
}

function useRecordFilters() {
  const [offset, setOffset] = useState(0);
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  return {
    offset,
    setOffset,
    status,
    severity,
    onStatus: (value: string) => {
      setStatus(value);
      setOffset(0);
    },
    onSeverity: (value: string) => {
      setSeverity(value);
      setOffset(0);
    },
  };
}

function AlertInspector({ id }: { id: string }) {
  const valid = validId(id);
  const detail = useApi<AlertDetail>(`${api}/alerts/${id}`, valid);
  const membership = useApi<Membership>(
    `${api}/alerts/${id}/incident`,
    valid && Boolean(detail.data),
  );
  return (
    <Panel
      title={`Alert #${id}`}
      action={<Link to="/alerts">Close details</Link>}
    >
      {!valid ? (
        <State kind="error" message="Enter a valid alert ID." />
      ) : detail.data ? (
        <>
          <dl className="facts">
            <div>
              <dt>Severity</dt>
              <dd>
                <Badge value={detail.data.severity} />
              </dd>
            </div>
            <div>
              <dt>Status</dt>
              <dd>
                <Badge value={detail.data.status} />
              </dd>
            </div>
            <div>
              <dt>Prediction</dt>
              <dd>
                #{detail.data.prediction_id} · {detail.data.prediction.label}
              </dd>
            </div>
            <div>
              <dt>Attack score</dt>
              <dd>{score(detail.data.prediction.attack_score)}</dd>
            </div>
            <div>
              <dt>Created</dt>
              <dd>{date(detail.data.created_at)}</dd>
            </div>
          </dl>
          <div className="panel-body stack">
            {membership.data ? (
              <div>
                <Link to={`/incidents/${membership.data.incident.id}`}>
                  Incident #{membership.data.incident.id}
                </Link>
                <p>{membership.data.correlation_reason}</p>
              </div>
            ) : membership.error instanceof ApiError &&
              membership.error.status === 404 ? (
              <p>No associated incident.</p>
            ) : membership.error ? (
              <QueryState query={membership} empty="No associated incident." />
            ) : (
              <p>Checking incident…</p>
            )}
            <div>
              <h3>Status history</h3>
              {detail.data.status_history.length ? (
                <ul className="plain-list">
                  {detail.data.status_history.map((row, index) => (
                    <li key={`${row.created_at}-${index}`}>
                      {titleCase(row.previous_status)} to{" "}
                      {titleCase(row.new_status)} · {date(row.created_at)}
                    </li>
                  ))}
                </ul>
              ) : (
                <p>No status changes recorded.</p>
              )}
            </div>
            <div>
              <Link to={`/threat-intelligence?kind=alert&id=${id}`}>
                Threat intelligence for this alert
              </Link>
            </div>
            <p className="muted">
              Status editing requires an authorized analyst service.
            </p>
          </div>
        </>
      ) : (
        <QueryState query={detail} empty="Alert not found." />
      )}
    </Panel>
  );
}

export function Alerts() {
  const { id } = useParams();
  const [search, setSearch] = useState("");
  const [searchError, setSearchError] = useState(false);
  const navigate = useNavigate();
  const filters = useRecordFilters();
  const page = useApi<Page<Alert>>(
    paged("/alerts", filters.offset, size, {
      status: filters.status,
      severity: filters.severity,
    }),
  );
  return (
    <>
      <Heading
        title="Security Alerts"
        description="Review persisted detections and follow alerts to correlated incidents."
      />
      <Panel
        title="Alert queue"
        detail={
          page.data
            ? `${page.data.total.toLocaleString()} matching alerts`
            : undefined
        }
      >
        <div className="toolbar">
          <RecordFilters {...filters} />
          <search>
            <form
              className="filters"
              method="get"
              action="/alerts"
              onSubmit={(event) => {
                event.preventDefault();
                if (!validId(search)) {
                  setSearchError(true);
                  return;
                }
                void navigate(`/alerts/${Number(search)}`);
              }}
            >
              <label>
                Alert ID
                <input
                  name="id"
                  inputMode="numeric"
                  value={search}
                  placeholder="Enter alert ID"
                  aria-invalid={searchError}
                  aria-describedby={
                    searchError ? "alert-search-error" : undefined
                  }
                  onChange={(event) => {
                    setSearch(event.target.value);
                    setSearchError(false);
                  }}
                />
              </label>
              <button type="submit" className="secondary">
                Find alert
              </button>
            </form>
            {searchError && (
              <p id="alert-search-error" role="alert" className="error-text">
                Enter a positive alert ID.
              </p>
            )}
          </search>
        </div>
        {page.data && !page.error ? (
          <>
            {page.data.items.length ? (
              <DataTable
                name="Security alerts"
                headers={[
                  "Alert",
                  "Prediction",
                  "Severity",
                  "Status",
                  "Created",
                ]}
                rows={page.data.items.map((row) => ({
                  key: row.id,
                  cells: [
                    <Link to={`/alerts/${row.id}`}>#{row.id}</Link>,
                    `#${row.prediction_id}`,
                    <Badge value={row.severity} />,
                    <Badge value={row.status} />,
                    date(row.created_at),
                  ],
                }))}
              />
            ) : (
              <State message="No alerts match these filters." />
            )}
            <Pagination {...filters} limit={size} total={page.data.total} />
          </>
        ) : (
          <QueryState query={page} empty="No alerts recorded." />
        )}
      </Panel>
      {id && <AlertInspector id={id} />}
    </>
  );
}

function IncidentInspector({
  id,
  investigation = false,
}: {
  id: string;
  investigation?: boolean;
}) {
  const valid = validId(id);
  const [offset, setOffset] = useState(0);
  const incident = useApi<Incident>(`${api}/incidents/${id}`, valid);
  const members = useApi<Page<Member>>(
    paged(`/incidents/${id}/alerts`, offset, size),
    valid,
  );
  if (!valid)
    return <State kind="error" message="Enter a valid incident ID." />;
  return (
    <>
      <Panel
        title={incident.data?.title ?? `Incident #${id}`}
        detail={incident.data ? `Incident #${id}` : undefined}
        action={
          <Link
            to={
              investigation
                ? `/incidents/${id}`
                : `/investigation?incident=${id}`
            }
          >
            {investigation ? "View incident" : "Open investigation"}
          </Link>
        }
      >
        {incident.data ? (
          <>
            <dl className="facts">
              <div>
                <dt>Status</dt>
                <dd>
                  <Badge value={incident.data.status} />
                </dd>
              </div>
              <div>
                <dt>Severity</dt>
                <dd>
                  <Badge value={incident.data.severity} />
                </dd>
              </div>
              <div>
                <dt>First seen</dt>
                <dd>{date(incident.data.first_seen_at)}</dd>
              </div>
              <div>
                <dt>Last seen</dt>
                <dd>{date(incident.data.last_seen_at)}</dd>
              </div>
              <div>
                <dt>Associated alerts</dt>
                <dd>{members.data?.total ?? "—"}</dd>
              </div>
            </dl>
            <div className="panel-body">
              <Link to={`/threat-intelligence?kind=incident&id=${id}`}>
                Threat intelligence for this incident
              </Link>
            </div>
          </>
        ) : (
          <QueryState query={incident} empty="Incident not found." />
        )}
      </Panel>
      <Panel
        title="Associated alerts"
        detail="Observed events from the incident correlation API"
      >
        {members.data && !members.error ? (
          <>
            {members.data.items.length ? (
              <DataTable
                name="Associated alerts"
                headers={[
                  "Alert",
                  "Severity",
                  "Observed",
                  "Correlation reason",
                ]}
                rows={members.data.items.map((row) => ({
                  key: row.alert.id,
                  cells: [
                    <Link to={`/alerts/${row.alert.id}`}>#{row.alert.id}</Link>,
                    <Badge value={row.alert.severity} />,
                    date(row.observed_at),
                    row.correlation_reason,
                  ],
                }))}
              />
            ) : (
              <State message="No alerts are linked to this incident." />
            )}
            <Pagination
              offset={offset}
              setOffset={setOffset}
              limit={size}
              total={members.data.total}
            />
          </>
        ) : (
          <QueryState query={members} empty="No associated alerts available." />
        )}
      </Panel>
    </>
  );
}

export function Incidents() {
  const filters = useRecordFilters();
  const { id } = useParams();
  const page = useApi<Page<Incident>>(
    paged("/incidents", filters.offset, size, {
      status: filters.status,
      severity: filters.severity,
    }),
  );
  return (
    <>
      <Heading
        title="Incidents"
        description="Inspect security alerts grouped by observed network behavior."
      />
      <Panel title="Incident register">
        <div className="toolbar">
          <RecordFilters {...filters} />
        </div>
        {page.data && !page.error ? (
          <>
            {page.data.items.length ? (
              <DataTable
                name="Incidents"
                headers={[
                  "Incident",
                  "Severity",
                  "Status",
                  "First seen",
                  "Last seen",
                ]}
                rows={page.data.items.map((row) => ({
                  key: row.id,
                  cells: [
                    <Link to={`/incidents/${row.id}`}>
                      #{row.id} · {row.title}
                    </Link>,
                    <Badge value={row.severity} />,
                    <Badge value={row.status} />,
                    date(row.first_seen_at),
                    date(row.last_seen_at),
                  ],
                }))}
              />
            ) : (
              <State message="No incidents match these filters." />
            )}
            <Pagination {...filters} limit={size} total={page.data.total} />
          </>
        ) : (
          <QueryState query={page} empty="No incidents recorded." />
        )}
      </Panel>
      {id && <IncidentInspector key={id} id={id} />}
    </>
  );
}

export function Investigation() {
  const [params, setParams] = useSearchParams();
  const id = params.get("incident") ?? "";
  const incidents = useApi<Page<Incident>>(paged("/incidents", 0, 50));
  return (
    <>
      <Heading
        title="Investigation Center"
        description="Review observed alerts and the reasons they were grouped."
      />
      <Panel title="Select an incident">
        <div className="toolbar">
          <label>
            Recent incidents
            <select
              name="incident"
              value={id}
              onChange={(event) =>
                setParams(
                  event.target.value ? { incident: event.target.value } : {},
                )
              }
            >
              <option value="">Select an incident</option>
              {id &&
                !incidents.data?.items.some((row) => String(row.id) === id) && (
                  <option value={id}>Incident #{id}</option>
                )}
              {incidents.data?.items.map((row) => (
                <option key={row.id} value={row.id}>
                  #{row.id} · {row.title}
                </option>
              ))}
            </select>
          </label>
          <Link to="/incidents">Browse all incidents</Link>
        </div>
        {!incidents.data && (
          <QueryState query={incidents} empty="No incidents recorded." />
        )}
      </Panel>
      {id && <IncidentInspector key={id} id={id} investigation />}
      {validId(id) && <InvestigationWorkflow key={id} incidentId={id} />}
      <Panel title="External evidence and timeline">
        <State
          kind="unavailable"
          message="Timeline, evidence references, and analyst notes are unavailable in the current backend."
        />
      </Panel>
    </>
  );
}
