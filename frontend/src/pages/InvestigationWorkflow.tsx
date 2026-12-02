import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, type Page, paged, request } from "../api";
import {
  Badge,
  DataTable,
  Pagination,
  Panel,
  QueryState,
  State,
  date,
  titleCase,
} from "../components";

type Run = {
  id: number;
  status: "running" | "completed" | "completed_with_gaps" | "failed";
  started_at: string;
  completed_at: string | null;
  failure: string | null;
};
type Report = {
  review_priority: string;
  findings: { statement: string; source_references: string[] }[];
  prediction_sample: {
    id: number;
    model_name: string;
    prediction: number;
    attack_score: number;
    threshold: number;
  } | null;
  missing_evidence: string[];
  confidence_limitations: string[];
  analyst_actions: string[];
  source_references: string[];
};
type Detail = Run & {
  events: { kind: string; timestamp: string }[];
  report: Report | null;
};

function RunHistory({
  incidentId,
  token,
  sessionId,
}: {
  incidentId: string;
  token: string;
  sessionId: string;
}) {
  const cache = useQueryClient();
  const [selected, setSelected] = useState<number>();
  const [offset, setOffset] = useState(0);
  const key = useRef<string>(undefined);
  const errorSummary = useRef<HTMLDivElement>(null);
  const headers = { Authorization: `Bearer ${token}` };
  const base = `/incidents/${incidentId}`;
  const prefix = ["investigation-runs", sessionId, incidentId];
  const start = useMutation({
    gcTime: 0,
    mutationFn: () => {
      key.current ??= crypto.randomUUID();
      return request<Detail>(
        `${api}${base}/investigate`,
        {
          method: "POST",
          headers: { ...headers, "Idempotency-Key": key.current },
          cache: "no-store",
        },
        40_000,
      );
    },
    onSuccess: (run) => {
      if (run.status !== "running") key.current = undefined;
      setSelected(run.id);
      setOffset(0);
    },
    onError: () => requestAnimationFrame(() => errorSummary.current?.focus()),
    onSettled: () => void cache.invalidateQueries({ queryKey: prefix }),
  });
  const history = useQuery({
    queryKey: [...prefix, offset],
    queryFn: ({ signal }) =>
      request<Page<Run>>(paged(`${base}/investigations`, offset, 10), {
        headers,
        signal,
        cache: "no-store",
      }),
    refetchInterval: (query) =>
      start.isPending ||
      query.state.data?.items.some((run) => run.status === "running")
        ? 1500
        : false,
  });
  const runId = selected ?? history.data?.items[0]?.id;
  const detail = useQuery({
    queryKey: [...prefix, "detail", runId],
    queryFn: ({ signal }) =>
      request<Detail>(`${api}/investigations/${runId}`, {
        headers,
        signal,
        cache: "no-store",
      }),
    enabled: Boolean(runId),
    refetchInterval: (query) =>
      query.state.data?.status === "running" ? 1500 : false,
  });

  useEffect(() => {
    if (detail.data?.id === selected && detail.data?.status !== "running")
      key.current = undefined;
  }, [detail.data, selected]);

  return (
    <>
      <Panel
        title="Investigation runs"
        action={
          <form
            method="post"
            action={`${api}${base}/investigate`}
            onSubmit={(event) => {
              event.preventDefault();
              if (!start.isPending) start.mutate();
            }}
          >
            <button
              type="submit"
              className="primary"
              disabled={start.isPending}
            >
              {start.isPending
                ? "Running investigation…"
                : "Start investigation"}
            </button>
          </form>
        }
      >
        {start.error && (
          <div className="panel-body" ref={errorSummary} tabIndex={-1}>
            <State kind="error" message={start.error.message} />
          </div>
        )}
        {history.data ? (
          <>
            {history.data.items.length ? (
              <DataTable
                name="Investigation runs"
                headers={["Run", "Status", "Started", "Finished"]}
                rows={history.data.items.map((run) => ({
                  key: run.id,
                  cells: [
                    <button
                      type="button"
                      className="text-button"
                      aria-pressed={runId === run.id}
                      onClick={() => setSelected(run.id)}
                    >
                      #{run.id}
                    </button>,
                    <Badge value={run.status} />,
                    date(run.started_at),
                    run.completed_at ? date(run.completed_at) : "—",
                  ],
                }))}
              />
            ) : (
              <State message="No investigation runs are recorded for this incident." />
            )}
            <Pagination
              offset={offset}
              limit={10}
              total={history.data.total}
              setOffset={setOffset}
            />
          </>
        ) : (
          <QueryState
            query={history}
            empty="No investigation runs available."
          />
        )}
      </Panel>
      {runId && (
        <Panel title={`Execution timeline · run #${runId}`}>
          {detail.data ? (
            <div className="panel-body stack">
              <div role="status">
                <Badge value={detail.data.status} />
              </div>
              {detail.data.failure && (
                <State kind="error" message={detail.data.failure} />
              )}
              <ol className="plain-list">
                {detail.data.events.map((event) => (
                  <li key={event.kind}>
                    {titleCase(event.kind)} · {date(event.timestamp)}
                  </li>
                ))}
              </ol>
            </div>
          ) : (
            <QueryState query={detail} empty="No run details are available." />
          )}
        </Panel>
      )}
      {detail.data?.report && <RunReport report={detail.data.report} />}
    </>
  );
}

function RunReport({ report }: { report: Report }) {
  return (
    <Panel title="Source-referenced investigation report">
      <div className="panel-body stack">
        <p>
          Review priority <Badge value={report.review_priority} />
        </p>
        {report.prediction_sample && (
          <p>
            {report.prediction_sample.model_name} prediction #
            {report.prediction_sample.id} · Score{" "}
            {report.prediction_sample.attack_score.toFixed(4)}
          </p>
        )}
        <section>
          <h3>Findings</h3>
          {report.findings.length ? (
            <ul className="plain-list">
              {report.findings.map((finding) => (
                <li key={finding.statement}>
                  {finding.statement}
                  <br />
                  <small>{finding.source_references.join(", ")}</small>
                </li>
              ))}
            </ul>
          ) : (
            <p>No supported findings were available.</p>
          )}
        </section>
        {[
          ["Missing evidence", report.missing_evidence],
          ["Confidence limitations", report.confidence_limitations],
          ["Analyst actions", report.analyst_actions],
        ].map(([title, lines]) => (
          <section key={String(title)}>
            <h3>{title}</h3>
            <ul className="plain-list">
              {(lines as string[]).map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </section>
        ))}
        <section>
          <h3>Source references</h3>
          <ul className="plain-list">
            {report.source_references.map((source) => {
              const alert = /^urn:cybersentinel:alert:(\d+)$/.exec(source);
              return (
                <li key={source}>
                  {alert ? (
                    <Link to={`/alerts/${alert[1]}`}>{source}</Link>
                  ) : (
                    source
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      </div>
    </Panel>
  );
}

export function InvestigationWorkflow({ incidentId }: { incidentId: string }) {
  const [authorization, setAuthorization] = useState<{
    token: string;
    id: string;
  }>();
  const cache = useQueryClient();
  const sessionId = authorization?.id;
  useEffect(
    () => () => {
      if (sessionId)
        cache.removeQueries({ queryKey: ["investigation-runs", sessionId] });
    },
    [cache, sessionId],
  );
  return (
    <>
      <Panel title="Investigation access">
        <div className="panel-body">
          {authorization ? (
            <button
              type="button"
              className="secondary"
              onClick={() => setAuthorization(undefined)}
            >
              Clear session credential
            </button>
          ) : (
            <form
              className="stack"
              method="post"
              action={`${api}/incidents/${incidentId}/investigate`}
              onSubmit={(event) => {
                event.preventDefault();
                const data = new FormData(event.currentTarget);
                setAuthorization({
                  token: String(data.get("token")),
                  id: crypto.randomUUID(),
                });
              }}
            >
              <label>
                Investigation operator token
                <input
                  type="password"
                  name="token"
                  required
                  minLength={32}
                  maxLength={128}
                  pattern="[A-Za-z0-9_\-]{32,128}"
                  autoComplete="current-password"
                  aria-describedby="investigation-token-help"
                />
              </label>
              <p id="investigation-token-help">
                Use the credential configured for this server. It is held in
                memory for this view.
              </p>
              <div>
                <button type="submit" className="secondary">
                  Connect to investigations
                </button>
              </div>
            </form>
          )}
        </div>
      </Panel>
      {authorization && (
        <RunHistory
          key={authorization.id}
          incidentId={incidentId}
          sessionId={authorization.id}
          token={authorization.token}
        />
      )}
    </>
  );
}
