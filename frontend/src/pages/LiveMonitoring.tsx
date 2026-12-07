import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, type Model, type Page, request, useApi } from "../api";
import {
  DataTable,
  date,
  Pagination,
  Panel,
  QueryState,
  State,
} from "../components";

const base = `${api}/monitoring`;
const historyLimit = 10;
const activeStatuses = ["starting", "running", "stopping"];

type CaptureStats = {
  packets_observed: number;
  flows_extracted: number;
  active_flows: number;
  incomplete_flows: number;
  unsupported_packets: number;
  processing_errors: number;
  flow_capacity_drops: number;
  snapshot_truncations: number;
  kernel_drops: number | null;
  flows: {
    id: number;
    protocol: string;
    started_at: string;
    ended_at: string;
    duration_us: number;
    forward_packets: number;
    reverse_packets: number;
    forward_wire_bytes: number;
    reverse_wire_bytes: number;
    termination: string;
    incomplete: boolean;
  }[];
};

type CaptureSession = {
  id: number;
  status: string;
  reason: string | null;
  interface: string;
  started_at: string;
  updated_at: string;
  stopped_at: string | null;
  model: string;
  extractor_version: string;
  stats: CaptureStats;
  activity: { recorded_at: string; packets: number; flows: number }[];
};
type Status = {
  session: CaptureSession | null;
  inference: { required_feature_count: number; reason: string };
};
type Access = { token: string; scope: string };

const failureMessages: Record<string, string> = {
  capture_permission_denied:
    "The capture process lacks permission to open this interface.",
  capture_disconnected:
    "The capture interface disconnected or stopped delivering packets.",
  collector_unavailable: "The system libpcap collector is unavailable.",
  interface_unavailable: "The configured interface could not be opened.",
  invalid_capture_filter:
    "The server's capture filter is invalid for this interface.",
  unsupported_link_type: "This interface's link type is unsupported.",
  worker_timeout: "The collector stopped reporting updates and was shut down.",
  worker_lease_expired: "The worker stopped updating this session.",
};

export function LiveMonitoring() {
  const model = useApi<Model>(`${api}/model-info`);
  const [access, setAccess] = useState<Access>();
  const cache = useQueryClient();
  const scope = access?.scope;
  useEffect(
    () => () => {
      if (scope) cache.removeQueries({ queryKey: ["monitoring", scope] });
    },
    [cache, scope],
  );

  if (!model.data?.live_monitoring?.available) {
    return (
      <Panel title="Live Monitoring">
        {model.data ? (
          <State
            kind="unavailable"
            message="Collector not configured. Live monitoring is unavailable."
          />
        ) : (
          <QueryState
            query={model}
            empty="Collector availability could not be verified."
          />
        )}
        <p className="panel-body muted">
          A local operator must configure permitted interfaces and grant the
          collector capture permissions. Saved captures can be inspected through
          PCAP File Upload.
        </p>
      </Panel>
    );
  }
  return (
    <>
      <Panel
        title="Live Monitoring"
        detail="Passive diagnostics for explicitly authorized interfaces."
      >
        {access ? (
          <div className="panel-body">
            <button
              type="button"
              className="secondary"
              onClick={() => setAccess(undefined)}
            >
              Disconnect dashboard
            </button>
            <p className="muted">
              Disconnecting this view leaves an active capture running until it
              is stopped or reaches its time limit.
            </p>
          </div>
        ) : (
          <form
            className="panel-body stack"
            method="post"
            onSubmit={(event) => {
              event.preventDefault();
              const token = String(
                new FormData(event.currentTarget).get("token"),
              );
              setAccess({ token, scope: crypto.randomUUID() });
            }}
          >
            <label>
              Live capture operator token
              <input
                name="token"
                type="password"
                required
                minLength={32}
                maxLength={128}
                autoComplete="off"
              />
            </label>
            <div>
              <button className="secondary" type="submit">
                Connect to collector
              </button>
            </div>
          </form>
        )}
      </Panel>
      {access && <Collector key={access.scope} access={access} />}
    </>
  );
}

function Collector({ access }: { access: Access }) {
  const [interfaceName, setInterfaceName] = useState("");
  const [selected, setSelected] = useState<number>();
  const [offset, setOffset] = useState(0);
  const cache = useQueryClient();
  const scope = ["monitoring", access.scope];
  const options = {
    headers: { Authorization: `Bearer ${access.token}` },
    cache: "no-store" as const,
  };
  const interfaces = useQuery({
    queryKey: [...scope, "interfaces"],
    queryFn: ({ signal }) =>
      request<{ interfaces: string[]; max_session_seconds: number }>(
        `${base}/interfaces`,
        { ...options, signal },
      ),
    refetchInterval: 10_000,
    retry: false,
  });
  const status = useQuery({
    queryKey: [...scope, "status"],
    queryFn: ({ signal }) =>
      request<Status>(`${base}/status`, { ...options, signal }),
    refetchInterval: 2_000,
    retry: false,
  });
  const history = useQuery({
    queryKey: [...scope, "history", offset],
    queryFn: ({ signal }) =>
      request<Page<CaptureSession>>(
        `${base}/sessions?offset=${offset}&limit=${historyLimit}`,
        { ...options, signal },
      ),
    refetchInterval: 10_000,
    retry: false,
  });
  const current = status.data?.session;
  const previous = useQuery({
    queryKey: [...scope, "session", selected],
    queryFn: ({ signal }) =>
      request<CaptureSession>(`${base}/sessions/${selected}`, {
        ...options,
        signal,
      }),
    enabled: selected !== undefined && selected !== current?.id,
    retry: false,
  });
  const control = useMutation({
    gcTime: 0,
    mutationFn: (command: { interface: string } | { session_id: number }) =>
      request<CaptureSession>(
        `${base}/${"interface" in command ? "start" : "stop"}`,
        {
          ...options,
          method: "POST",
          body: JSON.stringify(command),
          headers: { ...options.headers, "Content-Type": "application/json" },
        },
      ),
    onSuccess: (session) => {
      setSelected(undefined);
      cache.setQueryData<Status>(
        [...scope, "status"],
        (old) => old && { ...old, session },
      );
      void cache.invalidateQueries({ queryKey: scope });
    },
  });

  const available = interfaces.data?.interfaces ?? [];
  const choice = available.includes(interfaceName)
    ? interfaceName
    : (available[0] ?? "");
  const active = current && activeStatuses.includes(current.status);
  const display =
    selected === undefined || selected === current?.id
      ? current
      : previous.data;

  return (
    <>
      <Panel title="Capture controls">
        <div className="panel-body stack">
          <p role="status">
            {status.error
              ? "Connection lost. Reconnecting to the collector…"
              : current
                ? `Session #${current.id} · ${current.status}`
                : "No capture session is active."}
          </p>
          {interfaces.error && (
            <State kind="error" message={interfaces.error.message} />
          )}
          {current?.reason && (
            <State
              kind="error"
              message={
                failureMessages[current.reason] ??
                "The capture worker ended unexpectedly."
              }
            />
          )}
          {interfaces.isPending && (
            <State kind="loading" message="Loading permitted interfaces…" />
          )}
          {interfaces.isSuccess && !available.length && (
            <State
              kind="unavailable"
              message="No allowlisted interface is currently available."
            />
          )}
          {available.length > 0 && (
            <form
              className="filters"
              onSubmit={(event) => {
                event.preventDefault();
                if (!active && choice && !control.isPending && status.isSuccess)
                  control.mutate({ interface: choice });
              }}
            >
              <label>
                Authorized interface
                <select
                  value={choice}
                  disabled={Boolean(active) || control.isPending}
                  aria-describedby="capture-permissions"
                  onChange={(event) => setInterfaceName(event.target.value)}
                >
                  {available.map((name) => (
                    <option value={name} key={name}>
                      {name}
                    </option>
                  ))}
                </select>
              </label>
              <button
                className="primary"
                type="submit"
                disabled={
                  Boolean(active) || control.isPending || !status.isSuccess
                }
              >
                Start monitoring
              </button>
            </form>
          )}
          {active && (
            <div>
              <button
                className="secondary"
                type="button"
                disabled={control.isPending || current.status === "stopping"}
                onClick={() => control.mutate({ session_id: current.id })}
              >
                Stop monitoring
              </button>
            </div>
          )}
          <p id="capture-permissions" className="muted">
            {current?.status === "running"
              ? "Capture access granted."
              : "Capture access is checked on start."}
            {interfaces.data &&
              ` Sessions automatically stop after ${interfaces.data.max_session_seconds} seconds.`}
          </p>
          {control.error && (
            <State kind="error" message={control.error.message} />
          )}
        </div>
      </Panel>
      {status.data && (
        <State
          kind="unavailable"
          message={`Live predictions are blocked. ${status.data.inference.reason} The model requires ${status.data.inference.required_feature_count} features.`}
        />
      )}
      {display && <SessionDetails session={display} />}
      {selected !== undefined && selected !== current?.id && !previous.data && (
        <Panel title="Saved session">
          <QueryState query={previous} empty="Session not found." />
        </Panel>
      )}
      <Panel
        title="Monitoring history"
        action={
          selected !== undefined && (
            <button
              type="button"
              className="secondary"
              onClick={() => setSelected(undefined)}
            >
              Show latest session
            </button>
          )
        }
      >
        {history.data?.items.length ? (
          <>
            <DataTable
              name="Monitoring history"
              headers={["Session", "Interface", "Started", "Status"]}
              rows={history.data.items.map((row) => ({
                key: row.id,
                cells: [
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => setSelected(row.id)}
                  >
                    Session #{row.id}
                  </button>,
                  row.interface,
                  date(row.started_at),
                  row.status,
                ],
              }))}
            />
            <Pagination
              offset={offset}
              limit={historyLimit}
              total={history.data.total}
              setOffset={setOffset}
            />
          </>
        ) : (
          <QueryState
            query={history}
            empty="No monitoring sessions have been recorded."
          />
        )}
      </Panel>
    </>
  );
}

function SessionDetails({ session }: { session: CaptureSession }) {
  const stats = session.stats;
  const facts = {
    Interface: session.interface,
    Status: session.status,
    "Last update": date(session.updated_at),
    "Packets observed": stats.packets_observed,
    "Completed flows": stats.flows_extracted,
    "Active flows": stats.active_flows,
    "Incomplete flows": stats.incomplete_flows,
    "Processing errors": stats.processing_errors,
    "Unsupported packets": stats.unsupported_packets,
    "Packets skipped at flow capacity": stats.flow_capacity_drops,
    "Snapshot-truncated frames": stats.snapshot_truncations,
    "Kernel drops": stats.kernel_drops ?? "Unavailable",
  };
  return (
    <>
      <Panel
        title={`Session #${session.id} diagnostics`}
        detail={`Extractor ${session.extractor_version} · ${session.model}`}
      >
        <dl className="facts">
          {Object.entries(facts).map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
        {session.activity.length > 0 && (
          <div
            className="panel-body"
            role="region"
            aria-label="Packets observed by sample interval"
          >
            <ResponsiveContainer width="100%" height={160} minWidth={0}>
              <BarChart data={session.activity}>
                <XAxis
                  dataKey="recorded_at"
                  tickFormatter={(value) =>
                    new Date(String(value)).toLocaleTimeString()
                  }
                  minTickGap={45}
                />
                <YAxis allowDecimals={false} />
                <Tooltip
                  labelFormatter={(value) =>
                    new Date(String(value)).toLocaleTimeString()
                  }
                />
                <Bar dataKey="packets" name="Packets observed" fill="#63b3ed" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </Panel>
      <Panel title="Recent completed flows">
        {stats.flows.length > 0 ? (
          <DataTable
            name="Recent completed flows"
            headers={[
              "Flow",
              "Protocol",
              "First / last seen (UTC)",
              "Duration (µs)",
              "Packets forward / reverse",
              "Wire bytes forward / reverse",
              "Termination",
            ]}
            rows={stats.flows.map((flow) => ({
              key: flow.id,
              cells: [
                `#${flow.id}`,
                flow.protocol.toUpperCase(),
                <>
                  <time dateTime={flow.started_at}>{flow.started_at}</time>
                  <br />
                  <time dateTime={flow.ended_at}>{flow.ended_at}</time>
                </>,
                flow.duration_us,
                `${flow.forward_packets} / ${flow.reverse_packets}`,
                `${flow.forward_wire_bytes} / ${flow.reverse_wire_bytes}`,
                <>
                  {flow.termination.replaceAll("_", " ")}
                  {flow.incomplete && (
                    <>
                      <br />
                      Incomplete observation
                    </>
                  )}
                </>,
              ],
            }))}
          />
        ) : (
          <State message="No completed flows have been observed." />
        )}
      </Panel>
    </>
  );
}
