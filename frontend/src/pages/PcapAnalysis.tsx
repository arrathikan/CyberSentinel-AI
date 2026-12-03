import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Upload } from "lucide-react";
import { api, downloadCsv, type Page, paged, request } from "../api";
import {
  DataTable,
  Pagination,
  Panel,
  QueryState,
  State,
  date,
} from "../components";

const path = "/traffic/pcap";
const base = api + path;
const pageSize = 20;

type Access = { token: string; session: string };
type Limits = { max_bytes: number; max_packets: number; max_flows: number };
type Summary = {
  id: number;
  original_filename: string;
  created_at: string;
  capture_format: "pcap" | "pcapng";
  duration_ms: number;
  status: "incompatible";
  extractor_version: string;
  compatibility: { reason: string; model: string; required_features: string[] };
  packet_counts: {
    total_packets: number;
    unsupported_packets: number;
    incomplete_headers: number;
    truncated_frames: number;
    out_of_order_packets: number;
  };
  extracted_flows: number;
  incomplete_flows: number;
  analyzed_flows: 0;
  attack_predictions: 0;
  benign_predictions: 0;
};
type Flow = {
  flow_number: number;
  protocol: "tcp" | "udp";
  source: string;
  destination: string;
  source_port: number;
  destination_port: number;
  started_at: string;
  ended_at: string;
  duration_us: number;
  forward_packets: number;
  reverse_packets: number;
  forward_wire_bytes: number;
  reverse_wire_bytes: number;
  close_reason: string;
  incomplete: boolean;
};

const closure: Record<string, string> = {
  capture_end: "Capture ended",
  tcp_reset: "TCP reset",
  tcp_fin: "TCP FIN in both directions",
  idle_timeout: "Idle timeout",
  active_timeout: "Active timeout",
};

export function PcapAnalysis() {
  const [access, setAccess] = useState<Access>();
  const cache = useQueryClient();
  const session = access?.session;
  useEffect(
    () => () => {
      if (session) cache.removeQueries({ queryKey: ["pcap", session] });
    },
    [cache, session],
  );

  return (
    <>
      <Panel
        title="PCAP File Upload"
        detail="Inspect an authorized capture for flow diagnostics."
      >
        <div className="panel-body">
          {access ? (
            <button
              className="secondary"
              type="button"
              onClick={() => setAccess(undefined)}
            >
              Clear PCAP credential
            </button>
          ) : (
            <form
              className="stack"
              method="post"
              onSubmit={(event) => {
                event.preventDefault();
                const token = String(
                  new FormData(event.currentTarget).get("token"),
                );
                setAccess({ token, session: crypto.randomUUID() });
              }}
            >
              <label>
                PCAP operator token
                <input
                  type="password"
                  name="token"
                  required
                  minLength={32}
                  maxLength={128}
                  pattern="[A-Za-z0-9_\-]{32,128}"
                  autoComplete="current-password"
                />
              </label>
              <div>
                <button type="submit" className="secondary">
                  Connect to PCAP diagnostics
                </button>
              </div>
            </form>
          )}
        </div>
      </Panel>
      {access && <Workspace key={access.session} access={access} />}
    </>
  );
}

function Workspace({ access }: { access: Access }) {
  const [selection, setSelection] = useState<{ file: File; key: string }>();
  const [analysisId, setAnalysisId] = useState<number>();
  const [protocol, setProtocol] = useState("");
  const [offset, setOffset] = useState(0);
  const [fileError, setFileError] = useState("");
  const errorSummary = useRef<HTMLDivElement>(null);
  const cache = useQueryClient();
  const scope = ["pcap", access.session];
  const headers = { Authorization: `Bearer ${access.token}` };
  const options = { headers, cache: "no-store" as const };
  const capabilities = useQuery({
    queryKey: [...scope, "capabilities"],
    queryFn: ({ signal }) =>
      request<{ limits: Limits }>(`${base}/capabilities`, {
        ...options,
        signal,
      }),
    retry: false,
  });
  const limits = capabilities.data?.limits;
  const detail = useQuery({
    queryKey: [...scope, "detail", analysisId],
    queryFn: ({ signal }) =>
      request<Summary>(`${base}/${analysisId}`, { ...options, signal }),
    enabled: analysisId !== undefined,
    retry: false,
  });
  const flows = useQuery({
    queryKey: [...scope, "flows", analysisId, offset, protocol],
    queryFn: ({ signal }) =>
      request<Page<Flow>>(
        paged(`${path}/${analysisId}/flows`, offset, pageSize, { protocol }),
        { ...options, signal },
      ),
    enabled: detail.isSuccess,
    retry: false,
  });
  const upload = useMutation({
    gcTime: 0,
    mutationFn: ({ file, key }: NonNullable<typeof selection>) => {
      const body = new FormData();
      body.set("file", file);
      return request<Summary>(
        `${base}/upload`,
        {
          ...options,
          method: "POST",
          body,
          headers: { ...headers, "Idempotency-Key": key },
        },
        30_000,
      );
    },
    onSuccess: (result) => {
      cache.setQueryData([...scope, "detail", result.id], result);
      openAnalysis(result.id);
    },
    onError: () => requestAnimationFrame(() => errorSummary.current?.focus()),
  });
  const download = useMutation({
    gcTime: 0,
    mutationFn: async (id: number) => {
      const blob = await request<Blob>(
        `${base}/${id}/export`,
        options,
        15_000,
        "csv",
      );
      downloadCsv(blob, `pcap-${id}-diagnostics.csv`);
    },
  });

  function openAnalysis(id: number) {
    setAnalysisId(id);
    setProtocol("");
    setOffset(0);
    download.reset();
  }

  function selectFile(file: File | undefined) {
    if (upload.isPending) return;
    setSelection(file ? { file, key: crypto.randomUUID() } : undefined);
    setFileError("");
    upload.reset();
  }

  function failFile(message: string) {
    setFileError(message);
    requestAnimationFrame(() => errorSummary.current?.focus());
  }

  if (!limits || capabilities.error) {
    return (
      <Panel title="PCAP service">
        <QueryState
          query={capabilities}
          empty="Capture diagnostics are unavailable."
        />
      </Panel>
    );
  }

  return (
    <>
      <Panel title="Inspect a capture">
        <form
          className="panel-body stack"
          method="post"
          action={`${base}/upload`}
          encType="multipart/form-data"
          onSubmit={(event) => {
            event.preventDefault();
            if (upload.isPending) return;
            const file = selection?.file;
            if (!file || !/\.pcap(?:ng)?$/i.test(file.name))
              return failFile("Choose a .pcap or .pcapng file.");
            if (!file.size || file.size > limits.max_bytes)
              return failFile(
                `Choose a nonempty capture up to ${limits.max_bytes.toLocaleString()} bytes.`,
              );
            setFileError("");
            upload.mutate(selection);
          }}
        >
          <div
            className="upload"
            onDragOver={(event) => event.preventDefault()}
            onDrop={(event) => {
              event.preventDefault();
              if (upload.isPending) return;
              if (event.dataTransfer.files.length !== 1) {
                selectFile(undefined);
                return failFile("Drop one capture file.");
              }
              selectFile(event.dataTransfer.files[0]);
            }}
          >
            <Upload aria-hidden="true" size={23} />
            <div className="grid gap-1">
              <label htmlFor="pcap-file">Capture file</label>
              <p id="pcap-file-hint">
                Drop one .pcap or .pcapng file, or choose a file. Limits are{" "}
                {limits.max_bytes.toLocaleString()} bytes,{" "}
                {limits.max_packets.toLocaleString()} packets, and{" "}
                {limits.max_flows.toLocaleString()} flows.
              </p>
              <input
                id="pcap-file"
                name="file"
                type="file"
                accept=".pcap,.pcapng"
                disabled={upload.isPending}
                aria-describedby={
                  fileError
                    ? "pcap-file-hint pcap-file-error"
                    : "pcap-file-hint"
                }
                aria-invalid={fileError ? true : undefined}
                onChange={(event) => selectFile(event.target.files?.[0])}
              />
            </div>
          </div>
          {selection && (
            <p>
              {selection.file.name} · {selection.file.size.toLocaleString()}{" "}
              bytes
            </p>
          )}
          {(fileError || upload.error) && (
            <div tabIndex={-1} ref={errorSummary} id="pcap-file-error">
              <State
                kind="error"
                message={fileError || upload.error?.message || "Upload failed."}
              />
            </div>
          )}
          <div>
            <button
              type="submit"
              className="primary"
              disabled={upload.isPending}
            >
              Inspect capture
            </button>
          </div>
          {upload.isPending && (
            <div className="stack" role="status">
              <label htmlFor="pcap-progress">
                Uploading and inspecting capture…
              </label>
              <progress id="pcap-progress" />
            </div>
          )}
        </form>
        <form
          className="panel-body filters"
          method="get"
          onSubmit={(event) => {
            event.preventDefault();
            openAnalysis(
              Number(new FormData(event.currentTarget).get("analysis_id")),
            );
          }}
        >
          <label>
            Analysis ID
            <input
              name="analysis_id"
              type="number"
              required
              min={1}
              max={2147483647}
            />
          </label>
          <button className="secondary" type="submit">
            Open saved analysis
          </button>
        </form>
      </Panel>
      {analysisId !== undefined && (
        <Panel
          title={`PCAP analysis #${analysisId}`}
          action={
            detail.data && (
              <button
                type="button"
                className="secondary"
                disabled={download.isPending}
                onClick={() => download.mutate(analysisId)}
              >
                <Download aria-hidden="true" size={16} /> Export diagnostics
              </button>
            )
          }
        >
          {detail.data ? (
            <AnalysisFacts result={detail.data} />
          ) : (
            <QueryState query={detail} empty="PCAP analysis not found." />
          )}
          {download.error && (
            <State kind="error" message={download.error.message} />
          )}
        </Panel>
      )}
      {detail.isSuccess && (
        <Panel title="Extracted flows">
          <div className="toolbar">
            <label>
              Protocol
              <select
                value={protocol}
                onChange={(event) => {
                  setProtocol(event.target.value);
                  setOffset(0);
                }}
              >
                <option value="">All protocols</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </select>
            </label>
          </div>
          {flows.data ? (
            <>
              {flows.data.items.length ? (
                <DataTable
                  name="Capture flow diagnostics"
                  headers={[
                    "Flow",
                    "Protocol",
                    "Endpoints",
                    "First / last seen (UTC)",
                    "Duration (µs)",
                    "Packets forward / reverse",
                    "Wire bytes forward / reverse",
                    "Termination",
                  ]}
                  rows={flows.data.items.map((row) => ({
                    key: row.flow_number,
                    cells: [
                      `#${row.flow_number}`,
                      row.protocol.toUpperCase(),
                      <>
                        <code>
                          {row.source}:{row.source_port}
                        </code>
                        <br />
                        <code>
                          {row.destination}:{row.destination_port}
                        </code>
                      </>,
                      <>
                        <time dateTime={row.started_at}>
                          <code>{row.started_at}</code>
                        </time>
                        <br />
                        <time dateTime={row.ended_at}>
                          <code>{row.ended_at}</code>
                        </time>
                      </>,
                      row.duration_us.toLocaleString(),
                      `${row.forward_packets} / ${row.reverse_packets}`,
                      `${row.forward_wire_bytes} / ${row.reverse_wire_bytes}`,
                      <>
                        {closure[row.close_reason]}
                        {row.incomplete && (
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
                <State message="No supported flows match this filter." />
              )}
              <Pagination
                offset={offset}
                limit={pageSize}
                total={flows.data.total}
                setOffset={setOffset}
              />
            </>
          ) : (
            <QueryState
              query={flows}
              empty="No flow diagnostics are available."
            />
          )}
        </Panel>
      )}
    </>
  );
}

function AnalysisFacts({ result }: { result: Summary }) {
  const counts = result.packet_counts;
  const facts = {
    File: result.original_filename,
    Format: result.capture_format.toUpperCase(),
    Submitted: date(result.created_at),
    Extractor: result.extractor_version,
    "Processing time": `${result.duration_ms} ms`,
    Packets: counts.total_packets,
    "Extracted flows": result.extracted_flows,
    "Incomplete flows": result.incomplete_flows,
    "Unsupported packets": counts.unsupported_packets,
    "Incomplete headers": counts.incomplete_headers,
    "Truncated frames": counts.truncated_frames,
    "Out-of-order packets": counts.out_of_order_packets,
  };
  return (
    <>
      <State
        kind="unavailable"
        message={`Predictions blocked for ${result.compatibility.model}. ${result.compatibility.reason}`}
      />
      <dl className="facts">
        {Object.entries(facts).map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <p className="panel-body muted">
        The model requires {result.compatibility.required_features.length}{" "}
        validated inputs per flow. The table shows capture diagnostics with
        pseudonymized addresses.
      </p>
    </>
  );
}
