import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api, type Page, request } from "../api";
import {
  DataTable,
  date,
  Heading,
  Pagination,
  Panel,
  QueryState,
  State,
} from "../components";

const base = `${api}/threat-intelligence`;
const pageSize = 10;
const providerNames: Record<string, string> = {
  abuseipdb: "AbuseIPDB",
  greynoise: "GreyNoise Community",
  virustotal: "VirusTotal",
};
type Context = { kind: "alert" | "incident"; id: number };
type Access = { token: string; scope: string };
type Provider = {
  id: string;
  name: string;
  ip_versions: number[];
  configured: boolean;
  supports_domains?: boolean;
  publishes_indicators?: boolean;
  retry_after?: number | null;
};
type Observation = {
  id: number;
  provider: string;
  indicator: string;
  indicator_type?: "ipv4" | "ipv6" | "domain";
  provider_reference?: string;
  source_reference?: string;
  status: "found" | "no_record";
  observed_at: string;
  expires_at: string;
  signals: {
    score: number | null;
    reports: number | null;
    report_window_days: number | null;
    classification: string | null;
    noise: boolean | null;
    riot: boolean | null;
    reputation?: number | null;
    analysis_stats?: Record<string, number> | null;
    categories?: Record<string, string> | null;
    provider_observed_at?: string | null;
    distinct_reporters?: number | null;
    country_code?: string | null;
    isp?: string | null;
    usage_type?: string | null;
  };
};
type Reply = {
  status: string;
  evidence: Observation | null;
  cached: boolean;
  retry_after: number | null;
};

const failureMessage: Record<string, string> = {
  rate_limited: "The provider’s lookup budget has been reached.",
  provider_auth: "The provider rejected its server-side API credential.",
  unavailable: "The provider could not complete the lookup.",
  invalid_response: "The provider returned an invalid response.",
};

export function ThreatIntelligence() {
  const [query] = useSearchParams();
  const [access, setAccess] = useState<Access>();
  const cache = useQueryClient();
  const scope = access?.scope;
  useEffect(
    () => () => {
      if (scope) cache.removeQueries({ queryKey: ["threat-intel", scope] });
    },
    [cache, scope],
  );

  const kind = query.get("kind");
  const rawId = query.get("id");
  const id = Number(rawId);
  const context: Context | undefined =
    (kind === "alert" || kind === "incident") &&
    rawId &&
    /^[0-9]+$/.test(rawId) &&
    id > 0 &&
    id <= 2147483647
      ? { kind, id }
      : undefined;

  return (
    <>
      <Heading
        title="Threat Intelligence"
        description={
          context
            ? `Review or attach public indicator observations for ${context.kind} #${context.id}.`
            : "Review public IP and eligible domain reputation."
        }
        actions={
          context && (
            <div className="actions">
              <Link
                className="secondary"
                to={`/${context.kind}s/${context.id}`}
              >
                Return to {context.kind}
              </Link>
              {context.kind === "incident" && (
                <Link to={`/investigation?incident=${context.id}`}>
                  Open Investigation Center
                </Link>
              )}
            </div>
          )
        }
      />
      {(kind !== null || rawId !== null) && !context ? (
        <Panel title="Security record">
          <State
            kind="error"
            message="The alert or incident reference is invalid."
          />
          <div className="panel-body">
            <Link to="/threat-intelligence">Open standalone lookup</Link>
          </div>
        </Panel>
      ) : (
        <>
          <Panel title="Analyst access">
            {access ? (
              <div className="panel-body">
                <button
                  type="button"
                  className="secondary"
                  onClick={() => setAccess(undefined)}
                >
                  Disconnect analyst view
                </button>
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
                  Threat intelligence operator token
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
                  <button type="submit" className="secondary">
                    Connect analyst view
                  </button>
                </div>
              </form>
            )}
          </Panel>
          {access && (
            <LookupWorkspace
              key={`${access.scope}:${kind}:${id}`}
              access={access}
              context={context}
            />
          )}
        </>
      )}
    </>
  );
}

function LookupWorkspace({
  access,
  context,
}: {
  access: Access;
  context?: Context;
}) {
  const [selectedProvider, setSelectedProvider] = useState("");
  const [indicator, setIndicator] = useState("");
  const [approved, setApproved] = useState(false);
  const [publicationApproved, setPublicationApproved] = useState(false);
  const [offset, setOffset] = useState(0);
  const cache = useQueryClient();
  const scope = ["threat-intel", access.scope];
  const headers = { Authorization: `Bearer ${access.token}` };
  const options = { headers, cache: "no-store" as const };
  const providers = useQuery({
    queryKey: [...scope, "providers"],
    queryFn: ({ signal }) =>
      request<{ providers: Provider[] }>(`${base}/providers`, {
        ...options,
        signal,
      }),
    retry: false,
  });
  const params = new URLSearchParams({
    limit: String(pageSize),
    offset: String(offset),
  });
  if (context) {
    params.set("context_kind", context.kind);
    params.set("context_id", String(context.id));
  }
  const history = useQuery({
    queryKey: [...scope, "observations", params.toString()],
    queryFn: ({ signal }) =>
      request<Page<Observation>>(`${base}/observations?${params}`, {
        ...options,
        signal,
      }),
    enabled: providers.isSuccess,
    retry: false,
  });
  const lookup = useMutation({
    gcTime: 0,
    mutationFn: () =>
      request<Reply>(
        `${base}/lookup`,
        {
          ...options,
          method: "POST",
          headers: { ...headers, "Content-Type": "application/json" },
          body: JSON.stringify({
            indicator,
            provider: selectedProvider,
            authorize_external_lookup: approved,
            ...(publicationApproved && { authorize_publication: true }),
            context,
          }),
        },
        20_000,
      ),
    onSuccess: () => {
      setApproved(false);
      setPublicationApproved(false);
      setOffset(0);
      void cache.invalidateQueries({ queryKey: [...scope, "observations"] });
    },
  });

  if (!providers.data) {
    return (
      <Panel title="Provider status">
        <QueryState
          query={providers}
          empty="Threat intelligence providers are unavailable."
        />
      </Panel>
    );
  }
  const available = providers.data.providers.filter(
    (provider) => provider.configured,
  );
  const selected = available.find(
    (provider) => provider.id === selectedProvider,
  );
  const result = lookup.data;
  return (
    <>
      <Panel title="Manual indicator lookup">
        {available.length === 0 ? (
          <State
            kind="unavailable"
            message="No external providers are configured."
          />
        ) : (
          <form
            className="panel-body stack"
            method="post"
            onSubmit={(event) => {
              event.preventDefault();
              if (
                selected &&
                approved &&
                (!selected.publishes_indicators || publicationApproved) &&
                !lookup.isPending
              )
                lookup.mutate();
            }}
          >
            <p className="muted">
              Enter an indicator you verified against an authorized source.
            </p>
            <label>
              Provider
              <select
                required
                value={selectedProvider}
                disabled={lookup.isPending}
                onChange={(event) => {
                  setSelectedProvider(event.target.value);
                  setApproved(false);
                  setPublicationApproved(false);
                  lookup.reset();
                }}
              >
                <option value="">Select a provider</option>
                {available.map((provider) => (
                  <option key={provider.id} value={provider.id}>
                    {provider.name} · IPv{provider.ip_versions.join(" / IPv")}
                    {provider.supports_domains && " / domain"}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Public IP address or domain
              <input
                name="indicator"
                required
                maxLength={254}
                value={indicator}
                spellCheck={false}
                autoComplete="off"
                disabled={lookup.isPending}
                onChange={(event) => {
                  setIndicator(event.target.value);
                  setApproved(false);
                  setPublicationApproved(false);
                  lookup.reset();
                }}
              />
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                required
                checked={approved}
                disabled={lookup.isPending}
                onChange={(event) => setApproved(event.target.checked)}
              />
              I verified this indicator and authorize sending it to the selected
              provider.
            </label>
            {selected?.publishes_indicators && (
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  required
                  checked={publicationApproved}
                  disabled={lookup.isPending}
                  onChange={(event) =>
                    setPublicationApproved(event.target.checked)
                  }
                />
                I authorize VirusTotal to scan this indicator and make it part
                of its public dataset.
              </label>
            )}
            <div>
              <button
                type="submit"
                className="primary"
                disabled={lookup.isPending}
              >
                {lookup.isPending ? "Looking up…" : "Look up indicator"}
              </button>
            </div>
          </form>
        )}
        {lookup.error && <State kind="error" message={lookup.error.message} />}
        {result?.evidence && (
          <div className="panel-body" role="status">
            {result.cached
              ? "Used cached observation."
              : "Provider observation saved."}{" "}
            {providerNames[result.evidence.provider]} ·{" "}
            {describe(result.evidence)}
          </div>
        )}
        {result && !result.evidence && (
          <State
            kind="error"
            message={`${failureMessage[result.status] ?? "Lookup could not be completed."}${result.retry_after ? ` Retry in ${result.retry_after} seconds.` : ""}`}
          />
        )}
      </Panel>
      <Panel title="Provider status">
        <ul className="panel-body plain-list">
          {providers.data.providers.map((provider) => (
            <li key={provider.id}>
              {provider.name} ·{" "}
              {provider.configured
                ? provider.retry_after
                  ? `Rate limited for ${provider.retry_after} seconds`
                  : "Configured"
                : "Unavailable"}
            </li>
          ))}
        </ul>
      </Panel>
      <Panel
        title={
          context
            ? "Linked reputation observations"
            : "Recent reputation observations"
        }
      >
        <p className="panel-body muted">
          Provider reports are contextual evidence. A score, classification, or
          missing record cannot establish whether an attack occurred.
        </p>
        {history.data?.items.length ? (
          <>
            <DataTable
              name="Reputation observations"
              headers={[
                "Observation",
                "Indicator",
                "Provider",
                "Result",
                "Retrieved",
                "Cache freshness",
              ]}
              rows={history.data.items.map((row) => ({
                key: row.id,
                cells: [
                  `#${row.id}`,
                  row.indicator,
                  providerNames[row.provider],
                  <div key={row.id}>
                    {describe(row)}
                    {row.signals.provider_observed_at && (
                      <div>
                        Source timestamp{" "}
                        {date(row.signals.provider_observed_at)}
                      </div>
                    )}
                    {row.provider_reference && (
                      <a
                        href={row.provider_reference}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Provider report
                      </a>
                    )}
                  </div>,
                  date(row.observed_at),
                  Date.parse(row.expires_at) <= Date.now()
                    ? "Expired"
                    : `Until ${date(row.expires_at)}`,
                ],
              }))}
            />
            <Pagination
              offset={offset}
              limit={pageSize}
              total={history.data.total}
              setOffset={setOffset}
            />
          </>
        ) : (
          <QueryState
            query={history}
            empty="No reputation observations have been saved for this view."
          />
        )}
      </Panel>
    </>
  );
}

function describe(row: Observation) {
  if (row.status === "no_record") return "No matching provider record";
  const signals = row.signals;
  if (row.provider === "virustotal") {
    const detections = ["malicious", "suspicious"]
      .filter((kind) => signals.analysis_stats?.[kind] !== undefined)
      .map((kind) => `${signals.analysis_stats?.[kind]} ${kind}`);
    return (
      [
        detections.length && `Detections ${detections.join(", ")}`,
        typeof signals.reputation === "number" &&
          `Community reputation ${signals.reputation}`,
        signals.categories && Object.values(signals.categories).join(", "),
      ]
        .filter(Boolean)
        .join(" · ") || "Provider report available"
    );
  }
  if (signals.score !== null)
    return [
      `Abuse confidence ${signals.score}/100`,
      signals.reports !== null &&
        `${signals.reports} reports in ${signals.report_window_days} days`,
      typeof signals.distinct_reporters === "number" &&
        `${signals.distinct_reporters} distinct reporters`,
      signals.country_code,
      signals.isp,
      signals.usage_type,
    ]
      .filter(Boolean)
      .join(" · ");
  return `Classification ${signals.classification} · Noise ${signals.noise ? "yes" : "no"} · RIOT ${signals.riot ? "yes" : "no"}`;
}
