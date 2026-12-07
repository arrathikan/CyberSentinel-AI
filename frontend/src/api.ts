import { useQuery } from "@tanstack/react-query";

export type Severity = "low" | "medium" | "high" | "critical";
export type Status = "open" | "investigating" | "resolved" | "closed";
export type Page<T> = {
  items: T[];
  total: number;
  offset: number;
  limit: number;
};
export type Health = {
  model_loaded: boolean;
  database: { connected: boolean; status: string };
};
export type Model = {
  model: string;
  feature_count: number;
  required_features: string[];
  live_monitoring?: {
    available: boolean;
    reason: "collector_not_configured" | "operator_access_required";
  };
  csv_limits?: { max_bytes: number; max_rows: number };
  threshold: number;
};
export type Prediction = {
  id: number;
  model_name: string;
  input_source?: "manual" | "csv" | "api" | null;
  model_version: string | null;
  prediction: number;
  label: string;
  attack_score: number;
  threshold: number;
  created_at: string;
};
export type Features = Record<string, number>;
export type PredictionResult = {
  prediction_id: number;
  alert_id: number | null;
  input_source?: "manual" | "csv" | "api";
  created_at?: string;
  model: string;
  prediction: number;
  label: string;
  attack_score: number;
  threshold: number;
};
export type Alert = {
  id: number;
  prediction_id: number;
  severity: Severity;
  status: Status;
  created_at: string;
};
export type AlertDetail = Alert & {
  prediction: Prediction;
  status_history: {
    previous_status: Status;
    new_status: Status;
    created_at: string;
  }[];
};
export type Incident = {
  id: number;
  title: string;
  status: Status;
  severity: Severity;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
};
export type Member = {
  alert: Alert;
  observed_at: string;
  correlation_reason: string;
};
export type Membership = { incident: Incident; correlation_reason: string };
export type DriftStatus = "stable" | "drifted" | "insufficient_data";
export type Report = {
  id: number;
  reference_id: string;
  window_start: string;
  window_end: string;
  created_at: string;
  sample_count: number;
  source: "incoming" | "synthetic";
  status: DriftStatus;
  drifted_feature_count: number;
};
export type DriftFeature = {
  feature_name: string;
  reference_sample_count: number;
  current_sample_count: number;
  psi_score: number | null;
  ks_statistic: number | null;
  ks_p_value: number | null;
  adjusted_p_value: number | null;
  status: DriftStatus;
  warnings: string[];
};
export type LatestDrift = {
  report: Report;
  warning: { reason: string; action: string; features: DriftFeature[] } | null;
};

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export async function request<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = 10_000,
  format: "json" | "csv" = "json",
): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  const abort = () => controller.abort();
  init.signal?.addEventListener("abort", abort, { once: true });
  if (init.signal?.aborted) abort();
  try {
    const response = await fetch(path, {
      ...init,
      signal: controller.signal,
      headers: { Accept: "application/json", ...init.headers },
    });
    if (!response.ok) {
      let message =
        (
          {
            401: "Sign in to access this operation.",
            403: "Access denied.",
            404: "No record was found.",
            409: "The requested operation conflicts with the current record.",
            422: "The API rejected one or more input values.",
            503: "The API or its database is unavailable.",
          } as Record<number, string>
        )[response.status] ?? "The API could not complete this request.";
      if (
        path.startsWith("/api/v1/monitoring/") ||
        path.startsWith("/api/v1/threat-intelligence/")
      ) {
        const payload = await response.json().catch(() => null);
        if (typeof payload?.detail === "string" && payload.detail.length <= 240)
          message = payload.detail;
      } else if (path.startsWith("/api/v1/traffic/pcap")) {
        const payload = await response.json().catch(() => null);
        const detail = payload?.detail?.message;
        if (typeof detail === "string" && detail.length <= 300)
          message = detail;
      } else if (
        path === "/api/v1/predict/batch" &&
        [400, 408, 413, 415, 422].includes(response.status)
      ) {
        const payload = await response.json().catch(() => null);
        if (typeof payload?.detail === "string" && payload.detail.length <= 300)
          message = payload.detail;
      }
      throw new ApiError(response.status, message);
    }
    if (
      format === "csv" &&
      response.headers.get("content-type")?.startsWith("text/csv")
    ) {
      return (await response.blob()) as T;
    }
    if (
      format === "csv" ||
      !response.headers.get("content-type")?.includes("application/json")
    ) {
      throw new ApiError(502, "The server did not return API data.");
    }
    return (await response.json()) as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(
      0,
      controller.signal.aborted
        ? "The API request timed out or was cancelled."
        : "Could not reach the API.",
    );
  } finally {
    clearTimeout(timeout);
    init.signal?.removeEventListener("abort", abort);
  }
}

export function downloadCsv(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

export const api = "/api/v1";
export const statuses = [
  "open",
  "investigating",
  "resolved",
  "closed",
] as const;
export const severities = ["critical", "high", "medium", "low"] as const;

export function useApi<T>(path: string, enabled = true) {
  return useQuery({
    queryKey: [path],
    queryFn: ({ signal }) => request<T>(path, { signal }),
    enabled,
  });
}

export function paged(
  path: string,
  offset = 0,
  limit = 20,
  filters: Record<string, string> = {},
) {
  const params = new URLSearchParams({
    offset: String(offset),
    limit: String(limit),
  });
  for (const [key, value] of Object.entries(filters))
    if (value) params.set(key, value);
  return `${api}${path}?${params}`;
}
