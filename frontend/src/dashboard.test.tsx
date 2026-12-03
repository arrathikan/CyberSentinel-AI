import "@testing-library/jest-dom/vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { parseJson, parseNumber } from "./prediction-input";

const stamp = "2026-12-02T12:00:00Z";
const incident = {
  id: 9,
  title: "Integration fixture",
  status: "open",
  severity: "high",
  first_seen_at: stamp,
  last_seen_at: stamp,
  created_at: stamp,
  updated_at: stamp,
};
const alert = {
  id: 7,
  prediction_id: 4,
  severity: "high",
  status: "open",
  created_at: stamp,
};
const report = {
  id: 2,
  status: "drifted",
  source: "synthetic",
  sample_count: 1500,
  drifted_feature_count: 1,
  window_start: stamp,
  window_end: stamp,
  created_at: stamp,
  reference_id: "fixture-hash",
};
const page = (items: unknown[], total = items.length) => ({
  items,
  total,
  offset: 0,
  limit: 20,
});
const reply = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });

function fixtures(input: RequestInfo | URL) {
  const url = new URL(String(input), "http://localhost");
  switch (url.pathname) {
    case "/health":
      return reply({
        model_loaded: true,
        database: { connected: true, status: "healthy" },
      });
    case "/api/v1/model-info":
      return reply({
        model: "XGBoost",
        feature_count: 2,
        required_features: ["Flow Duration", "Destination Port"],
        threshold: 0.5,
        live_monitoring: {
          available: false,
          reason: "collector_not_configured",
        },
      });
    case "/api/v1/predictions":
      return reply(page([], url.searchParams.has("prediction") ? 41 : 107));
    case "/api/v1/predict/manual":
      return reply({
        prediction_id: 84,
        alert_id: null,
        model: "XGBoost",
        prediction: 0,
        label: "Benign",
        attack_score: 0.02,
        threshold: 0.5,
      });
    case "/api/v1/alerts":
      return reply(
        url.searchParams.has("status") ||
          url.searchParams.get("offset") === "20"
          ? page([])
          : page([alert], 23),
      );
    case "/api/v1/incidents":
      return reply(page([incident]));
    case "/api/v1/incidents/9":
      return reply(incident);
    case "/api/v1/incidents/9/alerts":
      return reply(
        page([
          { alert, observed_at: stamp, correlation_reason: "Synthetic match" },
        ]),
      );
    case "/api/v1/model/drift":
      return reply({
        report,
        warning: {
          reason: "Fixture change",
          action: "Inspect source",
          features: [],
        },
      });
    case "/api/v1/model/drift/history":
      return reply(page([report]));
    case "/api/v1/model/drift/features":
      return reply(
        page([
          {
            feature_name: "Destination Port",
            status: "drifted",
            psi_score: 18,
            ks_statistic: null,
            adjusted_p_value: null,
            reference_sample_count: 41562,
            current_sample_count: 1500,
            warnings: [],
          },
        ]),
      );
    default:
      return reply({}, 404);
  }
}

function mount(path: string, handler = fixtures) {
  const fetch = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
    void _init;
    return handler(input);
  });
  vi.stubGlobal("fetch", fetch);
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return fetch;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("prediction validation", () => {
  it("rejects nonnumeric JSON and missing features", () => {
    expect(() => parseJson('{"a":"12"}', ["a"])).toThrow("finite number");
    expect(() => parseJson('{"b":12}', ["a"])).toThrow("Missing");
    expect(() => parseJson('{"a":null}', ["a"])).toThrow("finite number");
    expect(parseJson('{"features":{"a":1,"b":2}}', ["b", "a"])).toEqual({
      b: 2,
      a: 1,
    });
    expect(() => parseNumber("Infinity", "a")).toThrow("finite number");
  });
});

it("loads exact server totals and navigates through the sidebar", async () => {
  mount("/");
  expect(
    await screen.findByRole("heading", { name: "Security Overview" }),
  ).toBeInTheDocument();
  expect(await screen.findByText("107")).toBeInTheDocument();
  expect(await screen.findByText("41")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("link", { name: "Explainable AI" }));
  expect(await screen.findByText(/does not expose a SHAP/)).toBeInTheDocument();
});

it("reports unavailable API responses", async () => {
  mount("/", () => reply({}, 503));
  expect(await screen.findByText("API unreachable")).toBeInTheDocument();
  expect((await screen.findAllByRole("alert")).length).toBeGreaterThan(0);
});

it("validates inputs before sending and displays a persisted prediction", async () => {
  const fetch = mount("/predictions");
  const input = await screen.findByRole("textbox", { name: "Flow Duration" });
  fireEvent.change(input, { target: { value: "wrong" } });
  fireEvent.click(screen.getByRole("button", { name: "Run prediction" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("finite number");
  expect(
    fetch.mock.calls.some(([path]) => path === "/api/v1/predict/manual"),
  ).toBe(false);
  fireEvent.change(input, { target: { value: "100" } });
  fireEvent.change(screen.getByRole("textbox", { name: "Destination Port" }), {
    target: { value: "443" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Run prediction" }));
  expect(await screen.findByText("#84")).toBeInTheDocument();
  expect(screen.getByText("Benign")).toBeInTheDocument();
});

it("paginates alerts and resets the page when filtering", async () => {
  mount("/alerts");
  expect(await screen.findByRole("link", { name: "#7" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(
    await screen.findByText("No alerts match these filters."),
  ).toBeInTheDocument();
  fireEvent.change(screen.getByRole("combobox", { name: "Status" }), {
    target: { value: "closed" },
  });
  expect(
    await screen.findByRole("button", { name: "Previous page" }),
  ).toBeDisabled();
});

it("renders stored incident associations and an honest timeline state", async () => {
  mount("/incidents/9");
  expect(await screen.findByText("Synthetic match")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("link", { name: "Open investigation" }));
  expect(
    await screen.findByRole("heading", { name: "Investigation Center" }),
  ).toBeInTheDocument();
  expect(screen.getByText(/Timeline, evidence references/)).toBeInTheDocument();
});

it("renders the persisted drift report and feature metrics", async () => {
  mount("/drift");
  expect(await screen.findByText("Fixture change")).toBeInTheDocument();
  expect(await screen.findByText("Destination Port")).toBeInTheDocument();
  expect(screen.getByText("18.0000")).toBeInTheDocument();
});

function openBatchAccess() {
  return screen
    .findByRole("button", { name: "Connect to batch analysis" })
    .then((button) => {
      fireEvent.change(screen.getByLabelText("Batch operator token"), {
        target: { value: "b".repeat(64) },
      });
      fireEvent.click(button);
    });
}

it("rejects non-CSV selections before sending the upload", async () => {
  const fetch = mount("/traffic-analysis");
  await openBatchAccess();
  fireEvent.change(screen.getByLabelText("Network-flow CSV"), {
    target: { files: [new File(["fixture"], "fixture.pcap")] },
  });
  fireEvent.click(screen.getByRole("button", { name: "Analyze CSV" }));
  expect(await screen.findByText("Choose a .csv file.")).toBeInTheDocument();
  expect(
    fetch.mock.calls.some(([path]) => path === "/api/v1/predict/batch"),
  ).toBe(false);
});

it("submits one multipart batch and displays server validation feedback", async () => {
  const fetch = mount("/traffic-analysis", (input) =>
    String(input) === "/api/v1/predict/batch"
      ? reply(
          {
            detail:
              "Data row 2, Flow Duration: expected a finite number or blank.",
          },
          422,
        )
      : String(input).startsWith("/api/v1/predict/batches")
        ? reply(page([]))
        : fixtures(input),
  );
  await openBatchAccess();
  fireEvent.change(screen.getByLabelText("Network-flow CSV"), {
    target: { files: [new File(["Flow Duration\ninvalid"], "fixture.csv")] },
  });
  fireEvent.click(screen.getByRole("button", { name: "Analyze CSV" }));
  expect(
    await screen.findByText(/Data row 2, Flow Duration/),
  ).toBeInTheDocument();
  expect(
    fetch.mock.calls.filter(([path]) => path === "/api/v1/predict/batch"),
  ).toHaveLength(1);
});

it("switches between five input methods and displays live collector status from metadata", async () => {
  mount("/traffic-analysis");
  const navigation = await screen.findByRole("navigation", {
    name: "Network input methods",
  });
  expect(within(navigation).getAllByRole("link")).toHaveLength(5);
  fireEvent.click(
    within(navigation).getByRole("link", { name: /Live Monitoring/ }),
  );
  expect(
    await screen.findByText(
      "Collector not configured. Live monitoring is unavailable.",
    ),
  ).toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: /start monitoring/i }),
  ).toBeNull();
  fireEvent.click(
    within(navigation).getByRole("link", { name: /API Integration/ }),
  );
  expect(await screen.findByText("JSON template")).toBeInTheDocument();
  expect(screen.getByText(/"Flow Duration": null/)).toBeInTheDocument();
  expect(
    screen.getByRole("link", { name: "Open FastAPI docs" }),
  ).toHaveAttribute("href", "/docs");
});

it("filters manual fields without dropping the rest of the deployed schema", async () => {
  const fetch = mount("/traffic-analysis/manual");
  const field = await screen.findByRole("textbox", { name: "Flow Duration" });
  fireEvent.change(field, { target: { value: "12" } });
  fireEvent.change(screen.getByRole("searchbox", { name: "Find a feature" }), {
    target: { value: "destination" },
  });
  expect(screen.queryByRole("textbox", { name: "Flow Duration" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Run prediction" }));
  expect(
    await screen.findByText("Destination Port is required."),
  ).toBeInTheDocument();
  expect(
    fetch.mock.calls.some(([path]) => path === "/api/v1/predict/manual"),
  ).toBe(false);
  fireEvent.change(screen.getByRole("textbox", { name: "Destination Port" }), {
    target: { value: "443" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Run prediction" }));
  await screen.findByText("#84");
  const call = fetch.mock.calls.find(
    ([path]) => path === "/api/v1/predict/manual",
  );
  expect(call).toBeDefined();
  expect(JSON.parse((call?.[1] as RequestInit).body as string)).toEqual({
    features: { "Flow Duration": 12, "Destination Port": 443 },
  });
  fireEvent.click(screen.getByRole("button", { name: "Clear input" }));
  expect(screen.getByRole("textbox", { name: "Flow Duration" })).toHaveValue(
    "",
  );
});

it("shows a structured PCAP validation response after uploading a capture", async () => {
  const fetch = mount("/traffic-analysis/pcap", (input) => {
    const path = String(input);
    if (path.endsWith("/capabilities"))
      return reply({
        limits: { max_bytes: 256, max_packets: 25, max_flows: 10 },
      });
    if (path.endsWith("/upload"))
      return reply(
        {
          detail: {
            code: "invalid_capture",
            message: "The capture is corrupted or truncated.",
          },
        },
        422,
      );
    return fixtures(input);
  });
  fireEvent.change(await screen.findByLabelText("PCAP operator token"), {
    target: { value: "p".repeat(64) },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Connect to PCAP diagnostics" }),
  );
  const input = await screen.findByLabelText("Capture file");
  fireEvent.change(input, {
    target: { files: [new File(["invalid"], "invalid.csv")] },
  });
  fireEvent.click(screen.getByRole("button", { name: "Inspect capture" }));
  expect(
    await screen.findByText("Choose a .pcap or .pcapng file."),
  ).toBeInTheDocument();
  expect(
    fetch.mock.calls.filter(([url]) => String(url).endsWith("/upload")),
  ).toHaveLength(0);
  fireEvent.change(input, {
    target: { files: [new File(["invalid"], "invalid.pcap")] },
  });
  fireEvent.click(screen.getByRole("button", { name: "Inspect capture" }));
  expect(
    await screen.findByText("The capture is corrupted or truncated."),
  ).toBeInTheDocument();
  const call = fetch.mock.calls.find(([url]) =>
    String(url).endsWith("/upload"),
  );
  expect(call?.[1]?.headers).toHaveProperty(
    "Authorization",
    `Bearer ${"p".repeat(64)}`,
  );
});

it("reports PCAP availability from the backend and keeps upload disabled", async () => {
  mount("/traffic-analysis/pcap", (input) =>
    String(input).endsWith("/capabilities")
      ? reply(
          {
            detail: {
              code: "pcap_disabled",
              message: "PCAP diagnostics are disabled.",
            },
          },
          503,
        )
      : fixtures(input),
  );
  fireEvent.change(await screen.findByLabelText("PCAP operator token"), {
    target: { value: "p".repeat(64) },
  });
  fireEvent.click(
    screen.getByRole("button", { name: "Connect to PCAP diagnostics" }),
  );
  expect(
    await screen.findByText("PCAP diagnostics are disabled."),
  ).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Inspect capture" })).toBeNull();
});
