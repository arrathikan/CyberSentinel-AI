import "@testing-library/jest-dom/vitest";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { parseCsv, parseJson, parseNumber } from "./prediction-input";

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
      });
    case "/api/v1/predictions":
      return reply(page([], url.searchParams.has("prediction") ? 41 : 107));
    case "/api/v1/predict":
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
  const fetch = vi.fn(async (input: RequestInfo | URL) => handler(input));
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
    expect(parseJson('{"features":{"a":null,"b":2}}', ["b", "a"])).toEqual({
      b: 2,
      a: null,
    });
    expect(() => parseNumber("Infinity", "a")).toThrow("finite number");
  });
  it("checks CSV order, width, size and values", () => {
    expect(parseCsv('"a",b\r\n1e2,\r\n', ["a", "b"])).toEqual([
      { a: 100, b: null },
    ]);
    expect(() => parseCsv("b,a\n1,2", ["a", "b"])).toThrow("order");
    expect(() => parseCsv("a,b\n1", ["a", "b"])).toThrow("columns");
    expect(() => parseCsv("a,b\n" + "1,2\n".repeat(21), ["a", "b"])).toThrow(
      "20",
    );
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
  expect(fetch.mock.calls.some(([path]) => path === "/api/v1/predict")).toBe(
    false,
  );
  fireEvent.change(input, { target: { value: "100" } });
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
