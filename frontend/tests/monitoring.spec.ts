import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";

const now = "2026-12-07T10:00:00Z";
const fixtureSession = {
  id: 1,
  interface: "fixture0",
  status: "running",
  reason: null,
  started_at: now,
  updated_at: now,
  stopped_at: null,
  model: "Fixture model",
  extractor_version: "test fixture",
  stats: {
    packets_observed: 2,
    flows_extracted: 1,
    active_flows: 0,
    incomplete_flows: 0,
    unsupported_packets: 0,
    processing_errors: 0,
    flow_capacity_drops: 0,
    snapshot_truncations: 0,
    kernel_drops: 0,
    flows: [
      {
        id: 1,
        protocol: "tcp",
        started_at: now,
        ended_at: now,
        duration_us: 349,
        forward_packets: 1,
        reverse_packets: 1,
        forward_wire_bytes: 74,
        reverse_wire_bytes: 60,
        termination: "tcp_reset",
        incomplete: false,
      },
    ],
  },
  activity: [{ recorded_at: now, packets: 2, flows: 1 }],
};

test("fixture collector controls, activity chart, connection loss, and reconnect", async ({
  page,
}) => {
  let session: typeof fixtureSession | null = null;
  let disconnected = false;
  await page.route("**/api/v1/model-info", (route) =>
    route.fulfill({
      json: { live_monitoring: { available: true }, feature_count: 78 },
    }),
  );
  await page.route("**/api/v1/monitoring/**", (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/interfaces"))
      return route.fulfill({
        json: { interfaces: ["fixture0"], max_session_seconds: 30 },
      });
    if (path.endsWith("/start")) {
      expect(route.request().postDataJSON()).toEqual({ interface: "fixture0" });
      session = fixtureSession;
      return route.fulfill({ status: 202, json: session });
    }
    if (path.endsWith("/stop")) {
      session = { ...fixtureSession, status: "stopped" };
      return route.fulfill({ status: 202, json: session });
    }
    if (path.endsWith("/status")) {
      if (disconnected) return route.fulfill({ status: 503, json: {} });
      return route.fulfill({
        json: {
          session,
          inference: {
            required_feature_count: 78,
            reason: "Fixture compatibility gate.",
          },
        },
      });
    }
    return route.fulfill({
      json: {
        items: session ? [session] : [],
        limit: 10,
        offset: 0,
        total: session ? 1 : 0,
      },
    });
  });
  await page.goto("/traffic-analysis/live");
  await page.getByLabel("Live capture operator token").fill("t".repeat(64));
  await page.getByRole("button", { name: "Connect to collector" }).click();
  await page.getByRole("button", { name: "Start monitoring" }).click();
  await expect(page.getByText("Session #1 · running")).toBeVisible();
  await expect(
    page
      .getByRole("region", { name: "Packets observed by sample interval" })
      .locator("svg"),
  ).toBeVisible();
  await expect(
    page
      .getByRole("region", { name: "Recent completed flows" })
      .getByRole("cell", { name: "TCP", exact: true }),
  ).toBeVisible();
  disconnected = true;
  await expect(page.getByText(/Connection lost/)).toBeVisible();
  disconnected = false;
  await expect(page.getByText("Session #1 · running")).toBeVisible();
  await page.getByRole("button", { name: "Stop monitoring" }).click();
  await expect(page.getByText("Session #1 · stopped")).toBeVisible();
});

test("local application reports the result of an authorized loopback collector start", async ({
  page,
}) => {
  const tokenPath = process.env.DASHBOARD_MONITORING_TOKEN_FILE;
  test.skip(
    !tokenPath,
    "Requires a configured disposable local capture backend",
  );
  const token = readFileSync(tokenPath!, "utf8").trim();
  await page.goto("/traffic-analysis/live");
  await page.getByLabel("Live capture operator token").fill(token);
  await page.getByRole("button", { name: "Connect to collector" }).click();
  await expect(page.getByLabel("Authorized interface")).toHaveValue("lo0");
  await page.getByRole("button", { name: "Start monitoring" }).click();
  await expect(page.getByText(/Session #\d+ · (running|failed)/)).toBeVisible();
  await expect(page.getByText(/Live predictions are blocked/)).toBeVisible();
  const stop = page.getByRole("button", { name: "Stop monitoring" });
  if (await stop.isVisible()) {
    await stop.click();
    await expect(page.getByText(/Session #\d+ · stopped/)).toBeVisible();
  } else {
    await expect(
      page.getByText(/lacks permission to open this interface/),
    ).toBeVisible();
  }
});
