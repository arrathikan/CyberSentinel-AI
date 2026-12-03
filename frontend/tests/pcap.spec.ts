import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";

test("inspects an authorized capture, preserves the compatibility gate and exports diagnostics", async ({
  page,
  request,
}) => {
  const tokenPath = process.env.DASHBOARD_PCAP_TOKEN_FILE;
  test.skip(
    !tokenPath,
    "Requires the live PCAP API and a disposable PostgreSQL database",
  );
  const token = readFileSync(tokenPath!, "utf8").trim();
  await page.goto("/traffic-analysis");
  await page.getByRole("link", { name: /PCAP File Upload/ }).click();
  await page.getByLabel("PCAP operator token").fill(token);
  await page
    .getByRole("button", { name: "Connect to PCAP diagnostics" })
    .click();
  const capture = fileURLToPath(
    new URL(
      "../../backend/tests/fixtures/pcap/reference.pcapng",
      import.meta.url,
    ),
  );
  await page.getByLabel("Capture file").setInputFiles(capture);
  const submitted = page.waitForResponse(
    (response) =>
      response.url().endsWith("/traffic/pcap/upload") &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Inspect capture" }).click();
  const response = await submitted;
  expect(response.status()).toBe(201);
  const body = await response.json();
  expect(body).toMatchObject({
    status: "incompatible",
    capture_format: "pcapng",
    extracted_flows: 1,
    analyzed_flows: 0,
    attack_predictions: 0,
    benign_predictions: 0,
  });
  expect(body.compatibility.required_features).toHaveLength(78);
  await expect(page.getByText(/Predictions blocked for XGBoost/)).toBeVisible();
  const flow = page.getByRole("region", { name: "Capture flow diagnostics" });
  await expect(
    flow.getByRole("cell", { name: "349", exact: true }),
  ).toBeVisible();
  await expect(
    flow.getByRole("cell", { name: "TCP reset", exact: true }),
  ).toBeVisible();
  await page.getByLabel("Protocol").selectOption("udp");
  await expect(
    page.getByText("No supported flows match this filter."),
  ).toBeVisible();
  await page.getByLabel("Protocol").selectOption("tcp");
  await expect(flow.getByRole("row")).toHaveCount(2);
  const downloaded = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export diagnostics" }).click();
  const exportFile = await downloaded;
  expect(exportFile.suggestedFilename()).toBe(
    `pcap-${body.id}-diagnostics.csv`,
  );
  const output = readFileSync((await exportFile.path())!, "utf8");
  expect(output).toContain("tcp_reset");
  const predictions = await request.get(
    `/api/v1/traffic/pcap/${body.id}/results`,
    {
      headers: { Authorization: `Bearer ${token}` },
    },
  );
  expect(await predictions.json()).toMatchObject({
    status: "incompatible",
    total: 0,
    items: [],
  });
  await page.getByRole("button", { name: "Clear PCAP credential" }).click();
  await expect(
    page.getByRole("heading", { name: "Extracted flows" }),
  ).toHaveCount(0);
});
