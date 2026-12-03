import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";

test("uploads a real CSV, reads persisted predictions and downloads the export", async ({
  page,
  request,
}) => {
  const csvPath = process.env.DASHBOARD_BATCH_CSV;
  const tokenPath = process.env.DASHBOARD_BATCH_TOKEN_FILE;
  test.skip(
    !csvPath || !tokenPath,
    "Requires prepared CSV and a disposable authorized live API",
  );
  const token = readFileSync(tokenPath!, "utf8").trim();
  await page.goto("/traffic-analysis");
  await expect(
    page.getByRole("heading", { name: "Network Traffic Analysis" }),
  ).toBeVisible();
  await page.getByLabel("Batch operator token").fill(token);
  await page.getByRole("button", { name: "Connect to batch analysis" }).click();
  await page.getByLabel("Network-flow CSV").setInputFiles(csvPath!);
  const action = page.waitForResponse(
    (response) =>
      response.url().endsWith("/predict/batch") &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Analyze CSV" }).click();
  const response = await action;
  expect(response.status()).toBe(201);
  const batch = await response.json();
  expect(batch.status).toBe("completed");
  expect(batch.processed_rows).toBe(8);
  expect(batch.attack_count).toBeGreaterThan(0);
  expect(batch.benign_count).toBeGreaterThan(0);
  await expect(
    page.getByText(`Batch #${batch.id} completed. 8 rows persisted.`),
  ).toBeVisible();
  const table = page.getByRole("region", { name: "Batch prediction results" });
  await expect(table.getByRole("row")).toHaveCount(9);
  const results = await request.get(
    `/api/v1/predict/batches/${batch.id}/results`,
    {
      headers: { Authorization: `Bearer ${token}` },
    },
  );
  const first = (await results.json()).items[0];
  const detail = await request.get(
    `/api/v1/predictions/${first.prediction_id}`,
  );
  expect(await detail.json()).toMatchObject({
    input_source: "csv",
    attack_score: first.attack_score,
    model_name: first.model,
    created_at: first.created_at,
  });
  await page.getByLabel("Classification").selectOption("1");
  await expect(table.getByRole("row")).toHaveCount(batch.attack_count + 1);
  const alert = table
    .getByRole("row")
    .nth(1)
    .getByRole("cell")
    .last()
    .getByRole("link");
  await expect(alert).toBeVisible();

  const exported = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export results" }).click();
  const download = await exported;
  expect(download.suggestedFilename()).toBe(`batch-${batch.id}-results.csv`);
  const lines = readFileSync((await download.path())!, "utf8")
    .trim()
    .split(/\r?\n/);
  expect(lines).toHaveLength(9);
  expect(lines[0]).toContain("row_number,prediction_id,alert_id");
  const summary = await request.get(`/api/v1/predict/batches/${batch.id}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  expect(await summary.json()).toEqual(batch);
  console.log(
    `Verified batch ${batch.id}: ${batch.benign_count} benign, ${batch.attack_count} predicted attacks, ${batch.duration_ms} ms`,
  );
});
