import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

const fixturePath = process.env.DASHBOARD_LIVE_FLOW;
test.skip(!fixturePath, "Requires a prepared flow and a disposable live API");

test("submits to live XGBoost and follows persisted incident and drift records", async ({
  page,
  request,
}) => {
  const features = JSON.parse(readFileSync(fixturePath!, "utf8"));
  await page.setViewportSize({ width: 1440, height: 1050 });
  await page.goto("/");
  await expect(page.getByText("API connected")).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Security Overview" }),
  ).toBeVisible();
  if (process.env.DASHBOARD_SCREENSHOT) {
    await expect(
      page.getByRole("region", { name: "Recent predictions" }),
    ).toBeVisible();
    await page.screenshot({
      path: process.env.DASHBOARD_SCREENSHOT,
      type: "jpeg",
      quality: 85,
    });
  }

  await page.getByRole("link", { name: "Predictions", exact: true }).click();
  await expect(page.getByText(/XGBoost · 78 input features/)).toBeVisible();
  await page.getByRole("button", { name: "JSON", exact: true }).click();
  await page
    .getByRole("textbox", { name: "Feature JSON" })
    .fill(JSON.stringify(features));
  const prediction = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/v1/predict") &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Run prediction" }).click();
  const predictionResponse = await prediction;
  expect(predictionResponse.status()).toBe(200);
  const output = await predictionResponse.json();
  const resultTable = page.getByRole("region", { name: "Prediction results" });
  await expect(
    resultTable.getByText(`#${output.prediction_id}`, { exact: true }),
  ).toBeVisible();
  await expect(
    resultTable.getByText(output.label, { exact: true }),
  ).toBeVisible();

  const incidentPage = await (await request.get("/api/v1/incidents")).json();
  expect(incidentPage.items.length).toBeGreaterThan(0);
  const incidentId = incidentPage.items[0].id;
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  await page
    .getByRole("link", { name: new RegExp(`^#${incidentId} ·`) })
    .click();
  await expect(
    page.getByRole("region", { name: "Associated alerts" }),
  ).toBeVisible();
  await page
    .getByRole("region", { name: "Associated alerts" })
    .getByRole("link")
    .first()
    .click();
  await expect(
    page.getByRole("heading", { name: "Status history" }),
  ).toBeVisible();
  await page
    .getByRole("link", { name: `Incident #${incidentId}`, exact: true })
    .click();
  await page.getByRole("link", { name: "Open investigation" }).click();
  await expect(page.getByText(/Timeline, evidence references/)).toBeVisible();

  await page.getByRole("link", { name: "Model Drift", exact: true }).click();
  await expect(
    page.getByRole("region", { name: "Drift report history" }),
  ).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Drift features" }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Explainable AI", exact: true }).click();
  await expect(page.getByText(/does not expose a SHAP/)).toBeVisible();
});
