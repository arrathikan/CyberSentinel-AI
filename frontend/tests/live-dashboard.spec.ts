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

  await page
    .getByRole("link", { name: "Network Traffic Analysis", exact: true })
    .click();
  const inputMethods = page.getByRole("navigation", {
    name: "Network input methods",
  });
  await expect(inputMethods.getByRole("link")).toHaveCount(4);
  await inputMethods.getByRole("link", { name: /Live Monitoring/ }).click();
  await expect(
    page.getByText("Collector not configured. Live monitoring is unavailable."),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: /start monitoring/i }),
  ).toHaveCount(0);
  await inputMethods.getByRole("link", { name: /API Integration/ }).click();
  await expect(
    page.getByRole("link", { name: "Open FastAPI docs" }),
  ).toBeVisible();
  const schema = await (await request.get("/openapi.json")).json();
  expect(schema.paths["/api/v1/predict"].post).toBeDefined();
  expect(schema.paths["/api/v1/predict/manual"].post).toBeDefined();
  await page.getByText("Example JSON request", { exact: true }).click();
  const documentedPayload = JSON.parse(
    await page.locator("details pre").innerText(),
  );
  const documented = await request.post("/api/v1/predict", {
    data: documentedPayload,
  });
  expect(documented.ok()).toBeTruthy();
  await inputMethods.getByRole("link", { name: /Manual Input/ }).click();
  await expect(page.getByText(/XGBoost · 78 input features/)).toBeVisible();
  const exampleField = page.getByRole("textbox", {
    name: "Destination Port",
    exact: true,
  });
  await expect(exampleField).toHaveValue("");
  if (process.env.DASHBOARD_INPUTS_SCREENSHOT) {
    await page.screenshot({
      path: process.env.DASHBOARD_INPUTS_SCREENSHOT,
      type: "jpeg",
      quality: 85,
    });
  }
  await page.getByRole("button", { name: "Load example flow" }).click();
  await expect(exampleField).toHaveValue(
    String(documentedPayload.features["Destination Port"]),
  );
  const formSubmission = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/v1/predict/manual") &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Run prediction" }).click();
  const formResponse = await formSubmission;
  expect(formResponse.ok()).toBeTruthy();
  expect((await formResponse.json()).attack_score).toBe(
    (await documented.json()).attack_score,
  );
  await page.getByRole("button", { name: "JSON", exact: true }).click();
  await page
    .getByRole("textbox", { name: "Feature JSON" })
    .fill(JSON.stringify(features));
  const prediction = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/v1/predict/manual") &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Run prediction" }).click();
  const predictionResponse = await prediction;
  expect(predictionResponse.status()).toBe(200);
  const output = await predictionResponse.json();
  expect(output.input_source).toBe("manual");
  const external = await request.post("/api/v1/predict", {
    data: { features },
  });
  expect(external.ok()).toBeTruthy();
  const apiOutput = await external.json();
  expect(apiOutput.input_source).toBe("api");
  expect(apiOutput.attack_score).toBe(output.attack_score);
  const resultTable = page.getByRole("region", { name: "Prediction results" });
  await expect(
    resultTable.getByText(`#${output.prediction_id}`, { exact: true }),
  ).toBeVisible();
  await expect(
    resultTable.getByText(output.label, { exact: true }),
  ).toBeVisible();
  await resultTable
    .getByRole("link", { name: `#${output.prediction_id}`, exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Prediction details" }),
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
