import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";

test("operator starts an investigation and reads its persisted report", async ({
  page,
}) => {
  const tokenPath = process.env.DASHBOARD_INVESTIGATION_TOKEN_FILE;
  test.skip(
    !tokenPath,
    "Requires a disposable live incident and authorized MCP reader",
  );
  const token = readFileSync(tokenPath!, "utf8").trim();
  await page.goto("/investigation");
  const incidents = page.getByRole("combobox", { name: "Recent incidents" });
  await expect(incidents.getByRole("option")).toHaveCount(2);
  await incidents.selectOption({ index: 1 });
  await expect(
    page.getByRole("region", { name: "Associated alerts" }),
  ).toBeVisible();
  await page
    .getByRole("textbox", { name: "Investigation operator token" })
    .or(page.locator('input[name="token"]'))
    .fill(token);
  await page.getByRole("button", { name: "Connect to investigations" }).click();
  const execution = page.waitForResponse(
    (response) =>
      response.url().endsWith("/investigate") &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Start investigation" }).click();
  const response = await execution;
  expect(response.status()).toBe(201);
  const run = await response.json();
  expect(run.status).toBe("completed_with_gaps");
  expect(run.report.alerts.length).toBeGreaterThan(0);
  await expect(
    page.getByRole("heading", {
      name: "Source-referenced investigation report",
    }),
  ).toBeVisible();
  await expect(page.getByText(/Report Generated/)).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Missing evidence" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: /urn:cybersentinel:alert:/ }).first(),
  ).toBeVisible();

  const retrieved = await page.request.get(
    `/api/v1/investigations/${run.id}/report`,
    {
      headers: { Authorization: `Bearer ${token}` },
    },
  );
  expect(retrieved.status()).toBe(200);
  expect(await retrieved.json()).toEqual(run.report);
  await page.getByRole("button", { name: "Clear session credential" }).click();
  await expect(
    page.getByRole("heading", {
      name: "Source-referenced investigation report",
    }),
  ).toHaveCount(0);
});
