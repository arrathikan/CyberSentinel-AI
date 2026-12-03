import { expect, test } from "@playwright/test";

test("responsive navigation and keyboard access", async ({ page }) => {
  await page.route("**/api/v1/**", (route) =>
    route.fulfill({
      json: { items: [], total: 0, offset: 0, limit: 20 },
    }),
  );
  await page.route("**/api/v1/model-info", (route) =>
    route.fulfill({
      json: {
        model: "Fixture model",
        feature_count: 1,
        required_features: ["Feature"],
        threshold: 0.5,
      },
    }),
  );
  await page.route("**/health", (route) =>
    route.fulfill({
      json: {
        model_loaded: true,
        database: { connected: true, status: "healthy" },
      },
    }),
  );
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Security Overview" }),
  ).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(
    page.getByRole("link", { name: "Skip to content" }),
  ).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(
    page.getByRole("button", { name: "Open navigation" }),
  ).toBeFocused();
  await page.keyboard.press("Enter");
  await page.getByRole("link", { name: "Predictions", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Predictions", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Feature" })).toBeVisible();
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page
    .getByRole("link", { name: "Network Traffic Analysis", exact: true })
    .click();
  const methods = page.getByRole("navigation", {
    name: "Network input methods",
  });
  await expect(methods.getByRole("link")).toHaveCount(4);
  const manual = methods.getByRole("link", { name: /Manual Input/ });
  await manual.focus();
  await page.keyboard.press("Enter");
  await expect(manual).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("textbox", { name: "Feature" })).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
});
