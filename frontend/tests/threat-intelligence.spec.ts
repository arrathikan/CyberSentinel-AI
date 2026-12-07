import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";

const base = "**/api/v1/threat-intelligence";
const token = "t".repeat(64);

async function connect(page: Page, credential: string) {
  await page.getByLabel("Threat intelligence operator token").fill(credential);
  await page.getByRole("button", { name: "Connect analyst view" }).click();
}

test("analyst authorizes an incident lookup and sees saved evidence", async ({
  page,
}) => {
  let submitted = false;
  const observation = {
    id: 12,
    provider: "abuseipdb",
    indicator: "8.8.4.4",
    status: "found",
    observed_at: "2026-12-08T00:00:00Z",
    expires_at: "2026-12-08T01:00:00Z",
    signals: {
      score: 23,
      reports: 6,
      report_window_days: 30,
      classification: null,
      riot: null,
      noise: null,
    },
  };
  await page.route(base + "/providers", async (route) => {
    expect(route.request().headers().authorization).toBe("Bearer " + token);
    await route.fulfill({
      json: {
        providers: [
          {
            id: "abuseipdb",
            name: "AbuseIPDB",
            configured: true,
            ip_versions: [4, 6],
          },
        ],
      },
    });
  });
  await page.route(base + "/observations?*", async (route) => {
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("context_kind")).toBe("incident");
    expect(params.get("context_id")).toBe("17");
    await route.fulfill({
      json: {
        items: submitted ? [observation] : [],
        total: submitted ? 1 : 0,
        limit: 10,
        offset: 0,
      },
    });
  });
  await page.route(base + "/lookups", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      indicator: observation.indicator,
      provider: "abuseipdb",
      authorize_external_lookup: true,
      context: { kind: "incident", id: 17 },
    });
    submitted = true;
    await route.fulfill({
      json: {
        status: "found",
        evidence: observation,
        cached: false,
        retry_after: null,
      },
    });
  });

  await page.goto("/threat-intelligence?kind=incident&id=17");
  await connect(page, token);
  await page
    .getByRole("combobox", { name: "Provider", exact: true })
    .selectOption("abuseipdb");
  await page
    .getByLabel("Public IP address", { exact: true })
    .fill(observation.indicator);
  await page.getByRole("button", { name: "Look up public IP" }).click();
  expect(submitted).toBe(false);

  const approval = page.getByRole("checkbox", { name: /authorize sending/ });
  await approval.check();
  await page.getByRole("button", { name: "Look up public IP" }).click();
  await expect(
    page.getByRole("status").filter({ hasText: /Provider observation saved/ }),
  ).toBeVisible();
  await expect(
    page
      .getByRole("region", { name: "Reputation observations" })
      .getByRole("cell", { name: /Abuse confidence 23\/100/ }),
  ).toBeVisible();
  await expect(approval).not.toBeChecked();
  await page.getByRole("button", { name: "Disconnect analyst view" }).click();
  await expect(
    page.getByText(observation.indicator, { exact: true }),
  ).toHaveCount(0);
});

test("unavailable access explains the failure", async ({ page }) => {
  await page.route(base + "/providers", (route) =>
    route.fulfill({
      status: 503,
      json: { detail: "Threat intelligence is disabled." },
    }),
  );
  await page.goto("/threat-intelligence");
  await connect(page, token);
  await expect(
    page.getByText("Threat intelligence is disabled."),
  ).toBeVisible();
  await expect(page.getByLabel("Public IP address")).toHaveCount(0);
});

test("local dashboard connects without sending an indicator", async ({
  page,
}) => {
  const tokenPath = process.env.DASHBOARD_THREAT_INTEL_TOKEN_FILE;
  test.skip(
    !tokenPath,
    "Requires an enabled local API without external provider credentials",
  );
  await page.goto("/threat-intelligence");
  await connect(page, readFileSync(tokenPath!, "utf8").trim());
  await expect(
    page.getByText("No external providers are configured."),
  ).toBeVisible();
  await expect(
    page.getByText("No reputation observations have been saved for this view."),
  ).toBeVisible();
});
