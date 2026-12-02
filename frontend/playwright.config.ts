import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  use: {
    baseURL: process.env.DASHBOARD_TEST_BASE_URL ?? "http://127.0.0.1:5173",
    screenshot: "only-on-failure",
    channel: process.env.DASHBOARD_BROWSER_CHANNEL,
  },
  projects: [{ name: "chromium", use: devices["Desktop Chrome"] }],
  webServer: process.env.DASHBOARD_EXTERNAL_SERVER
    ? undefined
    : {
        command: "npm run dev",
        url: "http://127.0.0.1:5173",
        reuseExistingServer: false,
      },
});
