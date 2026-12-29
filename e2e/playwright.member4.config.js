
const { defineConfig, devices } = require("@playwright/test");

module.exports = defineConfig({
  testDir: "./tests/member4",

  fullyParallel: false,
  workers: 1,
  retries: 0,

  timeout: 60000,

  expect: {
    timeout: 10000,
  },

  reporter: [
    ["list"],
    ["html", {
      outputFolder: "playwright-report/member4",
      open: "never",
    }],
  ],

  use: {
    baseURL: "http://localhost:5173",
    headless: true,
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
    acceptDownloads: true,
  },

  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
      },
    },
  ],

  outputDir: "test-results/member4",
});
