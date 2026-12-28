import { defineConfig, devices } from '@playwright/test';

const baseURL = 'http://127.0.0.1:14338';

export default defineConfig({
  testDir: 'tests/e2e',
  // The tests share one Strapi server and its seeded users
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  reporter: process.env.CI ? [['github'], ['html', { open: 'never' }]] : 'list',
  use: { baseURL, locale: 'en-US', trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: devices['Desktop Chrome'] }],
  webServer: {
    command: 'node tests/e2e/server.mjs',
    // Not `url`: on WSL with mirrored networking, checking a closed port hangs
    wait: { stdout: /Strapi started successfully/ },
    timeout: 120_000,
  },
});
