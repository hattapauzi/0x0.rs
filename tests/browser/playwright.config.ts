import fs from 'node:fs';
import { defineConfig } from '@playwright/test';

const defaultCachedChrome =
  '/home/hatta/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome';

const executablePath =
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
  (fs.existsSync(defaultCachedChrome) ? defaultCachedChrome : undefined);

export default defineConfig({
  testDir: '.',
  timeout: 30_000,
  retries: 0,
  workers: 1,
  reporter: [['list']],
  use: {
    headless: true,
    launchOptions: executablePath ? { executablePath } : {},
  },
});
