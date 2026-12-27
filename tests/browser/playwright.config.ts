import { defineConfig } from '@playwright/test';

const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined;
// Only the Chromium projects: the other browsers must not be launched from that path.
const chromium = { launchOptions: executablePath ? { executablePath } : {} };

/**
 * Preview tests that hold in a phone's window as they are. Named here, not tagged: the others of that
 * file click in the list beside an open file, which a phone does not show.
 */
export const PHONE_PREVIEWS = /dashboard-preview\.spec\.ts.*(one click: one request|text is plain text|reasons for no preview|white and black)/;

// Firefox and WebKit: signing in, previews and actions only. With every dashboard test in all three,
// the run takes well over ten minutes.
const others = {
  testMatch: ['dashboard-whole.spec.ts', 'dashboard-preview.spec.ts'],
  grep: [/dashboard-whole\.spec\.ts.*(signing out|keyboard only|quarantine with a hold)/, PHONE_PREVIEWS],
};

export default defineConfig({
  testDir: '.',
  timeout: 30_000,
  retries: 0,
  workers: 1,
  forbidOnly: !!process.env.CI,
  reporter: [['list']],
  use: { headless: true },
  projects: [
    { name: 'chromium', use: chromium },
    // The dashboard's tasks once more in a phone's window; the others run at 1280 pixels.
    {
      name: 'phone',
      testMatch: 'dashboard-*.spec.ts',
      grep: [/@phone/, PHONE_PREVIEWS],
      use: { ...chromium, viewport: { width: 390, height: 844 } },
    },
    { name: 'firefox', ...others, use: { browserName: 'firefox' } },
    { name: 'webkit', ...others, use: { browserName: 'webkit' } },
  ],
});
