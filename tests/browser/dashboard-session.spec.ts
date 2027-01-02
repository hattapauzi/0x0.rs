import AxeBuilder from '@axe-core/playwright';
import { chromium, expect, type Page } from '@playwright/test';
import { spawnStaff, type Account, type StaffServer } from './staff-server';
import { bar, test } from './dashboard-test';

let server: StaffServer;

test.use({ ignoreHTTPSErrors: true });

test.beforeAll(async () => {
  server = await spawnStaff();
});

test.afterAll(async () => {
  await server?.stop();
});

const signInHeading = (page: Page) => page.getByRole('heading', { name: 'Sign in' });
const review = (page: Page) => page.getByRole('heading', { name: 'Review' });

async function submit(page: Page, account: Account) {
  await page.getByLabel('Name').fill(account.name);
  await page.getByLabel('Password').fill(account.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

async function signIn(page: Page, account: Account = server.admin) {
  await page.goto(server.origin);
  await submit(page, account);
  await expect(review(page)).toBeVisible();
}

/** Nothing of the page below the session is left, not even hidden. */
async function cleared(page: Page) {
  await expect(signInHeading(page)).toBeVisible();
  await expect(page.locator('nav, header, dl, ul, article')).toHaveCount(0);
  expect(new URL(page.url()).pathname).toBe('/');
}

/** Headless pages never become hidden by themselves, so the event is made here. */
async function visibility(page: Page, state: 'hidden' | 'visible') {
  await page.evaluate((value) => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => value });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
}

/** Holds back answers of one address until released. */
async function hold(page: Page, url: string) {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  await page.route(url, async (route) => {
    await released;
    await route.continue();
  });
  return release;
}

const openSessions = () =>
  server.sql(
    'SELECT a.name FROM fhost.staff_sessions s JOIN fhost.staff_accounts a ON a.id = s.account_id ' +
      'WHERE s.revoked_at IS NULL ORDER BY 1',
  );

test.beforeEach(() => {
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
});

test('signing in opens Review', async ({ page }) => {
  await signIn(page);
  await expect(page.getByText('Flagged')).toBeVisible();
  await expect(page.getByText(/admin, version \d/)).toBeVisible();
  await expect(page.getByRole('link', { name: 'Accounts' })).toBeVisible();
});

test('a wrong password says so', async ({ page }) => {
  await page.goto(server.origin);
  await submit(page, { name: 'admin', password: 'not the password' });
  await expect(page.getByRole('alert')).toHaveText('Wrong name or password.');
  await expect(page.getByLabel('Password')).toHaveValue('');
  await expect(page.getByLabel('Password')).toBeFocused();
  await expect(signInHeading(page)).toBeVisible();
});

test('a sign-in whose /me fails leaves no session behind', async ({ page }) => {
  await page.goto(server.origin);
  await expect(signInHeading(page)).toBeVisible();
  await page.route('**/api/v1/me', (route) => route.abort());
  await submit(page, server.admin);
  await expect(page.getByRole('alert')).toContainText('cannot be reached');
  await expect.poll(openSessions).toBe('');
});

test('a 401 of /me after a right password is not called a wrong password', async ({ page }) => {
  await page.goto(server.origin);
  await expect(signInHeading(page)).toBeVisible();
  await page.route('**/api/v1/me', (route) => route.fulfill({ status: 401, json: { error: 'unauthenticated' } }));
  await submit(page, server.admin);
  await expect(page.getByRole('alert')).toHaveText('Your session has ended.');
  await expect(page.getByText('session has ended')).toHaveCount(1);
});

test('signing out says so until the server has answered', async ({ page }) => {
  await signIn(page);
  const answer = await hold(page, '**/api/v1/sessions/current');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('status')).toHaveText('Signing out…');
  answer();
  await expect(page.getByRole('status')).toHaveCount(0);
});

test('a reload stays signed in, on the same page', { tag: '@phone' }, async ({ page }) => {
  await signIn(page);
  await bar(page, 'link', 'Audit');
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Audit' })).toBeVisible();
});

test('signing out ends the session on the server and clears the page', { tag: '@phone' }, async ({ page }) => {
  await signIn(page);
  await bar(page, 'link', 'Audit');
  await bar(page, 'button', 'Sign out');
  await cleared(page);
  await expect.poll(openSessions).toBe('');
  await expect(page.getByRole('alert')).toHaveCount(0);
  await page.goBack();
  await expect(signInHeading(page)).toBeVisible();
  await expect(page.locator('nav')).toHaveCount(0);
});

test('a failed sign-out says so, and can be tried again', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/sessions/current', (route) => route.abort());
  await page.getByRole('button', { name: 'Sign out' }).click();
  await cleared(page);
  await expect(page.getByRole('alert')).toContainText('may still be active');
  expect(openSessions()).toBe('admin');
  await page.unroute('**/api/v1/sessions/current');
  await page.getByRole('button', { name: 'Try signing out again' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect.poll(openSessions).toBe('');
});

test('a 401 on any request clears the page', { tag: '@phone' }, async ({ page }) => {
  await signIn(page);
  await page.getByRole('link', { name: 'Files' }).click();
  await expect(page.getByText('Nothing on this list.')).toBeVisible();
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now()');
  await page.getByRole('link', { name: 'Review' }).click();
  await cleared(page);
  await expect(page.getByRole('status')).toContainText('session has ended');
  await expect(page.getByLabel('Name')).toBeFocused();
});

test('the page clears itself when the session expires', async ({ page }) => {
  await page.clock.install();
  await signIn(page);
  await page.clock.fastForward('07:59:00');
  await expect(review(page)).toBeVisible();
  await page.clock.fastForward('02:00');
  await cleared(page);
});

test('a tab that becomes visible as the overdue timer fires ends on the sign-in page', async ({ page }) => {
  await page.addInitScript(() => {
    const later = window.setTimeout;
    window.setTimeout = ((run: () => void, wait?: number) => {
      if (wait! > 3_600_000) Object.assign(window, { expiry: run });
      return later(run, wait);
    }) as typeof window.setTimeout;
  });
  await signIn(page);
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now()');
  // One task, as when a phone resumes: the page has not been drawn again between the two.
  await page.evaluate(() => {
    (window as unknown as { expiry(): void }).expiry();
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await cleared(page);
  await expect(page.locator('dialog')).toHaveCount(0);
  await submit(page, server.admin);
  await expect(review(page)).toBeVisible();
});

test('a page whose timer slept through the expiry clears itself within 30 seconds', async ({ page }) => {
  await page.clock.install();
  await signIn(page);
  // The clock moves, the long timer does not: as after sleep.
  await page.clock.setSystemTime(Date.now() + 9 * 3_600_000);
  await page.clock.runFor(31_000);
  await cleared(page);
});

test('a tab that becomes visible is hidden until /me has answered, and aborts nothing', async ({ page }) => {
  const counts = await hold(page, '**/api/v1/status');
  await signIn(page);
  await page.getByLabel('Name of a file or link to it').focus();
  await visibility(page, 'hidden');
  await expect(review(page)).toBeHidden();
  const me = await hold(page, '**/api/v1/me');
  await visibility(page, 'visible');
  await expect(page.getByText('Checking your session')).toBeVisible();
  await expect(review(page)).toBeHidden();
  counts();
  // By CSS: the page is still hidden, so its links have no role.
  await expect(page.locator('nav[aria-label="Lists"] a')).toHaveText([
    'Flagged 0',
    'Not checked 0',
    'Blocked 0',
  ]);
  await expect(review(page)).toBeHidden();
  me();
  await expect(review(page)).toBeVisible();
  await expect(page.getByText('Flagged')).toBeVisible();
  await expect(page.getByLabel('Name of a file or link to it')).toBeFocused();
});

test('if /me cannot be reached the page stays hidden, with "Try again"', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/me', (route) => route.abort());
  await visibility(page, 'hidden');
  await visibility(page, 'visible');
  await expect(page.getByRole('alert')).toContainText('cannot be reached');
  await expect(review(page)).toBeHidden();
  await page.keyboard.press('Escape');
  await expect(review(page)).toBeHidden();
  await page.unroute('**/api/v1/me');
  await page.getByRole('button', { name: 'Try again' }).click();
  await expect(review(page)).toBeVisible();
});

test('a page brought back by the back button is checked before it shows', async () => {
  // Playwright switches the back-forward cache off; this browser keeps it.
  const browser = await chromium.launch({
    ignoreDefaultArgs: ['--disable-back-forward-cache'],
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined,
    // The full browser: the headless shell has no back-forward cache.
    channel: 'chromium',
  });
  try {
    const page = await browser.newPage({ ignoreHTTPSErrors: true });
    await page.addInitScript(() => {
      addEventListener('pageshow', (event) => Object.assign(window, { persisted: event.persisted }));
    });
    await signIn(page);
    await page.goto(`${server.origin}/healthz`);
    server.sql('UPDATE fhost.staff_sessions SET revoked_at = now()');
    let answer = await hold(page, '**/api/v1/me');
    await page.goBack({ waitUntil: 'commit' });
    const persisted = await page.evaluate(() => (window as { persisted?: boolean }).persisted);
    if (persisted) {
      await expect(review(page)).toBeHidden();
      answer();
    } else {
      const reasons = await page.evaluate(() =>
        JSON.stringify((performance.getEntriesByType('navigation')[0] as { notRestoredReasons?: unknown }).notRestoredReasons),
      );
      test.info().annotations.push({ type: 'back-forward cache not used', description: reasons });
      // The browser did not keep the page, so the events are sent by hand.
      answer();
      await page.unroute('**/api/v1/me');
      await signIn(page);
      server.sql('UPDATE fhost.staff_sessions SET revoked_at = now()');
      await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
      // What the browser would paint when it brings the page back.
      await expect(review(page)).toBeHidden();
      answer = await hold(page, '**/api/v1/me');
      await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
      await expect(page.getByText('Checking your session')).toBeVisible();
      await expect(review(page)).toBeHidden();
      answer();
    }
    await cleared(page);
  } finally {
    await browser.close();
  }
});

test('an account disabled meanwhile is noticed when the tab becomes visible', async ({ page }) => {
  await signIn(page, server.moderator);
  server.sql("UPDATE fhost.staff_accounts SET enabled = false WHERE name = 'moderator'");
  try {
    await visibility(page, 'hidden');
    await visibility(page, 'visible');
    await cleared(page);
  } finally {
    server.sql("UPDATE fhost.staff_accounts SET enabled = true WHERE name = 'moderator'");
  }
});

/** Two tabs on the sign-in page; the administrator signs in on the first, then the moderator on the second. */
async function twoPeople(first: Page) {
  const second = await first.context().newPage();
  await first.goto(server.origin);
  await second.goto(server.origin);
  await submit(first, server.admin);
  await expect(review(first)).toBeVisible();
  await submit(second, server.moderator);
  await expect(second.getByText(/moderator, version/)).toBeVisible();
  return second;
}

test('another sign-in in a second tab: the first clears when it becomes visible', async ({ page }) => {
  await twoPeople(page);
  await visibility(page, 'hidden');
  await visibility(page, 'visible');
  await cleared(page);
});

test('another sign-in in a second tab: a read of the first shows nothing of the other', async ({ page }) => {
  await twoPeople(page);
  await page.getByRole('link', { name: 'Files' }).click();
  await cleared(page);
});

test('another sign-in in a second tab: an action of the first is not applied to the other', async ({ page }) => {
  const second = await twoPeople(page);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await cleared(page);
  await expect(page.getByRole('alert')).toContainText('Another sign-in');
  await expect(page.getByRole('button', { name: 'Try signing out again' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeEnabled();
  expect(openSessions()).toContain('moderator');
  await second.getByRole('link', { name: 'Audit' }).click();
  await second.reload();
  await expect(second.getByText(/moderator, version/)).toBeVisible();
});

test('after an upgrade the page says it is older and offers a reload', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/me', async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), version: '99.0.0' } });
  });
  await visibility(page, 'hidden');
  await visibility(page, 'visible');
  await expect(page.getByText('older than the server')).toBeVisible();
  await expect(review(page)).toBeVisible();
  await page.unroute('**/api/v1/me');
  await page.getByRole('status').getByRole('button', { name: 'Reload' }).click();
  await expect(review(page)).toBeVisible();
  await expect(page.getByText('older than the server')).toHaveCount(0);
});

test('a moderator sees no admin pages, by link or by address', { tag: '@phone' }, async ({ page }) => {
  await signIn(page, server.moderator);
  await expect(page.getByRole('link', { name: 'Accounts' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Tokens' })).toHaveCount(0);
  await page.goto(`${server.origin}/accounts`);
  await expect(review(page)).toBeVisible();
});

for (const scheme of ['light', 'dark'] as const) {
  test(`the frame on a phone, ${scheme}: bar at the bottom, the rest under More, no axe findings`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 640 });
    await page.emulateMedia({ colorScheme: scheme });
    const findings = async () => (await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id);
    await page.goto(server.origin);
    await expect(signInHeading(page)).toBeVisible();
    expect(await findings()).toEqual([]);
    await expect(page.getByLabel('Name')).toHaveCSS('font-size', '16px');
    await submit(page, server.admin);
    await expect(page.getByText('Flagged')).toBeVisible();
    expect(await findings()).toEqual([]);

    await expect(page.getByRole('button', { name: 'Sign out' })).toBeHidden();
    for (const name of ['Review', 'Files', 'Status']) {
      const box = (await page.getByRole('link', { name }).boundingBox())!;
      expect(box.y + box.height).toBeGreaterThan(600);
      expect(box.height).toBeGreaterThanOrEqual(44);
    }
    await page.getByRole('button', { name: 'More' }).click();
    for (const name of ['Networks', 'Audit', 'Accounts', 'Tokens']) {
      await expect(page.getByRole('link', { name })).toBeVisible();
    }
    expect(await findings()).toEqual([]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);

    await page.setViewportSize({ width: 761, height: 640 });
    const link = (await page.getByRole('link', { name: 'Audit' }).boundingBox())!;
    expect(link.y).toBeLessThan(120);
    await expect(page.getByRole('button', { name: 'More' })).toBeHidden();
    expect(await findings()).toEqual([]);
  });
}
