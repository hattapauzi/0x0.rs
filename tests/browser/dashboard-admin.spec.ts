import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, type Request } from '@playwright/test';
import { spawnStaff, type Account, type StaffServer } from './staff-server';
import { test } from './dashboard-test';

let server: StaffServer;

test.use({ ignoreHTTPSErrors: true });

test.beforeAll(async () => {
  // Not 60, which is also what the page falls back to.
  server = await spawnStaff({ ACCESS_STATUS_SECONDS: '30' });
});

test.afterAll(async () => {
  await server?.stop();
});

test.beforeEach(() => {
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
});

const heading = (page: Page, name: string) => page.getByRole('heading', { name, exact: true });
const rows = (page: Page) => page.locator('.rows li');
const row = (page: Page, text: string) => rows(page).filter({ hasText: text });
const panel = (page: Page) => page.getByRole('dialog');
const press = (page: Page, name: string) => page.getByRole('button', { name, exact: true }).click();

async function open(page: Page, path: string, name: string, account: Account = server.admin) {
  await page.goto(server.origin);
  await page.getByLabel('Name').fill(account.name);
  await page.getByLabel('Password').fill(account.password);
  await press(page, 'Sign in');
  await expect(heading(page, 'Review')).toBeVisible();
  await page.goto(server.origin + path);
  await expect(heading(page, name)).toBeVisible();
}

/** Counts what is sent from now on, by method and path. */
function sent(page: Page, method: string, path: string) {
  const found: Request[] = [];
  page.on('request', (request) => {
    if (request.method() === method && new URL(request.url()).pathname === path) found.push(request);
  });
  return found;
}

/** The server does it, the page gets no answer; with `thenUnreachable` the list cannot be read either. */
/** Headless pages never become hidden by themselves, so the event is made here. */
async function visibility(page: Page, state: 'hidden' | 'visible') {
  await page.evaluate((value) => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => value });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
}

async function loseAnswers(page: Page, method: string, url: string, thenUnreachable?: string) {
  await page.route(url, async (route) => {
    if (route.request().method() !== method) return route.continue();
    await route.fetch();
    if (thenUnreachable) await page.route(thenUnreachable, (again) => again.abort());
    await route.abort();
  });
}

async function createAccount(page: Page, name: string, password = 'a long enough password') {
  await press(page, 'New account');
  await panel(page).getByLabel('Name').fill(name);
  await panel(page).getByLabel('Password', { exact: true }).fill(password);
  await panel(page).getByLabel('Repeat password').fill(password);
  await panel(page).getByRole('button', { name: 'Create account' }).dblclick();
}

test('the audit log names actions and links only those on files', { tag: '@phone' }, async ({ page }) => {
  server.sql(
    'INSERT INTO fhost.staff_audit (actor_kind, subject_id, action, reason) VALUES ' +
      "('system', '11111111-1111-4111-8111-111111111111', 'content_ban', 'nsfw'), " +
      "('system', '22222222-2222-4222-8222-222222222222', 'attribution_read', 'investigation')",
  );
  await open(page, '/audit', 'Audit');
  await expect(row(page, 'account created')).toContainText('by admin');
  await expect(row(page, 'file banned')).toContainText('by system');
  await expect(row(page, 'uploader address read').getByRole('link')).toHaveCount(0);
  await expect(row(page, 'account created').getByRole('link')).toHaveCount(0);
  await row(page, 'file banned').getByRole('link', { name: 'Open file' }).click();
  expect(new URL(page.url()).pathname).toBe('/files/11111111-1111-4111-8111-111111111111');
});

test('the audit log loads further pages, and a failed reload keeps them, marked as old', { tag: '@phone' }, async ({ page }) => {
  server.sql(
    'INSERT INTO fhost.staff_audit (actor_kind, subject_id, action, reason) ' +
      "SELECT 'system', gen_random_uuid(), 'hold_set', 'abuse' FROM generate_series(1, 120)",
  );
  await open(page, '/audit', 'Audit');
  await expect(rows(page)).toHaveCount(100);
  await press(page, 'Load more');
  await expect(rows(page).nth(110)).toBeVisible();
  const loaded = await rows(page).count();
  await page.route('**/api/v1/audit*', (route) => route.abort());
  await press(page, 'Reload');
  await expect(page.getByRole('alert')).toContainText('Old: the last reload failed. The server cannot be reached.');
  await expect(rows(page)).toHaveCount(loaded);
  await page.unroute('**/api/v1/audit*');
  await press(page, 'Try again');
  await expect(page.getByRole('alert')).toHaveCount(0);

  // A further page that fails makes nothing old, and is what is tried again.
  await page.route('**/api/v1/audit?before=*', (route) => route.abort());
  await press(page, 'Load more');
  await expect(page.getByRole('alert')).toContainText('Could not load more. The server cannot be reached.');
  await expect(page.getByRole('alert')).not.toContainText('Old');
  await page.unroute('**/api/v1/audit?before=*');
  await press(page, 'Try again');
  await expect(rows(page).nth(110)).toBeVisible();
  await page.route('**/api/v1/audit*', (route) => route.abort());
  await press(page, 'Reload');
  await expect(page.getByRole('alert')).toContainText('Old');
  await page.unroute('**/api/v1/audit*');
  await press(page, 'Try again');
  await expect(page.getByRole('alert')).toHaveCount(0);
  await expect(rows(page)).toHaveCount(100);
});

test('only a successful reload takes the mark "Old" away', async ({ page }) => {
  server.sql(
    'INSERT INTO fhost.staff_audit (actor_kind, subject_id, action, reason) ' +
      "SELECT 'system', gen_random_uuid(), 'hold_set', 'abuse' FROM generate_series(1, 220)",
  );
  await open(page, '/audit', 'Audit');
  await expect(rows(page)).toHaveCount(100);
  await page.route('**/api/v1/audit', (route) => route.abort());
  await press(page, 'Reload');
  await expect(page.getByRole('alert')).toContainText('Old: the last reload failed');
  await press(page, 'Load more');
  await expect(rows(page)).toHaveCount(200);
  await expect(page.getByRole('alert')).toContainText('Old: the last reload failed');

  await page.route('**/api/v1/audit?before=*', (route) => route.abort());
  await press(page, 'Load more');
  await expect(page.getByRole('alert')).toHaveCount(2);
  await expect(page.getByRole('alert').first()).toContainText('Old: the last reload failed');
  await expect(page.getByRole('alert').last()).toContainText('Could not load more.');
  await page.unroute('**/api/v1/audit?before=*');
  await page.unroute('**/api/v1/audit');
  await page.getByRole('alert').first().getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('Status reloads only while it is seen, and keeps what it has when that fails', { tag: '@phone' }, async ({ page }) => {
  await page.clock.install();
  await open(page, '/status', 'Status');
  await expect(page.getByText(/Reloads every 30 s/)).toBeVisible();
  await expect(page.locator('.checks li').first()).toBeVisible();
  await expect(page.getByText('ACCESS_STATUS_SECONDS')).toBeVisible();
  const reads = sent(page, 'GET', '/api/v1/status');

  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.clock.runFor(125_000);
  expect(reads).toHaveLength(0);

  await page.route('**/api/v1/status', (route) => route.abort());
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await expect(page.getByRole('alert')).toContainText('Old: the last reload failed');
  await expect(page.locator('.checks li').first()).toBeVisible();

  await page.unroute('**/api/v1/status');
  await page.clock.runFor(31_000);
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('accounts: create, disable, enable and change the role, each confirmed and sent once', { tag: '@phone' }, async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  const posts = sent(page, 'POST', '/api/v1/accounts');
  await createAccount(page, 'nora');
  await expect(panel(page)).toHaveCount(0);
  await expect(row(page, 'nora')).toContainText('moderator, enabled');
  expect(posts).toHaveLength(1);

  await press(page, 'Disable: nora');
  await expect(panel(page)).toContainText("This ends the account's sessions.");
  await expect(row(page, 'nora')).toContainText('enabled');
  await panel(page).getByRole('button', { name: 'Disable account' }).click();
  await expect(row(page, 'nora')).toContainText('disabled');
  await press(page, 'Enable: nora');
  await panel(page).getByRole('button', { name: 'Enable account' }).click();
  await expect(row(page, 'nora')).toContainText('enabled');

  await press(page, 'Change role: nora');
  await expect(panel(page).getByRole('heading')).toHaveText('Change role of nora from moderator to admin');
  await panel(page).getByRole('button', { name: 'Change role' }).click();
  await expect(row(page, 'nora')).toContainText('admin, enabled');
  await expect(page.getByRole('button', { name: 'Change role: nora' })).toBeFocused();
  server.sql("UPDATE fhost.staff_accounts SET role = 'moderator' WHERE name = 'nora'");
});

test('a password is typed twice and confirmed', { tag: '@phone' }, async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  const patches: Request[] = [];
  page.on('request', (request) => request.method() === 'PATCH' && patches.push(request));
  await press(page, 'Set password: moderator');
  await panel(page).getByLabel('New password').fill(server.moderator.password);
  await panel(page).getByLabel('Repeat password').fill('something else');
  await press(page, 'Continue');
  await expect(panel(page).getByRole('alert')).toHaveText('The passwords differ.');
  await panel(page).getByLabel('Repeat password').fill(server.moderator.password);
  await press(page, 'Continue');
  expect(patches).toHaveLength(0);
  await panel(page).getByRole('button', { name: 'Set password' }).click();
  await expect(panel(page)).toHaveCount(0);
  expect(patches).toHaveLength(1);
});

test('the refusal for the last administrator is shown', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await press(page, 'Disable: admin');
  await expect(panel(page)).toContainText('you will sign in again');
  await panel(page).getByRole('button', { name: 'Disable account' }).click();
  await expect(panel(page).getByRole('alert')).toContainText('last enabled administrator');
  await expect(row(page, 'admin').first()).toContainText('admin, enabled');
});

test('changing the own account ends in signing in again', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await press(page, 'Set password: admin');
  await panel(page).getByLabel('New password').fill(server.admin.password);
  await panel(page).getByLabel('Repeat password').fill(server.admin.password);
  await press(page, 'Continue');
  await panel(page).getByRole('button', { name: 'Set password' }).click();
  await expect(heading(page, 'Sign in')).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByRole('status')).toContainText('session has ended');
  // Where typing goes.
  await expect(page.getByLabel('Name')).toBeFocused();
});

test('a lost answer to an own change is mentioned after signing in again', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await press(page, 'Set password: admin');
  await panel(page).getByLabel('New password').fill(server.admin.password);
  await panel(page).getByLabel('Repeat password').fill(server.admin.password);
  await press(page, 'Continue');
  await loseAnswers(page, 'PATCH', '**/api/v1/accounts/*');
  await panel(page).getByRole('button', { name: 'Set password' }).click();
  await expect(heading(page, 'Sign in')).toBeVisible();
  await page.getByLabel('Name').fill(server.admin.name);
  await page.getByLabel('Password').fill(server.admin.password);
  await press(page, 'Sign in');
  await expect(page.getByRole('alert')).toContainText('changing an account');
});

test('an unknown result is mentioned even if the session ends while its panel is open', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await press(page, 'Set password: admin');
  await panel(page).getByLabel('New password').fill(server.admin.password);
  await panel(page).getByLabel('Repeat password').fill(server.admin.password);
  await press(page, 'Continue');
  // As a phone that loses its connection: neither the answer nor the reload arrives.
  await loseAnswers(page, 'PATCH', '**/api/v1/accounts/*', '**/api/v1/accounts');
  await panel(page).getByRole('button', { name: 'Set password' }).click();
  await expect(panel(page)).toContainText('Unknown result');
  await expect(page.getByText('Old: the last reload failed')).toBeAttached();
  await visibility(page, 'hidden');
  await visibility(page, 'visible');
  await expect(heading(page, 'Sign in')).toBeVisible();
  await page.getByLabel('Name').fill(server.admin.name);
  await page.getByLabel('Password').fill(server.admin.password);
  await press(page, 'Sign in');
  await expect(page.getByRole('alert')).toContainText('changing an account');
});

test('after an unknown result the panel can be closed before the reload ends', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await page.route('**/api/v1/accounts', async (route) => {
    // The POST is done by the server and gets no answer; the reload after it never ends.
    if (route.request().method() !== 'POST') return;
    await route.fetch();
    await route.abort();
  });
  await createAccount(page, 'quin');
  await expect(panel(page)).toContainText('Unknown result');
  await panel(page).getByRole('button', { name: 'Close' }).click();
  await expect(panel(page)).toHaveCount(0);
});

test('a held Enter key confirms nothing', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  const patches: Request[] = [];
  page.on('request', (request) => request.method() === 'PATCH' && patches.push(request));
  await page.getByRole('button', { name: 'Disable: moderator' }).focus();
  await page.keyboard.down('Enter');
  await expect(panel(page)).toBeVisible();
  // A key that is held repeats.
  await page.keyboard.down('Enter');
  await page.keyboard.down('Enter');
  await page.keyboard.up('Enter');
  await expect(panel(page).getByRole('heading')).toBeFocused();
  await expect(panel(page).getByRole('button', { name: 'Disable account' })).toBeEnabled();
  expect(patches).toHaveLength(0);
});

test('names lose the spaces a phone keyboard adds', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await createAccount(page, ' rosa ');
  await expect(row(page, 'rosa')).toBeVisible();
  await page.goto(`${server.origin}/tokens`);
  await issue(page, 'spare phone ');
  await expect(panel(page).locator('code')).toBeVisible();
  await expect(panel(page).getByRole('heading')).toHaveText('Token spare phone');
});

test('a running change cannot be closed', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  await page.route('**/api/v1/accounts', async (route) => {
    if (route.request().method() === 'POST') await released;
    await route.continue();
  });
  await createAccount(page, 'otto');
  await expect(panel(page).getByRole('button', { name: 'Close' })).toBeDisabled();
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  await expect(panel(page)).toBeVisible();
  release();
  await expect(panel(page)).toHaveCount(0);
  await expect(row(page, 'otto')).toBeVisible();
});

test('a lost answer about an account says what may have happened and reloads', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await loseAnswers(page, 'POST', '**/api/v1/accounts');
  const posts = sent(page, 'POST', '/api/v1/accounts');
  await createAccount(page, 'pia');
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result: creating an account');
  await expect(panel(page)).toContainText('check the list before creating it again');
  await expect(panel(page).getByRole('button', { name: 'Create account' })).toHaveCount(0);
  await expect(row(page, 'pia')).toBeVisible();
  expect(posts).toHaveLength(1);
});

test('accounts keep what is shown when the reload fails', async ({ page }) => {
  await open(page, '/accounts', 'Accounts');
  await loseAnswers(page, 'PATCH', '**/api/v1/accounts/*', '**/api/v1/accounts');
  await press(page, 'Disable: moderator');
  await panel(page).getByRole('button', { name: 'Disable account' }).click();
  await expect(panel(page).getByRole('alert')).toContainText('may have changed');
  await panel(page).getByRole('button', { name: 'Close' }).click();
  await expect(page.getByRole('alert')).toContainText('Old: the last reload failed');
  await expect(row(page, 'moderator moderator')).toContainText('enabled');
  server.sql("UPDATE fhost.staff_accounts SET enabled = true WHERE name = 'moderator'");
});

async function issue(page: Page, name: string) {
  await press(page, 'New token');
  await panel(page).getByLabel('Name').fill(name);
  await panel(page).getByRole('button', { name: 'Issue token' }).dblclick();
}

test('a token secret is shown once, closing asks first, and then it is gone', { tag: '@phone' }, async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: server.origin });
  await open(page, '/tokens', 'Tokens');
  const posts = sent(page, 'POST', '/api/v1/tokens');
  await issue(page, 'backup');
  const secret = (await panel(page).locator('code').textContent())!;
  expect(secret.length).toBeGreaterThan(20);
  expect(posts).toHaveLength(1);
  await press(page, 'Copy');
  await expect(panel(page).getByRole('status')).toHaveText('Copied.');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(secret);

  await page.keyboard.press('Escape');
  await expect(panel(page)).toContainText('The secret is not shown again.');
  await page.keyboard.press('Escape');
  await expect(panel(page).locator('code')).toBeVisible();
  await press(page, 'Close');
  await press(page, 'Close it');
  await expect(panel(page)).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'New token' })).toBeFocused();
  expect(await page.content()).not.toContain(secret);
  expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage, history.state]))).not.toContain(secret);

  await expect(row(page, 'backup')).toContainText('active');
  await press(page, 'Revoke: backup');
  await expect(panel(page).getByRole('heading')).toBeFocused();
  await panel(page).getByRole('button', { name: 'Revoke token' }).click();
  await expect(row(page, 'backup')).toContainText('revoked');
  // Its button went with the revocation.
  await expect(heading(page, 'Tokens')).toBeFocused();
});

test('a lost answer about a token says that one may exist; a failed reload keeps the list', async ({ page }) => {
  await open(page, '/tokens', 'Tokens');
  await loseAnswers(page, 'POST', '**/api/v1/tokens');
  await issue(page, 'mirror');
  await expect(panel(page).getByRole('alert')).toContainText('A token may exist');
  await expect(panel(page).getByRole('button', { name: 'Issue token' })).toHaveCount(0);
  await expect(row(page, 'mirror')).toBeVisible();
  await press(page, 'Close');

  await page.unroute('**/api/v1/tokens');
  await loseAnswers(page, 'DELETE', '**/api/v1/tokens/*', '**/api/v1/tokens');
  await press(page, 'Revoke: mirror');
  await panel(page).getByRole('button', { name: 'Revoke token' }).click();
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result: revoking a token');
  await press(page, 'Close');
  await expect(page.getByRole('alert')).toContainText('Old: the last reload failed');
  await expect(row(page, 'mirror')).toContainText('active');
});

test('a secret shown when the session ends is gone', async ({ page }) => {
  await open(page, '/tokens', 'Tokens');
  await issue(page, 'expiring');
  const secret = (await panel(page).locator('code').textContent())!;
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
  await visibility(page, 'hidden');
  await visibility(page, 'visible');
  await expect(heading(page, 'Sign in')).toBeVisible();
  expect(await page.content()).not.toContain(secret);
});

test('"Load more" brings the further accounts and tokens', async ({ page }) => {
  server.sql(
    'INSERT INTO fhost.staff_accounts (id, name, role, password_hash) ' +
      "SELECT gen_random_uuid(), 'many' || n, 'moderator', 'x' FROM generate_series(1, 100) n",
  );
  server.sql(
    'INSERT INTO fhost.api_tokens (id, name, scope, verifier_hash, created_by) ' +
      "SELECT gen_random_uuid(), 'many' || n, 'fetch', sha256(convert_to('many' || n, 'UTF8')), " +
      "(SELECT id FROM fhost.staff_accounts WHERE name = 'admin') FROM generate_series(1, 101) n",
  );
  for (const [path, name] of [['/accounts', 'Accounts'], ['/tokens', 'Tokens']] as const) {
    await open(page, path, name);
    await expect(rows(page)).toHaveCount(100);
    await press(page, 'Load more');
    await expect(rows(page).nth(100)).toBeVisible();
    await expect(page.getByRole('button', { name: 'Load more' })).toHaveCount(0);
    server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
  }
  server.sql("DELETE FROM fhost.api_tokens WHERE name LIKE 'many%'");
  server.sql("DELETE FROM fhost.staff_accounts WHERE name LIKE 'many%'");
});

test('the back button neither drops a running change nor a secret without asking', async ({ page }) => {
  await open(page, '/', 'Review');
  await page.getByRole('link', { name: 'Tokens' }).click();
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  await page.route('**/api/v1/tokens', async (route) => {
    if (route.request().method() === 'POST') await released;
    await route.continue();
  });
  await issue(page, 'back');
  await expect(panel(page).getByRole('button', { name: 'Close' })).toBeDisabled();
  await page.goBack();
  await expect(panel(page)).toBeVisible();
  expect(new URL(page.url()).pathname).toBe('/tokens');
  release();
  await expect(panel(page).locator('code')).toBeVisible();

  await page.goBack();
  await expect(panel(page)).toContainText('The secret is not shown again.');
  await press(page, 'Keep open');
  await expect(panel(page).locator('code')).toBeVisible();
  expect(new URL(page.url()).pathname).toBe('/tokens');
});

for (const scheme of ['light', 'dark'] as const) {
  test(`the four pages and their panels on a phone, ${scheme}: no axe findings, no sideways scroll`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 640 });
    await page.emulateMedia({ colorScheme: scheme });
    const check = async () => {
      expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id)).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
    };
    await open(page, '/status', 'Status');
    await expect(page.locator('.checks li').first()).toBeVisible();
    await check();
    for (const [path, name, button] of [
      ['/audit', 'Audit', undefined],
      ['/accounts', 'Accounts', 'New account'],
      ['/tokens', 'Tokens', 'New token'],
    ] as const) {
      await page.goto(server.origin + path);
      await expect(heading(page, name)).toBeVisible();
      await expect(page.getByText('Loading…')).toHaveCount(0);
      await check();
      if (!button) continue;
      await press(page, button);
      await check();
    }
    await panel(page).getByLabel('Name').fill('w'.repeat(128));
    await panel(page).getByRole('button', { name: 'Issue token' }).click();
    await expect(panel(page).locator('code')).toBeVisible();
    await check();
  });
}

test('an account created through a cut connection is not reported as not done', async ({ page, browserName }) => {
  await open(page, '/accounts', 'Accounts');
  const statuses = server.cutFirstAnswer('/api/v1/accounts');
  await createAccount(page, 'cut-account');
  const alert = panel(page).getByRole('alert');
  if (browserName === 'chromium') {
    await expect(alert).toContainText('exists already, possibly from this attempt');
    expect(statuses).toEqual([201, 409]);
  } else await expect(alert).toBeVisible();
  await expect(row(page, 'cut-account')).toHaveCount(1);
});

test('a token issued through a cut connection shows both in the list, and marks the new one', async ({
  page,
  browserName,
}) => {
  // Past one page: the twin would otherwise be out of sight.
  server.sql(
    `INSERT INTO fhost.api_tokens (id, name, scope, verifier_hash, created_by)
     SELECT gen_random_uuid(), 'filler', 'fetch', sha256(gen_random_uuid()::text::bytea), id
     FROM fhost.staff_accounts, generate_series(1, 2000) WHERE name = 'admin'`,
  );
  await open(page, '/tokens', 'Tokens');
  await expect(rows(page)).toHaveCount(100);
  await press(page, 'New token');
  await panel(page).getByLabel('Name').fill('cut-token');
  server.cutFirstAnswer('/api/v1/tokens');
  await panel(page).getByRole('button', { name: 'Issue token' }).click();
  if (browserName !== 'chromium') return;
  await expect(panel(page)).toContainText('Copy the secret now.');
  await expect(row(page, 'cut-token')).toHaveCount(2);
  await expect(row(page, 'cut-token').filter({ hasText: 'just issued' })).toHaveCount(1);
});
