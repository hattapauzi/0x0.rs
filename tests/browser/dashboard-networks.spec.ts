import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, type Request } from '@playwright/test';
import { spawnStaff, type Account, type StaffServer } from './staff-server';
import { longLink } from './server';
import { test } from './dashboard-test';

let server: StaffServer;

test.use({ ignoreHTTPSErrors: true });

test.beforeAll(async () => {
  server = await spawnStaff();
});

test.afterAll(async () => {
  await server?.stop();
});

test.beforeEach(() => {
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
});

const panel = (page: Page) => page.getByRole('dialog');
const rows = (page: Page) => page.locator('.rows li');
const row = (page: Page, text: string) => rows(page).filter({ hasText: text });
const press = (page: Page, name: string) => page.getByRole('button', { name, exact: true }).click();

async function open(page: Page, path = '/networks', account: Account = server.admin) {
  await page.goto(server.origin);
  await page.getByLabel('Name').fill(account.name);
  await page.getByLabel('Password').fill(account.password);
  await press(page, 'Sign in');
  await expect(page.getByRole('heading', { name: 'Review' })).toBeVisible();
  await page.goto(server.origin + path);
}

/** An upload as from `ip`: the public listener trusts the proxy on the loopback address. */
function upload(ip: string, name: string) {
  const form = new FormData();
  form.set('file', new Blob([`harmless ${name} ${ip}`], { type: 'text/plain' }), `${name}.txt`);
  return fetch(`${server.publicOrigin}/`, { method: 'POST', body: form, headers: { 'x-forwarded-for': ip } });
}

async function uploaded(ip: string, name: string) {
  const response = await upload(ip, name);
  expect(response.status, name).toBe(200);
  const link = await longLink((await response.text()).trim());
  const id = new URL(link).pathname.slice(1).split('.')[0]!;
  const subject = server.sql(
    `SELECT p.subject_id FROM fhost.links l JOIN fhost.payloads p USING (digest) WHERE l.id = '${id}'`,
  );
  return { link, id, subject };
}

const status = async (link: string) => (await fetch(link)).status;
const refused = async (ip: string) => (await upload(ip, `probe-${Math.random()}`)).status !== 200;
const blocks = (network: string) =>
  server.sql(`SELECT reason, expires_at IS NOT NULL FROM fhost.network_bans WHERE network = '${network}'`);

function sent(page: Page, method: string, path: RegExp) {
  const found: Request[] = [];
  page.on('request', (request) => {
    if (request.method() === method && path.test(new URL(request.url()).pathname)) found.push(request);
  });
  return found;
}

/** Blocks an address by the database alone, and answers with the block's identifier. */
const block = (network: string) =>
  server.sql(
    `INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at)
     SELECT gen_random_uuid(), '${network}', 'abuse', id, now() FROM fhost.staff_accounts WHERE name = 'admin'
     RETURNING id`,
  );

async function add(page: Page, network: string, reason?: string, duration?: string) {
  await press(page, 'Block a network');
  await panel(page).getByLabel('Address or network').fill(network);
  if (reason) await panel(page).getByLabel('Reason').selectOption(reason);
  if (duration) await panel(page).getByLabel('Duration').fill(duration);
  await panel(page).getByRole('button', { name: 'Block', exact: true }).dblclick();
}

test('a network is added with a reason and a duration, once, and is then refused', { tag: '@phone' }, async ({ page }) => {
  await open(page);
  expect(await refused('198.51.100.7')).toBe(false);
  const posts = sent(page, 'POST', /\/networks$/);
  await add(page, '198.51.100.0/24', 'spam', '24h');
  await expect(panel(page)).toHaveCount(0);
  await expect(row(page, '198.51.100.0/24')).toContainText('Spam, until');
  expect(blocks('198.51.100.0/24')).toBe('spam|t');
  expect(await refused('198.51.100.7')).toBe(true);
  expect(posts).toHaveLength(1);

  await add(page, '2001:db8::/32');
  await expect(row(page, '2001:db8::/32')).toContainText('Abuse, permanent');
  expect(blocks('2001:db8::/32')).toBe('abuse|f');
});

test('what the server or the form refuses is shown in the open panel', async ({ page }) => {
  await open(page);
  const posts = sent(page, 'POST', /\/networks$/);
  await add(page, '198.51.100.9', undefined, 'soon');
  await expect(panel(page).getByRole('alert')).toContainText('Enter a duration');
  expect(posts).toHaveLength(0);
  await panel(page).getByLabel('Duration').fill('');
  await panel(page).getByLabel('Address or network').fill('not an address');
  await panel(page).getByRole('button', { name: 'Block', exact: true }).click();
  await expect(panel(page).getByRole('alert')).toContainText('invalid network');
});

test('removing a block is confirmed first, and then uploads are taken again', { tag: '@phone' }, async ({ page }) => {
  block('203.0.113.50/32');
  await open(page);
  expect(await refused('203.0.113.50')).toBe(true);
  const deletes = sent(page, 'DELETE', /\/networks\//);
  await press(page, 'Remove: 203.0.113.50/32');
  await expect(panel(page)).toContainText('Abuse, permanent');
  await expect(panel(page).getByRole('heading')).toBeFocused();
  expect(deletes).toHaveLength(0);
  await panel(page).getByRole('button', { name: 'Remove block' }).click();
  await expect(row(page, '203.0.113.50/32')).toHaveCount(0);
  expect(blocks('203.0.113.50/32')).toBe('');
  expect(await refused('203.0.113.50')).toBe(false);
});

test('a lost answer says what may have happened; a failed reload keeps the list', async ({ page }) => {
  block('203.0.113.51/32');
  await open(page);
  await expect(row(page, '203.0.113.51/32')).toBeVisible();
  const posts = sent(page, 'POST', /\/networks$/);
  await page.route('**/api/v1/networks', async (route) => {
    if (route.request().method() !== 'POST') return route.abort();
    await route.fetch();
    await route.abort();
  });
  await add(page, '203.0.113.52');
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result: blocking a network');
  await expect(panel(page).getByRole('button', { name: 'Block', exact: true })).toHaveCount(0);
  await panel(page).getByRole('button', { name: 'Close' }).click();
  await expect(page.getByRole('alert')).toContainText('Old: the last reload failed');
  await expect(row(page, '203.0.113.51/32')).toBeVisible();
  expect(posts).toHaveLength(1);
  expect(blocks('203.0.113.52/32')).toBe('abuse|f');
});

test('more than a page of blocks is loaded with a button', { tag: '@phone' }, async ({ page }) => {
  server.sql(
    `INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at)
     SELECT gen_random_uuid(), ('10.9.' || n || '.1')::inet::cidr, 'abuse', a.id, now()
     FROM fhost.staff_accounts a, generate_series(0, 109) n WHERE a.name = 'admin'`,
  );
  await open(page);
  await expect(rows(page)).toHaveCount(100);
  await press(page, 'Load more');
  await expect(rows(page).nth(100)).toBeVisible();
  server.sql("DELETE FROM fhost.network_bans WHERE network <<= '10.9.0.0/16'");
});

test('the links of a block: the newest 100, while an action takes the oldest 100', { tag: '@phone' }, async ({ page }) => {
  test.setTimeout(120_000);
  const files: Awaited<ReturnType<typeof uploaded>>[] = [];
  for (let n = 0; n < 101; n++) files.push(await uploaded('192.0.2.100', `many-${n}`));
  const id = block('192.0.2.100/32');
  await open(page);
  await page.getByRole('link', { name: 'Show links: 192.0.2.100/32' }).click();
  await expect(page.getByRole('heading', { name: 'Links uploaded from 192.0.2.100/32' })).toBeVisible();
  await expect(rows(page)).toHaveCount(100);
  await expect(page.getByText('Only the newest 100 links are shown.')).toBeVisible();
  await expect(rows(page).first()).toContainText('many-100.txt');
  await expect(rows(page).last()).toContainText('many-1.txt');
  expect(new URL(page.url()).pathname).toBe(`/networks/${id}`);
  await page.reload();
  await expect(rows(page)).toHaveCount(100);

  await act(page, 'Ban', 'spam', 100, 'only its oldest 100');
  await expect(page.getByText('Ban: done.')).toBeVisible();
  expect(await status(files[0]!.link)).toBe(451);
  expect(await status(files[100]!.link)).toBe(200);
});

/** Chooses an action on all links, reads what it would do, types the phrase and confirms. */
async function act(page: Page, action: string, reason: string, links = 2, says = 'to confirm') {
  await press(page, 'Act on these links');
  await panel(page).getByLabel('Action').selectOption({ label: action });
  await panel(page).getByLabel('Reason').selectOption(reason);
  await press(page, 'Continue');
  await expect(panel(page)).toContainText(says);
  await panel(page).getByLabel('to confirm').fill(`apply bulk ${links}`);
  await panel(page).getByRole('button', { name: action, exact: true }).click();
  await expect(panel(page)).toHaveCount(0);
}

for (const [action, ip, check] of [
  ['Remove link', '192.0.2.11', "scope = 'link' AND kind = 'link_remove'"],
  ['Quarantine', '192.0.2.12', "scope = 'digest' AND kind = 'quarantine'"],
  ['Ban', '192.0.2.13', "scope = 'digest' AND kind = 'ban'"],
] as const) {
  test(`"${action}" on all links of a block needs the bulk phrase and is applied`, { tag: '@phone' }, async ({ page }) => {
    const files = [await uploaded(ip, `${action}-a`), await uploaded(ip, `${action}-b`)];
    const id = block(`${ip}/32`);
    await open(page, `/networks/${id}`);
    await expect(rows(page)).toHaveCount(2);
    expect(await status(files[0]!.link)).toBe(200);
    await act(page, action, 'spam');
    for (const file of files) expect(await status(file.link)).not.toBe(200);
    const own = files.map((file) => `'${file.subject}'`).join(', ');
    expect(
      server.sql(`SELECT count(*) FROM fhost.restrictions WHERE ${check} AND lifted_at IS NULL
                  AND digest IN (SELECT digest FROM fhost.payloads WHERE subject_id IN (${own}))`),
    ).toBe('2');
    // Only a link's own removal marks it; a block of the file does not.
    if (action === 'Remove link') await expect(rows(page).first()).toContainText('restricted');
  });
}

test('"Block this address" fills the form from a file, only while the address is shown', { tag: '@phone' }, async ({ page }) => {
  const file = await uploaded('192.0.2.33', 'evidence');
  await open(page, `/files/${file.subject}`);
  const offer = page.getByRole('button', { name: 'Block this address' });
  const posts = sent(page, 'POST', /\/networks$/);
  await offer.focus();
  // Held, Enter repeats: it must not send what has only just been filled in.
  await page.keyboard.down('Enter');
  await expect(panel(page)).toBeVisible();
  await page.keyboard.down('Enter');
  await page.keyboard.up('Enter');
  await expect(panel(page).getByLabel('Address or network')).toHaveValue('192.0.2.33');
  expect(posts).toHaveLength(0);
  await panel(page).getByRole('button', { name: 'Block', exact: true }).click();
  await expect(panel(page)).toHaveCount(0);
  await expect(page.getByRole('status').filter({ hasText: 'blocked' })).toContainText('192.0.2.33');
  expect(blocks('192.0.2.33/32')).toBe('abuse|f');
  expect(await refused('192.0.2.33')).toBe(true);
  // The address is in no address of the page.
  expect(page.url()).not.toContain('192.0.2.33');

  server.sql('DELETE FROM fhost.link_attribution');
  await press(page, 'Reload file');
  await expect(offer).toHaveCount(0);
});

test('an address whose disclosure time has passed is not offered', async ({ page }) => {
  const file = await uploaded('192.0.2.34', 'late');
  await page.route('**/api/v1/files/*', async (route) => {
    const response = await route.fetch();
    const json = await response.json();
    for (const link of json.links) {
      if (link.attribution) link.attribution.disclosure_until = '2020-01-01T00:00:00Z';
    }
    await route.fulfill({ response, json });
  });
  await open(page, `/files/${file.subject}`);
  await expect(page.getByText('192.0.2.34')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Block this address' })).toHaveCount(0);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`networks on a phone, ${scheme}: no axe findings, no sideways scroll`, async ({ page }) => {
    await page.setViewportSize({ width: 360, height: 640 });
    await page.emulateMedia({ colorScheme: scheme });
    const check = async () => {
      expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id)).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
    };
    const ip = scheme === 'light' ? '192.0.2.61' : '192.0.2.62';
    await uploaded(ip, 'w'.repeat(180));
    const id = block(`${ip}/32`);
    await open(page);
    await expect(rows(page).first()).toBeVisible();
    await check();
    await press(page, 'Block a network');
    await check();
    await page.goto(`${server.origin}/networks/${id}`);
    await expect(rows(page)).toHaveCount(1);
    await check();
  });
}

test('a network blocked through a cut connection shows every block that was made', async ({ page, browserName }) => {
  // Past one page: the twin would otherwise be out of sight.
  server.sql(
    `INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at)
     SELECT gen_random_uuid(), ('10.9.0.0'::inet + n)::cidr, 'abuse', id, now()
     FROM fhost.staff_accounts, generate_series(1, 2000) n WHERE name = 'admin'`,
  );
  await open(page);
  await expect(rows(page)).toHaveCount(100);
  await press(page, 'Block a network');
  await panel(page).getByLabel('Address or network').fill('192.0.2.77');
  const statuses = server.cutFirstAnswer('/api/v1/networks');
  await panel(page).getByRole('button', { name: 'Block', exact: true }).click();
  if (browserName !== 'chromium') return;
  await expect(panel(page)).toHaveCount(0);
  expect(statuses).toEqual([201, 201]);
  await expect(row(page, '192.0.2.77/32')).toHaveCount(2);
});
