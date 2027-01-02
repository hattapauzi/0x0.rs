import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import { spawnStaff, type Account, type StaffServer } from './staff-server';
import { longLink } from './server';
import { test, toList } from './dashboard-test';

let server: StaffServer;

test.use({ ignoreHTTPSErrors: true });

interface File {
  name: string;
  link: string;
  id: string;
  subject: string;
  digest: string;
}

const LONG = `${'a'.repeat(196)}.jpeg`;
const ARABIC = 'تقرير-اجتماع-الأسبوع-القادم-النهائي-للغاية-جدا-جدا.pdf';
const HTML = '<img src=x onerror=window.pwned=1>.txt';
const MARKS = `a${'\u0301'.repeat(60)}.txt`;
const files: Record<string, File> = {};

async function upload(key: string, name = `${key}.txt`) {
  const form = new FormData();
  form.set('file', new Blob([`harmless ${key}`], { type: 'text/plain' }), name);
  const response = await fetch(`${server.publicOrigin}/`, { method: 'POST', body: form });
  expect(response.status, key).toBe(200);
  const link = await longLink((await response.text()).trim());
  const id = new URL(link).pathname.slice(1).split('.')[0]!;
  const [subject, digest] = server
    .sql(
      `SELECT p.subject_id, encode(p.digest, 'hex') FROM fhost.links l JOIN fhost.payloads p USING (digest) WHERE l.id = '${id}'`,
    )
    .split('|');
  files[key] = { name, link, id, subject: subject!, digest: digest! };
}

const bytes = (key: string) => `decode('${files[key]!.digest}', 'hex')`;

const audit = (key: string, action: string, count = 1) =>
  server.sql(
    `INSERT INTO fhost.staff_audit (actor_kind, actor_id, subject_id, action, reason)
     SELECT 'system', NULL, '${files[key]!.subject}', '${action}', 'administration' FROM generate_series(1, ${count})`,
  );

test.beforeAll(async () => {
  test.setTimeout(120_000);
  server = await spawnStaff();
  // Newest first: what is uploaded first is on the second page.
  for (const key of ['oldest', 'old-purge']) await upload(key);
  for (let n = 0; n < 101; n++) await upload(`filler-${n}`);
  for (const key of ['flagged', 'unchecked', 'blocked', 'purge', 'second', 'first']) await upload(key);
  await upload('marks', MARKS);
  await upload('html', HTML);
  await upload('arabic', 'arabic.pdf');
  await upload('long', LONG);
  // Uploads refuse bidirectional controls; a stored name from elsewhere could still hold one.
  server.sql(`UPDATE fhost.links SET canonical_name = '\u202e${ARABIC}' WHERE id = '${files.arabic!.id}'`);

  server.sql(
    `INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames, max_bytes)
     VALUES ('detect', 0.8, 5, 120, 4000000)`,
  );
  server.sql(
    `INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
     VALUES (${bytes('flagged')}, repeat('01', 32), 5, 120, 0.94, 2, '{5000,65000}', now())`,
  );
  server.sql('INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES (true, 7)');
  server.sql(`INSERT INTO fhost.scans (digest, failure, failures) VALUES (${bytes('unchecked')}, 'limit', 1)`);
  server.sql(
    `INSERT INTO fhost.restrictions (id, scope, digest, source, kind, reason, created_by_kind)
     VALUES (gen_random_uuid(), 'digest', ${bytes('blocked')}, 'scanner', 'malware', 'malware', 'system')`,
  );
  server.sql(`UPDATE fhost.payloads SET blocked = true WHERE digest = ${bytes('blocked')}`);

  for (const key of ['purge', 'old-purge']) {
    server.sql(
      `INSERT INTO fhost.purges (id, digest, initiated_at, completed_at)
       VALUES (gen_random_uuid(), ${bytes(key)}, now(), now())`,
    );
    audit(key, 'content_purge');
  }
  // Pushes the purge of this one off the first page of its history.
  audit('old-purge', 'hold_set', 101);
});

test.afterAll(async () => {
  await server?.stop();
});

test.beforeEach(() => {
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
});

const list = (page: Page) => page.getByRole('region', { name: 'List' });
const file = (page: Page) => page.getByRole('article', { name: 'File' });
const rows = (page: Page) => list(page).getByRole('listitem');
const row = (page: Page, key: string) => list(page).locator(`a[href$="${files[key]!.subject}"]`);
const tabs = (page: Page) => page.getByRole('navigation', { name: 'Lists' });
const title = (page: Page) => file(page).getByRole('heading', { level: 1 });

async function signIn(page: Page, account: Account = server.admin, address = '/') {
  await page.goto(server.origin + address);
  await page.getByLabel('Name').fill(account.name);
  await page.getByLabel('Password').fill(account.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Sign in' })).toHaveCount(0);
}

/** Signs in, then goes to `address` within the session. */
async function open(page: Page, address: string, account?: Account) {
  await signIn(page, account);
  await page.goto(server.origin + address);
}

/** Holds back answers of one address until released. */
async function hold(page: Page, url: string) {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  await page.route(url, async (route) => {
    await released;
    await route.continue().catch(() => {});
  });
  return release;
}

function requests(page: Page, part: string) {
  const seen: string[] = [];
  page.on('request', (request) => {
    if (request.url().includes(part)) seen.push(request.url());
  });
  return seen;
}

test('three lists with counts and their reasons', { tag: '@phone' }, async ({ page }) => {
  await signIn(page);
  await expect(tabs(page).getByRole('link')).toHaveText(['Flagged 1', 'Not checked 1', 'Blocked 1']);
  await expect(rows(page)).toContainText(['NSFW score 0.94']);
  await tabs(page).getByRole('link', { name: 'Not checked' }).click();
  await expect(rows(page)).toContainText(['Over the malware scan limit']);
  await tabs(page).getByRole('link', { name: 'Blocked' }).click();
  await expect(rows(page)).toContainText(['Malware found, blocked automatically']);
  await expect(row(page, 'blocked')).toBeVisible();
});

test('the list does not wait for the counts', async ({ page }) => {
  const answer = await hold(page, '**/api/v1/status');
  await signIn(page);
  await expect(row(page, 'flagged')).toBeVisible();
  await expect(tabs(page).getByRole('link')).toHaveText(['Flagged', 'Not checked', 'Blocked']);
  answer();
  await expect(tabs(page).getByRole('link').first()).toHaveText('Flagged 1');
});

test('"Show more" brings the rest of more than 100 files', { tag: '@phone' }, async ({ page }) => {
  await open(page, '/files');
  await expect(rows(page)).toHaveCount(100);
  await expect(row(page, 'oldest')).toHaveCount(0);
  await page.getByRole('button', { name: 'Show more' }).click();
  await expect(row(page, 'oldest')).toBeVisible();
  await expect(rows(page)).toHaveCount(Object.keys(files).length);
  await expect(page.getByRole('button', { name: 'Show more' })).toHaveCount(0);
});

test('a further page whose last row has gone is got by reloading', async ({ page }) => {
  await open(page, '/files');
  await expect(rows(page)).toHaveCount(100);
  // What the server answers when the row it was to go on after has been purged meanwhile.
  await page.route('**/api/v1/files?newest=true&after=*', (route) => route.fulfill({ status: 404, json: { error: 'not found' } }));
  await page.getByRole('button', { name: 'Show more' }).click();
  await expect(page.getByRole('alert')).toContainText('Could not load more.');
  const reload = page.waitForRequest((request) => request.url().endsWith('/api/v1/files?newest=true'));
  await page.getByRole('button', { name: 'Try again' }).click();
  await reload;
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('at most 100 files can be selected, and another list starts with none', { tag: '@phone' }, async ({ page }) => {
  await open(page, '/files');
  const boxes = list(page).getByRole('checkbox');
  await expect(boxes).toHaveCount(100);
  await page.getByRole('button', { name: 'Show more' }).click();
  await expect.poll(() => boxes.count()).toBeGreaterThan(101);
  for (let n = 0; n < 100; n++) await boxes.nth(n).check();
  await expect(list(page).getByRole('status')).toContainText('100 selected, the most one action can take');
  await expect(boxes.nth(100)).toBeDisabled();
  await boxes.nth(0).uncheck();
  await expect(boxes.nth(100)).toBeEnabled();
  await page.getByRole('link', { name: 'Review' }).click();
  await page.getByRole('link', { name: 'Files' }).click();
  await expect(boxes.first()).not.toBeChecked();
  await expect(list(page).getByRole('status')).toHaveCount(0);
});

test('an empty list says so; one with further pages is not called empty', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/files?unchecked=true', (route) =>
    route.fulfill({ json: { files: [], next_after: null } }),
  );
  await tabs(page).getByRole('link', { name: 'Not checked' }).click();
  await expect(list(page)).toContainText('Nothing on this list.');
  await page.route('**/api/v1/files?blocked=true', (route) =>
    route.fulfill({ json: { files: [], next_after: files.blocked!.subject } }),
  );
  await tabs(page).getByRole('link', { name: 'Blocked' }).click();
  await expect(list(page)).toContainText('There are more pages.');
  await expect(list(page)).not.toContainText('Nothing on this list');
  await expect(page.getByRole('button', { name: 'Show more' })).toBeVisible();
});

test('a failed reload keeps the list, and the file, marked as old', async ({ page }) => {
  await signIn(page);
  await row(page, 'flagged').click();
  await expect(title(page)).toHaveText('flagged.txt');
  await page.route('**/api/v1/files**', (route) => route.abort());
  for (const [pane, button] of [
    [list(page), 'Reload'],
    [file(page), 'Reload file'],
  ] as const) {
    await page.getByRole('button', { name: button, exact: true }).click();
    const problem = pane.getByRole('alert').first();
    await expect(problem).toContainText('Old: the last reload failed. The server cannot be reached.');
  }
  await expect(row(page, 'flagged')).toBeVisible();
  await expect(title(page)).toHaveText('flagged.txt');
  await page.unroute('**/api/v1/files**');
  await list(page).getByRole('button', { name: 'Try again' }).click();
  await expect(list(page).getByRole('alert')).toHaveCount(0);
});

test('a file shows what the server knows of it', { tag: '@phone' }, async ({ page }) => {
  await signIn(page);
  await row(page, 'flagged').click();
  await expect(file(page)).toContainText('NSFW score 0.94');
  await expect(file(page)).toContainText('Flagged from 0.80');
  await expect(file(page)).toContainText('Over the threshold when scored at 0:05, 1:05');
  await expect(file(page)).toContainText('Never scanned');
  await expect(file(page)).toContainText(`/${files.flagged!.id}.txt`);
  await expect(file(page)).toContainText('Active');
  await expect(file(page)).toContainText('from 127.0.0.1');
  await expect(file(page)).toContainText('Hold');
  await toList(page);
  await tabs(page).getByRole('link', { name: 'Blocked' }).click();
  await row(page, 'blocked').click();
  await expect(file(page)).toContainText('Malware found, blocked automatically');
  await expect(file(page)).toContainText('whole file');
});

test('"Reload" asks for the counts again too', { tag: '@phone' }, async ({ page }) => {
  await signIn(page);
  await expect(tabs(page).getByRole('link').first()).toHaveText('Flagged 1');
  await page.route('**/api/v1/status', async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    await route.fulfill({ response, json: { ...body, lists: { ...body.lists, flagged: 7 } } });
  });
  await list(page).getByRole('button', { name: 'Reload' }).click();
  await expect(tabs(page).getByRole('link').first()).toHaveText('Flagged 7');
});

test('"Show more links" adds the further ones to those shown', { tag: '@phone' }, async ({ page }) => {
  const further: string[] = [];
  await page.route(`**/api/v1/files/${files.first!.subject}*`, async (route) => {
    const after = new URL(route.request().url()).searchParams.get('after');
    if (after) further.push(after);
    const response = await route.fetch({ url: route.request().url().split('?')[0] });
    const body = await response.json();
    const extra = { ...body.links[0], subject: files.second!.subject, id: 'f'.repeat(64) };
    const block = { source: 'manual', reason: 'abuse', created_at: '2026-12-27T10:00:00Z' };
    const whole = { ...block, id: 'whole', scope: 'digest', kind: 'quarantine', link_subject: null };
    const ofLink = { ...block, id: 'of-link', scope: 'link', kind: 'link_remove', link_subject: extra.subject };
    await route.fulfill({
      response,
      // As the server: a block of the whole file comes with every page, one of a link with that link's page.
      json: after
        ? { ...body, links: [extra], restrictions: [whole, ofLink], next_after: null }
        : { ...body, restrictions: [whole], next_after: body.links[0].subject },
    });
  });
  await open(page, `/files/${files.first!.subject}`);
  await file(page).getByRole('button', { name: 'Show more links' }).click();
  await expect(file(page)).toContainText(`/${'f'.repeat(64)}.txt`);
  await expect(file(page)).toContainText(`/${files.first!.id}.txt`);
  await expect(file(page).getByRole('button', { name: 'Show more links' })).toHaveCount(0);
  expect(further).toHaveLength(1);
  await expect(file(page)).toContainText('Link remove');
  await expect(file(page).getByText('Quarantine', { exact: true })).toHaveCount(1);
});

test('opening a file sends no preview request', async ({ page }) => {
  const previews = requests(page, 'preview');
  await signIn(page);
  await row(page, 'flagged').click();
  await expect(file(page)).toContainText('History');
  await expect(title(page)).toHaveText('flagged.txt');
  expect(previews).toEqual([]);
});

test('an admin is told the state of a purge, a moderator does not ask', async ({ page }) => {
  await open(page, `/files/${files.purge!.subject}`);
  await expect(file(page)).toContainText('Complete, started');
  await expect(file(page)).toContainText('File purged');
});

test('a purge further back in the history is found when that page is loaded', { tag: '@phone' }, async ({ page }) => {
  const asked = requests(page, '/purges/');
  await open(page, `/files/${files['old-purge']!.subject}`);
  await expect(file(page).getByRole('button', { name: 'Show older history' })).toBeVisible();
  expect(asked).toEqual([]);
  await file(page).getByRole('button', { name: 'Show older history' }).click();
  await expect(file(page)).toContainText('Complete, started');
  await file(page).getByRole('button', { name: 'Reload file' }).click();
  await expect(file(page)).toContainText('Complete, started');
});

test('a moderator sees the history but no purge state', async ({ page }) => {
  const asked = requests(page, '/purges/');
  await open(page, `/files/${files.purge!.subject}`, server.moderator);
  await expect(file(page)).toContainText('File purged');
  await expect(file(page)).not.toContainText('Complete, started');
  expect(asked).toEqual([]);
});

test('a pasted link opens its file; other text sends nothing', { tag: '@phone' }, async ({ page }) => {
  const asked = requests(page, 'link=');
  await signIn(page);
  const field = page.getByLabel('Name of a file or link to it');
  await field.fill(`${files.first!.link}?x=1`);
  await field.press('Enter');
  await expect(page.getByRole('search').getByRole('alert')).toHaveText('This is not a link to a file.');
  expect(asked).toEqual([]);
  await field.fill(files.first!.link);
  await field.press('Enter');
  await expect(title(page)).toHaveText('first.txt');
  expect(new URL(page.url()).pathname).toBe(`/files/${files.first!.subject}`);
  await expect(field).toHaveValue('');
});

test('a part of a name lists files as it is typed', { tag: '@phone' }, async ({ page }) => {
  const addresses = requests(page, 'fir');
  await open(page, '/review/flagged');
  const field = page.getByLabel('Name of a file or link to it');
  await field.pressSequentially('frst');
  await expect(list(page)).toContainText('Names like “frst”');
  await expect(row(page, 'first')).toBeVisible();
  await expect(rows(page)).toHaveCount(1);
  expect(new URL(page.url()).pathname).toBe('/files');
  await row(page, 'first').click();
  await expect(title(page)).toHaveText('first.txt');
  // Going on typing leads back to the list, and another page ends the search.
  await field.fill('no such name at all');
  await expect(list(page)).toContainText('Nothing on this list.');
  await page.getByRole('link', { name: 'Review' }).click();
  await expect(field).toHaveValue('');
  expect(addresses).toEqual([]);
});

test('a file that cannot be loaded on a narrow window leaves the focus on the way back', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 640 });
  await page.route(`**/api/v1/files/${files.first!.subject}`, (route) => route.abort());
  await open(page, '/review/flagged');
  await page.goto(`${server.origin}/files/${files.first!.subject}`);
  await expect(file(page).getByRole('alert').first()).toBeVisible();
  await expect(file(page).getByRole('button', { name: 'Back to the list' })).toBeFocused();
});

test('a late answer for one file never appears under another', async ({ page }) => {
  await open(page, '/files');
  const late = await hold(page, `**/api/v1/files/${files.first!.subject}`);
  await row(page, 'first').click();
  await expect(file(page)).toContainText('Loading');
  await row(page, 'second').click();
  await expect(title(page)).toHaveText('second.txt');
  late();
  // The answer has been asked for and dropped: nothing of it may arrive.
  await page.waitForTimeout(500);
  await expect(title(page)).toHaveText('second.txt');
  await expect(file(page)).not.toContainText(files.first!.id);
});

test('a late answer after signing out shows nothing', async ({ page }) => {
  await open(page, '/files');
  const late = await hold(page, `**/api/v1/files/${files.first!.subject}`);
  await row(page, 'first').click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  late();
  await page.waitForTimeout(500);
  await expect(page.locator('h1')).toHaveText(['Sign in']);
  await expect(page.locator('ul, article')).toHaveCount(0);
});

test('on a phone the file replaces the list, and back returns to the same place', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 700 });
  const broken: string[] = [];
  page.on('pageerror', (error) => broken.push(error.message));
  await open(page, '/files');
  const target = row(page, 'filler-40');
  await target.scrollIntoViewIfNeeded();
  const before = await page.evaluate(() => scrollY);
  expect(before).toBeGreaterThan(500);
  await target.click();
  await expect(title(page)).toHaveText('filler-40.txt');
  await expect(title(page)).toBeFocused();
  await expect(list(page)).toBeHidden();
  expect(await page.evaluate(() => scrollY)).toBeLessThan(200);
  await file(page).getByRole('button', { name: 'Back to the list' }).click();
  await expect(target).toBeFocused();
  expect(await page.evaluate(() => scrollY)).toBe(before);
  await target.click();
  await expect(title(page)).toHaveText('filler-40.txt');
  await page.goBack();
  await expect(list(page)).toBeVisible();
  expect(await page.evaluate(() => scrollY)).toBe(before);
  expect(broken).toEqual([]);
});

test('wide: list and file stand beside each other, and the file stays in view', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  await open(page, '/files');
  await row(page, 'filler-40').click();
  await expect(title(page)).toBeInViewport();
  await expect(row(page, 'filler-40')).toBeInViewport();
  await expect(row(page, 'filler-40')).toHaveAttribute('aria-current', 'true');
  const [left, right] = [await list(page).boundingBox(), await file(page).boundingBox()];
  expect(right!.x).toBeGreaterThanOrEqual(left!.x + left!.width);
});

test('hostile names at 360 pixels: the layout holds, the ending shows, nothing runs', async ({ page }) => {
  const errors: string[] = [];
  await page.setViewportSize({ width: 360, height: 640 });
  await open(page, '/files');
  await expect(row(page, 'long')).toBeVisible();
  // From here on, so that the refused /me before signing in does not count.
  page.on('console', (message) => message.type() === 'error' && errors.push(message.text()));
  page.on('pageerror', (error) => errors.push(error.message));
  const sideways = () => page.evaluate(() => document.documentElement.scrollWidth);
  for (const [key, ending] of [
    ['long', '.jpeg'],
    ['arabic', '.pdf'],
    ['html', '.txt'],
    ['marks', '.txt'],
  ] as const) {
    const entry = row(page, key);
    await expect(entry).toBeVisible();
    const tail = entry.locator('.name bdi').last();
    await expect(tail).toHaveText(ending);
    const [outer, inner] = [await entry.boundingBox(), await tail.boundingBox()];
    expect(inner!.x).toBeGreaterThanOrEqual(outer!.x);
    expect(inner!.x + inner!.width).toBeLessThanOrEqual(outer!.x + outer!.width);
    expect(inner!.width).toBeGreaterThan(0);
  }
  await expect(row(page, 'arabic')).toContainText('\\u202e');
  await expect(row(page, 'html')).toContainText('<img src=x');
  await expect(rows(page).first()).toHaveCSS('contain', 'paint');
  expect(await sideways()).toBeLessThanOrEqual(360);
  for (const key of ['long', 'arabic', 'html', 'marks']) {
    await row(page, key).click();
    await expect(title(page)).toBeVisible();
    expect(await sideways()).toBeLessThanOrEqual(360);
    await file(page).getByRole('button', { name: 'Back to the list' }).click();
  }
  expect(await page.evaluate(() => (window as { pwned?: number }).pwned)).toBeUndefined();
  await expect(page.locator('img')).toHaveCount(0);
  expect(errors).toEqual([]);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`list and file, ${scheme}: no axe findings`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    const findings = async () => (await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id);
    await signIn(page);
    await row(page, 'flagged').click();
    await expect(title(page)).toBeVisible();
    await expect(file(page)).toContainText('History');
    await expect(tabs(page).getByRole('link').first()).toHaveText('Flagged 1');
    expect(await findings()).toEqual([]);
    await page.setViewportSize({ width: 360, height: 640 });
    expect(await findings()).toEqual([]);
    await file(page).getByRole('button', { name: 'Back to the list' }).click();
    await list(page).getByRole('checkbox').first().check();
    expect(await findings()).toEqual([]);
  });
}
