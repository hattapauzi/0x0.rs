import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, type Route } from '@playwright/test';
import { spawnStaff, type Account, type StaffServer } from './staff-server';
import { longLink } from './server';
import { test } from './dashboard-test';

let server: StaffServer;

test.use({ ignoreHTTPSErrors: true });

interface File {
  link: string;
  id: string;
  subject: string;
  digest: string;
}

/** One harmless text file. The same `content` under another name is a second link to it. */
async function upload(name: string, content = `harmless ${name}`): Promise<File> {
  const form = new FormData();
  form.set('file', new Blob([content], { type: 'text/plain' }), `${name}.txt`);
  const response = await fetch(`${server.publicOrigin}/`, { method: 'POST', body: form });
  expect(response.status, name).toBe(200);
  const link = await longLink((await response.text()).trim());
  const id = new URL(link).pathname.slice(1).split('.')[0]!;
  const [subject, digest] = server
    .sql(`SELECT p.subject_id, encode(p.digest, 'hex') FROM fhost.links l JOIN fhost.payloads p USING (digest) WHERE l.id = '${id}'`)
    .split('|');
  return { link, id, subject: subject!, digest: digest! };
}

const bytes = (file: File) => `decode('${file.digest}', 'hex')`;
const served = async (file: File) => (await fetch(file.link)).status;
const RESTRICTED = 451;

/** Active blocks of a file, as `kind`. */
const blocks = (file: File) =>
  server.sql(`SELECT kind FROM fhost.restrictions WHERE digest = ${bytes(file)} AND lifted_at IS NULL ORDER BY 1`);
const holds = (file: File) =>
  server.sql(`SELECT g.hold_until > now() + interval '23 hours' FROM fhost.payloads p JOIN fhost.generations g USING (digest, generation)
              WHERE p.digest = ${bytes(file)}`);
const flag = (file: File, score: number) =>
  server.sql(
    `INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
     VALUES (${bytes(file)}, repeat('01', 32), 5, 120, ${score}, 1, '{0}', now())`,
  );

test.beforeAll(async () => {
  test.setTimeout(120_000);
  server = await spawnStaff();
  server.sql(
    `INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames, max_bytes)
     VALUES ('detect', 0.8, 5, 120, 4000000)`,
  );
});

test.afterAll(async () => {
  await server?.stop();
});

test.beforeEach(() => {
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
});

const list = (page: Page) => page.getByRole('region', { name: 'List' });
const pane = (page: Page) => page.getByRole('article', { name: 'File' });
const title = (page: Page) => pane(page).getByRole('heading', { level: 1 });
const panel = (page: Page) => page.getByRole('dialog');
const actButton = (page: Page) => pane(page).getByRole('button', { name: 'Act on this file' });
const row = (page: Page, file: File) => list(page).locator(`a[href$="${file.subject}"]`);
const button = (page: Page, name: string) => panel(page).getByRole('button', { name, exact: true });
const combo = (page: Page, name: string) => panel(page).getByRole('combobox', { name });

async function signIn(page: Page, account: Account = server.admin) {
  await page.goto(server.origin);
  await page.getByLabel('Name').fill(account.name);
  await page.getByLabel('Password').fill(account.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Review' })).toBeVisible();
}

async function open(page: Page, file: File, account?: Account) {
  await signIn(page, account);
  await page.goto(`${server.origin}/files/${file.subject}`);
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
}

/** Fills the first step of an open panel and asks what it would do. */
async function choose(page: Page, action: string, reason = 'Abuse') {
  await combo(page, 'Action').selectOption({ label: action });
  await combo(page, 'Reason').selectOption({ label: reason });
  await button(page, 'Continue').click();
}

async function preview(page: Page, action: string, reason?: string) {
  await actButton(page).click();
  await choose(page, action, reason);
  await expect(panel(page)).toContainText('check, then confirm');
}

/** The whole action, for one reversible target: a plain button. */
async function act(page: Page, action: string, reason?: string) {
  await preview(page, action, reason);
  await button(page, action).click();
  await expect(panel(page)).toHaveCount(0);
}

function applies(page: Page) {
  const sent: unknown[] = [];
  page.on('request', (request) => {
    if (request.url().endsWith('/actions/apply')) sent.push(request.postDataJSON());
  });
  return sent;
}

/** Holds back the answer to every request of one address until released. */
async function hold(page: Page, url: string) {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  await page.route(url, async (route) => {
    await released;
    await route.continue().catch(() => {});
  });
  return release;
}

const APPLY = '**/api/v1/actions/apply';
const PENDING =
  'The purge is pending: it completes once every stored copy is confirmed gone, 15 minutes after it started at the earliest.';

/** Stops the page's clock, so that a confirm button stays as it is when it has just appeared. */
const freeze = (page: Page) => page.clock.pauseAt(Date.now() + 2_000);

/** The server does it; the answer never arrives. */
const answerLost = async (route: Route) => {
  await route.fetch();
  await route.abort();
};

async function visibility(page: Page, state: 'hidden' | 'visible') {
  await page.evaluate((value) => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => value });
    document.dispatchEvent(new Event('visibilitychange'));
  }, state);
}

const warnsOnLeaving = (page: Page) =>
  page.evaluate(() => {
    const event = new Event('beforeunload', { cancelable: true });
    dispatchEvent(event);
    return event.defaultPrevented;
  });

test('quarantine, then restore the block', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('quarantine');
  const sent = applies(page);
  await open(page, file);
  await preview(page, 'Quarantine');
  for (const line of ['Acts on 1 file.', 'Affects 1 link.', `/${file.id}.txt`, 'Reason: Abuse', 'This confirmation expires']) {
    await expect(panel(page)).toContainText(line);
  }
  expect(blocks(file)).toBe('');
  await button(page, 'Quarantine').click();
  await expect(panel(page)).toHaveCount(0);
  await expect(pane(page).getByRole('status').last()).toHaveText('Quarantine: done.');
  expect(blocks(file)).toBe('quarantine');
  expect(await served(file)).toBe(RESTRICTED);
  await expect(pane(page)).toContainText('whole file');
  expect(sent).toHaveLength(1);

  await actButton(page).click();
  await combo(page, 'Action').selectOption({ label: 'Restore' });
  await combo(page, 'Reason').selectOption({ label: 'False positive' });
  await button(page, 'Continue').click();
  await expect(panel(page).getByRole('alert')).toHaveText('Tick at least one.');
  await panel(page).getByRole('checkbox', { name: /Quarantine/ }).check();
  await button(page, 'Continue').click();
  await expect(panel(page)).toContainText('Acts on 1 block.');
  await expect(panel(page)).toContainText('Quarantine, whole file, by staff');
  await button(page, 'Restore').click();
  await expect(panel(page)).toHaveCount(0);
  expect(blocks(file)).toBe('');
  expect(await served(file)).toBe(200);
});

test('ban, and a moderator is offered less', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('ban');
  await open(page, file, server.moderator);
  await actButton(page).click();
  await expect(combo(page, 'Action').getByRole('option')).toHaveText([
    'Choose an action', 'Quarantine', 'Ban', 'Set hold', 'Allow', 'Mark reviewed', 'Remove link',
  ]);
  await choose(page, 'Ban', 'Spam');
  await button(page, 'Ban').click();
  await expect(panel(page)).toHaveCount(0);
  expect(blocks(file)).toBe('ban');
  expect(await served(file)).toBe(RESTRICTED);
});

test('remove one of two links', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('link-one', 'the same harmless bytes');
  const other = await upload('link-two', 'the same harmless bytes');
  await open(page, file);
  await actButton(page).click();
  await combo(page, 'Action').selectOption({ label: 'Remove link' });
  await panel(page).getByRole('checkbox', { name: new RegExp(file.id) }).check();
  await combo(page, 'Reason').selectOption({ label: 'Copyright' });
  await button(page, 'Continue').click();
  await expect(panel(page)).toContainText('Acts on 1 link.');
  await expect(panel(page)).toContainText('Only the chosen links.');
  await expect(panel(page)).not.toContainText(other.id);
  await button(page, 'Remove link').click();
  await expect(panel(page)).toHaveCount(0);
  expect(blocks(file)).toBe('link_remove');
  expect(await served(file)).toBe(RESTRICTED);
  expect(await served(other)).toBe(200);

  // The block says which link it is on, where it is picked and where it is confirmed.
  await actButton(page).click();
  await combo(page, 'Action').selectOption({ label: 'Restore' });
  await panel(page).getByRole('checkbox', { name: new RegExp(`one link /${file.id}`) }).check();
  await combo(page, 'Reason').selectOption({ label: 'False positive' });
  await button(page, 'Continue').click();
  await expect(panel(page).getByRole('listitem').first()).toContainText(`one link /${file.id}.txt`);
  await button(page, 'Restore').click();
  await expect(panel(page)).toHaveCount(0);
  expect(blocks(file)).toBe('');
  expect(await served(file)).toBe(200);
});

test('set a hold and release it; both need the phrase', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('hold');
  await open(page, file);
  await actButton(page).click();
  await combo(page, 'Action').selectOption({ label: 'Set hold' });
  await combo(page, 'Reason').selectOption({ label: 'Investigation' });
  await button(page, 'Continue').click();
  await expect(panel(page).getByRole('alert')).toHaveText('Enter how long to hold the file.');
  await panel(page).getByLabel('Hold for').fill('soon');
  await button(page, 'Continue').click();
  await expect(panel(page).getByRole('alert')).toContainText('Enter a duration');
  await panel(page).getByLabel('Hold for').fill('24h');
  await button(page, 'Continue').click();
  await expect(panel(page)).toContainText('Requested hold until');
  const phrase = panel(page).getByLabel('Type apply to confirm');
  await phrase.fill('appl');
  await expect(button(page, 'Set hold')).toBeDisabled();
  await phrase.fill('apply');
  await button(page, 'Set hold').click();
  await expect(panel(page)).toHaveCount(0);
  expect(holds(file)).toBe('t');
  await expect(pane(page)).toContainText('Held until');

  await preview(page, 'Release hold', 'Administration');
  await panel(page).getByLabel('Type apply to confirm').fill('apply');
  // Not before it answers to a press.
  await expect(button(page, 'Release hold')).toBeEnabled();
  await panel(page).getByLabel('Type apply to confirm').press('Enter');
  await expect(panel(page)).toHaveCount(0);
  expect(holds(file)).toBe('');
});

test('purge closes the shown preview, and the retry completes it', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('purge');
  await open(page, file);
  const previewed = pane(page).getByRole('region', { name: 'Preview' });
  await previewed.getByRole('button', { name: 'Show preview' }).click();
  await expect(previewed.getByLabel('Text of the file')).toContainText('harmless purge');

  await preview(page, 'Purge');
  await expect(panel(page)).toContainText('Cannot be undone.');
  await expect(button(page, 'Purge')).toBeDisabled();
  await panel(page).getByLabel('Type apply to confirm').fill('apply');
  await button(page, 'Purge').click();
  await expect(panel(page)).toHaveCount(0);
  await expect(pane(page)).toContainText(`Purge: done. ${PENDING}`);
  await expect(previewed.getByLabel('Text of the file')).toHaveCount(0);
  await expect(previewed.getByRole('button', { name: 'Show preview' })).toBeVisible();
  await expect(pane(page)).not.toContainText('harmless purge');
  expect(server.sql(`SELECT completed_at IS NULL FROM fhost.purges WHERE digest = ${bytes(file)}`)).toBe('t');
  expect(await served(file)).toBe(RESTRICTED);
  await expect(pane(page)).toContainText('Pending, started');

  const retries: unknown[] = [];
  page.on('request', (request) => {
    if (request.url().endsWith('/retry')) retries.push(request.postDataJSON());
  });
  const retry = pane(page).getByRole('button', { name: 'Retry purge' });
  const RETRY = '**/api/v1/purges/*/retry';
  const again = async () => {
    await expect(retry).toHaveAttribute('aria-disabled', 'false');
    await retry.click();
    await button(page, 'Retry purge').click();
  };

  await page.route(RETRY, (route) => route.fulfill({ status: 404, json: { error: 'not found' } }));
  await again();
  await expect(panel(page).getByRole('alert')).toContainText('Not found');
  await button(page, 'Close').click();

  for (const answer of [409, 503]) {
    await page.unroute(RETRY);
    await page.route(RETRY, (route) => route.fulfill({ status: answer, json: { error: 'unavailable' } }));
    await again();
    await expect(panel(page).getByRole('alert')).toContainText('Unknown result. Purge retry');
    await expect(button(page, 'Retry purge')).toHaveCount(0);
    await button(page, 'Close').click();
  }
  expect(retries).toEqual([{}, {}, {}]);

  await page.unroute(RETRY);
  await page.route(RETRY, answerLost);
  server.sql(`UPDATE fhost.purges SET initiated_at = now() - interval '20 minutes' WHERE digest = ${bytes(file)}`);
  await again();
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result');
  await button(page, 'Close').click();
  // Done all the same: the state read after it says so, and there is nothing left to retry.
  await expect(pane(page)).toContainText('Complete, started');
  await expect(retry).toHaveCount(0);
  expect(server.sql(`SELECT completed_at IS NOT NULL FROM fhost.purges WHERE digest = ${bytes(file)}`)).toBe('t');
  expect(retries).toHaveLength(4);
});

test('a retry that is answered shows the new state', async ({ page }) => {
  const file = await upload('retry');
  await open(page, file);
  await preview(page, 'Purge');
  await panel(page).getByLabel('Type apply to confirm').fill('apply');
  await button(page, 'Purge').click();
  await expect(pane(page)).toContainText('Pending, started');
  server.sql(`UPDATE fhost.purges SET initiated_at = now() - interval '20 minutes' WHERE digest = ${bytes(file)}`);
  await pane(page).getByRole('button', { name: 'Retry purge' }).click();
  await button(page, 'Retry purge').click();
  await expect(panel(page).getByRole('status')).toHaveText('The purge is complete.');
  await button(page, 'Close').click();
  await expect(pane(page)).toContainText('Complete, started');
});

test('allow takes a file off Flagged; "Next file" opens the next one only when asked', { tag: '@phone' }, async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 700 });
  const files = [await upload('flag-a'), await upload('flag-b')];
  files.forEach((file, n) => flag(file, 0.95 - n / 100));
  await signIn(page);
  await expect(list(page).getByRole('listitem')).toHaveCount(2);
  const order = await list(page)
    .locator('.files a')
    .evaluateAll((links) => links.map((link) => link.getAttribute('href')!.split('/').at(-1)!));
  const [acted, following] = order.map((subject) => files.find((file) => file.subject === subject)!);
  await row(page, acted!).click();
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
  await act(page, 'Allow', 'False positive');
  expect(server.sql(`SELECT allowed_at IS NOT NULL FROM fhost.media_scores WHERE digest = ${bytes(acted!)}`)).toBe('t');
  expect(await served(acted!)).toBe(200);
  expect(new URL(page.url()).pathname).toBe(`/review/flagged/${acted!.subject}`);
  const next = pane(page).getByRole('button', { name: 'Next file' });
  await expect(next).toBeVisible();
  // Nothing opened by itself. A narrow window hides the list, so it is looked at in a wide one.
  await page.setViewportSize({ width: 1280, height: 700 });
  await expect(row(page, following!)).toBeVisible();
  await expect(row(page, acted!)).toHaveCount(0);
  await expect(row(page, following!)).toContainText('Next');
  await page.setViewportSize({ width: 390, height: 700 });
  await next.click();
  await expect(title(page)).toContainText('flag-');
  await expect(title(page)).toBeFocused();
  expect(new URL(page.url()).pathname).toBe(`/review/flagged/${following!.subject}`);
  await pane(page).getByRole('button', { name: 'Back to the list' }).click();
  await expect(row(page, following!)).toBeVisible();
});

test('several files at once need the bulk phrase and leave the list', { tag: '@phone' }, async ({ page }) => {
  const files = [await upload('bulk-a'), await upload('bulk-b'), await upload('bulk-c')];
  files.forEach((file) => flag(file, 0.99));
  await signIn(page);
  for (const name of ['bulk-a', 'bulk-b', 'bulk-c']) await list(page).getByRole('checkbox', { name: `Select ${name}.txt` }).check();
  await list(page).getByRole('button', { name: 'Act on 3' }).click();
  await expect(combo(page, 'Action').getByRole('option', { name: 'Restore' })).toHaveCount(0);
  await expect(combo(page, 'Action').getByRole('option', { name: 'Remove link' })).toHaveCount(0);
  await choose(page, 'Ban');
  await expect(panel(page)).toContainText('Acts on 3 files.');
  for (const file of files) await expect(panel(page)).toContainText(`/${file.id}.txt`);
  await panel(page).getByLabel('Type apply bulk 3 to confirm').fill('apply bulk 3');
  await button(page, 'Ban').click();
  await expect(panel(page)).toHaveCount(0);
  for (const file of files) {
    expect(blocks(file)).toBe('ban');
    await expect(row(page, file)).toHaveCount(0);
  }
  await expect(list(page)).toContainText('Ban: 3 files. Done.');
  await expect(list(page).getByRole('button', { name: /^Act on/ })).toHaveCount(0);
});

test('a lost answer to several files stays on screen while the list is read again', async ({ page }) => {
  const files = [await upload('lost-a'), await upload('lost-b')];
  files.forEach((file) => flag(file, 0.98));
  const sent = applies(page);
  await signIn(page);
  for (const name of ['lost-a', 'lost-b']) await list(page).getByRole('checkbox', { name: `Select ${name}.txt` }).check();
  for (const file of files) await expect(row(page, file)).toHaveCount(1);
  await list(page).getByRole('button', { name: 'Act on 2' }).click();
  await choose(page, 'Ban');
  await panel(page).getByLabel('Type apply bulk 2 to confirm').fill('apply bulk 2');
  await page.route(APPLY, answerLost);
  await button(page, 'Ban').click();
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result. Ban: 2 files.');
  for (const file of files) await expect(row(page, file)).toHaveCount(0);
  await expect(list(page).getByRole('button', { name: /^Act on/ })).toHaveCount(0);
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result. Ban: 2 files.');
  // The selection is gone: the panel says which files to check.
  for (const file of files) await expect(panel(page)).toContainText(`/${file.id}.txt`);
  await expect(panel(page).getByRole('button')).toHaveText(['Close']);
  expect(sent).toHaveLength(1);
});

test('a result for other files does not appear under the open one', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  const open_ = await upload('untouched');
  const other = await upload('touched');
  [open_, other].forEach((file) => flag(file, 0.97));
  await signIn(page);
  await row(page, open_).click();
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
  await list(page).getByRole('checkbox', { name: 'Select touched.txt' }).check();
  await list(page).getByRole('button', { name: 'Act on 1' }).click();
  await choose(page, 'Ban');
  await button(page, 'Ban').click();
  await expect(panel(page)).toHaveCount(0);
  await expect(list(page)).toContainText('Ban: 1 file. Done.');
  await expect(pane(page)).not.toContainText('done', { ignoreCase: true });
});

test('a hold leaves the row where it is', async ({ page }) => {
  const file = await upload('stays');
  flag(file, 0.9);
  await signIn(page);
  await row(page, file).click();
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
  await preview(page, 'Quarantine');
  await panel(page).getByRole('button', { name: 'Back' }).click();
  await combo(page, 'Action').selectOption({ label: 'Set hold' });
  await combo(page, 'Reason').selectOption({ label: 'Abuse' });
  await panel(page).getByLabel('Hold for').fill('7d');
  await button(page, 'Continue').click();
  await panel(page).getByLabel('Type apply to confirm').fill('apply');
  await button(page, 'Set hold').click();
  await expect(pane(page)).toContainText('Set hold: done.');
  await expect(row(page, file)).toBeVisible();
  await expect(pane(page).getByRole('button', { name: 'Next file' })).toHaveCount(0);
});

test('mark reviewed', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('review');
  // Only a media name is waiting for an NSFW check.
  server.sql(`UPDATE fhost.links SET extension = '.png' WHERE id = '${file.id}'`);
  server.sql(`INSERT INTO fhost.media_scores (digest, failure, failures) VALUES (${bytes(file)}, 'decoder', 1)`);
  await signIn(page);
  await page.getByRole('navigation', { name: 'Lists' }).getByRole('link', { name: 'Not checked' }).click();
  await row(page, file).click();
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
  await act(page, 'Mark reviewed', 'Investigation');
  expect(server.sql(`SELECT nsfw_failure FROM fhost.reviews WHERE digest = ${bytes(file)}`)).toBe('decoder');
  await expect(row(page, file)).toHaveCount(0);
});

test('recheck forgets a malware block whose bytes are gone', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('recheck');
  server.sql(
    `INSERT INTO fhost.restrictions (id, scope, digest, source, kind, reason, created_by_kind)
     VALUES (gen_random_uuid(), 'digest', ${bytes(file)}, 'scanner', 'malware', 'malware', 'system')`,
  );
  server.sql(`UPDATE fhost.payloads SET blocked = true, generation = NULL WHERE digest = ${bytes(file)}`);
  server.sql(`UPDATE fhost.generations SET state = 'absent' WHERE digest = ${bytes(file)}`);
  server.sql('INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES (true, 7)');
  try {
    await open(page, file);
    await preview(page, 'Recheck', 'False positive');
    await expect(panel(page)).toContainText('The record of the detection is deleted.');
    await panel(page).getByLabel('Type apply to confirm').fill('apply');
    await button(page, 'Recheck').click();
    await expect(panel(page)).toHaveCount(0);
    expect(blocks(file)).toBe('');
  } finally {
    server.sql('INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES (false, 7)');
  }
});

test('a double click neither confirms nor sends twice', async ({ page }) => {
  const file = await upload('double');
  const sent = applies(page);
  await page.clock.install();
  await open(page, file);
  await freeze(page);
  await actButton(page).click();
  await combo(page, 'Action').selectOption({ label: 'Quarantine' });
  await combo(page, 'Reason').selectOption({ label: 'Abuse' });
  await button(page, 'Continue').dblclick();
  await expect(panel(page)).toContainText('check, then confirm');
  // Where the second click of an impatient hand lands: the confirm button, just shown.
  const confirm = button(page, 'Quarantine');
  await confirm.click({ force: true });
  expect(sent).toEqual([]);
  await page.clock.resume();
  await confirm.dblclick();
  await expect(panel(page)).toHaveCount(0);
  expect(sent).toHaveLength(1);
  expect(blocks(file)).toBe('quarantine');
});

for (const change of ['a changed target', 'an expired confirmation'] as const) {
  test(`${change} is refused, shown anew and confirmed again`, async ({ page }) => {
    const file = await upload(change, `harmless ${change}`);
    const sent = applies(page);
    await page.clock.install();
    await open(page, file);
    await preview(page, 'Ban');
    if (change === 'a changed target') await upload('second name', `harmless ${change}`);
    else {
      server.sql(
        `UPDATE fhost.action_confirmations SET created_at = now() - interval '10 minutes', expires_at = now() - interval '5 minutes'`,
      );
    }
    await expect(button(page, 'Ban')).toBeEnabled();
    await freeze(page);
    await button(page, 'Ban').click();
    await expect(panel(page).getByRole('alert')).toContainText('Not applied.');
    await expect(panel(page).getByRole('alert')).toContainText('confirmation is stale');
    await expect(panel(page)).toContainText('check, then confirm');
    if (change === 'a changed target') await expect(panel(page)).toContainText('Affects 2 links.');
    // An impatient second click lands on the new confirm button: nothing may be sent by it.
    await button(page, 'Ban').click({ force: true });
    expect(blocks(file)).toBe('');
    expect(sent).toHaveLength(1);
    await page.clock.resume();
    await button(page, 'Ban').click();
    await expect(panel(page)).toHaveCount(0);
    expect(blocks(file)).toBe('ban');
    expect(sent).toHaveLength(2);
  });
}

test('a right taken away meanwhile: refused, nothing done', async ({ page }) => {
  const file = await upload('forbidden');
  await open(page, file);
  await preview(page, 'Purge');
  await panel(page).getByLabel('Type apply to confirm').fill('apply');
  server.sql(`UPDATE fhost.staff_accounts SET role = 'moderator' WHERE name = 'admin'`);
  try {
    await button(page, 'Purge').click();
    await expect(panel(page).getByRole('alert')).toContainText('Not applied. You are not allowed to do this.');
    expect(blocks(file)).toBe('');
    expect(await served(file)).toBe(200);
  } finally {
    server.sql(`UPDATE fhost.staff_accounts SET role = 'admin' WHERE name = 'admin'`);
  }
});

test('a lost answer is unknown, never failed, and nothing is offered before a fresh read', { tag: '@phone' }, async ({ page }) => {
  const file = await upload('lost-answer');
  const sent = applies(page);
  await open(page, file);
  await preview(page, 'Quarantine');
  await page.route(APPLY, answerLost);
  // The reload after it fails too.
  await page.route('**/api/v1/files/**', (route) => route.abort());
  await button(page, 'Quarantine').click();
  const unknown = panel(page).getByRole('alert');
  await expect(unknown).toContainText(`Unknown result. Quarantine: file ${file.subject}.`);
  await expect(panel(page)).not.toContainText(/failed|Not applied/i);
  await expect(panel(page).getByRole('button')).toHaveText(['Close']);
  await button(page, 'Close').click();
  expect(blocks(file)).toBe('quarantine');
  expect(sent).toHaveLength(1);
  await expect(pane(page).getByRole('alert').first()).toContainText('Old: the last reload failed');
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'true');
  await actButton(page).click({ force: true });
  await expect(panel(page)).toHaveCount(0);
  await page.unroute('**/api/v1/files/**');
  await pane(page).getByRole('button', { name: 'Reload file' }).click();
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
  await expect(pane(page)).toContainText('whole file');
  expect(sent).toHaveLength(1);
});

test('503, and a purge answered 409, are unknown', async ({ page }) => {
  const file = await upload('unavailable');
  await open(page, file);
  for (const [action, status] of [
    ['Ban', 503],
    ['Purge', 409],
  ] as const) {
    await preview(page, action);
    if (action === 'Purge') await panel(page).getByLabel('Type apply to confirm').fill('apply');
    await page.unroute(APPLY);
    await page.route(APPLY, (route) => route.fulfill({ status, json: { error: 'unavailable' } }));
    await button(page, action).click();
    await expect(panel(page).getByRole('alert')).toContainText('Unknown result');
    await button(page, 'Close').click();
    await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
  }
});

test('an answer that never comes is unknown after the time of the action', async ({ page }) => {
  const file = await upload('silent');
  await page.clock.install();
  await open(page, file);
  const sent = applies(page);
  await page.route(APPLY, () => {});
  await preview(page, 'Quarantine');
  await button(page, 'Quarantine').click();
  await expect(panel(page)).toContainText('Applying');
  expect(await warnsOnLeaving(page)).toBe(true);
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  await expect(button(page, 'Close')).toBeDisabled();
  await expect(button(page, 'Quarantine')).toBeDisabled();
  await page.clock.fastForward(121_000);
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result');
  expect(await warnsOnLeaving(page)).toBe(false);
  expect(sent).toHaveLength(1);
});

test('allow is waited for as long as in the terminal interface', async ({ page }) => {
  const file = await upload('slow');
  await page.clock.install();
  await open(page, file);
  await page.route(APPLY, () => {});
  await preview(page, 'Allow', 'False positive');
  await button(page, 'Allow').click();
  await page.clock.fastForward(121_000);
  await expect(panel(page)).toContainText('Applying');
  await page.clock.fastForward(240_000);
  await expect(panel(page).getByRole('alert')).toContainText('Unknown result');
});

for (const when of ['while it runs', 'while its unknown result is shown'] as const) {
  test(`a session that ends ${when}: the change is mentioned after signing in`, async ({ page }) => {
    const file = await upload(when, `harmless ${when}`);
    await open(page, file);
    await preview(page, 'Quarantine');
    await page.route(APPLY, when === 'while it runs' ? () => {} : (route) => route.abort());
    await button(page, 'Quarantine').click();
    await expect(panel(page)).toContainText(when === 'while it runs' ? 'Applying' : 'Unknown result');
    server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
    await visibility(page, 'hidden');
    await visibility(page, 'visible');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await expect(panel(page)).toHaveCount(0);
    await page.getByLabel('Name').fill(server.admin.name);
    await page.getByLabel('Password').fill(server.admin.password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('alert')).toContainText(`this change was running: Quarantine: file ${file.subject}.`);
  });
}

test('focus goes into the panel and back; Escape during the question aborts it', async ({ page }) => {
  const file = await upload('focus');
  await open(page, file);
  await actButton(page).focus();
  await page.keyboard.press('Enter');
  await expect(combo(page, 'Action')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(actButton(page)).toBeFocused();

  const answer = await hold(page, '**/api/v1/actions/preview');
  await actButton(page).click();
  await choose(page, 'Ban');
  await expect(panel(page)).toContainText('Asking');
  await page.keyboard.press('Escape');
  answer();
  await page.waitForTimeout(500);
  await expect(panel(page)).toHaveCount(0);
});

test('a pasted link that is answered late does not lead away from an open panel', async ({ page }) => {
  const file = await upload('searching');
  const sought = await upload('sought');
  await open(page, file);
  const answer = await hold(page, '**/api/v1/files?link=*');
  const field = page.getByLabel('Name of a file or link to it');
  await field.fill(sought.link);
  await field.press('Enter');
  await preview(page, 'Ban');
  const answered = page.waitForResponse((response) => response.url().includes('link='));
  answer();
  await answered;
  await page.waitForTimeout(300);
  await expect(panel(page)).toContainText('check, then confirm');
  expect(new URL(page.url()).pathname).toBe(`/files/${file.subject}`);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`bar and panel at 360 pixels, ${scheme}: no axe findings, nothing sideways`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.setViewportSize({ width: 360, height: 640 });
    const long = await upload(`${'a'.repeat(190)}-${scheme}`, `harmless long ${scheme}`);
    const findings = async () => (await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id);
    const sideways = () => page.evaluate(() => document.documentElement.scrollWidth);
    await open(page, long);
    await expect(actButton(page)).toBeInViewport();
    expect(await findings()).toEqual([]);
    await actButton(page).click();
    await combo(page, 'Action').selectOption({ label: 'Remove link' });
    await panel(page).getByRole('checkbox').check();
    expect(await findings()).toEqual([]);
    await combo(page, 'Reason').selectOption({ label: 'Spam' });
    await button(page, 'Continue').click();
    await expect(panel(page)).toContainText('check, then confirm');
    expect(await findings()).toEqual([]);
    expect(await sideways()).toBeLessThanOrEqual(360);
    expect(await panel(page).evaluate((box) => box.scrollWidth - box.clientWidth)).toBeLessThanOrEqual(0);
  });
}

async function signInAgain(page: Page) {
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.getByLabel('Name').fill(server.admin.name);
  await page.getByLabel('Password').fill(server.admin.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

const endSessions = () =>
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');

test('a connection cut after the server did it: the re-send is unknown, never "Not applied"', async ({
  page,
  browserName,
}) => {
  const file = await upload('cut');
  await open(page, file);
  await preview(page, 'Quarantine');
  const statuses = server.cutFirstAnswer('/api/v1/actions/apply');
  await button(page, 'Quarantine').click();
  await expect(panel(page).getByRole('alert')).toContainText(`Unknown result. Quarantine: file ${file.subject}.`);
  await expect(panel(page)).not.toContainText(/failed|Not applied/i);
  await expect(panel(page).getByRole('button')).toHaveText(['Close']);
  expect(blocks(file)).toBe('quarantine');
  // Chromium sends the POST again by itself; without that this test says nothing about I1.
  if (browserName === 'chromium') await expect.poll(() => statuses).toEqual([200, 409]);
});

test('a confirmation that meets an ended session is mentioned after signing in', async ({ page }) => {
  const file = await upload('ended-at-confirm');
  await open(page, file);
  await preview(page, 'Quarantine');
  await expect(button(page, 'Quarantine')).toBeEnabled();
  endSessions();
  await button(page, 'Quarantine').click();
  await signInAgain(page);
  await expect(page.getByRole('alert')).toContainText(`this change was running: Quarantine: file ${file.subject}.`);
  expect(blocks(file)).toBe('');
});

test('a confirmation refused as invalid or busy was not applied', async ({ page }) => {
  const file = await upload('refused-apply');
  await open(page, file);
  for (const [status, error] of [
    [422, 'invalid hold'],
    [429, 'too many requests'],
  ] as const) {
    await preview(page, 'Ban');
    await page.route(APPLY, (route) => route.fulfill({ status, json: { error } }));
    await button(page, 'Ban').click();
    await expect(panel(page).getByRole('alert')).toContainText('Not applied.');
    await expect(panel(page).getByRole('alert')).toContainText(error);
    await expect(button(page, 'Continue')).toBeVisible();
    await page.unroute(APPLY);
    await button(page, 'Close').click();
  }
  expect(blocks(file)).toBe('');
});

test('a refused question reads the file again', async ({ page }) => {
  const file = await upload('refused-question');
  await open(page, file);
  const reads: string[] = [];
  page.on('request', (request) => {
    if (new URL(request.url()).pathname === `/api/v1/files/${file.subject}`) reads.push(request.method());
  });
  for (const status of [409, 404]) {
    const before = reads.length;
    await page.route('**/api/v1/actions/preview', (route) => route.fulfill({ status, json: { error: 'state conflict' } }));
    await actButton(page).click();
    await choose(page, 'Ban');
    await expect(panel(page).getByRole('alert')).toBeVisible();
    await expect.poll(() => reads.length).toBeGreaterThan(before);
    await page.unroute('**/api/v1/actions/preview');
    await button(page, 'Close').click();
  }
});

test('a hold shorter than the present one says that it shortens nothing', async ({ page }) => {
  const file = await upload('shorter-hold');
  await open(page, file);
  const ask = async (duration: string) => {
    await actButton(page).click();
    await combo(page, 'Action').selectOption({ label: 'Set hold' });
    await combo(page, 'Reason').selectOption({ label: 'Abuse' });
    await panel(page).getByLabel('Hold for').fill(duration);
    await button(page, 'Continue').click();
  };
  await ask('3651d');
  await expect(panel(page).getByRole('alert')).toContainText('3650 days');
  await button(page, 'Close').click();
  await ask('7d');
  // A space that a phone keyboard adds does not keep the button off.
  await panel(page).getByLabel('Type apply to confirm').fill('apply ');
  await button(page, 'Set hold').click();
  await expect(panel(page)).toHaveCount(0);
  await ask('1h');
  await expect(panel(page)).toContainText(/Requested hold until .*(UTC|GMT|CET|CEST|[+-]\d)/);
  await expect(panel(page)).toContainText('A shorter hold does not shorten the present one.');
});

test('links that are not loaded are pointed to, for Restore too', async ({ page }) => {
  const file = await upload('many-links');
  await page.route(`**/api/v1/files/${file.subject}`, async (route) => {
    const answer = await route.fetch();
    await route.fulfill({ response: answer, json: { ...(await answer.json()), next_after: file.subject } });
  });
  await open(page, file);
  await actButton(page).click();
  await expect(panel(page)).toContainText('load more there first');
  await expect(combo(page, 'Action').getByRole('option', { name: 'Restore' })).toHaveCount(0);
});

for (const status of [401, 403]) {
  test(`a purge retry answered ${status} is mentioned after signing in`, async ({ page }) => {
    const file = await upload(`retry-${status}`);
    await open(page, file);
    await preview(page, 'Purge');
    await panel(page).getByLabel('Type apply to confirm').fill('apply');
    await button(page, 'Purge').click();
    await expect(panel(page)).toHaveCount(0);
    const retry = pane(page).getByRole('button', { name: 'Retry purge' });
    await expect(retry).toHaveAttribute('aria-disabled', 'false');
    await retry.click();
    await page.route('**/api/v1/purges/*/retry', (route) => {
      // A 403 with the session over: the cookie is no longer the one this page signed in with.
      endSessions();
      return route.fulfill({ status, json: { error: 'forbidden' } });
    });
    await button(page, 'Retry purge').click();
    await signInAgain(page);
    await expect(page.getByRole('alert')).toContainText(`this change was running: Purge retry: file ${file.subject}.`);
  });
}

test('"Next file" goes once a reload no longer lists that file; the counts say their time', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  server.sql('DELETE FROM fhost.media_scores');
  const first = await upload('next-first');
  const second = await upload('next-second');
  flag(first, 0.99);
  flag(second, 0.98);
  await signIn(page);
  await expect(list(page)).toContainText(/Counted .*\d\d:\d\d:\d\d/);
  await row(page, first).click();
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
  await act(page, 'Ban');
  await expect(pane(page).getByRole('button', { name: 'Next file' })).toBeVisible();
  server.sql(`UPDATE fhost.media_scores SET allowed_at = now() WHERE digest = ${bytes(second)}`);
  await list(page).getByRole('button', { name: 'Reload' }).click();
  await expect(row(page, second)).toHaveCount(0);
  await expect(pane(page).getByRole('button', { name: 'Next file' })).toHaveCount(0);
});

test('a moderator restores the block of staff beside a malware block, and only that', async ({ page }) => {
  const file = await upload('both-blocks');
  await open(page, file);
  await act(page, 'Ban');
  server.sql(
    `INSERT INTO fhost.restrictions (id, scope, digest, source, kind, reason, created_by_kind)
     VALUES (gen_random_uuid(), 'digest', ${bytes(file)}, 'scanner', 'malware', 'malware', 'system')`,
  );
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
  await page.context().clearCookies();
  await open(page, file, server.moderator);
  await actButton(page).click();
  await combo(page, 'Action').selectOption({ label: 'Restore' });
  const malware = panel(page).getByRole('checkbox', { name: /Malware/ });
  await expect(malware).toBeDisabled();
  await expect(panel(page)).toContainText('cannot be restored by you');
  await panel(page).getByRole('checkbox', { name: /Ban/ }).check();
  await combo(page, 'Reason').selectOption({ label: 'False positive' });
  await button(page, 'Continue').click();
  await button(page, 'Restore').click();
  await expect(panel(page)).toHaveCount(0);
  expect(blocks(file)).toBe('malware');
});
