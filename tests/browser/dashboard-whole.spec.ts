// The dashboard as a whole: every page and panel at every size, hostile values, signing out, the keyboard.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { expect, type Locator, type Page } from '@playwright/test';
import { spawnStaff, type StaffServer } from './staff-server';
import { bar, test } from './dashboard-test';
import { longLink } from './server';
import { PHONE_PREVIEWS } from './playwright.config';

/**
 * Every task of the terminal interface (its key tables in README.md and src/staff_tui) and the test that
 * does it in the dashboard. "both" runs in a 1280 pixel window and in a phone's of 390.
 */
const TASKS: [task: string, spec: string, title: string][] = [
  ['sign in; a reload stays on the page', 'session', 'a reload stays signed in, on the same page'],
  ['q: quit and end the session', 'session', 'signing out ends the session on the server and clears the page'],
  ['the session ends: cleared, asked to sign in', 'session', 'a 401 on any request clears the page'],
  ['1-5: moderators have no Accounts or Tokens', 'session', 'a moderator sees no admin pages, by link or by address'],
  ['1: Review, three lists, Tab between them', 'files', 'three lists with counts and their reasons'],
  ['2: Files, PageDown for more', 'files', '"Show more" brings the rest of more than 100 files'],
  ['Space: select at most 100', 'files', 'at most 100 files can be selected, and another list starts with none'],
  ['Enter: open a file', 'files', 'a file shows what the server knows of it'],
  ['r: reload', 'files', '"Reload" asks for the counts again too'],
  ['PageDown: further links', 'files', '"Show more links" adds the further ones to those shown'],
  ['PageDown: further history; purge state', 'files', 'a purge further back in the history is found when that page is loaded'],
  ['/: find a file from its link', 'files', 'a pasted link opens its file; other text sends nothing'],
  ['v: preview, on request only', 'preview', 'one click: one request, one record, blurred from the first paint (motion: ${motion})'],
  ['v: preview of text', 'preview', 'text is plain text, hidden characters written out, and runs nothing'],
  ['v: why there is no preview', 'preview', "the server\\'s reasons for no preview, in plain words"],
  ['Left/Right: change the picture; white and black versions', 'preview', 'a transparent picture shows its white and black versions'],
  ['a: quarantine; restore', 'actions', 'quarantine, then restore the block'],
  ['a: quarantine with a hold', 'whole', 'quarantine with a hold blocks and holds in one action'],
  ['a: ban', 'actions', 'ban, and a moderator is offered less'],
  ['a: remove link; restore one link', 'actions', 'remove one of two links'],
  ['a: set and release a hold', 'actions', 'set a hold and release it; both need the phrase'],
  ['a: purge; p: retry a purge', 'actions', 'purge closes the shown preview, and the retry completes it'],
  ['a: allow; the next file', 'whole', 'one whole review by keyboard only, at ${width} pixels'],
  ['a: act on the selection', 'actions', 'several files at once need the bulk phrase and leave the list'],
  ['a: mark reviewed', 'actions', 'mark reviewed'],
  ['a: recheck', 'actions', 'recheck forgets a malware block whose bytes are gone'],
  ['an answer is lost: unknown, nothing sent again', 'actions', 'a lost answer is unknown, never failed, and nothing is offered before a fresh read'],
  ["b: block the uploader's address", 'networks', '"Block this address" fills the form from a file, only while the address is shown'],
  ['3: Networks; n: block one', 'networks', 'a network is added with a reason and a duration, once, and is then refused'],
  ['d: remove a block', 'networks', 'removing a block is confirmed first, and then uploads are taken again'],
  ['PageDown: further blocks', 'networks', 'more than a page of blocks is loaded with a button'],
  ['Enter: the links of a block', 'networks', 'the links of a block: the newest 100, while an action takes the oldest 100'],
  ['a: act on all links of a block', 'networks', 'on all links of a block needs the bulk phrase and is applied'],
  ['4: Audit', 'admin', 'the audit log names actions and links only those on files'],
  ['PageDown: further records', 'admin', 'the audit log loads further pages, and a failed reload keeps them, marked as old'],
  ['5: Status', 'admin', 'Status reloads only while it is seen, and keeps what it has when that fails'],
  ['6: Accounts; n, e, o', 'admin', 'accounts: create, disable, enable and change the role, each confirmed and sent once'],
  ['p: set a password', 'admin', 'a password is typed twice and confirmed'],
  ['7: Tokens; n: issue, d: revoke', 'admin', 'a token secret is shown once, closing asks first, and then it is gone'],
  // No "?": every control of the dashboard is labelled, and there are no keys to look up.
];

test('each task of the terminal interface names a test that runs at 1280 and 390 pixels', () => {
  for (const [task, spec, title] of TASKS) {
    const source = fs.readFileSync(path.join(__dirname, `dashboard-${spec}.spec.ts`), 'utf8');
    // From the title to the end of its `test(` line: the tag that puts it on a phone too.
    const onPhone = source
      .split('\n')
      // A title with the width in it sets its own window, once for each of the two.
      .some(
        (line) =>
          /^\s*test\(/.test(line) &&
          line.includes(title) &&
          (title.includes('${width}') || line.includes("tag: '@phone'") || PHONE_PREVIEWS.test(`dashboard-${spec}.spec.ts ${title}`)),
      );
    expect(onPhone, `${task}: "${title}" in dashboard-${spec}.spec.ts`).toBe(true);
  }
});

let server: StaffServer;

test.use({ ignoreHTTPSErrors: true });

const HOSTILE = '<img src=x onerror=window.pwned=1>';
/** The longest detection name the database takes: one without a place to break. */
const DETECTION = `Win.Test.${'D'.repeat(119)}`;
const NETWORK = '192.0.2.50';
const files: Record<string, { subject: string; id: string; digest: string; link: string }> = {};
let network = '';

async function upload(key: string, name: string, content: Buffer | string = `harmless ${key}`, ip?: string) {
  const form = new FormData();
  form.set('file', new Blob([typeof content === 'string' ? content : new Uint8Array(content)]), name);
  const headers: Record<string, string> = ip ? { 'x-forwarded-for': ip } : {};
  const response = await fetch(`${server.publicOrigin}/`, { method: 'POST', body: form, headers });
  expect(response.status, key).toBe(200);
  const link = await longLink((await response.text()).trim());
  const id = new URL(link).pathname.slice(1).split('.')[0]!;
  const [subject, digest] = server
    .sql(`SELECT p.subject_id, encode(p.digest, 'hex') FROM fhost.links l JOIN fhost.payloads p USING (digest) WHERE l.id = '${id}'`)
    .split('|');
  files[key] = { subject: subject!, digest: digest!, id, link };
  return files[key];
}

const digest = (key: string) => `decode('${files[key]!.digest}', 'hex')`;
const flag = (key: string, score: number) =>
  server.sql(
    `INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
     VALUES (${digest(key)}, repeat('01', 32), 5, 120, ${score}, 1, '{0}', now())`,
  );

test.beforeAll(async () => {
  test.setTimeout(120_000);
  server = await spawnStaff();

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), '0x0-whole-'));
  try {
    const picture = path.join(dir, 'p.png');
    execFileSync('ffmpeg', ['-v', 'error', '-y', '-f', 'lavfi', '-i', 'testsrc2=size=640x480', '-frames:v', '1', picture]);
    await upload('picture', 'picture.png', fs.readFileSync(picture));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  await upload('text', 'text.txt', `first line\n${HOSTILE} \u202egnp.exe\n${'y'.repeat(400)}`);
  await upload('html', `${HOSTILE}.txt`);
  await upload('long', `${'w'.repeat(196)}.txt`);
  await upload('arabic', 'arabic.pdf');
  await upload('malware', 'malware.txt');
  await upload('unchecked', 'unchecked.txt');
  await upload('purging', 'purging.txt');
  await upload('evidence', 'evidence.txt', 'harmless evidence', NETWORK);
  await upload('held', 'held.txt');
  for (const width of [1280, 390]) {
    for (const which of ['a', 'b']) await upload(`key-${width}-${which}`, `key-${width}-${which}.txt`);
  }
  // Uploads refuse bidirectional controls; a stored name from elsewhere could still hold one.
  server.sql(
    `UPDATE fhost.links SET canonical_name = '\u202eتقرير-طويل-جدا-عن-الملفات-المرفوعة-إلى-الخادم.pdf' WHERE id = '${files.arabic!.id}'`,
  );
  // Only now: with a check turned on, an upload is refused while no scanner or worker is running.
  server.sql(
    `INSERT INTO fhost.nsfw_policies (mode, threshold, frame_seconds, max_frames, max_bytes)
     VALUES ('detect', 0.8, 5, 120, 4000000)`,
  );
  server.sql('INSERT INTO fhost.scan_policies (virus, rescan_days) VALUES (true, 7)');
  flag('picture', 0.94);
  flag('text', 0.91);
  flag('html', 0.9);
  flag('long', 0.89);
  flag('arabic', 0.88);
  // Two neighbours on Flagged for each keyboard review.
  flag('key-1280-a', 0.87);
  flag('key-1280-b', 0.86);
  flag('key-390-a', 0.85);
  flag('key-390-b', 0.84);
  server.sql(
    `INSERT INTO fhost.scans (digest, infected_at, detection) VALUES (${digest('malware')}, clock_timestamp(), '${DETECTION}')`,
  );
  server.sql(
    `INSERT INTO fhost.restrictions (id, scope, digest, source, kind, reason, created_by_kind)
     VALUES (gen_random_uuid(), 'digest', ${digest('malware')}, 'scanner', 'malware', 'malware', 'system')`,
  );
  server.sql(`UPDATE fhost.payloads SET blocked = true WHERE digest = ${digest('malware')}`);
  server.sql(`INSERT INTO fhost.scans (digest, failure, failures) VALUES (${digest('unchecked')}, 'limit', 1)`);
  server.sql(
    `INSERT INTO fhost.purges (id, digest, initiated_at)
     VALUES (gen_random_uuid(), ${digest('purging')}, now() - interval '20 minutes')`,
  );
  server.sql(
    `INSERT INTO fhost.staff_audit (actor_kind, actor_id, subject_id, action, reason)
     VALUES ('system', NULL, '${files.purging!.subject}', 'content_purge', 'administration')`,
  );
  network = server.sql(
    `INSERT INTO fhost.network_bans (id, network, reason, created_by, created_at)
     SELECT gen_random_uuid(), '${NETWORK}/32', 'abuse', id, now() FROM fhost.staff_accounts WHERE name = 'admin'
     RETURNING id`,
  );
  // Names of accounts are limited to a-z, 0-9, ".", "_" and "-": the longest one there can be.
  server.sql(
    `INSERT INTO fhost.staff_accounts (id, name, role, password_hash)
     VALUES (gen_random_uuid(), '${'n'.repeat(64)}', 'moderator', 'x')`,
  );
  server.sql(
    `INSERT INTO fhost.api_tokens (id, name, scope, verifier_hash, created_by)
     SELECT gen_random_uuid(), given.label, 'fetch', sha256(convert_to(given.label, 'UTF8')), a.id
     FROM fhost.staff_accounts a, (VALUES ('${HOSTILE}'), ('${'t'.repeat(128)}')) AS given(label)
     WHERE a.name = 'admin'`,
  );
});

test.afterAll(async () => {
  await server?.stop();
});

test.beforeEach(() => {
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
});

const panel = (page: Page) => page.getByRole('dialog');
const file = (page: Page) => page.getByRole('article', { name: 'File' });
const list = (page: Page) => page.getByRole('region', { name: 'List' });
const preview = (page: Page) => page.getByRole('region', { name: 'Preview' });
const press = (page: Page, name: string) => page.getByRole('button', { name, exact: true }).click();
const actButton = (page: Page) => page.getByRole('button', { name: 'Act on this file' });

async function signIn(page: Page) {
  await page.goto(server.origin);
  await page.getByLabel('Name').fill(server.admin.name);
  await page.getByLabel('Password').fill(server.admin.password);
  await press(page, 'Sign in');
  await expect(page.getByRole('heading', { name: 'Review' })).toBeVisible();
}

/** A page by its address, once it has read what it shows. */
async function at(page: Page, address: string) {
  await page.goto(server.origin + address);
  // A phone hides the list's heading beside an open file, so any shown heading will do.
  await expect(page.locator('main h1').filter({ visible: true }).first()).toBeVisible();
  await expect(page.getByText('Loading…')).toHaveCount(0);
}

async function openFile(page: Page, key: string) {
  await at(page, `/files/${files[key]!.subject}`);
  await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
}

async function chooseAction(page: Page, action: string, reason = 'Abuse') {
  await panel(page).getByRole('combobox', { name: 'Action' }).selectOption({ label: action });
  await panel(page).getByRole('combobox', { name: 'Reason' }).selectOption({ label: reason });
}

async function toConfirm(page: Page, key: string, action: string) {
  await openFile(page, key);
  await actButton(page).click();
  await chooseAction(page, action);
  await press(page, 'Continue');
  await expect(panel(page)).toContainText('check, then confirm');
}

/** Every page, and every panel and notice of each, as a way to reach it. */
const STATES: [name: string, reach: (page: Page) => Promise<unknown>, narrowOnly?: boolean][] = [
  ['Review, flagged', (page) => at(page, '/review/flagged')],
  ['Review, not checked', (page) => at(page, '/review/unchecked')],
  ['Review, blocked', (page) => at(page, '/review/blocked')],
  ['Files', (page) => at(page, '/files')],
  ['More', async (page) => { await at(page, '/files'); await press(page, 'More'); }, true],
  ['a link that is none', async (page) => {
    await at(page, '/files');
    await page.getByLabel('Name of a file or link to it').fill('https://nothing');
    await page.getByLabel('Name of a file or link to it').press('Enter');
    await expect(page.getByRole('search').getByRole('alert')).toBeVisible();
  }],
  ['files selected', async (page) => {
    await at(page, '/review/flagged');
    await list(page).getByRole('checkbox').first().check();
  }],
  ['action on the selection', async (page) => {
    await at(page, '/review/flagged');
    await list(page).getByRole('checkbox').first().check();
    await list(page).getByRole('button', { name: 'Act on 1' }).click();
    await expect(panel(page)).toBeVisible();
  }],
  ['file with a preview', async (page) => {
    await openFile(page, 'picture');
    await press(page, 'Show preview');
    await expect(preview(page).getByRole('img')).toBeVisible();
  }],
  ['file with a clear preview', async (page) => {
    await openFile(page, 'picture');
    await press(page, 'Show preview');
    await press(page, 'Remove blur');
  }],
  ['file with a text preview', async (page) => {
    await openFile(page, 'text');
    await press(page, 'Show preview');
    await expect(preview(page).locator('pre')).toBeVisible();
  }],
  ['file with a long name', (page) => openFile(page, 'long')],
  ['file with an HTML name', (page) => openFile(page, 'html')],
  ['file with an Arabic name', (page) => openFile(page, 'arabic')],
  ['file blocked as malware', (page) => openFile(page, 'malware')],
  ["file with an uploader's address", (page) => openFile(page, 'evidence')],
  ['block that address', async (page) => {
    await openFile(page, 'evidence');
    await press(page, 'Block this address');
    await expect(panel(page)).toBeVisible();
  }],
  ['file being purged', async (page) => {
    await openFile(page, 'purging');
    await expect(page.getByRole('button', { name: 'Retry purge' })).toBeVisible();
  }],
  ['retry the purge', async (page) => {
    await openFile(page, 'purging');
    await press(page, 'Retry purge');
    await expect(panel(page)).toBeVisible();
  }],
  ['action, chosen', async (page) => {
    await openFile(page, 'picture');
    await actButton(page).click();
    await chooseAction(page, 'Set hold');
    await panel(page).getByLabel('Hold for').fill('soon');
    await press(page, 'Continue');
    await expect(panel(page).getByRole('alert')).toBeVisible();
  }],
  ['restore, with its picks', async (page) => {
    await openFile(page, 'malware');
    await actButton(page).click();
    await panel(page).getByRole('combobox', { name: 'Action' }).selectOption({ label: 'Restore' });
    await panel(page).getByRole('checkbox').check();
  }],
  ['remove link, with its picks', async (page) => {
    await openFile(page, 'long');
    await actButton(page).click();
    await panel(page).getByRole('combobox', { name: 'Action' }).selectOption({ label: 'Remove link' });
    await panel(page).getByRole('checkbox').check();
  }],
  ['action to confirm', (page) => toConfirm(page, 'long', 'Ban')],
  ['action to confirm by phrase', (page) => toConfirm(page, 'picture', 'Purge')],
  ['action with an unknown result', async (page) => {
    await toConfirm(page, 'arabic', 'Quarantine');
    await page.route('**/api/v1/actions/apply', (route) => route.abort());
    await panel(page).getByRole('button', { name: 'Quarantine', exact: true }).click();
    await expect(panel(page).getByRole('alert')).toContainText('Unknown result');
    await page.unroute('**/api/v1/actions/apply');
  }],
  ['Networks', (page) => at(page, '/networks')],
  ['block a network', async (page) => { await at(page, '/networks'); await press(page, 'Block a network'); }],
  ['remove a block', async (page) => { await at(page, '/networks'); await press(page, `Remove: ${NETWORK}/32`); }],
  ['links of a network', (page) => at(page, `/networks/${network}`)],
  ['act on those links', async (page) => {
    await at(page, `/networks/${network}`);
    await press(page, 'Act on these links');
    await expect(panel(page)).toBeVisible();
  }],
  ['Audit', (page) => at(page, '/audit')],
  ['a failed reload', async (page) => {
    await at(page, '/audit');
    await page.route('**/api/v1/audit*', (route) => route.abort());
    await press(page, 'Reload');
    await expect(page.getByRole('alert')).toContainText('Old');
    await page.unroute('**/api/v1/audit*');
  }],
  ['Status', async (page) => {
    await at(page, '/status');
    await expect(page.locator('.checks li').first()).toBeVisible();
  }],
  ['Accounts', (page) => at(page, '/accounts')],
  ['new account', async (page) => { await at(page, '/accounts'); await press(page, 'New account'); }],
  ['disable an account', async (page) => { await at(page, '/accounts'); await press(page, 'Disable: moderator'); }],
  ['change a role', async (page) => { await at(page, '/accounts'); await press(page, 'Change role: moderator'); }],
  ['set a password', async (page) => { await at(page, '/accounts'); await press(page, 'Set password: moderator'); }],
  ['Tokens', (page) => at(page, '/tokens')],
  ['revoke a token', async (page) => { await at(page, '/tokens'); await press(page, `Revoke: ${HOSTILE}`); }],
  ['new token', async (page) => { await at(page, '/tokens'); await press(page, 'New token'); }],
  ['a new token shown', async (page) => {
    await at(page, '/tokens');
    await press(page, 'New token');
    await panel(page).getByLabel('Name').fill(`shown ${Math.random()}`);
    await press(page, 'Issue token');
    await expect(panel(page).locator('code')).toBeVisible();
  }],
  ['closing that asks', async (page) => {
    await at(page, '/tokens');
    await press(page, 'New token');
    await panel(page).getByLabel('Name').fill(`asked ${Math.random()}`);
    await press(page, 'Issue token');
    await expect(panel(page).locator('code')).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(panel(page).getByRole('button', { name: 'Keep open' })).toBeVisible();
  }],
  ['the server is older than the page knows', async (page) => {
    await at(page, '/status');
    await page.route('**/api/v1/me', async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, json: { ...(await response.json()), version: '99.0.0' } });
    });
    await visibility(page);
    await expect(page.getByText('older than the server')).toBeVisible();
    await page.unroute('**/api/v1/me');
  }],
  ['the session cannot be checked', async (page) => {
    await at(page, '/status');
    await page.route('**/api/v1/me', (route) => route.abort());
    await visibility(page);
    await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
    await page.unroute('**/api/v1/me');
  }],
];

/** Headless pages never become hidden by themselves, so the events are made here. */
async function visibility(page: Page) {
  await page.evaluate(() => {
    for (const state of ['hidden', 'visible']) {
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => state });
      document.dispatchEvent(new Event('visibilitychange'));
    }
  });
}

/** What a finger or pointer presses, and is shown now. Behind an open panel nothing can be. */
const CONTROLS = 'a[href], button, input, select, textarea, summary, [tabindex="0"]';

/** What does not fit the window: the page or a box in it scrolls sideways, or a control is cut off. */
function sideways(page: Page) {
  return page.evaluate((controls) => {
    const width = document.documentElement.clientWidth;
    const found: string[] = [];
    const named = (element: Element) =>
      `${element.tagName.toLowerCase()}.${element.className} "${element.textContent?.trim().slice(0, 30)}"`;
    if (document.documentElement.scrollWidth > width) {
      found.push(`the page is ${document.documentElement.scrollWidth} wide`);
    }
    for (const element of document.querySelectorAll('*')) {
      const { overflowX } = getComputedStyle(element);
      if ((overflowX === 'auto' || overflowX === 'scroll') && element.scrollWidth > element.clientWidth) {
        found.push(`${named(element)} scrolls sideways by ${element.scrollWidth - element.clientWidth}`);
      }
    }
    for (const element of document.querySelectorAll(controls)) {
      const box = element.getBoundingClientRect();
      if (box.width && element.checkVisibility() && (box.left < -0.5 || box.right > width + 0.5)) {
        found.push(`${named(element)} reaches from ${box.left} to ${box.right}`);
      }
    }
    return found;
  }, CONTROLS);
}

/** What lies over the page while it is open, so that only its own controls can be pressed. */
const OVER = 'dialog:modal, .rest.open';

/** Controls that cannot be brought under the pointer: something that stays in place covers them. */
function unreachable(page: Page) {
  return page.evaluate(([controls, over]) => {
    const found: string[] = [];
    const modal = document.querySelector(over);
    const scrolled = [scrollX, scrollY] as const;
    for (const element of (modal ?? document).querySelectorAll(controls)) {
      if (!element.checkVisibility()) continue;
      element.scrollIntoView({ block: 'center', inline: 'nearest' });
      const box = element.getBoundingClientRect();
      if (!box.width) continue;
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      if (!hit || !(element.contains(hit) || hit.closest('label')?.contains(element))) {
        found.push(`"${element.textContent?.trim() || element.getAttribute('aria-label') || element.tagName}" is covered`);
      }
    }
    scrollTo(...scrolled);
    return found;
  }, [CONTROLS, OVER] as const);
}

/** Smaller than 44 pixels. A checkbox is pressed through the label around it. */
function small(page: Page) {
  return page.evaluate(([controls, over]) => {
    const modal = document.querySelector(over);
    return [...(modal ?? document).querySelectorAll<HTMLElement>(controls)].flatMap((element) => {
      if (!element.checkVisibility()) return [];
      const target = (element as HTMLInputElement).type === 'checkbox' ? (element.closest('label') ?? element) : element;
      const { width, height } = target.getBoundingClientRect();
      if (!width || (width >= 43.5 && height >= 43.5)) return [];
      const name = element.textContent?.trim() || element.getAttribute('aria-label') || element.tagName;
      return [`"${name.slice(0, 30)}" is ${Math.round(width)} by ${Math.round(height)}`];
    });
  }, [CONTROLS, OVER] as const);
}

async function axe(page: Page) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  return violations.flatMap((violation) => violation.nodes.map((node) => `${violation.id} at ${node.target.join(' ')}`));
}

/**
 * A phone at 360 and at 390 pixels, a computer at 200 % zoom (half of 1280 by 720), and at 100 %.
 * Each state is reached once and then looked at in every window.
 */
const WINDOWS = [
  { width: 360, height: 640, targets: false, axe: true },
  { width: 390, height: 844, targets: true, axe: false },
  { width: 640, height: 360, targets: false, axe: false },
  { width: 1280, height: 720, targets: false, axe: true },
];

async function look(page: Page, name: string, narrowOnly: boolean, found: string[]) {
  for (const window of WINDOWS) {
    if (narrowOnly && window.width > 760) continue;
    await page.setViewportSize(window);
    const where = `${name}, ${window.width}x${window.height}`;
    const note = (all: string[]) => found.push(...all.map((one) => `${where}: ${one}`));
    note(await sideways(page));
    note(await unreachable(page));
    if (window.targets) note(await small(page));
    if (!window.axe) continue;
    for (const colorScheme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme });
      note((await axe(page)).map((one) => `${colorScheme}: ${one}`));
    }
  }
}

test('every page and panel: fits, can be pressed, no axe findings in light and dark', async ({ page }) => {
  test.setTimeout(600_000);
  const found: string[] = [];
  await page.setViewportSize(WINDOWS[0]!);
  await page.goto(server.origin);
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await look(page, 'sign in', false, found);
  await page.getByLabel('Name').fill(server.admin.name);
  await page.getByLabel('Password').fill('not the password');
  await press(page, 'Sign in');
  await expect(page.getByRole('alert')).toBeVisible();
  await look(page, 'a wrong password', false, found);
  await signIn(page);
  for (const [name, reach, narrowOnly = false] of STATES) {
    await page.setViewportSize(WINDOWS[0]!);
    await test.step(name, async () => {
      await reach(page);
      await look(page, name, narrowOnly, found);
    });
  }
  expect(found).toEqual([]);
});

test('hostile values are shown as text, and an added script is blocked', async ({ page, violations }) => {
  await signIn(page);
  const shown = async (address: string, text: string) => {
    await at(page, address);
    await expect(page.locator('main')).toContainText(text);
    await expect(page.locator('main img, main script')).toHaveCount(0);
    expect(await page.evaluate(() => 'pwned' in window)).toBe(false);
  };
  await shown('/review/flagged', `${HOSTILE}.txt`);
  await shown(`/files/${files.html!.subject}`, `${HOSTILE}.txt`);
  await shown('/review/blocked', 'malware.txt');
  // The database takes neither such a detection name nor such an account name: the answer is changed
  // on its way to the page, as a server that did take them would send it.
  const rewritten = async (url: string, change: (body: any) => void) => {
    await page.route(url, async (route) => {
      const response = await route.fetch();
      const body = await response.json();
      change(body);
      await route.fulfill({ response, json: body });
    });
  };
  await rewritten(`**/api/v1/files/${files.malware!.subject}`, (body) => (body.malware.detection = HOSTILE));
  await shown(`/files/${files.malware!.subject}`, `Malware found: ${HOSTILE}`);
  await rewritten('**/api/v1/accounts', (body) => (body.accounts[0].name = HOSTILE));
  await shown('/accounts', HOSTILE);
  await rewritten('**/api/v1/audit', (body) => (body.events[0].actor_name = HOSTILE));
  await shown('/audit', `by ${HOSTILE}`);
  await shown(`/files/${files.arabic!.subject}`, '\\u202e');
  await shown('/tokens', HOSTILE);
  await openFile(page, 'text');
  await press(page, 'Show preview');
  await expect(preview(page).locator('pre')).toContainText(`${HOSTILE} \\u202egnp.exe`);
  await expect(preview(page).locator('img')).toHaveCount(0);

  expect(violations).toEqual([]);
  // A script as a text node passes by the setters that Trusted Types guards: the policy must still refuse it.
  await page.evaluate(() => {
    const script = document.createElement('script');
    script.appendChild(document.createTextNode('window.injected = 1'));
    document.body.appendChild(script);
  });
  await expect.poll(() => violations.length).toBeGreaterThan(0);
  expect(await page.evaluate(() => 'injected' in window)).toBe(false);
  violations.length = 0;
});

test('after signing out nothing is left, and back shows the sign-in', async ({ page, context }) => {
  await signIn(page);
  await bar(page, 'link', 'Files');
  await list(page).locator(`a[href$="${files.text!.subject}"]`).click();
  await press(page, 'Show preview');
  await expect(preview(page).locator('pre')).toContainText('first line');
  await bar(page, 'button', 'Sign out');
  const gone = async () => {
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await expect(page.locator('nav, header, ul, article, pre, img, dialog')).toHaveCount(0);
  };
  await gone();
  await expect.poll(async () => (await context.cookies()).length).toBe(0);
  const kept = () =>
    page.evaluate(async () => ({
      local: localStorage.length,
      session: sessionStorage.length,
      databases: (await indexedDB.databases()).length,
      // A browser that refuses these under a certificate of its own stores nothing there either.
      caches: await caches.keys().then((keys) => keys.length, () => 0),
      workers: await (navigator.serviceWorker?.getRegistrations().then((all) => all.length, () => 0) ?? 0),
      cookie: document.cookie,
      state: history.state,
    }));
  const nothing = { local: 0, session: 0, databases: 0, caches: 0, workers: 0, cookie: '', state: null };
  expect(await kept()).toEqual(nothing);
  const content = await page.content();
  for (const trace of ['first line', 'text.txt', files.text!.id]) expect(content).not.toContain(trace);
  for (let n = 0; n < 2; n++) {
    await page.goBack();
    await gone();
  }
  expect(await kept()).toEqual(nothing);
});

/** Presses Tab until `target` has the focus, which must then be visible. */
async function tab(page: Page, target: Locator, backwards = false) {
  await expect(target).toBeVisible();
  for (let n = 0; n < 150; n++) {
    if (await target.evaluate((element) => element === document.activeElement)) {
      expect(await target.evaluate((element) => getComputedStyle(element).outlineStyle), 'focus shows').not.toBe('none');
      return;
    }
    await page.keyboard.press(backwards ? 'Shift+Tab' : 'Tab');
  }
  throw new Error(`Tab never reached ${target}`);
}

for (const width of [1280, 390]) {
  test(`one whole review by keyboard only, at ${width} pixels`, async ({ page }) => {
    const [first, second] = [files[`key-${width}-a`]!, files[`key-${width}-b`]!];
    await page.setViewportSize({ width, height: 800 });
    const key = (name: string) => page.keyboard.press(name);
    const button = (name: string) => page.getByRole('button', { name, exact: true });

    await page.goto(server.origin);
    await tab(page, page.getByLabel('Name'));
    await page.keyboard.type(server.admin.name);
    await tab(page, page.getByLabel('Password'));
    await page.keyboard.type(server.admin.password);
    await key('Enter');

    await tab(page, list(page).locator(`a[href$="${first.subject}"]`));
    await key('Enter');
    await tab(page, button('Show preview'));
    await key('Enter');
    await expect(preview(page).locator('pre')).toContainText(`harmless key-${width}-a`);
    await tab(page, actButton(page));
    await expect(actButton(page)).toHaveAttribute('aria-disabled', 'false');
    await key('Enter');

    const action = panel(page).getByRole('combobox', { name: 'Action' });
    await expect(action).toBeFocused();
    await page.keyboard.type('Allow');
    await expect(action).toHaveValue('allow');
    await tab(page, panel(page).getByRole('combobox', { name: 'Reason' }));
    await page.keyboard.type('False');
    await expect(panel(page).getByRole('combobox', { name: 'Reason' })).toHaveValue('false_positive');
    await tab(page, button('Continue'));
    await key('Enter');
    const confirm = panel(page).getByRole('button', { name: 'Allow', exact: true });
    await expect(confirm).toBeEnabled();
    await tab(page, confirm);
    await key('Enter');
    await expect(panel(page)).toHaveCount(0);
    await expect(file(page)).toContainText('Allow: done.');

    await tab(page, button('Next file'));
    await key('Enter');
    await expect(file(page).getByRole('heading', { level: 1 })).toHaveText(`key-${width}-b.txt`);
    await expect(file(page).getByRole('heading', { level: 1 })).toBeFocused();
    await expect(page).toHaveURL(new RegExp(second.subject));
    // The bar of pages stands before the file in the page: back to it. Firefox does not go round from
    // the end of a page to its start here.
    if (width === 390) {
      await tab(page, button('More'), true);
      await key('Enter');
      await tab(page, button('Sign out'));
    } else {
      await tab(page, button('Sign out'), true);
    }
    await key('Enter');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  });
}

test('quarantine with a hold blocks and holds in one action', { tag: '@phone' }, async ({ page }) => {
  const held = files.held!;
  await signIn(page);
  await openFile(page, 'held');
  await actButton(page).click();
  await chooseAction(page, 'Quarantine');
  await panel(page).getByLabel('Hold for').fill('24h');
  await press(page, 'Continue');
  await expect(panel(page)).toContainText('Requested hold until');
  const phrase = panel(page).getByRole('textbox');
  if (await phrase.count()) await phrase.fill('apply');
  await panel(page).getByRole('button', { name: 'Quarantine', exact: true }).click();
  await expect(panel(page)).toHaveCount(0);
  expect(server.sql(`SELECT kind FROM fhost.restrictions WHERE digest = ${digest('held')} AND lifted_at IS NULL`)).toBe('quarantine');
  expect(
    server.sql(`SELECT g.hold_until > now() + interval '23 hours' FROM fhost.payloads p
                JOIN fhost.generations g USING (digest, generation) WHERE p.subject_id = '${held.subject}'`),
  ).toBe('t');
});
