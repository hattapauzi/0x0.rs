import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { expect, type Page } from '@playwright/test';
import { spawnStaff, type StaffServer } from './staff-server';
import { test } from './dashboard-test';
import { longLink } from './server';

let server: StaffServer;

test.use({ ignoreHTTPSErrors: true });

/** Content subjects by key. */
const files: Record<string, string> = {};

async function upload(key: string, extension: string, content: Buffer | string) {
  const form = new FormData();
  form.set('file', new Blob([typeof content === 'string' ? content : new Uint8Array(content)]), `${key}.${extension}`);
  const response = await fetch(`${server.publicOrigin}/`, { method: 'POST', body: form });
  expect(response.status, key).toBe(200);
  const id = new URL(await longLink((await response.text()).trim())).pathname.slice(1).split('.')[0]!;
  files[key] = server.sql(
    `SELECT p.subject_id FROM fhost.links l JOIN fhost.payloads p USING (digest) WHERE l.id = '${id}'`,
  );
}

const HOSTILE = 'first line\n\t<img src=x onerror=window.pwned=1> \u202egnp.exe';
const LONG = `${'x'.repeat(300)}\n${'harmless line\n'.repeat(6000)}`;

test.beforeAll(async () => {
  test.setTimeout(180_000);
  server = await spawnStaff();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), '0x0-preview-fixtures-'));
  const made = (name: string, source: string, ...more: string[]) => {
    const file = path.join(dir, name);
    execFileSync('ffmpeg', ['-v', 'error', '-y', '-f', 'lavfi', '-i', source, ...more, file]);
    return fs.readFileSync(file);
  };
  try {
    await upload('picture', 'png', made('p.png', 'testsrc2=size=640x480', '-frames:v', '1'));
    await upload('other', 'png', made('o.png', 'testsrc=size=320x240', '-frames:v', '1'));
    await upload(
      'clear',
      'png',
      made('c.png', 'color=c=red:s=64x64,format=rgba,colorchannelmixer=aa=0.5', '-frames:v', '1'),
    );
    await upload(
      'video',
      'mp4',
      made('v.mp4', 'testsrc=duration=10:size=128x96:rate=5', '-c:v', 'libx264', '-pix_fmt', 'yuv420p'),
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  await upload('text', 'txt', HOSTILE);
  await upload('long', 'txt', LONG);
  await upload('binary', 'bin', Buffer.from(Array.from({ length: 512 }, (_, n) => (n * 7) % 256)));
  for (const key of ['malware', 'purging', 'gone']) await upload(key, 'txt', `harmless ${key}`);
  const digest = (key: string) => `(SELECT digest FROM fhost.payloads WHERE subject_id = '${files[key]}')`;
  server.sql(
    `INSERT INTO fhost.scans (digest, infected_at, detection) VALUES (${digest('malware')}, clock_timestamp(), 'Eicar')`,
  );
  server.sql(`UPDATE fhost.payloads SET purge_pending = true, generation = NULL WHERE subject_id = '${files.purging}'`);
  server.sql(`UPDATE fhost.payloads SET generation = NULL WHERE subject_id = '${files.gone}'`);
});

test.afterAll(async () => {
  await server?.stop();
});

test.beforeEach(() => {
  server.sql('UPDATE fhost.staff_sessions SET revoked_at = now() WHERE revoked_at IS NULL');
});

const preview = (page: Page) => page.getByRole('region', { name: 'Preview' });
const button = (page: Page, name: string) => preview(page).getByRole('button', { name, exact: true });
const show = (page: Page) => button(page, 'Show preview');
const picture = (page: Page) => preview(page).getByRole('img');
const filterOf = (page: Page) => picture(page).evaluate((element) => getComputedStyle(element).filter);
const audits = (key: string) =>
  Number(
    server.sql(
      `SELECT count(*) FROM fhost.staff_audit WHERE action = 'content_preview' AND subject_id = '${files[key]}'`,
    ),
  );
const address = (key: string) => `**/api/v1/files/${files[key]}/preview`;

function previewRequests(page: Page) {
  const sent: string[] = [];
  page.on('request', (request) => {
    if (request.url().endsWith('/preview')) sent.push(request.url());
  });
  return sent;
}

async function signIn(page: Page) {
  await page.goto(server.origin);
  await page.getByLabel('Name').fill(server.admin.name);
  await page.getByLabel('Password').fill(server.admin.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Review' })).toBeVisible();
}

async function open(page: Page, key: string) {
  await signIn(page);
  await page.goto(`${server.origin}/files/${files[key]}`);
  await expect(show(page)).toBeVisible();
}

/** To another file within the page, as a click in the list does. */
async function next(page: Page, key: string) {
  await page.getByRole('region', { name: 'List' }).locator(`a[href$="${files[key]}"]`).click();
}

/** Holds back the answer of one file's preview until released. */
async function hold(page: Page, key: string) {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  await page.route(address(key), async (route) => {
    await released;
    await route.continue().catch(() => {});
  });
  return release;
}

// A 1x1 white JPEG, for answers the server cannot be made to give on demand.
const JPEG =
  '/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';
const mocked = { at_ms: 0, background: null, width: 40, height: 30, jpeg: JPEG };

/** Notes, at every frame and at every new address, the filter of each picture that has an address. */
async function watchPaint(page: Page) {
  await page.addInitScript(() => {
    const seen: string[] = [];
    Object.assign(window, { seen });
    const note = () => {
      for (const image of document.querySelectorAll('img[src]')) seen.push(getComputedStyle(image).filter);
    };
    new MutationObserver(note).observe(document, { subtree: true, childList: true, attributeFilter: ['src', 'class'] });
    const frame = () => {
      note();
      requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  });
  return () => page.evaluate(() => (window as unknown as { seen: string[] }).seen);
}

test('nothing is asked for before the click, and the page says what a click records', async ({ page }) => {
  const sent = previewRequests(page);
  await open(page, 'picture');
  await expect(preview(page)).toContainText('Previews start blurred. Opening one is recorded in the audit log.');
  await page.waitForTimeout(500);
  expect(sent).toHaveLength(0);
  await expect(picture(page)).toHaveCount(0);
  expect(audits('picture')).toBe(0);
});

for (const motion of ['no-preference', 'reduce'] as const) {
  test(`one click: one request, one record, blurred from the first paint (motion: ${motion})`, async ({ page }) => {
    await page.emulateMedia({ reducedMotion: motion });
    const seen = await watchPaint(page);
    const sent = previewRequests(page);
    await open(page, 'picture');
    const before = audits('picture');
    await show(page).click();
    await expect(picture(page)).toHaveAttribute('src', /^blob:/);
    await expect.poll(() => picture(page).evaluate((image: HTMLImageElement) => image.naturalWidth)).toBe(384);
    await page.waitForTimeout(300);
    const filters = await seen();
    expect(filters.length).toBeGreaterThan(2);
    expect(filters.filter((filter) => !filter.startsWith('blur('))).toEqual([]);
    expect(sent).toHaveLength(1);
    expect(audits('picture')).toBe(before + 1);
    // Drawn at no more than twice its size.
    expect((await picture(page).boundingBox())!.width).toBeLessThanOrEqual(768);
  });
}

test('two quick clicks send one request and write one record', async ({ page }) => {
  const sent = previewRequests(page);
  await open(page, 'other');
  const before = audits('other');
  await show(page).dblclick();
  await expect(picture(page)).toBeVisible();
  await page.waitForTimeout(300);
  expect(sent).toHaveLength(1);
  expect(audits('other')).toBe(before + 1);
  expect(await filterOf(page)).toContain('blur(');
});

test('a double click whose answer arrives between its clicks does not remove the blur', async ({ page }) => {
  await open(page, 'picture');
  await page.route(address('picture'), (route) =>
    route.fulfill({ json: { kind: 'pictures', complete: true, pictures: [mocked] } }),
  );
  const spot = (await show(page).boundingBox())!;
  const at = { x: spot.x + spot.width / 2, y: spot.y + spot.height / 2 };
  await page.mouse.click(at.x, at.y, { clickCount: 1 });
  await expect(picture(page)).toBeVisible();
  await page.mouse.click(at.x, at.y, { clickCount: 2 });
  expect(await filterOf(page)).toContain('blur(');
  await expect(button(page, 'Remove blur')).toBeVisible();
});

test('the keyboard never lands on "Remove blur" by itself', async ({ page }) => {
  await open(page, 'picture');
  await show(page).focus();
  await page.keyboard.press('Enter');
  await expect(picture(page)).toBeVisible();
  await expect(preview(page)).toBeFocused();
  await page.keyboard.press('Enter');
  expect(await filterOf(page)).toContain('blur(');
});

test('a fast second click on the blur button blurs again', async ({ page }) => {
  await open(page, 'picture');
  await show(page).click();
  await button(page, 'Remove blur').dblclick();
  expect(await filterOf(page)).toContain('blur(');
});

test('the blur goes off and on, and the next file starts blurred and closed', async ({ page }) => {
  const sent = previewRequests(page);
  await open(page, 'picture');
  await show(page).click();
  await button(page, 'Remove blur').click();
  expect(await filterOf(page)).toBe('none');
  await button(page, 'Blur again').click();
  expect(await filterOf(page)).toContain('blur(');
  await button(page, 'Remove blur').click();

  await next(page, 'other');
  await expect(show(page)).toBeVisible();
  await expect(picture(page)).toHaveCount(0);
  expect(sent).toHaveLength(1);
  await show(page).click();
  expect(await filterOf(page)).toContain('blur(');
  await next(page, 'picture');
  await expect(show(page)).toBeVisible();
  await expect(picture(page)).toHaveCount(0);
});

test('several pictures of a video are stepped through with their times; leaving releases them', async ({ page }) => {
  await page.addInitScript(() => {
    const held = new Set<string>();
    Object.assign(window, { held });
    const create = URL.createObjectURL.bind(URL);
    const revoke = URL.revokeObjectURL.bind(URL);
    URL.createObjectURL = (blob) => {
      const made = create(blob);
      held.add(made);
      return made;
    };
    URL.revokeObjectURL = (made) => {
      held.delete(made);
      revoke(made);
    };
  });
  const held = () => page.evaluate(() => (window as unknown as { held: Set<string> }).held.size);
  await open(page, 'video');
  // The server picks the moments at random, so the page is compared with its answer.
  const answer = page.waitForResponse((response) => response.url().endsWith('/preview'));
  await show(page).click();
  const times = ((await (await answer).json()).pictures as { at_ms: number }[]).map(
    ({ at_ms }) => `0:${String(Math.floor(at_ms / 1000)).padStart(2, '0')}`,
  );
  expect(times).toHaveLength(6);
  await expect(preview(page)).toContainText(`Picture 1 of 6, at ${times[0]}`);
  await expect(button(page, 'Previous picture')).toBeDisabled();
  await button(page, 'Next picture').click();
  await expect(preview(page)).toContainText(`Picture 2 of 6, at ${times[1]}`);
  expect(await filterOf(page)).toContain('blur(');
  expect(await held()).toBe(1);
  await button(page, 'Remove blur').click();
  await button(page, 'Next picture').click();
  expect(await filterOf(page)).toBe('none');
  await next(page, 'other');
  await expect(show(page)).toBeVisible();
  expect(await held()).toBe(0);
});

test('a transparent picture shows its white and black versions', async ({ page }) => {
  await open(page, 'clear');
  await show(page).click();
  await expect(preview(page)).toContainText('Picture 1 of 2, on white');
  await button(page, 'Next picture').click();
  await expect(preview(page)).toContainText('Picture 2 of 2, on black');
  // The server delivers it with its longer side at 384; never drawn beyond twice that.
  expect((await picture(page).boundingBox())!.width).toBeLessThanOrEqual(768);
});

test('text is plain text, hidden characters written out, and runs nothing', async ({ page }) => {
  await open(page, 'text');
  await show(page).click();
  await expect(preview(page).locator('pre')).toHaveText('first line\n    <img src=x onerror=window.pwned=1> \\u202egnp.exe', {
    useInnerText: true,
  });
  await expect(preview(page).locator('img')).toHaveCount(0);
  expect(await page.evaluate(() => 'pwned' in window)).toBe(false);
  await expect(preview(page)).not.toContainText('Shortened');
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

test('long text says it is shortened, and the page holds at 360 pixels', async ({ page }) => {
  await open(page, 'long');
  await page.setViewportSize({ width: 360, height: 700 });
  await show(page).click();
  await expect(preview(page)).toContainText('Shortened: only the start of the text is shown.');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
});

test('a picture holds at 360 pixels and passes the accessibility check', async ({ page }) => {
  await open(page, 'picture');
  await page.setViewportSize({ width: 360, height: 700 });
  await show(page).click();
  await expect(picture(page)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
  expect((await new AxeBuilder({ page }).analyze()).violations).toEqual([]);
});

test('the server\'s reasons for no preview, in plain words', async ({ page }) => {
  await signIn(page);
  for (const [key, sentence] of [
    ['binary', 'This file format has no safe preview.'],
    ['malware', 'Files flagged as malware are never previewed.'],
    ['purging', 'This file is being purged and cannot be previewed.'],
    ['gone', 'No stored copy of this file remains.'],
  ] as const) {
    await page.goto(`${server.origin}/files/${files[key]}`);
    await show(page).click();
    await expect(preview(page).getByRole('alert')).toHaveText(sentence);
    await expect(show(page)).toHaveCount(0);
    expect(audits(key), key).toBe(0);
  }
  for (const [reason, sentence] of [
    ['too_large', 'This file is larger than the preview size limit.'],
    ['damaged', 'The decoder could not read this file.'],
    ['disabled', 'Previews are turned off on this server.'],
  ]) {
    await page.route(address('other'), (route) =>
      route.fulfill({ status: 409, json: { error: 'no preview', reason } }),
    );
    await page.goto(`${server.origin}/files/${files.other}`);
    await show(page).click();
    await expect(preview(page).getByRole('alert')).toHaveText(sentence!);
  }
});

test('busy says how long to wait and asks again only on a click; incomplete says so', async ({ page }) => {
  const sent = previewRequests(page);
  await open(page, 'picture');
  await page.route(address('picture'), (route) =>
    route.fulfill({ status: 503, headers: { 'retry-after': '1' }, json: { status: 503, error: 'busy' } }),
  );
  await show(page).click();
  await expect(preview(page).getByRole('alert')).toContainText('Try again in 1 s.');
  await page.waitForTimeout(1500);
  expect(sent).toHaveLength(1);

  await page.route(address('picture'), (route) =>
    route.fulfill({ json: { kind: 'pictures', complete: false, pictures: [] } }),
  );
  await show(page).click();
  await expect(preview(page)).toContainText('time ran out before the first picture');
  await expect(button(page, 'Remove blur')).toHaveCount(0);
  await expect(preview(page).getByRole('alert')).toHaveCount(0);

  await page.route(address('picture'), (route) =>
    route.fulfill({ json: { kind: 'pictures', complete: false, pictures: [mocked] } }),
  );
  await show(page).click();
  await expect(preview(page)).toContainText('not every picture could be made');
  expect(await filterOf(page)).toContain('blur(');
  // Narrower than the pane, so the width is the drawn size: twice the delivered 40.
  expect((await picture(page).boundingBox())!.width).toBe(80);
  expect(sent).toHaveLength(3);
});

test('opening another file aborts the request, and its answer never shows', async ({ page }) => {
  await open(page, 'picture');
  const release = await hold(page, 'picture');
  const aborted = page.waitForEvent('requestfailed', (request) => request.url().endsWith('/preview'));
  await show(page).click();
  await expect(preview(page)).toContainText('Loading the preview…');
  await next(page, 'other');
  await aborted;
  release();
  await page.waitForTimeout(500);
  await expect(show(page)).toBeEnabled();
  await expect(picture(page)).toHaveCount(0);
});

test('signing out aborts the request, and nothing of it is there after signing in again', async ({ page }) => {
  await open(page, 'picture');
  const release = await hold(page, 'picture');
  const aborted = page.waitForEvent('requestfailed', (request) => request.url().endsWith('/preview'));
  await show(page).click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await aborted;
  release();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await expect(page.locator('img, pre')).toHaveCount(0);
  await open(page, 'picture');
  await expect(picture(page)).toHaveCount(0);
});

test('without its stylesheet a picture is still blurred', async ({ page }) => {
  await page.route('**/*.css', (route) => route.abort());
  await page.goto(server.origin);
  await page.getByLabel('Name').fill(server.admin.name);
  await page.getByLabel('Password').fill(server.admin.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Review' })).toBeVisible();
  await page.goto(`${server.origin}/files/${files.other}`);
  await show(page).click();
  await expect(picture(page)).toBeVisible();
  expect(await filterOf(page)).toBe('blur(28px)');
  await button(page, 'Remove blur').click();
  expect(await filterOf(page)).toBe('none');
});
