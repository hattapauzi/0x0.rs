import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { longLink, spawnServer, type SpawnedServer } from './server';

let server: SpawnedServer;
let fixtureDir: string;
let pngBytes: Buffer;
let mp4Bytes: Buffer;

test.beforeAll(async () => {
  server = await spawnServer();
  fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), '0x0-media-fixtures-'));
  const pngPath = path.join(fixtureDir, 'sample.png');
  const mp4Path = path.join(fixtureDir, 'sample.mp4');
  execFileSync('/usr/bin/ffmpeg', [
    '-v',
    'error',
    '-y',
    '-f',
    'lavfi',
    '-i',
    'color=c=blue:s=64x48',
    '-frames:v',
    '1',
    pngPath,
  ]);
  execFileSync('/usr/bin/ffmpeg', [
    '-v',
    'error',
    '-y',
    '-f',
    'lavfi',
    '-i',
    'testsrc=duration=1:size=64x48:rate=10',
    '-c:v',
    'libx264',
    '-pix_fmt',
    'yuv420p',
    '-movflags',
    '+faststart',
    mp4Path,
  ]);
  pngBytes = fs.readFileSync(pngPath);
  mp4Bytes = fs.readFileSync(mp4Path);
});

test.afterAll(async () => {
  await server.stop();
  fs.rmSync(fixtureDir, { recursive: true, force: true });
});

async function uploadFile(
  request: APIRequestContext,
  baseURL: string,
  name: string,
  content: Buffer,
  contentType: string,
): Promise<string> {
  const response = await request.post(`${baseURL}/`, {
    multipart: {
      file: { name, mimeType: contentType, buffer: content },
    },
  });
  expect(response.status(), `upload ${name} failed`).toBe(200);
  return await longLink((await response.text()).trim());
}

async function installNetworkFence(
  page: Page,
  allowedOrigin: string,
): Promise<{ external: string[] }> {
  const external: string[] = [];
  await page.context().route('**/*', async (route) => {
    const reqUrl = route.request().url();
    let parsed: URL;
    try {
      parsed = new URL(reqUrl);
    } catch {
      external.push(reqUrl);
      await route.abort();
      return;
    }
    if (parsed.origin !== allowedOrigin) {
      external.push(reqUrl);
      await route.abort();
      return;
    }
    await route.continue();
  });
  return { external };
}

test('validated image renders inline with strict CSP and no external requests', async ({
  page,
  request,
}) => {
  const url = await uploadFile(request, server.origin, 'blue.png', pngBytes, 'image/png');
  const urlPath = new URL(url).pathname;

  const { external } = await installNetworkFence(page, server.origin);
  const response = await page.goto(url, { waitUntil: 'networkidle' });
  expect(response).not.toBeNull();
  expect(response!.status()).toBe(200);
  const csp = response!.headers()['content-security-policy'] ?? '';
  expect(csp.startsWith("default-src 'none'; ")).toBe(true);
  expect(csp).toContain("img-src 'self'");
  expect(csp).toContain("media-src 'self'");

  const img = page.locator(`img[src="/raw${urlPath}"]`);
  await expect(img).toBeVisible();
  const dims = await img.evaluate((el: HTMLImageElement) => ({
    complete: el.complete,
    w: el.naturalWidth,
    h: el.naturalHeight,
  }));
  expect(dims).toEqual({ complete: true, w: 64, h: 48 });
  expect(external).toEqual([]);
});

test('validated video renders, loads poster, seeks, and works when poster is blocked', async ({
  page,
  request,
}) => {
  const url = await uploadFile(request, server.origin, 'clip.mp4', mp4Bytes, 'video/mp4');
  const urlPath = new URL(url).pathname;

  const { external } = await installNetworkFence(page, server.origin);
  await page.goto(url, { waitUntil: 'networkidle' });
  const video = page.locator('video[controls]');
  await expect(video).toBeVisible();
  await expect(video).toHaveAttribute('poster', `/thumb${urlPath}/poster.jpg`);

  // Verify video metadata loads and seeking works.
  const ready = await video.evaluate(async (el: HTMLVideoElement) => {
    if (el.readyState < 1) {
      await new Promise<void>((resolve, reject) => {
        el.addEventListener('loadedmetadata', () => resolve(), { once: true });
        el.addEventListener('error', () => reject(new Error('video failed to load')), { once: true });
      });
    }
    el.currentTime = 0.5;
    await new Promise<void>((resolve) => {
      el.addEventListener('seeked', () => resolve(), { once: true });
    });
    return { w: el.videoWidth, h: el.videoHeight, t: el.currentTime };
  });
  expect(ready.w).toBe(64);
  expect(ready.h).toBe(48);
  expect(ready.t).toBeGreaterThanOrEqual(0.4);
  expect(external).toEqual([]);

  // Block poster route (simulating 503/404) and confirm video playback metadata still succeeds.
  await page.route(`**/thumb${urlPath}/poster.jpg`, (route) =>
    route.fulfill({ status: 503, body: 'busy' }),
  );
  await page.goto(url, { waitUntil: 'domcontentloaded' });
  const fallbackReady = await page.locator('video[controls]').evaluate(async (el: HTMLVideoElement) => {
    if (el.readyState < 1) {
      await new Promise<void>((resolve, reject) => {
        el.addEventListener('loadedmetadata', () => resolve(), { once: true });
        el.addEventListener('error', () => reject(new Error('video failed without poster')), {
          once: true,
        });
      });
    }
    return { w: el.videoWidth, h: el.videoHeight };
  });
  expect(fallbackReady).toEqual({ w: 64, h: 48 });
});

test('wrong-extension and corrupt media are rejected on /raw/ and stay attachments', async ({
  request,
}) => {
  const wrongExt = await uploadFile(request, server.origin, 'oops.jpg', pngBytes, 'image/png');
  const corrupt = await uploadFile(
    request,
    server.origin,
    'broken.png',
    pngBytes.subarray(0, 24),
    'image/png',
  );

  for (const url of [wrongExt, corrupt]) {
    const p = new URL(url).pathname;
    const raw = await request.get(`${server.origin}/raw${p}`);
    expect(raw.status()).toBe(404);
    const canon = await request.get(url);
    expect(canon.status()).toBe(200);
    expect(canon.headers()['content-type']).toBe('application/octet-stream');
    expect(canon.headers()['content-disposition']).toMatch(/^attachment;/i);
  }
});
