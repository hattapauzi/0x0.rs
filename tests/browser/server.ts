import { once } from 'node:events';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

export interface SpawnedServer {
  origin: string;
  adminOrigin: string;
  dataDir: string;
  scratchDir: string;
  stop: () => Promise<void>;
}

export function findBinary(): string {
  const candidates = [
    process.env.ZERO_HOST_BIN,
    process.env.CARGO_TARGET_DIR
      ? path.join(process.env.CARGO_TARGET_DIR, 'debug', '0x0')
      : undefined,
    path.resolve(__dirname, '../../target/debug/0x0'),
    path.resolve(__dirname, '../../target/release/0x0'),
  ].filter((v): v is string => Boolean(v));

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Could not find 0x0 binary. Checked: ${candidates.join(', ')}. Set ZERO_HOST_BIN or build with cargo build --bin 0x0.`,
  );
}

// Both ports are held at once: asked for one after the other, they can be the same.
async function freePorts(): Promise<[number, number]> {
  const servers = [net.createServer(), net.createServer()];
  const ports: number[] = [];
  for (const server of servers) {
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    ports.push((server.address() as net.AddressInfo).port);
  }
  for (const server of servers) {
    server.close();
    await once(server, 'close');
  }
  return [ports[0], ports[1]];
}

async function waitForReady(url: string, child: ChildProcess): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`0x0 serve exited early with code ${child.exitCode}`);
    }
    try {
      const res = await fetch(url);
      if (res.status === 200) {
        return;
      }
    } catch {
      // Retry until ready.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

export async function spawnServer(extraEnv: Record<string, string> = {}): Promise<SpawnedServer> {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error('DATABASE_URL must be set to run browser tests');
  }

  const bin = findBinary();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), '0x0-browser-'));
  const dataDir = path.join(tmpDir, 'data');
  const scratchDir = path.join(tmpDir, 'scratch');
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(scratchDir, { recursive: true, mode: 0o700 });

  const [publicPort, adminPort] = await freePorts();
  const origin = `http://127.0.0.1:${publicPort}`;
  const adminOrigin = `http://127.0.0.1:${adminPort}`;

  const env: NodeJS.ProcessEnv = {
    DATABASE_URL: databaseUrl,
    // Hourly upload counters persist in the shared database, so the default
    // limits would make reruns within the hour fail with 429.
    ACCESS_UPLOAD_STARTS_PER_HOUR: '1000000',
    ACCESS_UPLOAD_BYTES_PER_HOUR: String(1024 ** 4),
    ...extraEnv,
  };

  const migrate = spawnSync(
    bin,
    [
      'migrate',
      '--storage-backend',
      'local',
      '--storage-root',
      dataDir,
      '--storage-scratch',
      scratchDir,
    ],
    { env, stdio: 'pipe' },
  );
  if (migrate.status !== 0) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw new Error(`0x0 migrate failed with status ${migrate.status}`);
  }

  const child = spawn(
    bin,
    [
      'serve',
      '--public-bind',
      `127.0.0.1:${publicPort}`,
      '--admin-bind',
      `127.0.0.1:${adminPort}`,
      '--public-origin',
      origin,
      '--storage-backend',
      'local',
      '--storage-root',
      dataDir,
      '--storage-scratch',
      scratchDir,
    ],
    { env, stdio: 'ignore' },
  );

  try {
    await waitForReady(`${adminOrigin}/readyz`, child);
  } catch (err) {
    child.kill('SIGTERM');
    fs.rmSync(tmpDir, { recursive: true, force: true });
    throw err;
  }

  return {
    origin,
    adminOrigin,
    dataDir,
    scratchDir,
    stop: async () => {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await new Promise<void>((resolve) => {
          const timer = setTimeout(() => {
            child.kill('SIGKILL');
            resolve();
          }, 5_000);
          child.once('exit', () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

/** The long link that the page of a short one leads to. */
export async function longLink(short: string): Promise<string> {
  const target = (await (await fetch(short)).text()).match(/http-equiv="refresh" content="0;url=([^"]+)"/);
  if (!target) throw new Error(`no page for ${short}`);
  return new URL(target[1]!, short).href;
}
