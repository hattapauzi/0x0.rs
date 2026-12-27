// A real server with its staff side behind TLS, in a database of its own.
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { findBinary, spawnServer, type SpawnedServer } from './server';

export interface Account {
  name: string;
  password: string;
}

export interface StaffServer {
  /** The staff host, https. Its certificate is made for this run: ignore HTTPS errors. */
  origin: string;
  /** The public host, plain http, for uploading. */
  publicOrigin: string;
  admin: Account;
  moderator: Account;
  sql(query: string): string;
  /**
   * Cuts the connection instead of passing on the first answer to a change at `path`, after the server has given it.
   * The list fills with the status of every answer the server gave to such a change.
   */
  cutFirstAnswer(path: string): number[];
  stop(): Promise<void>;
}

function run(command: string, args: string[], env: NodeJS.ProcessEnv, input?: string): string {
  const done = spawnSync(command, args, { env, input, encoding: 'utf8' });
  if (done.status !== 0) {
    throw new Error(`${path.basename(command)} ${args[0]} failed: ${done.error?.message ?? done.stderr}`);
  }
  return done.stdout.trim();
}

/** psql takes its credentials from the environment, so that none shows in the process list. */
function psql(url: URL, query: string): string {
  const env = {
    ...process.env,
    PGHOST: url.hostname,
    PGPORT: url.port || '5432',
    PGUSER: decodeURIComponent(url.username),
    PGPASSWORD: decodeURIComponent(url.password),
    PGDATABASE: url.pathname.slice(1),
  };
  return run('psql', ['-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-c', query], env);
}

function certificate(dir: string) {
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  run(
    'openssl',
    ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', key, '-out', cert],
    process.env,
  );
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

function post(url: string, headers: Record<string, string>, body: unknown) {
  return new Promise<{ cookie: string; json: Record<string, string> }>((resolve, reject) => {
    const request = https.request(
      url,
      {
        method: 'POST',
        rejectUnauthorized: false,
        headers: { 'content-type': 'application/json', origin: new URL(url).origin, ...headers },
      },
      (response) => {
        let text = '';
        response.on('data', (chunk) => (text += chunk));
        response.on('end', () => {
          if (response.statusCode !== 201) return reject(new Error(`${url} answered ${response.statusCode}`));
          const cookie = response.headers['set-cookie']?.[0].split(';')[0] ?? '';
          resolve({ cookie, json: JSON.parse(text) });
        });
      },
    );
    request.on('error', reject);
    request.end(JSON.stringify(body));
  });
}

export async function spawnStaff(env: Record<string, string> = {}): Promise<StaffServer> {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL must be set to run browser tests');
  const base = new URL(process.env.DATABASE_URL);
  const database = new URL(base);
  database.pathname = `/zero_staff_${randomBytes(6).toString('hex')}`;
  const name = database.pathname.slice(1);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), '0x0-staff-'));
  let server: SpawnedServer | undefined;
  let target = '';
  let proxy: https.Server | undefined;
  let cut: { path: string; statuses: number[] } | undefined;

  const stop = async () => {
    proxy?.closeAllConnections();
    proxy?.close();
    await server?.stop();
    fs.rmSync(tmp, { recursive: true, force: true });
    psql(base, `DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  };

  try {
    psql(base, `CREATE DATABASE ${name}`);
    // Commits need not reach the disk here: a slow one held requests back for seconds.
    psql(base, `ALTER DATABASE ${name} SET synchronous_commit = off`);

    proxy = https.createServer(certificate(tmp), (request, response) => {
      const upstream = http.request(
        target + request.url,
        {
          method: request.method,
          headers: { ...request.headers, 'x-forwarded-for': request.socket.remoteAddress },
        },
        (answer) => {
          if (request.method !== 'GET' && request.url === cut?.path && cut.statuses.push(answer.statusCode!) === 1) {
            answer.resume().on('end', () => request.socket.destroy());
            return;
          }
          response.writeHead(answer.statusCode!, answer.headers);
          answer.pipe(response);
        },
      );
      upstream.on('error', () => response.destroy());
      response.on('close', () => upstream.destroy());
      request.pipe(upstream);
    });
    proxy.listen(0, '127.0.0.1');
    await once(proxy, 'listening');
    const origin = `https://localhost:${(proxy.address() as AddressInfo).port}`;

    server = await spawnServer({
      DATABASE_URL: database.href,
      ACCESS_STAFF_ORIGIN: origin,
      ACCESS_TRUSTED_PROXIES: '127.0.0.1/32',
      ...env,
    });
    target = server.adminOrigin;

    const admin = { name: 'admin', password: randomBytes(16).toString('hex') };
    const moderator = { name: 'moderator', password: randomBytes(16).toString('hex') };
    run(
      findBinary(),
      ['staff', 'bootstrap', '--name', admin.name, '--password-stdin'],
      { DATABASE_URL: database.href },
      `${admin.password}\n`,
    );
    const session = await post(`${origin}/api/v1/sessions`, {}, admin);
    await post(
      `${origin}/api/v1/accounts`,
      { cookie: session.cookie, 'x-csrf-token': session.json.csrf_token },
      { ...moderator, role: 'moderator' },
    );

    const cutFirstAnswer = (path: string) => (cut = { path, statuses: [] }).statuses;
    const sql = (query: string) => psql(database, query);
    return { origin, publicOrigin: server.origin, admin, moderator, sql, cutFirstAnswer, stop };
  } catch (error) {
    // A clean-up that fails too must not take the place of what went wrong.
    await stop().catch((also) => console.error(also));
    throw error;
  }
}
