// One client of /api/v1, and the one place that knows the session token. Nothing here retries.
import { ApiError } from './errors';

export { ApiError, type ErrorKind } from './errors';

let token: string | null = null;
// Aborted when the session ends: a request keeps the one it was sent under, so a late answer shows.
let life = new AbortController();
let comparing: Promise<unknown> | null = null;
let watcher: { ended?: () => void; me?: (body: unknown) => void } = {};

export function watch(hooks: typeof watcher) {
  watcher = hooks;
}

/** The one answer to "is this session still the live one?": false from the moment it ends. */
export const isLive = (csrf: string) => token === csrf;

export function openSession(csrf: string) {
  token = csrf;
}

/** Forgets the token and aborts what runs. Returns the token, for signing out on the server. */
export function closeSession(): string | null {
  const old = token;
  token = null;
  comparing = null;
  life.abort();
  life = new AbortController();
  return old;
}

export function expire() {
  closeSession();
  watcher.ended?.();
}

interface Options {
  change?: boolean;
  signal?: AbortSignal;
  seconds?: number;
  /** Without the token header: only to learn or compare the token. */
  bare?: boolean;
}

async function send<T>(method: string, path: string, body: unknown, options: Options = {}): Promise<T> {
  const { change = false, signal, seconds = 120, bare = false } = options;
  const mine = life.signal;
  const sent = token;
  // Without its token a request would run on whatever cookie the browser holds by now.
  if (sent === null && !bare && path !== '/sessions') throw new ApiError('signed-out');
  const late = new AbortController();
  const timer = setTimeout(() => late.abort(), seconds * 1000);
  const headers: Record<string, string> = {};
  if (method !== 'GET') headers['content-type'] = 'application/json';
  if (sent !== null && !bare) headers['x-csrf-token'] = sent;

  let response: Response | undefined;
  let data: unknown;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.any([mine, late.signal, ...(signal ? [signal] : [])]),
    });
    data = await response.json();
  } catch {
    // No answer, or no readable one: `data` stays undefined.
  } finally {
    clearTimeout(timer);
  }

  const status = response?.status;
  if (status === 401) {
    if (sent !== null && !mine.aborted) expire();
    throw new ApiError('signed-out');
  }
  if (mine.aborted) throw new ApiError(change ? 'unknown' : 'signed-out');

  if (response?.ok && data !== undefined) {
    if (path === '/me') watcher.me?.(data);
    return data as T;
  }
  if (!response || response.ok || status! >= 500) {
    if (status === 503) {
      throw failure(change ? 'unknown' : 'busy', response!, data);
    }
    throw new ApiError(change ? 'unknown' : 'offline');
  }
  if (status === 403 && sent !== null && !bare) {
    comparing ??= checkSession().finally(() => (comparing = null));
    await comparing;
  }
  const kinds = { 403: 'forbidden', 404: 'gone', 409: 'conflict', 429: 'busy' } as const;
  throw failure(kinds[status as keyof typeof kinds] ?? 'invalid', response, data);
}

function failure(kind: ApiError['kind'], response: Response, data: unknown) {
  const { error, reason } = (data ?? {}) as { error?: string; reason?: string };
  const wait = Number(response.headers.get('retry-after') ?? NaN);
  return new ApiError(kind, error === 'no preview' ? (reason ?? error) : error, Number.isNaN(wait) ? undefined : wait);
}

export const api = {
  get: <T>(path: string, signal?: AbortSignal) => send<T>('GET', path, undefined, { signal }),
  /** For requests that change nothing staff must know about. */
  ask: <T>(method: string, path: string, body: unknown, signal?: AbortSignal) =>
    send<T>(method, path, body, { signal, seconds: /^\/files\/[^/]+\/preview$/.test(path) ? 640 : 120 }),
  change: <T>(method: string, path: string, body?: unknown, seconds?: number) =>
    send<T>(method, path, body, { change: true, seconds }),
};

/** Who the cookie is, whatever token this page holds. */
export function readMe<T>(): Promise<T> {
  // Short: the page is hidden while this is asked.
  return send<T>('GET', '/me', undefined, { bare: true, seconds: 15 });
}

/** Ends the session here if the browser's cookie is no longer the one this page signed in with. */
export async function checkSession(): Promise<'same' | 'ended' | 'unreachable'> {
  const mine = life.signal;
  const sent = token;
  try {
    const me = await readMe<{ csrf_token: string }>();
    if (me.csrf_token === sent) return 'same';
    expire();
    return 'ended';
  } catch {
    return mine.aborted ? 'ended' : 'unreachable';
  }
}

/** Sends the sign-out of a session this page has already dropped. `failed`: it may still be active. */
export async function endSession(csrf: string): Promise<'done' | 'replaced' | 'failed'> {
  try {
    const response = await fetch('/api/v1/sessions/current', {
      method: 'DELETE',
      headers: { 'content-type': 'application/json', 'x-csrf-token': csrf },
      signal: AbortSignal.timeout(5_000),
    });
    if (response.ok || response.status === 401) return 'done';
    // The cookie is another sign-in's by now, so asking again cannot work.
    return response.status === 403 ? 'replaced' : 'failed';
  } catch {
    return 'failed';
  }
}
