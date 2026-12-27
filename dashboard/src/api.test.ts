import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { api, checkSession, closeSession, endSession, expire, isLive, openSession, readMe, watch } from './api';

type Call = { url: string; init: RequestInit; answer: (status: number, body?: unknown, headers?: Record<string, string>) => void; fail: () => void };

let calls: Call[];
let ended: number;

beforeEach(() => {
  calls = [];
  ended = 0;
  watch({ ended: () => ended++ });
  vi.stubGlobal(
    'fetch',
    (url: string, init: RequestInit) =>
      new Promise<Response>((resolve, reject) => {
        init.signal!.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
        calls.push({
          url,
          init,
          answer: (status, body = {}, headers = {}) =>
            resolve(new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers })),
          fail: () => reject(new TypeError('network')),
        });
      }),
  );
});

afterEach(() => {
  closeSession();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const token = (call: Call) => new Headers(call.init.headers).get('x-csrf-token');
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

describe('requests', () => {
  test('carry the session token, and a mutation without a body still says it is JSON', async () => {
    openSession('a');
    void api.get('/status').catch(() => {});
    void api.change('DELETE', '/tokens/1').catch(() => {});
    expect(calls.map(token)).toEqual(['a', 'a']);
    expect(calls[0].url).toBe('/api/v1/status');
    expect(new Headers(calls[1].init.headers).get('content-type')).toBe('application/json');
    expect(calls[1].init.body).toBeUndefined();
    expect(calls[1].init.mode).toBeUndefined();
  });

  test.each([
    [401, 'signed-out', 'signed-out'],
    [403, 'forbidden', 'forbidden'],
    [404, 'gone', 'gone'],
    [409, 'conflict', 'conflict'],
    [422, 'invalid', 'invalid'],
    [429, 'busy', 'busy'],
    [500, 'offline', 'unknown'],
    [502, 'offline', 'unknown'],
    [503, 'busy', 'unknown'],
  ])('%i is %s for a read and %s for a change', async (status, read, change) => {
    openSession('a');
    const got = api.get('/x').catch((error) => error.kind);
    const changed = api.change('POST', '/x', {}).catch((error) => error.kind);
    calls[0].answer(status, { error: 'why' });
    calls[1].answer(status, { error: 'why' });
    if (status === 403) {
      await tick();
      calls[2].answer(200, { csrf_token: 'a' });
    }
    expect([await got, await changed]).toEqual([read, change]);
  });

  test("a refusal carries the server's reason and wait; a missing preview its own reason", async () => {
    openSession('a');
    const busy = api.ask('POST', '/actions/preview', {}).catch((error) => error);
    calls[0].answer(503, { error: 'service unavailable' }, { 'retry-after': '5' });
    expect(await busy).toMatchObject({ kind: 'busy', reason: 'service unavailable', retryAfter: 5 });
    const none = api.ask('POST', '/files/x/preview', {}).catch((error) => error);
    calls[1].answer(409, { error: 'no preview', reason: 'malware' });
    expect(await none).toMatchObject({ kind: 'conflict', reason: 'malware' });
  });

  test('a network error and an unreadable success', async () => {
    openSession('a');
    const results = [
      api.get('/x'),
      api.change('POST', '/x'),
      api.get('/x'),
      api.change('POST', '/x'),
    ].map((request) => request.catch((error) => error.kind));
    calls[0].fail();
    calls[1].fail();
    calls[2].answer(200, '<html>');
    calls[3].answer(200, '<html>');
    expect(await Promise.all(results)).toEqual(['offline', 'unknown', 'offline', 'unknown']);
  });

  test.each([
    [() => api.get('/x'), 120, 'offline'],
    [() => api.change('POST', '/x'), 120, 'unknown'],
    [() => api.change('POST', '/x', {}, 360), 360, 'unknown'],
    [() => api.ask('POST', '/files/x/preview', {}), 640, 'offline'],
    [() => readMe(), 15, 'offline'],
  ])('give up after their time limit (%#)', async (request, seconds, kind) => {
    vi.useFakeTimers();
    openSession('a');
    let result: string | undefined;
    void request().catch((error) => (result = error.kind));
    await vi.advanceTimersByTimeAsync(seconds * 1000 - 1);
    expect(result).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(result).toBe(kind);
  });
});

describe('the session', () => {
  test('a 401 ends it; a wrong password without one does not', async () => {
    const login = api.ask('POST', '/sessions', {}).catch((error) => error.kind);
    calls[0].answer(401);
    expect(await login).toBe('signed-out');
    expect(ended).toBe(0);
    openSession('a');
    const read = api.get('/x').catch((error) => error.kind);
    calls[1].answer(401);
    expect(await read).toBe('signed-out');
    expect(ended).toBe(1);
  });

  test('once it has ended nothing more is sent, but a sign-in still is', async () => {
    openSession('a');
    expire();
    const results = [api.get('/files/x'), api.change('POST', '/x'), api.ask('POST', '/actions/preview', {})].map(
      (request) => request.catch((error) => error.kind),
    );
    expect(await Promise.all(results)).toEqual(['signed-out', 'signed-out', 'signed-out']);
    expect(calls).toHaveLength(0);
    void api.ask('POST', '/sessions', {}).catch(() => {});
    expect(calls).toHaveLength(1);
  });

  test('is live until it ends, and only under its own token', () => {
    openSession('a');
    expect(isLive('a')).toBe(true);
    expect(isLive('b')).toBe(false);
    closeSession();
    expect(isLive('a')).toBe(false);
  });

  test('ending it aborts running requests: a read is signed out, a change unknown', async () => {
    openSession('a');
    const read = api.get('/x').catch((error) => error.kind);
    const change = api.change('POST', '/x').catch((error) => error.kind);
    closeSession();
    expect([await read, await change]).toEqual(['signed-out', 'unknown']);
  });

  test('a late answer of an earlier session is dropped and cannot end the next one', async () => {
    openSession('a');
    // Ignores the abort, as an answer already on its way does.
    const late: ((response: Response) => void)[] = [];
    vi.stubGlobal('fetch', () => new Promise<Response>((resolve) => late.push(resolve)));
    const stale = api.get('/x').catch((error) => error.kind);
    const fine = api.get('/y').catch((error) => error.kind);
    closeSession();
    openSession('b');
    late[0](new Response('{}', { status: 401 }));
    late[1](new Response('{"secret":1}', { status: 200 }));
    expect([await stale, await fine]).toEqual(['signed-out', 'signed-out']);
    expect(ended).toBe(0);
  });

  test.each([
    [200, { csrf_token: 'a' }, 'same', 0],
    [200, { csrf_token: 'b' }, 'ended', 1],
    [401, {}, 'ended', 1],
    [503, {}, 'unreachable', 0],
    [403, {}, 'unreachable', 0],
  ])('checking it: /me answers %i', async (status, body, result, times) => {
    openSession('a');
    const check = checkSession();
    expect(token(calls[0])).toBeNull();
    calls[0].answer(status, body);
    expect(await check).toBe(result);
    expect(ended).toBe(times);
    expect(calls).toHaveLength(1);
  });

  test('after a 403 /me is read once, and another token ends the session', async () => {
    openSession('a');
    const first = api.change('POST', '/x').catch((error) => error.kind);
    const second = api.get('/y').catch((error) => error.kind);
    calls[0].answer(403);
    calls[1].answer(403);
    await tick();
    expect(calls).toHaveLength(3);
    calls[2].answer(200, { csrf_token: 'b' });
    expect([await first, await second]).toEqual(['forbidden', 'forbidden']);
    expect(ended).toBe(1);
  });

  test('signing out is sent with the old token; 401 counts as done, 403 cannot be retried', async () => {
    const limit = vi.spyOn(AbortSignal, 'timeout');
    openSession('a');
    const old = closeSession()!;
    const results = [endSession(old), endSession(old), endSession(old), endSession(old)];
    expect(token(calls[0])).toBe('a');
    expect(calls[0].init.method).toBe('DELETE');
    expect(limit).toHaveBeenCalledWith(5_000);
    calls[0].answer(200);
    calls[1].answer(401);
    calls[2].answer(403);
    calls[3].fail();
    expect(await Promise.all(results)).toEqual(['done', 'done', 'replaced', 'failed']);
    limit.mockRestore();
  });
});
