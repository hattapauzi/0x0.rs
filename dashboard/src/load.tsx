// Reading something for a page: only the newest request counts, and a failure keeps what is shown.
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { ApiError } from './api';
import './load.css';

type Get<T> = (signal: AbortSignal) => Promise<T>;

export interface Loaded<T> {
  data?: T;
  /** Why the last reload failed: `data`, if any, is old until a reload succeeds. */
  problem?: string;
  /** A further page that failed. */
  further?: { problem: string; again(): Promise<void> };
  busy: boolean;
  reload(): Promise<void>;
  /** A further page: `get` answers with the data as it is with that page added. */
  more(get: Get<T>): Promise<void>;
}

interface State<T> {
  key: string;
  data?: T;
  problem?: string;
  further?: { problem: string; get?: Get<T> };
  busy: boolean;
}

/** `key` names what is read: another key starts with nothing, so A's answer never shows under B. */
export function useLoad<T>(get: Get<T>, key: string = ''): Loaded<T> {
  const [state, setState] = useState<State<T>>({ key, busy: true });
  const running = useRef<AbortController>(null);
  const latest = useRef(get);
  latest.current = get;

  const run = useCallback(
    async (from: Get<T>, further: boolean) => {
      running.current?.abort();
      const mine = (running.current = new AbortController());
      setState((now) => (now.key === key ? { ...now, busy: true } : { key, busy: true }));
      try {
        const data = await from(mine.signal);
        if (mine.signal.aborted) return;
        // A further page leaves the mark "Old": what was there before it has not been read again.
        setState((now) => (further ? { ...now, data, further: undefined, busy: false } : { key, data, busy: false }));
      } catch (error) {
        if (mine.signal.aborted) return;
        const { kind, message } = error as ApiError;
        setState((now) =>
          further
            ? // Where the page was to go on from has gone: only a reload finds a new place.
              { ...now, further: { problem: message, get: kind === 'gone' ? undefined : from }, busy: false }
            : { ...now, problem: message, further: undefined, busy: false },
        );
      }
    },
    [key],
  );
  const reload = useCallback(() => run((signal) => latest.current(signal), false), [run]);
  const more = useCallback((from: Get<T>) => run(from, true), [run]);

  useEffect(() => {
    void reload();
    return () => running.current?.abort();
  }, [reload]);

  const shown: State<T> = state.key === key ? state : { key, busy: true };
  const { data, problem, busy } = shown;
  const failed = shown.further;
  const further = failed && { problem: failed.problem, again: () => (failed.get ? more(failed.get) : reload()) };
  return { data, problem, further, busy, reload, more };
}

/** What stands above the content: loading, or that a request failed and how to try again. */
export function Load({ of, children }: { of: Loaded<unknown>; children?: ReactNode }) {
  const { data, problem, further, busy, reload } = of;
  const failed = (title: string, reason: string, again: () => Promise<void>) => (
    <div className="failed" role="alert">
      <p>
        <strong>{title}</strong>
        {reason}
      </p>
      <button className="btn" disabled={busy} onClick={() => void again()}>
        Try again
      </button>
    </div>
  );
  return (
    <>
      {problem !== undefined && failed(data === undefined ? '' : 'Old: the last reload failed. ', problem, reload)}
      {further && failed('Could not load more. ', further.problem, further.again)}
      {data === undefined && problem === undefined && <p role="status">Loading…</p>}
      {data !== undefined && children}
    </>
  );
}
