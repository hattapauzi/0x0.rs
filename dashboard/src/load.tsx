// Reading something for a page: only the newest request counts, and a failure keeps what is shown.
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { ApiError } from './api';
import './load.css';

type Get<T> = (signal: AbortSignal) => Promise<T>;

export interface Loaded<T> {
  data?: T;
  /** Why the last request failed; `data`, if any, is what was there before. */
  problem?: string;
  busy: boolean;
  /** Set when it was a further page that failed: asks for that one again. */
  again?: () => Promise<void>;
  reload(): Promise<void>;
  /** A further page: `get` answers with the data as it is with that page added. */
  more(get: Get<T>): Promise<void>;
}

/** `key` names what is read: another key starts with nothing, so A's answer never shows under B. */
export function useLoad<T>(get: Get<T>, key: string = ''): Loaded<T> {
  const [state, setState] = useState<{ key: string; data?: T; problem?: string; further?: Get<T>; busy: boolean }>({ key, busy: true });
  const running = useRef<AbortController>(null);
  const latest = useRef(get);
  latest.current = get;

  const run = useCallback(
    async (from: Get<T>, further?: Get<T>) => {
      running.current?.abort();
      const mine = (running.current = new AbortController());
      setState((now) => (now.key === key ? { ...now, busy: true } : { key, busy: true }));
      try {
        const data = await from(mine.signal);
        if (!mine.signal.aborted) setState({ key, data, busy: false });
      } catch (error) {
        if (!mine.signal.aborted) setState((now) => ({ ...now, problem: (error as ApiError).message, further, busy: false }));
      }
    },
    [key],
  );
  const reload = useCallback(() => run((signal) => latest.current(signal)), [run]);

  useEffect(() => {
    void reload();
    return () => running.current?.abort();
  }, [reload]);

  const more = useCallback((from: Get<T>) => run(from, from), [run]);

  const shown = state.key === key ? state : { busy: true, data: undefined, problem: undefined, further: undefined };
  const { data, problem, further, busy } = shown;
  return { data, problem, busy, reload, more, again: further && (() => more(further)) };
}

/** What stands above the content: loading, or that the last request failed and how to try again. */
export function Load({ of, children }: { of: Loaded<unknown>; children?: ReactNode }) {
  const { data, problem, busy, reload, again } = of;
  return (
    <>
      {problem !== undefined && (
        <div className="failed" role="alert">
          <p>
            {data !== undefined && <strong>{again ? 'Could not load more. ' : 'Old: the last reload failed. '}</strong>}
            {problem}
          </p>
          <button className="btn" disabled={busy} onClick={() => void (again ?? reload)()}>
            Try again
          </button>
        </div>
      )}
      {data === undefined && problem === undefined && <p role="status">Loading…</p>}
      {data !== undefined && children}
    </>
  );
}
