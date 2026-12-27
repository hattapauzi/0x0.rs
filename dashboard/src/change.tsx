// A change to an account or a token: sent once, and what became of it.
import { useRef, useState } from 'react';
import { ApiError } from './api';
import { useSession } from './session';

export function useChange(reload: () => Promise<void>) {
  const { lost } = useSession();
  const sending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string>();
  const [unknown, setUnknown] = useState(false);

  /** `what` names the change if its session ends meanwhile, never an account or a secret. */
  async function send<T>(what: string, call: () => Promise<T>): Promise<{ answer: T } | undefined> {
    if (sending.current) return;
    sending.current = true;
    setBusy(true);
    setRefused(undefined);
    try {
      return { answer: await call() };
    } catch (error) {
      const { kind, message } = error as ApiError;
      if (kind === 'unknown') setUnknown(true);
      else setRefused(message);
      // How things stand now; awaited, since a 401 of it ends the session, and `lost` notes that.
      if (kind === 'unknown' || kind === 'gone' || kind === 'conflict') await reload();
      if (kind === 'unknown' || kind === 'signed-out') lost(what);
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }

  return { send, busy, refused, unknown };
}

/** What became of a change that was not made, or may not have been. */
export function Outcome({ of, what, check }: { of: ReturnType<typeof useChange>; what: string; check: string }) {
  if (of.unknown) {
    return (
      <div role="alert">
        <p>Unknown result: {what}. Nothing is sent again by itself.</p>
        <p>{check}</p>
      </div>
    );
  }
  return of.refused === undefined ? null : <p role="alert">{of.refused}</p>;
}
