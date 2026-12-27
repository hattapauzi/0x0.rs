// A change to an account, a token or a network, or a purge retry: sent once, and what became of it.
import { useEffect, useRef, useState } from 'react';
import { ApiError } from './api';
import { useSession } from './session';

/**
 * Holds the name of a change whose result is unknown: it is mentioned after signing in again if the
 * session ends before the panel that says so is closed. In a live session nothing happens.
 */
export function useUnseen() {
  const { lost } = useSession();
  const unseen = useRef<string>(undefined);
  useEffect(() => () => void (unseen.current && lost(unseen.current)), []);
  return unseen;
}

export function useChange(reload: () => Promise<void>) {
  const { lost } = useSession();
  const unseen = useUnseen();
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
      if (kind === 'unknown') {
        setUnknown(true);
        unseen.current = what;
        // Nothing more is sent from here, so the panel need not wait for the reload to be closed.
        setBusy(false);
      } else setRefused(message);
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
