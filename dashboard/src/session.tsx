// Who is signed in. Ending a session unmounts everything below; hiding keeps it mounted.
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { ApiError, api, checkSession, closeSession, endSession, expire, openSession, readMe, watch } from './api';
import { SignIn } from './signin';

export interface Me {
  account_id: string;
  name: string;
  role: 'admin' | 'moderator';
  csrf_token: string;
  expires_at: string;
  version: string;
}

interface Session {
  me: Me;
  signOut(): void;
  /** A change was running when the session ended: it is mentioned after signing in again. */
  lost(change: string): void;
}

const Context = createContext<Session | null>(null);
export const useSession = () => useContext(Context)!;

// Of the first /me answer of this page load: a later one that differs means the server was upgraded.
let firstVersion: string | undefined;

export function SessionProvider({ children }: { children: ReactNode }) {
  // undefined while the server is still being asked.
  const [me, setMe] = useState<Me | null>();
  const [problem, setProblem] = useState<string>();
  const [ended, setEnded] = useState(false);
  const [older, setOlder] = useState(false);
  const [cover, setCover] = useState<'checking' | 'unreachable' | null>(null);
  const [leaving, setLeaving] = useState<{ token: string; failed: boolean } | null>(null);
  const [unfinished, setUnfinished] = useState<{ account: string; change: string } | null>(null);
  const newest = useRef(0);
  const focused = useRef<Element | null>(null);

  function drop() {
    history.replaceState(null, '', '/');
    newest.current++;
    setCover(null);
    setMe(null);
  }

  async function start() {
    setProblem(undefined);
    try {
      const found = await readMe<Me>();
      openSession(found.csrf_token);
      setMe(found);
    } catch (error) {
      const { kind, message } = error as ApiError;
      if (kind === 'signed-out') setMe(null);
      else setProblem(message);
    }
  }

  useEffect(() => {
    watch({
      ended: () => {
        drop();
        setEnded(true);
      },
      me: (body) => {
        const { version } = body as Me;
        firstVersion ??= version;
        if (version !== firstVersion) setOlder(true);
      },
    });
    void start();
  }, []);

  // Hidden at once, so that no frame shows what may belong to nobody.
  function hide() {
    newest.current++;
    if (document.activeElement !== document.body && !document.activeElement?.closest('.cover')) {
      focused.current = document.activeElement;
    }
    flushSync(() => setCover('checking'));
  }

  async function check() {
    hide();
    const mine = newest.current;
    const found = await checkSession();
    // Only the newest check may show the page again.
    if (mine !== newest.current || found === 'ended') return;
    flushSync(() => setCover(found === 'same' ? null : 'unreachable'));
    if (found !== 'same') return;
    (focused.current as HTMLElement | null)?.focus();
    focused.current = null;
  }

  useEffect(() => {
    if (!me) return;
    const timer = setTimeout(expire, Date.parse(me.expires_at) - Date.now());
    const visibility = () => (document.visibilityState === 'hidden' ? hide() : void check());
    const shown = (event: PageTransitionEvent) => {
      if (event.persisted) void check();
    };
    document.addEventListener('visibilitychange', visibility);
    addEventListener('pagehide', hide);
    addEventListener('pageshow', shown);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', visibility);
      removeEventListener('pagehide', hide);
      removeEventListener('pageshow', shown);
    };
  }, [me]);

  async function signIn(name: string, password: string) {
    const { csrf_token } = await api.ask<{ csrf_token: string }>('POST', '/sessions', { name, password });
    openSession(csrf_token);
    try {
      const found = await api.get<Me>('/me');
      setEnded(false);
      setLeaving(null);
      setMe(found);
    } catch (error) {
      // The cookie is set already: without this a reload would be signed in.
      const token = closeSession();
      if (token !== null) void leave(token);
      throw error;
    }
  }

  async function leave(token: string) {
    setLeaving({ token, failed: false });
    const done = await endSession(token);
    setLeaving((now) => (now?.token !== token ? now : done ? null : { token, failed: true }));
  }

  function signOut() {
    const token = closeSession();
    drop();
    setEnded(false);
    if (token !== null) void leave(token);
  }

  const lost = (change: string) => me && setUnfinished({ account: me.account_id, change });

  let body: ReactNode;
  if (me === undefined) {
    body = (
      <main className="page">
        {problem ? (
          <>
            <p role="alert">{problem}</p>
            <button className="btn" onClick={() => void start()}>
              Try again
            </button>
          </>
        ) : (
          <p role="status">Loading…</p>
        )}
      </main>
    );
  } else if (me === null) {
    body = (
      <SignIn
        signIn={signIn}
        ended={ended}
        signingOut={leaving !== null && !leaving.failed}
        retrySignOut={leaving?.failed ? () => void leave(leaving.token) : undefined}
      />
    );
  } else {
    body = (
      <Context.Provider key={me.csrf_token} value={{ me, signOut, lost }}>
        <div hidden={cover !== null}>
          {unfinished?.account === me.account_id && (
            <p className="notice" role="alert">
              Your session ended while this change was running: {unfinished.change}. Check whether it was made.
              <button className="btn" onClick={() => setUnfinished(null)}>
                Dismiss
              </button>
            </p>
          )}
          {children}
        </div>
      </Context.Provider>
    );
  }

  return (
    <>
      {older && (
        <p className="notice" role="status">
          This page is older than the server.
          <button className="btn" onClick={() => location.reload()}>
            Reload
          </button>
        </p>
      )}
      {body}
      {cover && <Cover unreachable={cover === 'unreachable'} retry={() => void check()} />}
    </>
  );
}

// A modal dialog of its own: another open dialog in the hidden page would make anything else inert.
function Cover({ unreachable, retry }: { unreachable: boolean; retry(): void }) {
  const box = useRef<HTMLDialogElement>(null);
  useEffect(() => box.current!.showModal(), []);
  return (
    <dialog
      ref={box}
      className="cover"
      aria-label="Session check"
      onCancel={(event) => event.preventDefault()}
      onClose={() => box.current?.showModal()}
    >
      {unreachable ? (
        <>
          <p role="alert">The server cannot be reached, so your session cannot be checked.</p>
          <button className="btn" onClick={retry}>
            Try again
          </button>
        </>
      ) : (
        <p role="status">Checking your session…</p>
      )}
    </dialog>
  );
}
