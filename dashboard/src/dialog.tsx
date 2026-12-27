// A modal panel, open for as long as it is mounted. Render it in place, never in a portal: the
// session check hides the page around it.
import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import './dialog.css';
import { hold } from './route';

interface Props {
  title: string;
  /** A change is running: it cannot be closed. */
  busy?: boolean;
  /** Asked before closing. */
  question?: string;
  onClose(): void;
  children: ReactNode;
}

export function Dialog({ title, busy = false, question, onClose, children }: Props) {
  const box = useRef<HTMLDialogElement>(null);
  // Read while rendering: an `autoFocus` inside takes the focus before any effect runs.
  const [opener] = useState(() => document.activeElement as HTMLElement | null);
  const [asking, setAsking] = useState(false);
  const heading = useId();

  useLayoutEffect(() => {
    const dialog = box.current!;
    if (!dialog.open) dialog.showModal();
    // Never on a button that confirms: an Enter still held from opening the panel would press it.
    (dialog.querySelector<HTMLElement>('input, select, textarea') ?? dialog.querySelector('h2')!).focus();
    return () => {
      dialog.close();
      // After the commit: the opener may be removed by the very render that removes this panel.
      queueMicrotask(() => {
        // Something else has taken the focus, as the sign-in form does when the session ends.
        if (document.activeElement !== document.body) return;
        if (opener?.isConnected) return opener.focus();
        const title = document.querySelector<HTMLElement>('main h1');
        if (title) {
          title.tabIndex = -1;
          title.focus();
        }
      });
    };
  }, []);

  useEffect(() => {
    if (!busy) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    addEventListener('beforeunload', warn);
    return () => removeEventListener('beforeunload', warn);
  }, [busy]);

  // The back button would take the page, and this panel with it, away: stay, and ask where one is asked.
  useEffect(() => {
    if (busy || question) return hold(() => busy || setAsking(true));
  }, [busy, question]);

  function close() {
    if (busy) return;
    if (question && !asking) setAsking(true);
    else if (question) setAsking(false);
    else onClose();
  }

  return (
    <dialog
      ref={box}
      className="panel"
      aria-labelledby={heading}
      onKeyDown={(event) => {
        // A key that is held repeats: that must not send what has only just appeared.
        if (event.key === 'Enter' && event.repeat) event.preventDefault();
        if (event.key !== 'Escape') return;
        event.preventDefault();
        close();
      }}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      // A browser may close it all the same, after Escape twice: then it opens again.
      onClose={() => box.current?.isConnected && !box.current.open && box.current.showModal()}
    >
      <h2 id={heading} tabIndex={-1}>
        {title}
      </h2>
      {/* Kept mounted while asking, so that what was typed or shown stays. */}
      <div hidden={asking}>
        {children}
        <p className="end">
          <button type="button" className="btn" disabled={busy} onClick={close}>
            Close
          </button>
        </p>
      </div>
      {asking && (
        <div role="alert">
          <p>{question}</p>
          <p className="end">
            <button type="button" className="btn" autoFocus onClick={() => setAsking(false)}>
              Keep open
            </button>
            <button type="button" className="btn main" onClick={onClose}>
              Close it
            </button>
          </p>
        </div>
      )}
    </dialog>
  );
}
