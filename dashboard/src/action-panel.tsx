// The server's two steps: choose and ask what it would do, then confirm. Sent once, never again by itself.
import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  LABELS,
  PURGE_PENDING,
  afterApply,
  applyBody,
  describe,
  holdFor,
  impactLines,
  offered,
  parseHold,
  phrase,
  previewBody,
  reasonsFor,
  restorable,
  seconds,
  words,
  type Action,
  type Hold,
  type PreviewBody,
  type Target,
} from './actions';
import { ApiError, api } from './api';
import { useChange, useUnseen } from './change';
import { Dialog } from './dialog';
import { visible, when } from './names';
import { useSession } from './session';
import type { Alias, ApplyResult, Impact, Link, Purge, Restriction } from './types';
import './action-panel.css';

/** At most as many as one action takes. */
const MOST = 100;

/** On a file's page: what "Remove link" and "Restore" can be picked from. */
export interface Picks {
  links: Link[];
  restrictions: Restriction[];
  purged: boolean;
  /** The file has further links that the page has not loaded. */
  more: boolean;
}

interface Props {
  target: Target;
  picks?: Picks;
  onClose(): void;
  /** What was acted on is to be read again. `result` only if the server said that it was done. */
  onDone(action: Action, target: Target, result?: ApplyResult): void;
}

interface Asked {
  action: Action;
  target: Target;
  body: PreviewBody;
}

// A confirm button answers only once it has been seen: the second click of a double click,
// or an impatient one, must not press what has just appeared under the pointer.
function useArmed(key: string | undefined): boolean {
  const [armed, setArmed] = useState<string>();
  useEffect(() => {
    if (key === undefined) return;
    const timer = setTimeout(() => setArmed(key), 600);
    return () => clearTimeout(timer);
  }, [key]);
  return key !== undefined && armed === key;
}

export function ActionPanel(props: Props) {
  const { me, lost } = useSession();
  // Copied when the panel opens: what is behind it may change meanwhile.
  const [{ target, picks }] = useState(() => ({ target: props.target, picks: props.picks }));
  const latest = useRef(props);
  latest.current = props;

  // In the terminal interface's order.
  const offers: Action[] = [
    ...offered(me.role, target),
    ...(picks?.links.length ? (['remove_link'] as const) : []),
    ...(picks?.restrictions.some((r) => restorable(me.role, r, picks.purged)) ? (['restore'] as const) : []),
  ];
  const [action, setAction] = useState<Action | ''>(offers.length === 1 ? offers[0]! : '');
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [reason, setReason] = useState('');
  const [hold, setHold] = useState('');
  const [step, setStep] = useState<'choose' | 'asking' | 'confirm' | 'running' | 'unknown'>('choose');
  const [shown, setShown] = useState<Asked & { impact: Impact }>();
  const [typed, setTyped] = useState('');
  const [problem, setProblem] = useState<string>();
  const asking = useRef<AbortController>(null);
  const sent = useRef(false);
  const unseen = useUnseen();
  const heading = useRef<HTMLHeadingElement>(null);
  const armed = useArmed(shown?.impact.confirmation);

  useEffect(() => () => asking.current?.abort(), []);
  useEffect(() => heading.current?.focus(), [shown]);

  async function ask(asked: Asked) {
    asking.current?.abort();
    const mine = (asking.current = new AbortController());
    setShown(undefined);
    setTyped('');
    setStep('asking');
    try {
      const impact = await api.ask<Impact>('POST', '/actions/preview', asked.body, mine.signal);
      if (mine.signal.aborted) return;
      setShown({ ...asked, impact });
      setStep('confirm');
    } catch (error) {
      if (mine.signal.aborted) return;
      const { kind, message } = error as ApiError;
      setProblem((before) => (before ? `${before} ${message}` : message));
      setStep('choose');
      // What the page behind shows is not how things stand. Not on a list for a conflict:
      // that would drop the whole selection.
      if (kind === 'gone' || (kind === 'conflict' && picks)) latest.current.onDone(asked.action, asked.target);
    }
  }

  function choose(event: FormEvent) {
    event.preventDefault();
    setProblem(undefined);
    if (!action) return setProblem('Choose an action.');
    let chosen = target;
    if (picks && 'files' in target) {
      const file = target.files[0]!;
      if (action === 'remove_link') {
        chosen = { links: picks.links.map((l) => l.subject).filter((id) => picked.has(id)), file };
      }
      if (action === 'restore') {
        chosen = { restrictions: picks.restrictions.filter((r) => picked.has(r.id)), file, purged: picks.purged };
      }
    }
    if (!reason) return setProblem('Choose a reason.');
    let held: Hold | undefined;
    if (holdFor(action) && hold.trim()) {
      const parsed = parseHold(hold);
      if ('error' in parsed) return setProblem(`${parsed.error}.`);
      held = parsed;
    } else if (holdFor(action) === 'required') {
      return setProblem('Enter how long to hold the file.');
    }
    const body = previewBody(action, chosen, reason, held);
    if (!body) return setProblem('Tick at least one.');
    void ask({ action, target: chosen, body });
  }

  const required = shown && phrase(shown.impact);
  // A phone keyboard adds a space.
  const ready = armed && step === 'confirm' && (!required || typed.trim() === required);

  async function apply(event: FormEvent) {
    event.preventDefault();
    if (!shown || !ready || sent.current) return;
    sent.current = true;
    setStep('running');
    setProblem(undefined);
    const { action, target, body, impact } = shown;
    let result: ApplyResult;
    // Only the request is inside: nothing that fails after a success may read as "not applied".
    try {
      result = await api.change<ApplyResult>('POST', '/actions/apply', applyBody(body, impact), seconds(action));
    } catch (error) {
      const { kind, message, reason } = error as ApiError;
      // Mentioned after signing in, if the session is over. In a live one this does nothing.
      lost(describe(action, target));
      const next = afterApply(action, kind, reason);
      if (next === 'unknown') {
        unseen.current = describe(action, target);
        setStep('unknown');
        latest.current.onDone(action, target);
        return;
      }
      sent.current = false;
      if (next === 'again') {
        // Not applied. The same request is asked about again, to be confirmed anew.
        setProblem(`Not applied. ${message}`);
        latest.current.onDone(action, target);
        void ask({ action, target, body });
        return;
      }
      setProblem(`Not applied. ${message}`);
      setShown(undefined);
      setStep('choose');
      if (kind === 'gone') latest.current.onDone(action, target);
      return;
    }
    latest.current.onDone(action, target, result);
    latest.current.onClose();
  }

  function close() {
    unseen.current = undefined;
    latest.current.onClose();
  }

  const files = 'files' in target ? target.files.length : 0;
  const title =
    'network' in target
      ? 'Act on the links of a network'
      : picks
        ? 'Act on this file'
        : `Act on ${files} ${files === 1 ? 'file' : 'files'}`;
  const alert = problem && <p role="alert">{problem}</p>;

  return (
    <Dialog title={title} busy={step === 'running'} onClose={close}>
      {step === 'choose' && (
        <form onSubmit={choose}>
          <label>
            Action
            <select
              value={action}
              onChange={(event) => {
                setAction(event.target.value as Action | '');
                setReason('');
                setHold('');
                setPicked(new Set());
                setProblem(undefined);
              }}
            >
              <option value="">Choose an action</option>
              {offers.map((one) => (
                <option key={one} value={one}>
                  {LABELS[one]}
                </option>
              ))}
            </select>
          </label>
          {picks?.more && (
            <p className="soft">
              Remove link and Restore cover only the links shown on the page: load more there first.
            </p>
          )}
          {picks && (action === 'remove_link' || action === 'restore') && (
            <fieldset>
              <legend>{action === 'restore' ? 'Blocks to lift' : 'Links to remove'}</legend>
              {action === 'remove_link'
                ? picks.links.map((link) => (
                    <Pick key={link.subject} id={link.subject} picked={picked} pick={setPicked}>
                      <bdi>/{visible(link.id + link.extension)}</bdi> <bdi>{visible(link.canonical_name)}</bdi>
                    </Pick>
                  ))
                : picks.restrictions.map((entry) => (
                    <Pick
                      key={entry.id}
                      id={entry.id}
                      picked={picked}
                      pick={setPicked}
                      disabled={!restorable(me.role, entry, picks.purged)}
                    >
                      <Block of={entry} links={picks.links} />
                      {!restorable(me.role, entry, picks.purged) && ' (cannot be restored by you)'}
                    </Pick>
                  ))}
            </fieldset>
          )}
          {action && (
            <label>
              Reason
              <select value={reason} onChange={(event) => setReason(event.target.value)}>
                <option value="">Choose a reason</option>
                {reasonsFor(action).map((code) => (
                  <option key={code} value={code}>
                    {words(code)}
                  </option>
                ))}
              </select>
            </label>
          )}
          {action && holdFor(action) && (
            <label>
              {holdFor(action) === 'optional' ? 'Hold for (optional)' : 'Hold for'}
              <input
                value={hold}
                autoCapitalize="none"
                autoComplete="off"
                spellCheck={false}
                placeholder="24h, 7d or 2027-01-01T00:00:00Z"
                onChange={(event) => setHold(event.target.value)}
              />
            </label>
          )}
          {alert}
          <p className="end">
            <button className="btn main">Continue</button>
          </p>
        </form>
      )}
      {step === 'asking' && <p role="status">Asking what this would do…</p>}
      {shown && (step === 'confirm' || step === 'running') && (
        <form onSubmit={apply}>
          {alert}
          <h3 ref={heading} tabIndex={-1}>
            {LABELS[shown.action]}: check, then confirm
          </h3>
          <p>Reason: {words(shown.body.reason)}</p>
          {'network' in shown.target && (
            <p>
              Network: <bdi>{shown.target.label ?? shown.target.network}</bdi>
            </p>
          )}
          {'restrictions' in shown.target && (
            <ul>
              {shown.target.restrictions.map((entry) => (
                <li key={entry.id}>
                  <Block of={entry} links={picks?.links} />
                </li>
              ))}
            </ul>
          )}
          <ImpactText target={shown.target} impact={shown.impact} action={shown.action} />
          {required && (
            <label>
              Type <b>{required}</b> to confirm
              <input
                value={typed}
                autoCapitalize="none"
                autoComplete="off"
                autoCorrect="off"
                spellCheck={false}
                disabled={step === 'running'}
                onChange={(event) => setTyped(event.target.value)}
              />
            </label>
          )}
          <p className="end">
            <button
              type="button"
              className="btn"
              disabled={step === 'running'}
              onClick={() => {
                setShown(undefined);
                setProblem(undefined);
                setStep('choose');
              }}
            >
              Back
            </button>
            <button className="btn main" disabled={!ready}>
              {LABELS[shown.action]}
            </button>
          </p>
          {step === 'running' && <p role="status">Applying…</p>}
        </form>
      )}
      {step === 'unknown' && shown && (
        <div role="alert">
          <p>
            Unknown result. {describe(shown.action, shown.target)}. It may or may not have been done.
          </p>
          <p>Nothing is sent again by itself. Check how things stand now, read again behind this panel.</p>
          {(shown.impact.affected.aliases.length > 1 || 'network' in shown.target) && (
            <>
              <p>Links to check:</p>
              <Links of={shown.impact.affected.aliases} count={shown.impact.affected.alias_count} />
            </>
          )}
        </div>
      )}
    </Dialog>
  );
}

function Pick(props: {
  id: string;
  picked: ReadonlySet<string>;
  pick(picked: ReadonlySet<string>): void;
  disabled?: boolean;
  children: React.ReactNode;
}) {
  const ticked = props.picked.has(props.id);
  return (
    <label className="pick">
      <input
        type="checkbox"
        checked={ticked}
        disabled={props.disabled || (!ticked && props.picked.size >= MOST)}
        onChange={() => {
          const next = new Set(props.picked);
          if (!next.delete(props.id)) next.add(props.id);
          props.pick(next);
        }}
      />
      <span>{props.children}</span>
    </label>
  );
}

// Which link, or two blocks of one kind could not be told apart.
function Block({ of, links }: { of: Restriction; links?: Link[] }) {
  const link = links?.find((one) => one.subject === of.link_subject);
  return (
    <>
      {words(of.kind)}, {of.scope === 'digest' ? 'whole file' : 'one link'}
      {link && (
        <>
          {' '}
          <bdi>/{visible(link.id + link.extension)}</bdi>
        </>
      )}
      ,{' '}
      {of.source === 'manual' ? 'by staff' : 'automatic'}, {words(of.reason)}, {when(of.created_at)}
    </>
  );
}

// `count` may be more than the links given.
function Links({ of, count }: { of: Alias[]; count: number }) {
  return (
    <ul>
      {of.map((link) => (
        <li key={link.subject}>
          <bdi>/{visible(link.id + link.extension)}</bdi> <bdi>{visible(link.canonical_name)}</bdi> ({standing(link)})
        </li>
      ))}
      {count > of.length && <li>and {count - of.length} more</li>}
    </ul>
  );
}

/** A link's state and expiry. An expired one can still be called active. */
function standing({ state, restricted, expires_at }: Alias): string {
  const expired = expires_at !== null && Date.parse(expires_at) <= Date.now();
  return [
    !(expired && state === 'active') && visible(state),
    restricted && 'restricted',
    expires_at !== null && `${expired ? 'expired' : 'expires'} ${when(expires_at)}`,
  ]
    .filter(Boolean)
    .join(', ');
}

export function ImpactText({ target, impact, action }: { target: Target; impact: Impact; action?: Action }) {
  const { aliases, alias_count } = impact.affected;
  return (
    <>
      <ul>
        {impactLines(target, impact, action).map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      {aliases.length > 0 && (
        <>
          <p>Links affected:</p>
          <Links of={aliases.slice(0, 5)} count={alias_count} />
        </>
      )}
      <p className="soft">This confirmation expires {when(impact.expires_at)}.</p>
    </>
  );
}

/** Deleting again what a pending purge still has in storage. */
export function RetryPurge(props: { subject: string; onClose(): void; onDone(): Promise<unknown> }) {
  const { lost } = useSession();
  const what = `Purge retry: file ${props.subject}`;
  const latest = useRef(props);
  latest.current = props;
  const reload = async () => void (await latest.current.onDone());
  const change = useChange(reload);
  const [result, setResult] = useState<Purge>();
  const armed = useArmed('retry');
  const unseen = useUnseen();
  if (change.unknown) unseen.current = what;

  async function retry() {
    const answered = await change.send(what, () =>
      api.change<Purge>('POST', `/purges/${props.subject}/retry`, {}).catch((error: ApiError) => {
        // The server checks the session again after deleting, and a 409 can follow a deletion too.
        if (error.kind === 'conflict') throw new ApiError('unknown', error.reason);
        if (error.kind === 'forbidden') {
          lost(what);
          void reload();
        }
        throw error;
      }),
    );
    if (answered) {
      setResult(answered.answer);
      void reload();
    }
  }

  const settled = result !== undefined || change.unknown || change.refused !== undefined;

  return (
    <Dialog
      title="Retry the purge"
      busy={change.busy}
      onClose={() => {
        unseen.current = undefined;
        props.onClose();
      }}
    >
      {!settled && (
        <>
          <p>Deletes what is still stored of this file. This cannot be undone.</p>
          <p className="end">
            <button className="btn main" disabled={!armed || change.busy} onClick={() => void retry()}>
              Retry purge
            </button>
          </p>
        </>
      )}
      {change.busy && <p role="status">Deleting…</p>}
      {result && (
        <p role="status">
          {result.status === 'complete' ? 'The purge is complete.' : PURGE_PENDING}
        </p>
      )}
      {change.unknown && (
        <div role="alert">
          <p>Unknown result. {what}. The stored file may or may not have been deleted.</p>
          <p>Nothing is sent again by itself. The purge state is read again behind this panel.</p>
        </div>
      )}
      {change.refused !== undefined && (
        <p role="alert">
          {change.refused} Part of the deletion may still have happened: see the purge state.
        </p>
      )}
    </Dialog>
  );
}
