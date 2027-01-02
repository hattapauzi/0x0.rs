// One file: everything the server tells about it. Mounted anew for each file, so late answers have nowhere to go.
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { ActionPanel, RetryPurge } from './action-panel';
import { words, type Action, type Target } from './actions';
import { api } from './api';
import { offset, size } from './format';
import { Name, narrow } from './lists';
import { Load, useLoad, type Loaded } from './load';
import { auditName, listReason, malwareLine, typeLine, visible, when, zoned } from './names';
import { Preview } from './preview';
import { AddNetwork } from './networks';
import { useSession } from './session';
import type { ApplyResult, AuditList, FileDetail, Link, Nsfw, Purge, Restriction } from './types';
import './file.css';

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

/** Read, and not old: a failed further page takes nothing from that. */
const settled = (of: Loaded<unknown>) => !of.busy && of.problem === undefined;

interface Props {
  subject: string;
  back(): void;
  /** What the last action did. */
  said?: string;
  /** Set when it took this file off the list. */
  next?(): void;
  acted(action: Action, target: Target, result?: ApplyResult): void;
}

export function FilePage({ subject, back, said, next, acted }: Props) {
  const { me } = useSession();
  const file = useLoad<FileDetail>((signal) => api.get<FileDetail>(`/files/${subject}`, signal));
  const history = useLoad<AuditList>((signal) => api.get<AuditList>(`/files/${subject}/audit`, signal));
  // Kept once seen: a reload of the history drops the older pages that showed it.
  const purged = useRef(false);
  purged.current ||= history.data?.events.some((event) => event.action === 'content_purge') ?? false;
  const askPurge = purged.current && me.role === 'admin';
  const purge = useLoad<Purge | null>(
    async (signal) => (askPurge ? api.get<Purge>(`/purges/${subject}`, signal) : null),
    String(askPurge),
  );
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    // `window`: `history` here is the file's. "Next file" brings the focus with it.
    if (narrow() || window.history.state?.next) heading.current?.focus({ preventScroll: true });
  }, [file.data === undefined]);
  const backButton = useRef<HTMLButtonElement>(null);
  // Without the file there is no heading, and on a narrow window the row that had the focus is hidden.
  useEffect(() => {
    if (narrow() && file.problem !== undefined && file.data === undefined) backButton.current?.focus();
  }, [file.problem]);

  const data = file.data;
  const reload = () => Promise.all([file.reload(), history.reload(), purge.reload()]);
  // Actions are offered only on what has just been read: after an unknown result, not before that.
  const fresh = [file, history, purge].every(settled);
  const [acting, setActing] = useState<'act' | 'retry'>();
  const [blocking, setBlocking] = useState<string>();
  const [blocked, setBlocked] = useState<string>();

  const moreLinks = () =>
    file.more(async (signal) => {
      const next = await api.get<FileDetail>(`/files/${subject}?after=${data!.next_after}`, signal);
      // Blocks of a link come with that link's page; those of the whole file come with every page.
      const known = new Set(data!.restrictions.map((entry) => entry.id));
      const restrictions = [...data!.restrictions, ...next.restrictions.filter((entry) => !known.has(entry.id))];
      return { ...data!, restrictions, links: [...data!.links, ...next.links], next_after: next.next_after };
    });

  const older = () =>
    history.more(async (signal) => {
      const next = await api.get<AuditList>(`/files/${subject}/audit?before=${history.data!.next_before}`, signal);
      return { events: [...history.data!.events, ...next.events], next_before: next.next_before };
    });

  return (
    <>
      <button ref={backButton} className="btn back" onClick={back}>
        Back to the list
      </button>
      <button className="btn" disabled={file.busy} onClick={() => void reload()}>
        Reload file
      </button>
      <Load of={file}>
        {data && (
          <>
            <h1 ref={heading} tabIndex={-1}>
              <Name name={data.name} />
            </h1>
            {data.really !== null && <p className="warn">{typeLine(data)}</p>}
            <p className="soft">
              {[
                data.really === null ? typeLine(data) : null,
                data.size === null ? null : size(data.size),
                data.stored_since === null ? null : `stored since ${when(data.stored_since)}`,
                data.stored ? null : 'no stored copy',
              ]
                .filter(Boolean)
                .join(', ')}
            </p>
            {/* A preview shown earlier closes once its file is malware or no longer stored, as after a purge. */}
            <Preview key={data.stored && !data.malware ? 'stored' : 'gone'} subject={subject} />
            {data.nsfw && <Score nsfw={data.nsfw} />}
            <Reasons file={data} />
            <Section title="Malware and hold">
              <dl>
                <dt>Malware scan</dt>
                <dd>{malwareLine(data)}</dd>
                <dt>Hold</dt>
                <dd>{data.hold_until === null ? 'None' : `Held until ${zoned(data.hold_until)}`}</dd>
              </dl>
            </Section>
            <Restrictions list={data.restrictions} links={data.links} />
            <Section title="Links">
              {data.links.length === 0 && <p>No links.</p>}
              {blocked && <p role="status">Network {visible(blocked)} is blocked.</p>}
              <ul className="entries">
                {data.links.map((link) => (
                  <LinkEntry key={link.subject} link={link} block={setBlocking} />
                ))}
              </ul>
              {data.next_after !== null && (
                <button className="btn" disabled={!settled(file)} onClick={() => void moreLinks()}>
                  Show more links
                </button>
              )}
            </Section>
          </>
        )}
      </Load>
      {askPurge && (
        <Section title="Purge">
          <Load of={purge}>
            {purge.data && (
              <p>
                {purge.data.status === 'complete' ? 'Complete' : 'Pending'}, started {when(purge.data.initiated_at)}
                {purge.data.completed_at !== null && `, completed ${when(purge.data.completed_at)}`}
              </p>
            )}
          </Load>
          {purge.data?.status === 'pending' && (
            <button className="btn" aria-disabled={!fresh} onClick={() => fresh && setActing('retry')}>
              Retry purge
            </button>
          )}
        </Section>
      )}
      <Section title="History">
        <Load of={history}>
          {history.data?.events.length === 0 && <p>No history.</p>}
          <ul className="entries">
            {history.data?.events.map((event) => (
              <li key={event.seq}>
                <span className="soft">{when(event.occurred_at)}</span>
                <span>{sentence(auditName(event.action))}</span>
                <bdi>{visible(event.actor_name ?? event.actor_kind)}</bdi>
                <span>{words(event.reason)}</span>
              </li>
            ))}
          </ul>
          {history.data && history.data.next_before !== null && (
            <button className="btn" disabled={!settled(history)} onClick={() => void older()}>
              Show older history
            </button>
          )}
        </Load>
      </Section>
      {data && (
        <div className="acts">
          {said && <p role="status">{said}</p>}
          {next && (
            <button className="btn" onClick={next}>
              Next file
            </button>
          )}
          <button className="btn main" aria-disabled={!fresh} onClick={() => fresh && setActing('act')}>
            Act on this file
          </button>
        </div>
      )}
      {acting === 'act' && data && (
        <ActionPanel
          target={{ files: [subject] }}
          picks={{
            links: data.links,
            restrictions: data.restrictions,
            purged: purged.current,
            more: data.next_after !== null,
          }}
          onClose={() => setActing(undefined)}
          onDone={(action, target, result) => {
            void reload();
            acted(action, target, result);
          }}
        />
      )}
      {blocking !== undefined && (
        // Nothing on this page says which networks are blocked, so nothing is read again.
        <AddNetwork
          address={blocking}
          reload={async () => {}}
          onAdded={(network) => setBlocked(network.network)}
          onClose={() => setBlocking(undefined)}
        />
      )}
      {acting === 'retry' && <RetryPurge subject={subject} onClose={() => setActing(undefined)} onDone={reload} />}
    </>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h2>{title}</h2>
      {children}
    </section>
  );
}

function Score({ nsfw }: { nsfw: Nsfw }) {
  const times = nsfw.over_threshold_when_scored_ms;
  return (
    <Section title={nsfw.score === null ? 'No NSFW score' : `NSFW score ${nsfw.score.toFixed(2)}`}>
      {nsfw.score !== null && <meter
        min={0}
        max={1}
        value={nsfw.score}
        // Past the threshold the bar turns from the good colour to the bad one.
        optimum={0}
        low={nsfw.threshold ?? 1}
        high={nsfw.threshold ?? 1}
        aria-label="NSFW score"
      />}
      {nsfw.threshold !== null && <p>Flagged from {nsfw.threshold.toFixed(2)}</p>}
      {/* A single picture has one time, zero, which says nothing. */}
      {times && times.some((ms) => ms > 0) && <p>Over the threshold when scored at {times.map(offset).join(', ')}</p>}
      {nsfw.allowed_at !== null && <p>Allowed by staff {when(nsfw.allowed_at)}</p>}
      {nsfw.failure !== null && (
        <p>
          Last check failed: {words(nsfw.failure)}
          {nsfw.retry_at !== null && `, next try ${when(nsfw.retry_at)}`}
        </p>
      )}
    </Section>
  );
}

function Reasons({ file }: { file: FileDetail }) {
  if (!file.block && !file.unchecked.length) return null;
  return (
    <Section title="Why it is listed">
      {file.block && <p>{listReason('blocked', file)}</p>}
      {file.unchecked.length > 0 && <p>{listReason('unchecked', file)}</p>}
    </Section>
  );
}

function Restrictions({ list, links }: { list: Restriction[]; links: Link[] }) {
  return (
    <Section title="Restrictions">
      {list.length === 0 && <p>None.</p>}
      <ul className="entries">
        {list.map((entry) => {
          const link = links.find((one) => one.subject === entry.link_subject);
          return (
            <li key={entry.id}>
              <span>{words(entry.kind)}</span>
              <span>
                {entry.scope === 'digest' ? 'whole file' : 'one link'}
                {link && (
                  <>
                    {' '}
                    <bdi>/{visible(link.id + link.extension)}</bdi>
                  </>
                )}
              </span>
              <span>{entry.source === 'manual' ? 'by staff' : 'automatic'}</span>
              <span>{words(entry.reason)}</span>
              <span className="soft">{when(entry.created_at)}</span>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

/** The server sends an address only while it may be shown; a page left open goes on past that. */
const disclosed = (until: string) => Date.now() < Date.parse(until);

function LinkEntry({ link, block }: { link: Link; block(address: string): void }) {
  const creator = link.attribution;
  return (
    <li>
      {link.short && <bdi>/{visible(link.short)}</bdi>}
      <bdi>/{visible(link.id + link.extension)}</bdi>
      <Name name={link.canonical_name} />
      <span>
        {words(link.state)}
        {link.restricted && ', restricted'}
        {link.expires_at === null ? ', no expiry' : `, expires ${when(link.expires_at)}`}
      </span>
      {creator && (
        <span className="soft">
          Uploaded {when(creator.created_at)} from <bdi>{visible(creator.client_ip)}</bdi>, shown until{' '}
          {when(creator.disclosure_until)}
        </span>
      )}
      {creator && disclosed(creator.disclosure_until) && (
        <button
          className="btn"
          onClick={() => disclosed(creator.disclosure_until) && block(creator.client_ip)}
        >
          Block this address
        </button>
      )}
    </li>
  );
}
