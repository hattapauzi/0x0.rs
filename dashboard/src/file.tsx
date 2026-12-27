// One file: everything the server tells about it. Mounted anew for each file, so late answers have nowhere to go.
import { useEffect, useRef, type ReactNode } from 'react';
import { api } from './api';
import { offset, size } from './format';
import { Name } from './lists';
import { Load, useLoad } from './load';
import { auditName, listReason, malwareLine, visible, when } from './names';
import { Preview } from './preview';
import { useSession } from './session';
import type { AuditList, FileDetail, Link, Nsfw, Purge, Restriction } from './types';
import './file.css';

/** A code of the server such as `policy_violation`, as words. */
const words = (code: string) => visible(code).replaceAll('_', ' ');
const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

export function FilePage({ subject, back }: { subject: string; back(): void }) {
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
    if (matchMedia('(max-width: 760px)').matches) heading.current?.focus({ preventScroll: true });
  }, [file.data === undefined]);

  const data = file.data;
  const reload = () => {
    void file.reload();
    void history.reload();
    void purge.reload();
  };

  const moreLinks = () =>
    file.more(async (signal) => {
      const next = await api.get<FileDetail>(`/files/${subject}?after=${data!.next_after}`, signal);
      return { ...data!, links: [...data!.links, ...next.links], next_after: next.next_after };
    });

  const older = () =>
    history.more(async (signal) => {
      const next = await api.get<AuditList>(`/files/${subject}/audit?before=${history.data!.next_before}`, signal);
      return { events: [...history.data!.events, ...next.events], next_before: next.next_before };
    });

  return (
    <>
      <button className="btn back" onClick={back}>
        Back to the list
      </button>
      <button className="btn" disabled={file.busy} onClick={reload}>
        Reload file
      </button>
      <Load of={file}>
        {data && (
          <>
            <h1 ref={heading} tabIndex={-1}>
              <Name name={data.name} />
            </h1>
            <p className="soft">
              {[
                data.kind === null ? 'Unknown type' : visible(data.kind),
                data.size === null ? null : size(data.size),
                data.stored_since === null ? null : `stored since ${when(data.stored_since)}`,
                data.stored ? null : 'no stored copy',
              ]
                .filter(Boolean)
                .join(', ')}
            </p>
            <Preview subject={subject} />
            {data.nsfw && <Score nsfw={data.nsfw} />}
            <Reasons file={data} />
            <Section title="Malware and hold">
              <dl>
                <dt>Malware scan</dt>
                <dd>{malwareLine(data)}</dd>
                <dt>Hold</dt>
                <dd>{data.hold_until === null ? 'None' : `Held until ${when(data.hold_until)}`}</dd>
              </dl>
            </Section>
            <Restrictions list={data.restrictions} links={data.links} />
            <Section title="Links">
              {data.links.length === 0 && <p>No links.</p>}
              <ul className="entries">
                {data.links.map((link) => (
                  <LinkEntry key={link.subject} link={link} />
                ))}
              </ul>
              {data.next_after !== null && (
                <button className="btn" disabled={file.busy} onClick={() => void moreLinks()}>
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
          {/* Task 6: the retry of a pending purge goes here. */}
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
            <button className="btn" disabled={history.busy} onClick={() => void older()}>
              Show older history
            </button>
          )}
        </Load>
      </Section>
      {/* Task 6: the action bar goes here, at the bottom edge. */}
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
              <span>{sentence(words(entry.kind))}</span>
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

function LinkEntry({ link }: { link: Link }) {
  const creator = link.attribution;
  return (
    <li>
      <bdi>/{visible(link.id + link.extension)}</bdi>
      <Name name={link.canonical_name} />
      <span>
        {sentence(words(link.state))}
        {link.restricted && ', restricted'}
        {link.expires_at === null ? ', no expiry' : `, expires ${when(link.expires_at)}`}
      </span>
      {creator && (
        <span className="soft">
          Uploaded {when(creator.created_at)} from <bdi>{visible(creator.client_ip)}</bdi>, shown until{' '}
          {when(creator.disclosure_until)}
        </span>
      )}
    </li>
  );
}
