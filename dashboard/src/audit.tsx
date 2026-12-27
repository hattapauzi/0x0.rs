// The audit log, newest first.
import { words } from './actions';
import { api } from './api';
import fileActions from './file-actions.json';
import { Load, useLoad } from './load';
import { auditName, visible, when } from './names';
import { follow, path, type Route } from './route';
import './rows.css';
import type { AuditEvent, AuditList } from './types';

export function Audit() {
  const log = useLoad((signal) => api.get<AuditList>('/audit', signal));
  const data = log.data;

  const more = () =>
    log.more(async (signal) => {
      const next = await api.get<AuditList>(`/audit?before=${data!.next_before}`, signal);
      return { events: [...data!.events, ...next.events], next_before: next.next_before };
    });

  return (
    <>
      <h1>Audit</h1>
      <p>
        <button className="btn" disabled={log.busy} onClick={() => void log.reload()}>
          Reload
        </button>
      </p>
      <Load of={log}>
        {data?.events.length === 0 && <p>No entries.</p>}
        <ul className="rows">
          {data?.events.map((event) => (
            <Entry key={event.seq} event={event} />
          ))}
        </ul>
        {data?.next_before != null && (
          <button className="btn" disabled={log.busy} onClick={() => void more()}>
            Load more
          </button>
        )}
      </Load>
    </>
  );
}

function Entry({ event }: { event: AuditEvent }) {
  // Only an action whose subject is always a file: `attribution_read` also names networks.
  const file: Route | null = fileActions.includes(event.action) ? { page: 'files', subject: event.subject_id } : null;
  return (
    <li>
      <span>
        <b>{auditName(event.action)}</b> by {visible(event.actor_name ?? event.actor_kind)}
        <br />
        <span className="soft">
          {when(event.occurred_at)}, {words(event.reason)}, {visible(event.subject_id)}
        </span>
      </span>
      {file && (
        <a className="btn" href={path(file)} aria-label={`Open file ${visible(event.subject_id)}`} onClick={(e) => follow(e, file)}>
          Open file
        </a>
      )}
    </li>
  );
}
