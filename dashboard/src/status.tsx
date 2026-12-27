// Server status. It reloads by itself while it is open and can be seen.
import { useEffect } from 'react';
import { api } from './api';
import { Load, useLoad } from './load';
import { visible, when } from './names';
import { interval, report, type Row } from './status-report';
import './status.css';
import type { Status } from './types';

export function StatusPage() {
  const status = useLoad((signal) => api.get<Status>('/status', signal));
  const seconds = interval(status.data);

  // Counted from the last answer, good or not.
  useEffect(() => {
    if (status.busy) return;
    const due = Date.now() + seconds * 1000;
    const timer = setTimeout(() => document.visibilityState !== 'hidden' && void status.reload(), seconds * 1000);
    const shown = () => document.visibilityState === 'visible' && Date.now() >= due && void status.reload();
    document.addEventListener('visibilitychange', shown);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', shown);
    };
  }, [status.busy]);

  return (
    <div className="status">
      <h1>Status</h1>
      <Load of={status}>{status.data && <Report status={status.data} seconds={seconds} />}</Load>
    </div>
  );
}

function Report({ status, seconds }: { status: Status; seconds: number }) {
  const { problems, fine } = report(status);
  const list = (rows: Row[], className: string) => (
    <ul className={`checks ${className}`}>
      {rows.map((row, at) => (
        <li key={at}>
          <b>{row.word}</b>
          <b>{row.name}</b>
          <span>{row.text}</span>
        </li>
      ))}
    </ul>
  );
  const { flagged, unchecked, blocked } = status.lists;
  return (
    <>
      <p>
        {problems.length === 0 ? 'No problems.' : problems.length === 1 ? '1 problem.' : `${problems.length} problems.`} Counted{' '}
        {when(status.counted_at)}, server version {visible(status.version)}. Reloads every {seconds} s while this page is open.
      </p>
      {problems.length > 0 && list(problems, 'bad')}
      {list(fine, 'fine')}
      <p>
        To review: {flagged ?? 'unknown'} flagged, {unchecked ?? 'unknown'} not checked, {blocked ?? 'unknown'} blocked.
      </p>
      <h2>Settings</h2>
      <p>
        Change them in .env. Those only the worker or Compose knows, such as MAINTENANCE_EXPIRED_LINK_DAYS and memory limits,
        are not shown.
      </p>
      <dl>
        {status.settings.map(({ name, value }) => (
          <div key={name}>
            <dt>{visible(name)}</dt>
            <dd>{visible(value)}</dd>
          </div>
        ))}
      </dl>
    </>
  );
}
