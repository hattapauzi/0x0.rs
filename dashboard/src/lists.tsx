// Review and Files: the list beside the open file. Narrow windows show one of the two.
import { useEffect, useLayoutEffect, useRef, useState, type MouseEvent } from 'react';
import { api } from './api';
import { FilePage } from './file';
import { size } from './format';
import { Load, useLoad } from './load';
import type { ListKind } from './actions';
import { listReason, nameParts, visible } from './names';
import { go, path, type List, type Route } from './route';
import type { FileList, FileSummary, Status } from './types';
import './lists.css';

const SELECTABLE = 100;
const tabs: [List, string][] = [
  ['flagged', 'Flagged'],
  ['unchecked', 'Not checked'],
  ['blocked', 'Blocked'],
];

export function useList(kind: ListKind) {
  const query = `/files?${kind}=true`;
  const load = useLoad<FileList>((signal) => api.get<FileList>(query, signal), kind);
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  const rows = load.data?.files ?? [];
  // Only what is on the list counts: a reload may have dropped a ticked row.
  const selected = new Set(rows.map((row) => row.subject).filter((subject) => ticked.has(subject)));
  const next = load.data?.next_after ?? null;

  return {
    load,
    rows,
    selected,
    hasMore: next !== null,
    reload: load.reload,
    more: () =>
      load.more(async (signal) => {
        const page = await api.get<FileList>(`${query}&after=${next}`, signal);
        const known = new Set(rows.map((row) => row.subject));
        const added = page.files.filter((row) => !known.has(row.subject));
        return { files: [...rows, ...added], next_after: page.next_after };
      }),
    remove(ids: string[]) {
      const left = rows.filter((row) => !ids.includes(row.subject));
      // The server finds the next page from a row that is still on the list.
      const cursor = next !== null && ids.includes(next) ? (left.at(-1)?.subject ?? null) : next;
      if (next !== null && cursor === null) return load.reload();
      return load.more(async () => ({ files: left, next_after: cursor }));
    },
    toggle(subject: string) {
      const changed = new Set(selected);
      if (!changed.delete(subject) && changed.size < SELECTABLE) changed.add(subject);
      setTicked(changed);
    },
    clear: () => setTicked(new Set()),
  };
}

const narrow = () => matchMedia('(max-width: 760px)').matches;

export function Name({ name }: { name: string | null }) {
  const [start, ending] = nameParts(name ?? 'No name');
  return (
    <span className="name">
      <bdi>{start}</bdi>
      <bdi>{ending}</bdi>
    </span>
  );
}

export function plain(event: MouseEvent) {
  return event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey;
}

/** Keyed by `kind`: another list starts afresh, another file of this list does not. */
export function Browse({ kind, subject }: { kind: ListKind; subject?: string }) {
  const list = useList(kind);
  const home: Route = kind === 'newest' ? { page: 'files' } : { page: 'review', list: kind };
  const to = (file: string): Route => ({ ...home, subject: file }) as Route;
  const place = useRef<{ y: number; subject: string }>(null);
  const rows = useRef<HTMLUListElement>(null);
  const shown = useRef(subject);

  useEffect(() => {
    history.scrollRestoration = 'manual';
  }, []);

  // A narrow window shows the file instead of the list: start at its top, and come back to the same place.
  useLayoutEffect(() => {
    const before = shown.current;
    shown.current = subject;
    if (before === subject || !narrow()) return;
    // Braces matter: scrollTo answers with a promise in newer browsers, which React would call as a cleanup.
    if (subject) {
      scrollTo(0, 0);
      return;
    }
    if (!place.current) return;
    scrollTo(0, place.current.y);
    rows.current?.querySelector<HTMLElement>(`a[href$="${place.current.subject}"]`)?.focus({ preventScroll: true });
  }, [subject]);

  function open(event: MouseEvent, file: string) {
    if (!plain(event)) return;
    event.preventDefault();
    if (file === subject) return;
    place.current = { y: scrollY, subject: file };
    go(to(file), { fromList: subject === undefined });
  }

  // Back through the history where that leads to the list, so that the back button does not reopen the file.
  const back = () => (history.state?.fromList ? history.back() : go(home));

  const full = list.selected.size >= SELECTABLE;

  return (
    <div className={subject ? 'browse open' : 'browse'}>
      <section className="list-pane" aria-label="List">
        <h1>{kind === 'newest' ? 'Files' : 'Review'}</h1>
        {kind !== 'newest' && <Tabs kind={kind} />}
        <button className="btn" disabled={list.load.busy} onClick={() => void list.reload()}>
          Reload
        </button>
        <Load of={list.load}>
          {list.rows.length === 0 && (
            <p>{list.hasMore ? 'Nothing on this page. There are more pages.' : 'Nothing on this list.'}</p>
          )}
          <ul className="rows" ref={rows}>
            {list.rows.map((row) => (
              <Row
                key={row.subject}
                row={row}
                kind={kind}
                href={path(to(row.subject))}
                open={open}
                current={row.subject === subject}
                ticked={list.selected.has(row.subject)}
                blocked={full && !list.selected.has(row.subject)}
                toggle={list.toggle}
              />
            ))}
          </ul>
          {list.hasMore && (
            <button className="btn" disabled={list.load.busy} onClick={() => void list.more()}>
              Show more
            </button>
          )}
        </Load>
        {list.selected.size > 0 && (
          <div className="bulk">
            <span role="status">
              {list.selected.size} selected
              {full && ', the most one action can take'}
            </span>
            {/* Task 6: the action on the selection goes here. */}
            <button className="btn" onClick={list.clear}>
              Clear
            </button>
          </div>
        )}
      </section>
      {subject ? (
        // Keyed, so that nothing of one file can show under another.
        <article className="file-pane" key={subject} aria-label="File">
          <FilePage subject={subject} back={back} />
        </article>
      ) : (
        <p className="file-pane none">Choose a file.</p>
      )}
    </div>
  );
}

// Counts come from /status by themselves: the list never waits for them.
function Tabs({ kind }: { kind: List }) {
  const status = useLoad<Status>((signal) => api.get<Status>('/status', signal));
  const counts = status.data?.lists;
  return (
    <>
      <nav className="tabs" aria-label="Lists">
        {tabs.map(([list, title]) => {
          const to: Route = { page: 'review', list };
          return (
            <a
              key={list}
              href={path(to)}
              aria-current={kind === list ? 'page' : undefined}
              onClick={(event) => {
                if (!plain(event)) return;
                event.preventDefault();
                go(to);
              }}
            >
              {title} {counts?.[list] ?? ''}
            </a>
          );
        })}
      </nav>
      {status.problem && <p role="alert">No counts. {status.problem}</p>}
    </>
  );
}

function Row(props: {
  row: FileSummary;
  kind: ListKind;
  href: string;
  open(event: MouseEvent, subject: string): void;
  current: boolean;
  ticked: boolean;
  blocked: boolean;
  toggle(subject: string): void;
}) {
  const { row, kind } = props;
  const facts = [
    row.kind === null ? null : visible(row.kind),
    row.size === null ? null : size(row.size),
    row.link_count === 1 ? '1 link' : `${row.link_count} links`,
  ];
  return (
    <li>
      <label>
        <input
          type="checkbox"
          aria-label={`Select ${visible(row.name ?? 'No name')}`}
          checked={props.ticked}
          disabled={props.blocked}
          onChange={() => props.toggle(row.subject)}
        />
      </label>
      <a
        href={props.href}
        aria-current={props.current ? 'true' : undefined}
        onClick={(event) => props.open(event, row.subject)}
      >
        <Name name={row.name} />
        <span>{listReason(kind, row)}</span>
        <span className="soft">{facts.filter(Boolean).join(', ')}</span>
      </a>
    </li>
  );
}
