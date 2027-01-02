// Review and Files: the list beside the open file. Narrow windows show one of the two.
import { useEffect, useLayoutEffect, useRef, useState, type MouseEvent } from 'react';
import { ActionPanel } from './action-panel';
import { doneLine, leaves, nextRow, type Action, type ListKind, type Target } from './actions';
import { api } from './api';
import { FilePage } from './file';
import { size } from './format';
import { Load, useLoad } from './load';
import { listReason, nameParts, typeLine, visible, zoned } from './names';
import { follow, go, path, plain, type List, type Route } from './route';
import type { ApplyResult, FileList, FileSummary, FoundFiles, Status } from './types';
import './lists.css';

const SELECTABLE = 100;
const tabs: [List, string][] = [
  ['flagged', 'Flagged'],
  ['unchecked', 'Not checked'],
  ['blocked', 'Blocked'],
];

/** With `search`, what it finds instead of the list. It is in no address: those are kept in logs. */
export function useList(kind: ListKind, search = '') {
  const query = `/files?${kind}=true`;
  const load = useLoad<FileList & { more?: boolean }>(async (signal) => {
    if (!search) return api.get<FileList>(query, signal);
    const found = await api.ask<FoundFiles>('POST', '/files/search', { text: search }, signal);
    return { ...found, next_after: null };
  }, kind);
  const asked = useRef(search);
  const { reload } = load;
  // Not a new key: the files found before stay until the next ones are there.
  useEffect(() => {
    if (asked.current === search) return;
    const timer = setTimeout(() => {
      asked.current = search;
      void reload();
    }, 150);
    return () => clearTimeout(timer);
  }, [search, reload]);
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
    others: load.data?.more ?? false,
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

export const narrow = () => matchMedia('(max-width: 760px)').matches;

export function Name({ name }: { name: string | null }) {
  const [start, ending] = nameParts(name ?? 'No name');
  return (
    <span className="name">
      <bdi>{start}</bdi>
      <bdi>{ending}</bdi>
    </span>
  );
}

/** Keyed by `kind`: another list starts afresh, another file of this list does not. */
export function Browse({ kind, subject, search }: { kind: ListKind; subject?: string; search?: string }) {
  const list = useList(kind, search);
  // Counts come from /status by themselves: the list never waits for them.
  const status = useLoad<Status | null>(
    async (signal) => (kind === 'newest' ? null : api.get<Status>('/status', signal)),
    kind,
  );
  const reload = () => {
    void list.reload();
    void status.reload();
  };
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
    setDone(undefined);
    place.current = { y: scrollY, subject: file };
    go(to(file), { fromList: subject === undefined });
  }

  // Back through the history where that leads to the list, so that the back button does not reopen the file.
  const back = () => (history.state?.fromList ? history.back() : go(home));

  const full = list.selected.size >= SELECTABLE;
  const [acting, setActing] = useState<string[]>();
  // What the last action did, to which open file if to that one, and which row comes after those that left.
  const [done, setDone] = useState<{ said: string; file?: string; next?: string; left: boolean }>();
  // Raised to read the open file anew after an action on the selection.
  const [version, setVersion] = useState(0);
  const fresh = !list.load.busy && list.load.problem === undefined;

  function acted(action: Action, target: Target, result?: ApplyResult) {
    list.clear();
    void status.reload();
    if (!result) {
      setDone(undefined);
      void list.reload();
      return;
    }
    const files = 'files' in target ? target.files : 'network' in target ? [] : [target.file];
    const gone = files.filter((one) => leaves(action, kind, result, one));
    const next = nextRow(list.rows.map((row) => row.subject), gone);
    const mine = subject !== undefined && files.includes(subject) ? subject : undefined;
    const said = doneLine(action, result, files.length > 1 || (files.length === 1 && !mine) ? files.length : undefined);
    setDone({ said, file: mine, next, left: mine !== undefined && gone.includes(mine) });
    // Rows that stay may say otherwise now, and an old list stays old without a reload.
    if (gone.length > 0 && gone.length === files.length && list.load.data && fresh) void list.remove(gone);
    else void list.reload();
  }

  function openNext(file: string) {
    setDone(undefined);
    place.current = { y: place.current?.y ?? 0, subject: file };
    go(to(file), { next: true });
  }

  const told = subject !== undefined && done?.file === subject ? done : undefined;
  // A reload may have shown that the next file has left the list meanwhile.
  const next = told?.left && list.rows.some((row) => row.subject === told.next) ? told.next : undefined;

  return (
    <div className={subject ? 'browse open' : 'browse'}>
      <section className="list-pane" aria-label="List">
        <h1>{kind === 'newest' ? 'Files' : 'Review'}</h1>
        {kind !== 'newest' && <Tabs kind={kind} status={status.data} problem={status.problem} />}
        <button className="btn" disabled={list.load.busy} onClick={reload}>
          Reload
        </button>
        {done && done.file === undefined && <p role="status">{done.said}</p>}
        {search && (
          <p role="status">
            Names like “<bdi>{visible(search)}</bdi>”
            {list.others && `: the best ${list.rows.length} of more`}
          </p>
        )}
        <Load of={list.load}>
          {list.rows.length === 0 && (
            <p>{list.hasMore ? 'Nothing on this page. There are more pages.' : 'Nothing on this list.'}</p>
          )}
          <ul className="files" ref={rows}>
            {list.rows.map((row) => (
              <Row
                key={row.subject}
                row={row}
                kind={kind}
                href={path(to(row.subject))}
                open={open}
                current={row.subject === subject}
                marked={row.subject === done?.next && row.subject !== subject}
                ticked={list.selected.has(row.subject)}
                blocked={full && !list.selected.has(row.subject)}
                toggle={list.toggle}
              />
            ))}
          </ul>
          {list.hasMore && (
            <button className="btn" disabled={!fresh} onClick={() => void list.more()}>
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
            <button
              className="btn main"
              aria-disabled={!fresh}
              onClick={() => fresh && setActing([...list.selected])}
            >
              Act on {list.selected.size}
            </button>
            <button className="btn" onClick={list.clear}>
              Clear
            </button>
          </div>
        )}
      </section>
      {subject ? (
        // Keyed, so that nothing of one file can show under another.
        <article className="file-pane" key={`${subject} ${version}`} aria-label="File">
          <FilePage
            subject={subject}
            back={back}
            said={told?.said}
            next={next === undefined ? undefined : () => openNext(next)}
            acted={acted}
          />
        </article>
      ) : (
        <p className="file-pane none">Choose a file.</p>
      )}
      {/* Outside the selection's bar, which goes while the panel may still have something to say. */}
      {acting && (
        <ActionPanel
          target={{ files: acting }}
          onClose={() => setActing(undefined)}
          onDone={(action, target, result) => {
            acted(action, target, result);
            if (subject && 'files' in target && target.files.includes(subject)) setVersion((now) => now + 1);
          }}
        />
      )}
    </div>
  );
}

function Tabs({ kind, status, problem }: { kind: List; status?: Status | null; problem?: string }) {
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
              onClick={(event) => follow(event, to)}
            >
              {title} {status?.lists[list] ?? ''}
            </a>
          );
        })}
      </nav>
      {/* The server counts at most once a minute: the list below can be newer. */}
      {status && <p className="soft">Counted {zoned(status.counted_at)}</p>}
      {problem && <p role="alert">No counts. {problem}</p>}
    </>
  );
}

function Row(props: {
  row: FileSummary;
  kind: ListKind;
  href: string;
  open(event: MouseEvent, subject: string): void;
  current: boolean;
  marked: boolean;
  ticked: boolean;
  blocked: boolean;
  toggle(subject: string): void;
}) {
  const { row, kind } = props;
  const facts = [
    row.really === null ? typeLine(row) : null,
    row.size === null ? null : size(row.size),
    row.link_count === 1 ? '1 link' : `${row.link_count} links`,
  ];
  return (
    <li className={props.marked ? 'marked' : undefined}>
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
        {props.marked && <b>Next</b>}
        <span>{listReason(kind, row)}</span>
        {row.really !== null && <b className="warn">{typeLine(row)}</b>}
        <span className="soft">{facts.filter(Boolean).join(', ')}</span>
      </a>
    </li>
  );
}
