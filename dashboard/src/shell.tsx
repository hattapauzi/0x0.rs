import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Accounts } from './accounts';
import { ApiError, api } from './api';
import { Audit } from './audit';
import { parseLink } from './link';
import { Browse } from './lists';
import { follow, go, path, useRoute, type Route } from './route';
import { useSession } from './session';
import { Networks } from './networks';
import { StatusPage } from './status';
import { Tokens } from './tokens';
import type { Alias } from './types';

const titles = {
  review: 'Review',
  files: 'Files',
  status: 'Status',
  networks: 'Networks',
  audit: 'Audit',
  accounts: 'Accounts',
  tokens: 'Tokens',
} as const;

const pages: Record<keyof typeof titles, (props: { route: Route; search: string }) => ReactNode> = {
  review: Review,
  files: Review,
  status: StatusPage,
  networks: Networks,
  audit: Audit,
  accounts: Accounts,
  tokens: Tokens,
};

export function Shell() {
  const { me, signOut } = useSession();
  const route = useRoute();
  const [more, setMore] = useState(false);
  const [search, setSearch] = useState('');
  const admin = me.role === 'admin';
  const page = !admin && (route.page === 'accounts' || route.page === 'tokens') ? 'review' : route.page;

  // A search belongs to the Files page.
  useEffect(() => {
    if (page !== 'files') setSearch('');
  }, [page]);

  const link = (name: keyof typeof titles) => {
    const to: Route = name === 'review' ? { page: name, list: 'flagged' } : { page: name };
    return (
      <a href={path(to)} onClick={(event) => {
          if (!follow(event, to)) return;
          setMore(false);
          setSearch('');
        }} aria-current={page === name ? 'page' : undefined}>
        {titles[name]}
      </a>
    );
  };

  const Page = pages[page];

  return (
    <>
      <header className="bar">
        <b>0x0 staff</b>
        <nav aria-label="Pages">
          {link('review')}
          {link('files')}
          {link('status')}
          <button className="more" aria-expanded={more} onClick={() => setMore(!more)}>
            More
          </button>
          <div className={more ? 'rest open' : 'rest'}>
            {link('networks')}
            {link('audit')}
            {admin && link('accounts')}
            {admin && link('tokens')}
            <span className="account">
              {me.name}, version {me.version}
            </span>
            <button className="btn" onClick={signOut}>
              Sign out
            </button>
          </div>
        </nav>
        <Find text={search} setText={setSearch} />
      </header>
      <main className="page"><Page route={route} search={isLink(search) ? '' : search.trim()} /></main>
    </>
  );
}

// An account page asked for by a moderator falls back to Review's first list.
function Review({ route, search }: { route: Route; search: string }) {
  const kind = route.page === 'files' ? 'newest' : route.page === 'review' ? route.list : 'flagged';
  const subject = route.page === 'files' || route.page === 'review' ? route.subject : undefined;
  return <Browse key={kind} kind={kind} subject={subject} search={kind === 'newest' ? search : ''} />;
}

const isLink = (text: string) => text.includes('://') || parseLink(text) !== null;

// A part of a name lists the files as it is typed. A pasted public link, `<id><ext>` or
// `<type>/<code>`, leads to its file.
function Find({ text, setText }: { text: string; setText(text: string): void }) {
  const [problem, setProblem] = useState<string>();
  const running = useRef<AbortController>(null);
  const address = location.pathname;

  // Going elsewhere drops the search, so that a late answer cannot lead away again.
  useEffect(() => () => running.current?.abort(), [address]);

  async function find(event: FormEvent) {
    event.preventDefault();
    running.current?.abort();
    setProblem(undefined);
    if (!isLink(text)) return;
    const name = parseLink(text);
    if (name === null) return setProblem('This is not a link to a file.');
    const mine = (running.current = new AbortController());
    try {
      const found = await api.get<Alias>(`/files?link=${name}`, mine.signal);
      // Not away from an open panel: what became of its action would go unsaid.
      if (mine.signal.aborted || document.querySelector('dialog.panel[open]')) return;
      setText('');
      go({ page: 'files', subject: found.content_subject });
    } catch (error) {
      if (!mine.signal.aborted) setProblem((error as ApiError).message);
    }
  }

  function type(typed: string) {
    setProblem(undefined);
    if (typed.trim() && !isLink(typed) && location.pathname !== '/files') go({ page: 'files' });
    setText(typed);
  }

  return (
    <form className="find" role="search" onSubmit={find}>
      <input
        type="search"
        aria-label="Name of a file or link to it"
        placeholder="Search names, or paste a link"
        autoComplete="off"
        maxLength={2000}
        value={text}
        onChange={(event) => type(event.target.value)}
      />
      {parseLink(text) !== null && !problem && <p role="status">Press Enter to open this link.</p>}
      {problem && <p role="alert">{problem}</p>}
    </form>
  );
}
