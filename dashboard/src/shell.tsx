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

const pages: Partial<Record<keyof typeof titles, (props: { route: Route }) => ReactNode>> = {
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
  const admin = me.role === 'admin';
  const page = !admin && (route.page === 'accounts' || route.page === 'tokens') ? 'review' : route.page;

  const link = (name: keyof typeof titles) => {
    const to: Route = name === 'review' ? { page: name, list: 'flagged' } : { page: name };
    return (
      <a href={path(to)} onClick={(event) => follow(event, to) && setMore(false)} aria-current={page === name ? 'page' : undefined}>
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
        <Find />
      </header>
      <main className="page">{Page ? <Page route={route} /> : <h1>{titles[page]}</h1>}</main>
    </>
  );
}

// An account page asked for by a moderator falls back to Review's first list.
function Review({ route }: { route: Route }) {
  const kind = route.page === 'files' ? 'newest' : route.page === 'review' ? route.list : 'flagged';
  const subject = route.page === 'files' || route.page === 'review' ? route.subject : undefined;
  return <Browse key={kind} kind={kind} subject={subject} />;
}

// A pasted public link or `<id><ext>` leads to its file.
function Find() {
  const [text, setText] = useState('');
  const [problem, setProblem] = useState<string>();
  const running = useRef<AbortController>(null);
  const address = location.pathname;

  // Going elsewhere drops the search, so that a late answer cannot lead away again.
  useEffect(() => () => running.current?.abort(), [address]);

  async function find(event: FormEvent) {
    event.preventDefault();
    running.current?.abort();
    setProblem(undefined);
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

  return (
    <form className="find" role="search" onSubmit={find}>
      <input
        aria-label="Link to a file"
        placeholder="Paste a file link"
        autoComplete="off"
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
      {problem && <p role="alert">{problem}</p>}
    </form>
  );
}
