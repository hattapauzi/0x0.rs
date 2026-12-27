import { useEffect, useState, type ReactNode } from 'react';
import { Accounts } from './accounts';
import { ApiError, api } from './api';
import { Audit } from './audit';
import { follow, path, useRoute, type Route } from './route';
import { useSession } from './session';
import { StatusPage } from './status';
import { Tokens } from './tokens';
import type { Status } from './types';

const titles = {
  review: 'Review',
  files: 'Files',
  status: 'Status',
  networks: 'Networks',
  audit: 'Audit',
  accounts: 'Accounts',
  tokens: 'Tokens',
} as const;

const pages: Partial<Record<keyof typeof titles, () => ReactNode>> = {
  review: Review,
  status: StatusPage,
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
        {/* The field finds a file once there is a file page to open. */}
        <form className="find" role="search" onSubmit={(event) => event.preventDefault()}>
          <input aria-label="Link to a file" placeholder="Paste a file link" autoComplete="off" />
        </form>
      </header>
      <main className="page">{Page ? <Page /> : <h1>{titles[page]}</h1>}</main>
    </>
  );
}

// The counts of the three lists; the lists themselves are not built yet.
function Review() {
  const [counts, setCounts] = useState<Status['lists']>();
  const [problem, setProblem] = useState<string>();

  useEffect(() => {
    const leaving = new AbortController();
    api.get<Status>('/status', leaving.signal).then(
      (status) => setCounts(status.lists),
      (error: ApiError) => leaving.signal.aborted || setProblem(error.message),
    );
    return () => leaving.abort();
  }, []);

  return (
    <>
      <h1>Review</h1>
      {problem && <p role="alert">{problem}</p>}
      {counts && (
        <dl>
          <dt>Flagged</dt>
          <dd>{counts.flagged ?? 'unknown'}</dd>
          <dt>Not checked</dt>
          <dd>{counts.unchecked ?? 'unknown'}</dd>
          <dt>Blocked</dt>
          <dd>{counts.blocked ?? 'unknown'}</dd>
        </dl>
      )}
    </>
  );
}
