// Service tokens, for administrators: issue, list, revoke. A new secret is shown once and lives
// only in the state of the panel that shows it.
import { useRef, useState, type FormEvent } from 'react';
import { ApiError, api } from './api';
import { Outcome, useChange } from './change';
import { Dialog } from './dialog';
import { Load, useLoad } from './load';
import { visible, when } from './names';
import './rows.css';
import type { IssuedToken, Token, TokenList } from './types';

export function Tokens() {
  // Set once a token has been asked for: a browser that sends the request again makes two,
  // and the list, ordered by random ID, has to show both.
  const all = useRef(false);
  const list = useLoad(async (signal) => {
    let page = await api.get<TokenList>('/tokens', signal);
    while (all.current && page.next_after) {
      const next = await api.get<TokenList>(`/tokens?after=${page.next_after}`, signal);
      page = { tokens: [...page.tokens, ...next.tokens], next_after: next.next_after };
    }
    return page;
  });
  const [issued, setIssued] = useState<string>();
  const [issuing, setIssuing] = useState(false);
  const [revoking, setRevoking] = useState<Token>();
  const data = list.data;

  const more = () =>
    list.more(async (signal) => {
      const next = await api.get<TokenList>(`/tokens?after=${data!.next_after}`, signal);
      return { tokens: [...data!.tokens, ...next.tokens], next_after: next.next_after };
    });

  return (
    <>
      <h1>Tokens</h1>
      <p>
        <button className="btn" onClick={() => setIssuing(true)}>
          New token
        </button>
      </p>
      <Load of={list}>
        {data?.tokens.length === 0 && <p>No tokens.</p>}
        <ul className="rows">
          {data?.tokens.map((token) => (
            <li key={token.id}>
              <span>
                <b>{visible(token.name)}</b>{' '}
                <span className="soft">
                  {visible(token.scope)}, created {when(token.created_at)},{' '}
                  {token.revoked_at ? `revoked ${when(token.revoked_at)}` : 'active'}
                  {token.id === issued && ', just issued'}
                </span>
              </span>
              {!token.revoked_at && (
                <button className="btn" aria-label={`Revoke: ${visible(token.name)}`} onClick={() => setRevoking(token)}>
                  Revoke
                </button>
              )}
            </li>
          ))}
        </ul>
        {data?.next_after && (
          <button className="btn" disabled={list.busy} onClick={() => void more()}>
            Load more
          </button>
        )}
      </Load>
      {issuing && (
        <Issue
          reload={() => {
            all.current = true;
            return list.reload();
          }}
          onIssued={setIssued}
          onClose={() => setIssuing(false)}
        />
      )}
      {revoking && <Revoke token={revoking} reload={list.reload} onClose={() => setRevoking(undefined)} />}
    </>
  );
}

interface Props {
  reload(): Promise<void>;
  onClose(): void;
}

function Issue({ reload, onIssued, onClose }: Props & { onIssued(id: string): void }) {
  const change = useChange(reload);
  const [issued, setIssued] = useState<{ name: string; token: string }>();
  const [copied, setCopied] = useState<string>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const name = String(new FormData(event.currentTarget).get('name')).trim();
    const done = await change.send('issuing a token', async () => {
      const answer = await api.change<IssuedToken>('POST', '/tokens', { name });
      if (typeof answer.token !== 'string') throw new ApiError('unknown');
      return answer;
    });
    if (!done) return;
    setIssued({ name: done.answer.name, token: done.answer.token });
    onIssued(done.answer.id);
    void reload();
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(issued!.token);
      setCopied('Copied.');
    } catch {
      setCopied('Could not copy. Select the secret and copy it by hand.');
    }
  }

  return (
    <Dialog
      title={issued ? `Token ${visible(issued.name)}` : 'New token'}
      busy={change.busy}
      question={issued && 'Close? The secret is not shown again.'}
      onClose={onClose}
    >
      {issued ? (
        <>
          <p>Copy the secret now. It is shown once.</p>
          <p className="secret">
            <code>{issued.token}</code>
          </p>
          <button className="btn main" autoFocus onClick={() => void copy()}>
            Copy
          </button>
          <p role="status">{copied}</p>
        </>
      ) : (
        <form onSubmit={(event) => void submit(event)}>
          <label>
            Name
            <input name="name" autoComplete="off" maxLength={128} required autoFocus />
          </label>
          <Outcome
            of={change}
            what="issuing a token"
            check="A token may exist: check the list and revoke any token whose secret you do not hold."
          />
          {!change.unknown && (
            <button className="btn main" disabled={change.busy}>
              {change.busy ? 'Issuing…' : 'Issue token'}
            </button>
          )}
        </form>
      )}
    </Dialog>
  );
}

function Revoke({ token, reload, onClose }: Props & { token: Token }) {
  const change = useChange(reload);

  async function apply() {
    const done = await change.send('revoking a token', async () => {
      await api.change('DELETE', `/tokens/${token.id}`);
      // Closed on the fresh list, so that the focus does not go to a button that is about to go.
      await reload();
    });
    if (done) onClose();
  }

  return (
    <Dialog title={`Revoke token ${visible(token.name)}`} busy={change.busy} onClose={onClose}>
      <p>It stops working at once and cannot be restored.</p>
      <Outcome of={change} what="revoking a token" check="Check the list and the audit log before trying again." />
      {!change.unknown && (
        <button className="btn main" disabled={change.busy} onClick={() => void apply()}>
          {change.busy ? 'Revoking…' : 'Revoke token'}
        </button>
      )}
    </Dialog>
  );
}
