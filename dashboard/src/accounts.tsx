// Staff accounts, for administrators: create, enable or disable, change role, set a password.
import { useState, type FormEvent } from 'react';
import { ApiError, api, expire } from './api';
import { Outcome, useChange } from './change';
import { Dialog } from './dialog';
import { Load, useLoad } from './load';
import { visible } from './names';
import './rows.css';
import { useSession } from './session';
import type { Account, AccountList, Role } from './types';

type Open =
  | { do: 'create' }
  | { do: 'enabled' | 'role' | 'password'; account: Account };

export function Accounts() {
  const list = useLoad((signal) => api.get<AccountList>('/accounts', signal));
  const [open, setOpen] = useState<Open>();
  const data = list.data;

  const more = () =>
    list.more(async (signal) => {
      const next = await api.get<AccountList>(`/accounts?after=${data!.next_after}`, signal);
      return { accounts: [...data!.accounts, ...next.accounts], next_after: next.next_after };
    });

  const close = () => setOpen(undefined);

  return (
    <>
      <h1>Accounts</h1>
      <p>
        <button className="btn" onClick={() => setOpen({ do: 'create' })}>
          New account
        </button>
      </p>
      <Load of={list}>
        <ul className="rows">
          {data?.accounts.map((account) => {
            const name = visible(account.name);
            const act = (what: 'enabled' | 'role' | 'password', label: string) => (
              <button className="btn" aria-label={`${label}: ${name}`} onClick={() => setOpen({ do: what, account })}>
                {label}
              </button>
            );
            return (
              <li key={account.id}>
                <span>
                  <b>{name}</b> <span className="soft">{account.role}, {account.enabled ? 'enabled' : 'disabled'}</span>
                </span>
                {act('enabled', account.enabled ? 'Disable' : 'Enable')}
                {act('role', 'Change role')}
                {act('password', 'Set password')}
              </li>
            );
          })}
        </ul>
        {data?.next_after && (
          <button className="btn" disabled={list.busy} onClick={() => void more()}>
            Load more
          </button>
        )}
      </Load>
      {open?.do === 'create' && <Create reload={list.reload} onClose={close} />}
      {open && open.do !== 'create' && <Update what={open.do} account={open.account} reload={list.reload} onClose={close} />}
    </>
  );
}

interface Props {
  reload(): Promise<void>;
  onClose(): void;
}

/** Null, with a reason shown, when the two fields differ. */
function passwordOf(form: FormData, differ: (problem?: string) => void): string | null {
  const password = String(form.get('password'));
  const same = password === form.get('repeat');
  differ(same ? undefined : 'The passwords differ.');
  return same ? password : null;
}

function Passwords({ label }: { label: string }) {
  return (
    <>
      <label>
        {label}
        <input name="password" type="password" autoComplete="new-password" required />
      </label>
      <label>
        Repeat password
        <input name="repeat" type="password" autoComplete="new-password" required />
      </label>
    </>
  );
}

function Create({ reload, onClose }: Props) {
  const change = useChange(reload);
  const [differ, setDiffer] = useState<string>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const password = passwordOf(form, setDiffer);
    if (password === null) return;
    const body = { name: String(form.get('name')).trim(), role: String(form.get('role')), password };
    const create = () =>
      api.change('POST', '/accounts', body).catch((error: ApiError) => {
        // A browser sends a POST again after a cut connection, and the second meets the first's account.
        if (error.reason === 'account already exists') {
          error.message = 'An account with this name exists already, possibly from this attempt. Check the list.';
        }
        throw error;
      });
    if (!(await change.send('creating an account', create))) return;
    void reload();
    onClose();
  }

  return (
    <Dialog title="New account" busy={change.busy} onClose={onClose}>
      <form onSubmit={(event) => void submit(event)}>
        <label>
          Name
          <input name="name" autoComplete="off" autoCapitalize="none" maxLength={64} required autoFocus />
        </label>
        <label>
          Role
          <select name="role">
            <option>moderator</option>
            <option>admin</option>
          </select>
        </label>
        <Passwords label="Password" />
        {differ && <p role="alert">{differ}</p>}
        <Outcome of={change} what="creating an account" check="The account may exist: check the list before creating it again." />
        {!change.unknown && (
          <button className="btn main" disabled={change.busy}>
            {change.busy ? 'Creating…' : 'Create account'}
          </button>
        )}
      </form>
    </Dialog>
  );
}

function Update({ what, account, reload, onClose }: Props & { what: 'enabled' | 'role' | 'password'; account: Account }) {
  const { me } = useSession();
  const change = useChange(reload);
  const [differ, setDiffer] = useState<string>();
  // A password is typed first and then confirmed; the others are confirmed at once.
  const [typed, setTyped] = useState<string>();
  const name = visible(account.name);
  const own = account.id === me.account_id;
  const role: Role = account.role === 'admin' ? 'moderator' : 'admin';
  const { title, button, body } = {
    enabled: {
      title: `${account.enabled ? 'Disable' : 'Enable'} account ${name} (${account.role})`,
      button: account.enabled ? 'Disable account' : 'Enable account',
      body: { enabled: !account.enabled },
    },
    role: { title: `Change role of ${name} from ${account.role} to ${role}`, button: 'Change role', body: { role } },
    password: { title: `Set a new password for ${name}`, button: 'Set password', body: { password: typed } },
  }[what];

  async function apply() {
    if (!(await change.send('changing an account', () => api.change('PATCH', `/accounts/${account.id}`, body)))) return;
    // The server has ended this account's sessions, this one too.
    if (own) return expire();
    void reload();
    onClose();
  }

  function next(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const password = passwordOf(new FormData(event.currentTarget), setDiffer);
    if (password !== null) setTyped(password);
  }

  return (
    <Dialog title={title} busy={change.busy} onClose={onClose}>
      {what === 'password' && typed === undefined ? (
        <form onSubmit={next}>
          <Passwords label="New password" />
          {differ && <p role="alert">{differ}</p>}
          <button className="btn main">Continue</button>
        </form>
      ) : (
        <>
          <p>This ends the account's sessions.</p>
          {own && <p>This is your account: you will sign in again.</p>}
          <Outcome of={change} what="changing an account" check="The account may have changed: check it before trying again." />
          {!change.unknown && (
            <button className="btn main" disabled={change.busy} onClick={() => void apply()}>
              {change.busy ? 'Sending…' : button}
            </button>
          )}
        </>
      )}
    </Dialog>
  );
}
