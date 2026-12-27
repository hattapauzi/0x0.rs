// Blocked networks: the list, adding and removing, and the links one of them uploaded.
import { useRef, useState, type FormEvent } from 'react';
import { ActionPanel } from './action-panel';
import { doneLine, parseHold, reasonsFor, words } from './actions';
import { api } from './api';
import { Outcome, useChange } from './change';
import { Dialog } from './dialog';
import { Load, useLoad } from './load';
import { visible, when } from './names';
import { follow, path, useRoute, type Route } from './route';
import './rows.css';
import type { Network, NetworkLinks, NetworkList } from './types';

/** The server answers at most this many links of a block and has no next page. */
const MOST_LINKS = 100;

export function Networks() {
  const route = useRoute();
  const id = route.page === 'networks' ? route.id : undefined;
  return (
    <>
      <h1>Networks</h1>
      {id ? <Links key={id} id={id} /> : <Blocked />}
    </>
  );
}

const until = (network: Network) => (network.expires_at === null ? 'permanent' : `until ${when(network.expires_at)}`);

function Blocked() {
  // Set once a block has been asked for: a browser that sends the request again makes two,
  // and the list, ordered by random ID, has to show both.
  const all = useRef(false);
  const list = useLoad(async (signal) => {
    let page = await api.get<NetworkList>('/networks', signal);
    while (all.current && page.next_after) {
      const next = await api.get<NetworkList>(`/networks?after=${page.next_after}`, signal);
      page = { networks: [...page.networks, ...next.networks], next_after: next.next_after };
    }
    return page;
  });
  const readAll = () => {
    all.current = true;
    return list.reload();
  };
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Network>();
  const data = list.data;

  const more = () =>
    list.more(async (signal) => {
      const next = await api.get<NetworkList>(`/networks?after=${data!.next_after}`, signal);
      return { networks: [...data!.networks, ...next.networks], next_after: next.next_after };
    });

  return (
    <>
      <p>
        <button className="btn" onClick={() => setAdding(true)}>
          Block a network
        </button>
      </p>
      <Load of={list}>
        {data?.networks.length === 0 && <p>No networks are blocked.</p>}
        <ul className="rows">
          {data?.networks.map((network) => {
            const shown = visible(network.network);
            const links: Route = { page: 'networks', id: network.id };
            return (
              <li key={network.id}>
                <span>
                  <b>{shown}</b>{' '}
                  <span className="soft">
                    {words(network.reason)}, {until(network)}, added {when(network.created_at)}
                  </span>
                </span>
                <a className="btn" href={path(links)} aria-label={`Show links: ${shown}`} onClick={(e) => follow(e, links)}>
                  Show links
                </a>
                <button className="btn" aria-label={`Remove: ${shown}`} onClick={() => setRemoving(network)}>
                  Remove
                </button>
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
      {adding && (
        <AddNetwork
          reload={readAll}
          onAdded={() => void readAll()}
          onClose={() => setAdding(false)}
        />
      )}
      {removing && <Remove network={removing} reload={list.reload} onClose={() => setRemoving(undefined)} />}
    </>
  );
}

/** Also opened from a file, with its uploader's address filled in. */
export function AddNetwork(props: {
  address?: string;
  reload(): Promise<void>;
  onAdded(network: Network): void;
  onClose(): void;
}) {
  const change = useChange(props.reload);
  const [problem, setProblem] = useState<string>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const duration = String(form.get('duration')).trim();
    const hold = duration ? parseHold(duration) : undefined;
    setProblem(hold && 'error' in hold ? `${hold.error}.` : undefined);
    if (hold && 'error' in hold) return;
    const body = {
      network: String(form.get('network')).trim(),
      reason: String(form.get('reason')),
      ...(hold && ('hold_seconds' in hold ? { duration_seconds: hold.hold_seconds } : { expires_at: hold.hold_until })),
    };
    const done = await change.send('blocking a network', () => api.change<Network>('POST', '/networks', body));
    if (!done) return;
    props.onAdded(done.answer);
    props.onClose();
  }

  return (
    <Dialog title="Block a network" busy={change.busy} onClose={props.onClose}>
      <form onSubmit={(event) => void submit(event)}>
        <label>
          Address or network
          <input name="network" defaultValue={props.address} autoCapitalize="none" autoComplete="off" spellCheck={false} required />
        </label>
        <label>
          Reason
          <select name="reason">
            {reasonsFor('ban').map((code) => (
              <option key={code} value={code}>
                {words(code)}
              </option>
            ))}
          </select>
        </label>
        <label>
          Duration (optional, else permanent)
          <input name="duration" placeholder="24h, 7d or 2027-01-01T00:00:00Z" autoCapitalize="none" autoComplete="off" spellCheck={false} />
        </label>
        {problem && <p role="alert">{problem}</p>}
        <Outcome of={change} what="blocking a network" check="Check the list of blocked networks before adding it again." />
        {!change.unknown && (
          <button className="btn main" disabled={change.busy}>
            {change.busy ? 'Blocking…' : 'Block'}
          </button>
        )}
      </form>
    </Dialog>
  );
}

function Remove({ network, reload, onClose }: { network: Network; reload(): Promise<void>; onClose(): void }) {
  const change = useChange(reload);

  async function remove() {
    const done = await change.send('removing a network block', async () => {
      await api.change('DELETE', `/networks/${network.id}`);
      // Closed on the fresh list, so that the focus does not go to a button that is about to go.
      await reload();
    });
    if (done) onClose();
  }

  return (
    <Dialog title={`Remove the block on ${visible(network.network)}`} busy={change.busy} onClose={onClose}>
      <p>
        {words(network.reason)}, {until(network)}. Uploads from there are taken again, unless another block covers them.
      </p>
      <Outcome of={change} what="removing a network block" check="Check the list and the audit log before trying again." />
      {!change.unknown && (
        <button className="btn main" disabled={change.busy} onClick={() => void remove()}>
          {change.busy ? 'Removing…' : 'Remove block'}
        </button>
      )}
    </Dialog>
  );
}

/** The answer holds no more than the block's identifier: its address is found in the list. */
async function find(id: string, signal: AbortSignal): Promise<Network | undefined> {
  for (let after = ''; ; ) {
    const page = await api.get<NetworkList>(`/networks${after}`, signal);
    const found = page.networks.find((network) => network.id === id);
    if (found || !page.next_after) return found;
    after = `?after=${page.next_after}`;
  }
}

function Links({ id }: { id: string }) {
  // Reading the links is recorded in the audit log: they are read when this page is opened, or asked for.
  const links = useLoad((signal) => api.get<NetworkLinks>(`/networks/${id}/links`, signal));
  const block = useLoad((signal) => find(id, signal));
  const [acting, setActing] = useState(false);
  const [done, setDone] = useState<string>();
  const data = links.data;
  const label = block.data ? visible(block.data.network) : 'this block';
  const all: Route = { page: 'networks' };
  const fresh = !links.busy && links.problem === undefined;

  return (
    <>
      <p>
        <a href={path(all)} onClick={(e) => follow(e, all)}>
          All blocked networks
        </a>
      </p>
      <h2>Links uploaded from {label}</h2>
      <p>
        <button className="btn" disabled={links.busy} onClick={() => void links.reload()}>
          Reload
        </button>
      </p>
      {done && <p role="status">{done}</p>}
      <Load of={links}>
        {data?.links.length === 0 && <p>No links.</p>}
        {data && data.links.length >= MOST_LINKS && <p>Only the newest {MOST_LINKS} links are shown.</p>}
        {data && data.links.length > 0 && (
          <p>
            <button className="btn main" aria-disabled={!fresh} onClick={() => fresh && setActing(true)}>
              Act on these links
            </button>
          </p>
        )}
        <ul className="rows">
          {data?.links.map((link) => {
            const file: Route = { page: 'files', subject: link.content_subject };
            return (
              <li key={link.subject}>
                <span>
                  <b>
                    <bdi>{visible(link.canonical_name)}</bdi>
                  </b>{' '}
                  <bdi>/{visible(link.id + link.extension)}</bdi>{' '}
                  <span className="soft">
                    {words(link.state)}
                    {link.restricted && ', restricted'}, uploaded {when(link.created_at)}
                  </span>
                </span>
                <a
                  className="btn"
                  href={path(file)}
                  aria-label={`Open file /${visible(link.id + link.extension)}`}
                  onClick={(e) => follow(e, file)}
                >
                  Open file
                </a>
              </li>
            );
          })}
        </ul>
      </Load>
      {acting && (
        <ActionPanel
          target={{ network: id, label: block.data ? visible(block.data.network) : undefined }}
          onClose={() => setActing(false)}
          onDone={(action, _target, result) => {
            setDone(result && doneLine(action, result));
            void links.reload();
          }}
        />
      )}
    </>
  );
}
