import { useSyncExternalStore } from 'react';

export type List = 'flagged' | 'unchecked' | 'blocked';

export type Route =
  | { page: 'review'; list: List; subject?: string }
  | { page: 'files'; subject?: string }
  | { page: 'networks'; id?: string }
  | { page: 'audit' | 'status' | 'accounts' | 'tokens' };

// Addresses hold page names and subject IDs only; anything else leads to Review.
const id = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function parse(address: string): Route {
  const [root, page, second, third, ...rest] = address.split('/');
  const review: Route = { page: 'review', list: 'flagged' };
  if (root !== '' || rest.length > 0) return review;
  const none = second === undefined;
  const one = third === undefined && !none && id.test(second);
  switch (page) {
    case 'review':
      if (second !== 'flagged' && second !== 'unchecked' && second !== 'blocked') return review;
      if (third === undefined) return { page, list: second };
      return id.test(third) ? { page, list: second, subject: third } : review;
    case 'files':
      return none ? { page } : one ? { page, subject: second } : review;
    case 'networks':
      return none ? { page } : one ? { page, id: second } : review;
    case 'audit':
    case 'status':
    case 'accounts':
    case 'tokens':
      return none ? { page } : review;
    default:
      return review;
  }
}

export function path(route: Route): string {
  switch (route.page) {
    case 'review':
      return `/review/${route.list}${route.subject ? `/${route.subject}` : ''}`;
    case 'files':
      return route.subject ? `/files/${route.subject}` : '/files';
    case 'networks':
      return route.id ? `/networks/${route.id}` : '/networks';
    default:
      return `/${route.page}`;
  }
}

let held: { path: string; asked(): void } | null = null;

/** Until released, the back button does not leave this page: `asked` is called instead. */
export function hold(asked: () => void): () => void {
  const mine = (held = { path: location.pathname, asked });
  return () => {
    if (held === mine) held = null;
  };
}

// Inside the route's own listener: a second listener may run only after React has left the page.
function subscribe(changed: () => void) {
  const moved = (event: PopStateEvent) => {
    if (!held || !event.isTrusted) return changed();
    if (location.pathname === held.path) return;
    history.pushState(null, '', held.path);
    held.asked();
  };
  addEventListener('popstate', moved);
  return () => removeEventListener('popstate', moved);
}

export function useRoute(): Route {
  return parse(useSyncExternalStore(subscribe, () => location.pathname));
}

interface Click {
  button: number;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
  preventDefault(): void;
}

/** A click this page may take over, not one that opens a new tab or window. */
export const plain = (event: Click) =>
  event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey;

/** A click on a link to a page: false when the browser is to open it itself, as in a new tab. */
export function follow(event: Click, route: Route): boolean {
  if (!plain(event)) return false;
  event.preventDefault();
  go(route);
  return true;
}

export function go(route: Route, state: unknown = null) {
  history.pushState(state, '', path(route));
  dispatchEvent(new PopStateEvent('popstate'));
}
