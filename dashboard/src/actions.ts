// The rules of src/staff_tui/action.rs. The server decides; these only say what to offer.
import type { ApplyResult, Impact, Restriction, Role } from './types';

export type Action =
  | 'remove_link'
  | 'quarantine'
  | 'ban'
  | 'set_hold'
  | 'release_hold'
  | 'restore'
  | 'purge'
  | 'allow'
  | 'recheck'
  | 'review';

export type ListKind = 'flagged' | 'unchecked' | 'blocked' | 'newest';

/** `files` and `links` are subjects; `file` is the content subject of the page acted from. */
export type Target =
  | { files: string[] }
  | { links: string[]; file: string }
  | { restrictions: Restriction[]; file: string; purged: boolean }
  | { network: string };

const FILE_ACTIONS: Action[] = ['quarantine', 'ban', 'set_hold', 'release_hold', 'purge', 'allow', 'recheck', 'review'];
const ADMIN_ONLY: Action[] = ['purge', 'release_hold', 'recheck'];

/** As the server: scanner malware blocks, and bans left by a purge, are lifted by admins only. */
export function restorable(role: Role, { source, kind, scope }: Restriction, purged: boolean): boolean {
  const admin = role === 'admin';
  const releasable = source === 'manual' || kind === 'nsfw' || (kind === 'malware' && admin);
  return releasable && !(purged && scope === 'digest' && !admin);
}

export function offered(role: Role, target: Target): Action[] {
  if ('network' in target) return ['remove_link', 'quarantine', 'ban'];
  if ('links' in target) return target.links.length ? ['remove_link'] : [];
  if ('restrictions' in target) {
    const { restrictions, purged } = target;
    return restrictions.length && restrictions.every((r) => restorable(role, r, purged)) ? ['restore'] : [];
  }
  if (!target.files.length) return [];
  return FILE_ACTIONS.filter((action) => role === 'admin' || !ADMIN_ONLY.includes(action));
}

const HARM = ['abuse', 'spam', 'nsfw', 'malware', 'copyright', 'policy_violation'];
const BLOCKING = [...HARM, 'investigation', 'operator_request', 'administration', 'false_positive'];
const LIFTING = ['false_positive', 'operator_request', 'administration', 'investigation', 'policy_violation', 'abuse', 'spam', 'malware', 'nsfw', 'copyright'];
const HOLDING = ['investigation', 'administration', 'operator_request', 'policy_violation', 'abuse', 'spam', 'malware', 'nsfw', 'copyright', 'false_positive'];
const REVIEWING = ['investigation', 'false_positive', 'operator_request', 'administration', 'policy_violation', 'abuse', 'spam', 'malware', 'nsfw', 'copyright'];

export function reasonsFor(action: Action): string[] {
  switch (action) {
    case 'review':
      return [...REVIEWING];
    case 'allow':
    case 'restore':
    case 'recheck':
      return [...LIFTING];
    case 'set_hold':
    case 'release_hold':
      return [...HOLDING];
    default:
      return [...BLOCKING];
  }
}

/** What must be typed to confirm; null is a plain button. */
export function phrase({ reversible, requires_bulk_consent, affected }: Impact): string | null {
  if (reversible && !requires_bulk_consent && affected.targets.length === 1) return null;
  return requires_bulk_consent ? `apply bulk ${affected.alias_count}` : 'apply';
}

/** Whether a file that was acted on leaves a list. `subject` is that file's content subject. */
export function leaves(action: Action, list: ListKind, { results }: ApplyResult, subject: string): boolean {
  switch (list) {
    case 'flagged':
      return ['quarantine', 'ban', 'purge', 'allow'].includes(action);
    case 'unchecked':
      return ['quarantine', 'ban', 'purge', 'review'].includes(action);
    case 'newest':
      return action === 'purge';
    case 'blocked':
      if (action === 'recheck') return true;
      // `allow` answers per file, and another block can keep one of them blocked.
      if (action === 'allow') return results.some((r) => r.subject_id === subject && !r.digest_blocked);
      return action === 'restore' && results.some((r) => !r.digest_blocked);
  }
}

export type Hold = { hold_seconds: number } | { hold_until: string };

export function holdFor(action: Action): 'optional' | 'required' | null {
  if (action === 'quarantine') return 'optional';
  return action === 'set_hold' ? 'required' : null;
}

/** How long to wait for the answer, as `apply_timeout` of the terminal interface. */
export function seconds(action: Action): number {
  return action === 'allow' || action === 'restore' ? 360 : 120;
}

const UNITS: Record<string, number> = { '': 1, s: 1, m: 60, h: 3600, d: 86_400 };
const RFC3339 = /^(\d{4}-\d\d-\d\d)[Tt ](\d\d:\d\d:\d\d)(\.\d+)?([Zz]|[+-]\d\d:\d\d)$/;

export function parseHold(raw: string): Hold | { error: string } {
  const text = raw.trim();
  const duration = /^\+?(\d+)([smhd]?)$/.exec(text);
  if (duration) {
    const seconds = Number(duration[1]) * UNITS[duration[2]!]!;
    if (!Number.isSafeInteger(seconds)) return { error: 'Duration is too long' };
    return seconds ? { hold_seconds: seconds } : { error: 'Duration must be greater than zero' };
  }
  const time = RFC3339.exec(text);
  if (time && !Number.isNaN(Date.parse(text))) {
    // `Date` rolls 30 February and 24:00 over instead of refusing them.
    const written = `${time[1]}T${time[2]}`;
    const read = new Date(`${written}Z`);
    if (!Number.isNaN(read.getTime()) && read.toISOString().startsWith(written)) return { hold_until: text };
  }
  return { error: 'Enter a duration such as 3600, 24h or 7d, or a time such as 2027-01-01T00:00:00Z' };
}

export interface PreviewBody {
  action: {
    type: Action;
    subjects?: string[];
    restriction_ids?: string[];
    network_id?: string;
    hold_seconds?: number;
    hold_until?: string;
  };
  reason: string;
}

export interface ApplyBody extends PreviewBody {
  confirmation: string;
  confirm_bulk: boolean;
}

/** Null when nothing is selected. */
export function previewBody(action: Action, target: Target, reason: string, hold?: Hold): PreviewBody | null {
  let selected: Omit<PreviewBody['action'], 'type'>;
  if ('network' in target) {
    selected = { network_id: target.network };
  } else if ('restrictions' in target) {
    if (!target.restrictions.length) return null;
    selected = { restriction_ids: target.restrictions.map((r) => r.id) };
  } else {
    const subjects = 'links' in target ? target.links : target.files;
    if (!subjects.length) return null;
    selected = { subjects: [...subjects] };
  }
  return { action: { type: action, ...selected, ...(holdFor(action) ? hold : undefined) }, reason };
}

export function applyBody(body: PreviewBody, impact: Impact): ApplyBody {
  return { ...body, confirmation: impact.confirmation, confirm_bulk: impact.requires_bulk_consent };
}
