// The rules of src/staff_tui/action.rs. The server decides; these only say what to offer.
import type { ErrorKind } from './errors';
import { visible, zoned } from './names';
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
  | { network: string; label?: string };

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
// As the server: no hold or block reaches further.
const MOST_HOLD = 3650 * 86_400;
const TOO_LONG = { error: 'The longest is 3650 days' };

const RFC3339 = /^(\d{4}-\d\d-\d\d)[Tt ](\d\d:\d\d:\d\d)(\.\d+)?([Zz]|[+-]\d\d:\d\d)$/;

export function parseHold(raw: string): Hold | { error: string } {
  const text = raw.trim();
  const duration = /^\+?(\d+)([smhd]?)$/.exec(text);
  if (duration) {
    const seconds = Number(duration[1]) * UNITS[duration[2]!]!;
    if (!Number.isSafeInteger(seconds)) return { error: 'Duration is too long' };
    if (seconds > MOST_HOLD) return TOO_LONG;
    return seconds ? { hold_seconds: seconds } : { error: 'Duration must be greater than zero' };
  }
  const time = RFC3339.exec(text);
  if (time && !Number.isNaN(Date.parse(text))) {
    // `Date` rolls 30 February and 24:00 over instead of refusing them.
    const written = `${time[1]}T${time[2]}`;
    const read = new Date(`${written}Z`);
    if (!Number.isNaN(read.getTime()) && read.toISOString().startsWith(written)) {
      return Date.parse(text) > Date.now() + MOST_HOLD * 1000 ? TOO_LONG : { hold_until: text };
    }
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

export const LABELS: Record<Action, string> = {
  remove_link: 'Remove link',
  quarantine: 'Quarantine',
  ban: 'Ban',
  set_hold: 'Set hold',
  release_hold: 'Release hold',
  restore: 'Restore',
  purge: 'Purge',
  allow: 'Allow',
  recheck: 'Recheck',
  review: 'Mark reviewed',
};

/** A code of the server such as `policy_violation`, as words. */
export function words(code: string): string {
  const text = code === 'nsfw' ? 'NSFW' : visible(code).replaceAll('_', ' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`;

/** Names a change, for the notice after its session has ended: IDs, never names. */
export function describe(action: Action, target: Target): string {
  let what: string;
  if ('network' in target) what = `the links of network block ${target.network}`;
  else if ('links' in target) what = `${count(target.links.length, 'link')} of file ${target.file}`;
  else if ('restrictions' in target) what = `${count(target.restrictions.length, 'block')} of file ${target.file}`;
  else what = target.files.length === 1 ? `file ${target.files[0]}` : count(target.files.length, 'file');
  return `${LABELS[action]}: ${what}`;
}

// The server's words. A request that was sent twice, as a browser does after a cut connection,
// gets them for the second: the first may well have been applied.
const USED = 'confirmation was already used or is not known any more';

/** What a refused or lost apply means. `again`: not applied, and how things stand has to be shown anew. */
export function afterApply(action: Action, kind: ErrorKind, reason?: string): 'unknown' | 'again' | 'refused' {
  // A purge's block is recorded before the bytes are deleted, so its 409 can follow the block.
  if (kind === 'unknown' || (kind === 'conflict' && (action === 'purge' || reason === USED))) return 'unknown';
  return kind === 'conflict' ? 'again' : 'refused';
}

const SCOPES: Record<string, string> = {
  link: 'Only the chosen links.',
  digest: 'The whole file, with every link to it.',
  restriction: 'The chosen blocks.',
};

const NOTES: Record<string, string> = {
  expired_links_are_not_revived: 'Expired links do not come back.',
  link_expiry_continues: 'Links keep expiring while blocked.',
  only_an_admin_can_end_the_hold_early: 'Only an admin can end the hold early.',
  bytes_lose_cleanup_and_purge_protection: 'The stored file loses its protection against cleanup and purge.',
  bytes_and_derivatives_destroyed: 'The stored file and everything made from it are destroyed.',
  existing_links_retired: 'Its links are retired for good.',
  detection_record_is_deleted: 'The record of the detection is deleted.',
  unexpired_links_serve_a_clean_reupload:
    'Links that have not expired work again if the same file is uploaded and passes the scan.',
};

const UPLOADS: Record<string, string> = {
  identical_bytes_blocked: 'Uploads of the same file are refused.',
  same_name_and_bytes_blocked: 'Uploads of the same file under the same name are refused.',
  unchanged: 'Later uploads are not affected.',
  allowed_unless_other_restrictions_remain: 'The same file can be uploaded again, unless another block remains.',
  scanned_again: 'A new upload of the same file is scanned again.',
};

/** The server's answer about what an action would do, in sentences. */
export function impactLines(target: Target, impact: Impact, action?: Action): string[] {
  const { affected, deadlines } = impact;
  const noun = 'restrictions' in target ? 'block' : impact.scope === 'link' ? 'link' : 'file';
  const said = (from: Record<string, string>, code: string) => from[code] ?? words(code);
  // An expired hold keeps its time in the database, and protects nothing.
  const held = deadlines.content
    .flatMap(({ hold_until }) => (hold_until !== null && Date.parse(hold_until) > Date.now() ? [hold_until] : []))
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  const latest = held.at(-1);
  return [
    `Acts on ${count(affected.targets.length, noun)}.`,
    `Affects ${count(affected.alias_count, 'link')}.`,
    // The server takes the oldest 100 links, not the newest that the page lists; they may be fewer files.
    affected.more && 'The network has more links than one action takes: only its oldest 100 that are not yet blocked this way are included.',
    said(SCOPES, impact.scope),
    impact.reversible ? 'Can be undone.' : 'Cannot be undone.',
    impact.permanent && 'Does not end by itself.',
    impact.rename_bypass && 'The same file can still be uploaded under another name.',
    ...impact.irreversible.map((code) => said(NOTES, code)),
    said(UPLOADS, impact.future_uploads),
    // A fixed rule of the server for every block by staff, which its answer does not mention.
    (action === 'quarantine' || action === 'ban') &&
      'Any earlier NSFW allowance and reviewed mark are withdrawn. Restoring the block does not bring them back.',
    deadlines.hold_until !== null && `Requested hold until ${zoned(deadlines.hold_until)}.`,
    latest !== undefined &&
      (deadlines.content.length === 1
        ? `Held now until ${zoned(latest)}.`
        : `${held.length} of these files are held now, the latest until ${zoned(latest)}.`),
    deadlines.hold_until !== null && latest !== undefined && 'A shorter hold does not shorten the present one.',
  ].filter((line): line is string => typeof line === 'string');
}

export const PURGE_PENDING =
  'The purge is pending: it completes once every stored copy is confirmed gone, 15 minutes after it started at the earliest.';

/** What to say once the server has said that it was done. `files`: how many, where no one file is meant. */
export function doneLine(action: Action, { results, purge_status }: ApplyResult, files?: number): string {
  let line = files === undefined ? `${LABELS[action]}: done.` : `${LABELS[action]}: ${count(files, 'file')}. Done.`;
  if (purge_status === 'pending') line += ` ${PURGE_PENDING}`;
  if ((action === 'allow' || action === 'restore') && results.some((r) => r.digest_blocked)) {
    line += ' Another block still applies.';
  }
  return line;
}

/** The row to mark after `gone` have left: none if they were not on the list, or were last. */
export function nextRow(rows: string[], gone: string[]): string | undefined {
  const at = rows.findIndex((row) => gone.includes(row));
  return at < 0 ? undefined : rows.slice(at + 1).find((row) => !gone.includes(row));
}
