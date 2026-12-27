import { expect, test } from 'vitest';
import {
  afterApply,
  applyBody,
  describe,
  doneLine,
  impactLines,
  nextRow,
  words,
  holdFor,
  leaves,
  offered,
  parseHold,
  phrase,
  previewBody,
  reasonsFor,
  restorable,
  seconds,
  type Action,
} from './actions';
import type { Impact, Outcome, Restriction, Role } from './types';

const restriction = (source: string, kind: string, scope = 'digest'): Restriction => ({
  id: `${source}-${kind}`,
  scope,
  source,
  kind,
  link_subject: null,
  reason: 'abuse',
  created_at: '2026-01-01T00:00:00+00:00',
});
const restrictions = (list: Restriction[], purged = false) => ({ restrictions: list, file: 'f', purged });

test('offered actions respect target and role', () => {
  const all = ['quarantine', 'ban', 'set_hold', 'release_hold', 'purge', 'allow', 'recheck', 'review'];
  expect(offered('admin', { files: ['a'] })).toEqual(all);
  expect(offered('moderator', { files: ['a'] })).toEqual(['quarantine', 'ban', 'set_hold', 'allow', 'review']);
  for (const role of ['admin', 'moderator'] as Role[]) {
    expect(offered(role, { files: [] })).toEqual([]);
    expect(offered(role, { links: ['l'], file: 'f' })).toEqual(['remove_link']);
    expect(offered(role, { links: [], file: 'f' })).toEqual([]);
    expect(offered(role, restrictions([restriction('manual', 'quarantine')]))).toEqual(['restore']);
    expect(offered(role, restrictions([]))).toEqual([]);
    expect(offered(role, { network: 'n' })).toEqual(['remove_link', 'quarantine', 'ban']);
  }
});

test('restore is not offered for blocks the server would refuse', () => {
  const malware = restriction('scanner', 'malware');
  const manual = restriction('manual', 'ban');
  const link = restriction('manual', 'link_remove', 'link');
  expect(restorable('admin', malware, false)).toBe(true);
  expect(restorable('moderator', malware, false)).toBe(false);
  expect(restorable('moderator', restriction('scanner', 'nsfw'), false)).toBe(true);
  expect(restorable('admin', restriction('scanner', 'other'), false)).toBe(false);
  expect(restorable('moderator', manual, true)).toBe(false);
  expect(restorable('admin', manual, true)).toBe(true);
  expect(restorable('moderator', link, true)).toBe(true);
  // One refused block refuses the whole request.
  expect(offered('moderator', restrictions([manual, malware]))).toEqual([]);
  expect(offered('moderator', restrictions([manual], true))).toEqual([]);
  expect(offered('moderator', restrictions([link], true))).toEqual(['restore']);
});

test('reasons in the terminal interface’s order', () => {
  expect(reasonsFor('quarantine')).toEqual([
    'abuse', 'spam', 'nsfw', 'malware', 'copyright', 'policy_violation',
    'investigation', 'operator_request', 'administration', 'false_positive',
  ]);
  for (const action of ['ban', 'remove_link', 'purge'] as Action[]) {
    expect(reasonsFor(action)).toEqual(reasonsFor('quarantine'));
  }
  expect(reasonsFor('review')).toEqual([
    'investigation', 'false_positive', 'operator_request', 'administration',
    'policy_violation', 'abuse', 'spam', 'malware', 'nsfw', 'copyright',
  ]);
  expect(reasonsFor('allow')).toEqual([
    'false_positive', 'operator_request', 'administration', 'investigation',
    'policy_violation', 'abuse', 'spam', 'malware', 'nsfw', 'copyright',
  ]);
  expect(reasonsFor('restore')).toEqual(reasonsFor('allow'));
  expect(reasonsFor('recheck')).toEqual(reasonsFor('allow'));
  expect(reasonsFor('set_hold')).toEqual([
    'investigation', 'administration', 'operator_request', 'policy_violation',
    'abuse', 'spam', 'malware', 'nsfw', 'copyright', 'false_positive',
  ]);
  expect(reasonsFor('release_hold')).toEqual(reasonsFor('set_hold'));
});

const impact: Impact = {
  confirmation: 'c',
  expires_at: '2026-01-01T00:05:00+00:00',
  affected: { targets: ['t'], aliases: [], alias_count: 3, more: false },
  scope: 'digest',
  reversible: true,
  permanent: true,
  rename_bypass: false,
  irreversible: [],
  deadlines: { hold_until: null, content: [] },
  future_uploads: 'identical_bytes_blocked',
  requires_bulk_consent: false,
};
const two = { ...impact.affected, targets: ['t', 'u'], alias_count: 17 };

test('confirmation phrases', () => {
  expect(phrase(impact)).toBeNull();
  expect(phrase({ ...impact, reversible: false })).toBe('apply');
  expect(phrase({ ...impact, affected: two, requires_bulk_consent: true })).toBe('apply bulk 17');
  expect(phrase({ ...impact, affected: two })).toBe('apply');
});

test('hold times', () => {
  expect(parseHold('3600')).toEqual({ hold_seconds: 3600 });
  expect(parseHold(' 90s ')).toEqual({ hold_seconds: 90 });
  expect(parseHold('5m')).toEqual({ hold_seconds: 300 });
  expect(parseHold('24h')).toEqual({ hold_seconds: 86_400 });
  expect(parseHold('7d')).toEqual({ hold_seconds: 7 * 86_400 });
  expect(parseHold('2027-01-01T00:00:00Z')).toEqual({ hold_until: '2027-01-01T00:00:00Z' });
  expect(parseHold('2027-01-01T00:00:00.5+02:00')).toEqual({ hold_until: '2027-01-01T00:00:00.5+02:00' });
  expect(parseHold('0')).toEqual({ error: 'Duration must be greater than zero' });
  expect(parseHold('0d')).toEqual({ error: 'Duration must be greater than zero' });
  expect(parseHold('999999999999999999d')).toEqual({ error: 'Duration is too long' });
  expect(parseHold('99999999999999999999')).toHaveProperty('error');
  for (const bad of ['', 'not-a-hold', '1.5h', '-1', 'h', '2027-01-01', '2027-01-01T00:00:00', '2027-13-01T00:00:00Z', '2027-02-30T00:00:00Z', '2027-01-01T24:00:00Z']) {
    expect(parseHold(bad), bad).toEqual({ error: 'Enter a duration such as 3600, 24h or 7d, or a time such as 2027-01-01T00:00:00Z' });
  }
  expect(holdFor('quarantine')).toBe('optional');
  expect(holdFor('set_hold')).toBe('required');
  expect(holdFor('ban')).toBeNull();
});

test('which list a file leaves', () => {
  const outcome = (subject_id: string, digest_blocked: boolean): Outcome => ({
    subject_id,
    restriction_id: null,
    link_restricted: null,
    digest_blocked,
    hold_until: null,
    visible_links_remaining: false,
  });
  const actions: Action[] = [
    'remove_link', 'quarantine', 'ban', 'set_hold', 'release_hold',
    'restore', 'purge', 'allow', 'recheck', 'review',
  ];
  const result = { results: [outcome('a', false)] };
  const left = (list: 'flagged' | 'unchecked' | 'blocked' | 'newest') =>
    actions.filter((action) => leaves(action, list, result, 'a'));
  expect(left('flagged')).toEqual(['quarantine', 'ban', 'purge', 'allow']);
  expect(left('unchecked')).toEqual(['quarantine', 'ban', 'purge', 'review']);
  expect(left('newest')).toEqual(['purge']);
  expect(left('blocked')).toEqual(['restore', 'allow', 'recheck']);

  // `allow` answers per file, and another block can keep one of them blocked.
  const mixed = { results: [outcome('a', true), outcome('b', false)] };
  expect(leaves('allow', 'blocked', mixed, 'a')).toBe(false);
  expect(leaves('allow', 'blocked', mixed, 'b')).toBe(true);
  expect(leaves('allow', 'blocked', mixed, 'unanswered')).toBe(false);
  // A restore's outcomes name links or blocks, so any unblocked one counts.
  expect(leaves('restore', 'blocked', mixed, 'a')).toBe(true);
  expect(leaves('restore', 'blocked', { results: [outcome('l', true)] }, 'a')).toBe(false);
});

test('request bodies hold nothing the server does not know', () => {
  expect(previewBody('ban', { files: ['a', 'b'] }, 'spam')).toStrictEqual({
    action: { type: 'ban', subjects: ['a', 'b'] },
    reason: 'spam',
  });
  expect(previewBody('remove_link', { links: ['l'], file: 'f' }, 'abuse')).toStrictEqual({
    action: { type: 'remove_link', subjects: ['l'] },
    reason: 'abuse',
  });
  expect(previewBody('restore', restrictions([restriction('manual', 'ban')]), 'false_positive')).toStrictEqual({
    action: { type: 'restore', restriction_ids: ['manual-ban'] },
    reason: 'false_positive',
  });
  expect(previewBody('quarantine', { network: 'n' }, 'abuse')).toStrictEqual({
    action: { type: 'quarantine', network_id: 'n' },
    reason: 'abuse',
  });
  expect(previewBody('set_hold', { files: ['a'] }, 'abuse', { hold_seconds: 60 })).toStrictEqual({
    action: { type: 'set_hold', subjects: ['a'], hold_seconds: 60 },
    reason: 'abuse',
  });
  // A hold left over from another choice is not sent.
  expect(previewBody('ban', { files: ['a'] }, 'abuse', { hold_seconds: 60 })?.action).toStrictEqual({
    type: 'ban',
    subjects: ['a'],
  });
  expect(previewBody('ban', { files: [] }, 'abuse')).toBeNull();
  expect(previewBody('restore', restrictions([]), 'abuse')).toBeNull();
});

test('apply repeats the previewed body with its confirmation', () => {
  const body = previewBody('quarantine', { files: ['a'] }, 'abuse', { hold_until: '2027-01-01T00:00:00Z' })!;
  expect(applyBody(body, impact)).toStrictEqual({
    action: { type: 'quarantine', subjects: ['a'], hold_until: '2027-01-01T00:00:00Z' },
    reason: 'abuse',
    confirmation: 'c',
    confirm_bulk: false,
  });
  expect(applyBody(body, { ...impact, requires_bulk_consent: true }).confirm_bulk).toBe(true);
});

test('allow and restore may take as long as in the terminal interface', () => {
  expect((['allow', 'restore'] as Action[]).map(seconds)).toEqual([360, 360]);
  expect((['purge', 'quarantine', 'recheck'] as Action[]).map(seconds)).toEqual([120, 120, 120]);
});

test('what a refused or lost apply means', () => {
  expect(afterApply('ban', 'unknown')).toBe('unknown');
  expect(afterApply('purge', 'conflict')).toBe('unknown');
  expect(afterApply('ban', 'conflict')).toBe('again');
  expect(afterApply('ban', 'conflict', 'confirmation is stale; preview again')).toBe('again');
  expect(afterApply('ban', 'conflict', 'confirmation was already used or is not known any more')).toBe('unknown');
  for (const kind of ['signed-out', 'forbidden', 'gone', 'busy', 'invalid'] as const) {
    expect(afterApply('purge', kind), kind).toBe('refused');
  }
});

test('a network is one target: bulk phrase, first links only, and named without names', () => {
  const target = { network: 'n' };
  expect(previewBody('remove_link', target, 'spam')).toStrictEqual({
    action: { type: 'remove_link', network_id: 'n' },
    reason: 'spam',
  });
  const many: Impact = {
    ...impact,
    affected: { targets: ['a', 'b'], aliases: [], alias_count: 2, more: true },
    scope: 'link',
    requires_bulk_consent: true,
  };
  expect(phrase(many)).toBe('apply bulk 2');
  expect(impactLines(target, many)).toContain('Acts on 2 links.');
  const more = 'The network has more links than one action takes: only its oldest 100 that are not yet blocked this way are included.';
  expect(impactLines(target, many)).toContain(more);
  // A block acts on files: 100 links of the network can be 37 of them.
  expect(impactLines(target, { ...many, scope: 'digest' })).toEqual(expect.arrayContaining([more, 'Acts on 2 files.']));
  expect(describe('quarantine', { ...target, label: '192.0.2.0/24' })).toBe('Quarantine: the links of network block n');
});

test('the impact in sentences', () => {
  const lines = impactLines({ files: ['t'] }, {
    ...impact,
    reversible: false,
    rename_bypass: true,
    irreversible: ['bytes_and_derivatives_destroyed', 'something_new'],
    deadlines: {
      hold_until: null,
      content: [
        { subject: 't', hold_until: '2999-01-01T00:00:00+00:00' },
        { subject: 'u', hold_until: '2000-01-01T00:00:00+00:00' },
      ],
    },
  });
  expect(lines).toContain('Acts on 1 file.');
  expect(lines).toContain('Affects 3 links.');
  expect(lines).toContain('The whole file, with every link to it.');
  expect(lines).toContain('Cannot be undone.');
  expect(lines).toContain('The same file can still be uploaded under another name.');
  expect(lines).toContain('The stored file and everything made from it are destroyed.');
  expect(lines).toContain('Something new');
  expect(lines).toContain('Uploads of the same file are refused.');
  // The expired one is not counted.
  expect(lines.filter((line) => line.includes('held now'))).toEqual([expect.stringContaining('1 of these files')]);
  const expired = { hold_until: null, content: [{ subject: 't', hold_until: '2000-01-01T00:00:00+00:00' }] };
  expect(impactLines({ files: ['t'] }, { ...impact, deadlines: expired }).join()).not.toContain('Held');
  expect(impactLines(restrictions([restriction('manual', 'ban')]), { ...impact, scope: 'restriction' })[0]).toBe(
    'Acts on 1 block.',
  );
});

test('a change is named by IDs', () => {
  expect(describe('ban', { files: ['a'] })).toBe('Ban: file a');
  expect(describe('ban', { files: ['a', 'b'] })).toBe('Ban: 2 files');
  expect(describe('remove_link', { links: ['l'], file: 'f' })).toBe('Remove link: 1 link of file f');
  expect(describe('restore', restrictions([restriction('manual', 'ban')]))).toBe('Restore: 1 block of file f');
  expect([words('policy_violation'), words('nsfw')]).toEqual(['Policy violation', 'NSFW']);
});

test('what to say after an action', () => {
  const blocked = (digest_blocked: boolean) => ({
    results: [
      { subject_id: 'a', restriction_id: null, link_restricted: null, digest_blocked, hold_until: null, visible_links_remaining: false },
    ],
  });
  expect(doneLine('ban', blocked(true))).toBe('Ban: done.');
  expect(doneLine('ban', blocked(true), 3)).toBe('Ban: 3 files. Done.');
  expect(doneLine('allow', blocked(true))).toBe('Allow: done. Another block still applies.');
  expect(doneLine('restore', blocked(false))).toBe('Restore: done.');
  expect(doneLine('purge', { ...blocked(true), purge_status: 'pending' })).toBe(
    'Purge: done. The purge is pending: it completes once every stored copy is confirmed gone, 15 minutes after it started at the earliest.',
  );
});

test('the next row after some have left', () => {
  expect(nextRow(['a', 'b', 'c'], ['a'])).toBe('b');
  expect(nextRow(['a', 'b', 'c', 'd'], ['b', 'c'])).toBe('d');
  expect(nextRow(['a', 'b'], ['b'])).toBeUndefined();
  expect(nextRow(['a', 'b'], ['elsewhere'])).toBeUndefined();
  expect(nextRow(['a', 'b'], [])).toBeUndefined();
});

test('a longer hold than the server takes is named', () => {
  const error = { error: 'The longest is 3650 days' };
  expect(parseHold('3650d')).toEqual({ hold_seconds: 3650 * 86_400 });
  expect(parseHold('3651d')).toEqual(error);
  expect(parseHold('9999-01-01T00:00:00Z')).toEqual(error);
});

test('what a confirmation says about holds and about earlier decisions', () => {
  const later = { hold_until: '2999-01-01T00:00:00+00:00', content: [{ subject: 't', hold_until: '2999-02-01T00:00:00+00:00' }] };
  const shorter = 'A shorter hold does not shorten the present one.';
  expect(impactLines({ files: ['t'] }, { ...impact, deadlines: later })).toContain(shorter);
  expect(impactLines({ files: ['t'] }, { ...impact, deadlines: { ...later, content: [] } })).not.toContain(shorter);
  const withdrawn = 'Any earlier NSFW allowance and reviewed mark are withdrawn. Restoring the block does not bring them back.';
  for (const action of ['quarantine', 'ban'] as const) {
    expect(impactLines({ files: ['t'] }, impact, action)).toContain(withdrawn);
  }
  for (const action of ['remove_link', 'set_hold', 'allow'] as const) {
    expect(impactLines({ files: ['t'] }, impact, action)).not.toContain(withdrawn);
  }
});

test('a moderator cannot restore a malware block, so not a choice that holds one', () => {
  const both = restrictions([restriction('manual', 'ban'), restriction('scanner', 'malware')]);
  expect(offered('moderator', both)).toEqual([]);
  expect(offered('admin', both)).toEqual(['restore']);
});
