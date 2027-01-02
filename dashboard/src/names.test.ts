import { afterEach, expect, test, vi } from 'vitest';
import { auditName, listReason, malwareLine, nameParts, previewRefusal, typeLine, visible, when } from './names';
import type { FileSummary } from './types';

afterEach(() => vi.unstubAllEnvs());

const file: FileSummary = {
  subject: 's',
  name: 'a.jpg',
  stored_since: null,
  size: 1,
  kind: null,
  type: 'jpg',
  really: null,
  blocked: false,
  stored: true,
  hold_until: null,
  link_count: 1,
  restriction_count: 0,
  nsfw_score: null,
  unchecked: [],
  block: null,
};
const at = '2026-01-26T23:30:33.123456+00:00';

test('dates are in the reader’s time zone', () => {
  vi.stubEnv('TZ', 'UTC');
  expect(when(at)).toBe('26 Jan 2026, 23:30');
  vi.stubEnv('TZ', 'Asia/Tokyo');
  expect(when(at)).toBe('27 Jan 2026, 08:30');
  expect(when('soon')).toBe('soon');
});

test('a name keeps its ending', () => {
  expect(nameParts('holiday.beach.jpg')).toEqual(['holiday.beach', '.jpg']);
  expect(nameParts(`${'a'.repeat(196)}.jpg`)).toEqual(['a'.repeat(196), '.jpg']);
  expect(nameParts('README')).toEqual(['README', '']);
  expect(nameParts('.gitignore')).toEqual(['.gitignore', '']);
  expect(nameParts('a'.repeat(200))).toEqual(['a'.repeat(192), 'a'.repeat(8)]);
  // An "extension" too long to show whole must not stop the name from being cut.
  expect(nameParts(`x.${'b'.repeat(100)}`)).toEqual([`x.${'b'.repeat(92)}`, 'b'.repeat(8)]);
  // A letter and its marks stay together.
  expect(nameParts('é'.repeat(20))[1]).toBe('é'.repeat(8));
});

test('controls in a name are shown, not obeyed', () => {
  expect(visible('evil\u202Egpj.exe')).toBe('evil\\u202egpj.exe');
  expect(nameParts('evil\u202Egpj.exe')).toEqual(['evil\\u202egpj', '.exe']);
  expect(visible('a\nb\u{e0001}')).toBe('a\\u000ab\\u{e0001}');
  expect(visible('صورة <b>.png')).toBe('صورة <b>.png');
});

test('a third and later combining mark is written out, as in the terminal', () => {
  expect(visible('e\u0301\u0302\u0303\u0304x\u0301')).toBe('e\u0301\u0302\\u0303\\u0304x\u0301');
});

test('why a file is on each list', () => {
  expect(listReason('flagged', { ...file, nsfw_score: 0.9 })).toBe('NSFW score 0.90');
  expect(listReason('flagged', file)).toBe('Flagged');

  const block = (source: string, kind: string) => ({ ...file, blocked: true, block: { source, kind, created_at: at } });
  expect(listReason('blocked', block('scanner', 'malware'))).toBe('Malware found, blocked automatically');
  expect(listReason('blocked', block('scanner', 'nsfw'))).toBe('NSFW, blocked automatically');
  expect(listReason('blocked', block('manual', 'quarantine'))).toBe('Quarantined');
  expect(listReason('blocked', block('manual', 'ban'))).toBe('Banned');
  expect(listReason('blocked', block('manual', 'constructor'))).toBe('Blocked: constructor');
  expect(listReason('blocked', { ...file, blocked: true })).toBe('Blocked');

  const unchecked = (check: string, failure: string, retry_at: string | null = null) => ({ check, failure, retry_at });
  const one = (check: string, failure: string) => listReason('unchecked', { ...file, unchecked: [unchecked(check, failure)] });
  expect(one('malware', 'scanner')).toBe('Malware scanner gave no answer');
  expect(one('malware', 'limit')).toBe('Over the malware scan limit');
  expect(one('malware', 'storage')).toBe('Malware scan could not read the stored file');
  expect(one('nsfw', 'scorer')).toBe('NSFW scorer gave no answer');
  expect(one('nsfw', 'decoder')).toBe('The decoder could not read this file');
  expect(one('nsfw', 'unsupported')).toBe('This format cannot be checked for NSFW');
  expect(one('nsfw', 'limit')).toBe('Over the NSFW check limit');
  expect(one('nsfw', 'storage')).toBe('NSFW check could not read the stored file');
  expect(one('nsfw', 'toString')).toBe('Not checked for nsfw: toString');
  vi.stubEnv('TZ', 'UTC');
  expect(
    listReason('unchecked', { ...file, unchecked: [unchecked('malware', 'scanner', at), unchecked('nsfw', 'scorer')] }),
  ).toBe('Malware scanner gave no answer, next try 26 Jan 2026, 23:30; NSFW scorer gave no answer');

  expect(listReason('newest', { ...file, nsfw_score: 0.5 })).toBe('NSFW score 0.50');
  expect(listReason('newest', { ...file, hold_until: at })).toBe('Held until 26 Jan 2026, 23:30');
  expect(listReason('newest', file)).toBe('Stored');
  expect(listReason('newest', { ...file, stored: false })).toBe('Not stored');
});

test('the malware line never guesses', () => {
  vi.stubEnv('TZ', 'UTC');
  const none = { malware: null, scan_failure: null, clean_at: null };
  const failure = { failure: 'scanner', retry_at: null };
  const found = { detection: 'Eicar\u202E', detected_at: at, deletes_at: null };
  expect(malwareLine({ ...none, malware: found, scan_failure: failure, clean_at: at })).toBe(
    'Malware found: Eicar\\u202e, detected 26 Jan 2026, 23:30',
  );
  expect(malwareLine({ ...none, malware: { ...found, detection: 'X', deletes_at: at } })).toBe(
    'Malware found: X, detected 26 Jan 2026, 23:30; stored copy is deleted 26 Jan 2026, 23:30',
  );
  expect(malwareLine({ ...none, scan_failure: failure })).toBe('Could not be scanned');
  expect(malwareLine({ ...none, scan_failure: failure, clean_at: at })).toBe(
    'Could not be scanned; last clean scan 26 Jan 2026, 23:30',
  );
  expect(malwareLine({ ...none, clean_at: at })).toBe('Clean at the scan of 26 Jan 2026, 23:30');
  expect(malwareLine(none)).toBe('Never scanned');
});

test('preview refusals in the words of the terminal interface', () => {
  expect(previewRefusal('unsupported')).toBe('This file format has no safe preview.');
  expect(previewRefusal('too_large')).toBe('This file is larger than the preview size limit.');
  expect(previewRefusal('damaged')).toBe('The decoder could not read this file.');
  expect(previewRefusal('not_stored')).toBe('No stored copy of this file remains.');
  expect(previewRefusal('malware')).toBe('Files flagged as malware are never previewed.');
  expect(previewRefusal('purging')).toBe('This file is being purged and cannot be previewed.');
  expect(previewRefusal('disabled')).toBe('Previews are turned off on this server.');
  expect(previewRefusal('constructor')).toBe('Preview is unavailable for this file.');
});

test('audit actions have readable names, unknown ones keep the server’s', () => {
  expect(auditName('content_quarantine')).toBe('file quarantined');
  expect(auditName('something_new')).toBe('something_new');
  expect(auditName('constructor')).toBe('constructor');
});

test('a type says when the content is something else', () => {
  expect(typeLine(file)).toBe('jpg');
  expect(typeLine({ ...file, really: 'zip' })).toBe('jpg (really zip)');
});
