// Wording and names for the pages, following the terminal interface.
import auditNames from './audit-names.json';
import type { FileDetail, FileSummary, Unchecked } from './types';

function word(words: Record<string, string>, key: string): string | undefined {
  return Object.hasOwn(words, key) ? words[key] : undefined;
}

// The set of src/staff_tui/safe.rs: controls, separators and invisible characters.
const HIDDEN =
  /[\p{Cc}\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/gu;

/** Text from outside with what could hide or reorder it written out, as `\u202e`. */
export function visible(text: string): string {
  // As there, a third and later combining mark on one character is written out: a pile of them paints over rows.
  return text.replace(HIDDEN, written).replace(/(?<=[\p{Mn}\p{Me}]{2})[\p{Mn}\p{Me}]/gu, written);
}

function written(char: string): string {
  const code = char.codePointAt(0)!;
  return code <= 0xffff ? `\\u${code.toString(16).padStart(4, '0')}` : `\\u{${code.toString(16)}}`;
}

/** A name in two parts: the start may be cut off on screen, the ending stays. */
export function nameParts(name: string): [start: string, ending: string] {
  const shown = visible(name);
  const dot = shown.lastIndexOf('.');
  if (dot > 0 && shown.length - dot <= 12) return [shown.slice(0, dot), shown.slice(dot)];
  const chars = Array.from(new Intl.Segmenter().segment(shown), (part) => part.segment);
  if (chars.length <= 16) return [shown, ''];
  return [chars.slice(0, -8).join(''), chars.slice(-8).join('')];
}

/** An RFC 3339 time in the reader's time zone. */
export const when = (at: string) => time(at, 'short');

/** With seconds and the name of the zone. */
export const zoned = (at: string) => time(at, 'long');

function time(at: string, timeStyle: 'short' | 'long'): string {
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) return visible(at);
  return new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle }).format(date);
}

/** The type a file's name gives it, and what it really is where that is something else. */
export function typeLine({ type, really }: FileSummary): string {
  return `${visible(type ?? 'no type')}${really === null ? '' : ` (really ${visible(really)})`}`;
}

const FAILURES: Record<string, string> = {
  'malware scanner': 'Malware scanner gave no answer',
  'malware limit': 'Over the malware scan limit',
  'malware storage': 'Malware scan could not read the stored file',
  'nsfw scorer': 'NSFW scorer gave no answer',
  'nsfw decoder': 'The decoder could not read this file',
  'nsfw unsupported': 'This format cannot be checked for NSFW',
  'nsfw limit': 'Over the NSFW check limit',
  'nsfw storage': 'NSFW check could not read the stored file',
};

function uncheckedReason({ check, failure, retry_at }: Unchecked): string {
  const why = word(FAILURES, `${check} ${failure}`) ?? `Not checked for ${visible(check)}: ${visible(failure)}`;
  return retry_at ? `${why}, next try ${when(retry_at)}` : why;
}

const BLOCKS: Record<string, string> = {
  'scanner malware': 'Malware found, blocked automatically',
  'scanner nsfw': 'NSFW, blocked automatically',
  'manual quarantine': 'Quarantined',
  'manual ban': 'Banned',
};

/** The line under a name that says why the file is on this list. */
export function listReason(list: 'flagged' | 'unchecked' | 'blocked' | 'newest', file: FileSummary): string {
  const block = file.block
    ? (word(BLOCKS, `${file.block.source} ${file.block.kind}`) ?? `Blocked: ${visible(file.block.kind)}`)
    : null;
  const unchecked = file.unchecked.map(uncheckedReason).join('; ');
  const score = file.nsfw_score === null ? null : `NSFW score ${file.nsfw_score.toFixed(2)}`;
  if (list === 'flagged') return score ?? 'Flagged';
  if (list === 'unchecked') return unchecked || 'Not checked';
  if (list === 'blocked') return block ?? 'Blocked';
  if (block) return block;
  if (unchecked) return unchecked;
  if (score) return score;
  if (file.hold_until) return `Held until ${when(file.hold_until)}`;
  if (file.blocked) return 'Blocked';
  return file.stored ? 'Stored' : 'Not stored';
}

export function malwareLine({ malware, scan_failure, clean_at }: Pick<FileDetail, 'malware' | 'scan_failure' | 'clean_at'>): string {
  if (malware) {
    const found = `Malware found: ${visible(malware.detection)}, detected ${when(malware.detected_at)}`;
    return malware.deletes_at ? `${found}; stored copy is deleted ${when(malware.deletes_at)}` : found;
  }
  if (scan_failure) {
    return clean_at ? `Could not be scanned; last clean scan ${when(clean_at)}` : 'Could not be scanned';
  }
  return clean_at ? `Clean at the scan of ${when(clean_at)}` : 'Never scanned';
}

const REFUSALS: Record<string, string> = {
  unsupported: 'This file format has no safe preview.',
  too_large: 'This file is larger than the preview size limit.',
  damaged: 'The decoder could not read this file.',
  not_stored: 'No stored copy of this file remains.',
  malware: 'Files flagged as malware are never previewed.',
  purging: 'This file is being purged and cannot be previewed.',
  disabled: 'Previews are turned off on this server.',
};

export function previewRefusal(reason: string): string {
  return word(REFUSALS, reason) ?? 'Preview is unavailable for this file.';
}

/** An action this page does not know keeps the server's name. */
export function auditName(action: string): string {
  return word(auditNames, action) ?? visible(action);
}
