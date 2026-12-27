// What the Status page says, as src/staff_tui/status.rs: what is wrong comes first, in words.
import { size } from './format';
import { visible, when } from './names';
import type { Status } from './types';

export interface Row {
  word: 'OK' | 'Off' | 'Failed' | 'Unhealthy' | 'Failing' | 'Unknown';
  name: string;
  text: string;
}

export function interval(status: Status | undefined): number {
  const seconds = Number(status?.settings.find((s) => s.name === 'ACCESS_STATUS_SECONDS')?.value);
  return seconds > 0 ? seconds : 60;
}

function counts(values: object, keys: string[]): string {
  return keys
    .map((key) => {
      const value = (values as Record<string, unknown>)[key];
      const shown = value === null ? 'unknown' : typeof value === 'boolean' ? (value ? 'yes' : 'no') : visible(String(value));
      return `${key.replaceAll('_', ' ')} ${shown}`;
    })
    .join(', ');
}

export function report(status: Status): { problems: Row[]; fine: Row[] } {
  const problems: Row[] = [];
  const fine: Row[] = [];
  const add = (word: Row['word'], name: string, text = '') =>
    (word === 'OK' || word === 'Off' ? fine : problems).push({ word, name, text });
  const { healthy, malware, nsfw } = status;

  if (healthy === true) add('OK', 'Health');
  else if (healthy === false) add('Unhealthy', 'Checks', 'Malware or NSFW checks');
  else add('Unknown', 'Health');

  if (!status.components) add('Unknown', 'Components');
  for (const { name, state, detail } of status.components ?? []) {
    const row = { name: visible(name), text: visible(detail ?? '') };
    if (state === 'ok') add('OK', row.name, row.text);
    else if (state === 'off') add('Off', row.name, row.text);
    else if (state === 'failed') problems.unshift({ word: 'Failed', ...row });
    else add('Unknown', row.name, row.text);
  }

  // A missing part beside a verdict was read and is not set up; without one it was not read.
  const read = typeof healthy === 'boolean';
  if (malware) {
    const wrong = malware.virus && (malware.failing > 0 || malware.late);
    add(
      wrong ? 'Unhealthy' : 'OK',
      'Malware scanning',
      counts(malware, ['virus', 'clean', 'never_scanned', 'overdue', 'too_large', 'failing', 'infected', 'late', 'rescan_days', 'revision']),
    );
  } else if (read) {
    add('Unhealthy', 'Malware scanning', 'No scan policy is stored (run `0x0 policy apply`).');
  } else {
    add('Unknown', 'Malware coverage');
  }
  if (nsfw) {
    add(
      nsfw.failing_here > 0 || nsfw.late ? 'Unhealthy' : 'OK',
      'NSFW checks',
      counts(nsfw, [
        'mode', 'threshold', 'scored', 'flagged', 'allowed', 'never_scored', 'not_checkable', 'failing',
        'failing_here', 'blocked', 'late', 'frame_seconds', 'max_frames', 'max_bytes', 'revision',
      ]),
    );
  } else if (read) {
    add('Off', 'NSFW checks');
  } else {
    add('Unknown', 'NSFW coverage');
  }

  if (!status.jobs) add('Unknown', 'Background jobs');
  for (const job of status.jobs ?? []) {
    const parts = [
      `last success ${job.last_success ? when(job.last_success) : 'never'}`,
      `running ${job.running ? 'yes' : 'no'}`,
    ];
    if (job.waiting_since) parts.push(`waiting since ${when(job.waiting_since)}`);
    const failure = job.last_failure;
    if (failure) parts.push(`last failure ${when(failure.at)}: ${visible(failure.failure)}`);
    // Without a success, any failure is the newer one.
    const failing = failure !== null && !(Date.parse(job.last_success ?? '') >= Date.parse(failure.at));
    add(failing ? 'Failing' : 'OK', `Job ${visible(job.kind)}`, parts.join(', '));
  }

  if (status.storage) add('OK', 'Stored files', `${status.storage.files} files, ${size(status.storage.bytes)}`);
  else add('Unknown', 'Stored files');
  return { problems, fine };
}
