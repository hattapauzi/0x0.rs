import { describe, expect, it } from 'vitest';
import { interval, report } from './status-report';
import type { Status } from './types';

const malware = {
  revision: 1, virus: true, rescan_days: 7, clean: 3, never_scanned: 0, overdue: 0,
  too_large: 0, failing: 0, infected: 0, late: false,
};
const nsfw = {
  revision: 1, mode: 'flag', threshold: 0.8, frame_seconds: 1, max_frames: 8, max_bytes: 100,
  scored: 2, flagged: 0, allowed: 0, never_scored: 0, not_checkable: 0, failing: 0,
  failing_here: 0, blocked: 0, late: false,
};
const job = { kind: 'cleanup', last_success: '2026-12-27T10:00:00Z', running: false, waiting_since: null, last_failure: null };
const status = (more: Partial<Status> = {}): Status => ({
  version: '0.7.1', counted_at: '2026-12-27T10:00:00Z', healthy: true, malware, nsfw,
  lists: { flagged: 0, unchecked: 0, blocked: 0 }, storage: { files: 1, bytes: 2048 }, jobs: [job],
  components: [{ name: 'database', state: 'ok', detail: null }], settings: [], ...more,
});
const lines = (rows: { word: string; name: string }[]) => rows.map((r) => `${r.word} ${r.name}`);
const problems = (more: Partial<Status>) => lines(report(status(more)).problems);

describe('status report', () => {
  it('has no problems when all is well', () => {
    expect(problems({})).toEqual([]);
  });

  it.each([true, false])('healthy %s: no NSFW coverage is off, no malware coverage is a problem', (healthy) => {
    const without = report(status({ healthy, nsfw: null }));
    expect(lines(without.fine)).toContain('Off NSFW checks');
    expect(lines(without.problems)).not.toContain('Unknown NSFW coverage');
    expect(problems({ healthy, malware: null })).toContain('Unhealthy Malware scanning');
  });

  it('without a verdict, both missing parts are unknown', () => {
    expect(problems({ healthy: null, nsfw: null, malware: null })).toEqual([
      'Unknown Health', 'Unknown Malware coverage', 'Unknown NSFW coverage',
    ]);
  });

  it('says what is not right, failed components first', () => {
    expect(
      problems({
        healthy: false,
        malware: { ...malware, failing: 1 },
        nsfw: { ...nsfw, late: true },
        components: [
          { name: 'worker', state: 'unknown', detail: null },
          { name: 'scanner', state: 'failed', detail: 'no answer' },
        ],
      }),
    ).toEqual([
      'Failed scanner', 'Unhealthy Checks', 'Unknown worker', 'Unhealthy Malware scanning', 'Unhealthy NSFW checks',
    ]);
  });

  it('does not blame a malware scan that is turned off', () => {
    expect(problems({ malware: { ...malware, virus: false, late: true } })).toEqual([]);
  });

  it('a job fails when its last failure is newer than its last success', () => {
    const failed = (at: string) => [{ ...job, last_failure: { at, failure: 'timeout' } }];
    expect(problems({ jobs: failed('2026-12-27T11:00:00Z') })).toEqual(['Failing Job cleanup']);
    expect(problems({ jobs: failed('2026-12-27T09:00:00Z') })).toEqual([]);
  });

  it('parts that were not read are unknown', () => {
    expect(problems({ components: null as never, jobs: null, storage: null })).toEqual([
      'Unknown Components', 'Unknown Background jobs', 'Unknown Stored files',
    ]);
  });

  it('writes hidden characters of server text out', () => {
    const [row] = report(status({ components: [{ name: 'a\u202e', state: 'failed', detail: 'b\u200b' }] })).problems;
    expect(row).toMatchObject({ name: 'a\\u202e', text: 'b\\u200b' });
  });

  it('reloads after ACCESS_STATUS_SECONDS, or a minute without it', () => {
    const set = (value: string) => interval(status({ settings: [{ name: 'ACCESS_STATUS_SECONDS', value }] }));
    expect(set('5')).toBe(5);
    expect(set('0')).toBe(60);
    expect(set('soon')).toBe(60);
    expect(interval(undefined)).toBe(60);
  });
});
