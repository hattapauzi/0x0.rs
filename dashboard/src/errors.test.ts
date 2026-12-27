import { describe, expect, test } from 'vitest';
import { ApiError, type ErrorKind } from './errors';

const kinds: ErrorKind[] = ['offline', 'unknown', 'signed-out', 'forbidden', 'gone', 'conflict', 'busy', 'invalid'];

describe('ApiError', () => {
  test('each kind has its own sentence', () => {
    const sentences = kinds.map((kind) => new ApiError(kind).message);
    expect(new Set(sentences).size).toBe(kinds.length);
    for (const sentence of sentences) expect(sentence).toMatch(/^[A-Z].*\.$/);
  });

  test("carries the server's reason and wait", () => {
    const error = new ApiError('busy', 'too many requests', 7);
    expect(error.message).toContain('Reason: too many requests.');
    expect(error.message).toContain('Try again in 7 s.');
    expect(error).toMatchObject({ kind: 'busy', reason: 'too many requests', retryAfter: 7 });
  });

  test('an unknown result never suggests trying again', () => {
    const error = new ApiError('unknown', 'service unavailable', 5);
    expect(error.message).toContain('Reason: service unavailable.');
    expect(error.message).not.toContain('Try again');
    expect(error.retryAfter).toBeUndefined();
  });
});
