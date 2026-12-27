import { expect, test } from 'vitest';
import { offset, size } from './format';

test('sizes are binary units, never 1024 of one', () => {
  expect(size(0)).toBe('0 bytes');
  expect(size(1)).toBe('1 byte');
  expect(size(1023)).toBe('1023 bytes');
  expect(size(1024)).toBe('1 KiB');
  expect(size(1536)).toBe('1.5 KiB');
  expect(size(840 * 1024)).toBe('840 KiB');
  expect(size(1024 * 1024 - 1)).toBe('1 MiB');
  expect(size(2.1 * 1024 * 1024)).toBe('2.1 MiB');
  expect(size(41 * 1024 * 1024 + 1)).toBe('41 MiB');
  expect(size(3 * 1024 ** 3)).toBe('3 GiB');
});

test('times within a video read as a clock', () => {
  expect(offset(0)).toBe('0:00');
  expect(offset(65_900)).toBe('1:05');
  expect(offset(3_600_000 + 5_000)).toBe('1:00:05');
});
