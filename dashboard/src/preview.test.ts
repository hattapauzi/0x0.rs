import { expect, test } from 'vitest';
import { bytes, caption, plain } from './preview';
import type { PreviewPicture } from './types';

const picture = (at_ms: number, background: PreviewPicture['background'] = null) => ({ at_ms, background, width: 1, height: 1, jpeg: '' });

test('base64 becomes the same bytes', () => {
  expect([...bytes('/9j/AAE=')]).toEqual([0xff, 0xd8, 0xff, 0x00, 0x01]);
});

test('a caption names the place, the time in a video and the version of a transparent picture', () => {
  expect(caption([picture(0)], 0)).toBe('');
  expect(caption([picture(0, 'white'), picture(0, 'black')], 1)).toBe('Picture 2 of 2, on black');
  expect(caption([picture(0), picture(65_000)], 0)).toBe('Picture 1 of 2, at 0:00');
  expect(caption([picture(65_000)], 0)).toBe('At 1:05');
});

test('text keeps its lines and writes out what could hide or reorder it', () => {
  expect(plain('a\r\n\tb <img>\n\u202ec\u0007\r')).toBe('a\n    b <img>\n\\u202ec\\u0007');
});
