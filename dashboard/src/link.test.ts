import { expect, test } from 'vitest';
import { parseLink } from './link';

// The cases of `file_find_resolves_links_locally` in tests/staff_cli.rs.
const name = `${'a1'.repeat(32)}.txt`;

test('a public URL or <id><ext> gives the link name', () => {
  expect(parseLink(name)).toBe(name);
  expect(parseLink(`https://public.invalid/${name}`)).toBe(name);
  expect(parseLink(`http://public.invalid:8080/${name}`)).toBe(name);
  // The terminal interface trims what was pasted.
  expect(parseLink(`  https://public.invalid/${name}\n`)).toBe(name);
  expect(parseLink('f'.repeat(64))).toBe('f'.repeat(64));
  expect(parseLink(`${'f'.repeat(64)}.tar.gz`)).toBe(`${'f'.repeat(64)}.tar.gz`);
});

test('anything else is refused', () => {
  for (const bad of [
    '',
    'not-a-link',
    `https://public.invalid/x/${name}`,
    `https://public.invalid/${name}?x=1`,
    `https://public.invalid/${name}#x`,
    `https://public.invalid/${name}?`,
    `https://public.invalid/${name}#`,
    `ftp://public.invalid/${name}`,
    `${name}&limit=1`,
    `${name}?`,
    `https://`,
    'A'.repeat(64),
    `${'a'.repeat(64)}.123456789`,
    `${'a'.repeat(64)}txt`,
    `public.invalid/${name}`,
  ]) {
    expect(parseLink(bad), bad).toBeNull();
  }
});

test('a short link is a type and a code', () => {
  for (const short of ['mp4/4uhD_5ct-8x', 'tar.gz/a-_______-9']) {
    expect(parseLink(short)).toBe(short);
    expect(parseLink(`https://public.invalid/${short}`)).toBe(short);
  }
  for (const bad of ['mp4/4uhD_5ct-8', 'mp4/-uhD_5ct-8x', 'mp4/4uhD_5ct-8_', '/4uhD_5ct-8x', 'a/mp4/4uhD_5ct-8x']) {
    expect(parseLink(bad), bad).toBeNull();
  }
});

test('an imported extension may have _ and -', () => {
  const id = 'f'.repeat(64);
  expect(parseLink(`${id}._abcdefg`)).toBe(`${id}._abcdefg`);
  expect(parseLink(`${id}.ab_cd-e`)).toBe(`${id}.ab_cd-e`);
  for (const bad of ['.abcdefghi', '.a b', '.a%20', '_abc', '-']) {
    expect(parseLink(id + bad), bad).toBeNull();
  }
});
