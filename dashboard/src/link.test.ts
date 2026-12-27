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
