import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test } from 'vitest';
import { ImpactText } from './action-panel';
import type { Alias, Impact } from './types';

const alias = (n: number, name: string): Alias => ({
  subject: `s${n}`,
  content_subject: 'c',
  id: `id${n}`,
  extension: '.txt',
  canonical_name: name,
  state: 'active',
  restricted: false,
  expires_at: null,
});

test('what a network action would do, with the first names as text', () => {
  const impact: Impact = {
    confirmation: 'c',
    expires_at: '2027-01-01T00:05:00+00:00',
    affected: {
      targets: ['a'],
      aliases: ['<b>x</b>', 'a\u202eb', 'three', 'four', 'five', 'six'].map((name, n) => alias(n, name)),
      alias_count: 6,
      more: true,
    },
    scope: 'link',
    reversible: true,
    permanent: true,
    rename_bypass: true,
    irreversible: [],
    deadlines: { hold_until: null, content: [] },
    future_uploads: 'same_name_and_bytes_blocked',
    requires_bulk_consent: true,
  };
  const html = renderToStaticMarkup(<ImpactText target={{ network: 'n' }} impact={impact} />);
  expect(html).toContain('only the first 100 links are included');
  expect(html).toContain('Only the chosen links.');
  expect(html).toContain('&lt;b&gt;x&lt;/b&gt;');
  expect(html).toContain('a\\u202eb');
  expect(html).not.toContain('six');
  expect(html).toContain('and 1 more');
});
