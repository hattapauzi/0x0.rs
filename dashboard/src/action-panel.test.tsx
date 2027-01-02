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
  short: null,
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
  expect(html).toContain('only its oldest 100 that are not yet blocked this way are included');
  expect(html).toContain('Only the chosen links.');
  expect(html).toContain('&lt;b&gt;x&lt;/b&gt;');
  expect(html).toContain('a\\u202eb');
  expect(html).not.toContain('six');
  expect(html).toContain('and 1 more');
});

test('each affected link says its state and expiry', () => {
  const links = [
    { ...alias(1, 'old'), expires_at: '2000-01-01T00:00:00+00:00' },
    { ...alias(2, 'new'), expires_at: '2999-01-01T00:00:00+00:00' },
    { ...alias(3, 'gone'), state: 'removed', restricted: true },
  ];
  const impact: Impact = {
    confirmation: 'c',
    expires_at: '2027-01-01T00:05:00+00:00',
    affected: { targets: ['a'], aliases: links, alias_count: 3, more: false },
    scope: 'digest',
    reversible: true,
    permanent: true,
    rename_bypass: false,
    irreversible: [],
    deadlines: { hold_until: null, content: [] },
    future_uploads: 'identical_bytes_blocked',
    requires_bulk_consent: false,
  };
  const html = renderToStaticMarkup(<ImpactText target={{ files: ['a'] }} impact={impact} />);
  expect(html).toContain('(expired 1 Jan 2000');
  expect(html).toContain('(active, expires 1 Jan 2999');
  expect(html).toContain('(removed, restricted)');
});
