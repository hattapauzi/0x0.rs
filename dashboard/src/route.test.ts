import { describe, expect, test } from 'vitest';
import { parse, path, type Route } from './route';

const id = '0191e3a4-7b1c-7d2e-9f00-0123456789ab';

describe('route', () => {
  const addresses: [string, Route][] = [
    ['/review/flagged', { page: 'review', list: 'flagged' }],
    ['/review/unchecked', { page: 'review', list: 'unchecked' }],
    ['/review/blocked', { page: 'review', list: 'blocked' }],
    [`/review/blocked/${id}`, { page: 'review', list: 'blocked', subject: id }],
    ['/files', { page: 'files' }],
    [`/files/${id}`, { page: 'files', subject: id }],
    ['/networks', { page: 'networks' }],
    [`/networks/${id}`, { page: 'networks', id }],
    ['/audit', { page: 'audit' }],
    ['/status', { page: 'status' }],
    ['/accounts', { page: 'accounts' }],
    ['/tokens', { page: 'tokens' }],
  ];

  test.each(addresses)('%s back and forth', (address, route) => {
    expect(parse(address)).toEqual(route);
    expect(path(route)).toBe(address);
  });

  test.each(['/', '/review', '/nope', '/files/a/b', '/files/', '/files/..%2F..', '/review/other', '/audit/x', '//evil.example'])(
    '%s leads to Review',
    (address) => {
      expect(parse(address)).toEqual({ page: 'review', list: 'flagged' });
    },
  );
});
