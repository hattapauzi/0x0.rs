import { afterEach, expect, test } from 'vitest';
import { closeSession, openSession } from './api';
import { mention } from './session';

const me = { account_id: 'account', csrf_token: 'a' };

afterEach(() => void closeSession());

test('a change is not mentioned while its session is live, as after a lost connection', () => {
  openSession('a');
  expect(mention(me, 'Quarantine')).toBeNull();
});

test('a change is mentioned once its session has ended, also when another has begun', () => {
  openSession('a');
  closeSession();
  expect(mention(me, 'Quarantine')).toEqual({ account: 'account', change: 'Quarantine' });
  openSession('b');
  expect(mention(me, 'Quarantine')).toEqual({ account: 'account', change: 'Quarantine' });
});
