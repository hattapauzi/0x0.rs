export type ErrorKind =
  | 'offline'
  | 'unknown'
  | 'signed-out'
  | 'forbidden'
  | 'gone'
  | 'conflict'
  | 'busy'
  | 'invalid';

const sentences: Record<ErrorKind, string> = {
  offline: 'The server cannot be reached.',
  unknown: 'The result is unknown: the change may or may not have been made.',
  'signed-out': 'Your session has ended.',
  forbidden: 'You are not allowed to do this.',
  gone: 'Not found. It may have been removed.',
  conflict: 'The server refused this because of how things stand now.',
  busy: 'The server is busy or limiting requests.',
  invalid: 'The server did not accept the request.',
};

export class ApiError extends Error {
  readonly kind: ErrorKind;
  readonly reason?: string;
  readonly retryAfter?: number;

  constructor(kind: ErrorKind, reason?: string, retryAfter?: number) {
    // A wait would invite repeating a change that may have been made.
    if (kind === 'unknown') retryAfter = undefined;
    let message = sentences[kind];
    if (reason) message += ` Reason: ${reason}.`;
    if (retryAfter !== undefined) message += ` Try again in ${retryAfter} s.`;
    super(message);
    this.name = 'ApiError';
    this.kind = kind;
    this.reason = reason;
    this.retryAfter = retryAfter;
  }
}
