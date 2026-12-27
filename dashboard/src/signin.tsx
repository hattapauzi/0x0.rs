import { useState, type FormEvent } from 'react';
import type { ApiError } from './errors';

interface Props {
  signIn(name: string, password: string): Promise<void>;
  ended: boolean;
  signingOut: boolean;
  /** Set when signing out failed. */
  retrySignOut?: () => void;
}

export function SignIn({ signIn, ended, signingOut, retrySignOut }: Props) {
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    setBusy(true);
    setProblem(undefined);
    try {
      await signIn(String(fields.get('name')), String(fields.get('password')));
    } catch (error) {
      const { kind, message } = error as ApiError;
      setProblem(kind === 'signed-out' ? 'Wrong name or password.' : message);
      (form.elements.namedItem('password') as HTMLInputElement).value = '';
      setBusy(false);
    }
  }

  return (
    <main className="page signin">
      <h1>Sign in</h1>
      {ended && <p role="status">Your session has ended. Sign in again.</p>}
      {retrySignOut && (
        <div role="alert">
          <p>Signing out failed, so the session may still be active on the server.</p>
          <button className="btn" onClick={retrySignOut}>
            Try signing out again
          </button>
        </div>
      )}
      {/* post, so that a form sent without the script never puts the password into an address */}
      <form method="post" onSubmit={submit}>
        <label>
          Name
          <input name="name" autoComplete="username" autoCapitalize="none" required />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        {problem && <p role="alert">{problem}</p>}
        <button className="btn main" disabled={busy || signingOut}>
          Sign in
        </button>
      </form>
    </main>
  );
}
