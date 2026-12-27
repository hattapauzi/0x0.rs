// A file's preview, asked for by a click and only then. Pictures arrive blurred.
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { ApiError, api } from './api';
import { offset } from './format';
import { previewRefusal, visible } from './names';
import type { Preview as Answer, PreviewPicture } from './types';
import './preview.css';

export const bytes = (base64: string) => Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));

/** As the terminal interface shows text: the lines stay, anything hidden in one is written out. */
export const plain = (text: string) =>
  text
    .split('\n')
    .map((line) => visible(line.replace(/\r$/, '').replaceAll('\t', '    ')))
    .join('\n');

export function caption(pictures: PreviewPicture[], at: number): string {
  const { at_ms, background } = pictures[at]!;
  const text = [
    pictures.length > 1 ? `picture ${at + 1} of ${pictures.length}` : '',
    // A still picture has one time, zero, which says nothing.
    pictures.some((picture) => picture.at_ms > 0) ? `at ${offset(at_ms)}` : '',
    background ? `on ${background}` : '',
  ]
    .filter(Boolean)
    .join(', ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Another file is another component: closed, blurred, and the running request aborted. */
export function Preview({ subject }: { subject: string }) {
  return <OneFile key={subject} subject={subject} />;
}

function OneFile({ subject }: { subject: string }) {
  const [answer, setAnswer] = useState<Answer>();
  const [problem, setProblem] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const running = useRef<AbortController>(null);
  const box = useRef<HTMLElement>(null);

  useEffect(() => () => running.current?.abort(), []);

  async function show() {
    if (running.current) return;
    const mine = (running.current = new AbortController());
    setBusy(true);
    setProblem(undefined);
    setAnswer(undefined);
    try {
      const found = await api.ask<Answer>('POST', `/files/${subject}/preview`, {}, mine.signal);
      if (mine.signal.aborted) return;
      setAnswer(found);
    } catch (error) {
      if (mine.signal.aborted) return;
      setProblem(error as ApiError);
    }
    running.current = null;
    setBusy(false);
  }

  // The button that had the focus is gone. Never to "Remove blur": a held Enter would press it.
  useEffect(() => {
    const now = document.activeElement;
    if ((answer || problem) && (now === document.body || box.current!.contains(now))) box.current!.focus({ preventScroll: true });
  }, [answer, problem]);

  const refused = problem?.kind === 'conflict';
  const empty = answer?.kind === 'pictures' && answer.pictures.length === 0;

  return (
    <section ref={box} className="preview" tabIndex={-1} aria-label="Preview">
      <h2>Preview</h2>
      {!answer && !refused && <p>Previews start blurred. Opening one is recorded in the audit log.</p>}
      {problem && <p role="alert">{refused ? previewRefusal(problem.reason ?? '') : problem.message}</p>}
      {empty && (
        <p role="status">
          {answer.complete ? 'There are no pictures to show.' : 'The preview is incomplete: time ran out before the first picture.'}
        </p>
      )}
      {(!answer || empty) && !refused && (
        <button className="btn" disabled={busy} onClick={() => void show()}>
          Show preview
        </button>
      )}
      {busy && <p role="status">Loading the preview…</p>}
      {answer?.kind === 'text' && (
        <>
          {answer.truncated && <p>Shortened: only the start of the text is shown.</p>}
          <pre tabIndex={0} aria-label="Text of the file">
            {plain(answer.text)}
          </pre>
        </>
      )}
      {answer?.kind === 'pictures' && !empty && <Pictures pictures={answer.pictures} complete={answer.complete} />}
    </section>
  );
}

function Pictures({ pictures, complete }: { pictures: PreviewPicture[]; complete: boolean }) {
  const [clear, setClear] = useState(false);
  const [at, setAt] = useState(0);
  const text = caption(pictures, at);
  return (
    <>
      {!complete && <p>The preview is incomplete: not every picture could be made.</p>}
      {/* The stage is never lower than the button it replaces, so that a second click lands on it. */}
      <div className={clear ? 'shot' : 'shot blurred'}>
        <Picture key={at} picture={pictures[at]!} clear={clear} />
      </div>
      {text && <p role="status">{text}</p>}
      <div className="controls">
        {/* The second click of a double click may blur, never unblur. */}
        <button className="btn" onClick={(event) => (clear || event.detail < 2) && setClear(!clear)}>
          {clear ? 'Blur again' : 'Remove blur'}
        </button>
        {pictures.length > 1 && (
          <>
            <button className="btn" disabled={at === 0} onClick={() => setAt(at - 1)}>
              Previous picture
            </button>
            <button className="btn" disabled={at === pictures.length - 1} onClick={() => setAt(at + 1)}>
              Next picture
            </button>
          </>
        )}
      </div>
    </>
  );
}

// The blur is on the stage before this gets its address, so no frame shows it clear.
function Picture({ picture, clear }: { picture: PreviewPicture; clear: boolean }) {
  const image = useRef<HTMLImageElement>(null);
  useLayoutEffect(() => {
    const address = URL.createObjectURL(new Blob([bytes(picture.jpeg)], { type: 'image/jpeg' }));
    image.current!.src = address;
    return () => URL.revokeObjectURL(address);
  }, [picture]);
  // At most twice its size, and narrower where the screen is.
  return (
    <img
      ref={image}
      width={2 * picture.width}
      height={2 * picture.height}
      alt={`Preview picture${clear ? '' : ', blurred'}`}
      draggable={false}
      // Set here too: without the stylesheet the picture must not show clear under this label.
      style={clear ? undefined : { filter: 'blur(28px)', pointerEvents: 'none' }}
    />
  );
}
