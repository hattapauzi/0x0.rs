import { createRoot } from 'react-dom/client';
import { SessionProvider } from './session';
import { Shell } from './shell';

createRoot(document.getElementById('root')!).render(
  <SessionProvider>
    <Shell />
  </SessionProvider>,
);
