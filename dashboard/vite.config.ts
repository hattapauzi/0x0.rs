import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    // The staff host's policy allows no `data:` address and no inline script.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false,
    license: { fileName: 'licenses.txt' },
  },
});
