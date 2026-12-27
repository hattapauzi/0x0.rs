// node check-licenses.mjs <lock file>... : every locked package needs a licence from licenses.json.
import { readFileSync } from 'node:fs';

const read = (path) => JSON.parse(readFileSync(path, 'utf8'));
const allowed = read(new URL('licenses.json', import.meta.url));
const locks = process.argv.slice(2);
if (locks.length === 0) throw new Error('no lock file given');

for (const lock of locks) {
  const packages = Object.entries(read(lock).packages ?? {}).filter(([path]) => path !== '');
  // An old or broken lock file must not pass by listing nothing.
  if (packages.length === 0) throw new Error(`${lock}: no packages`);
  for (const [path, { license, dev }] of packages) {
    // Only what npm marks as development-only is a tool; anything else may reach the browser.
    const group = dev === true ? 'tools' : 'shipped';
    if (allowed[group].includes(license)) continue;
    const name = path.split('node_modules/').pop();
    const problem = license ? `${license} is not allowed for ${group} packages` : 'no licence';
    console.error(`${lock}: ${name}: ${problem}`);
    process.exitCode = 1;
  }
}
