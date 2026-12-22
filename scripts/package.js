// Build a Chrome Web Store upload: dist/cyber-radar-<version>.zip from
// extension/. Checks before zipping: versions agree, every file referenced by
// the manifest exists, no secrets or dev files are included.
import { readFileSync, readdirSync, statSync, mkdirSync, existsSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ext = path.join(root, 'extension');
const manifest = JSON.parse(readFileSync(path.join(ext, 'manifest.json'), 'utf8'));
const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
const fail = (msg) => { console.error(`package: ${msg}`); process.exit(1); };

if (manifest.version !== pkg.version) fail(`manifest version ${manifest.version} != package.json ${pkg.version}`);
if (manifest.description.length > 132) fail('manifest description is longer than 132 characters');

const files = [];
(function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) walk(p); else files.push(path.relative(ext, p));
  }
})(ext);
const junk = files.filter((f) => /(^|\/)(\.DS_Store|\.env.*|.*\.map|.*\.log)$/.test(f));
const referenced = [manifest.background.service_worker, manifest.action.default_popup, manifest.options_ui.page,
  ...Object.values(manifest.icons), ...Object.values(manifest.action.default_icon)];
for (const f of referenced) if (!files.includes(f)) fail(`manifest references missing file ${f}`);
// Nothing that looks like a real API key may ship.
const KEY_PATTERNS = [/AIza[0-9A-Za-z_-]{35}/, /sk-ant-[0-9A-Za-z_-]{20,}/, /sk-(proj-)?[0-9A-Za-z]{32,}/];
for (const f of files.filter((x) => /\.(js|json|html|mjs)$/.test(x))) {
  const text = readFileSync(path.join(ext, f), 'utf8');
  if (KEY_PATTERNS.some((re) => re.test(text))) fail(`${f} contains something that looks like an API key`);
}

const dist = path.join(root, 'dist');
mkdirSync(dist, { recursive: true });
const out = path.join(dist, `cyber-radar-${manifest.version}.zip`);
if (existsSync(out)) rmSync(out);
execFileSync('zip', ['-q', '-r', '-X', out, '.', ...junk.flatMap((j) => ['-x', j])], { cwd: ext, stdio: 'inherit' });
console.log(`Wrote ${path.relative(root, out)} (${files.length - junk.length} files, ${(statSync(out).size / 1024).toFixed(0)} KB)`);
