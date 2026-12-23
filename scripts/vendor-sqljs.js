// Copies the sql.js browser build into extension/vendor as an ES module.
// MV3 forbids remotely hosted code, so the WASM SQLite engine ships with the
// extension. Re-run after upgrading sql.js: npm run vendor
import { readFileSync, writeFileSync, copyFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(root, 'node_modules', 'sql.js', 'dist');
const out = path.join(root, 'extension', 'vendor');
const version = JSON.parse(readFileSync(path.join(root, 'node_modules', 'sql.js', 'package.json'), 'utf8')).version;
const src = readFileSync(path.join(dist, 'sql-wasm-browser.js'), 'utf8');
// ES modules are strict: sql.js assigns `module = undefined` internally, so
// give it a module-scoped variable to assign to (no global is touched).
writeFileSync(path.join(out, 'sql-wasm.mjs'), `// sql.js ${version} (MIT) browser build, vendored by scripts/vendor-sqljs.js\nvar module;\n${src}\nexport default initSqlJs;\n`);
copyFileSync(path.join(dist, 'sql-wasm-browser.wasm'), path.join(out, 'sql-wasm.wasm'));
copyFileSync(path.join(root, 'node_modules', 'sql.js', 'LICENSE'), path.join(out, 'sql.js-LICENSE'));
console.log(`Vendored sql.js ${version} into extension/vendor`);
