// Packs the page, its styles, scripts and the WebAssembly engine into one HTML file that needs no network.
// Usage: node build.mjs WASM_BINDGEN_DIR OUTPUT.html
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const [bindgen, output] = process.argv.slice(2);
const here = new URL('.', import.meta.url);
const text = (f) => readFileSync(new URL(f, here), 'utf8').replace(/\r\n/g, '\n');
const hash = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;

const style = text('style.css');
const app = text('app.js');
const worker = `${readFileSync(`${bindgen}/hexad_engine.js`, 'utf8')}\n${text('worker.js')}`;
const wasm = gzipSync(readFileSync(`${bindgen}/hexad_engine_bg.wasm`), { level: 9 }).toString('base64');
for (const [name, s] of Object.entries({ style, app, worker })) {
  if (/<\/(script|style)/i.test(s)) throw new Error(`${name} contains a closing tag and cannot be inlined`);
}

const csp = [
  "default-src 'none'",
  `script-src ${hash(app)} 'wasm-unsafe-eval'`,
  'worker-src blob:',
  `style-src ${hash(style)}`,
  "img-src data:",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join('; ');

const parts = { CSP: csp, STYLE: style, APP: app, WORKER: worker, WASM: wasm };
const html = text('index.html').replace(/\{\{(\w+)\}\}/g, (_, k) => parts[k]);
writeFileSync(output, html);
console.log(`${output}: ${(html.length / 1048576).toFixed(1)} MB`);
