// Build dist/straylogon.html: one self-contained file with d3, d3-sankey, the EVTX parser, the readers, the rules, the
// viewer and the demo log inlined. Its content security policy lets it run its own scripts, named by their hashes, and
// blocks every network request.
//   node build.mjs            -> with the demo
//   node build.mjs --no-demo  -> without it
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { winevtxScript } from './tools/winevtx.mjs';

const r = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
const safe = (js) => js.replace(/<\/script/gi, '<\\/script');
// the viewer is one block of code, kept in src/app/ as numbered parts by what they do
const app = "/* straylogon viewer: d3 + d3-sankey, no server, no network.\n * Copyright (c) 2026 Alistair Lamb · MIT License */\n{\n  'use strict';\n" +
  readdirSync(new URL('./src/app/', import.meta.url)).filter((f) => f.endsWith('.js')).sort().map((f) => r('./src/app/' + f)).join('\n') + '}\n';
const version = JSON.parse(r('./package.json')).version;
const withDemo = !process.argv.includes('--no-demo');
const demo = withDemo ? readFileSync(new URL('./demo/demo.csv.gz', import.meta.url)).toString('base64') : '';

let html = r('./src/index.html');
const put = (mark, text) => { if (!html.includes('<!--' + mark + '-->')) throw new Error('src/index.html has no ' + mark); html = html.replace('<!--' + mark + '-->', () => text); };
put('D3', '<script>' + safe(r('./vendor/d3/dist/d3.min.js')) + '</script>');
put('SANKEY', '<script>' + safe(r('./vendor/d3-sankey/dist/d3-sankey.min.js')) + '</script>');
put('WINEVTX', safe(winevtxScript()));
for (const m of ['BYTES', 'FIELDS', 'ENTRA', 'COLLECT', 'READERS', 'SESSION', 'RULES', 'FILTEREDIT', 'QUERY', 'VIEWLINK', 'PAGER', 'INTEREST', 'STORY', 'NEXT', 'MAP']) put(m, safe(r('./src/' + m.toLowerCase() + '.js')));
put('APP', safe(app));
put('DEMO', demo);
put('VERSION', version);

const hashes = Array.from(html.matchAll(/<script(?![^>]*type="application)[^>]*>([\s\S]*?)<\/script>/g), (m) => "'sha256-" + createHash('sha256').update(m[1]).digest('base64') + "'");
const csp = ["default-src 'none'", 'script-src ' + hashes.join(' ') + ' blob:', 'worker-src blob:', "style-src 'unsafe-inline'", 'img-src data: blob:', "connect-src 'none'", "form-action 'none'", "base-uri 'none'"].join('; ');
put('CSP', '<meta http-equiv="Content-Security-Policy" content="' + csp + '">');

mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
writeFileSync(new URL('./dist/straylogon.html', import.meta.url), html);
console.log('dist/straylogon.html', version, (html.length / 1024).toFixed(0) + ' KB', withDemo ? '(with demo)' : '(no demo)');
