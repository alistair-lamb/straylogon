// The built page: one file, its parts all there, and a policy that lets it run itself and reach nothing.
const test = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), path = require('node:path'), vm = require('node:vm'), { createHash } = require('node:crypto');
const root = path.join(__dirname, '..'), html = fs.readFileSync(path.join(root, 'dist/straylogon.html'), 'utf8'), dir = path.join(root, 'src/app');
test('the viewer\'s parts join into one block that compiles, and are in the page', () => {
  const parts = fs.readdirSync(dir).filter((f) => f.endsWith('.js')).sort().map((f) => fs.readFileSync(path.join(dir, f), 'utf8'));
  assert.doesNotThrow(() => new vm.Script('{\n' + parts.join('\n') + '}\n'));
  for (const p of parts) assert.ok(html.includes(p.replace(/<\/script/gi, '<\\/script')), 'dist is out of date: run npm run build');
});
test('the policy blocks every request, and names each script by its hash', () => {
  const csp = /Content-Security-Policy" content="([^"]+)"/.exec(html)[1];
  for (const x of ["default-src 'none'", "connect-src 'none'", "form-action 'none'"]) assert.ok(csp.includes(x), x);
  assert.ok(!/script-src[^;]*unsafe/.test(csp));
  const scripts = Array.from(html.matchAll(/<script(?![^>]*type="application)[^>]*>([\s\S]*?)<\/script>/g));
  assert.ok(scripts.length >= 5);
  for (const m of scripts) assert.ok(csp.includes(createHash('sha256').update(m[1]).digest('base64')));
});
test('nothing in it asks for anything from outside', () => {
  assert.ok(!/<(link|img|iframe|script|object|embed)[^>]+(src|href)=/i.test(html.replace(/<script[\s\S]*?<\/script>/g, '')));
  const own = fs.readdirSync(path.join(root, 'src')).filter((f) => f.endsWith('.js')).map((f) => fs.readFileSync(path.join(root, 'src', f), 'utf8')).join('') + fs.readdirSync(dir).map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('');
  assert.ok(!/\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts/.test(own));
});
