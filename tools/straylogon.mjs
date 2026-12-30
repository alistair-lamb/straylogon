#!/usr/bin/env node
// straylogon on the command line: the leads in some sign-in logs, worst first, in the page's own words.
// Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/straylogon
import { readFileSync, statSync } from 'node:fs';
import { parseArgs } from 'node:util';

const HELP = `Usage: straylogon <log>... [options]

Reads the sign-in logs the page reads (Windows .evtx, exports from Splunk and Sentinel, Zeek, Entra ID; also
gzipped) and prints the leads most worth a look. Give it several logs at once and they're scored together.
Nothing leaves this machine.

  -n, --top <n>        how many leads and stories to print (default 10)
  -s, --min-score <s>  medium (40, the default), high (60) or a number from 10 to 100
  -h, --help
  -v, --version

  straylogon dc01.evtx dc02.evtx

For the map, open the page: https://alistair-lamb.github.io/straylogon/dist/straylogon.html
It works offline too. The same file is in this package, at dist/straylogon.html
`;
const fail = (msg) => { process.stderr.write('straylogon: ' + msg + '\n'); process.exit(1); };
// names come from the logs, so keep them from sending codes to the terminal
const clean = (s) => String(s).replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '?');

let args;
try { args = parseArgs({ allowPositionals: true, options: { top: { type: 'string', short: 'n', default: '10' }, 'min-score': { type: 'string', short: 's', default: 'medium' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' } } }); } catch (e) { fail(e.message); }
const { values: opt, positionals: files } = args;
if (opt.version) { process.stdout.write('straylogon ' + JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version + '\n'); process.exit(0); }
if (opt.help) { process.stdout.write(HELP); process.exit(0); }
if (!files.length) { process.stderr.write(HELP); process.exit(2); }
const top = Number(opt.top), min = { medium: 40, high: 60 }[opt['min-score']] || Number(opt['min-score']);
if (!(top >= 1)) fail('--top must be a number, 1 or more');
if (!(min >= 10 && min <= 100)) fail('--min-score is medium, high or a number from 10 to 100');
for (const f of files) { let s; try { s = statSync(f); } catch { fail('can\'t find ' + clean(f)); } if (!s.isFile()) fail(clean(f) + ' isn\'t a file'); }

const { openPaths, Rules, Story } = await import('./node.mjs');
const { log: L, stats } = await openPaths(files);
for (const e of stats.errors) process.stderr.write('straylogon: ' + clean(e.name) + ': ' + clean(e.message) + '\n');
if (!L.n) fail('no sign-in events in there');
const J = Rules.judge(L, {}), convs = [];
for (let i = 0; i < L.convSrc.length; i++) {
  let seen = false; for (let q = L.start[i]; q < L.start[i + 1] && !seen; q++) seen = !(L.flags[L.rows[q]] & 32) && L.hide[L.rows[q]] !== 3;   // the same rows the page leaves out
  if (seen) convs.push({ i, src: L.places[L.convSrc[i]], user: L.accounts[L.convUser[i]], svc: L.places[L.convSvc[i]], key: String(i), first: L.t[L.rows[L.start[i]]] });
}
const leads = Story.leads(convs, J).filter((l) => l.score >= min), told = Story.stories(leads, L, J, min);
const when = (t) => new Date(t * 1000).toISOString().slice(0, 16).replace('T', ' '), some = (l) => (l.length > 3 ? l.slice(0, 3).join(', ') + ' and ' + (l.length - 3) + ' more' : l.join(', '));
const names = new Set(L.accounts), cap = (s) => (names.has(s.split(/[ :]/)[0]) ? s : s[0].toUpperCase() + s.slice(1)), num = (n, one) => n.toLocaleString('en-US') + ' ' + one + (n === 1 ? '' : 's');
const why = (l) => J.tags[l.top.i].filter((g) => g.points > 0).map((g) => Rules.RULES[g.id].name + ' ' + g.points).join(', ');
const out = [num(L.n, 'sign-in event') + ', ' + when(L.t[0]) + ' to ' + when(L.t[L.n - 1]) + ' UTC. ' + (leads.length ? num(leads.length, 'lead') + ' at ' + min + ' or more.' : 'Nothing scores ' + min + ' or more.')];
const list = [
  ...told.stories.map((s) => ({ score: s.score, t0: s.t0, rows: ['A story of ' + s.steps.length + ' leads, from ' + s.from.join(', '), ...s.steps.flatMap((x) => ['  ' + when(x.t0) + '  ' + String(x.lead.score).padStart(3) + '  ' + cap(x.says), ...(x.why ? [' '.repeat(25) + x.why] : [])])] })),
  ...told.rest.map((l) => { const x = Story.facts(l, L, J); return { score: l.score, t0: x.t0, rows: [cap(Story.tell(x)), '  ' + when(x.t0) + '  from ' + some(Array.from(x.srcs)), '  ' + why(l)] }; }),
].sort((a, b) => b.score - a.score || a.t0 - b.t0);
for (const x of list.slice(0, top)) out.push('', String(x.score).padStart(3) + '  ' + clean(x.rows[0]), ...x.rows.slice(1).map((r) => '   ' + clean(r)));
if (list.length > top) out.push('', (list.length - top) + ' more not shown (--top ' + list.length + ' shows them all).');
if (leads.length) out.push('', 'These are leads, not verdicts.');
process.stdout.write(out.join('\n') + '\n');
