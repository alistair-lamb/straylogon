// Los Alamos' public sign-in logs (CC0, csr.lanl.gov/data), scored against the 2015 set's red team list, or made readable for the page.
//
// The test, in one command. Download auth.txt.gz and redteam.txt.gz from https://csr.lanl.gov/data/cyber1/ and run:
//   node tools/lanl.mjs test auth.txt.gz redteam.txt.gz
// It scores the days up to the red team's busiest one, then a week more, without unpacking anything to disk, and prints
// counts only: no account or machine is named. --from 1 --to 9 scores those days instead. Needs Node, a few GB of memory
// and a few minutes.
//
// To try other thresholds without the 7 GB file, pack those days. It's the same rows, in one small file the test reads too:
//   node tools/lanl.mjs pack auth.txt.gz redteam.txt.gz lanl-days.bin.gz
//   node tools/lanl.mjs test lanl-days.bin.gz
//
// For the page:
//   zcat auth.txt.gz        | node tools/lanl.mjs 2015 --from 8 --to 9 > lanl2015.jsonl
//   bzcat wls_day-0[1-5].bz2 | node tools/lanl.mjs 2017 > lanl2017.jsonl
//
// Both sets count seconds from an undisclosed start, written here as 2000-01-01. Days are 1, 2, 3...
// 2015: only its LogOn rows, as 4624 and 4625. Its ticket rows (TGT, TGS) don't name the service asked for.
// Computer accounts and Windows' own sessions are left out unless --all is given.
import { createInterface } from 'node:readline';
import { readFileSync, createReadStream, statSync, writeFileSync } from 'node:fs';
import { createGunzip, gunzipSync, gzipSync } from 'node:zlib';
import { pathToFileURL } from 'node:url';

export const BASE = Date.UTC(2000, 0, 1), DAY = 86400;
const TYPE = { Interactive: 2, Network: 3, Batch: 4, Service: 5, Proxy: 6, Unlock: 7, NetworkCleartext: 8, NewCredentials: 9, RemoteInteractive: 10, CachedInteractive: 11 };
const WANT = new Set([4768, 4769, 4770, 4771, 4776, 4624, 4625, 4648, 4672]);
const machine = (u) => !u || u === '?' || /\$$|^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+)$/i.test(u);
const split = (s) => { const i = s.lastIndexOf('@'); return i < 0 ? [s, ''] : [s.slice(0, i), s.slice(i + 1)]; };
const at = (sec) => new Date(BASE + sec * 1000).toISOString();

export function row2015(line, o = {}) {
  const p = line.split(',');
  if (p.length < 9 || p[7] !== 'LogOn') return null;
  const t = Number(p[0]); if (t < (o.min || 0) || t >= (o.max || Infinity)) return null;
  const [u, d] = split(p[2]); if (!o.all && machine(u)) return null;
  const ok = p[8].trim() === 'Success';
  return { TimeCreated: at(t), EventID: ok ? 4624 : 4625, Computer: p[4], TargetUserName: u, TargetDomainName: d, WorkstationName: p[3], IpAddress: '-',
    LogonType: TYPE[p[6]] || 0, AuthenticationPackageName: p[5] === '?' ? '' : /^MICROSOFT_AUTH|^NTLM/i.test(p[5]) ? 'NTLM' : p[5], ...(ok ? {} : { Status: '0xc000006d' }) };
}
export function row2017(line, o = {}) {
  let r; try { r = JSON.parse(line); } catch (e) { return null; }
  const id = Number(r.EventID), t = Number(r.Time);
  if (!WANT.has(id) || t < (o.min || 0) || t >= (o.max || Infinity) || (!o.all && machine(r.UserName))) return null;
  const e = { TimeCreated: at(t), EventID: id, Computer: r.LogHost || r.Computer, TargetUserName: r.UserName, TargetDomainName: r.DomainName, WorkstationName: r.Source, IpAddress: '-', Status: r.Status };
  if (id === 4648) Object.assign(e, { SubjectUserName: r.SubjectUserName, SubjectDomainName: r.SubjectDomainName, SubjectLogonId: r.SubjectLogonID, TargetServerName: r.Destination });
  else if (id === 4672) Object.assign(e, { SubjectUserName: r.UserName, SubjectDomainName: r.DomainName, SubjectLogonId: r.LogonID });
  else if (id === 4768) e.ServiceName = r.ServiceName || 'krbtgt';
  else if (id === 4769 || id === 4770) e.ServiceName = r.ServiceName;
  else Object.assign(e, { TargetLogonId: r.LogonID, LogonType: r.LogonType, AuthenticationPackageName: r.AuthenticationPackage });
  if (id === 4625 && !r.Status) e.Status = '0xc000006d';
  return e;
}

// each red team row is a time, an account, and the machine it went from and to
export function redRows(text) {
  return text.split('\n').map((l) => l.trim().split(',')).filter((p) => p.length >= 4 && /^\d+$/.test(p[0])).map((p) => ({ t: Number(p[0]), day: Math.floor(Number(p[0]) / DAY) + 1, key: low(p[2]) + '|' + low(split(p[1])[0]) + '|' + low(p[3]) }));
}
const low = (s) => String(s).toLowerCase(), last = (s) => low(s).split('\\').pop();
const busiest = (red) => { const n = new Map(); for (const r of red) n.set(r.day, (n.get(r.day) || 0) + 1); return Array.from(n).sort((a, b) => b[1] - a[1] || a[0] - b[0])[0][0]; };

// The same person signing in to the same place over and over is most of the log and adds nothing a rule looks at, so a
// success is kept once an hour for each path. Failures are all kept.
export function thin(gap) {
  const seen = new Map();
  return (sec, e) => {
    if (e.EventID !== 4624) return true;
    const k = e.TargetUserName + '|' + e.TargetDomainName + '|' + e.WorkstationName + '|' + e.Computer + '|' + e.LogonType + '|' + e.AuthenticationPackageName, was = seen.get(k);
    if (was !== undefined && sec - was < gap) return false;
    seen.set(k, sec); return true;
  };
}

// Looks each red team sign-in up in the scored log. L, J: the log and its scores. red: the rows of the days that were read
export function compare(L, J, red, { Rules, Story }) {
  const bands = (list) => ({ paths: list.length, high: list.filter((x) => x >= 60).length, medium: list.filter((x) => x >= 40 && x < 60).length, some: list.filter((x) => x >= 10 && x < 40).length, nothing: list.filter((x) => x < 10).length });
  const want = new Set(red.map((r) => r.key)), n = J.score.length, isRed = new Uint8Array(n), found = new Set(), hit = [], rest = [], why = { red: {}, ordinary: {} }, convs = [];
  for (let c = 0; c < n; c++) {
    const src = L.places[L.convSrc[c]], user = L.accounts[L.convUser[c]], svc = L.places[L.convSvc[c]], k = low(src) + '|' + last(user) + '|' + low(svc);
    if (want.has(k)) { isRed[c] = 1; found.add(k); hit.push(J.score[c]); } else rest.push(J.score[c]);
    const w = isRed[c] ? why.red : why.ordinary; for (const id of new Set(J.tags[c].map((g) => g.id))) w[id] = (w[id] || 0) + 1;
    convs.push({ i: c, src, user, svc, key: String(c), first: L.t[L.rows[L.start[c]]] });
  }
  const leads = Story.leads(convs, J).filter((l) => l.score >= Rules.MEDIUM), kinds = {}, ranks = []; leads.forEach((l, i) => { const k = l.f >= 0 ? J.findings[l.f].rule : J.tags[l.top.i].map((g) => g.id).join(' + '); kinds[k] = (kinds[k] || 0) + 1; if (l.convs.some((c) => isRed[c.i])) ranks.push(i + 1); });
  const told = Story.stories(leads, L, J), red1 = (x) => x.convs.some((c) => isRed[c.i]), rank = (l) => l.findIndex(red1) + 1 || null;
  const sorted = (o) => Object.fromEntries(Object.entries(o).sort((a, b) => b[1] - a[1]));
  const shown = told.stories.concat(told.rest).sort((a, b) => b.score - a.score || (b.steps ? 1 : 0) - (a.steps ? 1 : 0));
  return {
    red: { sign_ins: red.length, not_in_what_was_read: Array.from(want).filter((k) => !found.has(k)).length, ...bands(hit) }, ordinary: bands(rest),
    leads_40_or_more: { all: leads.length, with_red_team: leads.filter(red1).length, first_red_team_one_is_number: rank(leads), red_team_ones_are_numbers: ranks.slice(0, 30), what_they_are: sorted(kinds) },
    in_the_panel: { stories: told.stories.length, stories_with_red_team: told.stories.filter(red1).length, longest_story: Math.max(0, ...told.stories.map((s) => s.steps.length)), leads_in_no_story: told.rest.length, first_red_team_one_is_number: rank(shown) },
    rules_on_red_team_paths: sorted(why.red), rules_on_ordinary_paths: sorted(why.ordinary),
  };
}

const isGzip = (b) => b[0] === 0x1f && b[1] === 0x8b;
export function readRed(path) {
  const raw = readFileSync(path), red = redRows((isGzip(raw) ? gunzipSync(raw) : raw).toString('utf8'));
  if (!red.length) throw new Error(path + ' has no red team rows in it');
  return red;
}

// The sign-ins of some days, thinned: each different path once, and then only when and which. -> { paths, t, p, read, signins }
export async function readDays(authPath, from, to, o = {}) {
  const min = (from - 1) * DAY, max = to * DAY, size = statSync(authPath).size, file = createReadStream(authPath, { highWaterMark: 1 << 20 }), keep = thin(o.gap === undefined ? 3600 : o.gap);
  const input = /\.gz$/i.test(authPath) ? file.pipe(createGunzip({ chunkSize: 1 << 20 })) : file, ids = new Map(), paths = [];
  let t = new Uint32Array(1 << 20), p = new Uint32Array(1 << 20), n = 0, read = 0, signins = 0, said = Date.now(), stop = false;
  const failed = new Promise((_, no) => { file.on('error', no); input.on('error', no); });
  const run = (async () => {
    for await (const line of createInterface({ input, crlfDelay: Infinity })) {
      read++;
      const sec = Number(line.slice(0, line.indexOf(',')));
      if (!(read & 0xffff) && Date.now() - said > 5000) { said = Date.now(); o.say && o.say('day ' + (Math.floor(sec / DAY) + 1) + ' of ' + to + ', ' + (read / 1e6).toFixed(0) + ' million rows, ' + (n / 1e6).toFixed(1) + ' million kept, ' + (100 * file.bytesRead / size).toFixed(1) + '% of the file'); }
      if (sec >= max) { stop = true; break; }                // the file is in time order
      if (sec < min || !line.includes(',LogOn,')) continue;
      const e = row2015(line, o); if (!e) continue;
      signins++; if (!keep(sec, e)) continue;
      const q = line.split(','), k = [q[2], q[3], q[4], q[5], q[6], q[8].trim()].join(',');
      let id = ids.get(k); if (id === undefined) { ids.set(k, id = paths.length); paths.push(k); }
      if (n === t.length) { const a = new Uint32Array(n * 2), b = new Uint32Array(n * 2); a.set(t); b.set(p); t = a; p = b; }
      t[n] = sec; p[n++] = id;
    }
  })();
  await Promise.race([run, failed]);
  file.destroy(); if (input !== file) input.destroy();
  if (!n) throw new Error('no sign-ins for days ' + from + ' to ' + to + ' in ' + authPath);
  return { from, to, paths, t: t.slice(0, n), p: p.slice(0, n), read, signins, early: !stop };
}

// One line of JSON, then a number for each time since the row before and one for each path, seven bits to a byte
export function pack(d, red) {
  const count = new Uint32Array(d.paths.length); for (const x of d.p) count[x]++;
  const order = Array.from(count.keys()).sort((a, b) => count[b] - count[a]), at = new Uint32Array(count.length); order.forEach((x, i) => { at[x] = i; });
  const head = Buffer.from(JSON.stringify({ format: 'straylogon-lanl-days', version: 1, from: d.from, to: d.to, n: d.p.length, read: d.read, signins: d.signins, red, paths: order.map((x) => d.paths[x]) }) + '\n'), body = Buffer.alloc(d.p.length * 10); let w = 0;
  const put = (v) => { while (v > 127) { body[w++] = (v & 127) | 128; v >>>= 7; } body[w++] = v; };
  for (let i = 0, was = 0; i < d.t.length; i++) { put(d.t[i] - was); was = d.t[i]; }
  for (const x of d.p) put(at[x]);
  return gzipSync(Buffer.concat([head, body.subarray(0, w)]), { level: 9 });
}
export function unpack(buf) {
  const b = isGzip(buf) ? gunzipSync(buf) : buf, cut = b.indexOf(10), h = JSON.parse(b.subarray(0, cut).toString('utf8')); let r = cut + 1;
  if (h.format !== 'straylogon-lanl-days') throw new Error('not a packed file from this tool');
  const get = () => { let v = 0, s = 0, x; do { x = b[r++]; v |= (x & 127) << s; s += 7; } while (x & 128); return v >>> 0; }, t = new Uint32Array(h.n), p = new Uint32Array(h.n);
  for (let i = 0, was = 0; i < h.n; i++) t[i] = was += get();
  for (let i = 0; i < h.n; i++) p[i] = get();
  return { ...h, t, p };
}

// scores the rows of days from..to out of what was read
export async function scoreDays(d, red, from, to) {
  const { Collect, Rules, Story } = await import('./node.mjs'), min = (from - 1) * DAY, max = to * DAY, began = Date.now(), C = Collect.create(); let kept = 0;
  const made = d.paths.map((k) => { const q = k.split(','); return row2015([min, '', q[0], q[1], q[2], q[3], q[4], 'LogOn', q[5]].join(','), { all: true }); });
  for (let i = 0; i < d.t.length; i++) if (d.t[i] >= min && d.t[i] < max) { const e = made[d.p[i]]; kept++; C.add(e.EventID, BASE / 1000 + d.t[i], { host: e.Computer, f: e }, 0, false); }
  const M = Collect.create(); M.take(C.part(), 0); const L = M.finish({}), J = Rules.judge(L, {}), rows = red.filter((r) => r.t >= min && r.t < max);
  return { days: from + ' to ' + to, kept, ...compare(L, J, rows, { Rules, Story }), seconds: Math.round((Date.now() - began) / 1000) };
}

const span = (red, o) => { const day = Math.max(busiest(red), 1); return o.from || o.to ? [[o.from || Math.max(1, o.to - 13), o.to || o.from + 13]] : [[Math.max(1, day - 13), day], [Math.max(1, day - 13), day + 7]]; };
export async function test2015(authPath, redPath, o = {}) {
  const began = Date.now(), packed = redPath ? null : unpack(readFileSync(authPath)), red = packed ? packed.red : readRed(redPath);
  const want = span(red, o), from = Math.min(...want.map((w) => w[0])), to = Math.max(...want.map((w) => w[1])), d = packed || await readDays(authPath, from, to, o), runs = [];
  for (const [a, b] of want) { o.say && o.say('scoring days ' + a + ' to ' + b); runs.push(await scoreDays(d, red, a, b)); }
  return { file_ended_early: d.early || undefined, rows_read: d.read, sign_ins: d.signins, red_team_rows_by_day: red.reduce((m, r) => { m[r.day] = (m[r.day] || 0) + 1; return m; }, {}), runs, seconds: Math.round((Date.now() - began) / 1000), memory_mb: Math.round(process.memoryUsage().rss / 1e6) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [cmd, ...a] = process.argv.slice(2), opt = (k) => { const i = a.indexOf(k); return i < 0 ? 0 : Number(a[i + 1]); };
  if (cmd === '2015' || cmd === '2017') {
    const o = { all: a.includes('--all'), min: opt('--from') ? (opt('--from') - 1) * DAY : 0, max: opt('--to') ? opt('--to') * DAY : Infinity }, conv = cmd === '2015' ? row2015 : row2017;
    let n = 0, kept = 0, buf = [];
    for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
      n++; const e = conv(line, o);
      if (e) { kept++; buf.push(JSON.stringify(e)); if (buf.length === 5000) { if (!process.stdout.write(buf.join('\n') + '\n')) await new Promise((r) => process.stdout.once('drain', r)); buf = []; } }
      if (cmd === '2015' && Number(line.slice(0, line.indexOf(','))) >= o.max) break;   // the 2015 file is in time order
    }
    if (buf.length) process.stdout.write(buf.join('\n') + '\n');
    console.error(n.toLocaleString('en') + ' rows read, ' + kept.toLocaleString('en') + ' kept');
    process.stdin.destroy();
  } else if (cmd === 'pack' && a.length >= 3) {
    try {
      const red = readRed(a[1]), [from, to] = span(red, { from: opt('--from'), to: opt('--to') }).pop(), b = pack(await readDays(a[0], from, to, { all: a.includes('--all'), say: (m) => console.error(m) }), red);
      writeFileSync(a[2], b); console.error('days ' + from + ' to ' + to + ' are in ' + a[2] + ', ' + (b.length / 1e6).toFixed(1) + ' MB');
    } catch (e) { console.error(e.message); process.exitCode = 1; }
  } else if (cmd === 'test' && a.length >= 1) {
    try { console.log(JSON.stringify(await test2015(a[0], a[1] && !a[1].startsWith('--') ? a[1] : null, { all: a.includes('--all'), from: opt('--from'), to: opt('--to'), say: (m) => console.error(m) }), null, 1)); } catch (e) { console.error(e.message); process.exitCode = 1; }
  }
  else console.error('See the top of this file for how to use it.');
}
