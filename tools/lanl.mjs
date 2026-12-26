// Los Alamos' public sign-in logs (CC0, csr.lanl.gov/data), scored against the 2015 set's red team list, or made readable for the page.
//
// The test, in one command. Download auth.txt.gz and redteam.txt.gz from https://csr.lanl.gov/data/cyber1/ and run:
//   node tools/lanl.mjs test auth.txt.gz redteam.txt.gz
// It reads the week that ends on the red team's busiest day (or --from 1 --to 9), without unpacking anything to disk,
// and prints counts only: no account or machine is named. Needs Node, about 6 GB of memory and some minutes.
//
// For the page:
//   zcat auth.txt.gz        | node tools/lanl.mjs 2015 --from 8 --to 9 > lanl2015.jsonl
//   bzcat wls_day-0[1-5].bz2 | node tools/lanl.mjs 2017 > lanl2017.jsonl
//
// Both sets count seconds from an undisclosed start, written here as 2000-01-01. Days are 1, 2, 3...
// 2015: only its LogOn rows, as 4624 and 4625. Its ticket rows (TGT, TGS) don't name the service asked for.
// Computer accounts and Windows' own sessions are left out unless --all is given.
import { createInterface } from 'node:readline';
import { readFileSync, createReadStream, statSync } from 'node:fs';
import { createGunzip, gunzipSync } from 'node:zlib';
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
  const leads = Story.leads(convs, J).filter((l) => l.score >= Rules.MEDIUM), told = Story.stories(leads, L, J), red1 = (x) => x.convs.some((c) => isRed[c.i]), rank = (l) => l.findIndex(red1) + 1 || null;
  const sorted = (o) => Object.fromEntries(Object.entries(o).sort((a, b) => b[1] - a[1]));
  const shown = told.stories.concat(told.rest).sort((a, b) => b.score - a.score || (b.steps ? 1 : 0) - (a.steps ? 1 : 0));
  return {
    red: { sign_ins: red.length, not_in_what_was_read: Array.from(want).filter((k) => !found.has(k)).length, ...bands(hit) }, ordinary: bands(rest),
    leads_40_or_more: { all: leads.length, with_red_team: leads.filter(red1).length, first_red_team_one_is_number: rank(leads) },
    in_the_panel: { stories: told.stories.length, stories_with_red_team: told.stories.filter(red1).length, longest_story: Math.max(0, ...told.stories.map((s) => s.steps.length)), leads_in_no_story: told.rest.length, first_red_team_one_is_number: rank(shown) },
    rules_on_red_team_paths: sorted(why.red), rules_on_ordinary_paths: sorted(why.ordinary),
  };
}

export async function test2015(authPath, redPath, o = {}) {
  const { Collect, Rules, Story } = await import('./node.mjs');
  const raw = readFileSync(redPath), all = redRows((raw[0] === 0x1f && raw[1] === 0x8b ? gunzipSync(raw) : raw).toString('utf8'));
  if (!all.length) throw new Error(redPath + ' has no red team rows in it');
  const to = o.to || Math.max(busiest(all), o.from || 0), from = o.from || Math.max(1, to - 6), min = (from - 1) * DAY, max = to * DAY, red = all.filter((r) => r.t >= min && r.t < max);
  const size = statSync(authPath).size, file = createReadStream(authPath, { highWaterMark: 1 << 20 }), C = Collect.create(), keep = thin(o.gap === undefined ? 3600 : o.gap);
  const zipped = /\.gz$/i.test(authPath), input = zipped ? file.pipe(createGunzip({ chunkSize: 1 << 20 })) : file, began = Date.now();
  let read = 0, signins = 0, kept = 0, said = began, stop = false;
  const failed = new Promise((_, no) => { file.on('error', no); input.on('error', no); });
  const run = (async () => {
    for await (const line of createInterface({ input, crlfDelay: Infinity })) {
      read++;
      if (!(read & 0xffff) && Date.now() - said > 5000) { said = Date.now(); o.say && o.say('day ' + (Math.floor(Number(line.slice(0, line.indexOf(','))) / DAY) + 1) + ' of ' + to + ', ' + (read / 1e6).toFixed(0) + ' million rows, ' + (kept / 1e6).toFixed(1) + ' million kept, ' + (100 * file.bytesRead / size).toFixed(1) + '% of the file'); }
      const sec = Number(line.slice(0, line.indexOf(',')));
      if (sec >= max) { stop = true; break; }                // the file is in time order
      if (sec < min || !line.includes(',LogOn,')) continue;
      const e = row2015(line, o); if (!e) continue;
      signins++; if (!keep(sec, e)) continue;
      kept++; C.add(e.EventID, BASE / 1000 + sec, { host: e.Computer, f: e }, 0, false);
    }
  })();
  await Promise.race([run, failed]);
  file.destroy(); if (input !== file) input.destroy();
  if (!kept) throw new Error('no sign-ins for days ' + from + ' to ' + to + ' in ' + authPath);
  o.say && o.say('joining and scoring ' + kept.toLocaleString('en') + ' sign-ins');
  const M = Collect.create(); M.take(C.part(), 0); const L = M.finish({}), J = Rules.judge(L, {});
  return { days: from + ' to ' + to, file_ended_early: stop ? undefined : true, rows_read: read, sign_ins: signins, kept, red_team_rows_by_day: all.reduce((m, r) => { m[r.day] = (m[r.day] || 0) + 1; return m; }, {}), ...compare(L, J, red, { Rules, Story }), seconds: Math.round((Date.now() - began) / 1000), memory_mb: Math.round(process.memoryUsage().rss / 1e6) };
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
  } else if (cmd === 'test' && a.length >= 2) {
    try { console.log(JSON.stringify(await test2015(a[0], a[1], { all: a.includes('--all'), from: opt('--from'), to: opt('--to'), say: (m) => console.error(m) }), null, 1)); } catch (e) { console.error(e.message); process.exitCode = 1; }
  }
  else console.error('See the top of this file for how to use it.');
}
