// Los Alamos' public sign-in logs (CC0, csr.lanl.gov/data) made readable for the page, and scored against the 2015 set's red team list.
//   zcat auth.txt.gz        | node tools/lanl.mjs 2015 --from 1 --to 5 > lanl2015.jsonl
//   bzcat wls_day-0[1-5].bz2 | node tools/lanl.mjs 2017 > lanl2017.jsonl
//   node tools/lanl.mjs score lanl2015.jsonl redteam.txt
// Both sets count seconds from an undisclosed start, written here as 2000-01-01. Days are 1, 2, 3...
// 2015: only its LogOn rows, as 4624 and 4625. Its ticket rows (TGT, TGS) don't name the service asked for.
// Computer accounts and Windows' own sessions are left out unless --all is given.
import { createInterface } from 'node:readline';
import { readFileSync } from 'node:fs';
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

// Each red team row is a time, an account, and the machine it went from and to. Looks each one up in the scored log.
export async function score(file, redText) {
  const { openPaths, Rules } = await import('./node.mjs');
  const L = (await openPaths([file])).log, J = Rules.judge(L, {}), low = (s) => String(s).toLowerCase(), last = (s) => low(s).split('\\').pop();
  const path = new Map(), bands = (list) => ({ paths: list.length, high: list.filter((x) => x >= 60).length, medium: list.filter((x) => x >= 40 && x < 60).length, some: list.filter((x) => x >= 10 && x < 40).length, nothing: list.filter((x) => x < 10).length });
  for (let c = 0; c < J.score.length; c++) { const k = low(L.places[L.convSrc[c]]) + '|' + last(L.accounts[L.convUser[c]]) + '|' + low(L.places[L.convSvc[c]]); path.set(k, Math.max(path.get(k) || 0, J.score[c])); }
  const red = new Set(); let rows = 0, outside = 0; const lo = L.t0, hi = L.t1;
  for (const line of redText.split('\n')) {
    const p = line.trim().split(','); if (p.length < 4 || !/^\d+$/.test(p[0])) continue;
    rows++; const t = BASE / 1000 + Number(p[0]);
    if (t < lo || t > hi) { outside++; continue; }
    red.add(low(p[2]) + '|' + low(split(p[1])[0]) + '|' + low(p[3]));
  }
  const hit = [], missing = []; for (const k of red) path.has(k) ? hit.push(path.get(k)) : missing.push(k);
  return { events: L.n, red_rows: rows, outside_these_days: outside, red_not_in_log: missing.length, red: bands(hit), ordinary: bands(Array.from(path).filter(([k]) => !red.has(k)).map(([, v]) => v)) };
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
  } else if (cmd === 'score' && a.length === 2) console.log(await score(a[0], readFileSync(a[1], 'utf8')));
  else console.error('See the top of this file for how to use it.');
}
