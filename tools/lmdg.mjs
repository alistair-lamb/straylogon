// LMDG, the National Research Council Canada's labelled Windows logs (doi.org/10.4224/40003589): 25 machines, 25 days, 35
// attacks. "Hosts logs" is 3 GB packed and about 43 GB unpacked, nearly all of it not about signing in. This takes out the
// sign-ins and the labelled records, straight from the .7z, without unpacking it to disk:
//   node tools/lmdg.mjs pack Hosts_Logs.7z Labeled_Malicious_Events.7z lmdg-signins.br
// Both can also be folders that are already unpacked. It scores nothing. Needs tar with .7z support, which macOS has.
//
// Kept: every sign-in event of a person or a service account, and every labelled record whole. What computers and Windows
// itself do is kept once an hour for each kind: no rule scores it, but it gives machines their names. Privileges are left out.
import { spawn, execFileSync } from 'node:child_process';
import { createReadStream, readdirSync, statSync, readFileSync, writeFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { brotliCompressSync, brotliDecompressSync, constants } from 'node:zlib';
import { Fields } from './node.mjs';

const CHUNK = 0x10000, HEAD = 4096, BATCH = 48, HOUR = 3600e3, FROM = Date.parse('2024-10-10T00:00:00Z');
const NAME = /([^/]+)_Security_log\.evtx$/i, LABEL = /Host-(.+)_Log-Security_Sc-(\d+)_Ver-(\d+)_Tri-(\d+)_Stp-(\d+)_StpSucc-(\d)\.csv$/;
const FIELDS = new Set(('TargetUserName TargetDomainName TargetSid TargetUserSid ServiceName ServiceSid Status SubStatus TicketOptions TicketEncryptionType SessionKeyEncryptionType PreAuthType ' +
  'IpAddress IpPort LogonGuid TargetLogonGuid LogonType AuthenticationPackageName LmPackageName LogonProcessName ProcessName ProcessId WorkstationName Workstation TargetLogonId SubjectLogonId ' +
  'SubjectUserName SubjectDomainName SubjectUserSid TargetServerName TargetInfo TransmittedServices ClientAdvertizedEncryptionTypes').split(' '));
const EACH = new Set(['IpPort', 'LogonGuid', 'TargetLogonGuid', 'TargetLogonId', 'SubjectLogonId', 'ProcessId']);       // different every time

// one record as [id, record number, milliseconds, fields], fields as text
export function row(r) {
  const E = r.event && r.event.Event, s = E && E.System; if (!s) return null;
  const id = Fields.num(s.EventID && typeof s.EventID === 'object' ? s.EventID.Value : s.EventID), tc = s.TimeCreated && s.TimeCreated.SystemTime, v = tc === undefined ? r.timestamp : tc;
  const t = v instanceof Date ? v.getTime() : typeof v === 'number' ? Math.round(v * 1000) : Date.parse(/[zZ]$|[+-]\d\d:?\d\d$/.test(String(v)) ? String(v) : String(v).replace(' ', 'T') + 'Z');
  return { id, rec: Fields.num(s.EventRecordID) || Number(r.recordID), t, host: Fields.str(s.Computer), data: E.EventData };
}
const text = (d, only) => { const f = {}, o = Fields.dataOf(d); for (const k of Object.keys(o)) { if (only && !only.has(k)) continue; const v = o[k]; if (v === null || v === undefined || v === '' || v === '-') continue; f[k] = typeof v === 'object' ? JSON.stringify(v) : String(v); } return f; };
// what a computer, or Windows itself, did
export function quiet(id, f) {
  const who = (id === 4672 ? f.SubjectUserName : f.TargetUserName) || '';
  return /\$(@.*)?$/.test(who) || /^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|IUSR|DWM-\d+|UMFD-\d+)$/i.test(who) || ((id === 4624 || id === 4625) && /^[05]$/.test(f.LogonType || ''));
}

// ---- workers: a few 64 KB chunks at a time, each with the file's own header in front. EVTX chunks stand alone.
if (!isMainThread && workerData && workerData.lmdg) {
  const labels = new Map(workerData.labels.map(([h, l]) => [h, new Set(l)]));
  parentPort.on('message', async ({ file, buf }) => {
    const all = globalThis.StraylogonBytes.wrap(buf), want = labels.get(file), out = [], marked = []; let n = 0, first = Infinity, last = 0, bad = 0, expected = 0;
    for (let at = HEAD; at + CHUNK <= all.length; at += CHUNK) { const b = all.subarray(at, at + CHUNK); if (b[0] !== 0x45 || b[1] !== 0x6c || b[2] !== 0x66) continue; const a = Number(b.readBigUInt64LE(8)), z = Number(b.readBigUInt64LE(16)); if (z >= a && z - a < 20000) expected += z - a + 1; }
    try {
      for await (const r of globalThis.StraylogonWinevtx.parseEvtxFileAsync({ size: all.length, readAt: async (o, k) => all.subarray(o, o + k) })) {
        n++; const e = row(r); if (!e) { bad++; continue; }
        if (e.t < first) first = e.t; if (e.t > last) last = e.t;
        if (want && want.has(e.rec)) marked.push([e.rec, e.id, e.t, e.host, text(e.data)]);
        if (Fields.WANTED.has(e.id)) out.push([e.id, e.rec, e.t, e.host, text(e.data, FIELDS)]);
      }
    } catch (x) { bad++; }
    parentPort.postMessage({ file, out, marked, n, bad, expected, first, last, chunks: (all.length - HEAD) / CHUNK });
  });
}

// ---- where the files come from: a folder, or tar's output with every file after the one before it
function listing(path) {
  if (statSync(path).isDirectory()) return readdirSync(path, { recursive: true }).map((f) => ({ name: String(f), size: statSync(join(path, String(f))).size, path: join(path, String(f)) })).filter((f) => statSync(f.path).isFile());
  const lines = (how) => execFileSync(TAR, [how, path], { maxBuffer: 1 << 26 }).toString().split('\n').filter(Boolean), names = lines('-tf'), long = lines('-tvf');
  return names.map((name, i) => ({ name, archive: path, size: Number((/^\S+\s+\d+\s+\S+\s+\S+\s+(\d+)\s/.exec(long[i]) || [])[1]), dir: long[i][0] === 'd' })).filter((f) => !f.dir);
}
const TAR = process.env.TAR || (process.platform === 'darwin' ? '/usr/bin/tar' : 'bsdtar');
function labelRows(path) {
  const l = [], one = (name, s) => { const m = LABEL.exec(basename(name)); if (m) for (const x of s.split(/\r?\n/).slice(1)) if (x) { const [rec, id, t] = x.split(','); l.push({ host: m[1], attack: m.slice(2, 5).join('.'), step: +m[5], worked: m[6] === '1', rec: +rec, id: +id, t }); } };
  for (const f of listing(path)) if (/\.csv$/.test(f.name)) one(f.name, f.path ? readFileSync(f.path, 'utf8') : execFileSync(TAR, ['-xOf', path, f.name], { maxBuffer: 1 << 26 }).toString());
  return l;
}

export async function read(logs, labelPath, say = () => {}) {
  const labels = labelRows(labelPath); if (!labels.length) throw new Error('No labels in ' + labelPath + '.');
  const by = new Map(); for (const l of labels) { let s = by.get(l.host); if (!s) by.set(l.host, s = []); s.push(l.rec); }
  const files = listing(logs), evtx = files.filter((f) => NAME.test(f.name)); if (!evtx.length) throw new Error('No *_Security_log.evtx in ' + logs + '. It has: ' + files.slice(0, 40).map((f) => f.name).join(', '));
  say(labels.length + ' labelled records. ' + evtx.length + ' security logs of ' + files.length + ' files: ' + evtx.map((f) => NAME.exec(f.name)[1]).join(', '));
  const N = Math.max(1, Math.min(12, availableParallelism() - 1)), workers = Array.from({ length: N }, () => new Worker(fileURLToPath(import.meta.url), { workerData: { lmdg: true, labels: Array.from(by) } }));
  const free = workers.slice(), waiting = [], stats = {}, events = [], marked = [], seen = new Set(); let busy = 0, idle = null, failed = null, bytes = 0, told = 0, early = 0;
  for (const w of workers) {
    w.on('error', (e) => { failed = e; for (const f of waiting.splice(0)) f(); if (idle) idle(); });
    w.on('message', (m) => {
      const s = stats[m.file] || (stats[m.file] = { records: 0, unreadable: 0, expected: 0, kept: 0, first: Infinity, last: 0 }); s.records += m.n; s.unreadable += m.bad; s.expected += m.expected; if (m.first < s.first) s.first = m.first; if (m.last > s.last) s.last = m.last;
      for (const x of m.marked) marked.push([m.file, ...x]);
      for (const [id, rec, t, host, f] of m.out) {
        if (t < FROM) { early++; continue; }
        if (quiet(id, f)) { for (const k of EACH) delete f[k]; const key = m.file + '|' + id + '|' + Math.floor(t / HOUR) + '|' + JSON.stringify(f); if (seen.has(key)) continue; seen.add(key); }
        events.push([m.file, id, rec, t, host, f]); s.kept++;
      }
      free.push(w); busy--; const f = waiting.shift(); if (f) f(); if (!busy && idle) idle();
    });
  }
  const give = async (file, buf) => { while (!free.length && !failed) await new Promise((r) => waiting.push(r)); if (failed) throw failed; busy++; free.pop().postMessage({ file, buf }, [buf]); };
  // cut the bytes into files by the sizes they're listed with, and each file into its header and batches of chunks
  let file = '', header = null, part = [], left = 0, tail = 0, i = -1;
  const flush = async () => { if (!part.length) return; const b = new Uint8Array(HEAD + part.length * CHUNK); b.set(header); part.forEach((x, k) => b.set(x, HEAD + k * CHUNK)); part = []; await give(file, b.buffer); };
  async function pour(stream) {
    let rest = Buffer.alloc(0);
    for await (const piece of stream) {
      if (failed) throw failed;
      rest = rest.length ? Buffer.concat([rest, piece]) : piece; bytes += piece.length;
      if (bytes - told > 2e9) { told = bytes; say((bytes / 1e9).toFixed(0) + ' GB read, in ' + file + ', ' + events.length.toLocaleString('en') + ' sign-ins kept'); }
      let at = 0;
      for (;;) {
        while (!left) { await flush(); if (i + 1 >= evtx.length) break; const f = evtx[++i]; file = NAME.exec(f.name)[1]; left = f.size; header = null; }
        const want = Math.min(left, header ? CHUNK : HEAD); if (!want || rest.length - at < want) break;
        const x = new Uint8Array(rest.subarray(at, at + want)); at += want; left -= want;
        if (!header) { if (x.length < HEAD || String.fromCharCode(...x.subarray(0, 7)) !== 'ElfFile') throw new Error(file + ' doesn\'t start like an event log.'); header = x; } else if (want === CHUNK) part.push(x); else tail += want;
        if (part.length === BATCH) await flush();
      }
      rest = rest.subarray(at);
    }
    await flush();
  }
  try {
    if (evtx[0].path) await pour((async function* () { for (const f of evtx) yield* createReadStream(f.path, { highWaterMark: 1 << 22 }); })());
    else {
      const tar = spawn(TAR, ['-xOf', logs, ...(evtx.length === files.length ? [] : evtx.map((f) => f.name))], { stdio: ['ignore', 'pipe', 'pipe'] }); let err = ''; tar.stderr.on('data', (d) => { err += d; });
      const done = new Promise((r) => tar.on('close', r)); await pour(tar.stdout); const code = await done; if (code) throw new Error('tar stopped: ' + err.slice(0, 400));
    }
    if (busy) await new Promise((r) => { idle = r; }); if (failed) throw failed;
  } finally { for (const w of workers) w.terminate(); }
  if (left || i + 1 < evtx.length) say('Cut short: stopped in ' + file + ', number ' + (i + 1) + ' of ' + evtx.length + ' logs.');
  events.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1] || a[3] - b[3] || a[2] - b[2]));
  const found = new Set(marked.map((m) => m[0] + '|' + m[1])), logged = new Map(marked.map((m) => [m[0] + '|' + m[1], m]));
  const off = labels.filter((l) => { const m = logged.get(l.host + '|' + l.rec); return m && (m[2] !== l.id || Math.abs(m[3] - Date.parse(l.t + 'Z')) > 1000); }).length;
  return { events, labels, marked, stats, others: files.filter((f) => !NAME.test(f.name)).map((f) => f.name).slice(0, 200), early, leftover: tail, found: labels.filter((l) => found.has(l.host + '|' + l.rec)).length, off };
}

// ---- in columns, with every text once: small enough to send
export function pack(d) {
  const texts = [], ids = new Map(), id = (s) => { let i = ids.get(s); if (i === undefined) { ids.set(s, i = texts.length); texts.push(s); } return i; }, groups = new Map(), bytes = (l) => { const b = []; for (let v of l) { while (v > 127) { b.push(v % 128 + 128); v = Math.floor(v / 128); } b.push(v); } return Buffer.from(b); }, turn = (v) => (v < 0 ? -2 * v - 1 : 2 * v);
  for (const e of d.events) { const k = e[1]; let g = groups.get(k); if (!g) groups.set(k, g = []); g.push(e); }
  const blocks = [], layout = [], put = (name, l) => { const b = bytes(l); layout.push([name, b.length]); blocks.push(b); };
  for (const [k, g] of groups) {
    const names = new Set(); for (const e of g) for (const f in e[5]) names.add(f);
    const delta = (at) => { let p = 0; return g.map((e) => { const v = turn(e[at] - p); p = e[at]; return v; }); };
    put(k + '|#n', [g.length]); put(k + '|#file', g.map((e) => id(e[0]))); put(k + '|#host', g.map((e) => id(e[4]))); put(k + '|#rec', delta(2)); put(k + '|#t', delta(3));
    for (const f of names) { let top = 0; const local = new Map(); put(k + '|' + f, g.map((e) => { const v = e[5][f]; if (v === undefined) return 0; const i = local.get(v); if (i !== undefined) return top - i + 2; local.set(v, ++top); return 1; })); put(k + '|=' + f, Array.from(local.keys(), id)); }
  }
  const { events, ...rest } = d, head = Buffer.from(JSON.stringify({ ...rest, layout, texts })), len = Buffer.alloc(4); len.writeUInt32LE(head.length);
  const all = Buffer.concat([len, head, ...blocks]);
  return brotliCompressSync(all, { params: { [constants.BROTLI_PARAM_QUALITY]: 9, [constants.BROTLI_PARAM_LGWIN]: 24, [constants.BROTLI_PARAM_SIZE_HINT]: all.length } });
}
export function unpack(b) {
  const a = brotliDecompressSync(b), n = a.readUInt32LE(0), { layout, texts, ...d } = JSON.parse(a.subarray(4, 4 + n).toString()), cols = new Map(), back = (v) => (v % 2 ? -(v + 1) / 2 : v / 2); let at = 4 + n;
  for (const [name, len] of layout) { const l = [], end = at + len; while (at < end) { let v = 0, m = 1, x; do { x = a[at++]; v += (x & 127) * m; m *= 128; } while (x > 127); l.push(v); } cols.set(name, l); }
  d.events = [];
  for (const [name, [count]] of Array.from(cols).filter(([k]) => k.endsWith('|#n'))) {
    const k = name.slice(0, -3), c = (x) => cols.get(k + '|' + x), rows = Array.from({ length: count }, () => [0, +k, 0, 0, 0, {}]); let r = 0, t = 0;
    for (let i = 0; i < count; i++) { const e = rows[i]; e[0] = texts[c('#file')[i]]; e[4] = texts[c('#host')[i]]; e[2] = r += back(c('#rec')[i]); e[3] = t += back(c('#t')[i]); }
    for (const [x, l] of cols) if (x.startsWith(k + '|') && !/^[#=]/.test(x.slice(k.length + 1))) { const f = x.slice(k.length + 1), names = c('=' + f); let top = 0; l.forEach((v, i) => { if (v) rows[i][5][f] = texts[names[v === 1 ? top++ : top - v + 1]]; }); }
    for (const e of rows) d.events.push(e);
  }
  return d;
}

const PART = 25e6;
if (isMainThread && process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [cmd, logs, labels, out] = process.argv.slice(2), began = Date.now();
  if (cmd !== 'pack' || !out) { console.error('See the top of this file for how to use it.'); process.exitCode = 1; } else try {
    const d = await read(logs, labels, (m) => console.log(m)), day = (t) => (t && t < Infinity ? new Date(t).toISOString().slice(0, 16) : '-');
    for (const [f, s] of Object.entries(d.stats)) console.log(f.padEnd(24) + s.records.toLocaleString('en').padStart(13) + ' records (' + s.expected.toLocaleString('en') + ' expected, ' + s.unreadable + ' unreadable), ' + day(s.first) + ' to ' + day(s.last) + ', ' + s.kept.toLocaleString('en') + ' kept');
    console.log('Labelled records found: ' + d.found + ' of ' + d.labels.length + ', ' + d.off + ' of them with another time or event ID. Before October 10: ' + d.early.toLocaleString('en') + ' sign-ins left out.');
    console.log('Packing ' + d.events.length.toLocaleString('en') + ' sign-ins');
    const b = pack(d), n = Math.ceil(b.length / PART), names = [];
    for (let i = 0; i < n; i++) { const name = n === 1 ? out : out + '.' + (i + 1) + 'of' + n; writeFileSync(name, b.subarray(i * PART, (i + 1) * PART)); names.push(name + ', ' + (Math.min(PART, b.length - i * PART) / 1e6).toFixed(1) + ' MB'); }
    console.log('Done in ' + Math.round((Date.now() - began) / 1000) + ' seconds. Send ' + (n === 1 ? 'this' : 'all of these') + ':\n  ' + names.join('\n  '));
  } catch (e) { console.error(e.message); process.exitCode = 1; }
}
