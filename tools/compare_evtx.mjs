// Checks this page's EVTX reading against the Rust evtx crate, record by record and field by field:
//   cargo install evtx, then: node tools/compare_evtx.mjs path/to/evtx_dump folder-or-file...
// Every record's ID and event ID must match, and for sign-in events every field must hold the same value.
import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { diskFile, Fields, Readers } from './node.mjs';
const [dump, ...roots] = process.argv.slice(2);
const files = [];
const walk = (p) => { if (statSync(p).isDirectory()) readdirSync(p).forEach((f) => walk(join(p, f))); else if (/\.evtx$/i.test(p)) files.push(p); };
roots.forEach(walk);
const canon = (v) => {
  if (v === null || v === undefined || v === '-' || v === '') return '';
  if (Array.isArray(v)) v = v.join(' ');
  const s = String(v).trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return BigInt(s).toString();
  if (/^-?\d+$/.test(s)) return BigInt(s).toString();
  return s.replace(/^\{(.*)\}$/, '$1').toUpperCase().replace(/\s+/g, ' ');
};
const idOf = (s) => Fields.num(s.EventID && typeof s.EventID === 'object' ? (s.EventID.Value !== undefined ? s.EventID.Value : s.EventID['#text']) : s.EventID);
let nf = 0, both = 0, onlyJS = 0, onlyRust = 0, idDiff = 0, signins = 0, fields = 0, fieldDiff = 0;
const say = [];
for (const path of files) {
  nf++;
  const js = new Map(), f = diskFile(path);
  try {
    for await (const r of Readers.evtxRecords(f, async () => {}, { badChunks: 0, expected: 0, bad: 0 })) {
      const s = r.event && r.event.Event && r.event.Event.System, k = s ? Number(s.EventRecordID) || 0 : -r.recordID;
      const id = s ? idOf(s) : null;
      js.set(k + '#' + js.size, { k, id, data: s && Fields.WANTED.has(id) ? Fields.dataOf(r.event.Event.EventData) : null });
    }
  } catch (e) { say.push(path + ': page: ' + e.message); }
  const mine = new Map(); for (const v of js.values()) { if (!mine.has(v.k)) mine.set(v.k, []); mine.get(v.k).push(v); }
  const p = spawn(dump, ['-o', 'jsonl', '-t', '1', path], { stdio: ['ignore', 'pipe', 'ignore'] });
  let miss = 0;
  for await (const line of createInterface({ input: p.stdout })) {
    if (line[0] !== '{') continue;
    let o; try { o = JSON.parse(line); } catch (e) { continue; }
    const E = o.Event || {}, s = E.System || {}, l = mine.get(Number(s.EventRecordID) || 0), id = idOf(s);
    if (!l || !l.length) { onlyRust++; miss++; continue; }
    const m = l.shift();
    both++;
    if (m.id !== id) { idDiff++; if (say.length < 40) say.push(path + ' record ' + m.k + ': event ' + m.id + ' and ' + id); continue; }
    if (!m.data) continue;
    signins++;
    const d = Fields.dataOf(E.EventData);
    for (const k of new Set([...Object.keys(d), ...Object.keys(m.data)])) { fields++; if (canon(d[k]) !== canon(m.data[k])) { fieldDiff++; if (say.length < 40) say.push(path.split('/').pop() + ' ' + m.k + ' ' + id + ' ' + k + ': ' + JSON.stringify(m.data[k]) + ' and ' + JSON.stringify(d[k])); } }
  }
  const left = Array.from(mine.values()).reduce((a, l) => a + l.length, 0);
  onlyJS += left;
  if ((miss || left) && say.length < 40) say.push(path.split('/').pop() + ': ' + miss + ' only in Rust, ' + left + ' only here');
}
console.log(say.join('\n'));
console.log(JSON.stringify({ files: nf, records_in_both: both, only_here: onlyJS, only_rust: onlyRust, event_id_differs: idDiff, signin_records: signins, fields_compared: fields, fields_differ: fieldDiff }));
