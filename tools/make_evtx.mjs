// Writes synthetic events as a real EVTX file, for tests and for timing big logs:
//   node tools/make_evtx.mjs out.evtx [--gb 1] [--seed 7]
// The binary layout follows Microsoft's published format: 64 KB chunks, each with its own templates, and checksums.
import { openSync, writeSync, closeSync } from 'node:fs';
import { crc32 } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { domain } from './synth.mjs';

const CHUNK = 65536;
const nameHash = (s) => { let h = 0; for (const c of s) h = (Math.imul(h, 65599) + c.charCodeAt(0)) >>> 0; return h & 0xffff; };
class Out {
  constructor(n) { this.b = Buffer.alloc(n); this.p = 0; }
  u8(v) { this.b[this.p++] = v; } u16(v) { this.p = this.b.writeUInt16LE(v, this.p); } u32(v) { this.p = this.b.writeUInt32LE(v >>> 0, this.p); } u64(v) { this.p = this.b.writeBigUInt64LE(BigInt(v), this.p); }
  raw(x) { x.copy(this.b, this.p); this.p += x.length; } str(s) { this.p += this.b.write(s, this.p, 'utf16le'); }
}
const guidBytes = (g) => { const h = g.replace(/[{}-]/g, ''), b = Buffer.alloc(16); b.writeUInt32LE(parseInt(h.slice(0, 8), 16), 0); b.writeUInt16LE(parseInt(h.slice(8, 12), 16), 4); b.writeUInt16LE(parseInt(h.slice(12, 16), 16), 6); Buffer.from(h.slice(16), 'hex').copy(b, 8); return b; };
const sidBytes = (s) => { const p = s.split('-').slice(2).map(Number), b = Buffer.alloc(8 + 4 * (p.length - 1)); b[0] = 1; b[1] = p.length - 1; b.writeUIntBE(p[0], 2, 6); p.slice(1).forEach((v, i) => b.writeUInt32LE(v, 8 + 4 * i)); return b; };
// each field as Windows types it: numbers in hex, GUIDs, SIDs, and text for the rest
const HEX32 = new Set(['TicketOptions', 'Status', 'SubStatus', 'TicketEncryptionType', 'SessionKeyEncryptionType']), HEX64 = new Set(['TargetLogonId', 'SubjectLogonId']);
function typed(k, v) {
  if (HEX32.has(k) && /^0x/.test(v)) { const b = Buffer.alloc(4); b.writeUInt32LE(parseInt(v, 16) >>> 0); return [0x14, b]; }
  if (HEX64.has(k)) { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return [0x15, b]; }
  if (k === 'LogonGuid') return [0x0f, guidBytes(v)];
  if (/Sid$/.test(k) && /^S-1-/.test(v)) return [0x13, sidBytes(v)];
  if (k === 'LogonType' || k === 'KeyLength') { const b = Buffer.alloc(4); b.writeUInt32LE(+v); return [0x08, b]; }
  return [0x01, Buffer.from(v, 'utf16le')];
}
const filetime = (t) => BigInt(Math.round(t * 1e4)) * 1000n + 116444736000000000n;

export class EvtxWriter {
  constructor(path) { this.fd = openSync(path, 'w'); this.chunks = 0; this.next = 1; this.size = 4096; writeSync(this.fd, Buffer.alloc(4096)); this.open(); }
  open() { this.o = new Out(CHUNK); this.o.p = 512; this.names = new Map(); this.templates = new Map(); this.first = this.next; this.last = 0; }
  name(s) {                                                  // an offset to the name, written here the first time a chunk needs it
    const o = this.o, at = this.names.get(s);
    if (at !== undefined) { o.u32(at); return; }
    o.u32(o.p + 4); this.names.set(s, o.p); o.u32(0); o.u16(nameHash(s)); o.u16(s.length); o.str(s); o.u16(0);
  }
  open1(s, attrs) { const o = this.o; o.u8(attrs ? 0x41 : 0x01); o.u16(0xffff); const size = o.p; o.u32(0); this.name(s); if (attrs) { const a = o.p; o.u32(0); attrs(); o.b.writeUInt32LE(o.p - a - 4, a); } return size; }
  attr(s, val, more) { this.o.u8(more ? 0x46 : 0x06); this.name(s); val(); }
  text(s) { const o = this.o; o.u8(0x05); o.u8(0x01); o.u16(s.length); o.str(s); }
  sub(id, type) { const o = this.o; o.u8(0x0d); o.u16(id); o.u8(type); }
  close1(size) { const o = this.o; o.u8(0x04); o.b.writeUInt32LE(o.p - size - 4, size); }
  el(s, inner, attrs) { const o = this.o, z = this.open1(s, attrs); if (inner) { o.u8(0x02); inner(); this.close1(z); } else { o.u8(0x03); o.b.writeUInt32LE(o.p - z - 4, z); } }
  add(e) {
    const vals = [[0x06, u16(e.id)], [0x04, Buffer.from([0])], [0x06, u16(14337)], [0x15, u64(0x8020000000000000n)], [0x11, u64(filetime(e.t))], [0x0a, u64(e.rec)], [0x08, u32(700)], [0x08, u32(4100)], [0x01, Buffer.from(e.host, 'utf16le')]];
    const keys = Object.keys(e.f), data = keys.map((k) => typed(k, String(e.f[k])));
    const need = 1400 + keys.reduce((a, k) => a + 60 + k.length * 2, 0) * 2 + data.reduce((a, d) => a + d[1].length, 0);
    if (this.o.p + need > CHUNK) { this.flush(); }
    const o = this.o, start = o.p;
    o.u32(0x2a2a); const sz = o.p; o.u32(0); o.u64(this.next); o.u64(filetime(e.t));
    o.u8(0x0f); o.u8(1); o.u8(1); o.u8(0);
    const key = e.id + ':' + data.map((d) => d[0]).join() + keys.join(), known = this.templates.get(key);
    o.u8(0x0c); o.u8(1);
    if (known) { o.u32(known.id); o.u32(known.at); } else {
      const id = (nameHash(key) << 16 | (this.templates.size + 1)) >>> 0;
      o.u32(id); o.u32(o.p + 4); this.templates.set(key, { id, at: o.p });
      o.u32(0); o.raw(Buffer.concat([u32(id), Buffer.alloc(12, 7)])); const len = o.p; o.u32(0); const body = o.p;
      o.u8(0x0f); o.u8(1); o.u8(1); o.u8(0);
      const NS = 'http://schemas.microsoft.com/win/2004/08/events/event', T = (s) => () => this.text(s), V = (i, t) => () => this.sub(i, t);
      this.el('Event', () => {
        this.el('System', () => {
          this.el('Provider', null, () => { this.attr('Name', T('Microsoft-Windows-Security-Auditing'), true); this.attr('Guid', T('{54849625-5478-4994-a5ba-3e3b0328c30d}')); });
          this.el('EventID', V(0, 0x06)); this.el('Version', V(1, 0x04)); this.el('Level', V(1, 0x04)); this.el('Task', V(2, 0x06)); this.el('Opcode', V(1, 0x04)); this.el('Keywords', V(3, 0x15));
          this.el('TimeCreated', null, () => this.attr('SystemTime', V(4, 0x11))); this.el('EventRecordID', V(5, 0x0a));
          this.el('Execution', null, () => { this.attr('ProcessID', V(6, 0x08), true); this.attr('ThreadID', V(7, 0x08)); });
          this.el('Channel', T('Security')); this.el('Computer', V(8, 0x01));
        });
        this.el('EventData', () => keys.forEach((k, i) => this.el('Data', V(9 + i, data[i][0]), () => this.attr('Name', T(k)))));
      }, () => this.attr('xmlns', T(NS)));
      o.u8(0); o.b.writeUInt32LE(o.p - body, len);
    }
    const all = vals.concat(data);
    o.u32(all.length);
    for (const [t, b] of all) { o.u16(b.length); o.u8(t); o.u8(0); }
    for (const [, b] of all) o.raw(b);
    o.u8(0);
    const size = o.p + 4 - start; o.u32(size); o.b.writeUInt32LE(size, sz);
    this.last = start; this.next++;
  }
  flush() {
    const o = this.o, b = o.b;
    if (this.next === this.first) return;
    b.write('ElfChnk\0', 0, 'latin1');
    b.writeBigUInt64LE(BigInt(this.first), 8); b.writeBigUInt64LE(BigInt(this.next - 1), 16); b.writeBigUInt64LE(BigInt(this.first), 24); b.writeBigUInt64LE(BigInt(this.next - 1), 32);
    b.writeUInt32LE(128, 40); b.writeUInt32LE(this.last, 44); b.writeUInt32LE(o.p, 48); b.writeUInt32LE(crc32(b.subarray(512, o.p)), 52);
    b.writeUInt32LE(crc32(b.subarray(128, 512), crc32(b.subarray(0, 120))), 124);
    writeSync(this.fd, b); this.chunks++; this.size += CHUNK; this.open();
  }
  close() {
    this.flush();
    const h = Buffer.alloc(4096); h.write('ElfFile\0', 0, 'latin1'); h.writeBigUInt64LE(0n, 8); h.writeBigUInt64LE(BigInt(this.chunks - 1), 16); h.writeBigUInt64LE(BigInt(this.next), 24);
    h.writeUInt32LE(128, 32); h.writeUInt16LE(1, 36); h.writeUInt16LE(3, 38); h.writeUInt16LE(4096, 40); h.writeUInt16LE(this.chunks & 0xffff, 42); h.writeUInt32LE(crc32(h.subarray(0, 120)), 124);
    writeSync(this.fd, h, 0, 4096, 0); closeSync(this.fd);
  }
}
const u16 = (v) => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; }, u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0); return b; }, u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2), opt = (k, d) => { const i = a.indexOf(k); return i < 0 ? d : +a[i + 1]; };
  const gb = opt('--gb', 0), seed = opt('--seed', 7), w = new EvtxWriter(a[0]);
  let n = 0, at = Date.UTC(2026, 10, 2) / 1000, rec = 1;
  // A real controller's log is mostly other events; every sign-in event is followed by a 4634 (signed out) and a 4662.
  // For a big file, more weeks of the same company follow, a new seed each time.
  const noise = !a.includes('--only-signins');
  for (let k = 0; ; k++) {
    const { events } = domain({ seed: seed + k, users: gb ? 1500 : 200, days: 7, start: at, attack: !gb, guids: 'all' });
    for (const e of events) {
      w.add({ ...e, rec: rec++ }); n++;
      if (noise && gb) { w.add({ id: 4634, t: e.t, host: e.host, rec: rec++, f: { TargetUserSid: 'S-1-5-21-1-2-3-1104', TargetUserName: e.f.TargetUserName || '-', TargetDomainName: 'TALLOWFINCH', TargetLogonId: '0x' + (rec * 37).toString(16), LogonType: '3' } }); w.add({ id: 4662, t: e.t, host: e.host, rec: rec++, f: { SubjectUserSid: 'S-1-5-18', SubjectUserName: 'DC01$', SubjectDomainName: 'TALLOWFINCH', SubjectLogonId: '0x3e7', ObjectServer: 'DS', ObjectType: '%{19195a5b-6da0-11d0-afd3-00c04fd930c9}', ObjectName: '%{c7d3f1a2-88b0-4c52-9f0e-0a1b2c3d4e5f}', OperationType: 'Object Access', HandleId: '0x0', AccessList: '%%7688\r\n\t\t\t\t', AccessMask: '0x100', Properties: '%%7688\r\n\t\t{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\r\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}' } }); }
      if (gb && w.size > gb * 1e9) break;
    }
    at += 7 * 86400;
    if (!gb || w.size > gb * 1e9) break;
  }
  w.close();
  console.log(a[0] + ': ' + n + ' sign-in events, ' + (rec - 1) + ' records, ' + (w.size / 1e6).toFixed(0) + ' MB');
}
