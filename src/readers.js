/* straylogon readers — opens files a piece at a time and feeds each event to the collector: EVTX, event XML, JSON lines,
 * CSV, the classic Splunk text, and Zeek's kerberos.log and ntlm.log. No file is ever held in memory whole.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const F = root.StraylogonFields || require('./fields.js');
  const Entra = root.StraylogonEntra || require('./entra.js');
  const Bytes = root.StraylogonBytes || require('./bytes.js');
  const PIECE = 4 << 20;

  async function slice(file, at, n) { return Bytes.wrap(await file.slice(at, at + n).arrayBuffer()); }

  // ---- EVTX. winevtx asks for one 64 KB chunk at a time; reading 4 MB ahead keeps that quick.
  const CHUNK = 0x10000;
  async function* evtxRecords(file, tick, stats) {
    let at = -1, piece = null, whole = -1;
    // a file cut short ends in part of a chunk: hand it over padded to full size, and take only the records that are whole
    const tail = (file.size - 4096) % CHUNK, cut = tail > 512 ? file.size - tail : Infinity;
    const src = {
      size: cut === Infinity ? file.size : cut + CHUNK,
      async readAt(off, n) {
        if (off >= cut && n === CHUNK) {
          const b = Bytes.alloc(CHUNK), part = await slice(file, cut, tail);
          b.set(part); whole = 0;
          for (let o = 512; o + 24 <= tail && b.readUInt32LE(o) === 0x2a2a; whole++) { const size = b.readUInt32LE(o + 4); if (size < 24 || o + size > tail) break; o += size; }
          if (b.toString.call(b.subarray(0, 7), 'ascii') === 'ElfChnk') { stats.badChunks++; check(b); }
          return b;
        }
        if (!piece || off < at || off + n > at + piece.length) { at = off; piece = await slice(file, off, Math.max(n, PIECE)); await tick(off); }
        const b = piece.subarray(off - at, off - at + n);
        if (n === CHUNK) check(b);
        return b;
      },
    };
    // winevtx skips what it can't read without a word, so count what each chunk says it holds and compare
    function check(b) {
      if (b.toString.call(b.subarray(0, 7), 'ascii') !== 'ElfChnk') { if (b.some((x) => x)) stats.badChunks++; return; }
      const first = Number(b.readBigUInt64LE(8)), last = Number(b.readBigUInt64LE(16));
      if (last >= first && last - first < 20000) stats.expected += last - first + 1;
    }
    for await (const r of root.StraylogonWinevtx.parseEvtxFileAsync(src)) {
      if (whole === 0) break; else if (whole > 0) whole--;
      yield r;
    }
  }
  async function readEVTX(file, add, tick, stats) {
    let got = 0;
    for await (const r of evtxRecords(file, tick, stats)) {
      got++;
      const E = r.event && r.event.Event, s = E && E.System;
      if (!s) { stats.bad++; continue; }
      // most IDs come as { Value: 4624, Qualifiers }, some as a number, and forwarded events as text
      const id = F.num(s.EventID && typeof s.EventID === 'object' ? s.EventID.Value : s.EventID);
      stats.records++;
      if (!F.WANTED.has(id)) { stats.other++; continue; }
      const tc = s.TimeCreated && s.TimeCreated.SystemTime;
      add({ id, t: tc === undefined ? r.timestamp : tc, host: F.str(s.Computer), rec: F.num(s.EventRecordID) || r.recordID, channel: F.str(s.Channel), f: F.dataOf(E.EventData) });
    }
    stats.got += got;
  }

  // ---- text formats
  async function* textOf(file, tick) {
    const head = await slice(file, 0, 4);
    if (head[0] === 0x1f && head[1] === 0x8b) {
      const r = file.stream().pipeThrough(new DecompressionStream('gzip')).pipeThrough(new TextDecoderStream()).getReader();
      let buf = '';
      for (;;) { const { done, value } = await r.read(); if (done) break; buf += value; if (buf.length > PIECE) { yield buf; buf = ''; await tick(0); } }
      if (buf) yield buf;
      return;
    }
    const dec = new TextDecoder(head[0] === 0xff && head[1] === 0xfe ? 'utf-16le' : 'utf-8');
    for (let at = 0; at < file.size; at += PIECE) { await tick(at); yield dec.decode(await slice(file, at, PIECE), { stream: at + PIECE < file.size }); }
  }
  async function* linesOf(chunks) {
    let rest = '';
    for await (const c of chunks) {
      const p = (rest + c).split('\n');
      rest = p.pop();
      yield p;
    }
    if (rest) yield [rest];
  }
  // a record that may be one of Entra ID's: true if it was, whether or not it's about signing in
  const entraRow = (o, add, stats, opt) => {
    const p = Entra.fieldsOf(o);
    if (p === null) return false;
    stats.records++;
    if (p === 0) stats.other++; else { stats.cloud++; add(Entra.event(p, opt.file)); }
    return true;
  };
  const keep = (e, add, stats) => {
    if (!e || e.id === null || e.id === undefined || Number.isNaN(e.id)) { stats.bad++; return; }
    stats.records++;
    if (!F.WANTED.has(e.id)) { stats.other++; return; }
    add(e);
  };

  async function readXML(chunks, add, stats) {
    let buf = '';
    for await (const c of chunks) {
      buf += c;
      let at = 0;
      for (;;) {
        let a = buf.indexOf('<Event', at);
        while (a >= 0 && !/[\s>]/.test(buf[a + 6] || '>')) a = buf.indexOf('<Event', a + 6);   // not <Events>, <EventID>, <EventData>
        if (a < 0) { at = Math.max(at, buf.length - 8); break; }
        const z = buf.indexOf('</Event>', a);
        if (z < 0) { at = a; break; }
        keep(F.fromXML(buf.slice(a, z + 8)), add, stats);
        at = z + 8;
      }
      buf = buf.slice(at);
    }
    if (/<Event[\s>]/.test(buf)) stats.bad++;   // cut off in the middle of an event
  }

  async function readJSON(chunks, add, stats, opt) {
    const read = F.jsonReader(opt.names);
    let zeek = null;
    const one = (o) => {
      if (zeek === null) zeek = !!(o && (o['id.orig_h'] !== undefined || (o.id && o.id.orig_h)));
      if (o && o.entra && o.straylogon) { stats.records++; stats.cloud++; add({ cloud: true, id: o.EventID, t: o.TimeCreated, ...o.entra }); return; }   // this page's own export
      if (!zeek && entraRow(o, add, stats, opt)) return;
      if (zeek) zeekRow((f) => (o[f] === null ? undefined : o[f]), zeekKind((f) => f in o), add, stats); else keep(read(o), add, stats);
    };
    const parse = (x) => { try { return JSON.parse(x); } catch (e) { return undefined; } };
    // Graph wraps its list in { value: [] }, and diagnostic settings in { records: [] }
    const give = (o) => (Array.isArray(o) ? o.forEach(one) : o && Array.isArray(o.value) && !o.id ? o.value.forEach(one) : o && Array.isArray(o.records) ? o.records.forEach(one) : one(o));
    let wrapped = false;
    // Usually one object a line. When a line isn't whole, collect lines until its brackets close.
    let held = '', depth = 0, inStr = false, esc = false;
    // Entra's portal writes everything on one line, which can be hundreds of megabytes: take the objects off it as they pass
    const it = chunks[Symbol.asyncIterator](), head = await it.next();
    if (head.done) return;
    if (head.value.length > 1e6 && head.value.indexOf('\n') < 0) {
      let buf = head.value.replace(/^\uFEFF?\s*(\{[^{}[\]]*"(value|records)"\s*:\s*)?\[?/, ''), at = 0, from = -1;
      for (;;) {
        for (; at < buf.length; at++) {
          const ch = buf.charCodeAt(at);
          if (inStr) { if (esc) esc = false; else if (ch === 92) esc = true; else if (ch === 34) inStr = false; } else if (ch === 34) inStr = true; else if (ch === 123) { if (depth++ === 0) from = at; } else if (ch === 125 && depth > 0 && --depth === 0) { const o = parse(buf.slice(from, at + 1)); if (o === undefined) stats.bad++; else one(o); from = -1; }
        }
        const more = await it.next();
        if (more.done) break;
        buf = from >= 0 ? buf.slice(from) + more.value : more.value; at = from >= 0 ? buf.length - more.value.length : 0; if (from >= 0) from = 0;
      }
      if (from >= 0) stats.bad++;
      return;
    }
    const rest = (async function* () { yield head.value; for (;;) { const m = await it.next(); if (m.done) return; yield m.value; } })();
    const drop = () => { held = ''; depth = 0; inStr = false; esc = false; };
    for await (const lines of linesOf(rest)) {
      for (let l of lines) {
        l = l.replace(/^\uFEFF/, '').trim();
        if (!l) continue;
        const bare = l.replace(/^\[(?=\s*\{)/, '').replace(/[\],\s]+$/, (x) => (x.includes(']') && /\]\s*[}\]]*$/.test(l) && parse(l.replace(/,$/, '')) !== undefined ? x : ''));
        if (l[0] === '{' || l[0] === '[') {
          const o = parse(l.replace(/,\s*$/, '')) || parse(bare);
          if (o !== undefined && o !== null && typeof o === 'object') { if (held) { stats.bad++; drop(); } give(o); continue; }
        }
        if (!held && (l === '[' || l === ']' || l === ',' || (wrapped && /^[\]},]+$/.test(l)))) continue;
        if (!held && l[0] === '[') l = l.slice(1).trim();
        if (!held && l[0] !== '{') { stats.bad++; continue; }
        for (let i = 0; i < l.length; i++) {
          const ch = l[i];
          if (inStr) { if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; } else if (ch === '"') inStr = true; else if (ch === '{' || ch === '[') depth++; else if (ch === '}' || ch === ']') depth--;
        }
        held += l + '\n';
        if (depth === 2 && !wrapped && held.length < 2000 && /^\{[^{}[\]]*"(value|records)"\s*:\s*\[\s*$/.test(held)) { wrapped = true; drop(); continue; }   // the list goes on, one object after another
        if (depth <= 0) { const o = parse(held.trim().replace(/[\],]+$/, '')); if (o === undefined) stats.bad++; else give(o); drop(); } else if (held.length > 2e6) { stats.bad++; drop(); }
      }
    }
    if (held) stats.bad++;
  }

  // RFC 4180: quoted fields may hold the separator, quotes ("") and line breaks, which Splunk's _raw always does
  function csvRows(onRow) {
    let buf = '', sep = null, row = [];
    return function feed(text, last) {
      buf += text;
      if (sep === null) { const l = buf.slice(0, buf.indexOf('\n') < 0 ? undefined : buf.indexOf('\n')).replace(/"[^"]*"/g, ''); sep = [',', '\t', ';'].reduce((a, b) => (l.split(b).length > l.split(a).length ? b : a)); }
      let p = 0, start = 0;
      for (;;) {
        let v, e;
        if (buf[p] === '"') {
          e = p + 1;
          for (;;) { e = buf.indexOf('"', e); if (e < 0 || buf[e + 1] !== '"') break; e += 2; }
          if (e < 0 || (e + 1 >= buf.length && !last)) break;
          v = buf.slice(p + 1, e);
          if (v.includes('""')) v = v.replace(/""/g, '"');
          e++;
          if (buf[e] === '\r') e++;
        } else {
          const a = buf.indexOf(sep, p), n = buf.indexOf('\n', p);
          e = a < 0 ? n : n < 0 ? a : Math.min(a, n);
          if (e < 0) { if (!last) break; e = buf.length; }
          v = buf.slice(p, e);
          if (v[v.length - 1] === '\r') v = v.slice(0, -1);
        }
        row.push(v);
        p = e + 1;
        if (e >= buf.length || buf[e] === '\n') { if (row.length > 1 || row[0] !== '') onRow(row); row = []; start = p; if (e >= buf.length) break; }
        if (p >= buf.length && !last) break;
        if (p > buf.length) break;
      }
      buf = buf.slice(start); row = [];
    };
  }
  async function readCSV(chunks, add, stats, opt) {
    let at = null, raw = -1, data = -1, entra = false;
    const read = F.rowReader(opt.names);
    const feed = csvRows((row) => {
      if (!at) {
        at = new Map(row.map((h, i) => [h.trim().replace(/^\uFEFF/, ''), i]));
        raw = at.has('_raw') ? at.get('_raw') : -1; data = at.has('EventData') ? at.get('EventData') : -1;
        entra = !!Entra.fieldsOf(Object.fromEntries(Array.from(at.keys(), (k) => [k, k]))) || at.has('_raw');
        return;
      }
      if (entra) { const o = {}; for (const [k, i] of at) o[k] = row[i]; if (entraRow(o, add, stats, opt)) return; }
      let e = raw >= 0 && row[raw] ? F.fromRaw(row[raw]) : null;
      if (!e) {
        e = read((name) => { const i = at.get(name); return i === undefined ? undefined : row[i]; });
        if (data >= 0 && row[data]) { let d = row[data]; if (d[0] === '{') { try { d = JSON.parse(d); } catch (x) { d = null; } } e.f = { ...e.f, ...F.dataOf(d) }; }
      }
      keep(e, add, stats);
    });
    for await (const c of chunks) feed(c, false);
    feed('', true);
    if (at && !stats.records) throw new Error('none of its columns is an event ID. Columns: ' + Array.from(at.keys()).slice(0, 12).join(', ') + '. If yours have other names, set them under Settings, Your field names');
  }

  async function readText(chunks, add, stats) {
    let rec = [];
    const flush = () => { if (rec.length) keep(F.fromText(rec.join('\n')), add, stats); rec = []; };
    for await (const lines of linesOf(chunks)) for (const l of lines) { if (/^\d\d\/\d\d\/\d{4} \d\d:\d\d:\d\d(\.\d+)? [AP]M\s*$/.test(l)) flush(); rec.push(l); }
    flush();
  }

  // ---- Zeek: kerberos.log and ntlm.log, tab-separated or JSON lines. The rows are turned into the nearest Windows event
  // so the rest of the code has one shape, and marked as Zeek's so the page never calls them event 4769.
  const zeekKind = (has) => (has('request_type') || (has('client') && has('service')) ? 'krb' : has('server_nb_computer_name') || has('ntlm') || (has('username') && has('hostname')) ? 'ntlm' : null);
  const CIPHER = [[/^aes256/i, 18], [/^aes128/i, 17], [/^rc4|arcfour/i, 23], [/^des/i, 3]];
  const ERR = { KDC_ERR_C_PRINCIPAL_UNKNOWN: 6, KDC_ERR_S_PRINCIPAL_UNKNOWN: 7, KDC_ERR_CLIENT_REVOKED: 18, KDC_ERR_KEY_EXPIRED: 23, KDC_ERR_PREAUTH_FAILED: 24, KDC_ERR_ETYPE_NOSUPP: 14, KDC_ERR_ETYPE_NOTSUPP: 14 };
  const unhex = (s) => (typeof s === 'string' && s.includes('\\x') ? s.replace(/\\x([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))) : s);
  function zeekRow(get0, kind, add, stats) {
    if (!kind) { stats.other++; stats.records++; return; }
    const get = (k) => { const v = get0(k); return v === undefined && k.startsWith('id.') && get0('id') ? get0('id')[k.slice(3)] : v; };
    const ts = get('ts'), t = typeof ts === 'number' ? ts : /^\d+(\.\d+)?$/.test(ts) ? +ts : F.time(ts).t;
    const yes = get('success') === true || get('success') === 'T', no = get('success') === false || get('success') === 'F';
    const from = get('id.orig_h'), to = get('id.resp_h');
    stats.records++;
    if (kind === 'ntlm') {
      if (!get('username')) { stats.other++; return; }
      const server = get('server_nb_computer_name') || get('server_dns_computer_name') || to;
      add({ id: 4624, zeek: true, t, host: String(server), rec: 0, channel: 'Security', fail: no, f: { TargetUserName: get('username'), TargetDomainName: get('domainname'), WorkstationName: get('hostname'), IpAddress: from, LogonType: 3, AuthenticationPackageName: 'NTLM', Status: no ? 0xc000006d : 0 } });
      return;
    }
    const type = get('request_type'), client = String(get('client') || ''), service = String(get('service') || ''), i = client.lastIndexOf('/');
    if (type === 'AP') { stats.ap++; if (get('auth_ticket_sha256')) add({ id: 4624, zeek: true, ap: true, t, host: String(to), rec: 0, channel: 'Security', f: { IpAddress: from, LogonGuid: get('auth_ticket_sha256'), AuthenticationPackageName: 'Kerberos', LogonType: 3 } }); return; }
    if (!client) { stats.other++; return; }
    const cipher = String(get('cipher') || ''), c = CIPHER.find(([re]) => re.test(cipher)), msg = String(get('error_msg') || '');
    const status = no ? ERR[msg] || (/PREAUTH_FAILED/i.test(msg) ? 24 : /C_PRINCIPAL/i.test(msg) ? 6 : /REVOKED/i.test(msg) ? 18 : 60) : 0;
    if (!yes && !no) { stats.other++; return; }   // no reply seen: nothing to say about it
    const j = service.indexOf('/');
    add({ id: type === 'TGS' ? 4769 : 4768, zeek: true, t, host: 'zeek:' + to, rec: 0, channel: 'Security',
      f: { TargetUserName: i > 0 ? client.slice(0, i) : client, TargetDomainName: i > 0 ? client.slice(i + 1) : '', ServiceName: type === 'TGS' ? service : 'krbtgt', IpAddress: from, IpPort: get('id.orig_p'),
        TicketEncryptionType: no ? 0xffffffff : c ? c[1] : undefined, Status: status, LogonGuid: get('new_ticket_sha256') || '', Spn: j > 0 ? service : '' } });
  }
  async function readZeek(chunks, add, stats) {
    let sep = '\t', unset = '-', empty = '(empty)', at = null, kind = null;
    for await (const lines of linesOf(chunks)) for (const line of lines) {
      if (!line) continue;
      if (line[0] === '#') {
        if (line.startsWith('#separator')) { sep = unhex(line.slice(line.indexOf(' ') + 1)); continue; }
        const p = line.split(sep);
        if (p[0] === '#unset_field') unset = p[1]; else if (p[0] === '#empty_field') empty = p[1];
        else if (p[0] === '#fields') { at = new Map(p.slice(1).map((f, i) => [f, i])); kind = zeekKind((f) => at.has(f)); if (!kind) throw new Error('only Zeek\'s kerberos.log and ntlm.log are about sign-ins'); }
        continue;
      }
      if (!at) throw new Error('this Zeek log has no #fields line');
      const v = line.split(sep);
      zeekRow((f) => { const s = v[at.get(f)]; return s === undefined || s === unset ? undefined : s === empty ? '' : unhex(s); }, kind, add, stats);
    }
  }

  // ---- which is which, from the first bytes
  async function sniff(file) {
    const h = await slice(file, 0, 4096);
    if (h.toString.call(h.subarray(0, 7), 'ascii') === 'ElfFile') return 'evtx';
    if (['d4c3b2a1', 'a1b2c3d4', '4d3cb2a1', 'a1b23c4d', '0a0d0d0a'].includes(h.subarray(0, 4).toString('hex'))) return 'pcap';
    let s;
    if (h[0] === 0x1f && h[1] === 0x8b) {
      const r = file.stream().pipeThrough(new DecompressionStream('gzip')).getReader(), { value } = await r.read();
      r.cancel().catch(() => {});
      if (value && Bytes.wrap(value.buffer, value.byteOffset, 7).toString('ascii') === 'ElfFile') return 'evtx.gz';
      s = new TextDecoder().decode((value || new Uint8Array()).subarray(0, 4096));
    } else s = new TextDecoder(h[0] === 0xff && h[1] === 0xfe ? 'utf-16le' : 'utf-8').decode(h);
    s = s.replace(/^\uFEFF/, '').trimStart();
    if (s[0] === '<') return 'xml';
    if (s[0] === '{' || s[0] === '[') return 'json';
    if (s.startsWith('#separator') || s.startsWith('#fields')) return 'zeek';
    if (/^\d\d\/\d\d\/\d{4} \d\d:\d\d:\d\d(\.\d+)? [AP]M/.test(s)) return 'text';
    if (/^[^\n]*[,;\t][^\n]*\n/.test(s)) return 'csv';
    return null;
  }
  const FORMAT = { evtx: 'EVTX', 'evtx.gz': 'EVTX', xml: 'event XML', json: 'JSON', csv: 'CSV', text: 'Splunk text', zeek: 'Zeek' };

  // One file, read into what the collector keeps of it. onProgress(bytes read, records). A file that can't be read is
  // reported and whatever came before the trouble is kept. -> { part, stats, error, denied: the browser
  // wouldn't let it be read }
  async function read(file, opt, onProgress) {
    const c = (root.StraylogonCollect || require('./collect.js')).create();
    const stats = { records: 0, other: 0, bad: 0, expected: 0, got: 0, badChunks: 0, ap: 0, noTime: 0, cloud: 0 };
    let last = 0, kind = null, error = null, denied = false;
    const tick = async (at) => { const now = Date.now(); if (onProgress && now - last > 120) { last = now; onProgress(at, stats.records); await new Promise((r) => setTimeout(r, 0)); } };
    const add = (e) => {
      if (e.cloud) { const t = F.time(e.t).t; if (!(t > 0)) { stats.noTime++; return; } c.add(e.id, t, e.logged == null ? e : { ...e, logged: F.time(e.logged).t }, 0, false); return; }
      if (e.channel && !/^security$/i.test(e.channel) && !/ForwardedEvents/i.test(e.channel)) { stats.other++; return; }
      const { t, bare } = F.time(e.t);
      if (!(t > 0)) { stats.noTime++; return; }
      c.add(e.id, t, e, 0, bare);
    };
    try {
      kind = await sniff(file);
      if (kind === 'pcap') throw new Error('that is a packet capture, which is strayflow\'s job');
      if (!kind) throw new Error('not a log format this reads (EVTX, event XML, JSON, CSV, Zeek kerberos.log and ntlm.log, or Entra ID sign-ins)');
      if (kind === 'evtx') await readEVTX(file, add, tick, stats);
      else if (kind === 'evtx.gz') await readEVTX(await new Response(file.stream().pipeThrough(new DecompressionStream('gzip'))).blob(), add, tick, stats);
      else await { xml: readXML, json: readJSON, csv: readCSV, text: readText, zeek: readZeek }[kind](textOf(file, tick), add, stats, { ...opt, file: file.name });
    } catch (e) { error = e.message; denied = e.name === 'NotReadableError'; }
    return { name: file.name, size: file.size, format: stats.cloud ? 'Entra ' + FORMAT[kind] : FORMAT[kind] || '?', stats, error, denied, part: c.part() };
  }

  // Several files, merged. files: File or Blob objects with a name. opt: { names: {role: field}, zones: {name: zone} }.
  // onProgress(fraction, records) -> { log, stats }. The page keeps the files apart in session.js; tests and tools use this.
  async function open(files, opt, onProgress) {
    const S = (root.StraylogonSession || require('./session.js')).create();
    await S.add(files, opt, onProgress);
    for (const f of S.files()) if (opt && opt.zones && opt.zones[f.name]) S.setZone(f.id, opt.zones[f.name]);
    if (onProgress) onProgress(1, 0, 'Joining events and scoring');
    return S.merge(opt);
  }

  const api = { open, read, sniff, csvRows, evtxRecords };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonReaders = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
