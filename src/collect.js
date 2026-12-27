/* straylogon collect — keeps the events that are about signing in as columns of numbers, then works out who, from where
 * and to what: one account per person whichever way it was written, a machine's name behind its address at the time, one
 * sign-in when a domain controller and the server both logged it, and which rows are Windows' own machinery.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const F = root.StraylogonFields || require('./fields.js');
  const Entra = root.StraylogonEntra || require('./entra.js');

  // What a row is. The event ID stays alongside.
  const KIND = { TGT: 1, TICKET: 2, RENEW: 3, PREFAIL: 4, TICKETFAIL: 5, NTLM: 6, LOGON: 7, LOGONFAIL: 8, EXPLICIT: 9, CLOUD: 10 };
  const HIDE = { TGT: 1, MACHINE: 2, NEVER: 3 };             // why a row isn't drawn by default (NEVER: details only)
  const FLAG = { PRIV: 1, EXPLICIT: 2, DELEGATED: 4, USED: 8, ZEEK: 16, ABSORBED: 32, SELF: 64, FAIL: 128 };
  const NONE = 255;

  // ---- growable columns
  class Col {
    constructor(T) { this.T = T; this.a = new T(4096); this.n = 0; }
    grow(n) { if (this.n + n > this.a.length) { const b = new this.T(this.n + n); b.set(this.a.subarray(0, this.n)); this.a = b; } }
    push(v) { if (this.n === this.a.length) { const b = new this.T(Math.max(4096, this.n * 2)); b.set(this.a); this.a = b; } this.a[this.n++] = v; }
    done() { return this.n === this.a.length ? this.a : this.a.slice(0, this.n); }
  }
  // strings to numbers and back
  class Pool {
    constructor() { this.m = new Map(); this.list = []; }
    id(s) { let i = this.m.get(s); if (i === undefined) { i = this.list.length; this.list.push(s); this.m.set(s, i); } return i; }
  }
  // 64-bit keys (a GUID's or a ticket hash's first half, a host and logon ID) to a row number, without a string per event
  class Table {
    constructor(n) { let c = 16; while (c < n * 2) c *= 2; this.mask = c - 1; this.a = new Uint32Array(c); this.b = new Uint32Array(c); this.v = new Int32Array(c).fill(-1); }
    at(a, b) { let i = (Math.imul(a, 0x9e3779b1) ^ Math.imul(b, 0x85ebca6b)) >>> 0 & this.mask; while (this.v[i] >= 0 && (this.a[i] !== a || this.b[i] !== b)) i = (i + 1) & this.mask; return i; }
    set(a, b, v) { const i = this.at(a, b); this.a[i] = a; this.b[i] = b; this.v[i] = v; }
    get(a, b) { return this.v[this.at(a, b)]; }
  }

  const LOCAL = (ip) => ip === '::1' || ip.startsWith('127.') || ip === '0.0.0.0' || ip === '::' || /^local$/i.test(ip);
  function cleanIP(v) {
    let s = F.str(v).toLowerCase();
    if (s.startsWith('::ffff:')) s = s.slice(7);
    const z = s.indexOf('%'); if (z > 0) s = s.slice(0, z);
    if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(s)) s = s.slice(0, s.indexOf(':'));
    if (!s || LOCAL(s)) return '';
    return /^[0-9a-f:.]+$/.test(s) ? s : '';
  }
  // DOMAIN\name, name@domain or a bare name with its domain beside it
  function splitAccount(name, dom) {
    let n = F.str(name), d = F.str(dom);
    const b = n.indexOf('\\'), a = n.lastIndexOf('@');
    if (b > 0) { d = n.slice(0, b); n = n.slice(b + 1); } else if (a > 0) { d = d && !d.includes('.') && n.slice(a + 1).includes('.') ? n.slice(a + 1) : d || n.slice(a + 1); n = n.slice(0, a); }
    return [n, d.toUpperCase().replace(/\.$/, '')];
  }
  const SYSTEM = /^(system|local service|network service|anonymous logon|dwm-\d+|umfd-\d+)$/i;
  const SYSTEM_SID = /^S-1-5-(18|19|20|90-|96-)/;
  const domSid = (sid) => { const m = /^(S-1-5-21-\d+-\d+-\d+)-(\d+)$/.exec(F.str(sid)); return m ? m[1] : ''; };
  // services any machine offers under its own account; another class usually runs under a service account
  const HOST_CLASS = new Set(['host', 'cifs', 'ldap', 'gc', 'dns', 'rpc', 'rpcss', 'termsrv', 'wsman', 'http', 'www', 'restrictedkrbhost', 'krbtgt', 'dhcpserver', 'spooler', 'time', 'w3svc', 'netlogon', 'protectedstorage', 'alerter', 'schedule', 'eventlog', 'msserverclustermgmtapi', 'msserverclustermgt', 'hyper-v replica service', 'microsoft virtual console service', 'microsoft virtual system migration service', 'smtpsvc', 'exchangemdb', 'exchangerfr', 'exchangeab', 'kadmin']);

  function create() {
    const C = { t: new Col(Float64Array), id: new Col(Uint16Array), kind: new Col(Uint8Array), user: new Col(Int32Array), ip: new Col(Int32Array), ws: new Col(Int32Array), svc: new Col(Int32Array), host: new Col(Int32Array),
      status: new Col(Uint32Array), enc: new Col(Uint8Array), skey: new Col(Uint8Array), pre: new Col(Uint8Array), lt: new Col(Uint8Array), auth: new Col(Uint8Array), flags: new Col(Uint8Array), file: new Col(Uint16Array), port: new Col(Uint16Array), sid: new Col(Int32Array), ssid: new Col(Int32Array), bare: new Col(Uint8Array),
      g1: new Col(Uint32Array), g2: new Col(Uint32Array), g3: new Col(Uint32Array), g4: new Col(Uint32Array), l1: new Col(Uint32Array), l2: new Col(Uint32Array), rec: new Col(Float64Array), extra: new Col(Int32Array), opts: new Col(Uint32Array) };
    const users = new Pool(), ips = new Pool(), wss = new Pool(), svcs = new Pool(), hosts = new Pool(), extras = new Pool(), sids = new Pool();
    ips.id(''); wss.id(''); svcs.id(''); extras.id(''); sids.id('');
    const sidNames = new Map();                              // domain SID -> the names it goes by
    const link = (sid, name) => { if (!sid || !name) return; let s = sidNames.get(sid); if (!s) sidNames.set(sid, s = new Set()); if (s.size < 20) s.add(name); };
    const hostKinds = new Map();                             // host -> does it log what only a domain controller logs
    const priv = { host: new Col(Int32Array), l1: new Col(Uint32Array), l2: new Col(Uint32Array), t: new Col(Float64Array), rec: new Col(Float64Array), file: new Col(Uint16Array), bare: new Col(Uint8Array) };
    const counts = {}, zeekCounts = {}, cloudCounts = {};
    let words = [0, 0, 0, 0];
    function guid(v) {   // the all-zero GUID means "none"
      const s = F.str(v).replace(/[{}-]/g, '');
      if (s.length < 16 || /^0+$/.test(s)) { words = [0, 0, 0, 0]; return false; }
      words = [0, 8, 16, 24].map((k) => parseInt(s.slice(k, k + 8) || '0', 16) >>> 0);
      return true;
    }
    function logonId(v) {
      if (typeof v === 'number') return [Math.floor(v / 4294967296) >>> 0, v >>> 0];
      const s = F.str(v);
      if (/^0x[0-9a-f]+$/i.test(s)) { const h = s.slice(2).padStart(16, '0'); return [parseInt(h.slice(-16, -8), 16) >>> 0, parseInt(h.slice(-8), 16) >>> 0]; }
      return /^\d+$/.test(s) ? [Math.floor(+s / 4294967296) >>> 0, +s >>> 0] : [0, 0];
    }

    // One sign-in to Entra ID, from entra.js. The columns that only mean something for Windows hold its own: the session
    // where the logon GUID goes, the correlation ID where the logon ID goes, when it was written where the ticket options go.
    // An ID as a 52-bit number. All of it counts: Entra's begin with the server that answered, so many share their first half.
    const shrink = (id) => { let a = 0x811c9dc5, b = 0x9e3779b9; for (let i = 0; i < id.length; i++) { const x = id.charCodeAt(i) | 32; a = Math.imul(a ^ x, 0x01000193) >>> 0; b = Math.imul(b ^ x, 0x85ebca6b) >>> 0; b ^= b >>> 13; } return (b >>> 12) * 4294967296 + a; };
    function addCloud(t, e, file) {
      cloudCounts[e.id] = (cloudCounts[e.id] || 0) + 1;
      const cls = Entra.codeClass(e.code), id = String(e.rec || '').replace(/-/g, ''), num = id.length === 13 ? parseInt(id, 16) + 1 : id ? shrink(id) + 1 : 0;
      guid(e.session); const s = words, c = guid(e.corr) ? [(words[0] ^ Math.imul(words[2], 31)) >>> 0, (words[1] ^ Math.imul(words[3], 31)) >>> 0] : [0, 0];
      const put = { t, id: e.id, kind: KIND.CLOUD, file: file || 0, bare: 0, port: 0, sid: 0, ssid: 0, user: users.id(e.user.toLowerCase() + '\n' + (e.domain ? '@' + e.domain.toUpperCase() : '')), ip: ips.id(cleanIP(e.ip)), ws: wss.id(F.str(e.device).toUpperCase()), svc: svcs.id(F.str(e.target)), host: hosts.id(Entra.HOST),
        status: e.code, enc: NONE, skey: NONE, pre: NONE, lt: Entra.LT + e.id, auth: 4, flags: cls === 'ok' || cls === 'ask' || cls === 'wait' ? 0 : FLAG.FAIL, g1: s[0], g2: s[1], g3: s[2], g4: s[3], l1: c[0], l2: c[1], rec: num, extra: extras.id(e.info), opts: e.logged > 1e9 ? Math.floor(e.logged) : 0 };
      put.port = Math.min(e.no || 0, 65535);                 // MFA turned down, as many times as the record itself says
      for (const k of Object.keys(C)) C[k].push(put[k]);
    }

    // one event. bare: its time named no zone
    function add(id, t, e, file, bare) {
      if (e.cloud) { addCloud(t, e, file); return; }
      const f = e.f, host = hosts.id(F.str(e.host).toLowerCase() || 'unknown');
      if (e.zeek) zeekCounts[e.ap ? 'AP' : id] = (zeekCounts[e.ap ? 'AP' : id] || 0) + 1; else counts[id] = (counts[id] || 0) + 1;
      if (id === 4672) {
        const l = logonId(f.SubjectLogonId !== undefined ? f.SubjectLogonId : f.TargetLogonId);
        if (l[0] || l[1]) { priv.host.push(host); priv.l1.push(l[0]); priv.l2.push(l[1]); priv.t.push(t); priv.rec.push(e.rec || 0); priv.file.push(file || 0); priv.bare.push(bare ? 1 : 0); }
        return;
      }
      let status = F.num(f.Status), kind, flags = e.zeek ? FLAG.ZEEK : 0, svc = '', ws = '', extra = '';
      if (status === null) status = e.fail ? 0xffffffff : 0;
      let [name, dom] = splitAccount(f.TargetUserName, f.TargetDomainName);
      const sid = F.str(f.TargetSid || f.TargetUserSid);
      let ip = cleanIP(f.IpAddress), auth = 0, lt = NONE, l = [0, 0];
      switch (id) {
        case 4768: kind = status ? KIND.PREFAIL : KIND.TGT; svc = 'krbtgt'; hostKinds.set(host, true); break;
        case 4769: kind = status ? KIND.TICKETFAIL : KIND.TICKET; svc = F.str(f.ServiceName); hostKinds.set(host, true); break;
        case 4770: kind = KIND.RENEW; svc = F.str(f.ServiceName) || 'krbtgt'; hostKinds.set(host, true); break;
        case 4771: kind = KIND.PREFAIL; svc = 'krbtgt'; if (!status) status = 0xffffffff; hostKinds.set(host, true); break;
        case 4776: kind = KIND.NTLM; auth = 2; ws = F.str(f.Workstation || f.WorkstationName); break;
        case 4624: case 4625: {
          kind = id === 4625 || e.fail ? KIND.LOGONFAIL : KIND.LOGON;
          ws = F.str(f.WorkstationName || f.Workstation);
          lt = F.num(f.LogonType); if (lt === null) lt = NONE;
          const p = F.str(f.AuthenticationPackageName).toLowerCase();
          auth = p.startsWith('kerb') ? 1 : /ntlm|msv|microsoft_auth/.test(p) ? 2 : p ? 3 : 0;
          l = logonId(f.TargetLogonId);
          extra = F.str(f.ProcessName);
          if (kind === KIND.LOGONFAIL) { const sub = F.num(f.SubStatus); if (sub) status = sub; if (!status) status = 0xffffffff; } else status = 0;
          break;
        }
        case 4648: {
          kind = KIND.EXPLICIT; status = 0;
          svc = F.str(f.TargetServerName);
          extra = F.str(f.ProcessName);
          // logged on the machine the account was used from; the address, when there is one, is where the caller sat
          ip = ''; ws = '';
          break;
        }
        default: return;
      }
      if (id >= 4768 && id <= 4771) { auth = 1; if (!ip) ws = F.str(f.WorkstationName); }   // Windows only gives an address; anonymised logs give a name
      if (e.ap) { kind = KIND.LOGON; name = ''; }
      if (!name && !e.ap) { if (kind !== KIND.LOGONFAIL && kind !== KIND.NTLM && kind !== KIND.PREFAIL && kind !== KIND.TICKETFAIL) return; name = '(no name)'; }
      const sys = SYSTEM.test(name) || SYSTEM_SID.test(sid);
      if (sys) dom = '';
      // who is who: names that share a domain's SID are the same domain
      const ds = domSid(sid);
      if (ds) link(ds, dom);
      if (id === 4768) { const s = F.str(f.ServiceSid), k = domSid(s); if (k && s.endsWith('-502')) { const h = hosts.list[host], i = h.indexOf('.'); if (i > 0) link(k, h.slice(i + 1).toUpperCase()); } }
      const spn = F.str(f.Spn);
      if (spn) extra = spn;
      if (id === 4768 || id === 4769) { const adv = F.str(f.ClientAdvertizedEncryptionTypes); if (adv) extra = adv.replace(/\s+/g, ' '); }
      const tr = F.str(f.TransmittedServices);
      if (tr) { flags |= FLAG.DELEGATED; extra = tr.replace(/\s+/g, ' '); }
      if (/^(winlogon|user32|seclogo)/i.test(ws) === false) ws = ws.replace(/^\\+/, '');
      let enc = F.num(f.TicketEncryptionType);
      if (enc === null || enc > 254) enc = NONE;            // 0xffffffff on a failed request is "no ticket", not a weak cipher
      if (kind === KIND.PREFAIL || kind === KIND.TICKETFAIL) enc = NONE;
      let sk = F.num(f.SessionKeyEncryptionType); if (sk === null || sk > 254) sk = NONE;
      let pre = F.num(f.PreAuthType); if (pre === null || pre > 254) pre = NONE;
      if (status) flags |= FLAG.FAIL;
      if (guid(f.LogonGuid) || guid(f.TargetLogonGuid)) { /* words are set */ }
      C.t.push(t); C.id.push(id); C.kind.push(kind); C.file.push(file || 0); C.bare.push(bare ? 1 : 0); C.port.push(F.num(f.IpPort) || 0); C.sid.push(sids.id(sid)); C.ssid.push(sids.id(id === 4768 && F.str(f.ServiceSid).endsWith('-502') ? F.str(f.ServiceSid) : ''));
      C.user.push(users.id((sys ? '*' : '') + name.toLowerCase() + '\n' + dom)); C.ip.push(ips.id(ip)); C.ws.push(wss.id(ws.toUpperCase())); C.svc.push(svcs.id(svc)); C.host.push(host);
      C.status.push(status); C.enc.push(enc); C.skey.push(sk); C.pre.push(pre); C.lt.push(lt > 254 ? NONE : lt); C.auth.push(auth); C.flags.push(flags);
      C.g1.push(words[0]); C.g2.push(words[1]); C.g3.push(words[2]); C.g4.push(words[3]); C.l1.push(l[0]); C.l2.push(l[1]); C.rec.push(e.rec || 0); C.extra.push(extras.id(extra)); C.opts.push(F.num(f.TicketOptions) || 0);
    }

    // What one file held, kept as it is so files can be added, taken away or given another time zone without reading any of
    // them again. About 100 bytes an event.
    function part() {
      const c = {}, pv = {};
      for (const k of Object.keys(C)) { c[k] = C[k].done(); C[k] = null; }
      for (const k of Object.keys(priv)) pv[k] = priv[k].done();
      const span = (t, b, a) => { for (let i = 0; i < t.length; i++) { if (t[i] < a[0]) a[0] = t[i]; if (t[i] > a[1]) a[1] = t[i]; if (b[i]) a[2]++; } return a; };
      const at = span(pv.t, pv.bare, span(c.t, c.bare, [Infinity, -Infinity, 0]));
      return { n: c.t.length, t0: at[0], t1: at[1], bare: at[2], cols: c, priv: pv, users: users.list, ips: ips.list, wss: wss.list, svcs: svcs.list, hosts: hosts.list, extras: extras.list, sids: sids.list,
        sidNames: Array.from(sidNames, ([k, v]) => [k, Array.from(v)]), kinds: Array.from(hostKinds.keys()), counts, zeekCounts, cloudCounts };
    }
    // Copies a file's events in after the ones already here. shift: its clock's time to UTC, for times that named no zone.
    let files = 0;
    function take(p, file, shift) {
      files++;
      const map = (list, pool) => Int32Array.from(list, (x) => pool.id(x));
      const m = { user: map(p.users, users), ip: map(p.ips, ips), ws: map(p.wss, wss), svc: map(p.svcs, svcs), host: map(p.hosts, hosts), extra: map(p.extras, extras) }, sm = map(p.sids, sids);
      m.sid = m.ssid = sm;
      const copy = (from, to) => {
        for (const k of Object.keys(to)) {
          const src = from[k], n = src.length, col = to[k]; col.grow(n);
          const a = col.a, o = col.n, mm = m[k];
          if (k === 'file') a.fill(file, o, o + n); else if (mm) for (let i = 0; i < n; i++) a[o + i] = mm[src[i]]; else a.set(src, o);
          if (k === 't' && shift) { const b = from.bare; for (let i = 0; i < n; i++) if (b[i]) a[o + i] = shift(src[i]); }
          col.n = o + n;
        }
      };
      for (const c of Object.values(C).concat(Object.values(priv))) if (!c.n) c.a = new c.T(0);
      copy(p.cols, C); copy(p.priv, priv);
      for (const [k, v] of p.sidNames) for (const x of v) link(k, x);
      for (const h of p.kinds) hostKinds.set(m.host[h], true);
      for (const [to, from] of [[counts, p.counts], [zeekCounts, p.zeekCounts], [cloudCounts, p.cloudCounts]]) for (const k of Object.keys(from)) to[k] = (to[k] || 0) + from[k];
    }

    // ------------------------------------------------------------ once everything is read
    // DC01 and DC01.corp.example.local are one machine, when only one domain here has a DC01
    function sameHosts() {
      const full = new Map(), plain = (h) => !h.includes('.') && !h.includes(':') && h !== 'unknown' && h !== Entra.HOST;
      hosts.list.forEach((h, i) => { if (/[a-z]/.test(h) && h.includes('.') && !h.startsWith('zeek:')) { const s = h.slice(0, h.indexOf('.')); full.set(s, full.has(s) ? -1 : i); } });
      const to = Int32Array.from(hosts.list, (h, i) => (plain(h) && full.get(h) >= 0 ? full.get(h) : i));
      if (to.every((x, i) => x === i)) return;
      for (const c of [C.host, priv.host]) for (let i = 0; i < c.n; i++) c.a[i] = to[c.a[i]];
      for (const h of Array.from(hostKinds.keys())) hostKinds.set(to[h], true);
    }

    // The events as columns: in time order, whatever order the files and their rows came in (Splunk gives the newest
    // first), and each record once.
    // A record that's in two files is found in two ways. By its number: the same machine, record number, event ID and
    // account within a second (an export may have rounded the time; the time is checked because a rebuilt machine counts from the
    // start again). Without a number: the same machine, second, event, account, address, port and service, but only
    // between files and one for one, because two events that look alike in one file really are two.
    function settle() {
      sameHosts();
      const R = {};
      for (const k of Object.keys(C)) { R[k] = C[k].done(); C[k] = null; }
      let n = R.t.length;
      const t = R.t, rec = R.rec, host = R.host, id = R.id, file = R.file, notes = { duplicates: 0, dupOf: {}, steps: 0 };
      let gone = 0;
      let sorted = true;
      for (let i = 1; i < n; i++) if (t[i] < t[i - 1]) { sorted = false; break; }
      let order = null;
      if (!sorted) {
        const rank = new Int32Array(hosts.list.length); hosts.list.map((h, i) => [h, i]).sort((a, b) => (a[0] < b[0] ? -1 : 1)).forEach(([, i], r) => { rank[i] = r; });
        order = new Uint32Array(n);
        for (let i = 0; i < n; i++) order[i] = i;
        order.sort((a, b) => t[a] - t[b] || rec[a] - rec[b] || rank[host[a]] - rank[host[b]] || id[a] - id[b] || a - b);
      }
      const at = (i) => (order ? order[i] : i);
      const dead = new Uint8Array(n);
      const unknown = hosts.m.get('unknown');
      const cloud = (i) => R.kind[i] === KIND.CLOUD;
      const kill = (i, step) => { dead[i] = 1; gone++; if (step) notes.steps++; else { notes.duplicates++; notes.dupOf[file[i]] = (notes.dupOf[file[i]] || 0) + 1; } const c = cloud(i) ? cloudCounts : R.flags[i] & FLAG.ZEEK ? zeekCounts : counts; c[id[i]]--; };
      // of two copies, the one that says more stays
      const says = (i) => (R.enc[i] !== NONE) + (R.pre[i] !== NONE) + (R.lt[i] !== NONE) + (R.skey[i] !== NONE) + (R.ip[i] > 0) + (R.port[i] > 0) + (R.g1[i] > 0) + (R.sid[i] > 0) + (R.extra[i] > 0) + (R.opts[i] > 0) + (rec[i] > 0) + (t[i] % 1 !== 0);
      const alike = (a, b) => R.user[a] === R.user[b] && R.svc[a] === R.svc[b];
      const plain = files > 1 ? Int32Array.from(users.list, (u) => names1.id(u.slice(0, u.lastIndexOf('\n')))) : null, noName = names1.id('(no name)');
      const sameUser = (a, b) => { const x = plain[R.user[a]], y = plain[R.user[b]]; return x === y || x === noName || y === noName; };
      // Entra writes one sign-in again each time it gets further, under the same ID. It's kept once, as it ended: signed in if
      // it ever was, else the last failure, else where it stopped. opts becomes how often MFA was turned down on the way.
      if (Object.keys(cloudCounts).length) {
        const by = new Map(), far = (i) => { const c = Entra.codeClass(R.status[i]); return c === 'ok' ? 3 : c === 'ask' || c === 'wait' ? 1 : 2; };
        for (let q = 0; q < n; q++) { const i = at(q); if (cloud(i) && rec[i]) { const k = rec[i] + '|' + id[i], l = by.get(k); if (l) l.push(i); else by.set(k, [i]); } else if (cloud(i)) R.opts[i] = R.status[i] === 500121 ? Math.max(1, R.port[i]) : 0; }
        for (const l of by.values()) {
          let best = l[0]; const no = new Set(); let said = 0;
          for (const i of l) { if (R.status[i] === 500121) { if (R.opts[i]) no.add(R.opts[i]); said = Math.max(said, R.port[i], 1); } if (i !== best && (far(i) > far(best) || (far(i) === far(best) && (R.opts[i] > R.opts[best] || (R.opts[i] === R.opts[best] && t[i] > t[best]))))) best = i; }
          const seen = new Set([file[best]]);
          for (const i of l) if (i !== best) { kill(i, seen.has(file[i])); seen.add(file[i]); }
          R.opts[best] = Math.max(no.size, said);
        }
      }
      let bareRec = false;
      if (files > 1) {
        const seen = new Table(n);
        for (let q = 0; q < n; q++) {
          const i = at(q);
          if (!rec[i]) { bareRec = true; continue; }
          if (cloud(i)) continue;
          const a = rec[i] >>> 0, b = (host[i] * 65536 + id[i]) >>> 0, j = seen.get(a, b);
          if (j >= 0 && t[i] - t[j] <= 1 && rec[j] === rec[i] && sameUser(i, j) && (host[i] !== unknown || alike(i, j))) {
            if (file[i] !== file[j] && says(i) > says(j)) { kill(j); seen.set(a, b, i); } else kill(i);
          } else seen.set(a, b, i);
        }
      } else {   // one file: only an export that lists a record twice, so look back over the same instant and no further
        const live = []; let from = 0;
        for (let q = 0; q < n; q++) {
          const i = at(q);
          if (live.length > from && t[live[from]] !== t[i]) { live.length = 0; from = 0; }
          if (rec[i] && !cloud(i)) { let same = false; for (let k = live.length - 1; k >= Math.max(0, live.length - 200); k--) { const j = live[k]; if (rec[j] === rec[i] && host[j] === host[i] && id[j] === id[i] && alike(i, j)) { same = true; break; } } if (same) { kill(i); continue; } }
          live.push(i);
        }
      }
      if (bareRec) {
        const low = Int32Array.from(svcs.list, (x) => names1.id(x.toLowerCase()));
        for (let q = 0; q < n;) {
          const sec = Math.floor(t[at(q)]); let z = q, any = false;
          while (z < n && Math.floor(t[at(z)]) === sec) { if (!rec[at(z)]) any = true; z++; }
          if (any) {
            const by = new Map();
            for (const numbered of [true, false]) for (let k = q; k < z; k++) {   // records with a number first: they're known to differ
              const i = at(k);
              if (dead[i] || (rec[i] > 0) !== numbered || (cloud(i) && numbered)) continue;
              const key = host[i] + '|' + id[i] + '|' + plain[R.user[i]] + '|' + low[R.svc[i]] + '|' + R.ip[i] + '|' + R.ws[i] + '|' + R.status[i];
              let l = by.get(key); if (!l) by.set(key, l = []);
              let hit = null;
              if (!numbered) for (const x of l) {
                if (x.files.has(file[i])) continue;
                const p1 = R.port[i], p2 = R.port[x.i];
                if (p1 === p2) { hit = x; break; } else if ((!p1 || !p2) && !hit) hit = x;
              }
              if (!hit) { l.push({ i, files: new Set([file[i]]) }); continue; }
              hit.files.add(file[i]);
              if (says(i) > says(hit.i)) { if (!rec[i]) rec[i] = rec[hit.i]; kill(hit.i); hit.i = i; } else kill(i);
            }
          }
          q = z;
        }
      }
      if (gone || order) {
        const keep = new Uint32Array(n - gone); let m = 0;
        for (let q = 0; q < n; q++) { const i = at(q); if (!dead[i]) keep[m++] = i; }
        for (const k of Object.keys(R)) { const src = R[k], out = new src.constructor(m); for (let i = 0; i < m; i++) out[i] = src[keep[i]]; R[k] = out; }
        n = m;
      }
      const P = {}; for (const k of Object.keys(priv)) P[k] = priv[k].done();
      if (files > 1 && P.t.length) {
        const seen = new Table(P.t.length), left = [];
        for (let i = 0; i < P.t.length; i++) { const a = P.rec[i] >>> 0, b = P.host[i] >>> 0, j = P.rec[i] ? seen.get(a, b) : -1; if (j >= 0 && Math.abs(P.t[i] - P.t[j]) <= 1) { counts[4672]--; continue; } if (P.rec[i]) seen.set(a, b, i); left.push(i); }
        if (left.length < P.t.length) for (const k of Object.keys(P)) { const src = P[k]; P[k] = src.constructor.from(left, (i) => src[i]); }
      }
      return { R, P, n, notes };
    }
    const names1 = new Pool();

    // opt.alias: { 'mssqlsvc/SQL01': 'svc_sql01' }, services Zeek and Windows call by different names
    function finish(opt) {
      const { R, P, n, notes } = settle();
      // the join key: a GUID's or a ticket hash's 128 bits in two numbers
      for (let i = 0; i < n; i++) if (R.g3[i] || R.g4[i]) R.g2[i] = (R.g2[i] ^ Math.imul(R.g3[i], 31) ^ Math.imul(R.g4[i], 17)) >>> 0;
      R.g3 = R.g4 = null;

      // ---- domains: every name a domain goes by gets one label
      const parent = new Map(), find = (d) => { let x = d; while (parent.get(x) !== x) { if (!parent.has(x)) parent.set(x, x); x = parent.get(x); } return x; };
      const union = (a, b) => { const x = find(a), y = find(b); if (x !== y) parent.set(x, y); };
      const hostDom = hosts.list.map((h) => { const i = h.indexOf('.'); return /^[\d.:]+$/.test(h) || h.startsWith('zeek:') || i < 0 ? '' : h.slice(i + 1).toUpperCase(); });
      const sidOf = new Map();
      for (const [sid, names] of sidNames) { const l = Array.from(names); l.forEach((x) => { union(l[0], x); }); sidOf.set(sid, l[0]); }
      const rawUsers = users.list.map((s) => { const i = s.lastIndexOf('\n'); return { name: s.slice(0, i), dom: s.slice(i + 1) }; });
      for (const u of rawUsers) if (u.dom) find(u.dom);
      // Entra's accounts have a domain of their own, written @CORP.EXAMPLE. It's the same people as a Windows domain when the
      // name is exactly the same, or when you've said so (opt.alias: { '@corp.com': 'CORP' }).
      const cloudDom = (d) => d[0] === '@';
      hostDom.forEach((d) => d && find(d));
      for (const d of Array.from(parent.keys())) if (cloudDom(d)) { const same = ((opt && opt.alias) || {})[d.toLowerCase()] || d.slice(1), to = same.toUpperCase(); if (parent.has(to)) union(d, to); }
      // with no SID to go by: CORP is CORP.EXAMPLE.LOCAL when that is the only DNS domain that starts with it, and
      // the SIDs seen don't say otherwise
      const sidRoots = new Map();
      for (const [sid, names] of sidNames) for (const x of names) { const r = find(x); if (!sidRoots.has(r)) sidRoots.set(r, new Set()); sidRoots.get(r).add(sid); }
      const byLabel = new Map();
      for (const d of parent.keys()) if (d.includes('.')) { const l = d.split('.')[0]; if (!byLabel.has(l)) byLabel.set(l, new Set()); byLabel.get(l).add(find(d)); }
      for (const d of Array.from(parent.keys())) {
        if (d.includes('.') || !byLabel.has(d) || byLabel.get(d).size !== 1) continue;
        const r = Array.from(byLabel.get(d))[0], a = sidRoots.get(find(d)), b = sidRoots.get(find(r));
        if (a && b && !Array.from(a).some((s) => b.has(s))) continue;
        union(d, r);
      }
      const label = new Map();                              // root -> the short name shown
      for (const d of parent.keys()) { const r = find(d), now = label.get(r); const cand = d.includes('.') ? d.split('.')[0] : d; if (cloudDom(d) && d !== r) continue; if (cloudDom(d)) { label.set(r, { text: d.slice(1).toLowerCase(), nb: true, cloud: true }); continue; } if (now === undefined || (!d.includes('.') && !now.nb)) label.set(r, { text: cand, nb: !d.includes('.') }); }

      // ---- the accounts. A bare name belongs to the domain that has it, if only one does.
      const uRows = new Uint32Array(rawUsers.length), dRows = new Map();
      for (let i = 0; i < n; i++) uRows[R.user[i]]++;
      rawUsers.forEach((u, i) => { if (u.dom) { const r = find(u.dom); dRows.set(r, (dRows.get(r) || 0) + uRows[i]); } });
      const isDC = hosts.list.map((_, i) => hostKinds.get(i) === true);
      hostDom.forEach((d, i) => { if (d && isDC[i]) { const r = find(d); dRows.set(r, (dRows.get(r) || 0) + 1); } });
      const short = (h) => { const i = h.indexOf('.'); return (/^[\d.:]+$/.test(h) || i < 0 ? h : h.slice(0, i)).toUpperCase(); };
      const hostNames = new Set(hosts.list.map(short));
      const main = Array.from(dRows).filter(([r]) => !hostNames.has(label.get(r).text)).sort((a, b) => cloudDom(a[0]) - cloudDom(b[0]) || b[1] - a[1])[0];
      const mainRoot = main ? main[0] : null;
      const homes = new Map();
      rawUsers.forEach((u) => { if (u.dom && !cloudDom(u.dom)) { if (!homes.has(u.name)) homes.set(u.name, new Set()); homes.get(u.name).add(find(u.dom)); } });
      const names = new Pool();                             // accounts as shown
      const show = (name, r) => {
        if (name[0] === '*') return name.slice(1).toUpperCase();
        const nm = name.endsWith('$') ? name.toUpperCase() : name;
        return r == null || r === mainRoot ? nm : cloudDom(r) ? nm + '@' + label.get(r).text : label.get(r).text + '\\' + nm;
      };
      const fixed = rawUsers.map((u) => (u.name[0] === '*' ? names.id(show(u.name)) : u.dom ? names.id(show(u.name, find(u.dom))) : -1));
      const bareAt = new Map();
      function bareUser(ui, hi) {                           // depends on who logged it
        const k = ui + '|' + hi; let v = bareAt.get(k);
        if (v !== undefined) return v;
        const u = rawUsers[ui], h = homes.get(u.name);
        let r = mainRoot;
        if (isDC[hi] && hostDom[hi]) r = find(hostDom[hi]);
        else if (h && h.size === 1) r = Array.from(h)[0];
        else if (h && h.size > 1 && !h.has(mainRoot)) r = Array.from(h)[0];
        bareAt.set(k, v = names.id(show(u.name, r)));
        return v;
      }

      // ---- machines. FILE01 and FILE01.corp.example.local are one, unless two domains each have a FILE01.
      const suffixes = new Map();
      hosts.list.forEach((h, i) => { if (hostDom[i]) { const s = short(h); if (!suffixes.has(s)) suffixes.set(s, new Set()); suffixes.get(s).add(find(hostDom[i])); } });
      // a computer's own account says which domain it's in as well, as long as a SID vouches for the domain
      for (const u of rawUsers) if (u.name.endsWith('$') && u.dom && sidRoots.has(find(u.dom))) { const s = short(u.name.slice(0, -1)); if (!suffixes.has(s)) suffixes.set(s, new Set()); suffixes.get(s).add(find(u.dom)); }
      // NetBIOS, and a computer's account, cut its name at 15 letters; give it back its whole name when only one machine fits
      const logged = new Set(hosts.list.map(short)), whole = new Set(rawUsers.filter((u) => u.name.endsWith('$')).map((u) => u.name.slice(0, -1).toUpperCase())), longer = new Map();
      for (const k of logged) if (k.length > 15 && !/[.:]/.test(k)) { const c = k.slice(0, 15); longer.set(c, longer.has(c) || logged.has(c) || whole.has(k) ? null : k); }
      const machineKey = (name, r) => { const s = longer.get(short(name)) || short(name); const x = suffixes.get(s); return x && x.size > 1 && r != null && r !== mainRoot ? label.get(r).text + '\\' + s : s; };
      const places = new Pool();                            // machines, addresses and services as shown
      const hostKey = hosts.list.map((h, i) => (h.startsWith('zeek:') ? -1 : h === Entra.HOST ? places.id(Entra.PLACE) : places.id(machineKey(h, hostDom[i] ? find(hostDom[i]) : null))));

      const user = new Int32Array(n);
      for (let i = 0; i < n; i++) user[i] = fixed[R.user[i]] >= 0 ? fixed[R.user[i]] : bareUser(R.user[i], R.host[i]);
      const isMachine = names.list.map((x) => x.endsWith('$')), isSystem = names.list.map((x) => SYSTEM.test(x));

      // ---- names for addresses, from what the machines themselves asked for: WS01$ asking from 10.0.0.5 makes 10.0.0.5
      // WS01 around that time. Between two different machines, or long after the last sight of one, it stays an address.
      const sight = new Map(), itsName = new Map();
      // SALES\WS01$ is WS01, as its own log calls it, unless another domain has a WS01 too
      const ownName = (u) => { let x = itsName.get(u); if (x === undefined) { const nm = names.list[u], i = nm.lastIndexOf('\\'), s = longer.get(nm.slice(i + 1, -1)) || nm.slice(i + 1, -1), d = suffixes.get(s); itsName.set(u, x = i >= 0 && d && d.size > 1 ? nm.slice(0, i + 1) + s : s); } return x; };
      const see = (ip, t, name) => { let s = sight.get(ip); if (!s) sight.set(ip, s = { t: [], m: [] }); const k = s.t.length - 1; if (k >= 1 && s.m[k] === name && s.m[k - 1] === name) { s.t[k] = t; return; } s.t.push(t); s.m.push(name); };
      for (let i = 0; i < n; i++) {
        const ip = R.ip[i], k = R.kind[i];
        if (!ip) continue;
        if (isMachine[user[i]] && (k === KIND.TGT || k === KIND.TICKET || (k === KIND.LOGON && R.auth[i] === 1))) see(ip, R.t[i], ownName(user[i]));
        else if (R.ws[i] && R.auth[i] === 2 && (k === KIND.LOGON)) { const w = short(wss.list[R.ws[i]]); see(ip, R.t[i], longer.get(w) || w); }
      }
      const HOLD = 10 * 3600, CLOSE = 300;
      function machineAt(ip, t) {
        const s = sight.get(ip);
        if (!s) return null;
        let lo = 0, hi = s.t.length;
        while (lo < hi) { const mid = (lo + hi) >> 1; if (s.t[mid] <= t) lo = mid + 1; else hi = mid; }
        const b = lo - 1, a = lo, tb = b >= 0 ? t - s.t[b] : Infinity, ta = a < s.t.length ? s.t[a] - t : Infinity;
        if (b >= 0 && a < s.t.length && s.m[a] === s.m[b]) return s.m[a];     // seen before and after: the same machine
        if (Math.min(ta, tb) > HOLD) return null;
        if (tb < Infinity && ta < Infinity) return tb < CLOSE && ta > CLOSE ? s.m[b] : ta < CLOSE && tb > CLOSE ? s.m[a] : null;
        return tb <= ta ? s.m[b] : s.m[a];
      }
      const known = new Set(hosts.list.map(short)); for (const x of names.list) if (x.endsWith('$') && !x.includes('\\')) known.add(x.slice(0, -1));
      const station = wss.list.map((w) => { const s = short(w); return longer.get(s) || s; });
      const src = new Int32Array(n), svc = new Int32Array(n), hide = new Uint8Array(n);
      let named = 0, unnamed = 0;
      const nameAt = new Map();
      for (let i = 0; i < n; i++) {
        const ip = R.ip[i];
        let s;
        if (R.kind[i] === KIND.CLOUD) s = places.id(R.ws[i] ? station[R.ws[i]] : ip ? ips.list[ip] : '(unknown)');   // an outside address says nothing about a machine in here
        else if (ip) {
          const nm = machineAt(ip, R.t[i]);
          if (nm) { named++; let pid = nameAt.get(nm); if (pid === undefined) nameAt.set(nm, pid = places.id(nm)); s = pid; } else { unnamed++; s = places.id(ips.list[ip]); }
        } else if (R.ws[i]) s = places.id(station[R.ws[i]]);
        else s = hostKey[R.host[i]] >= 0 ? hostKey[R.host[i]] : places.id('(unknown)');
        src[i] = s;
      }

      // ---- Zeek beside Windows. Zeek sees a controller by its address and a service by the name it was asked for. Where a
      // controller's own log is here too, both have the same requests: the same account, address and port, moments apart.
      // That says which controller the address is, which account runs the service, and which of Zeek's rows to leave out.
      const spnKey = (raw) => { const k = raw.indexOf('/'); return k > 0 ? raw.slice(0, k).toLowerCase() + '/' + short(raw.slice(k + 1).split(/[/:@]/)[0]) : ''; };
      const zeekIP = hosts.list.map((h) => (h.startsWith('zeek:') ? h.slice(5) : '')), zeekPlace = hosts.list.map(() => -1), twin = new Int32Array(n).fill(-1), runs = new Map(Object.entries((opt && opt.alias) || {}));
      const krb = (k) => (k === KIND.TGT || k === KIND.PREFAIL ? 1 : k === KIND.TICKET || k === KIND.TICKETFAIL ? 2 : 0);
      if (zeekIP.some(Boolean)) {
        const by = new Map(), votes = new Map(), seen = new Map(), spanOf = new Map();
        const key = (i, port) => user[i] + '|' + R.ip[i] + '|' + krb(R.kind[i]) + '|' + (R.flags[i] & FLAG.FAIL ? 1 : 0) + '|' + port;
        const put = (k, i) => { let l = by.get(k); if (!l) by.set(k, l = []); l.push(i); };
        for (let i = 0; i < n; i++) if (krb(R.kind[i]) && !zeekIP[R.host[i]] && R.ip[i]) { put(key(i, R.port[i]), i); if (R.port[i]) put(key(i, 'any'), i); const s = spanOf.get(R.host[i]); if (s) s[1] = R.t[i]; else spanOf.set(R.host[i], [R.t[i], R.t[i]]); }
        const used = new Uint8Array(n), near = (l, i, within) => {
          if (!l) return -1;
          let lo = 0, hi = l.length; while (lo < hi) { const m = (lo + hi) >> 1; if (R.t[l[m]] < R.t[i] - within) lo = m + 1; else hi = m; }
          let best = -1; for (let q = lo; q < l.length && R.t[l[q]] <= R.t[i] + within; q++) if (!used[l[q]] && (best < 0 || Math.abs(R.t[l[q]] - R.t[i]) < Math.abs(R.t[best] - R.t[i]))) best = l[q];
          return best;
        };
        if (by.size) for (let i = 0; i < n; i++) {
          const z = R.host[i];
          if (!zeekIP[z] || !krb(R.kind[i]) || !R.ip[i]) continue;
          // the port makes it certain, so the clocks may differ by as much as Kerberos allows; without one, two seconds
          let w = R.port[i] ? near(by.get(key(i, R.port[i])), i, 300) : -1;
          if (w < 0) w = near(by.get(key(i, R.port[i] ? 0 : 'any')), i, 2);
          for (const [h, s] of spanOf) if (R.t[i] >= s[0] - 2 && R.t[i] <= s[1] + 2) seen.set(z + '|' + h, (seen.get(z + '|' + h) || 0) + 1);
          if (w < 0) continue;
          used[w] = 1; twin[i] = w; const v = z + '|' + R.host[w]; votes.set(v, (votes.get(v) || 0) + 1);
        }
        const same = new Map();                             // Zeek's address -> the machine whose log agrees with it
        for (const [v, c] of votes) { const [z, h] = v.split('|').map(Number); if (c >= Math.min(3, seen.get(v)) && c >= seen.get(v) * 0.5) same.set(z, h); }
        const kinds = new Map();
        let twice = 0;
        for (let i = 0; i < n; i++) {
          const w = twin[i];
          if (w < 0) continue;
          if (same.get(R.host[i]) !== R.host[w]) { twin[i] = -1; continue; }
          twice++;
          if (R.kind[i] === KIND.TICKET) { const s = spnKey(svcs.list[R.svc[i]]), a = svcs.list[R.svc[w]]; if (s && a && !a.includes('/')) { let m = kinds.get(s); if (!m) kinds.set(s, m = new Map()); m.set(a, (m.get(a) || 0) + 1); } }
        }
        for (const [s, m] of kinds) { const [a, c] = Array.from(m).sort((x, y) => y[1] - x[1])[0]; if (c * 2 > Array.from(m.values()).reduce((x, y) => x + y, 0)) runs.set(s, a); }
        notes.zeekTwice = twice;
        zeekIP.forEach((ip, z) => {                          // its name: from the log that agrees, or from its own requests
          if (!ip) return;
          let name = same.has(z) ? places.list[hostKey[same.get(z)]] : null;
          if (!name) { const s = sight.get(ips.m.get(ip)), c = new Map(); if (s) for (const m of s.m) c.set(m, (c.get(m) || 0) + 1); const top = Array.from(c).sort((x, y) => y[1] - x[1])[0]; if (top) name = top[0]; }
          zeekPlace[z] = places.id(name || ip);
        });
      }

      // ---- what each row asked for or reached. svcType: 1 a machine, 2 a service account, 3 krbtgt, 4 a check by a DC
      const svcType = [], svcAt = new Map();
      const place = (name, type) => { const p = places.id(name); if (!svcType[p] || type < svcType[p]) svcType[p] = type; return p; };
      const krbtgt = place('krbtgt', 3);
      function service(si, hi) {
        const k = si + '|' + (hostDom[hi] ? find(hostDom[hi]) : ''); let v = svcAt.get(k);
        if (v !== undefined) return v;
        const raw = svcs.list[si], r = hostDom[hi] ? find(hostDom[hi]) : null, [nm] = splitAccount(raw, '');
        const sl = raw.indexOf('/'), acct = sl > 0 ? runs.get(spnKey(raw)) : undefined;
        if (acct !== undefined && !acct.includes('/')) v = acct.endsWith('$') ? place(machineKey(acct.slice(0, -1), r), 1) : place(r == null || r === mainRoot ? acct.toLowerCase() : label.get(r).text + '\\' + acct.toLowerCase(), 2);
        else if (!raw) v = place('(not named)', 2);
        else if (/^krbtgt(\/|$)/i.test(raw)) v = krbtgt;
        else if (sl > 0) {                                   // an SPN: on failed requests, and in Zeek's log
          const cls = raw.slice(0, sl).toLowerCase(), h = raw.slice(sl + 1).split(/[/:@]/)[0];
          // a web service on a name that's no machine here runs under an account; on a machine's own name it's the machine's
          v = HOST_CLASS.has(cls) && !((cls === 'http' || cls === 'www') && !known.has(short(h))) ? place(machineKey(h, r), 1) : place(cls + '/' + short(h), 2);
        } else if (nm.endsWith('$')) v = place(machineKey(nm.slice(0, -1), r), 1);
        else v = place(r == null || r === mainRoot ? nm.toLowerCase() : label.get(r).text + '\\' + nm.toLowerCase(), 2);
        svcAt.set(k, v);
        return v;
      }
      for (let i = 0; i < n; i++) {
        const k = R.kind[i], h = R.host[i];
        if (k === KIND.CLOUD) svc[i] = place(svcs.list[R.svc[i]] || '(app not named)', 5);
        else if (k === KIND.TGT || k === KIND.PREFAIL) svc[i] = krbtgt;
        else if (k === KIND.TICKET || k === KIND.TICKETFAIL || k === KIND.RENEW) svc[i] = service(R.svc[i], h);
        else if (k === KIND.NTLM) svc[i] = isDC[h] ? place('NTLM', 4) : place(places.list[hostKey[h]], 1);
        else if (k === KIND.EXPLICIT) { const s = svcs.list[R.svc[i]]; const nm = !s || /^localhost$/i.test(s) || LOCAL(s) ? places.list[hostKey[h]] : s.includes('/') ? s.split('/')[1].split(':')[0] : s; const ip = cleanIP(nm); svc[i] = place(ip ? machineAt(ips.m.get(ip), R.t[i]) || ip : machineKey(nm, null), 1); if (svc[i] === src[i]) R.flags[i] |= FLAG.SELF; }
        else svc[i] = place(places.list[hostKey[h]] !== undefined ? places.list[hostKey[h]] : short(hosts.list[h]), 1);
      }

      // ---- domain controllers are the machines that logged Kerberos. Servers that most machines sign in to by themselves
      // are kept apart: that traffic is machinery too
      const dcs = new Set();
      hosts.list.forEach((_, i) => { if (isDC[i] && hostKey[i] >= 0) dcs.add(hostKey[i]); if (isDC[i] && zeekPlace[i] >= 0) dcs.add(zeekPlace[i]); });
      const askers = new Map(), allMachines = new Set();
      for (let i = 0; i < n; i++) if (R.kind[i] === KIND.TICKET && isMachine[user[i]]) { allMachines.add(user[i]); if (svcType[svc[i]] === 1) { if (!askers.has(svc[i])) askers.set(svc[i], new Set()); askers.get(svc[i]).add(user[i]); } }
      const common = new Set();                             // a controller whose log isn't here, software deployment and the like
      if (allMachines.size >= 10) for (const [s, a] of askers) if (!dcs.has(s) && a.size >= allMachines.size * 0.4) common.add(s);

      // ---- which controller answered. A controller's own events say so; a server's sign-in takes it from the ticket or the
      // NTLM check it's joined to, below. -1: that controller's log isn't here, or the server checked the account itself.
      const via = new Int32Array(n).fill(-1);
      for (let i = 0; i < n; i++) {
        const k = R.kind[i], h = R.host[i];
        if (k === KIND.CLOUD) { via[i] = hostKey[h]; continue; }
        if (!(k <= KIND.TICKETFAIL || (k === KIND.NTLM && isDC[h]))) continue;
        if (hostKey[h] >= 0) via[i] = hostKey[h];
        else via[i] = zeekPlace[h];
      }

      // ---- one sign-in, one row. The server's own record of it (4624, 4625) is the one kept, because it says the ticket
      // was used and how; the domain controller's copy is absorbed into it.
      const to = new Int32Array(n).fill(-1);
      let gn = 0;
      for (let i = 0; i < n; i++) if (R.kind[i] === KIND.TICKET && (R.g1[i] || R.g2[i])) gn++;
      const tickets = new Table(gn);
      for (let i = 0; i < n; i++) if (R.kind[i] === KIND.TICKET && (R.g1[i] || R.g2[i])) tickets.set(R.g1[i], R.g2[i], i);
      const absorb = (i, j) => { R.flags[i] |= FLAG.ABSORBED; to[i] = j; if (via[j] < 0) via[j] = via[i]; };
      const late = new Map();                               // a server's clock against the controllers', from sign-ins both logged
      const joins = { ticket: 0, ntlm: 0, fail: 0, explicit: 0 };
      const drop = new Uint8Array(n);
      for (let i = 0; i < n; i++) if (twin[i] >= 0) drop[i] = 1;            // Zeek's copy of what the controller logged itself
      for (let i = 0; i < n; i++) {
        const k = R.kind[i];
        if ((k !== KIND.LOGON && k !== KIND.EXPLICIT) || !(R.g1[i] || R.g2[i])) continue;
        const j = gn ? tickets.get(R.g1[i], R.g2[i]) : -1;
        const ap = k === KIND.LOGON && rawUsers[R.user[i]].name === '';
        if (j < 0) { if (ap) drop[i] = 1; continue; }        // Zeek saw a ticket used but not issued: it can't say whose
        if (k === KIND.EXPLICIT) { absorb(i, j); R.flags[j] |= FLAG.EXPLICIT; joins.explicit++; continue; }
        R.flags[j] |= FLAG.USED;
        if (ap) { drop[i] = 1; joins.ticket++; continue; }
        if (svc[i] !== svc[j] && svcType[svc[j]] === 1) continue;            // the same GUID against another server: leave both
        if (via[i] < 0) via[i] = via[j];
        if (!(R.flags[j] & FLAG.ABSORBED)) {
          absorb(j, i); joins.ticket++;
          const d = R.t[i] - R.t[j];
          if (R.host[i] !== R.host[j] && Math.abs(d) < 400 && !(R.flags[i] & FLAG.ZEEK)) { let l = late.get(R.host[i]); if (!l) late.set(R.host[i], l = []); if (l.length < 5000) l.push(d); }
        }
        // the server often logs no address for a Kerberos sign-in that the DC saw coming
        if (!R.ip[i] && !R.ws[i] && R.ip[j]) src[i] = src[j];
        R.flags[i] |= R.flags[j] & FLAG.EXPLICIT;
        R.flags[i] |= FLAG.USED;
      }
      for (let i = 0; i < n; i++) if (twin[i] >= 0 && R.flags[i] & FLAG.USED) R.flags[twin[i]] |= FLAG.USED;   // Zeek saw the ticket used
      // NTLM: the DC's 4776 and the server's 4624 or 4625. Failures: the DC's 4771 or 4768 and the machine's 4625.
      // Explicit credentials: the 4648 beside the sign-in it caused. Matched on account and a few seconds.
      const near = (from, accept, span, count) => {
        const by = new Map();
        for (let i = 0; i < n; i++) if (from(i)) { let l = by.get(user[i]); if (!l) by.set(user[i], l = []); l.push(i); }
        for (let j = 0; j < n; j++) {
          const l = by.get(user[j]);
          if (!l || !l.length) continue;
          const r = accept(j);
          if (!r) continue;
          while (l.length && R.t[l[0]] < R.t[j] - span) l.shift();
          let best = -1;
          for (let q = 0; q < l.length && R.t[l[q]] <= R.t[j] + span; q++) if (r(l[q])) { best = q; break; }
          if (best >= 0) { const i = l.splice(best, 1)[0]; absorb(i, j); joins[count]++; if (R.kind[i] === KIND.EXPLICIT) { R.flags[j] |= FLAG.EXPLICIT; } }
        }
      };
      const free = (i) => !(R.flags[i] & FLAG.ABSORBED) && !drop[i];
      const sameWs = (i, j) => !R.ws[i] || src[i] === src[j] || (R.ws[j] && station[R.ws[i]] === station[R.ws[j]]);
      const failOf = (i) => R.kind[i] === KIND.LOGONFAIL;
      near((i) => R.kind[i] === KIND.NTLM && free(i), (j) => (R.kind[j] === KIND.LOGON || failOf(j)) && R.auth[j] !== 1 && ((i) => !!R.status[i] === failOf(j) && sameWs(i, j)), 3, 'ntlm');
      near((i) => R.kind[i] === KIND.PREFAIL && free(i), (j) => failOf(j) && ((i) => src[i] === src[j] || !R.ip[j]), 3, 'fail');
      near((i) => R.kind[i] === KIND.EXPLICIT && free(i), (j) => free(j) && (R.kind[j] === KIND.LOGON || failOf(j) || R.kind[j] === KIND.TICKET) && ((i) => svc[i] === svc[j]), 5, 'explicit');

      // ---- 4672: which sign-ins got administrator rights
      let privileged = 0;
      if (P.host.length) {
        const T = new Table(P.host.length);
        for (let i = 0; i < P.host.length; i++) T.set(P.l1[i] ^ Math.imul(P.host[i] + 1, 0x9e3779b1) >>> 0, P.l2[i], i);
        for (let i = 0; i < n; i++) if (R.kind[i] === KIND.LOGON && (R.l1[i] || R.l2[i]) && T.get((R.l1[i] ^ Math.imul(R.host[i] + 1, 0x9e3779b1) >>> 0) >>> 0, R.l2[i]) >= 0) { R.flags[i] |= FLAG.PRIV; privileged++; }
      }

      // ---- Entra's steps. A sign-in that stopped to ask for MFA, and then went on under another ID, isn't a failure. One that
      // never went on is: the password was right and that's as far as it got. Other stops say nothing either way.
      const cloudRows = []; for (let i = 0; i < n; i++) if (R.kind[i] === KIND.CLOUD) cloudRows.push(i);
      const stepped = new Set();
      if (cloudRows.length) {
        const later = new Map();
        for (let q = cloudRows.length - 1; q >= 0; q--) {
          const i = cloudRows[q], cls = Entra.codeClass(R.status[i]), k1 = R.l1[i] || R.l2[i] ? 'c' + R.l1[i] + '|' + R.l2[i] : null, k2 = 'u' + user[i] + '|' + R.ip[i] + '|' + Entra.infoOf(extras.list[R.extra[i]]).app;
          const went = (k) => k && later.has(k) && later.get(k) - R.t[i] <= 900;
          if (cls === 'ask' || cls === 'wait' || R.status[i] === 50140) { if (went(k1) || went(k2)) stepped.add(i); else if (cls === 'ask') R.flags[i] |= FLAG.FAIL; else if (cls === 'wait') stepped.add(i); }
          if (cls === 'ok' || cls === 'mfa') { if (k1) later.set(k1, R.t[i]); if (cls === 'ok') later.set(k2, R.t[i]); }
        }
      }

      // ---- Windows talking to itself, hidden by default
      for (let i = 0; i < n; i++) {
        const k = R.kind[i], u = user[i];
        if (k === KIND.RENEW || drop[i] || (k === KIND.CLOUD && stepped.has(i))) hide[i] = HIDE.NEVER;
        else if (k === KIND.CLOUD) hide[i] = R.id[i] === Entra.STREAM.MANAGED ? HIDE.MACHINE : 0;
        else if (isSystem[u] && names.list[u] !== 'ANONYMOUS LOGON') hide[i] = HIDE.MACHINE;
        else if (k === KIND.LOGON && (R.lt[i] === 5 || R.lt[i] === 0)) hide[i] = HIDE.MACHINE;
        else if (isMachine[u] && (dcs.has(svc[i]) || common.has(svc[i]) || svcType[svc[i]] >= 3 || names.list[u].slice(0, -1) === places.list[svc[i]] || svc[i] === src[i])) hide[i] = HIDE.MACHINE;
        else if (k === KIND.TGT || (k === KIND.TICKET && svc[i] === krbtgt)) hide[i] = HIDE.TGT;
      }

      // ---- conversations: one source, one account, one service. The rows of each, in time order, in one long list.
      const S = places.list.length, U = names.list.length, map = new Map();
      const conv = new Int32Array(n).fill(-1), cs = [], cu = [], cv = [], cn = [];
      for (let i = 0; i < n; i++) {
        const key = (src[i] * U + user[i]) * S + svc[i];
        let c = map.get(key);
        if (c === undefined) { map.set(key, c = cs.length); cs.push(src[i]); cu.push(user[i]); cv.push(svc[i]); cn.push(0); }
        conv[i] = c; cn[c]++;
      }
      const start = new Uint32Array(cs.length + 1), rows = new Uint32Array(n);
      for (let c = 0; c < cs.length; c++) start[c + 1] = start[c] + cn[c];
      const fill = start.slice();
      for (let i = 0; i < n; i++) rows[fill[conv[i]]++] = i;

      // the same again by controller: each conversation has a leg through each one that answered
      const legs = new Map(), leg = new Int32Array(n), lc = [], lv = [];
      for (let i = 0; i < n; i++) { const key = conv[i] * (S + 1) + via[i] + 1; let l = legs.get(key); if (l === undefined) { legs.set(key, l = lc.length); lc.push(conv[i]); lv.push(via[i]); } leg[i] = l; }
      // was the target's own log there to confirm it, or is it only what the controller was asked for?
      const own = new Uint8Array(cs.length);
      for (let i = 0; i < n; i++) if ((R.kind[i] === KIND.LOGON || R.kind[i] === KIND.LOGONFAIL) && !(R.flags[i] & FLAG.ZEEK)) own[conv[i]] = 1;
      notes.clocks = Array.from(late).filter(([, l]) => l.length >= 5).map(([h, l]) => ({ host: hostKey[h], gap: l.sort((a, b) => a - b)[l.length >> 1], n: l.length })).filter((x) => Math.abs(x.gap) >= 2);

      // which servers' own logs are here, and for how long: without one, nobody can say whether a ticket was used
      const logs = hosts.list.map((h, i) => ({ host: h, cloud: h === Entra.HOST, zeek: !!zeekIP[i], key: hostKey[i] >= 0 ? hostKey[i] : zeekPlace[i], dc: isDC[i], from: Infinity, to: -Infinity, logons: 0, n: 0 }));
      for (let i = 0; i < n; i++) { const l = logs[R.host[i]]; l.n++; if (R.t[i] < l.from) l.from = R.t[i]; if (R.t[i] > l.to) l.to = R.t[i]; if (R.id[i] === 4624 && !(R.flags[i] & FLAG.ZEEK)) l.logons++; }

      // services Zeek and Windows seem to call by different names: the names are alike and mostly the same people use them
      if (zeekIP.some(Boolean)) {
        const who = new Map(), from = new Map();
        for (let i = 0; i < n; i++) if (R.kind[i] === KIND.TICKET && svcType[svc[i]] === 2 && !drop[i] && !isMachine[user[i]]) { const v = svc[i]; if (!who.has(v)) { who.set(v, new Set()); from.set(v, 0); } who.get(v).add(user[i]); from.set(v, from.get(v) | (R.flags[i] & FLAG.ZEEK ? 1 : 2)); }
        const bare = (s) => s.toLowerCase().replace(/^.*\\/, '').replace(/^(svc|srv|sa|service)[-_.]?|[-_.]?(svc|service)$/g, ''), out = [];
        for (const [z, a] of who) {
          const zn = places.list[z];
          if (from.get(z) !== 1 || !zn.includes('/')) continue;
          const [cls, h] = zn.toLowerCase().split('/'), fit = [];
          for (const [w, b] of who) {
            if (from.get(w) !== 2) continue;
            const x = bare(places.list[w]);
            if (x.length < 2 || !(h === x || cls === x || (x.length > 2 && (h.startsWith(x) || (h.length > 2 && x.startsWith(h)) || cls.startsWith(x))))) continue;
            let both = 0; for (const u of a) if (b.has(u)) both++;
            if (both >= Math.min(a.size, b.size) * 0.35) fit.push([places.list[w], h === x ? 1 : 0]);
          }
          const best = fit.filter((f) => f[1]).length ? fit.filter((f) => f[1]) : fit;
          if (best.length === 1) out.push([zn, best[0][0]]);
        }
        notes.alike = out.filter(([, w]) => out.filter((o) => o[1] === w).length === 1);
      }

      // ---- what there is of Entra's: which of its logs, sessions as numbers, and whether its people are the domain's people
      let cloud = null, sess = new Int32Array(0);
      if (cloudRows.length) {
        const ids = new Map(), by = {}; sess = new Int32Array(n).fill(-1); let withSess = 0, withDev = 0, withASN = 0;
        for (const i of cloudRows) { by[R.id[i]] = (by[R.id[i]] || 0) + 1; if (R.ws[i]) withDev++; if (Entra.infoOf(extras.list[R.extra[i]]).asn) withASN++; if (R.g1[i] || R.g2[i]) { withSess++; const k = R.g1[i] * 4294967296 + R.g2[i]; let s = ids.get(k); if (s === undefined) ids.set(k, s = ids.size); sess[i] = s; } }
        cloud = { n: cloudRows.length, by, sessions: withSess, devices: withDev, asn: withASN, steps: notes.steps, only: cloudRows.length === n, t0: R.t[cloudRows[0]], t1: R.t[cloudRows[cloudRows.length - 1]] };
        if (mainRoot && !cloudDom(mainRoot)) {
          const mine = new Set(rawUsers.filter((u) => (u.dom ? find(u.dom) === mainRoot : true) && !cloudDom(u.dom)).map((u) => u.name)), per = new Map();
          rawUsers.forEach((u) => { if (cloudDom(u.dom) && find(u.dom) !== mainRoot) { let p = per.get(u.dom); if (!p) per.set(u.dom, p = [0, 0]); p[1]++; if (mine.has(u.name)) p[0]++; } });
          for (const [d, [same, all]] of per) if (same >= 3 && same * 2 >= all) (notes.alike = notes.alike || []).push([d.toLowerCase(), label.get(mainRoot).text, same + ' of ' + all + ' names']);
        }
      }

      return {
        n, t0: n ? R.t[0] : 0, t1: n ? R.t[n - 1] : 0,
        t: R.t, id: R.id, kind: R.kind, status: R.status, enc: R.enc, skey: R.skey, pre: R.pre, lt: R.lt, auth: R.auth, flags: R.flags, host: R.host, ip: R.ip, ws: R.ws, extra: R.extra, rec: R.rec, opts: R.opts,
        src, user, svc, hide, to, conv, rows, start, convSrc: Int32Array.from(cs), convUser: Int32Array.from(cu), convSvc: Int32Array.from(cv), via, leg, legConv: Int32Array.from(lc), legVia: Int32Array.from(lv), own,
        accounts: names.list, places: places.list, svcType: Uint8Array.from(places.list, (_, i) => svcType[i] || 0), hosts: hosts.list, ips: ips.list, stations: wss.list, extras: extras.list,
        isMachine: Uint8Array.from(isMachine, Number), isSystem: Uint8Array.from(isSystem, Number), dcs: Array.from(dcs), cloud, sess, entra: cloud ? places.m.get(Entra.PLACE) : -1, common: Array.from(common), krbtgt, logs,
        domain: mainRoot ? label.get(mainRoot).text : '', domains: Array.from(dRows.keys()).map((r) => ({ label: label.get(r).text, cloud: cloudDom(r), names: Array.from(parent.keys()).filter((d) => find(d) === r).map((d) => d.replace('@', '')) })),
        counts, zeekCounts, cloudCounts, joins, privileged, notes: { ...notes, named, unnamed },
      };
    }
    // the merged events with every name spelled out, one object each, for the export. each(event) gets { id, t, host, rec, file, zeek, ap, fail, f }
    function spell(each) {
      const { R, P, n } = settle(), hex = (x) => '0x' + x.toString(16), h8 = (x) => x.toString(16).padStart(8, '0');
      const lid = (a, b) => (a ? '0x' + a.toString(16) + h8(b) : hex(b));
      const rec0 = (r) => (r ? (r - 1).toString(16).padStart(13, '0') : '');
      let p = 0; const order = Uint32Array.from(P.t, (_, i) => i).sort((a, b) => P.t[a] - P.t[b] || a - b);
      const privs = (until) => { for (; p < order.length && P.t[order[p]] <= until; p++) { const i = order[p]; each({ id: 4672, t: P.t[i], host: hosts.list[P.host[i]], rec: P.rec[i], file: P.file[i], f: { SubjectLogonId: lid(P.l1[i], P.l2[i]) } }); } };
      for (let i = 0; i < n; i++) {
        privs(R.t[i]);
        if (R.kind[i] === KIND.CLOUD) {
          const u = users.list[R.user[i]], cut = u.lastIndexOf('\n'), h16 = (a, b) => h8(a) + h8(b);
          each({ id: R.id[i], t: R.t[i], host: Entra.HOST, rec: 0, file: R.file[i], f: {}, cloud: { rec: rec0(R.rec[i]), user: u.slice(0, cut), domain: u.slice(cut + 2), device: wss.list[R.ws[i]], ip: ips.list[R.ip[i]], target: svcs.list[R.svc[i]], code: R.status[i], session: R.g1[i] || R.g2[i] ? h16(R.g1[i], R.g2[i]) + h16(R.g3[i], R.g4[i]) : '', corr: R.l1[i] || R.l2[i] ? h16(R.l1[i], R.l2[i]) + '0000000000000000' : '', no: R.opts[i], info: extras.list[R.extra[i]] } });
          continue;
        }
        const id = R.id[i], u = users.list[R.user[i]], cut = u.lastIndexOf('\n'), zeek = (R.flags[i] & FLAG.ZEEK) !== 0, ap = zeek && R.kind[i] === KIND.LOGON && !u.slice(0, cut), name = u.slice(0, cut).replace(/^\*/, ''), f = {};
        const set = (k, v) => { if (v !== '' && v !== undefined) f[k] = v; };
        set('TargetUserName', name === '(no name)' ? '' : name); set('TargetDomainName', u.slice(cut + 1)); set('TargetSid', sids.list[R.sid[i]]); set('ServiceSid', sids.list[R.ssid[i]]);
        const svc = svcs.list[R.svc[i]], ws = wss.list[R.ws[i]], x = extras.list[R.extra[i]];
        if (id === 4648) set('TargetServerName', svc); else if (id < 4776 && id > 4700) set('ServiceName', svc);
        set(id === 4776 ? 'Workstation' : 'WorkstationName', ws); set('IpAddress', ips.list[R.ip[i]]); if (R.port[i]) f.IpPort = R.port[i];
        const st = R.status[i], fail = (R.flags[i] & FLAG.FAIL) !== 0;
        if (st !== 0xffffffff && (st || (id !== 4624 && id !== 4648))) f.Status = hex(st);
        if (R.enc[i] !== NONE) f.TicketEncryptionType = hex(R.enc[i]); if (R.skey[i] !== NONE) f.SessionKeyEncryptionType = hex(R.skey[i]); if (R.pre[i] !== NONE) f.PreAuthType = R.pre[i]; if (R.opts[i]) f.TicketOptions = hex(R.opts[i]);
        if (R.lt[i] !== NONE) f.LogonType = R.lt[i];
        if (id < 4700 && id !== 4648 && R.auth[i]) f.AuthenticationPackageName = [, 'Kerberos', 'NTLM', 'Other'][R.auth[i]];
        if (R.g1[i] || R.g2[i] || R.g3[i] || R.g4[i]) { const g = h8(R.g1[i]) + h8(R.g2[i]) + h8(R.g3[i]) + h8(R.g4[i]); f.LogonGuid = zeek ? g : '{' + [g.slice(0, 8), g.slice(8, 12), g.slice(12, 16), g.slice(16, 20), g.slice(20)].join('-') + '}'; }
        if (R.l1[i] || R.l2[i]) f.TargetLogonId = lid(R.l1[i], R.l2[i]);
        if (x) f[R.flags[i] & FLAG.DELEGATED ? 'TransmittedServices' : id < 4700 ? 'ProcessName' : zeek ? 'Spn' : 'ClientAdvertizedEncryptionTypes'] = x;
        each({ id, t: R.t[i], host: hosts.list[R.host[i]], rec: R.rec[i], file: R.file[i], zeek, ap, fail, f });
      }
      privs(Infinity);
      return n + P.t.length;
    }
    return { add, part, take, finish, spell };
  }

  const api = { create, KIND, HIDE, FLAG, NONE, cleanIP, splitAccount, HOST_CLASS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonCollect = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
