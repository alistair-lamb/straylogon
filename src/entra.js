/* straylogon entra — everything that's particular to Microsoft Entra ID (Azure AD) sign-in logs: finding the same few
 * facts in each export (the portal's JSON and CSV, Graph, diagnostic settings, Sentinel, Defender), what its result codes
 * mean, and the rules for tokens. There are no tickets here and no controllers: Entra ID is what answered.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const HOST = 'entra', PLACE = 'Entra ID';
  // the four logs Entra keeps, and the "logon type" each is given here
  const STREAM = { USER: 1, BACKGROUND: 2, APP: 3, MANAGED: 4 }, LT = 200;
  const STREAM_NAME = { 1: 'interactive', 2: 'non-interactive', 3: 'app', 4: 'managed identity' };

  // ---- result codes. ok: signed in. ask: the password was right and MFA was asked for. wait: stopped to ask something else,
  // which is neither a sign-in nor a failure. The rest are failures.
  const CODES = {
    0: ['ok', 'signed in'], 50140: ['ok', 'asked whether to stay signed in'],
    50072: ['ask', 'password right, has to set up MFA'], 50074: ['ask', 'password right, stopped at MFA'], 50076: ['ask', 'password right, stopped at MFA'], 50079: ['ask', 'password right, has to set up MFA'],
    50058: ['wait', 'not signed in yet'], 50097: ['wait', 'device has to prove itself'], 50125: ['wait', 'asked to reset the password'], 50158: ['wait', 'sent to another check'], 50199: ['wait', 'asked to confirm the app'], 65001: ['wait', 'app needs consent'], 90094: ['wait', 'app needs an admin\'s consent'], 90095: ['wait', 'app needs an admin\'s consent'], 900941: ['wait', 'app needs an admin\'s consent'], 16000: ['wait', 'asked which account'],
    50126: ['password', 'wrong user name or password'], 50056: ['password', 'no such password'], 7000215: ['password', 'wrong app secret'],
    50034: ['nouser', 'no such account'], 51004: ['nouser', 'no such account'],
    50053: ['blocked', 'locked out, or a blocked address'], 50055: ['blocked', 'password expired'], 50057: ['blocked', 'account disabled'], 50144: ['blocked', 'password expired'],
    500121: ['mfa', 'MFA not approved'],
    50105: ['policy', 'not assigned to this app'], 50131: ['policy', 'blocked by Conditional Access'], 53000: ['policy', 'device not compliant'], 53001: ['policy', 'device not joined'], 53003: ['policy', 'blocked by Conditional Access'], 53004: ['policy', 'can\'t set up MFA, too risky'], 530032: ['policy', 'blocked by policy'], 530034: ['policy', 'blocked, too risky'],
    50133: ['token', 'session no longer valid'], 50173: ['token', 'token revoked'], 70008: ['token', 'token expired'], 70043: ['token', 'signed in too long ago'], 700082: ['token', 'token expired'], 81010: ['token', 'single sign-on ticket no good'],
    65004: ['other', 'user declined consent'], 90072: ['other', 'account is from another tenant'], 700016: ['other', 'no such app here'], 700027: ['other', 'app certificate no good'], 7000222: ['other', 'app secret expired'],
  };
  const codeClass = (s) => (CODES[s] ? CODES[s][0] : 'other');
  const codeText = (s) => (CODES[s] ? CODES[s][1] : 'code ' + s);
  // for guessing: a wrong password, no such account, or one that can't sign in just now. A policy's block isn't a guess.
  const failure = (s) => { const c = codeClass(s); return c === 'password' || c === 'nouser' || c === 'blocked' ? c : null; };

  // ---- reading. Every export has its own spelling, so names are compared without case, spaces or punctuation.
  const keys = new Map(), plain = (k) => { let v = keys.get(k); if (v === undefined) { v = k.toLowerCase().replace(/[^a-z0-9]/g, ''); if (keys.size < 5000) keys.set(k, v); } return v; };
  const NAMES = {
    time: ['createddatetime', 'createddatetimeutc', 'dateutc', 'date', 'timestamp', 'timegenerated', 'timegeneratedutc', 'time'], logged: ['timegenerated', 'timegeneratedutc', 'time'],
    id: ['id', 'requestid', 'originalrequestid'], corr: ['correlationid'], session: ['sessionid'],
    upn: ['userprincipalname', 'username', 'accountupn'], typed: ['signinidentifier', 'alternatesigninname'], uid: ['userid', 'accountobjectid'],
    sp: ['serviceprincipalname'], spid: ['serviceprincipalid'], ip: ['ipaddress', 'calleripaddress'], app: ['appdisplayname', 'application'], appid: ['appid', 'applicationid'],
    resource: ['resourcedisplayname', 'resource'], resourceid: ['resourceid', 'resourceidentity'], code: ['resulttype', 'signinerrorcode', 'errorcode'], client: ['clientappused', 'clientapp'],
    protocol: ['authenticationprotocol'], token: ['incomingtokentype'], transfer: ['originaltransfermethod'], asn: ['autonomoussystemnumber'], risk: ['risklevelduringsignin'], agent: ['useragent'],
    device: ['devicename'], os: ['operatingsystem', 'osplatform'], browser: ['browser'], country: ['country', 'countryorregion'], city: ['city'], kind: ['category', 'type', 'logontype'], live: ['isinteractive'], mfa: ['multifactorauthenticationauthmethod'],
  };
  const nothing = (v) => v === undefined || v === null || v === '' || v === '{PII Removed}' || /^[0-]+$/.test(v) && String(v).length === 36;
  const obj = (v) => { if (typeof v === 'string' && v[0] === '{' || typeof v === 'string' && v[0] === '[') { try { return JSON.parse(v); } catch (e) { return null; } } return v && typeof v === 'object' ? v : null; };
  const SIGNIN = /sign-?in/i;

  // Is this one of ours? -> the record's own fields, 0 for another of Entra's logs, null for something else entirely
  function fieldsOf(o) {
    if (!o || typeof o !== 'object') return null;
    if (o.result && typeof o.result === 'object') o = o.result;
    if (o._source && typeof o._source === 'object') o = o._source;
    if (typeof o._raw === 'string' && o._raw[0] === '{') { try { o = JSON.parse(o._raw); } catch (e) { return null; } }
    const p = obj(o.properties), cat = o.category || o.Category || '';
    if (p && typeof cat === 'string' && (o.time || o.operationName)) { if (/SignInLogs$/i.test(cat)) return { ...p, category: cat, time: o.time }; return /microsoft\.aadiam|AuditLogs|RiskyUsers|UserRiskEvents|GraphActivity|Provisioning/i.test(cat + (o.resourceId || '')) ? 0 : null; }
    if (o.createdDateTime !== undefined && (o.userPrincipalName !== undefined || o.servicePrincipalId !== undefined)) return o;
    if (o.EventID !== undefined) return null;
    if ((o.CreatedDateTime !== undefined || o['CreatedDateTime [UTC]'] !== undefined || (o.AppDisplayName !== undefined && o.IPAddress !== undefined)) && o.ResultType !== undefined) return o;
    if ((SIGNIN.test(cat) || SIGNIN.test(o.Type || '')) && o.IPAddress !== undefined) return o;
    if (o.AccountUpn !== undefined && o.ErrorCode !== undefined && (o.Application !== undefined || o.ApplicationId !== undefined)) return o;
    if (o['Date (UTC)'] !== undefined && (o['IP address'] !== undefined || o['Sign-in error code'] !== undefined || o.Status !== undefined)) return o;
    return null;
  }

  const LEGACY = /^(exchange activesync|autodiscover|exchange online powershell|exchange web services|imap4?|mapi( over http)?|offline address book|other clients.*|outlook anywhere.*|outlook service|pop3?|reporting web services|authenticated smtp|smtp)$/i;
  const family = (s) => String(s || '').replace(/^(ms-)?/i, '').replace(/[\s\d._]+.*$/, '').toLowerCase().replace(/^mac.*/, 'macos').replace(/^windows.*/, 'windows');
  // o: a record from fieldsOf. hint: the file's name, which says which log it is when the rows don't.
  // -> { cloud: true, id, t, logged, rec, corr, session, code, user, domain, device, ip, target, info }
  function event(o, hint) {
    const at = new Map(); for (const k of Object.keys(o)) { const n = plain(k); if (!at.has(n)) at.set(n, o[k]); }
    const get = (role) => { for (const n of NAMES[role]) { const v = at.get(n); if (!nothing(v)) return v; } return ''; };
    const text = (role) => { const v = get(role); return typeof v === 'object' ? '' : String(v).trim(); };
    const st = obj(at.get('status')), dev = obj(at.get('devicedetail')) || {}, loc = obj(at.get('locationdetails')) || obj(at.get('location')) || {}, mfa = obj(at.get('mfadetail')) || {};
    const dget = (d, k) => { for (const x of Object.keys(d)) if (plain(x) === k && !nothing(d[x]) && typeof d[x] !== 'object') return String(d[x]).trim(); return ''; };

    let code = st && !nothing(st.errorCode) ? st.errorCode : text('code');
    if (code === '' && typeof at.get('status') === 'string') code = /^success/i.test(at.get('status')) ? 0 : /^interrupt/i.test(at.get('status')) ? 50074 : 1;
    code = parseInt(code, 10); if (!(code >= 0)) code = 0;

    const types = at.get('signineventtypes'), kind = (Array.isArray(types) ? types.join() : '') + ' ' + text('kind') + (hint ? ' ' + hint : ''), live = at.get('isinteractive');
    let upn = text('upn') || (code ? text('typed') : ''), id;
    if (/managed|MSI/i.test(kind)) id = STREAM.MANAGED; else if (/service_?principal|application ?sign/i.test(kind) || (!upn && !text('uid') && text('spid'))) id = STREAM.APP;
    else id = live === false || /^false$/i.test(live) || (!(live === true || /^true$/i.test(live)) && /non-?interactive/i.test(kind)) ? STREAM.BACKGROUND : STREAM.USER;

    let user, domain = '';
    if (id >= STREAM.APP) user = (text('sp') || text('app') || 'app ' + (text('spid') || text('appid')).slice(0, 8)) + (id === STREAM.APP ? ' (app)' : ' (managed)');
    else {
      const guest = /^(.+)_([^_@]+)#EXT#@/i.exec(upn); if (guest) upn = guest[1] + '@' + guest[2];
      const cut = upn.lastIndexOf('@'); user = cut > 0 ? upn.slice(0, cut) : upn; domain = cut > 0 ? upn.slice(cut + 1) : '';
      if (!user) user = text('uid') ? 'user ' + text('uid').slice(0, 8) : '(no name)';
    }
    const place = typeof at.get('location') === 'string' && !obj(at.get('location')) ? at.get('location') : '', parts = place.split(',').map((x) => x.trim());
    const os = dget(dev, 'operatingsystem') || text('os'), browser = dget(dev, 'browser') || text('browser'), first = (s) => (/^none$/i.test(s) ? '' : s);
    const info = [text('app'), text('client'), first(text('protocol')), first(text('token')), first(text('transfer')), dget(loc, 'countryorregion') || text('country') || (/^[A-Z]{2}$/.test(parts[parts.length - 1]) ? parts[parts.length - 1] : ''), dget(loc, 'city') || text('city') || (parts.length > 1 ? parts[0] : ''),
      text('asn').replace(/\D/g, ''), os, browser, /^(low|medium|high)$/i.test(text('risk')) ? text('risk').toLowerCase() : '', dget(mfa, 'authmethod') || text('mfa')].map((x) => String(x).replace(/[\t\n]/g, ' ')).join('\t');
    const guid = (s) => (/^[0-9a-f]{8}-?[0-9a-f]{4}/i.test(s) ? s : '');
    // how many times MFA was turned down in this one sign-in, when the record lists its steps
    let no = 0; if (code === 500121) for (const s of (Array.isArray(obj(at.get('authenticationdetails'))) ? obj(at.get('authenticationdetails')) : [])) if (s && s.succeeded === false && /denied/i.test(s.authenticationStepResultDetail || '')) no++;
    return { cloud: true, id, t: utc(get('time')), logged: get('logged') === '' ? null : utc(get('logged')), rec: guid(text('id')), corr: guid(text('corr')), session: guid(text('session')), code, user, domain, device: dget(dev, 'displayname') || text('device'), ip: text('ip'), target: text('resource') || text('app'), info, no };
  }
  const utc = (v) => (typeof v === 'string' && !/(z|utc|[+-]\d\d:?\d\d)$/i.test(v.trim()) ? v.trim() + 'Z' : v);   // Entra writes nothing but UTC, and doesn't always say so
  const about = new Map();
  function infoOf(s) {
    let v = about.get(s);
    if (!v) { const p = String(s).split('\t'); v = { app: p[0], client: p[1] || '', protocol: p[2] || '', token: p[3] || '', transfer: p[4] || '', country: p[5] || '', city: p[6] || '', asn: p[7] || '', os: p[8] || '', browser: p[9] || '', risk: p[10] || '', mfa: p[11] || '' }; v.sys = family(v.os); v.legacy = LEGACY.test(v.client); if (about.size > 50000) about.clear(); about.set(s, v); }
    return v;
  }
  const deviceCode = (x) => /^devicecode/i.test(x.protocol) || /^devicecode/i.test(x.transfer);

  // ---- the rules for tokens. Called with what rules.js uses for its own: tag(path, rule, details, finding, points, when),
  // find(rule, row, details), touch(finding, row), get(map, key, make). history: seconds of this log before a row.
  const T = {
    HISTORY: 3 * 86400, KNOWN_DAYS: 3, REGULAR_DAYS: 3, DAY: 86400,
    MFA: 5, MFA_WINDOW: 1800, MFA_HIT: 3600,                // prompts turned down for one account, and a sign-in soon after
    PROBE: 3, PROBE_WINDOW: 1800,                           // different apps tried after being stopped
    GUESS: 10, GUESS_WINDOW: 600,                           // wrong passwords for one account
    WIDE: 10, WIDE_FROM: 5, WIDE_WINDOW: 1800, WIDE_SHARE: 0.5, // accounts, and addresses, in one spray through one network
    SWAP: 3600,                                             // a session going back and forth between networks
  };
  function watch(X) {
    const { log, tag, find, touch, get, st, history } = X, { t, conv, user, src, status, opts, sess, flags } = log, A = log.accounts, FAIL = 128;
    const denied = new Map(), stops = new Map(), wrong = new Map(), sessions = new Map(), codes = [], wide = [], moved = new Map(), news = new Set(), person = (i) => log.id[i] <= STREAM.BACKGROUND;
    const newSeen = () => ({ seen: 0, fresh: -1e18, days: 0, day: -1 });
    const slide = (map, key, i, span) => { let q = map.get(key); if (!q) map.set(key, q = { l: [], f: -1, last: 0 }); q.l.push(i); while (t[q.l[0]] < t[i] - span) q.l.shift(); if (q.f >= 0 && t[i] - q.last > span) q.f = -1; return q; };
    const burst = (q, rule, i, data) => { if (q.f < 0) { q.f = find(rule, i, data()); for (const x of q.l) { touch(q.f, x); tag(conv[x], rule, null, q.f, undefined, t[x]); } } else { touch(q.f, i); tag(conv[i], rule, null, q.f); } q.last = t[i]; };

    function row(i, m, day) {
      const x = infoOf(log.extras[log.extra[i]]), c = conv[i], u = user[i], cls = codeClass(status[i]), ok = !(flags[i] & FAIL), knew = cls === 'ask' || cls === 'mfa' || cls === 'policy';
      if (!m.su.seen) news.add(i);
      // ---- wrong passwords, many for one account
      if (cls === 'password' && person(i)) { const q = slide(wrong, u, i, T.GUESS_WINDOW); if (q.l.length >= T.GUESS) burst(q, 'guessing', i, () => ({ n: 0 })); }
      if (person(i) && x.asn && (ok || cls === 'ask' || failure(status[i]))) wide.push(i);
      // ---- MFA prompts nobody approved, and one that went through soon after
      if (cls === 'mfa') { const q = slide(denied, u, i, T.MFA_WINDOW), n = q.l.reduce((a, y) => a + Math.max(1, opts[y]), 0); if (n >= T.MFA) { burst(q, 'mfa-push', i, () => ({ n: 0 })); q.said = i; } }
      // ---- stopped at the door, then the next door
      if ((cls === 'ask' || cls === 'policy') && !ok && log.id[i] === STREAM.USER) {
        const q = slide(stops, u + '|' + src[i], i, T.PROBE_WINDOW), apps = new Set(q.l.map((y) => { const z = infoOf(log.extras[log.extra[y]]); return z.app + '|' + z.client; }));
        if (apps.size >= T.PROBE) burst(q, 'mfa-probe', i, () => ({ apps: apps.size })); if (q.f >= 0) X.findings[q.f].d.apps = Math.max(X.findings[q.f].d.apps, apps.size);
      }
      // ---- only a password: nothing could have asked for more
      if ((ok || knew) && person(i) && (/^ropc$/i.test(x.protocol) || x.legacy)) { if (m.su.oldDay !== day) { m.su.oldDay = day; m.su.old = (m.su.old || 0) + 1; } if (m.su.old <= T.REGULAR_DAYS) tag(c, 'password-only', { how: x.legacy ? x.client : 'ROPC' }); }
      if (!ok) return;
      if (person(i)) {
        const q = denied.get(u); if (q && q.said !== undefined && log.id[i] === STREAM.USER && t[i] > t[q.said] && t[i] - t[q.said] < T.MFA_HIT && X.findings[q.f] !== undefined) { tag(c, 'mfa-push-hit', null, q.f); touch(q.f, i); q.said = undefined; }
        if (deviceCode(x)) { if (m.su.dcDay !== day) { m.su.dcDay = day; m.su.dc = (m.su.dc || 0) + 1; } codes.push([c, i, m.su, x.app]); }
      }
      if (x.risk === 'high' || x.risk === 'medium') tag(c, 'entra-risk', { level: x.risk }, undefined, x.risk === 'high' ? 40 : 20);

      // ---- never from here before: the device or address, and for an address its network's owner as well
      const known = history(i) >= T.HISTORY && m.u.days > T.KNOWN_DAYS, un = m.un && (x.asn ? get(st.pair, 'cn|' + A[u] + '|' + x.asn, newSeen) : m.un), cc = x.country ? get(st.pair, 'cc|' + A[u] + '|' + x.country, newSeen) : null;
      if (known && !m.su.seen && (!un || !un.seen)) m.su.fresh = t[i];
      if (t[i] - m.su.fresh < T.DAY) tag(c, 'new-machine', { t: m.su.fresh });
      if (cc) { if (known && !cc.seen) cc.fresh = t[i]; if (t[i] - cc.fresh < T.DAY) tag(c, 'new-country', { country: x.country, t: cc.fresh }); cc.seen++; }
      m.su.seen++; if (un) un.seen++; if (m.un && un !== m.un) m.un.seen++;

      // ---- one session, two places at once
      if (sess[i] >= 0) {
        const net = x.asn ? 'AS' + x.asn : x.country; let s = sessions.get(sess[i]);
        if (!s) sessions.set(sess[i], s = { home: net, sys: x.sys, rows: [i], at: t[i], away: null, f: -1 });
        else {
          const other = net && s.home && net !== s.home, swap = other && x.sys && s.sys && x.sys !== s.sys;
          if (other) { if (!s.away) s.away = { net, rows: [] }; s.away.rows.push(i); s.away.at = t[i]; if (swap) s.away.swap = true; }
          const back = !other && net && s.away && s.away.at > s.at && t[i] - s.at < T.SWAP;
          if (s.away && (s.away.swap || back || s.f >= 0)) {
            if (s.f < 0) { s.f = moved.size; moved.set(s, { s, u, rows: [], swap: false, day }); }
            const g = moved.get(s); g.rows.push(...s.away.rows); if (s.away.swap) g.swap = true;
            s.away.rows.length = 0;
          }
          if (!other) { s.at = t[i]; if (x.sys && !s.sys) s.sys = x.sys; }
        }
      }
    }

    function finish() {
      // ---- sessions that moved. Someone whose sessions do it on three or more days has a VPN, unless the system changed too
      const often = new Map(); for (const g of moved.values()) if (!g.swap) { if (!often.has(g.u)) often.set(g.u, new Set()); often.get(g.u).add(g.day); }
      for (const g of moved.values()) {
        if (!g.swap && often.get(g.u).size >= T.REGULAR_DAYS) continue;
        const f = find('session-moved', g.rows[0], { from: src[g.s.rows[0]], sys: g.s.sys, swap: g.swap }); for (const y of g.rows) { touch(f, y); tag(conv[y], 'session-moved', { swap: g.swap }, f, g.swap ? 45 : 20, t[y]); }
      }
      for (const [c, i, su, app] of codes) if (su.dc > T.REGULAR_DAYS) tag(c, 'device-code-usual', { days: su.dc }, undefined, undefined, t[i]); else tag(c, 'device-code', { app }, undefined, undefined, t[i]);
      // ---- a spray through many addresses: one network and one app, with most of the accounts seen there failing
      const by = new Map(); for (const i of wide) { const x = infoOf(log.extras[log.extra[i]]), k = x.asn + '|' + x.app + '|' + x.client; let l = by.get(k); if (!l) by.set(k, l = []); l.push(i); }
      for (const [k, l] of by) {
        let h = 0, f = -1, last = 0; const bad = new Map(), all = new Map(), from = new Map(), step = (i, d) => { const w = failure(status[i]); for (const [mm, key] of [[all, user[i]]].concat(w ? [[bad, user[i]], [from, src[i]]] : [])) { const v = (mm.get(key) || 0) + d; if (v) mm.set(key, v); else mm.delete(key); } };
        for (let z = 0; z < l.length; z++) {
          const i = l[z]; step(i, 1); while (t[l[h]] < t[i] - T.WIDE_WINDOW) step(l[h++], -1);
          if (f >= 0 && t[i] - last > T.WIDE_WINDOW) f = -1;
          if (!failure(status[i])) { if (f >= 0 && news.has(i)) { tag(conv[i], 'spray-hit', { wide: true, mfa: codeClass(status[i]) === 'ask' }, f, undefined, t[i]); touch(f, i); } continue; }
          if (f < 0 && bad.size >= T.WIDE && from.size >= T.WIDE_FROM && bad.size >= all.size * T.WIDE_SHARE) { f = find('spray-wide', i, { accounts: new Set(), from: new Set(), asn: k.split('|')[0] }); for (let y = h; y < z; y++) if (failure(status[l[y]])) mark(l[y]); }
          if (f >= 0) { mark(i); last = t[i]; }
        }
        function mark(y) { touch(f, y); const d = X.findings[f].d; d.accounts.add(user[y]); d.from.add(src[y]); tag(conv[y], 'spray-wide', null, f, undefined, t[y]); }
      }
      for (const f of X.findings) if (f.rule === 'mfa-push' || f.rule === 'guessing') { f.d.n = 0; for (const c of f.convs) for (let q = log.start[c]; q < log.start[c + 1]; q++) { const i = log.rows[q], cl = codeClass(status[i]); if (t[i] >= f.t0 && t[i] <= f.t1 && cl === (f.rule === 'guessing' ? 'password' : 'mfa')) f.d.n += f.rule === 'guessing' ? 1 : Math.max(1, opts[i]); } }
    }
    return { row, finish };
  }

  const RULES = {
    'spray-wide': { points: 45, name: 'Password spraying from many addresses', why: 'Many accounts failed through one network and one app in half an hour, each from a different address. Spraying tools rotate addresses so that no single one stands out.', limit: 'Needs 10 accounts and 5 addresses in half an hour, half of the accounts seen there failing, and the network\'s number (ASN) in the export. A spray spread over several networks, or slower, stays under that.' },
    guessing: { points: 40, name: 'Password guessing', why: 'Many wrong passwords for one account in a few minutes.', limit: 'Needs 10 in ten minutes. Only for Entra ID so far. An old password saved in a mail app looks the same.' },
    'mfa-push': { points: 45, name: 'MFA prompts turned down', why: 'The password was right and somebody kept asking for MFA. That\'s how an attacker with a stolen password wears someone down (MFA fatigue).', limit: 'Needs 5 in half an hour. The portal\'s export has one record a sign-in, so prompts repeated inside one count once there. Someone mistyping a code looks the same.' },
    'mfa-push-hit': { points: 30, name: 'Signed in after the prompts', why: 'The account signed in within an hour of turning those prompts down. One may have been approved.', limit: 'It can also be the person themselves, once they got it right.' },
    'mfa-probe': { points: 40, name: 'Trying doors after MFA', why: 'One source with the right password was stopped, then tried other apps. Attackers look for an app that policy forgot.', limit: 'Needs 3 different apps in half an hour with none let in. A new phone or a new policy can do this to an ordinary person.' },
    'device-code': { points: 40, name: 'Signed in with a device code', why: 'Someone typed a code to sign in another device. Attackers send people such a code, and the sign-in it gives them has already passed MFA.', limit: 'Command line tools and meeting-room screens use this too. When the same account does it from the same place on four or more days, it only gets device-code-usual.' },
    'device-code-usual': { points: 10, name: 'Device code, as usual', why: 'This account signs in with a device code from here regularly.', limit: 'An attacker who came back on four or more days would look the same.' },
    'session-moved': { points: 45, name: 'One session in two places', why: 'The same session was used from two networks. When the operating system changed as well, a stolen token or cookie is the likely reason.', limit: 'Going back and forth between networks on one system scores only 20, because VPNs and phones do it, and nothing once the same person has done it on three days. Needs session IDs, which older exports don\'t have.' },
    'password-only': { points: 15, name: 'Only a password', why: 'The app sent the password straight to Entra ID (ROPC) or used an old mail protocol. Neither can show an MFA prompt.', limit: 'Old scanners, scripts and mail apps do this. Not tagged once the same account has done it from the same place on more than three days.' },
    'new-country': { points: 20, name: 'First time from this country', why: 'The account had never signed in from this country before.', limit: 'People travel and VPNs move them. Only judged after three days of history, for accounts seen on three earlier days.' },
    'entra-risk': { points: 40, name: 'Entra ID called it risky', why: 'Microsoft\'s own risk score for this sign-in was high (40 points) or medium (20).', limit: 'Only in the logs of tenants with a P2 licence. Low is ignored.' },
  };

  const api = { HOST, PLACE, STREAM, STREAM_NAME, LT, CODES, codeClass, codeText, failure, fieldsOf, event, infoOf, deviceCode, watch, RULES, T };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonEntra = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
