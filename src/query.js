/* straylogon filter language — turns the filter bar's text into tests on single events and on whole paths (one source,
 * one account, one service), and says what's wrong with any term it can't use. Repeating a field, or a comma, means
 * either value; different fields must all match; ! or - in front hides what a term matches; a bare word looks in every
 * name. The time term is checked here, and the viewer applies it as the timeline's window.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const FE = root.StraylogonFilterEdit || require('./filteredit.js');
  const Rules = root.StraylogonRules || require('./rules.js');
  const Entra = root.StraylogonEntra || require('./entra.js');

  const FIELDS = [
    ['user', 'account: lgrove, CORP\\lgrove, svc_*'], ['src', 'the machine or address it came from'], ['svc', 'the target: the service or server asked for'], ['dc', 'who answered: a domain controller, or "Entra ID"'],
    ['event', 'event ID, e.g. event:4769'], ['enc', 'ticket encryption: rc4, aes, aes256, des, 0x17'], ['logon', 'sign-in type: network, rdp, service, noninteractive, or 3'],
    ['status', 'ok, fail, a reason, or a code like 0x18'], ['auth', 'kerberos, ntlm or entra'], ['app', 'Entra ID: the app used, e.g. app:"Azure Portal"'], ['country', 'Entra ID: where the address is, e.g. country:US'], ['log', 'the machine whose log it came from'], ['tag', 'what a rule said, e.g. tag:kerberoast'],
    ['score>', 'score, 0 to 100'], ['signins>', 'sign-ins on the path'], ['failures>', 'failed sign-ins on the path'], ['time', 'time window, e.g. time:03:04:01Z-03:09:01Z'],
  ];
  const ENC = { rc4: [23, 24], aes: [17, 18, 19, 20], aes128: [17, 19], aes256: [18, 20], des: [1, 3], none: [255] };
  const LOGON = { interactive: [2, 201], noninteractive: 202, background: 202, app: 203, managed: 204, network: 3, batch: 4, service: 5, unlock: 7, cleartext: 8, newcredentials: 9, new: 9, rdp: 10, remoteinteractive: 10, cached: 11 };
  const WHY = { password: 'password', badpassword: 'password', nouser: 'nouser', unknown: 'nouser', blocked: 'blocked', disabled: 'blocked', locked: 'blocked', expired: 'blocked' }, CLOUD = { mfa: ['ask', 'mfa'], policy: ['policy'] };
  const code = (v) => (/^0x[0-9a-f]+$/i.test(v) ? parseInt(v, 16) : /^\d+$/.test(v) ? +v : null);

  // The time term on its own: the window it gives, held to the log, or what's wrong with it.
  function timeWindow(q, ctx) {
    const terms = FE.terms(q).filter((t) => t.field === 'time');
    const errors = [];
    if (terms.some((t) => t.neg)) errors.push('A time window can\'t be negated');
    const shown = terms.filter((t) => !t.neg);
    if (!shown.length || !ctx || ctx.t0 == null) return { win: null, errors };
    if (shown.length > 1) errors.push('Only one time window: remove all but one time: term');
    const v = shown[shown.length - 1].vals[0];
    const w = FE.parseTime(v, ctx.t0, ctx.t1, ctx.utc);
    if (!w) { errors.push('Bad time “' + v + '”: write time:03:04:01Z-03:09:01Z'); return { win: null, errors }; }
    const a = Math.max(w[0], ctx.t0), b = Math.min(w[1], ctx.t1);
    if (w[1] < ctx.t0 || w[0] > ctx.t1 || (ctx.t1 > ctx.t0 && !(b > a))) {
      errors.push('Outside the log, which is time:' + FE.formatTime([ctx.t0, ctx.t1], ctx.t0, ctx.t1, ctx.utc));
      return { win: null, errors };
    }
    return { win: b > a ? [a, b] : w, errors };
  }

  // An account by any of its names. lgrove is the log's main domain's lgrove and no other's; CORP\lgrove and
  // lgrove@corp.example.local both work, for whatever names the domain goes by.
  function userMatcher(v, ctx) {
    const main = (ctx.domain || '').toUpperCase(), of = (d) => { const u = d.toUpperCase(); const x = (ctx.domains || []).find((y) => y.names.includes(u) || y.label === u); if (x && x.cloud && x.label.toUpperCase() !== main) return '@' + x.label; return x ? x.label.toUpperCase() : u; };
    let name = v, dom = null;
    const b = v.indexOf('\\'), a = v.lastIndexOf('@');
    if (b > 0) { dom = v.slice(0, b); name = v.slice(b + 1); } else if (a > 0) { dom = v.slice(a + 1); name = v.slice(0, a); }
    if (dom !== null && dom !== '*') { const l = of(dom); name = l === main ? name : l[0] === '@' ? name + l : l + '\\' + name; } else if (dom === '*') { const t = FE.placeMatcher(name); return (s) => t(s.slice(s.lastIndexOf('\\') + 1)); }
    return FE.placeMatcher(name);
  }

  // ctx: { log (accounts, places, hosts), domain, domains, tags(path index) -> [{id}], score(path index), t0, t1, utc }
  // -> { errors, win, empty, row: null or (i) => bool, path: null or (c) => bool on a path's names, conv: (view path) => bool,
  //      names: which of the usually hidden kinds the filter asks for by name }
  function compile(q, ctx) {
    ctx = ctx || {};
    const L = ctx.log;
    const tokens = String(q || '').match(/(?:[^\s"]+|"[^"]*")+/g) || [];
    const groups = new Map(), convTests = [], tagTests = [], time = timeWindow(q, ctx), errors = time.errors.slice(), wants = { tgt: false, machine: false, all: false };
    const anyOf = (v, make) => FE.anyOf(v, make);
    // names are few and events are many, so each name is tested once
    const overNames = (list, t) => { const hit = new Uint8Array(list.length); for (let i = 0; i < list.length; i++) hit[i] = t(list[i]) ? 1 : 0; return hit; };
    for (let tok of tokens) {
      let neg = false;
      if (tok[0] === '!' || (tok[0] === '-' && tok.length > 1 && !/^-\d/.test(tok))) { neg = true; tok = tok.slice(1); }
      tok = tok.replace(/"/g, '');
      if (!tok) continue;
      const num = tok.match(/^(score|signins?|sign-ins|failures|failed)(?::)?(>=|<=|>|<|=|:)(\d+)$/i);
      if (num) {
        const key = /^score/i.test(num[1]) ? 'score' : /^f/i.test(num[1]) ? 'fail' : 'n', val = +num[3];
        const get = key === 'score' ? (c) => ctx.score(c.i) : (c) => c[key];
        const cmp = { '>': (a) => a > val, '<': (a) => a < val, '>=': (a) => a >= val, '<=': (a) => a <= val, '=': (a) => a === val, ':': (a) => a === val }[num[2]];
        convTests.push(neg ? (c) => !cmp(get(c)) : (c) => cmp(get(c))); wants.all = true;
        continue;
      }
      const lv = tok.match(/^score:(high|medium|low|none)$/i);
      if (lv) { const want = lv[1].toLowerCase(), t = (c) => Rules.level(ctx.score(c.i)) === want; convTests.push(neg ? (c) => !t(c) : t); wants.all = true; continue; }
      const kv = tok.match(/^([a-z][a-z0-9]*):(.+)$/i);
      let field, m = null, on = 'row';
      if (kv) {
        field = kv[1].toLowerCase(); field = FE.ALIAS[field] || field;
        const v = kv[2];
        if (field === 'time') continue;
        if (field === 'tag') {
          const ids = v.toLowerCase().split(',').filter(Boolean), unknown = ids.filter((x) => !Rules.RULES[x]);
          if (unknown.length) { errors.push('Unknown tag “' + unknown[0] + '”'); continue; }
          const t = (c) => ctx.tags(c.i).some((g) => ids.includes(g.id));
          if (neg) convTests.push((c) => !t(c)); else { tagTests.push(t); wants.all = true; }
          continue;
        }
        if (!FIELDS.some(([f]) => f === field)) { errors.push('Unknown field “' + field + '”'); continue; }
        if (!L) continue;
        const each = (f) => { const l = v.toLowerCase().split(',').filter(Boolean).map(f); return l.length && l.every((x) => x !== null && x !== undefined) ? l.flat() : null; };
        switch (field) {
          case 'user': { const t = anyOf(v, (x) => userMatcher(x, ctx)); if (t) { const h = overNames(L.accounts, t); m = (c) => h[L.convUser[c]] === 1; on = 'path'; if (!neg) { wants.tgt = true; if (/\$|^(system|dwm|umfd|local|network)/i.test(v)) wants.machine = true; } } break; }
          case 'src': { const t = anyOf(v, FE.placeMatcher); if (t) { const h = overNames(L.places, t); m = (c) => h[L.convSrc[c]] === 1; on = 'path'; if (!neg) wants.tgt = true; } break; }
          case 'svc': { const t = anyOf(v, FE.placeMatcher); if (t) { const h = overNames(L.places, t); m = (c) => h[L.convSvc[c]] === 1; on = 'path'; if (!neg && /krbtgt/i.test(v)) wants.tgt = true; } break; }
          case 'event': { const l = each(code); if (l) { m = (i) => l.includes(L.id[i]) && !(L.flags[i] & 16) && L.kind[i] !== 10; if (!neg && l.some((x) => x === 4768)) wants.tgt = true; } break; }
          case 'enc': { const l = each((x) => ENC[x] || (code(x) === null ? null : [code(x)])); if (l) m = (i) => l.includes(L.enc[i]) && (L.kind[i] === 1 || L.kind[i] === 2); break; }
          case 'logon': { const l = each((x) => { const n = LOGON[x] !== undefined ? LOGON[x] : code(x); return n; }); if (l) { m = (i) => l.includes(L.lt[i]); if (!neg && l.includes(5)) wants.machine = true; } break; }
          case 'status': {
            const l = v.toLowerCase().split(',').filter(Boolean).map((x) => (x === 'ok' || x === 'success' ? (i) => !(L.flags[i] & 128) : x === 'fail' || x === 'failed' || x === 'failure' ? (i) => (L.flags[i] & 128) !== 0
              : CLOUD[x] ? (i) => L.kind[i] === 10 && (L.flags[i] & 128) !== 0 && CLOUD[x].includes(Entra.codeClass(L.status[i])) : WHY[x] ? (i) => (L.flags[i] & 128) !== 0 && (L.kind[i] === 10 ? Entra : Rules).failure(L.status[i]) === WHY[x] : code(x) !== null ? (i) => L.status[i] === code(x) : null));
            if (l.length && l.every(Boolean)) m = (i) => l.some((t) => t(i));
            break;
          }
          case 'auth': { const l = each((x) => (x.startsWith('kerb') ? 1 : x === 'ntlm' ? 2 : x === 'entra' || x === 'azure' ? 4 : null)); if (l) m = (i) => l.includes(L.auth[i]); break; }
          case 'dc': { const t = anyOf(v, (x) => (x.toLowerCase() === 'none' ? (s) => s === '' : FE.placeMatcher(x))); if (t) { const h = overNames(L.places, (s) => s !== '' && t(s)), none = t(''); m = (i) => (L.via[i] < 0 ? none : h[L.via[i]] === 1); } break; }
          case 'app': case 'country': { const t = anyOf(v, FE.placeMatcher); if (t) { const h = overNames(L.extras, (x) => { const y = x.includes('\t') ? Entra.infoOf(x)[field] : ''; return y !== '' && t(y); }); m = (i) => L.kind[i] === 10 && h[L.extra[i]] === 1; } break; }
          case 'log': { const t = anyOf(v, FE.placeMatcher); if (t) { const h = overNames(L.hosts, (x) => t(x) || t(x.split('.')[0])); m = (i) => h[L.host[i]] === 1; } break; }
          default: errors.push('Unknown field “' + field + '”'); continue;
        }
        if (!m) { errors.push('Bad value in “' + tok + '”'); continue; }
      } else {
        if (!L) continue;
        field = '*' + tok; on = 'path';                     // a bare word: each is its own group
        const t = FE.textMatcher(tok), a = overNames(L.accounts, t), p = overNames(L.places, t);
        m = (c) => a[L.convUser[c]] === 1 || p[L.convSrc[c]] === 1 || p[L.convSvc[c]] === 1;
      }
      if (!neg && field !== 'dc' && field !== 'log') wants.all = true;   // asked for by name, so ordinary or not
      const key = field + '|' + (neg ? 1 : 0);
      if (!groups.has(key)) groups.set(key, { neg, on, ms: [] });
      groups.get(key).ms.push(m);
    }
    if (tagTests.length) convTests.push((c) => tagTests.some((t) => t(c)));
    const G = Array.from(groups.values()), make = (on) => { const l = G.filter((g) => g.on === on); return l.length ? (x) => l.every((g) => g.ms.some((f) => f(x)) !== g.neg) : null; };
    return { errors, win: time.win, row: make('row'), path: make('path'), conv: convTests.length ? (c) => convTests.every((t) => t(c)) : null, empty: !G.length && !convTests.length, wants };
  }

  const api = { compile, timeWindow, userMatcher, FIELDS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonQuery = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
