  /* straylogon viewer: Shared helpers and the state everything else reads: D (the log), S (the view), VIEW (what is drawn).
   * Part of one block: build.mjs joins src/app/*.js in name order, so names declared in one part are seen by all.
   * Copyright (c) 2026 Alistair Lamb · MIT License */
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmtInt = d3.format(',');
  const plural = (n, one, many) => fmtInt(n) + ' ' + (n === 1 ? one : many || one + 's');
  const VERSION = ((document.querySelector('meta[name=version]') || {}).content || '').replace(/^<!--.*-->$/, '');
  const IN_FRAME = (() => { try { return window.self !== window.top; } catch (e) { return true; } })();
  const { KIND, HIDE, FLAG } = StraylogonCollect;
  const { RULES } = StraylogonRules;

  function fmtBytes(v) {
    if (v < 1000) return Math.round(v) + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { v /= 1000; i++; } while (v >= 1000 && i < u.length - 1);
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
  }
  function fmtDur(s) {
    if (s < 1) return (s * 1000).toFixed(0) + ' ms';
    if (s < 59.5) return s.toFixed(s < 10 ? 1 : 0) + ' s';
    const r = Math.round(s), m = Math.floor(r / 60), sec = r % 60;
    if (m < 60) return m + 'm ' + String(sec).padStart(2, '0') + 's';
    const h = Math.floor(m / 60);
    if (h < 48) return h + 'h ' + String(m % 60).padStart(2, '0') + 'm';
    return Math.floor(h / 24) + 'd ' + String(h % 24).padStart(2, '0') + 'h';
  }
  // Times show in UTC unless you switch to this computer's clock (S.tz, remembered in this browser): event logs, Splunk
  // and Sentinel keep UTC, so a time read off the page matches the logs and means the same to a colleague in another zone.
  const FMT = { utc: { clock: d3.utcFormat('%H:%M:%S'), stamp: d3.utcFormat('%Y-%m-%d %H:%M:%S'), day: d3.utcFormat('%b %-d %H:%M') }, local: { clock: d3.timeFormat('%H:%M:%S'), stamp: d3.timeFormat('%Y-%m-%d %H:%M:%S'), day: d3.timeFormat('%b %-d %H:%M') } };
  const at = (t) => new Date(t * 1000);
  const long = () => !!D && D.t1 - D.t0 > 86400;             // more than a day: a clock time alone says too little
  const fmtClock = (t) => FMT[S.tz].clock(at(t));
  const fmtStamp = (t) => FMT[S.tz].stamp(at(t));
  const fmtWhen = (t) => (long() ? FMT[S.tz].day(at(t)) : fmtClock(t));
  const isUTC = () => S.tz === 'utc';
  // the zone the page shows, for labels: UTC, or this computer's offset at the log's start
  function zoneName() {
    if (isUTC()) return 'UTC';
    const m = -new Date((D ? D.t0 : Date.now() / 1000) * 1000).getTimezoneOffset();
    return 'local, UTC' + (m < 0 ? '−' : '+') + String(Math.floor(Math.abs(m) / 60)).padStart(2, '0') + ':' + String(Math.abs(m) % 60).padStart(2, '0');
  }

  // ------------------------------------------------------------ what the numbers in the events mean
  const EVENT = { 4768: 'Ticket-granting ticket', 4769: 'Service ticket', 4770: 'Ticket renewed', 4771: 'Kerberos sign-in failed', 4776: 'NTLM check', 4624: 'Signed in', 4625: 'Sign-in failed', 4648: 'Explicit credentials', 4672: 'Privileged sign-in' };
  const ENC = { 1: 'DES', 3: 'DES', 17: 'AES128', 18: 'AES256', 19: 'AES128-SHA2', 20: 'AES256-SHA2', 23: 'RC4', 24: 'RC4-EXP' };
  const encName = (e) => ENC[e] || '0x' + e.toString(16);
  const LOGON = { 0: 'system', 2: 'interactive', 3: 'network', 4: 'batch', 5: 'service', 7: 'unlock', 8: 'network, cleartext', 9: 'new credentials', 10: 'remote desktop', 11: 'cached' };
  const PREAUTH = { 0: 'none', 2: 'password', 11: 'password', 15: 'smart card', 16: 'smart card', 17: 'smart card', 19: 'password', 20: 'password', 138: 'password, armored' };
  const STATUS = {
    0x6: 'no such account', 0x7: 'no such service', 0x9: 'no password set', 0xC: 'not allowed at this time or place', 0xE: 'encryption type not supported', 0x12: 'account disabled, locked or expired', 0x17: 'password expired', 0x18: 'wrong password', 0x19: 'pre-authentication needed', 0x1B: 'user-to-user only', 0x1F: 'ticket failed its integrity check', 0x20: 'ticket expired', 0x25: 'clocks too far apart', 0x29: 'ticket was modified', 0x3C: 'generic error',
    0xC0000064: 'no such account', 0xC000006A: 'wrong password', 0xC000006D: 'wrong user name or password', 0xC000006E: 'account restriction', 0xC000006F: 'outside allowed hours', 0xC0000070: 'not allowed from this machine', 0xC0000071: 'password expired', 0xC0000072: 'account disabled', 0xC00000DC: 'domain controller in a bad state', 0xC0000133: 'clocks too far apart', 0xC000015B: 'not allowed this type of sign-in', 0xC000018C: 'trust relationship failed', 0xC0000192: 'Netlogon not running', 0xC0000193: 'account expired', 0xC0000224: 'must change password first', 0xC0000234: 'account locked out', 0xC0000371: 'no local copy of the password', 0xC0000413: 'blocked by authentication policy',
  };
  const ENTRA = StraylogonEntra, TOKEN = StraylogonCollect.KIND.CLOUD;
  for (const k of [1, 2, 3, 4]) LOGON[ENTRA.LT + k] = ENTRA.STREAM_NAME[k];
  const statusText = (s, kind) => (kind === TOKEN ? ENTRA.codeText(s) : s === 0xffffffff ? 'failed' : STATUS[s] || 'code 0x' + s.toString(16).toUpperCase());

  // ------------------------------------------------------------ state
  let D = null;
  const S = { tz: (() => { try { return localStorage.getItem('straylogon-tz') === 'local' ? 'local' : 'utc'; } catch (e) { return 'utc'; } })(), metric: 'signins', scale: 'sqrt', colorBy: 'score', query: '', win: null, page: 0, expanded: new Set(), lastClick: null, cap: 0, anchor: null, sel: null, hover: null, playing: false, machine: false, tgt: false, odd: true, view: 'sankey', mapDC: false, clicked: new Set() };
  const BASE = { state: null, name: '', from: 0, to: 0, span: 0 };        // what an older log says is usual
  const SET = { names: {}, namesText: '', expectedText: '', expected: new Set(), aliasText: '', alias: {} };
  let VIEW = null;  // last computed view: { convs, convMap, graph, mask }
