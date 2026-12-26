/* straylogon fields — turns whatever a log calls its fields into Microsoft's own names for them (the names in the event
 * XML), and reads events out of text: event XML, the classic rendered message, and rows from Splunk and Sentinel.
 * Missing fields stay missing. Nothing here decides what an event means; collect.js does.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const WANTED = new Set([4768, 4769, 4770, 4771, 4776, 4624, 4625, 4648, 4672]);

  // What a value is, whatever type it arrived as: 18, "18", "0x12" are all 18; "-", "" and "N/A" are nothing.
  function num(v) {
    if (typeof v === 'number') return v < 0 ? v >>> 0 : v;
    if (typeof v === 'bigint') return Number(v);
    if (v === undefined || v === null || v === true || v === false) return null;
    const s = String(v).trim();
    const m = /^(0x[0-9a-f]+|-?\d+)\b/i.exec(s);
    if (!m) return null;
    const n = Number(m[1]);
    return n < 0 ? n >>> 0 : n;
  }
  function str(v) {
    if (v === undefined || v === null) return '';
    const s = String(v).trim();
    return s === '-' || s === 'N/A' || s === '(null)' ? '' : s;
  }

  // Seconds since 1970. A time with no zone is read as if it were UTC, and the caller is told, so the page can ask which
  // zone it was and shift it. -> { t, bare }
  function time(v) {
    if (typeof v === 'number') return { t: v > 1e14 ? v / 1e6 : v > 1e11 ? v / 1000 : v, bare: false };
    const s = String(v || '').trim();
    if (/^\d{9,10}(\.\d+)?$/.test(s)) return { t: +s, bare: false };
    if (/^\d{13}$/.test(s)) return { t: +s / 1000, bare: false };
    let m = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d+))?\s*(Z|UTC|[+-]\d\d:?\d\d)?$/i.exec(s);
    if (m) {
      const z = m[8] && !/^(z|utc)$/i.test(m[8]) ? (m[8][0] === '-' ? -1 : 1) * (+m[8].slice(1, 3) * 3600 + +m[8].slice(-2) * 60) : 0;
      return { t: Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000 + (m[7] ? +('0.' + m[7]) : 0) - z, bare: !m[8] };
    }
    m = /^(\d{1,2})\/(\d{1,2})\/(\d{4}),?\s+(\d{1,2}):(\d\d):(\d\d)(?:\.(\d+))?\s*(AM|PM)?\s*(Z|UTC)?/i.exec(s);
    if (m) {
      let h = +m[4];
      if (m[8]) h = (h % 12) + (/pm/i.test(m[8]) ? 12 : 0);
      return { t: Date.UTC(+m[3], +m[1] - 1, +m[2], h, +m[5], +m[6]) / 1000 + (m[7] ? +('0.' + m[7]) : 0), bare: !m[9] };
    }
    const d = Date.parse(s);
    return { t: Number.isNaN(d) ? NaN : d / 1000, bare: false };
  }

  // A clock's time, read as if it were UTC, to the moment it was. zone: 'UTC', 'UTC-08:00', or a name like
  // 'America/Los_Angeles', which knows its own daylight saving. In the hour a clock repeats, the first one is meant.
  function zoneShift(zone) {
    if (!zone || zone === 'UTC') return null;
    const m = /^UTC([+-])(\d\d):(\d\d)$/.exec(zone);
    if (m) { const off = (m[1] === '-' ? -1 : 1) * (+m[2] * 3600 + +m[3] * 60); return (t) => t - off; }
    const fmt = new Intl.DateTimeFormat('en-US', { timeZone: zone, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric' });
    const offAt = (t) => { const p = {}, s = Math.floor(t / 60) * 60; for (const x of fmt.formatToParts(new Date(s * 1000))) p[x.type] = +x.value; return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute) / 1000 - s; };
    const known = new Map();                                // zones change on the quarter hour at the finest
    return (t) => {
      const k = Math.floor(t / 900); let off = known.get(k);
      if (off === undefined) { const w = k * 900, a = offAt(w - 86400), b = offAt(w - a) === a ? a : offAt(w - offAt(w)); known.set(k, off = b); }
      return t - off;
    };
  }

  // ---- event XML, one event's text
  const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
  const unxml = (s) => (s.includes('&') ? s.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (a, e) => (e[0] === '#' ? String.fromCodePoint(/^#x/i.test(e) ? parseInt(e.slice(2), 16) : +e.slice(1)) : ENT[e.toLowerCase()] || a)) : s);
  const xmlId = (x) => { const m = /<EventID\b[^>]*>\s*(\d+)\s*<\/EventID>/.exec(x); return m ? +m[1] : null; };
  function xmlData(x) {
    const f = {}, re = /<Data\s+Name=(["'])(.*?)\1\s*(?:\/>|>([\s\S]*?)<\/Data>)/g;
    let m;
    while ((m = re.exec(x))) f[m[2]] = m[3] === undefined ? '' : unxml(m[3]);
    return f;
  }
  function fromXML(x) {
    const id = xmlId(x);
    if (id === null) return null;
    if (!WANTED.has(id)) return { id };
    const t = /<TimeCreated\s+SystemTime=(["'])(.*?)\1/.exec(x), c = /<Computer>([^<]*)<\/Computer>/.exec(x), r = /<EventRecordID>(\d+)</.exec(x), ch = /<Channel>([^<]*)</.exec(x);
    return { id, t: t ? t[2] : null, host: c ? unxml(c[1]) : '', rec: r ? +r[1] : 0, channel: ch ? ch[1] : '', f: xmlData(x) };
  }

  // ---- the classic rendered message ("Account Information:\n\tAccount Name:\t\tlgrove"), as older Splunk inputs index it.
  // The same label means different things in different sections, so each is looked up by section and label.
  const ACC = 'Account Information|', SVC = 'Service Information|', NET = 'Network Information|', ADD = 'Additional Information|', DET = 'Detailed Authentication Information|';
  const KRB = { [SVC + 'Service Name']: 'ServiceName', [NET + 'Client Address']: 'IpAddress', [NET + 'Client Port']: 'IpPort', [ADD + 'Ticket Options']: 'TicketOptions', [ADD + 'Ticket Encryption Type']: 'TicketEncryptionType',
    [ADD + 'Result Code']: 'Status', [ADD + 'Failure Code']: 'Status', [ADD + 'Pre-Authentication Type']: 'PreAuthType', [ADD + 'Session Encryption Type']: 'SessionKeyEncryptionType', [ADD + 'Transited Services']: 'TransmittedServices',
    [ACC + 'Account Name']: 'TargetUserName', [ACC + 'Account Domain']: 'TargetDomainName', [ACC + 'Supplied Realm Name']: 'TargetDomainName', [ACC + 'Logon GUID']: 'LogonGuid', [NET + 'Advertized Etypes']: 'ClientAdvertizedEncryptionTypes' };
  const LOGON = { '|Logon Type': 'LogonType', 'Logon Information|Logon Type': 'LogonType', 'Logon Information|Elevated Token': 'ElevatedToken', [NET + 'Workstation Name']: 'WorkstationName', [NET + 'Source Network Address']: 'IpAddress', [NET + 'Source Port']: 'IpPort',
    [DET + 'Authentication Package']: 'AuthenticationPackageName', [DET + 'Transited Services']: 'TransmittedServices', 'Process Information|Process Name': 'ProcessName', 'Process Information|Caller Process Name': 'ProcessName',
    'Subject|Account Name': 'SubjectUserName', 'Subject|Account Domain': 'SubjectDomainName', 'Subject|Logon ID': 'SubjectLogonId' };
  const who = (section, x) => ({ ...LOGON, [section + '|Security ID']: 'TargetSid', [section + '|Account Name']: 'TargetUserName', [section + '|Account Domain']: 'TargetDomainName', [section + '|Logon ID']: 'TargetLogonId', [section + '|Logon GUID']: 'LogonGuid', ...x });
  const MESSAGE = {
    4768: KRB, 4769: KRB, 4770: KRB, 4771: { ...KRB },
    4776: { '|Authentication Package': 'PackageName', '|Logon Account': 'TargetUserName', '|Source Workstation': 'Workstation', '|Error Code': 'Status' },
    4624: who('New Logon'),
    4625: who('Account For Which Logon Failed', { 'Failure Information|Status': 'Status', 'Failure Information|Sub Status': 'SubStatus' }),
    4648: who('Account Whose Credentials Were Used', { 'Target Server|Target Server Name': 'TargetServerName', [NET + 'Network Address']: 'IpAddress', [NET + 'Port']: 'IpPort' }),
    4672: { 'Subject|Security ID': 'SubjectUserSid', 'Subject|Account Name': 'SubjectUserName', 'Subject|Account Domain': 'SubjectDomainName', 'Subject|Logon ID': 'SubjectLogonId' },
  };
  function messageFields(id, text) {
    const map = MESSAGE[id], f = {};
    if (!map) return f;
    let section = '';
    for (const line of text.split(/\r?\n/)) {
      const m = /^(\s*)([^:\t]{2,60}):(?:\s+(.*?))?\s*$/.exec(line);
      if (!m) continue;
      if (m[3] === undefined || m[3] === '') { if (!m[1]) section = m[2].trim(); if (!m[1]) continue; }
      const key = (m[1] ? section : '') + '|' + m[2].trim();
      const name = map[key];
      if (name && f[name] === undefined) f[name] = m[3] || '';
    }
    return f;
  }
  // one record of the classic format: a date line, Key=value lines, then Message=
  function fromText(x) {
    const id = /^EventCode=(\d+)\s*$/m.exec(x);
    if (!id) return null;
    if (!WANTED.has(+id[1])) return { id: +id[1] };
    const t = /^\s*(\d\d\/\d\d\/\d{4} \d\d:\d\d:\d\d(?:\.\d+)? [AP]M)/.exec(x), c = /^ComputerName=(.*)$/m.exec(x), r = /^RecordNumber=(\d+)/m.exec(x), at = x.indexOf('Message='), l = /^LogName=(.*)$/m.exec(x);
    return { id: +id[1], t: t ? t[1] : null, host: c ? c[1].trim() : '', rec: r ? +r[1] : 0, channel: l ? l[1].trim() : '', f: messageFields(+id[1], at < 0 ? '' : x.slice(at + 8)), fail: /^Keywords=.*Failure/m.test(x) };
  }

  // ---- flat rows: what Splunk, Sentinel and the shippers call each field, best name first. The first names in each list
  // are the event XML's own, which the Splunk add-on keeps for XML events and Sentinel uses for its columns.
  // role: the name used in "Your field names"; to: the XML name the rest of the code reads.
  const ROLES = {
    time: { to: '#time', from: ['_time', 'TimeGenerated', 'TimeGenerated [UTC]', '@timestamp', 'SystemTime', 'TimeCreated', 'EventTime', 'UtcTime'] },
    event: { to: '#id', from: ['EventID', 'EventCode', 'event_id', 'EventId', 'signature_id'] },
    computer: { to: '#host', from: ['Computer', 'ComputerName', 'computer_name', 'Hostname', 'dvc', 'host'] },
    record: { to: '#rec', from: ['EventRecordID', 'EventRecordId', 'RecordNumber', 'record_id', 'RecordId'] },
    channel: { to: '#channel', from: ['Channel', 'LogName'] },
    user: { to: 'TargetUserName', from: ['TargetUserName', 'Target_User_Name', 'Logon_Account', 'Account_Name', 'user'], last: true },
    domain: { to: 'TargetDomainName', from: ['TargetDomainName', 'Target_Domain', 'Account_Domain', 'Supplied_Realm_Name'], last: true },
    sid: { to: 'TargetSid', from: ['TargetSid', 'TargetUserSid'] },
    service: { to: 'ServiceName', from: ['ServiceName', 'Service_Name', 'service_name', 'service'] },
    service_sid: { to: 'ServiceSid', from: ['ServiceSid'] },
    address: { to: 'IpAddress', from: ['IpAddress', 'Client_Address', 'Source_Network_Address', 'Network_Address', 'src_ip', 'ClientAddress'] },
    port: { to: 'IpPort', from: ['IpPort', 'Client_Port', 'Source_Port', 'src_port'] },
    workstation: { to: 'WorkstationName', from: ['WorkstationName', 'Workstation', 'Workstation_Name', 'Source_Workstation', 'src_nt_host'] },
    encryption: { to: 'TicketEncryptionType', from: ['TicketEncryptionType', 'Ticket_Encryption_Type'] },
    session_encryption: { to: 'SessionKeyEncryptionType', from: ['SessionKeyEncryptionType', 'Session_Encryption_Type'] },
    client_encryption: { to: 'ClientAdvertizedEncryptionTypes', from: ['ClientAdvertizedEncryptionTypes', 'Advertized_Etypes'] },
    preauth: { to: 'PreAuthType', from: ['PreAuthType', 'Pre_Authentication_Type'] },
    options: { to: 'TicketOptions', from: ['TicketOptions', 'Ticket_Options'] },
    status: { to: 'Status', from: ['Status', 'Result_Code', 'Failure_Code', 'Error_Code', 'ErrorCode'] },
    substatus: { to: 'SubStatus', from: ['SubStatus', 'Sub_Status'] },
    logon_type: { to: 'LogonType', from: ['LogonType', 'Logon_Type'] },
    package: { to: 'AuthenticationPackageName', from: ['AuthenticationPackageName', 'Authentication_Package'] },
    guid: { to: 'LogonGuid', from: ['LogonGuid', 'Logon_GUID'] },
    target_guid: { to: 'TargetLogonGuid', from: ['TargetLogonGuid'] },
    logon_id: { to: 'TargetLogonId', from: ['TargetLogonId', 'Logon_ID'], last: true },
    subject: { to: 'SubjectUserName', from: ['SubjectUserName'] },
    subject_domain: { to: 'SubjectDomainName', from: ['SubjectDomainName'] },
    subject_logon_id: { to: 'SubjectLogonId', from: ['SubjectLogonId'] },
    server: { to: 'TargetServerName', from: ['TargetServerName', 'Target_Server_Name'] },
    transmitted: { to: 'TransmittedServices', from: ['TransmittedServices', 'Transited_Services'] },
    process: { to: 'ProcessName', from: ['ProcessName', 'Process_Name', 'CallerProcessName'] },
  };
  // "encryption=TktEnc" lines -> { encryption: 'TktEnc' }, and any role that doesn't exist
  function parseNames(text) {
    const names = {}, unknown = [];
    for (const line of String(text || '').split(/[\n,]/)) {
      const m = /^\s*([\w ]+?)\s*=\s*(.+?)\s*$/.exec(line);
      if (!m) { if (line.trim()) unknown.push(line.trim()); continue; }
      const role = m[1].toLowerCase().replace(/ /g, '_');
      if (ROLES[role]) names[role] = m[2]; else unknown.push(m[1]);
    }
    return { names, unknown };
  }
  // Reads rows given the columns a log has: -> (get(column) -> value) => event
  function rowReader(custom) {
    const own = custom || {};
    const roles = Object.entries(ROLES).map(([role, r]) => ({ role, to: r.to, last: r.last, from: (own[role] ? [own[role]] : []).concat(r.from) }));
    return function (get) {
      const f = {}, top = {};
      for (const r of roles) {
        for (const name of r.from) {
          let v = get(name);
          if (v === undefined || v === null || v === '') continue;
          if (Array.isArray(v)) v = r.last ? v[v.length - 1] : v[0];
          // the classic format has the subject and the target under one name; the target is the last
          else if (r.last && typeof v === 'string' && v.includes('\n')) { const p = v.split(/\r?\n/).filter(Boolean); v = p[p.length - 1]; }
          if (r.to === '#time' && typeof v === 'string' && /utc/i.test(name) && time(v).bare) v += 'Z';   // the column says which zone
          if (r.to[0] === '#') top[r.to.slice(1)] = v; else f[r.to] = v;
          break;
        }
      }
      return { id: num(top.id), t: top.time === undefined ? null : top.time, host: str(top.host), rec: num(top.rec) || 0, channel: str(top.channel), f };
    };
  }

  // ---- JSON: evtx_dump, winlogbeat and Elastic, Splunk's export, Sentinel, or flat
  const text1 = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? (v['#text'] !== undefined ? v['#text'] : v.Value) : v);
  function dataOf(d) {
    if (typeof d === 'string') return xmlData(d);
    if (!d || typeof d !== 'object') return {};
    const list = Array.isArray(d) ? d : Array.isArray(d.Data) ? d.Data : null;
    if (!list) return d;
    const f = {};
    for (const x of list) {
      if (!x || typeof x !== 'object') continue;
      const name = x.Name || x['@Name'] || (x['#attributes'] && x['#attributes'].Name);
      if (name) { const v = x.Value !== undefined ? x.Value : x['#text']; f[name] = v === undefined ? '' : v; }
    }
    return f;
  }
  function jsonReader(custom) {   // Entra ID's records never get here: readers.js takes them first
    const flat = rowReader(custom);
    return function (o) {
      if (o && o.result && typeof o.result === 'object') o = o.result;
      if (o && o._source && typeof o._source === 'object') o = o._source;
      if (!o || typeof o !== 'object') return null;
      if (o.straylogon && typeof o.straylogon === 'object') return { id: num(o.EventID), t: o.TimeCreated, host: str(o.Computer), rec: num(o.EventRecordID) || 0, channel: 'Security', zeek: o.straylogon.zeek, ap: o.straylogon.ap, fail: o.straylogon.failed, f: o };   // this page's own export
      if (typeof o._raw === 'string') { const e = fromRaw(o._raw); if (e) return e; }
      const E = o.Event;
      if (E && E.System) {
        const s = E.System, tc = s.TimeCreated || {};
        return { id: num(text1(s.EventID)), t: tc.SystemTime !== undefined ? tc.SystemTime : tc['#attributes'] && tc['#attributes'].SystemTime, host: str(s.Computer), rec: num(s.EventRecordID) || 0, channel: str(s.Channel), f: dataOf(E.EventData) };
      }
      if (o.winlog && typeof o.winlog === 'object') {
        const w = o.winlog;
        return { id: num(w.event_id !== undefined ? w.event_id : o.event && o.event.code), t: o['@timestamp'], host: str(w.computer_name), rec: num(w.record_id) || 0, channel: str(w.channel), f: dataOf(w.event_data) };
      }
      const e = flat((k) => o[k]);
      if (o.EventData) e.f = { ...e.f, ...dataOf(o.EventData) };
      return e;
    };
  }
  // Splunk's _raw is the event as it was indexed: XML, or the classic message
  function fromRaw(raw) {
    if (/^\s*<Event\b/.test(raw)) return fromXML(raw);
    if (/^EventCode=\d+/m.test(raw)) return fromText(raw);
    return null;
  }

  const api = { WANTED, ROLES, num, str, time, zoneShift, fromXML, xmlId, xmlData, fromText, fromRaw, rowReader, jsonReader, parseNames, dataOf };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StraylogonFields = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
