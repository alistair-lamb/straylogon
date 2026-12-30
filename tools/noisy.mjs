// A made-up company with the untidiness synth.mjs leaves out: computers that keep signing in while nobody's there, late
// evenings, a home network, remote desktop, and scripts that get stuck. How often each happens is a guess.
//   company(seed, days, start) -> { out: events, people, rnd, pick, chance, logon, tgt, ticket, dc }
import { domain } from './synth.mjs';
const HOUR = 3600, DAY = 86400;
export function company(seed, DAYS, START) {
  let z = seed * 7919 + 13; const rnd = () => (z = (Math.imul(z, 1103515245) + 12345) & 0x7fffffff) / 0x7fffffff, pick = (a) => a[Math.floor(rnd() * a.length)], chance = (p) => rnd() < p;
  let { events } = domain({ seed, days: DAYS, attack: false, start: START }), name = new Map(), staff = new Map(), PEOPLE = /^(?!svc_|adm-|mfp)[^$]+$/;
  const out = []; let n = 9e6, l = 0x7000000; const day = (t) => Math.floor((t - START) / DAY), ip4 = (s) => s.replace('::ffff:', ''), dc = events.find((e) => e.id === 4768).host, id = () => '0x' + (l += 16).toString(16);
  for (const e of events) if (e.id === 4768 && /^WS-.*\$$/.test(e.f.TargetUserName)) name.set(day(e.t) + '|' + ip4(e.f.IpAddress), e.f.TargetUserName.slice(0, -1));
  for (const e of events) if (e.id === 4768 && PEOPLE.test(e.f.TargetUserName) && e.f.Status === '0x0') { const ip = ip4(e.f.IpAddress), ws = name.get(day(e.t) + '|' + ip); if (!ws) continue; let p = staff.get(e.f.TargetUserName); if (!p) staff.set(e.f.TargetUserName, p = { user: e.f.TargetUserName, ws: new Map(), ip: [], from: [], sid: e.f.TargetSid }); p.ws.set(ws, (p.ws.get(ws) || 0) + 1); const d = day(e.t); (p.at || (p.at = [])).push([d, ws, ip, e.t]); }
  for (const p of staff.values()) { p.home = Array.from(p.ws).sort((a, b) => b[1] - a[1])[0][0]; for (const [d, ws, ip, t] of p.at) if (ws === p.home) { p.ip[d] = ip; p.from[d] = Math.min(p.from[d] || Infinity, t); } }
  const people = Array.from(staff.values()).filter((p) => p.ip.filter(Boolean).length >= 6), logon = (p, ip, t, x) => out.push({ id: 4624, t, host: (x && x.on || 'FILE01') + '.tallow.example', rec: n++, f: { TargetUserSid: p.sid, TargetUserName: p.user, TargetDomainName: 'TALLOW.EXAMPLE', TargetLogonId: id(), LogonType: '3', AuthenticationPackageName: 'Kerberos', WorkstationName: '-', LogonGuid: '{00000000-0000-0000-0000-000000000000}', IpAddress: ip, IpPort: '50000', ...x } });
  const tgt = (p, ip, t) => out.push({ id: 4768, t, host: dc, rec: n++, f: { TargetUserName: p.user, TargetDomainName: 'TALLOWFINCH', TargetSid: p.sid, ServiceName: 'krbtgt', Status: '0x0', TicketEncryptionType: '0x12', PreAuthType: '2', IpAddress: '::ffff:' + ip } });
  // ---- noise. Somebody at a colleague's desk isn't also at their own: what they'd have opened there goes, what it does by itself stays
  const away = []; for (const p of staff.values()) for (const [d, ws, ip, t] of p.at) if (ws !== p.home) away.push([p, d, t]);
  for (const [p, d, t] of away) { const own = '::ffff:' + p.ip[d], until = t + 2700; if (p.ip[d]) events = events.filter((e) => !(e.t > t && e.t < until && e.f.IpAddress === own && String(e.f.TargetUserName).split('@')[0] === p.user && !chance(0.1))); }
  for (const e of events) out.push(e);
  const byTS = new Set(people.filter(() => chance(0.08)));
  for (const p of people) for (let d = 0; d < DAYS; d++) {
    const ip = p.ip[d]; if (!ip) continue; const came = p.from[d], on = chance(0.1) ? 22 : 9;
    for (let t = came + 600 + rnd() * 1800; t < came + on * HOUR; t += 900 + rnd() * 2700) logon(p, ip, t);        // the computer, whether anybody is there or not
    if (chance(0.01)) { tgt(p, ip, START + d * DAY + (20 + 3 * rnd()) * HOUR); logon(p, ip, START + d * DAY + 23.3 * HOUR); }
    if (chance(0.03)) { const a = '10.99.' + (people.indexOf(p) >> 5) + '.' + (people.indexOf(p) & 31), t = START + d * DAY + (18.5 + 3 * rnd()) * HOUR; tgt(p, a, t); logon(p, a, t + 5); }
    if (byTS.has(p) ? chance(0.6) : chance(0.002)) logon(p, ip, came + rnd() * 7 * HOUR, { LogonType: '10' });
    if (chance(0.0006)) { const t = came + rnd() * 6 * HOUR; for (let i = 0; i < 300; i++) logon(p, ip, t + i * 10); }
  }
  const more = (e) => out.push({ rec: n++, ...e });
  return { out, people, rnd, pick, chance, logon, tgt, more, dc, events };
}
