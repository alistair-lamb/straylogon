// How many quiet intruders would be found? Plants made-up ones, with valid passwords, Kerberos and no failures, among Los
// Alamos' real sign-ins, and says how many score 40 or more: node tools/lanl_plant.mjs lanl-days.bin.gz [seed [from to]]
// The file comes from "node tools/lanl.mjs pack". Who sits where is taken from who sat down at each machine, not from the
// rules. The routes are drawn at random, so this says what kind of thing is found, not how often a real one would be.
import { readFileSync } from 'node:fs';
import * as Lanl from './lanl.mjs';
import { Collect, Rules } from './node.mjs';
const DAY = 86400, HOUR = 3600, EACH = 40;
const [file, seed = 1, from = 1, to = 16] = process.argv.slice(2).map((x, i) => (i ? Number(x) : x));
let z = seed * 7919 + 13;
const rnd = () => (z = (Math.imul(z, 1103515245) + 12345) & 0x7fffffff) / 0x7fffffff, pick = (a) => a[Math.floor(rnd() * a.length)];
const get = (m, k, f) => { let v = m.get(k); if (v === undefined) m.set(k, v = f()); return v; };

const real = Lanl.unpack(readFileSync(file)), min = (from - 1) * DAY, max = to * DAY, paths = real.paths.map((k) => k.split(','));   // account, source, target, package, type, result
const busy = new Map(), hours = new Map(), sat = new Map(), visitors = new Map(), uses = new Map();
for (let i = 0; i < real.t.length; i++) {
  const [user, src, svc, , type, result] = paths[real.p[i]];
  if (real.t[i] < min || real.t[i] >= max || result !== 'Success' || !/^U\d/.test(user)) continue;
  const own = get(busy, user + '|' + src, () => ({ n: 0, t: [] })); own.n++; if (own.t.length < 200) own.t.push(real.t[i]); else { const k = Math.floor(rnd() * own.n); if (k < 200) own.t[k] = real.t[i]; }
  get(hours, user, () => new Uint32Array(24))[Math.floor(real.t[i] / HOUR) % 24]++;
  if (src !== svc) { get(visitors, svc, () => new Set()).add(user); get(uses, user, () => new Set()).add(svc); } else if (/Interactive|Unlock/.test(type)) get(get(sat, svc, () => new Map()), user, () => new Set()).add(Math.floor(real.t[i] / DAY));
}
// a computer and whoever sat down at it on most days
const desks = [];
for (const [m, by] of sat) { const l = Array.from(by).sort((a, b) => b[1].size - a[1].size); if (l.length <= 6 && (visitors.get(m) || new Set()).size <= 10) desks.push({ m, who: l[0][0] }); }

const planted = [], names = [], plant = (t, user, src, svc, type) => planted.push({ t: Math.floor(t), user, src, svc, type: type || 'Network', id: names.length - 1 });
// somebody with servers they always use, and a time they were at their own computer, or the hour of the day they're least there
const regular = () => { for (;;) { const b = pick(desks), l = uses.get(b.who), t = busy.get(b.who + '|' + b.m); if (!l || l.size < 3 || !t) continue; const on = t.t.filter((x) => x >= (from + 4) * DAY && x < to * DAY - HOUR); if (on.length) return { ...b, servers: Array.from(l), on }; } };
const quiet = (who) => { const h = hours.get(who), near = (x) => [-3, -2, -1, 0, 1, 2, 3].reduce((a, d) => a + h[(x + d + 24) % 24], 0); let best = 0; for (let x = 1; x < 24; x++) if (near(x) < near(best)) best = x; return best; };
const KINDS = {
  'computer to computer, as whoever uses each one': (t) => { const [a, b, c, d] = [0, 0, 0, 0].map(() => pick(desks)); plant(t, a.who, a.m, b.m); plant(t + 1200 + rnd() * 3 * HOUR, b.who, b.m, c.m); plant(t + 5 * HOUR + rnd() * 3 * HOUR, c.who, c.m, d.m); },
  'one stolen account, three computers': (t) => { const a = pick(desks), who = pick(desks).who; for (let i = 0; i < 3; i++) plant(t + i * (HOUR + rnd() * 2 * HOUR), who, a.m, pick(desks).m); },
  'one stolen account, back into its own computer': (t) => { const a = pick(desks), b = pick(desks); plant(t, b.who, a.m, b.m); },
  'one stolen account, two servers it always uses': (t) => { const a = pick(desks); let b; do b = pick(desks); while (!(uses.get(b.who) && uses.get(b.who).size > 2)); const l = Array.from(uses.get(b.who)); plant(t, b.who, a.m, pick(l)); plant(t + HOUR, b.who, a.m, pick(l)); },
  'one stolen account, one server it always uses, while its owner is at work': () => { const b = regular(); plant(pick(b.on) + 300, b.who, pick(desks).m, pick(b.servers)); },
  'the same, over remote desktop': () => { const b = regular(); plant(pick(b.on) + 300, b.who, pick(desks).m, pick(b.servers), 'RemoteInteractive'); },
  'the same, at the hour its owner is least there': () => { const b = regular(); plant((from + 4 + Math.floor(rnd() * (to - from - 4))) * DAY + quiet(b.who) * HOUR + rnd() * HOUR, b.who, pick(desks).m, pick(b.servers)); },
  'its own account, one other computer': (t) => { const a = pick(desks); plant(t, a.who, a.m, pick(desks).m); },
};
for (const [name, make] of Object.entries(KINDS)) for (let i = 0; i < EACH; i++) { names.push(name); make((from + 2) * DAY + rnd() * ((to - from - 2) * DAY - 12 * HOUR)); }
planted.sort((a, b) => a.t - b.t);

const c = Collect.create(), event = (q) => Lanl.row2015([min, '', ...q.slice(0, 5), 'LogOn', q[5]].join(','), { all: true }), events = paths.map(event);
const add = (t, e) => c.add(e.EventID, Lanl.BASE / 1000 + t, { host: e.Computer, f: e }, 0, false);
let next = 0;
for (let i = 0; i < real.t.length; i++) {
  if (real.t[i] < min || real.t[i] >= max) continue;
  while (next < planted.length && planted[next].t <= real.t[i]) { const x = planted[next++]; add(x.t, event([x.user, x.src, x.svc, 'Kerberos', x.type, 'Success'])); }
  add(real.t[i], events[real.p[i]]);
}
const m = Collect.create(); m.take(c.part(), 0);
const L = m.finish({}), J = Rules.judge(L, {}), at = new Map(), best = names.map(() => 0);
for (let k = 0; k < J.score.length; k++) at.set((L.places[L.convSrc[k]] + '|' + L.accounts[L.convUser[k]].split('\\').pop() + '|' + L.places[L.convSvc[k]]).toLowerCase(), J.score[k]);
for (const x of planted) best[x.id] = Math.max(best[x.id], at.get((x.src + '|' + x.user.split('@')[0] + '|' + x.svc).toLowerCase()) || 0);
console.log('| Planted among days ' + from + ' to ' + to + ' | 40 or more | 10 to 39 |\n|---|---|---|');
for (const name of Object.keys(KINDS)) { const l = best.filter((_, i) => names[i] === name); console.log('| ' + name + ' | ' + l.filter((x) => x >= 40).length + ' of ' + l.length + ' | ' + l.filter((x) => x >= 10 && x < 40).length + ' |'); }
