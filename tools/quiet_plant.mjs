// How many stolen accounts are found when they only go to a server their owner always uses? Plants made-up ones in made-up
// companies, and says how many score 40 or more, and how many ordinary leads there are: node tools/quiet_plant.mjs [seeds]
// The companies are noisier than the demo: computers that keep signing in while nobody's there, late evenings, a home
// network, remote desktop, and scripts that get stuck. How often each happens is a guess, so this compares versions of
// the rules. It isn't a false alarm rate for a real network. tools/lanl_plant.mjs does the same among real sign-ins.
import { toCSV } from './synth.mjs';
import { company } from './noisy.mjs';
import { Readers, Rules, Story } from './node.mjs';
const HOUR = 3600, DAY = 86400, seeds = Number(process.argv[2]) || 12, DAYS = 14, EACH = 3, START = Date.UTC(2026, 10, 30) / 1000;
const KINDS = ['from another computer, while its owner is at work', 'the same, over remote desktop', 'from another computer, at night', 'from its own computer, at night', 'from its own computer, 200 sign-ins in an hour', 'from its own computer, in working hours'];
const best = KINDS.map(() => []), tagged = KINDS.map(() => ({})), total = { paths: 0, leads: 0, some: 0 }, why = {};
for (let seed = 1; seed <= seeds; seed++) {
  const { out, people, rnd, pick, logon, tgt } = company(seed, DAYS, START);
  // ---- the stolen accounts, none of them twice
  const files = new Set(out.filter((e) => e.id === 4624 && /^FILE01/i.test(e.host)).map((e) => e.f.TargetUserName)), pool = people.filter((p) => files.has(p.user)), plants = [];
  for (let k = 0; k < KINDS.length; k++) for (let j = 0; j < EACH; j++) {
    const p = pool.splice(Math.floor(rnd() * pool.length), 1)[0]; let d; do d = 8 + Math.floor(rnd() * (DAYS - 8)); while (!p.ip[d]);
    let q; do q = pick(people); while (q === p || !q.ip[d]);
    const noon = p.from[d] + (1.5 + 5 * rnd()) * HOUR, night = START + d * DAY + (1 + 2 * rnd()) * HOUR, ip = k < 3 ? q.ip[d] : p.ip[d], ws = k < 3 ? q.home : p.home, t = k === 2 || k === 3 ? night : noon;
    if (k < 3) tgt(p, ip, t - 1); if (k === 4) for (let i = 0; i < 200; i++) logon(p, ip, t + i * 12); else logon(p, ip, t, k === 1 ? { LogonType: '10' } : {});
    plants.push({ k, key: ws + '|' + p.user + '|FILE01', or: ip + '|' + p.user + '|FILE01' });
  }
  out.sort((a, b) => a.t - b.t); const f = new Blob([toCSV(out)]); f.name = 'x.csv';
  const { log: L } = await Readers.open([f]), J = Rules.judge(L, {}), at = new Map(), convs = [];
  for (let c = 0; c < J.score.length; c++) { const src = L.places[L.convSrc[c]], user = L.accounts[L.convUser[c]], svc = L.places[L.convSvc[c]]; at.set(src + '|' + user.split('\\').pop() + '|' + svc, c); convs.push({ i: c, src, user, svc, key: String(c), first: L.t[L.rows[L.start[c]]] }); }
  const mine = new Set(plants.flatMap((x) => [x.key, x.or]).map((x) => x.split('|').slice(0, 2).join('|')));
  for (const x of plants) { const c = at.get(x.key) === undefined || (x.k === 2 && at.get(x.or) !== undefined) ? at.get(x.or) : at.get(x.key); best[x.k].push(c === undefined ? -1 : J.score[c]); if (c !== undefined) for (const g of J.tags[c]) tagged[x.k][g.id] = (tagged[x.k][g.id] || 0) + 1; }
  const rest = convs.filter((c) => !mine.has(c.src + '|' + c.user.split('\\').pop())), leads = Story.leads(rest, J).filter((x) => x.score >= Rules.MEDIUM);
  total.paths += rest.length; total.leads += leads.length; total.some += rest.filter((c) => J.score[c.i] >= 10 && J.score[c.i] < 40).length;
  for (const x of leads) { const w = J.tags[x.top.i].map((g) => g.id).join(' + '); why[w] = (why[w] || 0) + 1; }
}
console.log('| A stolen account, to a server its owner always uses | 40 or more | 10 to 39 | Tags |\n|---|---|---|---|');
KINDS.forEach((name, k) => console.log('| ' + name + ' | ' + best[k].filter((x) => x >= 40).length + ' of ' + best[k].length + ' | ' + best[k].filter((x) => x >= 10 && x < 40).length + ' | ' + Object.entries(tagged[k]).sort((a, b) => b[1] - a[1]).map(([a, b]) => a + ' ' + b).join(', ') + ' |' + (best[k].includes(-1) ? ' not found: ' + best[k].filter((x) => x < 0).length : '')));
console.log('\nOrdinary, over ' + seeds + ' companies of 200 people for ' + DAYS + ' days: ' + total.leads + ' leads of 40 or more, ' + total.some + ' paths at 10 to 39, of ' + total.paths + '\n' + Object.entries(why).sort((a, b) => b[1] - a[1]).map(([a, b]) => b + ' ' + a).join('\n'));
