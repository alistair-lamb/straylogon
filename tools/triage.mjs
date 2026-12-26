// What the rules say about some logs, as text: node tools/triage.mjs [--min N] [--each] file...
import { openPaths, Rules } from './node.mjs';
const args = process.argv.slice(2), each = args.includes('--each'), mi = args.indexOf('--min'), min = mi >= 0 ? +args[mi + 1] : 1;
const files = args.filter((a, i) => !a.startsWith('--') && (mi < 0 || i !== mi + 1));
export function lines(L, J, min) {
  const seen = new Set(), out = [];
  const shown = (c) => { for (let q = L.start[c]; q < L.start[c + 1]; q++) if (!(L.flags[L.rows[q]] & 32) && L.hide[L.rows[q]] !== 3) return true; return false; };
  const order = Array.from(J.score.keys()).filter((c) => J.score[c] >= min && shown(c)).sort((a, b) => J.score[b] - J.score[a]);
  for (const c of order) {
    const f = J.tags[c].find((g) => g.f >= 0);
    if (f) { const k = f.f + '|' + J.score[c] + '|' + J.tags[c].map((g) => g.id); if (seen.has(k)) continue; seen.add(k); }
    out.push(String(J.score[c]).padStart(3) + '  ' + L.places[L.convSrc[c]] + ' → ' + L.accounts[L.convUser[c]] + ' → ' + L.places[L.convSvc[c]] + '   ' + J.tags[c].map((g) => g.id + '+' + g.points).join(' ') + (f ? '   [' + J.findings[f.f].convs.length + ' in this finding]' : ''));
  }
  return out;
}
for (const set of each ? files.map((f) => [f]) : [files]) {
  const { log: L, stats } = await openPaths(set), J = Rules.judge(L, {});
  console.log('== ' + set.map((f) => f.split('/').pop()).join(', ') + '  ' + L.n + ' sign-in events' + (stats.errors.length ? '  ' + JSON.stringify(stats.errors) : ''));
  console.log(lines(L, J, min).slice(0, 25).join('\n'));
}
