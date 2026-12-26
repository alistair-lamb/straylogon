// How the rules do on made-up domains: what they caught of the hidden intrusion, and what they said about ordinary days.
//   node tools/score_demo.mjs [seeds]   The ordinary days are invented too, so this is a check on the rules' tuning, not
// a false alarm rate for a real network.
import { Readable } from 'node:stream';
import { domain, toCSV } from './synth.mjs';
import { Readers, Rules } from './node.mjs';
const seeds = +process.argv[2] || 5;
for (let seed = 7; seed < 7 + seeds; seed++) for (const attack of [true, false]) {
  const { events, planted } = domain({ seed, attack });
  const f = new Blob([toCSV(events)]); f.name = 'x.csv';
  const { log: L } = await Readers.open([f]), J = Rules.judge(L, {});
  const bad = (c) => attack && ['10.20.41.77', 'WS-147'].includes(L.places[L.convSrc[c]]) && !(L.places[L.convSrc[c]] === 'WS-147' && !/^(svc_report|adm-ocampo)$/.test(L.accounts[L.convUser[c]]));
  const count = {}, tagsOf = {}; let caught = new Set();
  for (let c = 0; c < J.score.length; c++) { const lv = Rules.level(J.score[c]); if (lv === 'none') continue; if (bad(c)) { J.tags[c].forEach((g) => caught.add(g.id)); continue; } if (J.score[c] < 10) continue; count[lv] = (count[lv] || 0) + 1; for (const g of J.tags[c]) tagsOf[g.id] = (tagsOf[g.id] || 0) + 1; }
  const top = Array.from(J.score.keys()).filter((c) => !bad(c)).sort((a, b) => J.score[b] - J.score[a]).slice(0, 3).map((c) => J.score[c] + ' ' + L.places[L.convSrc[c]] + '→' + L.accounts[L.convUser[c]] + '→' + L.places[L.convSvc[c]] + ' ' + J.tags[c].map((g) => g.id).join(','));
  console.log('seed ' + seed + (attack ? ' with the intrusion' : ' ordinary days only') + ': ' + J.score.length + ' conversations' + (attack ? '\n  caught: ' + Array.from(caught).join(' ') + '\n  missed: ' + (planted.map((p) => p.what).filter((x) => !caught.has(x)).join(' ') || 'nothing') : '') + '\n  ordinary ones scoring 10 or more: ' + JSON.stringify(count) + ' ' + JSON.stringify(tagsOf) + '\n  highest ordinary: ' + top.join(' | '));
}
