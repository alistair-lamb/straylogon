// What the rules said about each public sample, as a Markdown table: node tools/sample_results.mjs folder...
// A sample with nothing but context tags (5 points) or none is counted, not listed.
import { readdirSync, statSync } from 'node:fs';
import { join, basename } from 'node:path';
import { openPaths, Rules } from './node.mjs';
const files = [];
const walk = (p) => { if (statSync(p).isDirectory()) readdirSync(p).sort().forEach((f) => { if (f !== '.git') walk(join(p, f)); }); else if (/\.(evtx|log|xml|json)$/i.test(p)) files.push(p); };
process.argv.slice(2).forEach(walk);
let quiet = 0, none = 0; const quietAuth = [];
console.log('| Sample | Events | Highest | Tags |\n|---|---|---|---|');
for (const p of files) {
  let r; try { r = await openPaths([p]); } catch (e) { none++; continue; }
  const L = r.log; if (!L.n) { none++; continue; }
  const J = Rules.judge(L, {}), tags = new Set(); let top = 0;
  for (let c = 0; c < J.score.length; c++) { if (J.score[c] > top) top = J.score[c]; for (const g of J.tags[c]) if (!Rules.RULES[g.id].context) tags.add(g.id); }
  const krb = (L.counts[4768] || 0) + (L.counts[4769] || 0) + (L.counts[4771] || 0) + (L.counts[4776] || 0) + (L.counts[4625] || 0);
  if (!tags.size) { quiet++; if (krb) quietAuth.push(basename(p) + ' (' + L.n + ')'); continue; }
  console.log('| ' + basename(p).replace(/\|/g, '/') + ' | ' + L.n + ' | ' + top + ' | ' + Array.from(tags).join(', ') + ' |');
}
console.log('\n' + files.length + ' files. ' + none + ' hold no sign-in events. ' + quiet + ' hold some and got nothing but context tags.\nOf those, with Kerberos, NTLM or failed sign-ins: ' + quietAuth.join('; '));
