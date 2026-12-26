// Writes the demo log: node tools/make_demo.mjs [demo/demo.csv.gz]. Synthetic; see synth.mjs.
import { writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { domain, toCSV } from './synth.mjs';
const out = process.argv[2] || new URL('../demo/demo.csv.gz', import.meta.url);
const { events, planted } = domain({ seed: 7 });
const csv = toCSV(events), gz = gzipSync(csv, { level: 9 });
gz[9] = 255;                                                 // the same bytes on every system
writeFileSync(out, gz);
console.log(events.length + ' events, ' + (csv.length / 1e6).toFixed(1) + ' MB as CSV, ' + (gz.length / 1e6).toFixed(2) + ' MB packed');
for (const p of planted) console.log(JSON.stringify(p));
