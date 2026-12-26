// Turns the vendored winevtx (ES modules, untouched in vendor/) into one plain script for the page and its worker.
// Only import and export lines change, and Buffer and process come from src/bytes.js.
import { readFileSync } from 'node:fs';
const read = (f) => readFileSync(new URL('../vendor/winevtx/dist/' + f, import.meta.url), 'utf8');
export function winevtxScript() {
  const strip = (js) => js.replace(/^import [\s\S]*?;\s*$/gm, '').replace(/^export (?=(async )?function|class|const)/gm, '').replace(/^\/\/# sourceMappingURL.*$/gm, '');
  const body = ['parse-context.js', 'binxml.js', 'evtx.js'].map((f) => strip(read(f))).join('\n');
  if (/^\s*(import|export)\b/m.test(body)) throw new Error('vendor/winevtx has an import or export this script does not know');
  return '/* winevtx 0.1.3, MIT License: see vendor/winevtx/LICENSE */\n(function (root) {\n"use strict";\nconst Buffer = root.StraylogonBytes, process = { env: {} };\n' + body +
    '\nroot.StraylogonWinevtx = { parseEvtxFileAsync };\n})(typeof self !== "undefined" ? self : globalThis);\n';
}
