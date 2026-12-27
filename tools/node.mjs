// Loads the page's own scripts under Node, the vendored EVTX parser and its Buffer stand-in included, so tests and tools
// run exactly what the page runs.
import { readFileSync, openSync, readSync, fstatSync, closeSync, createReadStream } from 'node:fs';
import { basename } from 'node:path';
import { createRequire } from 'node:module';
import vm from 'node:vm';
import { Readable } from 'node:stream';
import { winevtxScript } from './winevtx.mjs';
const require = createRequire(import.meta.url);
require('../src/bytes.js');
new vm.Script(winevtxScript(), { filename: 'winevtx' }).runInThisContext();
export const Fields = require('../src/fields.js'), Entra = require('../src/entra.js'), Collect = require('../src/collect.js'), Readers = require('../src/readers.js'), Session = require('../src/session.js');

// a file on disk with the parts of the browser's File the readers use, read a piece at a time
class Piece {
  constructor(path, at, end) { this.path = path; this.at = at; this.end = end; this.size = end - at; }
  slice(a, z) { return new Piece(this.path, Math.min(this.end, this.at + a), Math.min(this.end, this.at + (z === undefined ? this.size : z))); }
  async arrayBuffer() { const b = new Uint8Array(this.size), fd = openSync(this.path, 'r'); let n = 0; while (n < b.length) { const r = readSync(fd, b, n, b.length - n, this.at + n); if (!r) break; n += r; } closeSync(fd); return b.buffer; }
  stream() { return Readable.toWeb(createReadStream(this.path, { start: this.at, end: Math.max(this.at, this.end - 1) })); }
}
export function diskFile(path) { const fd = openSync(path, 'r'), size = fstatSync(fd).size; closeSync(fd); const p = new Piece(path, 0, size); p.name = basename(path); return p; }
export const openPaths = (paths, opt, prog) => Readers.open(paths.map(diskFile), opt || {}, prog);
export const Rules = require('../src/rules.js');
export const Query = require('../src/query.js'), FilterEdit = require('../src/filteredit.js'), ViewLink = require('../src/viewlink.js'), Pager = require('../src/pager.js'), Interest = require('../src/interest.js'), Story = require('../src/story.js'), Next = require('../src/next.js'), DomainMap = require('../src/map.js');
export const d3 = require('../vendor/d3/dist/d3.min.js');
