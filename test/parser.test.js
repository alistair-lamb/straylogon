// EVTX reading: the public samples, a file written here and read back, and files that are damaged.
const test = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { load, data } = require('./help.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'evtx-'));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test('the Buffer stand-in does what Node\'s Buffer does', async () => {
  await load();
  const B = globalThis.StraylogonBytes, raw = Uint8Array.from({ length: 64 }, (_, i) => (i * 37 + 200) & 255), a = B.wrap(raw.buffer), b = Buffer.from(raw);
  for (const f of ['readUInt16LE', 'readUInt32LE', 'readInt32LE', 'readBigUInt64LE', 'readBigInt64LE', 'readFloatLE', 'readDoubleLE']) for (let o = 0; o < 40; o++) assert.deepStrictEqual(a[f](o), b[f](o), f + ' at ' + o);
  assert.strictEqual(a.subarray(3, 9).toString('hex'), b.subarray(3, 9).toString('hex'));
  assert.strictEqual(a.subarray(60, 90).length, 4, 'a view stops at the end');
  const s = Buffer.from('Zoë → 東京', 'utf16le'), long = Buffer.from('ü'.repeat(500), 'utf16le');
  for (const x of [s, long]) assert.strictEqual(B.wrap(Uint8Array.from(x).buffer).toString('utf16le'), x.toString('utf16le'));
  assert.ok(B.isBuffer(a.subarray(1, 2)) && B.alloc(4).length === 4);
});

test('public samples: record and event counts', async () => {
  const { openPaths } = await load();
  // checked against the Rust evtx crate, see tools/compare_evtx.mjs
  for (const [f, records, counts] of [['asrep-roast.evtx', 1, { 4768: 1 }], ['kerbrute.evtx', 42, { 4768: 20, 4771: 22 }], ['golden-ticket.evtx', 10, { 4769: 10 }], ['one-rc4-ticket.evtx', 10, { 4769: 10 }], ['no-such-users.evtx', 52, { 4768: 50, 4771: 2 }]]) {
    const { log, stats } = await openPaths([data(f)]);
    assert.strictEqual(stats.records, records, f);
    assert.strictEqual(stats.missing + stats.bad + stats.badChunks, 0, f);
    assert.deepStrictEqual({ ...log.counts }, counts, f);
  }
});
test('event IDs stored as text are read', async () => {
  const { openPaths } = await load();
  const { log } = await openPaths([data('string-ids.evtx.gz')]);
  assert.strictEqual(log.counts[4624], 44);
});
test('an RC4 ticket is RC4, and a failed request has no encryption at all', async () => {
  const { openPaths, Rules } = await load();
  const { log: L } = await openPaths([data('one-rc4-ticket.evtx')]);
  assert.ok(Array.from(L.enc).includes(23));
  for (let i = 0; i < L.n; i++) if (L.status[i]) assert.strictEqual(L.enc[i], 255);
  assert.ok(Rules.isRC4(23) && !Rules.isRC4(255));
});

test('a file written here reads back the same', async () => {
  const { openPaths } = await load(), { EvtxWriter } = await import('../tools/make_evtx.mjs'), { domain } = await import('../tools/synth.mjs');
  const { events } = domain({ seed: 3, users: 60, days: 3 }), f = path.join(tmp, 'a.evtx'), w = new EvtxWriter(f);
  events.forEach((e) => w.add(e)); w.close();
  const { log: L, stats } = await openPaths([f]);
  assert.strictEqual(stats.records, events.length);
  assert.strictEqual(stats.missing, 0);
  assert.strictEqual(L.n + Object.entries(L.counts).filter(([k]) => k === '4672').reduce((a, [, v]) => a + v, 0), events.length);
  assert.ok(Math.abs(L.t0 - events[0].t) < 0.01);
});

test('damaged files give what is left, and say what is missing', async () => {
  const { openPaths } = await load(), whole = fs.readFileSync(path.join(tmp, 'a.evtx')), all = (await openPaths([path.join(tmp, 'a.evtx')])).stats.records;
  const as = async (name, b) => { const p = path.join(tmp, name); fs.writeFileSync(p, b); return (await openPaths([p])); };
  let r = await as('cut.evtx', whole.subarray(0, 4096 + 65536 * 3 + 20000));
  assert.ok(r.stats.records > 0 && r.stats.records < all); assert.strictEqual(r.stats.badChunks, 1, 'the half chunk at the end is counted');
  const zero = Buffer.from(whole); zero.fill(0, 4096 + 65536, 4096 + 65536 * 2);
  r = await as('zero.evtx', zero); assert.ok(r.stats.records > 0 && r.stats.records < all); assert.strictEqual(r.stats.badChunks, 0, 'an empty chunk is normal');
  const magic = Buffer.from(whole); magic.write('XXXX', 4096 + 65536);
  r = await as('magic.evtx', magic); assert.strictEqual(r.stats.badChunks, 1);
  const hurt = Buffer.from(whole); for (let i = 0; i < 400; i++) hurt[4096 + 65536 + 2000 + i * 31] ^= 0x5a;
  r = await as('hurt.evtx', hurt); assert.ok(r.stats.records > all * 0.5); assert.ok(r.stats.missing + r.stats.bad > 0, 'missing records are counted');
  // noise all over: anything may be lost, nothing may hang or throw past the reader
  for (let s = 1; s <= 12; s++) { const x = Buffer.from(whole.subarray(0, 4096 + 65536 * 4)); let v = s; for (let i = 0; i < 600; i++) { v = (Math.imul(v, 1103515245) + 12345) >>> 0; x[4096 + (v >>> 3) % (x.length - 4096)] = v >>> 24; } r = await as('noise.evtx', x); assert.ok(r.log.n >= 0); }
  r = await as('head.evtx', whole.subarray(0, 100)); assert.strictEqual(r.stats.errors.length, 1);
});
