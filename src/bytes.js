/* straylogon bytes — the few parts of Node's Buffer that the vendored EVTX parser uses, for the browser.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const f = new DataView(new ArrayBuffer(8));
  const utf8 = new TextDecoder('utf-8'), utf16 = new TextDecoder('utf-16le', { ignoreBOM: true });
  const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

  class Bytes extends Uint8Array {
    static alloc(n) { return new Bytes(n); }
    static isBuffer(v) { return v instanceof Bytes; }
    static wrap(ab, at, n) { return new Bytes(ab, at || 0, n === undefined ? ab.byteLength - (at || 0) : n); }
    // the built-in one looks up which class to make each time, and the parser takes several views per record
    subarray(a, z) { const n = this.length, s = Math.min(a || 0, n), e = z === undefined ? n : Math.min(z, n); return new Bytes(this.buffer, this.byteOffset + s, Math.max(0, e - s)); }
    readUInt16LE(o) { return this[o] | (this[o + 1] << 8); }
    readUInt32LE(o) { return (this[o] | (this[o + 1] << 8) | (this[o + 2] << 16) | (this[o + 3] << 24)) >>> 0; }
    readInt32LE(o) { return this[o] | (this[o + 1] << 8) | (this[o + 2] << 16) | (this[o + 3] << 24); }
    readBigUInt64LE(o) { return (BigInt(this.readUInt32LE(o + 4)) << 32n) | BigInt(this.readUInt32LE(o)); }
    readBigInt64LE(o) { return BigInt.asIntN(64, this.readBigUInt64LE(o)); }
    readFloatLE(o) { f.setUint32(0, this.readUInt32LE(o), true); return f.getFloat32(0, true); }
    readDoubleLE(o) { f.setUint32(0, this.readUInt32LE(o), true); f.setUint32(4, this.readUInt32LE(o + 4), true); return f.getFloat64(0, true); }
    toString(enc) {
      const n = this.length;
      if (enc === 'utf16le') {
        if (n > 256) return utf16.decode(this);
        let s = '';   // short strings are most of a log, and this is much quicker for them than a decoder
        for (let i = 0; i + 1 < n; i += 2) s += String.fromCharCode(this[i] | (this[i + 1] << 8));
        return s;
      }
      if (enc === 'hex') { let s = ''; for (let i = 0; i < n; i++) s += HEX[this[i]]; return s; }
      if (enc === 'ascii' || enc === 'binary') { const m = enc === 'ascii' ? 127 : 255; let s = ''; for (let i = 0; i < n; i++) s += String.fromCharCode(this[i] & m); return s; }
      return utf8.decode(this);
    }
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = Bytes;
  root.StraylogonBytes = Bytes;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
