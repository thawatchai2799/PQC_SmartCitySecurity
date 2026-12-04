// zstdtime.mjs - in-process zstd 3 timing per block, without and with a raw-content dictionary.
// Usage: node zstdtime.mjs <frames file> <dictionary file>     prints JSON
// The frames file holds the blocks as [4-byte big-endian length][block] records (written by blockcomp.py).
// Node's zlib zstd (libzstd); every block is compressed and decompressed on its own, the best of 5 passes.
import * as zlib from 'zlib'; import { readFileSync } from 'fs';
const buf = readFileSync(process.argv[2]), dict = readFileSync(process.argv[3]);
const blocks = [];
for (let i = 0; i < buf.length;) { const n = buf.readUInt32BE(i); blocks.push(buf.subarray(i + 4, i + 4 + n)); i += 4 + n; }
const P = { params: { [zlib.constants.ZSTD_c_compressionLevel]: 3 } };
const out = { node: process.version, blocks: blocks.length, raw_bytes: blocks.reduce((a, b) => a + b.length, 0) };
for (const [label, opt] of [['zstd3', {}], ['zstd3_certs', { dictionary: dict }]]) {
  const comp = blocks.map(b => zlib.zstdCompressSync(b, { ...P, ...opt }));
  blocks.forEach((b, k) => { if (!zlib.zstdDecompressSync(comp[k], opt).equals(b)) throw new Error('round trip failed'); });
  let bc = Infinity, bd = Infinity;
  for (let r = 0; r < 5; r++) {
    let t = process.hrtime.bigint(); for (const b of blocks) zlib.zstdCompressSync(b, { ...P, ...opt }); bc = Math.min(bc, Number(process.hrtime.bigint() - t));
    t = process.hrtime.bigint(); for (const c of comp) zlib.zstdDecompressSync(c, opt); bd = Math.min(bd, Number(process.hrtime.bigint() - t));
  }
  out[label] = { bytes: comp.reduce((a, c) => a + c.length, 0), compress_us_per_block: +(bc / 1e3 / blocks.length).toFixed(1),
                 decompress_us_per_block: +(bd / 1e3 / blocks.length).toFixed(1),
                 decompress_mb_per_s: +(out.raw_bytes / (bd / 1e9) / 1e6).toFixed(0) };
}
console.log(JSON.stringify(out));
