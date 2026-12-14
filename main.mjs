// Top-10 word frequency: one byte pass, FNV-1a hash computed while
// scanning, custom open-addressing table, exact byte compare on hits
// (hash collisions never merge two different words).
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const names = readdirSync(inDir);
let id = '';
for (let i = 0; i < names.length; i++) {
  if (names[i].endsWith('.in')) { id = names[i].slice(0, -3); break; }
}
const buf = readFileSync(inDir + '/' + id + '.in');
const n = buf.length;

// One pass over the bytes. Each word (a run of a-z) is hashed as it is
// scanned and counted in a custom open-addressing table keyed by that
// hash, its length, and an exact byte comparison against the stored
// occurrence, so two different words can never merge, whatever their
// hashes. No string is allocated per occurrence; only the ten answer
// words are ever decoded. The table starts small (cache-friendly for the
// usual few-thousand distinct words) and grows to the distinct count the
// scanned prefix projects when it fills.
let cap = 1024;
while (cap * 24 < n) cap <<= 1;
let mask = cap - 1;
let hashes = new Int32Array(cap);
let offs = new Int32Array(cap);
let lens = new Int32Array(cap);
let cnts = new Int32Array(cap);
let distinct = new Int32Array(cap);
let nDistinct = 0;
let view = null;

function grow(at) {
  const oldHashes = hashes, oldOffs = offs, oldLens = lens;
  const oldCnts = cnts, oldDistinct = distinct, oldCount = nDistinct;
  let target = cap * 2;
  const projected = (nDistinct * n / Math.max(at, 1)) / 0.7;
  while (target < projected) target <<= 1;
  cap = target;
  mask = cap - 1;
  hashes = new Int32Array(cap);
  offs = new Int32Array(cap);
  lens = new Int32Array(cap);
  cnts = new Int32Array(cap);
  distinct = new Int32Array(cap);
  nDistinct = 0;
  for (let d = 0; d < oldCount; d++) {
    const s = oldDistinct[d];
    let slot = Math.imul(oldHashes[s], 2246822507) & mask;
    while (lens[slot] !== 0) slot = (slot + 1) & mask;
    hashes[slot] = oldHashes[s];
    offs[slot] = oldOffs[s];
    lens[slot] = oldLens[s];
    cnts[slot] = oldCnts[s];
    distinct[nDistinct++] = slot;
  }
}

let i = 0;
while (i < n) {
  let c = buf[i];
  if (c < 97 || c > 122) { i++; continue; }
  const start = i;
  let hash = 0;
  while (i < n) {
    c = buf[i];
    if (c < 97 || c > 122) break;
    hash = Math.imul(hash ^ c, 16777619);
    i++;
  }
  const len = i - start;
  let slot = Math.imul(hash, 2246822507) & mask;
  for (;;) {
    const slotLen = lens[slot];
    if (slotLen === 0) {
      if (nDistinct * 10 >= cap * 7) {
        grow(i);
        slot = Math.imul(hash, 2246822507) & mask;
        continue;
      }
      lens[slot] = len;
      offs[slot] = start;
      cnts[slot] = 1;
      hashes[slot] = hash;
      distinct[nDistinct++] = slot;
      break;
    }
    if (slotLen === len && hashes[slot] === hash) {
      const off = offs[slot];
      let same = true;
      if (len >= 24) {
        // Long words (the 3,000-letter test) compare four bytes at a time.
        if (!view) view = new DataView(buf.buffer, buf.byteOffset, n);
        let k = 0;
        for (; k + 4 <= len; k += 4) {
          if (view.getInt32(off + k, true) !== view.getInt32(start + k, true)) { same = false; break; }
        }
        if (same) {
          for (; k < len; k++) if (buf[off + k] !== buf[start + k]) { same = false; break; }
        }
      } else {
        for (let k = 0; k < len; k++) {
          if (buf[off + k] !== buf[start + k]) { same = false; break; }
        }
      }
      if (same) { cnts[slot]++; break; }
    }
    slot = (slot + 1) & mask;
  }
}

// The best ten distinct words, count descending then word ascending in
// byte order. Insertion into a ten-slot list: a candidate tied with the
// tenth count enters only if its word sorts before the words it passes,
// so ties at the boundary are exact without sorting every distinct word.
const top = [];
for (let d = 0; d < nDistinct; d++) {
  const slot = distinct[d];
  const cnt = cnts[slot];
  if (top.length === 10 && cnt < cnts[top[9]]) continue;
  let pos = top.length;
  while (pos > 0) {
    const other = top[pos - 1];
    if (cnts[other] > cnt) break;
    if (cnts[other] === cnt) {
      const oa = offs[other], ob = offs[slot];
      const la = lens[other], lb = lens[slot];
      const m = la < lb ? la : lb;
      let otherLess = la < lb;
      for (let k = 0; k < m; k++) {
        const diff = buf[oa + k] - buf[ob + k];
        if (diff !== 0) { otherLess = diff < 0; break; }
      }
      if (otherLess) break;
    }
    pos--;
  }
  if (pos < 10) {
    top.splice(pos, 0, slot);
    if (top.length > 10) top.length = 10;
  }
}

let out = '';
for (let t = 0; t < top.length; t++) {
  const slot = top[t];
  out += buf.toString('latin1', offs[slot], offs[slot] + lens[slot]) + ' ' + cnts[slot] + '\n';
}
writeFileSync(outDir + '/' + id + '.out', out);
