const MOD = "Modern - Symmetric-Key";

// ---------- helpers ----------
const toBytes = (s) => Array.from(new TextEncoder().encode(s));
const toHex = (b) => b.map((x) => x.toString(16).padStart(2, "0")).join("");

function fromHex(h) {
  const clean = h.replace(/\s+/g, "").toLowerCase();
  if (!clean || clean.length % 2 || /[^0-9a-f]/.test(clean)) {
    throw new Error("Cipher text must be hex (0-9, a-f) with an even length.");
  }
  return clean.match(/../g).map((x) => parseInt(x, 16));
}

function bytesToText(b) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(b));
  } catch {
    throw new Error("Wrong key or invalid cipher text.");
  }
}

// key string -> n pseudo-random bytes (educational key schedule)
function keyBytes(key, n) {
  let h = 2166136261;
  for (const b of toBytes(key)) h = Math.imul(h ^ b, 16777619) >>> 0;
  h = h || 1;
  const out = [];
  while (out.length < n) {
    h ^= h << 13; h >>>= 0;
    h ^= h >>> 17;
    h ^= h << 5; h >>>= 0;
    out.push(h & 255);
  }
  return out;
}

const word = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
const unword = (w) => [w >>> 24, (w >>> 16) & 255, (w >>> 8) & 255, w & 255];
const rotl32 = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

// PKCS#7 padding for 8-byte blocks
function pad(b) {
  const p = 8 - (b.length % 8);
  return b.concat(Array(p).fill(p));
}
function unpad(b) {
  const p = b[b.length - 1];
  if (!p || p > 8 || p > b.length || !b.slice(-p).every((x) => x === p)) {
    throw new Error("Wrong key or invalid cipher text.");
  }
  return b.slice(0, -p);
}

// runs a block function over all 8-byte blocks (ECB)
function blockMode(text, dec, blockFn) {
  if (!dec) {
    const data = pad(toBytes(text));
    const out = [];
    for (let i = 0; i < data.length; i += 8) out.push(...blockFn(data.slice(i, i + 8), false));
    return toHex(out);
  }
  const data = fromHex(text);
  if (data.length % 8) throw new Error("Cipher text length must be a multiple of 8 bytes.");
  const out = [];
  for (let i = 0; i < data.length; i += 8) out.push(...blockFn(data.slice(i, i + 8), true));
  return bytesToText(unpad(out));
}

// ---------- 1. Stream Cipher (16-bit LFSR keystream) ----------
register({
  group: MOD, id: "stream", label: "Stream Cipher (LFSR)",
  hint: "Integer seed 1-65535, e.g. 1234. Output is hex (same operation both ways)",
  run: (text, key, dec) => {
    let reg = parseIntKey(key, "Stream");
    if (reg < 1 || reg > 65535) throw new Error("Seed must be between 1 and 65535.");
    const nextByte = () => {
      let b = 0;
      for (let i = 0; i < 8; i++) {
        // taps: x^16 + x^14 + x^13 + x^11 + 1
        const bit = ((reg >> 0) ^ (reg >> 2) ^ (reg >> 3) ^ (reg >> 5)) & 1;
        b = (b << 1) | (reg & 1);
        reg = (reg >> 1) | (bit << 15);
      }
      return b;
    };
    const data = dec ? fromHex(text) : toBytes(text);
    const out = data.map((x) => x ^ nextByte());
    return dec ? bytesToText(out) : toHex(out);
  },
});

// ---------- 2. Block Cipher (toy: XOR round key + rotate, 4 rounds) ----------
register({
  group: MOD, id: "block", label: "Block Cipher (64-bit blocks)",
  hint: "Any password. 8-byte blocks + padding, output is hex",
  run: (text, key, dec) => {
    const ROUNDS = 4, ROT = 11;
    const kb = keyBytes(key, ROUNDS * 8);
    const rk = (r) => [word(kb, r * 8), word(kb, r * 8 + 4)];
    const rotl64 = (a, b) => [((a << ROT) | (b >>> (32 - ROT))) >>> 0, ((b << ROT) | (a >>> (32 - ROT))) >>> 0];
    const rotr64 = (a, b) => [((a >>> ROT) | (b << (32 - ROT))) >>> 0, ((b >>> ROT) | (a << (32 - ROT))) >>> 0];

    return blockMode(text, dec, (blk, d) => {
      let a = word(blk, 0), b = word(blk, 4);
      if (!d) {
        for (let r = 0; r < ROUNDS; r++) {
          const [k1, k2] = rk(r);
          a = (a ^ k1) >>> 0; b = (b ^ k2) >>> 0;
          [a, b] = rotl64(a, b);
        }
      } else {
        for (let r = ROUNDS - 1; r >= 0; r--) {
          [a, b] = rotr64(a, b);
          const [k1, k2] = rk(r);
          a = (a ^ k1) >>> 0; b = (b ^ k2) >>> 0;
        }
      }
      return [...unword(a), ...unword(b)];
    });
  },
});

// ---------- 3. Feistel Cipher (8 rounds) ----------
register({
  group: MOD, id: "feistel", label: "Feistel Cipher",
  hint: "Any password. 8 rounds, output is hex",
  run: (text, key, dec) => {
    const ROUNDS = 8;
    const kb = keyBytes(key, ROUNDS * 4);
    const keys = Array.from({ length: ROUNDS }, (_, i) => word(kb, i * 4));
    const F = (r, k) => (rotl32(Math.imul((r ^ k) >>> 0, 0x9e3779b1), 13) ^ k) >>> 0;

    return blockMode(text, dec, (blk, d) => {
      let L = word(blk, 0), R = word(blk, 4);
      const ks = d ? [...keys].reverse() : keys;
      for (const k of ks) [L, R] = [R, (L ^ F(R, k)) >>> 0];
      [L, R] = [R, L]; // final swap (same structure encrypts and decrypts)
      return [...unword(L), ...unword(R)];
    });
  },
});

// ---------- 4. Non-Feistel Cipher (mini SPN: key XOR, S-box, P-box) ----------
const SBOX = [0xc, 5, 6, 0xb, 9, 0, 0xa, 0xd, 3, 0xe, 0xf, 8, 4, 7, 1, 2];
const INV_SBOX = SBOX.map((_, i) => SBOX.indexOf(i));
const PBOX = Array.from({ length: 64 }, (_, i) => (i === 63 ? 63 : (i * 16) % 63));
const INV_PBOX = PBOX.map((_, i) => PBOX.indexOf(i));

function subNibbles(b, box) {
  return b.map((x) => (box[x >> 4] << 4) | box[x & 15]);
}
function permuteBits(b, box) {
  const bits = b.flatMap((x) => Array.from({ length: 8 }, (_, i) => (x >> (7 - i)) & 1));
  const out = new Array(64);
  bits.forEach((v, i) => (out[box[i]] = v));
  return Array.from({ length: 8 }, (_, i) => out.slice(i * 8, i * 8 + 8).reduce((a, v) => (a << 1) | v, 0));
}
const xorBytes = (a, k) => a.map((x, i) => x ^ k[i]);

register({
  group: MOD, id: "nonfeistel", label: "Non-Feistel Cipher (SPN)",
  hint: "Any password. 4 rounds of key XOR + S-box + P-box, output is hex",
  run: (text, key, dec) => {
    const ROUNDS = 4;
    const kb = keyBytes(key, (ROUNDS + 1) * 8);
    const rk = (r) => kb.slice(r * 8, r * 8 + 8);

    return blockMode(text, dec, (blk, d) => {
      let s = blk;
      if (!d) {
        for (let r = 0; r < ROUNDS; r++) s = permuteBits(subNibbles(xorBytes(s, rk(r)), SBOX), PBOX);
        return xorBytes(s, rk(ROUNDS));
      }
      s = xorBytes(s, rk(ROUNDS));
      for (let r = ROUNDS - 1; r >= 0; r--) s = xorBytes(subNibbles(permuteBits(s, INV_PBOX), INV_SBOX), rk(r));
      return s;
    });
  },
});