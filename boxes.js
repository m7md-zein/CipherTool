const BOX = "Modern - Block Cipher Components";

// ---------- helpers ----------
function parseBits(text) {
  const b = text.replace(/\s+/g, "");
  if (!b || /[^01?]/.test(b)) throw new Error("Input must be binary bits (0 and 1), e.g. 10110010");
  return b;
}

function parseList(s, name) {
  const parts = s.split(",").map((x) => x.trim());
  if (!parts.length || parts.some((x) => !/^\d+$/.test(x))) {
    throw new Error(`${name} must be a comma-separated list of numbers.`);
  }
  return parts.map(Number);
}

// ---------- 1. Straight P-Box ----------
register({
  group: BOX, id: "straightp", label: "Straight P-Box",
  hint: "Permutation of 1..n, e.g. 3,1,4,2,8,6,5,7 (input = n bits)",
  run: (text, key, dec) => {
    const bits = parseBits(text);
    const p = parseList(key, "Key");
    const n = p.length;
    if ([...p].sort((a, b) => a - b).some((v, i) => v !== i + 1)) {
      throw new Error(`Key must be a permutation of 1..${n} (each number once).`);
    }
    if (bits.length !== n) throw new Error(`Input must be exactly ${n} bits.`);
    const out = new Array(n);
    p.forEach((src, i) => { if (!dec) out[i] = bits[src - 1]; else out[src - 1] = bits[i]; });
    return out.join("");
  },
});

// ---------- 2. Expansion P-Box ----------
register({
  group: BOX, id: "expansionp", label: "Expansion P-Box",
  hint: "n;positions with repeats, e.g. 8;1,2,2,3,4,4,5,6,6,7,8,8 (8 bits -> 12 bits)",
  run: (text, key, dec) => {
    const bits = parseBits(text);
    const [nStr, listStr] = key.split(";");
    if (!listStr || !/^\d+$/.test(nStr.trim())) throw new Error("Key format: n;positions  e.g. 8;1,2,2,3,4,4,5,6,6,7,8,8");
    const n = Number(nStr), p = parseList(listStr, "Positions");
    if (p.some((v) => v < 1 || v > n)) throw new Error(`Positions must be between 1 and ${n}.`);
    if (p.length <= n) throw new Error("Expansion needs more output positions than input bits.");
    for (let v = 1; v <= n; v++) if (!p.includes(v)) throw new Error(`Every input bit must be used (missing ${v}).`);
    if (!dec) {
      if (bits.length !== n) throw new Error(`Input must be exactly ${n} bits.`);
      return p.map((src) => bits[src - 1]).join("");
    }
    if (bits.length !== p.length) throw new Error(`Cipher text must be exactly ${p.length} bits.`);
    const out = new Array(n);
    p.forEach((src, i) => { if (out[src - 1] === undefined) out[src - 1] = bits[i]; });
    return out.join("");
  },
});

// ---------- 3. Compression P-Box ----------
register({
  group: BOX, id: "compressionp", label: "Compression P-Box",
  hint: "n;positions kept, e.g. 8;2,4,5,7,8,1 (8 bits -> 6 bits). Decrypt shows ? for dropped bits",
  run: (text, key, dec) => {
    const bits = parseBits(text);
    const [nStr, listStr] = key.split(";");
    if (!listStr || !/^\d+$/.test(nStr.trim())) throw new Error("Key format: n;positions  e.g. 8;2,4,5,7,8,1");
    const n = Number(nStr), p = parseList(listStr, "Positions");
    if (p.some((v) => v < 1 || v > n) || new Set(p).size !== p.length) {
      throw new Error(`Positions must be distinct numbers between 1 and ${n}.`);
    }
    if (p.length >= n) throw new Error("Compression needs fewer output bits than input bits.");
    if (!dec) {
      if (bits.length !== n) throw new Error(`Input must be exactly ${n} bits.`);
      return p.map((src) => bits[src - 1]).join("");
    }
    if (bits.length !== p.length) throw new Error(`Cipher text must be exactly ${p.length} bits.`);
    const out = new Array(n).fill("?");
    p.forEach((src, i) => (out[src - 1] = bits[i]));
    return out.join("");
  },
});

// ---------- 4. Reversible S-Box ----------
register({
  group: BOX, id: "revs", label: "Reversible S-Box",
  hint: "Table of 2^n values, a permutation of 0..2^n-1, e.g. 12,5,6,11,9,0,10,13,3,14,15,8,4,7,1,2 (4-bit)",
  run: (text, key, dec) => {
    const bits = parseBits(text);
    const t = parseList(key, "Table");
    const n = Math.log2(t.length);
    if (!Number.isInteger(n) || n < 1) throw new Error("Table length must be a power of 2 (2, 4, 8, 16, ...).");
    if ([...t].sort((a, b) => a - b).some((v, i) => v !== i)) {
      throw new Error(`Table must be a permutation of 0..${t.length - 1} (that is what makes it reversible).`);
    }
    if (bits.length % n) throw new Error(`Input length must be a multiple of ${n} bits.`);
    const inv = t.map((_, i) => t.indexOf(i));
    const map = dec ? inv : t;
    let out = "";
    for (let i = 0; i < bits.length; i += n) {
      out += map[parseInt(bits.slice(i, i + n), 2)].toString(2).padStart(n, "0");
    }
    return out;
  },
});

// ---------- 5. Non-Reversible S-Box ----------
register({
  group: BOX, id: "nonrevs", label: "Non-Reversible S-Box",
  hint: "m;table  e.g. 2;1,3,0,2,2,0,3,1  (3 bits -> 2 bits). Decrypt lists all possible inputs",
  run: (text, key, dec) => {
    const bits = parseBits(text);
    const [mStr, listStr] = key.split(";");
    if (!listStr || !/^\d+$/.test(mStr.trim())) throw new Error("Key format: m;table  e.g. 2;1,3,0,2,2,0,3,1");
    const m = Number(mStr), t = parseList(listStr, "Table");
    const n = Math.log2(t.length);
    if (!Number.isInteger(n) || n < 1) throw new Error("Table length must be a power of 2.");
    if (t.some((v) => v >= 2 ** m)) throw new Error(`Table values must fit in ${m} bits (0..${2 ** m - 1}).`);
    if (m >= n) throw new Error("Non-reversible S-Box must have fewer output bits than input bits.");
    const w = dec ? m : n;
    if (bits.length % w) throw new Error(`Input length must be a multiple of ${w} bits.`);
    const parts = [];
    for (let i = 0; i < bits.length; i += w) {
      const chunk = parseInt(bits.slice(i, i + w), 2);
      if (!dec) parts.push(t[chunk].toString(2).padStart(m, "0"));
      else {
        const cands = t.map((v, x) => (v === chunk ? x.toString(2).padStart(n, "0") : null)).filter(Boolean);
        parts.push(cands.length ? `{${cands.join("|")}}` : "{none}");
      }
    }
    return dec ? parts.join(" ") : parts.join("");
  },
});