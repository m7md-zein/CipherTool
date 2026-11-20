const TRN = "Classical - Transposition";

// ---------- helpers (work on any text, spaces included) ----------
function railFence(text, rails, dec) {
  if (rails < 2) throw new Error("Rails must be 2 or more.");
  const pattern = [];
  let rail = 0, dir = 1;
  for (let i = 0; i < text.length; i++) {
    pattern.push(rail);
    if (rail === 0) dir = 1;
    else if (rail === rails - 1) dir = -1;
    rail += dir;
  }
  const order = pattern.map((_, i) => i).sort((a, b) => pattern[a] - pattern[b] || a - b);
  if (!dec) return order.map((i) => text[i]).join("");
  const out = new Array(text.length);
  order.forEach((orig, pos) => (out[orig] = text[pos]));
  return out.join("");
}

// write row by row in `cols` columns, read column by column in `order`
function columnRead(text, cols, order, dec) {
  const len = text.length;
  if (!dec) {
    let out = "";
    for (const col of order) for (let i = col; i < len; i += cols) out += text[i];
    return out;
  }
  const out = new Array(len);
  let pos = 0;
  for (const col of order) {
    const colLen = Math.floor(len / cols) + (col < len % cols ? 1 : 0);
    for (let r = 0; r < colLen; r++) out[r * cols + col] = text[pos++];
  }
  return out.join("");
}

function wordOrder(word) {
  const k = word.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (k.length < 2) throw new Error("Key word must have at least 2 characters.");
  const order = [...k].map((_, i) => i).sort((a, b) => (k[a] < k[b] ? -1 : k[a] > k[b] ? 1 : a - b));
  return { cols: k.length, order };
}

function keyedColumnar(text, word, dec) {
  const { cols, order } = wordOrder(word);
  return columnRead(text, cols, order, dec);
}

// ---------- 1. Rail Fence ----------
register({
  group: TRN, id: "railfence", label: "Rail Fence Cipher",
  hint: "Number of rails, e.g. 3",
  run: (text, key, dec) => railFence(text, parseIntKey(key, "Rail Fence"), dec),
});

// ---------- 2. Row Transposition (keyless) ----------
register({
  group: TRN, id: "rowtrans", label: "Row Transposition",
  hint: "Number of columns, e.g. 4 (write in rows, read by columns)",
  run: (text, key, dec) => {
    const cols = parseIntKey(key, "Row Transposition");
    if (cols < 2) throw new Error("Columns must be 2 or more.");
    return columnRead(text, cols, [...Array(cols).keys()], dec);
  },
});

// ---------- 3. Block Transposition ----------
register({
  group: TRN, id: "blocktrans", label: "Block Transposition",
  hint: "Permutation of the block, e.g. 3,1,4,2 (pads with X if needed)",
  run: (text, key, dec) => {
    const perm = key.split(",").map((s) => parseIntKey(s, "Block") - 1);
    const n = perm.length;
    if (n < 2 || [...perm].sort((a, b) => a - b).some((v, i) => v !== i)) {
      throw new Error("Key must be a permutation of 1..n, e.g. 3,1,4,2");
    }
    let t = text;
    if (dec && t.length % n) throw new Error(`Cipher text length must be a multiple of ${n}.`);
    while (t.length % n) t += "X";
    let out = "";
    for (let i = 0; i < t.length; i += n) {
      const block = t.slice(i, i + n);
      const res = new Array(n);
      for (let j = 0; j < n; j++) {
        if (!dec) res[j] = block[perm[j]];
        else res[perm[j]] = block[j];
      }
      out += res.join("");
    }
    return out;
  },
});

// ---------- 4. Keyed Columnar ----------
register({
  group: TRN, id: "columnar", label: "Keyed Columnar Transposition",
  hint: "Keyword, e.g. ZEBRAS",
  run: (text, key, dec) => keyedColumnar(text, key, dec),
});

// ---------- 5. Combined (Rail Fence + Keyed Columnar) ----------
register({
  group: TRN, id: "combined", label: "Combined Transposition",
  hint: "rails,WORD  e.g. 3,ZEBRAS  (Rail Fence then Keyed Columnar)",
  run: (text, key, dec) => {
    const [r, w] = key.split(",").map((s) => s.trim());
    if (!r || !w) throw new Error("Key format: rails,WORD  e.g. 3,ZEBRAS");
    const rails = parseIntKey(r, "Combined");
    return dec
      ? railFence(keyedColumnar(text, w, true), rails, true)
      : keyedColumnar(railFence(text, rails, false), w, false);
  },
});

// ---------- 6. Double Transposition ----------
register({
  group: TRN, id: "double", label: "Double Transposition",
  hint: "Two keywords, e.g. ZEBRAS,CIPHER",
  run: (text, key, dec) => {
    const [k1, k2] = key.split(",").map((s) => s.trim());
    if (!k1 || !k2) throw new Error("Key format: WORD1,WORD2");
    return dec
      ? keyedColumnar(keyedColumnar(text, k2, true), k1, true)
      : keyedColumnar(keyedColumnar(text, k1, false), k2, false);
  },
});