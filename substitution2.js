const lettersOnly = (t) => t.toUpperCase().replace(/[^A-Z]/g, "");
const chr = (n) => String.fromCharCode(65 + n);

// ---------- Playfair ----------
function playfairGrid(key) {
  const k = lettersOnly(key).replace(/J/g, "I");
  if (!k) throw new Error("Playfair key must contain letters.");
  const grid = [];
  for (const c of k + "ABCDEFGHIKLMNOPQRSTUVWXYZ") if (!grid.includes(c)) grid.push(c);
  return grid;
}

register({
  group: SUB, id: "playfair", label: "Playfair Cipher",
  hint: "Keyword, e.g. MONARCHY (J is treated as I, output is uppercase)",
  run: (text, key, dec) => {
    const g = playfairGrid(key);
    const pos = (c) => [Math.floor(g.indexOf(c) / 5), g.indexOf(c) % 5];
    const t = lettersOnly(text).replace(/J/g, "I");
    const pairs = [];

    if (!dec) {
      for (let i = 0; i < t.length; ) {
        const a = t[i], b = t[i + 1];
        if (b === undefined) { pairs.push([a, "X"]); break; }
        if (a === b) { pairs.push([a, "X"]); i += 1; }
        else { pairs.push([a, b]); i += 2; }
      }
    } else {
      if (t.length % 2) throw new Error("Playfair cipher text must have an even number of letters.");
      for (let i = 0; i < t.length; i += 2) pairs.push([t[i], t[i + 1]]);
    }

    const s = dec ? -1 : 1;
    return pairs.map(([a, b]) => {
      const [r1, c1] = pos(a), [r2, c2] = pos(b);
      if (r1 === r2) return g[r1 * 5 + mod(c1 + s, 5)] + g[r2 * 5 + mod(c2 + s, 5)];
      if (c1 === c2) return g[mod(r1 + s, 5) * 5 + c1] + g[mod(r2 + s, 5) * 5 + c2];
      return g[r1 * 5 + c2] + g[r2 * 5 + c1];
    }).join("");
  },
});

// ---------- Hill (2x2) ----------
register({
  group: SUB, id: "hill", label: "Hill Cipher (2x2)",
  hint: "Matrix as a,b,c,d  e.g. 3,3,2,5  (output is uppercase)",
  run: (text, key, dec) => {
    const n = key.split(",").map((s) => parseIntKey(s, "Hill"));
    if (n.length !== 4) throw new Error("Hill key format: a,b,c,d (2x2 matrix).");
    const [a, b, c, d] = n.map((x) => mod(x, 26));
    const det = mod(a * d - b * c, 26);
    const inv = modInverse(det, 26);
    if (inv === null) throw new Error("Matrix is not invertible mod 26 (determinant must be coprime with 26).");

    const m = dec
      ? [mod(inv * d, 26), mod(-inv * b, 26), mod(-inv * c, 26), mod(inv * a, 26)]
      : [a, b, c, d];

    let t = lettersOnly(text);
    if (dec && t.length % 2) throw new Error("Hill cipher text must have an even number of letters.");
    if (t.length % 2) t += "X";

    let out = "";
    for (let i = 0; i < t.length; i += 2) {
      const p1 = t.charCodeAt(i) - 65, p2 = t.charCodeAt(i + 1) - 65;
      out += chr(mod(m[0] * p1 + m[1] * p2, 26)) + chr(mod(m[2] * p1 + m[3] * p2, 26));
    }
    return out;
  },
});

// ---------- Vigenere ----------
register({
  group: SUB, id: "vigenere", label: "Vigenère Cipher",
  hint: "Keyword, e.g. LEMON",
  run: (text, key, dec) => {
    const k = [...lettersOnly(key)].map((c) => c.charCodeAt(0) - 65);
    if (!k.length) throw new Error("Key must contain letters.");
    return mapLetters(text, (p, i) => (dec ? p - k[i % k.length] : p + k[i % k.length]));
  },
});

// ---------- Autokey ----------
register({
  group: SUB, id: "autokey", label: "Autokey Cipher",
  hint: "Keyword (then the plain text itself extends the key), e.g. QUEEN",
  run: (text, key, dec) => {
    const stream = [...lettersOnly(key)].map((c) => c.charCodeAt(0) - 65);
    if (!stream.length) throw new Error("Key must contain letters.");
    return mapLetters(text, (p, i) => {
      const s = stream[i];
      if (!dec) { stream.push(p); return p + s; }
      const plain = mod(p - s, 26);
      stream.push(plain);
      return plain;
    });
  },
});

// ---------- One-Time Pad ----------
register({
  group: SUB, id: "otp", label: "One-Time Pad (OTP)",
  hint: "Random letters key, at least as long as the text, e.g. XMCKL",
  run: (text, key, dec) => {
    const k = [...lettersOnly(key)].map((c) => c.charCodeAt(0) - 65);
    const count = (text.match(/[a-z]/gi) || []).length;
    if (k.length < count) throw new Error(`OTP key must have at least ${count} letters (one per text letter).`);
    return mapLetters(text, (p, i) => (dec ? p - k[i] : p + k[i]));
  },
});