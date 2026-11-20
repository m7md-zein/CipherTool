const SUB = "Classical - Substitution";

register({
  group: SUB, id: "caesar", label: "Caesar Cipher",
  hint: "No key needed (fixed shift = 3)", needsKey: false,
  run: (text, key, dec) => mapLetters(text, (p) => (dec ? p - 3 : p + 3)),
});

register({
  group: SUB, id: "additive", label: "Additive Cipher",
  hint: "Integer key, e.g. 5",
  run: (text, key, dec) => {
    const k = parseIntKey(key, "Additive");
    return mapLetters(text, (p) => (dec ? p - k : p + k));
  },
});

register({
  group: SUB, id: "multiplicative", label: "Multiplicative Cipher",
  hint: "Integer key coprime with 26 (1,3,5,7,9,11,15,17,19,21,23,25)",
  run: (text, key, dec) => {
    const k = mod(parseIntKey(key, "Multiplicative"), 26);
    if (gcd(k, 26) !== 1) throw new Error("Key must be coprime with 26.");
    const inv = modInverse(k, 26);
    return mapLetters(text, (p) => (dec ? p * inv : p * k));
  },
});

register({
  group: SUB, id: "affine", label: "Affine Cipher",
  hint: "Key as a,b  (a coprime with 26), e.g. 5,8",
  run: (text, key, dec) => {
    const parts = key.split(",");
    if (parts.length !== 2) throw new Error("Affine key format: a,b");
    const a = mod(parseIntKey(parts[0], "Affine a"), 26);
    const b = mod(parseIntKey(parts[1], "Affine b"), 26);
    if (gcd(a, 26) !== 1) throw new Error("a must be coprime with 26.");
    const inv = modInverse(a, 26);
    return mapLetters(text, (p) => (dec ? inv * (p - b) : a * p + b));
  },
});