// ---------- Automated test plan ----------
// mode: enc (exact output) | dec (decrypt, exact output) | rt (round trip) | err (encrypt must fail)
//       errdec (decrypt must fail) | hasdec (decrypt output contains text) | wrongkey | tamper
const CASES = [];
const addCase = (category, name, id, key, input, mode, expected = "", key2 = "") =>
  CASES.push({ category, name, id, key, input, mode, expected, key2 });

const CAT_SUB = "Classical - Substitution", CAT_TRN = "Classical - Transposition";
const CAT_SYM = "Modern - Symmetric-Key", CAT_BOX = "Block Cipher Components", CAT_HASH = "Hashing";
const PLAIN = "WEAREDISCOVEREDFLEEATONCE";

// --- Substitution ---
addCase(CAT_SUB, "Caesar encrypt", "caesar", "", "Hello", "enc", "Khoor");
addCase(CAT_SUB, "Caesar decrypt", "caesar", "", "Khoor", "dec", "Hello");
addCase(CAT_SUB, "Additive encrypt (key 5)", "additive", "5", "Hello", "enc", "Mjqqt");
addCase(CAT_SUB, "Additive round trip (key -3)", "additive", "-3", "Test Message", "rt");
addCase(CAT_SUB, "Additive invalid key (text)", "additive", "abc", "Hello", "err", "integer");
addCase(CAT_SUB, "Multiplicative encrypt (key 7)", "multiplicative", "7", "Hello", "enc", "Xczzu");
addCase(CAT_SUB, "Multiplicative invalid key (13)", "multiplicative", "13", "Hello", "err", "coprime");
addCase(CAT_SUB, "Affine encrypt (5,8)", "affine", "5,8", "Hello", "enc", "Rclla");
addCase(CAT_SUB, "Affine invalid key format", "affine", "5", "Hello", "err", "format");
addCase(CAT_SUB, "Playfair encrypt", "playfair", "PLAYFAIR EXAMPLE", "HIDE THE GOLD IN THE TREE STUMP", "enc", "BMODZBXDNABEKUDMUIXMMOUVIF");
addCase(CAT_SUB, "Playfair odd-length cipher text", "playfair", "KEY", "ABC", "errdec", "even");
addCase(CAT_SUB, "Hill encrypt", "hill", "3,3,2,5", "HELP", "enc", "HIAT");
addCase(CAT_SUB, "Hill round trip", "hill", "3,3,2,5", "HELP", "rt");
addCase(CAT_SUB, "Hill non-invertible matrix", "hill", "2,4,6,8", "HELP", "err", "invertible");
addCase(CAT_SUB, "Vigenère encrypt", "vigenere", "LEMON", "ATTACKATDAWN", "enc", "LXFOPVEFRNHR");
addCase(CAT_SUB, "Vigenère key without letters", "vigenere", "123", "Hello", "err", "letters");
addCase(CAT_SUB, "Autokey encrypt", "autokey", "QUEEN", "ATTACKATDAWN", "enc", "QNXEPKTMDCGN");
addCase(CAT_SUB, "Autokey round trip", "autokey", "QUEEN", "ATTACKATDAWN", "rt");
addCase(CAT_SUB, "One-Time Pad encrypt", "otp", "XMCKL", "HELLO", "enc", "EQNVZ");
addCase(CAT_SUB, "One-Time Pad key too short", "otp", "AB", "HELLO", "err", "at least");

// --- Transposition ---
addCase(CAT_TRN, "Rail Fence encrypt (3 rails)", "railfence", "3", PLAIN, "enc", "WECRLTEERDSOEEFEAOCAIVDEN");
addCase(CAT_TRN, "Rail Fence round trip (4 rails)", "railfence", "4", "Hello World, 123", "rt");
addCase(CAT_TRN, "Rail Fence invalid rails (1)", "railfence", "1", PLAIN, "err", "2 or more");
addCase(CAT_TRN, "Row Transposition encrypt", "rowtrans", "4", "MEETMEATTHEPARK", "enc", "MMTAEEHREAEKTTP");
addCase(CAT_TRN, "Block Transposition encrypt", "blocktrans", "3,1,4,2", "ENEMYATTACKSTONIGHT", "enc", "EEMNTYTAKASCNTIOTGXH");
addCase(CAT_TRN, "Block Transposition round trip (X padding)", "blocktrans", "3,1,4,2", "ENEMYATTACKSTONIGHT", "rt", "ENEMYATTACKSTONIGHTX");
addCase(CAT_TRN, "Block Transposition invalid permutation", "blocktrans", "1,1,2", "ABC", "err", "permutation");
addCase(CAT_TRN, "Keyed Columnar encrypt", "columnar", "ZEBRAS", PLAIN, "enc", "EVLNACDTESEAROFODEECWIREE");
addCase(CAT_TRN, "Combined encrypt", "combined", "3,ZEBRAS", PLAIN, "enc", "LSADCRFIEEEARDEVTOOEWEECN");
addCase(CAT_TRN, "Double Transposition encrypt", "double", "ZEBRAS,CIPHER", PLAIN, "enc", "EDREEAEDRNSOIVTOCLEFWCAEE");
addCase(CAT_TRN, "Double Transposition missing 2nd key", "double", "ZEBRAS", PLAIN, "err", "format");

// --- Modern symmetric (educational) ---
addCase(CAT_SYM, "Stream cipher encrypt", "stream", "1234", "Hello World", "enc", "034536c4df79afa1b63718");
addCase(CAT_SYM, "Stream cipher invalid seed (0)", "stream", "0", "Hello", "err", "between");
addCase(CAT_SYM, "Block cipher round trip", "block", "secret", "Hello World", "rt");
addCase(CAT_SYM, "Feistel encrypt", "feistel", "secret", "Hello World", "enc", "9b07a23b3a8128668688660658ea0d93");
addCase(CAT_SYM, "Feistel round trip (Arabic text)", "feistel", "secret", "مرحبا 123", "rt");
addCase(CAT_SYM, "Feistel invalid hex cipher text", "feistel", "secret", "xyz", "errdec", "hex");
addCase(CAT_SYM, "Feistel wrong key", "feistel", "secret", "Hello World", "wrongkey", "", "wrong");
addCase(CAT_SYM, "Non-Feistel round trip", "nonfeistel", "secret", "Hello World", "rt");
addCase(CAT_SYM, "Non-Feistel wrong key", "nonfeistel", "secret", "Hello World", "wrongkey", "", "wrong");

// --- AES-256-GCM ---
addCase(CAT_SYM, "AES-256-GCM round trip", "aes", "pass123", "Hello World", "rt");
addCase(CAT_SYM, "AES-256-GCM wrong key", "aes", "pass123", "Hello World", "wrongkey", "", "wrong");
addCase(CAT_SYM, "AES-256-GCM modified cipher text", "aes", "pass123", "Hello World", "tamper");
addCase(CAT_SYM, "AES-256-GCM invalid Base64", "aes", "pass123", "!!!", "errdec", "Base64");

// --- P-Box / S-Box ---
addCase(CAT_BOX, "Straight P-Box encrypt", "straightp", "3,1,4,2,8,6,5,7", "10110010", "enc", "11100001");
addCase(CAT_BOX, "Straight P-Box wrong input length", "straightp", "3,1,4,2,8,6,5,7", "101", "err", "exactly");
addCase(CAT_BOX, "Straight P-Box invalid permutation", "straightp", "1,1,2", "101", "err", "permutation");
addCase(CAT_BOX, "Expansion P-Box encrypt (8 to 12 bits)", "expansionp", "8;1,2,2,3,4,4,5,6,6,7,8,8", "10110010", "enc", "100111000100");
addCase(CAT_BOX, "Compression P-Box encrypt (8 to 6 bits)", "compressionp", "8;2,4,5,7,8,1", "10110010", "enc", "010101");
addCase(CAT_BOX, "Compression P-Box decrypt (bits lost)", "compressionp", "8;2,4,5,7,8,1", "010101", "dec", "10?10?10");
addCase(CAT_BOX, "Reversible S-Box encrypt", "revs", "12,5,6,11,9,0,10,13,3,14,15,8,4,7,1,2", "00011010", "enc", "01011111");
addCase(CAT_BOX, "Reversible S-Box round trip", "revs", "12,5,6,11,9,0,10,13,3,14,15,8,4,7,1,2", "00011010", "rt");
addCase(CAT_BOX, "Reversible S-Box invalid table length", "revs", "1,2,3", "0001", "err", "power of 2");
addCase(CAT_BOX, "Non-Reversible S-Box encrypt", "nonrevs", "2;1,3,0,2,2,0,3,1", "101110", "enc", "0011");
addCase(CAT_BOX, "Non-Reversible S-Box decrypt (all candidates)", "nonrevs", "2;1,3,0,2,2,0,3,1", "0011", "dec", "{010|101} {001|110}");
addCase(CAT_BOX, "Non-Reversible S-Box wrong input length", "nonrevs", "2;1,3,0,2,2,0,3,1", "10", "err", "multiple");

// --- SHA-256 ---
const HASH_HELLO = "185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969";
addCase(CAT_HASH, 'SHA-256 hash of "Hello"', "sha256", "", "Hello", "enc", HASH_HELLO);
addCase(CAT_HASH, 'SHA-256 hash of "abc"', "sha256", "", "abc", "enc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
addCase(CAT_HASH, "SHA-256 verify unchanged message", "sha256", HASH_HELLO, "Hello", "hasdec", "Match");
addCase(CAT_HASH, "SHA-256 verify modified message", "sha256", HASH_HELLO, "Hello!", "hasdec", "Mismatch");
addCase(CAT_HASH, "SHA-256 verify with invalid hash", "sha256", "123", "Hello", "errdec", "64 hex");

// ---------- runner for the table-driven cases ----------
async function runCase(t) {
  const c = CIPHERS[t.id];
  const t0 = performance.now();
  let actual = "", expected = t.expected, pass = false;
  try {
    if (t.mode === "enc") {
      actual = await c.run(t.input, t.key, false);
      pass = actual === t.expected;
    } else if (t.mode === "dec") {
      actual = await c.run(t.input, t.key, true);
      pass = actual === t.expected;
    } else if (t.mode === "rt") {
      const enc = await c.run(t.input, t.key, false);
      actual = await c.run(enc, t.key, true);
      expected = t.expected || t.input;
      pass = actual === expected;
    } else if (t.mode === "hasdec") {
      actual = await c.run(t.input, t.key, true);
      expected = `contains "${t.expected}"`;
      pass = actual.includes(t.expected);
    } else if (t.mode === "err" || t.mode === "errdec") {
      expected = `Error containing "${t.expected}"`;
      try {
        await c.run(t.input, t.key, t.mode === "errdec");
        actual = "(no error)";
      } catch (e) {
        actual = `Error: ${e.message}`;
        pass = e.message.includes(t.expected);
      }
    } else if (t.mode === "wrongkey") {
      expected = "Error or different text";
      const enc = await c.run(t.input, t.key, false);
      try {
        const out = await c.run(enc, t.key2, true);
        actual = out;
        pass = out !== t.input;
      } catch (e) {
        actual = `Error: ${e.message}`;
        pass = true;
      }
    } else if (t.mode === "tamper") {
      expected = "Error (modification detected)";
      const enc = await c.run(t.input, t.key, false);
      const i = Math.floor(enc.length * 0.65);
      const bad = enc.slice(0, i) + (enc[i] === "A" ? "B" : "A") + enc.slice(i + 1);
      try {
        actual = await c.run(bad, t.key, true);
      } catch (e) {
        actual = `Error: ${e.message}`;
        pass = true;
      }
    }
  } catch (e) {
    actual = `Unexpected error: ${e.message}`;
  }
  return { category: t.category, name: t.name, expected, actual, ms: performance.now() - t0, pass };
}

// ---------- RSA tests ----------
async function rsaTests() {
  const out = [];
  const run = async (name, expected, fn) => {
    const t0 = performance.now();
    let actual = "", pass = false;
    try { [actual, pass] = await fn(); } catch (e) { actual = `Error: ${e.message}`; pass = false; }
    out.push({ category: "Modern - Asymmetric-Key", name, expected, actual, ms: performance.now() - t0, pass });
  };
  const rsa = CIPHERS.rsa;
  const keysOf = async () => {
    const r = await rsa.tool.run();
    const [pubPart, privPart] = r.display.split("\n\n");
    return { pub: pubPart.split("\n")[1], priv: privPart.split("\n")[1] };
  };
  let k1, k2;
  await run("RSA-2048 generate key pair", "Public and private key", async () => {
    k1 = await keysOf(); k2 = await keysOf();
    return [`public ${k1.pub.length} chars, private ${k1.priv.length} chars`, k1.pub.length > 300 && k1.priv.length > 1000];
  });
  await run("RSA-2048 round trip", "Hello RSA", async () => {
    const enc = await rsa.run("Hello RSA", k1.pub, false);
    const dec = await rsa.run(enc, k1.priv, true);
    return [dec, dec === "Hello RSA"];
  });
  await run("RSA-2048 decrypt with public key", 'Error containing "Invalid private key"', async () => {
    const enc = await rsa.run("Hello RSA", k1.pub, false);
    try { await rsa.run(enc, k1.pub, true); return ["(no error)", false]; }
    catch (e) { return [`Error: ${e.message}`, e.message.includes("Invalid private key")]; }
  });
  await run("RSA-2048 decrypt with another private key", 'Error containing "Decryption failed"', async () => {
    const enc = await rsa.run("Hello RSA", k1.pub, false);
    try { await rsa.run(enc, k2.priv, true); return ["(no error)", false]; }
    catch (e) { return [`Error: ${e.message}`, e.message.includes("Decryption failed")]; }
  });
  await run("RSA-2048 text longer than 190 bytes", 'Error containing "190 bytes"', async () => {
    try { await rsa.run("x".repeat(200), k1.pub, false); return ["(no error)", false]; }
    catch (e) { return [`Error: ${e.message}`, e.message.includes("190 bytes")]; }
  });
  return out;
}

// ---------- AI assistant tests ----------
async function aiTests() {
  const out = [];
  const check = (name, expected, fn) => {
    const t0 = performance.now();
    let actual = "", pass = false;
    try { [actual, pass] = fn(); } catch (e) { actual = `Error: ${e.message}`; }
    out.push({ category: "AI Encryption Assistant", name, expected, actual, ms: performance.now() - t0, pass });
  };
  const types = (t) => detectSensitive(t).map((f) => f.type);
  const level = (t) => MODEL.predict(t).label;

  check("Detects a valid credit card (Luhn)", "Credit card number", () => { const a = types("Card: 4111 1111 1111 1111"); return [a.join(", ") || "(none)", a.includes("Credit card number")]; });
  check("Rejects a number that fails Luhn", "No credit card", () => { const a = types("Number: 4111 1111 1111 1112"); return [a.join(", ") || "(none)", !a.includes("Credit card number")]; });
  check("Detects a password", "Password", () => { const a = types("my password is Hunter2x"); return [a.join(", ") || "(none)", a.includes("Password")]; });
  check("Detects an API secret key", "API secret key", () => { const a = types("key sk-live-9f8a7b6c5d4e3f2a1b0c"); return [a.join(", ") || "(none)", a.includes("API secret key")]; });
  check("Detects an email address", "Email address", () => { const a = types("write to ali@example.com"); return [a.join(", ") || "(none)", a.includes("Email address")]; });
  check("Detects an Egyptian phone number", "Phone number", () => { const a = types("call 01012345678"); return [a.join(", ") || "(none)", a.includes("Phone number")]; });
  check("Detects a 14-digit national ID", "National ID number (14 digits)", () => { const a = types("id 29801011234567"); return [a.join(", ") || "(none)", a.includes("National ID number (14 digits)")]; });
  check("Model: public text", "Public", () => { const a = level("The library is open on Friday"); return [a, a === "Public"]; });
  check("Model: personal text", "Personal", () => { const a = level("dinner with my family on friday"); return [a, a === "Personal"]; });
  check("Model: confidential text", "Confidential", () => { const a = level("Meeting minutes for the board"); return [a, a === "Confidential"]; });
  check("Model: secret text", "Secret", () => { const a = level("my password is abc123"); return [a, a === "Secret"]; });
  check("Rules raise the level (card in plain text)", "Secret", () => { const a = analyze("Hello 4111111111111111", "", "caesar").label; return [a, a === "Secret"]; });
  check("Warns when a weak cipher is used for secret data", "Suggests AES", () => {
    const r = analyze("My password is Hunter2x", "", "caesar");
    return [`suggested: ${r.suggestedId}, warnings: ${r.messages.filter((m) => m.type === "warn").length}`, r.suggestedId === "aes" && r.messages.some((m) => m.type === "warn")];
  });
  check('Key strength: "123456"', "Very weak", () => { const a = keyStrength("123456").label; return [a, a === "Very weak"]; });
  check('Key strength: "password123"', "Weak", () => { const a = keyStrength("password123").label; return [a, a === "Weak"]; });
  check('Key strength: "Xk9#mP2$vL7qRt!x"', "Very strong", () => { const a = keyStrength("Xk9#mP2$vL7qRt!x").label; return [a, a === "Very strong"]; });
  return out;
}

// ---------- performance benchmark ----------
const BENCH = [
  ["caesar", "", "Caesar"], ["vigenere", "LEMON", "Vigenère"], ["railfence", "3", "Rail Fence"],
  ["columnar", "ZEBRAS", "Keyed Columnar"], ["feistel", "secret", "Feistel"],
  ["nonfeistel", "secret", "Non-Feistel (SPN)"], ["aes", "pass123", "AES-256-GCM"], ["sha256", "", "SHA-256 (hash)"],
];
const BENCH_SIZES = [1000, 10000, 100000];

async function runBenchmark() {
  const rows = [];
  for (const [id, key, label] of BENCH) {
    const row = { label, times: [] };
    for (const size of BENCH_SIZES) {
      const text = "Hello World ".repeat(Math.ceil(size / 12)).slice(0, size);
      let t0 = performance.now();
      const enc = await CIPHERS[id].run(text, key, false);
      const encMs = performance.now() - t0;
      let decMs = null;
      if (id !== "sha256") {
        t0 = performance.now();
        await CIPHERS[id].run(enc, key, true);
        decMs = performance.now() - t0;
      }
      row.times.push({ encMs, decMs });
    }
    rows.push(row);
  }
  return rows;
}

async function runAllTests() {
  const results = [];
  for (const t of CASES) results.push(await runCase(t));
  results.push(...(await rsaTests()));
  results.push(...(await aiTests()));
  return results;
}