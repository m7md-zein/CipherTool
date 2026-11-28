// ---------- 1. Sensitive-data detectors (regex + Luhn) ----------
function luhn(num) {
  let sum = 0, alt = false;
  for (let i = num.length - 1; i >= 0; i--) {
    let d = +num[i];
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function mask(s) {
  const t = s.trim();
  if (t.length <= 4) return "****";
  return t.slice(0, 2) + "*".repeat(Math.min(t.length - 4, 8)) + t.slice(-2);
}

// level: 0 Public, 1 Personal, 2 Confidential, 3 Secret
function detectSensitive(text) {
  const found = [];
  const add = (type, level, value) => found.push({ type, level, sample: mask(value) });
  let m;

  // credit cards (Luhn) and national IDs
  for (m of text.matchAll(/(?:\d[ -]?){12,18}\d/g)) {
    const digits = m[0].replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) add("Credit card number", 3, digits);
    else if (/^[23]\d{13}$/.test(digits)) add("National ID number (14 digits)", 3, digits);
  }

  const rules = [
    [/(?:password|passwd|pwd|passcode|كلمة\s*(?:ال)?سر|كلمه\s*(?:ال)?سر|الباسورد|باسورد)\s*(?:is|was|:|=|هي|هو)\s*([^\s,;]+)/gi, "Password", 3, 1],
    [/\b(?:pin|cvv|cvc)\s*(?:code|number)?\s*(?:is|:|=)?\s*(\d{3,6})\b/gi, "PIN / security code", 3, 1],
    [/\bsk-[A-Za-z0-9_-]{10,}/g, "API secret key", 3, 0],
    [/\bAKIA[0-9A-Z]{16}\b/g, "AWS access key", 3, 0],
    [/\bghp_[A-Za-z0-9]{30,}/g, "GitHub token", 3, 0],
    [/\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,}/g, "JWT token", 3, 0],
    [/\b(?:api[_-]?key|token|secret)\s*[:=]\s*(\S{8,})/gi, "API key / token", 3, 1],
    [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, "Private key", 3, 0],
    [/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g, "IBAN / bank account", 3, 0],
    [/\b[a-f0-9]{32,}\b/gi, "Long hex string (possible key or hash)", 2, 0],
    [/[\w.+-]+@[\w-]+\.[\w.]+/g, "Email address", 1, 0],
    [/(?:\+?20|\b0)1[0125]\d{8}\b/g, "Phone number", 1, 0],
  ];
  for (const [re, type, level, grp] of rules) {
    for (m of text.matchAll(re)) add(type, level, m[grp] || m[0]);
  }
  return found;
}

// ---------- 2. Key strength ----------
const COMMON_PASSWORDS = ["123456","password","12345678","qwerty","123456789","12345","1234","111111","1234567","dragon","123123","baseball","abc123","football","monkey","letmein","shadow","master","666666","qwertyuiop","123321","mustang","1234567890","654321","superman","1qaz2wsx","admin","admin123","welcome","login","pass123","iloveyou","secret","password1","000000"];

function keyStrength(key) {
  let pool = 0;
  if (/[a-z]/.test(key)) pool += 26;
  if (/[A-Z]/.test(key)) pool += 26;
  if (/\d/.test(key)) pool += 10;
  if (/[^A-Za-z0-9]/.test(key)) pool += 32;
  let bits = key.length * Math.log2(pool || 1);
  const issues = [];
  const lower = key.toLowerCase();

  if (COMMON_PASSWORDS.includes(lower)) {
    bits = Math.min(bits, 10);
    issues.push("It is one of the most common passwords");
  } else if (COMMON_PASSWORDS.some((w) => w.length >= 5 && lower.includes(w))) {
    bits = Math.min(bits, 28);
    issues.push("It contains a common password");
  }
  if (key.length > 1 && /^(.)\1+$/.test(key)) {
    bits = Math.min(bits, 8);
    issues.push("It repeats a single character");
  }
  const codes = [...lower].map((c) => c.charCodeAt(0));
  if (key.length >= 4 && codes.every((c, i) => i === 0 || Math.abs(c - codes[i - 1]) === 1)) {
    bits = Math.min(bits, 12);
    issues.push("It is a simple sequence");
  }
  if (key.length < 8) issues.push("It is shorter than 8 characters");
  else if (key.length < 12) issues.push("Use at least 12 characters");
  if (pool && pool <= 36) issues.push("Mix upper/lower case, digits and symbols");

  const levels = [[28, "Very weak"], [36, "Weak"], [60, "Fair"], [80, "Strong"], [Infinity, "Very strong"]];
  const label = levels.find(([max]) => bits < max)[1];
  return { bits: Math.round(bits), label, score: levels.findIndex(([max]) => bits < max), issues };
}

// ---------- 3. Cipher classification ----------
function securityClass(id) {
  const c = CIPHERS[id];
  if (!c) return "unknown";
  if (id === "aes" || id === "rsa") return "strong";
  if (c.group.includes("Hashing")) return "hash";
  if (c.group.includes("Components")) return "component";
  if (c.group.includes("Classical")) return "classical";
  return "educational";
}
const PASSWORD_KEY_CIPHERS = ["aes", "block", "feistel", "nonfeistel"];

// ---------- 4. Full analysis ----------
function analyze(text, key, cipherId) {
  const model = MODEL.predict(text);
  const findings = detectSensitive(text);
  const ruleLevel = findings.reduce((m, f) => Math.max(m, f.level), 0);
  const level = Math.max(model.index, ruleLevel);
  const cls = securityClass(cipherId);
  const messages = [];
  const say = (type, msg) => messages.push({ type, text: msg });

  if (model.known < 2 && !findings.length) {
    say("info", "Not enough recognizable words to judge the sensitivity reliably.");
  }

  // cipher suitability
  if (cls === "strong") {
    say("ok", `${CIPHERS[cipherId].label} is suitable for ${LEVELS[level]} data.`);
  } else if (cls === "classical" || cls === "educational") {
    if (level >= 2) say("warn", `${CIPHERS[cipherId].label} is easy to break and not suitable for ${LEVELS[level]} data.`);
    else if (level === 1) say("info", "For personal data, AES-256-GCM is a safer choice.");
    else say("info", "Public data: encryption is optional. Any cipher is fine for learning.");
    if (cipherId === "stream") say("warn", "The LFSR seed has only 65,535 possible values and can be brute-forced instantly.");
  } else if (cls === "hash" && level >= 1) {
    say("info", "SHA-256 is one-way and cannot be decrypted. Use it to verify integrity, not to hide data you need back.");
  } else if (cls === "component") {
    say("info", "P-Boxes and S-Boxes are building blocks of block ciphers, not a secure cipher by themselves.");
  }

  if (findings.some((f) => f.type === "Password") && cls !== "hash") {
    say("info", "Tip: passwords should be stored as salted hashes, not encrypted.");
  }

  // key check
  let keyInfo = null;
  if (key && PASSWORD_KEY_CIPHERS.includes(cipherId)) {
    keyInfo = keyStrength(key);
    if (keyInfo.score <= 1) say("warn", `Weak key (${keyInfo.label}, about ${keyInfo.bits} bits). ${keyInfo.issues[0] || ""}`.trim());
    else if (keyInfo.score === 2 && level >= 2) say("warn", `The key is only "${keyInfo.label}". Use a longer passphrase for ${LEVELS[level]} data.`);
  }

  const suggestedId = level >= 1 && cls !== "strong" && cls !== "hash" && cls !== "component" ? "aes" : null;
  return {
    model, findings, level, label: LEVELS[level],
    raisedByRules: ruleLevel > model.index,
    keyInfo, messages, suggestedId, cls,
  };
}