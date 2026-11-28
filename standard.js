// ---------- helpers ----------
const te = new TextEncoder();
const td = new TextDecoder();

function b64(buf) {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(s) {
  try {
    return Uint8Array.from(atob(s.replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("Input is not valid Base64.");
  }
}
const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("");

// ---------- AES-256-GCM ----------
register({
  group: "Modern - Symmetric-Key", id: "aes", label: "AES-256-GCM (real)",
  hint: "Any password. Output is Base64 (salt + IV + cipher text + auth tag)",
  run: async (text, key, dec) => {
    const material = await crypto.subtle.importKey("raw", te.encode(key), "PBKDF2", false, ["deriveKey"]);
    const derive = (salt, usage) =>
      crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
        material, { name: "AES-GCM", length: 256 }, false, [usage]
      );

    if (!dec) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const k = await derive(salt, "encrypt");
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, te.encode(text)));
      const all = new Uint8Array(28 + ct.length);
      all.set(salt, 0); all.set(iv, 16); all.set(ct, 28);
      return b64(all);
    }

    const bytes = unb64(text);
    if (bytes.length < 29) throw new Error("Cipher text is too short to be valid.");
    try {
      const k = await derive(bytes.slice(0, 16), "decrypt");
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(16, 28) }, k, bytes.slice(28));
      return td.decode(pt);
    } catch {
      throw new Error("Decryption failed: wrong key, or the message was modified.");
    }
  },
});

// ---------- RSA-OAEP 2048 ----------
const RSA_ALGO = { name: "RSA-OAEP", hash: "SHA-256" };

register({
  group: "Modern - Asymmetric-Key", id: "rsa", label: "RSA-2048 (OAEP)",
  hint: "Click 'Generate RSA Keys'. Encrypt with the PUBLIC key, decrypt with the PRIVATE key",
  tool: {
    label: "Generate RSA Keys",
    run: async () => {
      const kp = await crypto.subtle.generateKey(
        { ...RSA_ALGO, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
        true, ["encrypt", "decrypt"]
      );
      const pub = b64(await crypto.subtle.exportKey("spki", kp.publicKey));
      const priv = b64(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
      return {
        display: `PUBLIC KEY (use to Encrypt):\n${pub}\n\nPRIVATE KEY (use to Decrypt, keep secret):\n${priv}`,
        key: pub,
      };
    },
  },
  run: async (text, key, dec) => {
    if (!dec) {
      const data = te.encode(text);
      if (data.length > 190) throw new Error("RSA-2048 can encrypt at most 190 bytes. Use AES for longer text.");
      let pub;
      try { pub = await crypto.subtle.importKey("spki", unb64(key), RSA_ALGO, false, ["encrypt"]); }
      catch { throw new Error("Invalid public key. Generate keys and paste the PUBLIC key."); }
      return b64(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, data));
    }
    let priv;
    try { priv = await crypto.subtle.importKey("pkcs8", unb64(key), RSA_ALGO, false, ["decrypt"]); }
    catch { throw new Error("Invalid private key. Paste the PRIVATE key to decrypt."); }
    try {
      return td.decode(await crypto.subtle.decrypt({ name: "RSA-OAEP" }, priv, unb64(text)));
    } catch {
      throw new Error("Decryption failed: wrong private key or modified cipher text.");
    }
  },
});

// ---------- SHA-256 (Hash / Verify) ----------
register({
  group: "Hashing", id: "sha256", label: "SHA-256",
  hint: "Hash: no key needed. Verify: put the expected hash (64 hex chars) in the Key field",
  needsKey: false, keyOnDecrypt: true, labels: ["Hash", "Verify"],
  run: async (text, key, dec) => {
    const digest = hex(await crypto.subtle.digest("SHA-256", te.encode(text)));
    if (!dec) return digest;
    const expected = key.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(expected)) throw new Error("Put the expected SHA-256 hash (64 hex characters) in the Key field.");
    return digest === expected
      ? "✅ Match: the message is unchanged."
      : "❌ Mismatch: the message was modified or the hash is wrong.";
  },
});