const $ = (id) => document.getElementById(id);
const mod = (n, m) => ((n % m) + m) % m;
const gcd = (a, b) => (b ? gcd(b, a % b) : a);

function modInverse(a, m) {
  a = mod(a, m);
  for (let x = 1; x < m; x++) if ((a * x) % m === 1) return x;
  return null;
}

function parseIntKey(key, name) {
  if (!/^-?\d+$/.test(key.trim())) throw new Error(`${name} key must be an integer.`);
  return parseInt(key, 10);
}

// applies fn(letterIndex, position) to every letter, keeps case and non-letters
function mapLetters(text, fn) {
  let i = 0;
  return text.replace(/[a-z]/gi, (ch) => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(base + mod(fn(ch.charCodeAt(0) - base, i++), 26));
  });
}

// every cipher registers itself here
const CIPHERS = {};
function register({ group, id, label, hint, needsKey = true, run }) {
  CIPHERS[id] = { group, label, hint, needsKey, run };
}