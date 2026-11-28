// build the dropdown from the registry, grouped
const groups = {};
for (const [id, c] of Object.entries(CIPHERS)) (groups[c.group] ||= []).push([id, c]);

for (const [name, items] of Object.entries(groups)) {
  const og = document.createElement("optgroup");
  og.label = name;
  items.forEach(([id, c]) => {
    const o = document.createElement("option");
    o.value = id;
    o.textContent = c.label;
    og.appendChild(o);
  });
  $("cipher").appendChild(og);
}

function updateUI() {
  const c = CIPHERS[$("cipher").value];
  $("hint").textContent = c.hint;
  $("key").disabled = !(c.needsKey || c.keyOnDecrypt);
  $("key").value = "";
  $("encryptBtn").textContent = c.labels ? c.labels[0] : "Encrypt";
  $("decryptBtn").textContent = c.labels ? c.labels[1] : "Decrypt";
  $("toolBtn").style.display = c.tool ? "block" : "none";
  if (c.tool) $("toolBtn").textContent = c.tool.label;
  $("keysOut").style.display = "none";
  $("keysOut").value = "";
  $("error").textContent = "";
}

async function run(decrypt) {
  $("error").textContent = "";
  $("output").value = "";
  const c = CIPHERS[$("cipher").value];
  const text = $("input").value;
  const key = $("key").value.trim();

  if (!text) { $("error").textContent = "Please enter some text."; return; }
  if (c.needsKey && !key) { $("error").textContent = "Please enter a key."; return; }
  if (!decrypt && window.aiGuard && !window.aiGuard($("cipher").value, text, key)) return;
  try {
    $("output").value = await c.run(text, key, decrypt);
  } catch (e) {
    $("error").textContent = e.message;
  }
}

$("cipher").addEventListener("change", updateUI);
$("encryptBtn").addEventListener("click", () => run(false));
$("decryptBtn").addEventListener("click", () => run(true));

$("toolBtn").addEventListener("click", async () => {
  const c = CIPHERS[$("cipher").value];
  $("error").textContent = "";
  $("toolBtn").disabled = true;
  try {
    const r = await c.tool.run();
    $("keysOut").value = r.display;
    $("keysOut").style.display = "block";
    $("key").value = r.key;
  } catch (e) {
    $("error").textContent = e.message;
  }
  $("toolBtn").disabled = false;
});

updateUI();