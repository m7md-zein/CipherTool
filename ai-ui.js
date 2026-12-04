// ---------- AI Encryption Assistant: user interface ----------
const NOTE_LABEL = { ok: "OK", warn: "Warning", info: "Note" };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

// the coloured strip above the input box
function setStrip(levelIdx, label) {
  $("classBand").className = levelIdx === null ? "strip" : `strip l${levelIdx}`;
  $("classLevel").textContent = label;
}

function renderAssistant() {
  const body = $("aiBody");
  const text = $("input").value;
  body.textContent = "";

  if (!text.trim()) {
    setStrip(null, "Not checked yet");
    body.appendChild(el("p", "empty", "Type or paste text and the assistant will check how sensitive it is before you encrypt."));
    return;
  }

  const r = analyze(text, $("key").value.trim(), $("cipher").value);
  const conf = Math.round(Math.max(...r.model.probs) * 100);
  setStrip(r.level, r.label);

  // sensitivity scale
  const scale = el("div", "scale");
  LEVELS.forEach((_, i) => scale.appendChild(el("span", i <= r.level ? `seg on l${r.level}` : "seg")));
  body.appendChild(scale);

  const labels = el("div", "scale-labels");
  LEVELS.forEach((name, i) => labels.appendChild(el("span", i === r.level ? "now" : "", name)));
  body.appendChild(labels);

  let summary = `The model reads this as ${r.model.label.toLowerCase()} (${conf}% sure).`;
  if (r.raisedByRules) summary += ` It was raised to ${r.label.toLowerCase()} because sensitive data was found.`;
  body.appendChild(el("p", "small", summary));

  // how the model decided
  const details = el("details");
  details.appendChild(el("summary", null, "How the model decided"));
  LEVELS.forEach((name, i) => {
    const pct = Math.round(r.model.probs[i] * 100);
    const row = el("div", "bar-row");
    row.appendChild(el("span", null, name));
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill");
    fill.style.width = `${pct}%`;
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(el("span", "bar-pct", `${pct}%`));
    details.appendChild(row);
  });
  body.appendChild(details);

  // sensitive data found in the text
  if (r.findings.length) {
    body.appendChild(el("h3", null, "Sensitive data found"));
    const ul = el("ul", "found");
    r.findings.forEach((f) => {
      const li = el("li");
      li.appendChild(el("span", null, f.type));
      li.appendChild(el("code", null, f.sample));
      ul.appendChild(li);
    });
    body.appendChild(ul);
  }

  // key strength
  if (r.keyInfo) {
    body.appendChild(el("h3", null, `Key strength: ${r.keyInfo.label}, about ${r.keyInfo.bits} bits`));
    const meter = el("div", `meter m${r.keyInfo.score}`);
    for (let i = 0; i < 5; i++) meter.appendChild(el("span", i <= r.keyInfo.score ? "on" : ""));
    body.appendChild(meter);
    if (r.keyInfo.issues.length) {
      const ul = el("ul", "issues");
      r.keyInfo.issues.forEach((t) => ul.appendChild(el("li", null, t)));
      body.appendChild(ul);
    }
  }

  // recommendations
  if (r.messages.length) {
    body.appendChild(el("h3", null, "Recommendations"));
    const ul = el("ul", "notes");
    r.messages.forEach((m) => {
      const li = el("li", m.type);
      li.appendChild(el("strong", null, `${NOTE_LABEL[m.type]}. `));
      li.appendChild(document.createTextNode(m.text));
      ul.appendChild(li);
    });
    body.appendChild(ul);
  }

  if (r.suggestedId) {
    const btn = el("button", "btn small switch", `Switch to ${CIPHERS[r.suggestedId].label}`);
    btn.type = "button";
    btn.addEventListener("click", () => {
      $("cipher").value = r.suggestedId;
      updateUI();
      renderAssistant();
    });
    body.appendChild(btn);
  }
}

// warn before encrypting sensitive text with a weak cipher
window.aiGuard = (id, text, key) => {
  const r = analyze(text, key, id);
  if (r.level >= 2 && (r.cls === "classical" || r.cls === "educational")) {
    return confirm(
      `Assistant warning:\nThis text looks ${r.label.toLowerCase()}, but ${CIPHERS[id].label} is not secure enough for it.\n\nPress OK to encrypt anyway, or Cancel to go back and choose AES-256-GCM.`
    );
  }
  return true;
};

let aiTimer;
function scheduleAssistant() {
  clearTimeout(aiTimer);
  aiTimer = setTimeout(renderAssistant, 250);
}

["input", "key"].forEach((id) => $(id).addEventListener("input", scheduleAssistant));
$("cipher").addEventListener("change", scheduleAssistant);

const evalResult = evaluateModel();
$("aiFooter").textContent =
  `Naive Bayes model trained in your browser on ${evalResult.samples} samples. ` +
  `Leave-one-out accuracy: ${(evalResult.accuracy * 100).toFixed(1)}%. ` +
  `The check is meant for plain text before encryption.`;

renderAssistant();