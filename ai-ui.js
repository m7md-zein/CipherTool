// ---------- AI Encryption Assistant: user interface ----------
const LEVEL_ICONS = ["🟢", "🔵", "🟠", "🔴"];
const MSG_ICONS = { ok: "✅", warn: "⚠️", info: "ℹ️" };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function renderAssistant() {
  const body = $("aiBody");
  const text = $("input").value;
  body.textContent = "";

  if (!text.trim()) {
    body.appendChild(el("p", "info", "Type some text above and the assistant will analyze it before you encrypt."));
    return;
  }

  const id = $("cipher").value;
  const r = analyze(text, $("key").value.trim(), id);

  // sensitivity badge
  const head = el("div", "ai-head");
  head.appendChild(el("span", `badge l${r.level}`, `${LEVEL_ICONS[r.level]} ${r.label}`));
  const conf = Math.round(Math.max(...r.model.probs) * 100);
  let sub = `Model: ${r.model.label} (${conf}% confidence)`;
  if (r.raisedByRules) sub += " - raised because sensitive data was detected";
  head.appendChild(el("span", "info", sub));
  body.appendChild(head);

  // probabilities
  const bars = el("div", "bars");
  LEVELS.forEach((name, i) => {
    const row = el("div", "bar-row");
    row.appendChild(el("span", "bar-label", name));
    const track = el("div", "bar-track");
    const fill = el("div", `bar-fill l${i}`);
    fill.style.width = `${Math.round(r.model.probs[i] * 100)}%`;
    track.appendChild(fill);
    row.appendChild(track);
    row.appendChild(el("span", "bar-pct", `${Math.round(r.model.probs[i] * 100)}%`));
    bars.appendChild(row);
  });
  body.appendChild(bars);

  // detected sensitive data
  if (r.findings.length) {
    body.appendChild(el("h3", null, "Detected sensitive data"));
    const ul = el("ul", "ai-list");
    r.findings.forEach((f) => ul.appendChild(el("li", null, `${f.type}: ${f.sample}`)));
    body.appendChild(ul);
  }

  // key strength
  if (r.keyInfo) {
    body.appendChild(el("h3", null, `Key strength: ${r.keyInfo.label} (about ${r.keyInfo.bits} bits)`));
    const track = el("div", "bar-track");
    const fill = el("div", `bar-fill s${r.keyInfo.score}`);
    fill.style.width = `${(r.keyInfo.score + 1) * 20}%`;
    track.appendChild(fill);
    body.appendChild(track);
    if (r.keyInfo.issues.length) {
      const ul = el("ul", "ai-list");
      r.keyInfo.issues.forEach((i) => ul.appendChild(el("li", null, i)));
      body.appendChild(ul);
    }
  }

  // recommendations
  if (r.messages.length) {
    body.appendChild(el("h3", null, "Recommendations"));
    const ul = el("ul", "ai-list");
    r.messages.forEach((m) => ul.appendChild(el("li", `msg-${m.type}`, `${MSG_ICONS[m.type]} ${m.text}`)));
    body.appendChild(ul);
  }

  if (r.suggestedId) {
    const btn = el("button", "tool", `Use ${CIPHERS[r.suggestedId].label}`);
    btn.style.display = "block";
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
      `AI Assistant warning:\nThis text looks ${r.label.toUpperCase()}, but ${CIPHERS[id].label} is not secure enough.\n\nPress OK to encrypt anyway, or Cancel to go back and choose AES-256-GCM.`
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
  `The analysis is meant for plain text before encryption.`;

renderAssistant();