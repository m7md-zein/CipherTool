// cipher index on the left: stays in sync with the hidden/mobile <select id="cipher">
(function () {
  const nav = $("sideNav");
  const select = $("cipher");
  const items = [];

  const groups = {};
  for (const [id, c] of Object.entries(CIPHERS)) (groups[c.group] ||= []).push([id, c]);

  for (const [name, list] of Object.entries(groups)) {
    const section = document.createElement("section");
    section.className = "nav-group";
    const h = document.createElement("h3");
    h.textContent = name;
    section.appendChild(h);

    list.forEach(([id, c]) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "nav-item";
      b.textContent = c.label;
      b.addEventListener("click", () => choose(id));
      section.appendChild(b);
      items.push({ id, btn: b, section, text: `${c.label} ${name}`.toLowerCase() });
    });
    nav.appendChild(section);
  }

  function choose(id) {
    select.value = id;
    select.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function sync() {
    $("cipherTitle").textContent = CIPHERS[select.value].label;
    items.forEach((i) => {
      const on = i.id === select.value;
      i.btn.classList.toggle("active", on);
      if (on) i.btn.setAttribute("aria-current", "true");
      else i.btn.removeAttribute("aria-current");
    });
  }

  select.addEventListener("change", sync);

  // other scripts (the assistant's switch button) call updateUI() directly
  const original = updateUI;
  updateUI = function () { original(); sync(); };

  $("search").addEventListener("input", () => {
    const q = $("search").value.trim().toLowerCase();
    items.forEach((i) => { i.btn.hidden = q !== "" && !i.text.includes(q); });
    document.querySelectorAll(".nav-group").forEach((s) => {
      s.hidden = ![...s.querySelectorAll(".nav-item")].some((b) => !b.hidden);
    });
  });

  // result actions
  let copyTimer;
  $("copyBtn").addEventListener("click", async () => {
    const text = $("output").value;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      $("output").select();
      document.execCommand("copy");
    }
    $("copyBtn").textContent = "Copied";
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => ($("copyBtn").textContent = "Copy"), 1500);
  });

  $("moveBtn").addEventListener("click", () => {
    if (!$("output").value) return;
    $("input").value = $("output").value;
    $("output").value = "";
    $("input").dispatchEvent(new Event("input", { bubbles: true }));
    $("input").focus();
  });

  sync();
})();