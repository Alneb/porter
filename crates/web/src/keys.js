// SPDX-License-Identifier: AGPL-3.0-or-later
// The only script: asks the browser for a key, copies what is shown once, keeps a button from being pressed
// twice, and shows what a ticked group brings. Everything else on these pages is plain HTML.
"use strict";
(() => {
  const enc = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const ids = (l) => (l || []).map((c) => ({ ...c, id: dec(c.id) }));
  const answer = async (k) => {
    if (k.user) {
      return navigator.credentials.create({ publicKey: { ...k, challenge: dec(k.challenge),
        user: { ...k.user, id: dec(k.user.id) }, excludeCredentials: ids(k.excludeCredentials) } });
    }
    return navigator.credentials.get({ publicKey: { ...k, challenge: dec(k.challenge), allowCredentials: ids(k.allowCredentials) } });
  };
  const text = (c) => {
    const r = {};
    for (const f of ["attestationObject", "clientDataJSON", "authenticatorData", "signature", "userHandle"]) {
      if (c.response[f]) r[f] = enc(c.response[f]);
    }
    if (c.response.getTransports) r.transports = c.response.getTransports();
    return JSON.stringify({ id: c.id, rawId: enc(c.rawId), type: c.type, response: r, extensions: c.getClientExtensionResults() });
  };
  // Pressed twice, the second would find the first one's code used up.
  for (const form of document.querySelectorAll("form[method=post]:not([data-key])")) {
    form.addEventListener("submit", () => setTimeout(() => {
      for (const b of form.querySelectorAll("button")) b.disabled = true;
    }));
  }
  for (const b of navigator.clipboard ? document.querySelectorAll("button[data-copy]") : []) {
    b.hidden = false;
    b.addEventListener("click", async () => {
      const box = b.previousElementSibling;
      try {
        await navigator.clipboard.writeText(box.value);
        b.textContent = b.dataset.copy;
      } catch {
        box.select();
      }
    });
  }
  // What comes with something ticked is a fact and not a choice; porter says the same once the form is sent.
  for (const apps of document.querySelectorAll(".apps")) {
    const all = [...apps.querySelectorAll(".pick[data-group]")];
    const say = (el, name, from) => { el.textContent = `${name ? name + ", " : ""}${apps.dataset.with} ${from}`; };
    const title = (p) => {
      const app = p.closest(".app").querySelector(".name").textContent;
      return p.dataset.name && p.dataset.name !== app ? `${app}: ${p.dataset.name}` : app;
    };
    for (const p of all) {
      p.fact = document.createElement("p");
      p.fact.className = "fact";
      p.before(p.fact);
    }
    const none = [...apps.querySelectorAll(".pick.none span")].map((el) => [el, el.textContent]);
    const level = (p) => p.querySelector("input[type=radio]");
    const first = (p) => p.closest(".app").querySelector(".none input");
    const comes = (p) => all.filter((o) => o.querySelector("input").checked && o.dataset.has.split("\n").includes(p.dataset.group)
      && !(level(p) && o.closest(".app") === p.closest(".app"))).map(title).join(", ");
    const show = (ev) => {
      for (const [el, text] of none) el.textContent = text;
      // A chosen level that comes with something else now is the first line, and chosen again when that goes.
      for (const p of all.filter(level)) {
        if (ev && ev.target.name === level(p).name) p.held = false;
        if (comes(p)) {
          if (level(p).checked) { p.held = true; first(p).checked = true; }
        } else if (p.held) { p.held = false; level(p).checked = true; }
      }
      for (const p of all) {
        const row = p.closest(".app");
        const from = comes(p);
        p.hidden = Boolean(from);
        p.fact.hidden = !from || Boolean(level(p));
        if (!from) continue;
        const own = p.dataset.name === row.querySelector(".name").textContent ? "" : p.dataset.name;
        say(level(p) ? row.querySelector(".none span") : p.fact, own, from);
      }
    };
    apps.addEventListener("change", show);
    show(null);
  }
  // Coming back to a page with the back button.
  window.addEventListener("pageshow", (ev) => { if (ev.persisted) location.reload(); });
  for (const form of document.querySelectorAll("form[data-key]")) {
    const say = form.querySelector(".error");
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      say.textContent = "";
      if (!window.PublicKeyCredential) { say.textContent = form.dataset.none; return; }
      const button = form.querySelector("button");
      button.disabled = true;
      try {
        const r = await fetch(form.dataset.key, { method: "POST", body: new URLSearchParams(new FormData(form)) });
        if (!r.ok) throw new Error();
        const ask = await r.json();
        form.elements.answer.value = text(await answer(ask.options.publicKey));
        form.elements.prompt.value = ask.id;
        const keep = document.querySelector("input[type=checkbox][name=keep]");
        if (form.elements.keep && keep && !keep.checked) form.elements.keep.value = "";
        HTMLFormElement.prototype.submit.call(form);
      } catch {
        say.textContent = form.dataset.sorry;
        button.disabled = false;
      }
    });
  }
})();
