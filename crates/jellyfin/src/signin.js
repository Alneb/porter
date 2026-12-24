// SPDX-License-Identifier: AGPL-3.0-or-later
// Hands the web client its sign-in the way it stores one itself (jellyfin_credentials).
(async () => {
  const el = document.getElementById("status");
  try {
    // The web client keeps its device id here; a new one would leave a stale device behind.
    let id = localStorage.getItem("_deviceId2");
    if (!id) {
      id = btoa([navigator.userAgent, Date.now()].join("|")).replaceAll("=", "1");
      localStorage.setItem("_deviceId2", id);
    }
    const r = await fetch(el.dataset.base + "/issue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ csrf: el.dataset.csrf, device_id: id }),
    });
    if (!r.ok) throw new Error((await r.text()) || r.status);
    const s = await r.json();
    localStorage.setItem("jellyfin_credentials", JSON.stringify({ Servers: [{
      Id: s.server_id, ManualAddress: location.origin, manualAddressOnly: true, LastConnectionMode: 2,
      DateLastAccessed: Date.now(), UserId: s.user_id, AccessToken: s.token,
    }] }));
    localStorage.setItem("enableAutoLogin", "true");
    location.replace("/web/");
  } catch (e) {
    el.textContent = "Signing in failed / No se pudo entrar: " + e.message;
  }
})();
