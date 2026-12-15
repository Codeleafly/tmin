/* Pending approval page logic: polls /api/v1/me and unlocks /dashboard once approved. */
"use strict";

(function () {
  function logout() {
    Tm.api.post("/api/v1/auth/logout").catch(() => {}).finally(() => location.replace("/login"));
  }
  document.getElementById("logoutBtn").addEventListener("click", logout);

  async function refresh(manual) {
    const user = await Tm.me();
    if (!user) {
      location.replace("/login?next=" + encodeURIComponent("/pending"));
      return;
    }
    if (user.status === "active") {
      location.replace("/dashboard");
      return;
    }
    document.getElementById("pendingUser").textContent = user.username;
    document.getElementById("pUsername").textContent = user.username;
    document.getElementById("pEmail").textContent = user.email || "—";
    const st = document.getElementById("pStatus");
    st.textContent = user.status;
    st.className = "badge " + (user.status === "pending" ? "warn" : "err");
    if (manual) Tm.toast("Status: " + user.status + " (abhi approve nahi hua)", "err");
  }

  document.getElementById("checkBtn").addEventListener("click", () => {
    refresh(true).catch((e) => Tm.toast(e.message, "err"));
  });

  Tm.api.get("/api/v1/announcement").then((r) => {
    const a = r && r.announcement;
    const el = document.getElementById("annBanner");
    if (!a || !a.text || !el) return;
    const cls = a.level === "critical" ? "border-rose-500/40 bg-rose-500/10 text-rose-200" : a.level === "warn" ? "border-amber-500/40 bg-amber-500/10 text-amber-200" : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200";
    el.className = "mb-4 rounded-2xl border px-4 py-3 text-sm " + cls;
    el.textContent = a.text;
  }).catch(() => {});

  refresh(false);
  setInterval(() => { refresh(false).catch(() => {}); }, 8000);
})();
