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

  refresh(false);
  setInterval(() => { refresh(false).catch(() => {}); }, 8000);
})();
