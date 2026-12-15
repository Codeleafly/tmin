/* Dashboard Wave 2 modals & interactions: collaborators, QR share, bookmarks, editable replay/diff, webhook deliveries. */
"use strict";

(function () {
  const esc = Tm.esc;
  let activeCollabRouteId = null;
  let activeQrRoute = null;
  let getRouteCache = () => [];
  let onReload = () => {};

  function bind(routeGetter, reloadFn) {
    getRouteCache = routeGetter;
    onReload = reloadFn;
    bindCollabModal();
    bindQrModal();
    bindBookmarks();
    bindWebhookDeliveriesModal();
  }

  // ---- Collaborators Modal ----
  function bindCollabModal() {
    const modal = document.getElementById("collabModal");
    if (!modal) return;
    document.getElementById("collabClose").addEventListener("click", () => modal.classList.add("hidden"));
    modal.addEventListener("click", (e) => { if (e.target === modal) modal.classList.add("hidden"); });
    document.getElementById("collabForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const username = document.getElementById("collabUser").value.trim();
      const role = document.getElementById("collabRole").value;
      if (!username || !activeCollabRouteId) return;
      try {
        await Tm.api.post("/api/v1/routes/" + activeCollabRouteId + "/collaborators", { username, role });
        document.getElementById("collabUser").value = "";
        Tm.toast("Collaborator saved", "ok");
        await loadCollabList();
        onReload();
      } catch (err) { Tm.toast(err.message, "err"); }
    });
  }

  async function loadCollabList() {
    if (!activeCollabRouteId) return;
    const r = await Tm.api.get("/api/v1/routes/" + activeCollabRouteId + "/collaborators");
    const list = r.collaborators || [];
    document.getElementById("collabList").innerHTML = list.length
      ? list.map((c) =>
          '<div class="flex items-center justify-between gap-2 rounded-xl border border-white/10 bg-[#0b1116]/60 px-3 py-2 text-xs">' +
          '<span><span class="code">' + esc(c.username) + '</span> <span class="badge muted">' + esc(c.role) + "</span></span>" +
          '<button type="button" class="btn-danger" data-del-collab="' + esc(c.userId) + '">Remove</button>' +
          "</div>"
        ).join("")
      : '<div class="text-xs text-slate-500">No collaborators yet.</div>';
    document.querySelectorAll("[data-del-collab]").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          await Tm.api.del("/api/v1/routes/" + activeCollabRouteId + "/collaborators/" + b.getAttribute("data-del-collab"));
          Tm.toast("Collaborator removed", "ok");
          await loadCollabList();
          onReload();
        } catch (err) { Tm.toast(err.message, "err"); }
      })
    );
  }

  function openCollaboratorsModal(routeId) {
    const r = getRouteCache().find((x) => x.id === routeId);
    if (!r) return;
    activeCollabRouteId = routeId;
    document.getElementById("collabRoutePath").textContent = r.path;
    document.getElementById("collabModal").classList.remove("hidden");
    loadCollabList().catch((e) => Tm.toast(e.message, "err"));
  }

  // ---- QR Code Share Modal ----
  function bindQrModal() {
    const modal = document.getElementById("qrModal");
    if (!modal) return;
    document.getElementById("qrClose").addEventListener("click", () => modal.classList.add("hidden"));
    modal.addEventListener("click", (e) => { if (e.target === modal) modal.classList.add("hidden"); });
    document.getElementById("qrMintShare").addEventListener("click", async () => {
      if (!activeQrRoute) return;
      try {
        const res = await Tm.api.post("/api/v1/routes/" + activeQrRoute.id + "/share-tokens", { name: "qr-share", expiresInDays: 7 });
        const shareUrl = (activeQrRoute.aliasUrl || activeQrRoute.publicUrl) + "?tmin_share=" + res.secret;
        renderQrUrl(shareUrl);
        Tm.toast("Share token URL generated", "ok");
      } catch (err) { Tm.toast(err.message, "err"); }
    });
  }

  function renderQrUrl(url) {
    document.getElementById("qrUrlOut").value = url;
    document.getElementById("qrSvgBox").innerHTML = window.TmQr ? window.TmQr.renderSvg(url, 188) : "";
  }

  function openQrModal(routeId) {
    const r = getRouteCache().find((x) => x.id === routeId);
    if (!r) return;
    activeQrRoute = r;
    renderQrUrl(r.aliasUrl || r.publicUrl);
    document.getElementById("qrModal").classList.remove("hidden");
  }

  // ---- Inspector Bookmarks ----
  async function loadBookmarks() {
    const el = document.getElementById("bookmarkList");
    if (!el) return;
    try {
      const r = await Tm.api.get("/api/v1/inspector/bookmarks");
      const list = r.bookmarks || [];
      el.innerHTML = list.length
        ? list.map((b) =>
            '<div class="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-white/10 bg-[#0b1116]/60 px-3 py-2 text-xs">' +
            '<div><span class="badge muted">' + esc(b.method) + '</span> <span class="font-medium text-white">' + esc(b.name) + '</span> <span class="font-mono text-slate-400">' + esc(b.path) + "</span></div>" +
            '<div class="flex gap-1.5"><button type="button" class="btn-danger" data-del-bm="' + esc(b.id) + '">Delete</button></div>' +
            "</div>"
          ).join("")
        : '<div class="text-xs text-slate-500">No saved bookmarks yet. Open any captured request and click Save Bookmark.</div>';
      document.querySelectorAll("[data-del-bm]").forEach((btn) =>
        btn.addEventListener("click", async () => {
          try {
            await Tm.api.del("/api/v1/inspector/bookmarks/" + btn.getAttribute("data-del-bm"));
            Tm.toast("Bookmark deleted", "ok");
            loadBookmarks();
          } catch (e) { Tm.toast(e.message, "err"); }
        })
      );
    } catch (_) {}
  }

  function bindBookmarks() {
    const saveBtn = document.getElementById("inspSaveBookmarkBtn");
    if (saveBtn) {
      saveBtn.addEventListener("click", async () => {
        const method = document.getElementById("inspEditMethod").value;
        const path = document.getElementById("inspEditPath").value.trim() || "/";
        const body = document.getElementById("inspEditBody").value;
        const name = prompt("Bookmark name:", method + " " + path);
        if (name === null) return;
        try {
          await Tm.api.post("/api/v1/inspector/bookmarks", { name: name.trim() || (method + " " + path), method, path, body, inspectorId: saveBtn.getAttribute("data-insp-id") || undefined });
          Tm.toast("Bookmark saved", "ok");
          loadBookmarks();
        } catch (e) { Tm.toast(e.message, "err"); }
      });
    }
  }

  // ---- Webhook Deliveries Modal ----
  function bindWebhookDeliveriesModal() {
    const modal = document.getElementById("hookDelivModal");
    if (!modal) return;
    document.getElementById("hookDelivClose").addEventListener("click", () => modal.classList.add("hidden"));
    modal.addEventListener("click", (e) => { if (e.target === modal) modal.classList.add("hidden"); });
  }

  async function openWebhookDeliveries(hookId) {
    const modal = document.getElementById("hookDelivModal");
    if (!modal) return;
    modal.classList.remove("hidden");
    const box = document.getElementById("hookDelivRows");
    box.innerHTML = '<tr><td colspan="5" class="py-4 text-center text-slate-500">Loading…</td></tr>';
    try {
      const r = await Tm.api.get("/api/v1/webhooks/" + hookId + "/deliveries");
      const list = r.deliveries || [];
      box.innerHTML = list.length
        ? list.map((d) =>
            "<tr>" +
            '<td class="text-xs text-slate-400">' + esc(Tm.fmtAgo(d.at)) + "</td>" +
            '<td><span class="badge muted">' + esc(d.event) + "</span></td>" +
            '<td><span class="badge ' + (d.status >= 200 && d.status < 300 ? "ok" : "err") + '">' + d.status + "</span></td>" +
            '<td class="text-xs text-slate-400">' + d.latencyMs + "ms" + (d.error ? " · " + esc(d.error) : "") + "</td>" +
            '<td class="text-right"><button type="button" class="btn-ghost btn-sm" data-retry-deliv="' + esc(d.id) + '">Retry</button></td>' +
            "</tr>"
          ).join("")
        : '<tr><td colspan="5" class="py-4 text-center text-slate-500">No deliveries recorded yet.</td></tr>';
      document.querySelectorAll("[data-retry-deliv]").forEach((b) =>
        b.addEventListener("click", async () => {
          try {
            const res = await Tm.api.post("/api/v1/webhooks/" + hookId + "/deliveries/" + b.getAttribute("data-retry-deliv") + "/retry", {});
            Tm.toast("Retry HTTP " + res.status, res.ok ? "ok" : "err");
            openWebhookDeliveries(hookId);
          } catch (e) { Tm.toast(e.message, "err"); }
        })
      );
    } catch (e) { Tm.toast(e.message, "err"); }
  }

  window.TmWave2 = {
    bind: bind,
    openCollaboratorsModal: openCollaboratorsModal,
    openQrModal: openQrModal,
    loadBookmarks: loadBookmarks,
    openWebhookDeliveries: openWebhookDeliveries,
  };
})();
