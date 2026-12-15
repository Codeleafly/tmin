/* Dashboard page logic: account, tunnels, usage, route policies, inspector + replay, webhooks, tokens, sessions. */
"use strict";

(function () {
  const esc = Tm.esc;
  let routeCache = [];
  let inspCache = [];
  let currentUser = null;
  let activePolicyRouteId = null;
  let activeInspId = null;
  let sse = null;

  function logout() {
    Tm.api.post("/api/v1/auth/logout").catch(() => {}).finally(() => location.replace("/login"));
  }
  document.getElementById("logoutBtn").addEventListener("click", logout);
  document.getElementById("logoutBtnMobile").addEventListener("click", logout);

  function statusBadge(status) {
    if (status === "online") return '<span class="badge ok"><span class="dot on"></span>online</span>';
    if (status === "stale") return '<span class="badge warn">stale</span>';
    return '<span class="badge muted"><span class="dot off"></span>offline</span>';
  }

  function bar(used, limit, label) {
    if (limit == null || limit < 0) {
      return '<div class="flex items-center justify-between text-sm"><span class="text-slate-400">' + label + '</span><span class="font-medium text-brand-300">' + Tm.fmtBytes(used) + ' / unlimited</span></div>';
    }
    const pct = limit === 0 ? 0 : Math.min(100, Math.round((used / limit) * 100));
    const cls = pct >= 90 ? "danger" : pct >= 70 ? "warn" : "";
    return (
      '<div>' +
      '<div class="flex items-center justify-between text-sm"><span class="text-slate-400">' + label + '</span>' +
      '<span class="font-medium text-slate-200">' + Tm.fmtBytes(used) + ' <span class="text-slate-500">/ ' + Tm.fmtBytes(limit) + '</span></span></div>' +
      '<div class="bar mt-2 ' + cls + '"><span style="width:' + pct + '%"></span></div>' +
      '<div class="mt-1 text-right text-xs text-slate-500">' + pct + '%</div>' +
      '</div>'
    );
  }

  function buildCurl(x) {
    const url = (currentUser ? currentUser.baseUrl.replace(/\/[^/]+$/, "") : location.origin) + x.path;
    const parts = ["curl", "-X", x.method, JSON.stringify(url)];
    for (const [k, v] of Object.entries(x.reqHeaders || {})) {
      if (v && v !== "[redacted]" && k.toLowerCase() !== "content-length") {
        parts.push("-H", JSON.stringify(k + ": " + v));
      }
    }
    if (x.reqPreview && !x.reqPreview.startsWith("[binary ")) {
      parts.push("--data-raw", JSON.stringify(x.reqPreview));
    }
    return parts.join(" ");
  }

  function renderAnnouncement(a) {
    const el = document.getElementById("annBanner");
    if (!el) return;
    if (!a || !a.text) { el.classList.add("hidden"); return; }
    const cls = a.level === "critical" ? "border-rose-500/40 bg-rose-500/10 text-rose-200" : a.level === "warn" ? "border-amber-500/40 bg-amber-500/10 text-amber-200" : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200";
    el.className = "mb-5 rounded-2xl border px-4 py-3 text-sm " + cls;
    el.textContent = a.text;
  }

  function connectSse() {
    if (sse || typeof EventSource === "undefined") return;
    const badge = document.getElementById("sseState");
    sse = new EventSource("/api/v1/events/stream");
    sse.addEventListener("ready", () => { if (badge) { badge.textContent = "live"; badge.className = "badge ok"; } });
    sse.addEventListener("tunnel.online", () => load().catch(() => {}));
    sse.addEventListener("tunnel.offline", () => load().catch(() => {}));
    sse.addEventListener("inspector.request", () => loadInspector().catch(() => {}));
    sse.addEventListener("notification", () => { if (window.TmAnalytics) window.TmAnalytics.refreshNotifications(); });
    sse.addEventListener("health.updated", () => load().catch(() => {}));
    sse.addEventListener("circuit.opened", () => load().catch(() => {}));
    sse.addEventListener("announcement.updated", (e) => {
      try { const p = JSON.parse(e.data); renderAnnouncement(p.data && p.data.announcement); } catch (_) {}
    });
    sse.onerror = () => { if (badge) { badge.textContent = "reconnecting"; badge.className = "badge warn"; } };
  }

  async function loadInspector() {
    const q = new URLSearchParams({ limit: "30" });
    const m = document.getElementById("inspMethod").value;
    const st = document.getElementById("inspStatus") ? document.getElementById("inspStatus").value : "";
    const s = document.getElementById("inspSearch").value.trim();
    if (m) q.set("method", m);
    if (st) q.set("status", st);
    if (s) q.set("q", s);
    const r = await Tm.api.get("/api/v1/inspector/requests?" + q.toString());
    inspCache = r.requests || [];
    document.getElementById("inspRows").innerHTML = inspCache.length
      ? inspCache.map((x) =>
          "<tr>" +
          '<td class="whitespace-nowrap text-xs text-slate-400">' + esc(Tm.fmtAgo(x.at)) + "</td>" +
          '<td><span class="badge muted">' + esc(x.method) + "</span></td>" +
          '<td class="max-w-[200px] truncate font-mono text-xs text-slate-200">' + esc(x.path) + "</td>" +
          '<td><span class="badge ' + (x.status >= 500 ? "err" : x.status >= 400 ? "warn" : "ok") + '">' + x.status + "</span></td>" +
          '<td class="text-xs text-slate-400">' + x.ms + "ms</td>" +
          '<td class="text-xs text-slate-400">' + Tm.fmtBytes(x.downBytes) + "</td>" +
          '<td class="text-right whitespace-nowrap">' +
          '<button class="btn-ghost btn-sm" data-pin-insp="' + esc(x.id) + '" title="Pin">' + (x.pinned ? "★" : "☆") + "</button> " +
          '<button class="btn-ghost btn-sm" data-curl-insp="' + esc(x.id) + '">cURL</button> ' +
          '<button class="btn-ghost btn-sm" data-insp="' + esc(x.id) + '">View</button></td>' +
          "</tr>"
        ).join("")
      : '<tr><td colspan="7" class="py-6 text-center text-slate-500">No captured requests yet (enable Inspector in a route\'s Policy).</td></tr>';
    document.querySelectorAll("[data-insp]").forEach((b) =>
      b.addEventListener("click", () => openInspModal(b.getAttribute("data-insp")))
    );
    document.querySelectorAll("[data-pin-insp]").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          await Tm.api.post("/api/v1/inspector/requests/" + b.getAttribute("data-pin-insp") + "/pin", {});
          loadInspector();
        } catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-curl-insp]").forEach((b) =>
      b.addEventListener("click", () => {
        const item = inspCache.find((i) => i.id === b.getAttribute("data-curl-insp"));
        if (item) Tm.copy(buildCurl(item));
      })
    );
  }

  async function loadWebhooks() {
    const r = await Tm.api.get("/api/v1/webhooks");
    const hooks = r.webhooks || [];
    document.getElementById("hookRows").innerHTML = hooks.length
      ? hooks.map((h) =>
          "<tr>" +
          '<td class="max-w-[240px] truncate font-mono text-xs text-slate-200">' + esc(h.url) + "</td>" +
          '<td class="text-xs text-slate-400">' + esc((h.events || []).join(", ")) + "</td>" +
          '<td><span class="code">' + esc(h.secretPrefix) + "</span></td>" +
          '<td class="text-xs text-slate-400">' + (h.lastDeliveryAt ? esc(Tm.fmtAgo(h.lastDeliveryAt)) + " (" + h.lastStatus + ")" : "never") + "</td>" +
          '<td class="text-right whitespace-nowrap"><button class="btn-ghost btn-sm" data-deliv-hook="' + esc(h.id) + '">Deliveries</button> <button class="btn-ghost btn-sm" data-test-hook="' + esc(h.id) + '">Test</button> <button class="btn-danger" data-del-hook="' + esc(h.id) + '">Delete</button></td>' +
          "</tr>"
        ).join("")
      : '<tr><td colspan="5" class="py-5 text-center text-slate-500">No webhooks configured.</td></tr>';
    document.querySelectorAll("[data-deliv-hook]").forEach((b) =>
      b.addEventListener("click", () => { if (window.TmWave2) window.TmWave2.openWebhookDeliveries(b.getAttribute("data-deliv-hook")); })
    );
    document.querySelectorAll("[data-test-hook]").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          const res = await Tm.api.post("/api/v1/webhooks/" + b.getAttribute("data-test-hook") + "/test", {});
          Tm.toast(res.ok ? "Test delivered (HTTP " + res.status + ")" : "Delivery returned HTTP " + res.status, res.ok ? "ok" : "err");
          loadWebhooks();
        } catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-del-hook]").forEach((b) =>
      b.addEventListener("click", async () => {
        try { await Tm.api.del("/api/v1/webhooks/" + b.getAttribute("data-del-hook")); Tm.toast("Webhook deleted", "ok"); loadWebhooks(); }
        catch (e) { Tm.toast(e.message, "err"); }
      })
    );
  }

  async function load() {
    const user = await Tm.requireAuth("/dashboard");
    if (!user) return;
    currentUser = user;

    document.getElementById("navUser").textContent = user.username + (user.role === "admin" ? " · admin" : "");
    document.getElementById("navUserMobile").textContent = "Signed in as " + user.username + (user.role === "admin" ? " (admin)" : "");
    document.getElementById("headerBase").textContent = user.baseUrl;
    document.getElementById("profileEmail").value = user.email || "";
    const admScope = document.getElementById("tokAdminScopeWrap");
    if (admScope) admScope.classList.toggle("hidden", user.role !== "admin");
    const totpBadge = document.getElementById("totpStateBadge");
    const totpSetupBtn = document.getElementById("totpSetupBtn");
    const totpDisableForm = document.getElementById("totpDisableForm");
    if (totpBadge) {
      totpBadge.textContent = user.totpEnabled ? "enabled" : "off";
      totpBadge.className = "badge " + (user.totpEnabled ? "ok" : "muted");
    }
    if (totpSetupBtn) totpSetupBtn.classList.toggle("hidden", !!user.totpEnabled);
    if (totpDisableForm) totpDisableForm.classList.toggle("hidden", !user.totpEnabled);

    const [tunnels, usageRes, routes, tokens, sessions, ann, analyticsRes] = await Promise.all([
      Tm.api.get("/api/v1/me/tunnels"),
      Tm.api.get("/api/v1/me/usage"),
      Tm.api.get("/api/v1/me/routes?includeShared=1"),
      Tm.api.get("/api/v1/tokens"),
      Tm.api.get("/api/v1/sessions"),
      Tm.api.get("/api/v1/announcement").catch(() => ({ announcement: null })),
      Tm.api.get("/api/v1/me/analytics?includeShared=1").catch(() => ({ analytics: null })),
    ]);
    renderAnnouncement(ann.announcement);
    if (analyticsRes.analytics && window.TmAnalytics) window.TmAnalytics.renderAnalytics("analyticsBox", analyticsRes.analytics);
    if (window.TmAnalytics) window.TmAnalytics.refreshNotifications();
    connectSse();
    routeCache = routes.routes || [];

    const liveCount = tunnels.tunnels.filter((t) => t.status === "online").length;
    const maxT = user.maxTunnels < 0 ? "∞" : user.maxTunnels;
    document.getElementById("kpis").innerHTML =
      '<div class="card p-5"><div class="text-2xl font-bold text-white">' + liveCount + ' <span class="text-base font-normal text-slate-500">/ ' + maxT + '</span></div><div class="mt-1 text-xs text-slate-500">live tunnels</div></div>' +
      '<div class="card p-5"><div class="text-2xl font-bold text-white">' + routeCache.length + ' <span class="text-base font-normal text-slate-500">/ 10</span></div><div class="mt-1 text-xs text-slate-500">route slots allocated</div></div>' +
      '<div class="card p-5"><div class="text-2xl font-bold text-white">' + Tm.fmtBytes(usageRes.usage.uploadUsed) + '</div><div class="mt-1 text-xs text-slate-500">uploaded today</div></div>' +
      '<div class="card p-5"><div class="text-2xl font-bold text-white">' + tokens.tokens.length + '</div><div class="mt-1 text-xs text-slate-500">active API tokens</div></div>';

    const rows = tunnels.tunnels.slice(0, 20);
    document.getElementById("tunnelRows").innerHTML = rows.length
      ? rows.map((t) =>
          "<tr>" +
          '<td><span class="code">' + esc(t.routePath) + "</span></td>" +
          '<td class="text-slate-400">' + esc(t.label || "—") + (t.anonymous ? ' <span class="badge muted">anon</span>' : "") + "</td>" +
          "<td>" + statusBadge(t.status) + "</td>" +
          '<td class="text-slate-400">' + (t.uptimeSeconds != null ? Tm.fmtUptime(t.uptimeSeconds) : "—") + "</td>" +
          '<td class="text-xs text-slate-400">↑ ' + Tm.fmtBytes(t.upBytes) + " · ↓ " + Tm.fmtBytes(t.downBytes) + "</td>" +
          '<td class="text-right">' + (t.status === "online" ? '<button class="btn-danger" data-stop="' + esc(t.id) + '">Stop</button>' : "") + "</td>" +
          "</tr>"
        ).join("")
      : '<tr><td colspan="6" class="py-6 text-center text-slate-500">No tunnels yet. Run <span class="code">tmin http 3000</span> on your machine.</td></tr>';

    document.getElementById("usageBox").innerHTML =
      bar(usageRes.usage.uploadUsed, usageRes.usage.uploadLimit, "Upload (public → local)") +
      bar(usageRes.usage.downloadUsed, usageRes.usage.downloadLimit, "Download (local → public)") +
      '<div class="border-t border-white/10 pt-3 text-xs text-slate-500">Quota period resets at ' + esc(usageRes.usage.periodEnd) + " UTC · warnings at " + (usageRes.warnPercent || 80) + "%</div>";

    const routeHtml = routeCache.map((r) => {
      const pMode = r.policy ? r.policy.mode : "public";
      const st = r.stats || { requestsCount: 0, errorCount: 0 };
      const copyTarget = r.aliasUrl || r.publicUrl;
      const hs = r.healthState && r.healthState.status !== "unknown" ? '<span class="badge ' + (r.healthState.status === "up" ? "ok" : "err") + '">health:' + esc(r.healthState.status) + "</span>" : "";
      const cb = r.circuitState && r.circuitState.state !== "closed" ? '<span class="badge err">circuit:' + esc(r.circuitState.state) + "</span>" : "";
      const sh = r.shared ? '<span class="badge warn">shared:' + esc(r.sharedRole || "viewer") + "</span>" : "";
      return '<div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-white/10 bg-[#0b1116]/60 px-4 py-3">' +
        '<div class="min-w-0"><div class="flex flex-wrap items-center gap-2"><span class="code">' + esc(r.slug ? "/" + (r.owner || (currentUser ? currentUser.username : "")) + "/" + r.slug : r.path) + "</span>" +
        '<span class="badge ' + (pMode === "public" ? "muted" : "ok") + '">' + esc(pMode) + "</span>" +
        sh + hs + cb +
        (r.paused ? '<span class="badge err">paused</span>' : "") +
        (r.cacheTtlSeconds ? '<span class="badge ok">cache:' + r.cacheTtlSeconds + "s</span>" : "") +
        (r.mockResponse && r.mockResponse.enabled ? '<span class="badge warn">mock</span>' : "") +
        (r.cors && r.cors.enabled ? '<span class="badge ok">cors</span>' : "") +
        (r.inspectorEnabled ? '<span class="badge warn">inspector</span>' : "") + "</div>" +
        '<div class="mt-1 text-xs text-slate-500">slot ' + r.slot + (r.slug ? " (" + esc(r.path) + ")" : "") + " · " + (r.online ? '<span class="text-brand-300">online</span>' : "offline") +
        " · " + st.requestsCount + " reqs (" + st.errorCount + " err)</div></div>" +
        '<div class="flex shrink-0 flex-wrap gap-1.5">' +
        '<button class="btn-ghost btn-sm" data-policy="' + esc(r.id) + '">Settings</button>' +
        '<button class="btn-ghost btn-sm" data-collab="' + esc(r.id) + '">Team</button>' +
        '<button class="btn-ghost btn-sm" data-qr="' + esc(r.id) + '">QR</button>' +
        '<button class="btn-ghost btn-sm" data-hc="' + esc(r.id) + '">Health</button>' +
        (r.circuitBreaker && r.circuitBreaker.enabled ? '<button class="btn-ghost btn-sm" data-cb-reset="' + esc(r.id) + '">Reset CB</button>' : "") +
        (r.cacheTtlSeconds ? '<button class="btn-ghost btn-sm" data-cache-purge="' + esc(r.id) + '">Purge</button>' : "") +
        '<button class="btn-ghost btn-sm" data-copy-text="' + esc(copyTarget) + '">Copy</button>' +
        (r.online || r.shared ? "" : '<button class="btn-danger" data-release="' + esc(r.id) + '">Release</button>') +
        "</div></div>";
    }).join("");
    document.getElementById("routeBox").innerHTML =
      (routeHtml || '<p class="text-sm text-slate-500">No route slots allocated yet.</p>') +
      '<div class="border-t border-white/10 pt-3 text-xs text-slate-500">' +
      "Free slots: " + (routes.availableSlots.length ? routes.availableSlots.map((s) => "slot " + s).join(", ") : "none") +
      " — allocate with <span class='code'>tmin http 3000 --slot 2</span> or <span class='code'>--random</span></div>";

    document.getElementById("tokenRows").innerHTML = tokens.tokens.length
      ? tokens.tokens.map((t) =>
          "<tr>" +
          '<td class="text-slate-200">' + esc(t.name) + "</td>" +
          '<td><span class="code">' + esc(t.prefix) + "…</span></td>" +
          '<td class="text-xs text-slate-400">' + esc((t.scopes || ["tunnel", "api"]).join(", ")) + "</td>" +
          '<td class="text-xs text-slate-400">' + esc(Tm.fmtDate(t.createdAt)) + "</td>" +
          '<td class="text-xs text-slate-400">' + esc(t.lastUsedAt ? Tm.fmtAgo(t.lastUsedAt) : "never") + "</td>" +
          '<td class="text-xs text-slate-400">' + (t.expiresAt ? esc(Tm.fmtDate(t.expiresAt)) : '<span class="badge muted">never</span>') + "</td>" +
          '<td class="text-right whitespace-nowrap"><button class="btn-ghost btn-sm" data-rotate-tok="' + esc(t.id) + '">Rotate</button> <button class="btn-danger" data-revoke="' + esc(t.id) + '">Revoke</button></td>' +
          "</tr>"
        ).join("")
      : '<tr><td colspan="7" class="py-6 text-center text-slate-500">No tokens yet.</td></tr>';

    document.getElementById("sessionRows").innerHTML = sessions.sessions.map((s) =>
      "<tr>" +
      '<td><span class="code">' + esc(s.ip) + "</span></td>" +
      '<td class="max-w-[260px] truncate text-xs text-slate-400">' + esc(s.ua || "—") + "</td>" +
      '<td class="text-xs text-slate-400">' + esc(Tm.fmtDate(s.expiresAt)) + "</td>" +
      '<td class="text-right"><button class="btn-danger" data-revoke-session="' + esc(s.id) + '">Revoke</button></td>' +
      "</tr>"
    ).join("");

    bindRowActions();
    await Promise.all([loadInspector(), loadWebhooks(), window.TmWave2 ? window.TmWave2.loadBookmarks() : Promise.resolve()]);
  }

  function bindRowActions() {
    document.querySelectorAll("[data-collab]").forEach((b) =>
      b.addEventListener("click", () => { if (window.TmWave2) window.TmWave2.openCollaboratorsModal(b.getAttribute("data-collab")); })
    );
    document.querySelectorAll("[data-qr]").forEach((b) =>
      b.addEventListener("click", () => { if (window.TmWave2) window.TmWave2.openQrModal(b.getAttribute("data-qr")); })
    );
    document.querySelectorAll("[data-hc]").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          const r = await Tm.api.post("/api/v1/routes/" + b.getAttribute("data-hc") + "/health-check", {});
          Tm.toast("Health: " + r.health.status + (r.health.latencyMs != null ? " (" + r.health.latencyMs + "ms)" : ""), r.health.status === "up" ? "ok" : "err");
          load();
        } catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-cb-reset]").forEach((b) =>
      b.addEventListener("click", async () => {
        try { await Tm.api.post("/api/v1/routes/" + b.getAttribute("data-cb-reset") + "/circuit/reset", {}); Tm.toast("Circuit reset", "ok"); load(); }
        catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-cache-purge]").forEach((b) =>
      b.addEventListener("click", async () => {
        try { const r = await Tm.api.post("/api/v1/routes/" + b.getAttribute("data-cache-purge") + "/cache/purge", {}); Tm.toast("Purged " + r.purged + " cached entries", "ok"); }
        catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-stop]").forEach((b) =>
      b.addEventListener("click", async () => {
        try { await Tm.api.del("/api/v1/tunnels/" + b.getAttribute("data-stop")); Tm.toast("Tunnel stopped", "ok"); load(); }
        catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-release]").forEach((b) =>
      b.addEventListener("click", async () => {
        if (!confirm("Release this route slot? The path frees up for re-allocation.")) return;
        try { await Tm.api.del("/api/v1/routes/" + b.getAttribute("data-release")); Tm.toast("Route released", "ok"); load(); }
        catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-policy]").forEach((b) =>
      b.addEventListener("click", () => openPolicyModal(b.getAttribute("data-policy")))
    );
    document.querySelectorAll("[data-rotate-tok]").forEach((b) =>
      b.addEventListener("click", async () => {
        if (!confirm("Rotate this token secret? The old secret stops working immediately.")) return;
        try {
          const r = await Tm.api.post("/api/v1/tokens/" + b.getAttribute("data-rotate-tok") + "/rotate", {});
          document.getElementById("modalTitle").textContent = "Token rotated";
          document.getElementById("modalSecret").value = r.secret;
          document.getElementById("modalHint").textContent = "$ tmin login --token <secret>";
          document.getElementById("secretModal").classList.remove("hidden");
          load();
        } catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-revoke]").forEach((b) =>
      b.addEventListener("click", async () => {
        if (!confirm("Revoke this token? Apps using it lose access immediately.")) return;
        try { await Tm.api.del("/api/v1/tokens/" + b.getAttribute("data-revoke")); Tm.toast("Token revoked", "ok"); load(); }
        catch (e) { Tm.toast(e.message, "err"); }
      })
    );
    document.querySelectorAll("[data-revoke-session]").forEach((b) =>
      b.addEventListener("click", async () => {
        try { await Tm.api.del("/api/v1/sessions/" + b.getAttribute("data-revoke-session")); Tm.toast("Session revoked", "ok"); load(); }
        catch (e) { Tm.toast(e.message, "err"); }
      })
    );
  }

  function syncPolicyFields() {
    const mode = document.getElementById("polMode").value;
    document.getElementById("polBasicUserWrap").classList.toggle("hidden", mode !== "basic");
    document.getElementById("polSecretWrap").classList.toggle("hidden", mode !== "basic" && mode !== "bearer");
    document.getElementById("polAllowWrap").classList.toggle("hidden", mode !== "ip_allowlist");
    document.getElementById("polShareWrap").classList.toggle("hidden", mode !== "share_token");
  }
  document.getElementById("polMode").addEventListener("change", syncPolicyFields);

  function renderShareTokens(route) {
    const tokens = (route.policy && route.policy.shareTokens) || [];
    document.getElementById("polShareList").innerHTML = tokens.length
      ? tokens.map((t) =>
          '<div class="flex items-center justify-between gap-2">' +
          '<span>' + esc(t.name) + ' (<span class="code">' + esc(t.prefix) + '…</span>)</span>' +
          '<button type="button" class="btn-danger" data-del-share="' + esc(t.id) + '">Revoke</button>' +
          "</div>"
        ).join("")
      : '<div class="text-slate-500">No share tokens yet.</div>';
    document.querySelectorAll("[data-del-share]").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          await Tm.api.del("/api/v1/routes/" + activePolicyRouteId + "/share-tokens/" + b.getAttribute("data-del-share"));
          Tm.toast("Share token revoked", "ok");
          await load();
          const refreshed = routeCache.find((x) => x.id === activePolicyRouteId);
          if (refreshed) renderShareTokens(refreshed);
        } catch (e) { Tm.toast(e.message, "err"); }
      })
    );
  }

  function openPolicyModal(routeId) {
    const r = routeCache.find((x) => x.id === routeId);
    if (!r) return;
    activePolicyRouteId = routeId;
    document.getElementById("polRoutePath").textContent = r.path;
    document.getElementById("polMode").value = (r.policy && r.policy.mode) || "public";
    document.getElementById("polBasicUser").value = (r.policy && r.policy.basicUser) || "";
    document.getElementById("polSecret").value = "";
    document.getElementById("polAllow").value = ((r.policy && r.policy.allowlist) || []).join(", ");
    document.getElementById("polInspector").checked = !!r.inspectorEnabled;
    document.getElementById("polSlug").value = r.slug || "";
    document.getElementById("polRateLimit").value = String(r.rateLimitPerMin || 0);
    document.getElementById("polPaused").checked = !!r.paused;
    document.getElementById("polOfflineMsg").value = r.offlineMessage || "";
    document.getElementById("polDeny").value = (r.denylist || []).join(", ");
    const cors = r.cors || { enabled: false, origins: ["*"], methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], credentials: false };
    document.getElementById("polCorsEnabled").checked = !!cors.enabled;
    document.getElementById("polCorsOrigins").value = (cors.origins || ["*"]).join(", ");
    document.getElementById("polCorsMethods").value = (cors.methods || []).join(", ");
    document.getElementById("polCorsCreds").checked = !!cors.credentials;
    const mock = r.mockResponse || { enabled: false, status: 200, contentType: "application/json", body: "{}" };
    document.getElementById("polMockEnabled").checked = !!mock.enabled;
    document.getElementById("polMockStatus").value = String(mock.status || 200);
    document.getElementById("polMockType").value = mock.contentType || "application/json";
    document.getElementById("polMockBody").value = mock.body || "";
    document.getElementById("polRewrite").value = r.rewritePrefix || "";
    document.getElementById("polRemoveHdrs").value = (r.removeHeaders || []).join(", ");
    document.getElementById("polReqHdrs").value = r.customHeaders && r.customHeaders.request && Object.keys(r.customHeaders.request).length ? JSON.stringify(r.customHeaders.request) : "";
    document.getElementById("polResHdrs").value = r.customHeaders && r.customHeaders.response && Object.keys(r.customHeaders.response).length ? JSON.stringify(r.customHeaders.response) : "";
    document.getElementById("polMaxBody").value = String(r.maxBodyBytes || 0);
    document.getElementById("polTimeout").value = String(r.timeoutMs || 0);
    document.getElementById("polCacheTtl").value = String(r.cacheTtlSeconds || 0);
    const cb = r.circuitBreaker || { enabled: false, failureThreshold: 5, cooldownSec: 30 };
    document.getElementById("polCbEnabled").checked = !!cb.enabled;
    document.getElementById("polCbThreshold").value = String(cb.failureThreshold || 5);
    document.getElementById("polCbCooldown").value = String(cb.cooldownSec || 30);
    const hc = r.healthCheck || { enabled: false, path: "/", expectedStatus: 200, intervalSec: 60 };
    document.getElementById("polHcEnabled").checked = !!hc.enabled;
    document.getElementById("polHcPath").value = hc.path || "/";
    document.getElementById("polHcStatus").value = String(hc.expectedStatus || 200);
    document.getElementById("polHcInterval").value = String(hc.intervalSec || 60);
    document.getElementById("polAllowedMethods").value = (r.allowedMethods || []).join(", ");
    document.getElementById("polBlockedUa").value = (r.blockedUserAgents || []).join(", ");
    document.getElementById("polAllowedCountries").value = (r.allowedCountries || []).join(", ");
    document.getElementById("polStripQuery").value = (r.stripQuery || []).join(", ");
    document.getElementById("polRedactHdrs").value = (r.redactHeaders || []).join(", ");
    document.getElementById("polOfflineTitle").value = r.offlineTitle || "";
    document.getElementById("polAddQuery").value = r.addQuery && Object.keys(r.addQuery).length ? JSON.stringify(r.addQuery) : "";
    renderShareTokens(r);
    syncPolicyFields();
    document.getElementById("policyModal").classList.remove("hidden");
  }

  document.getElementById("polSlugRandom").addEventListener("click", () => {
    const hex = Array.from(crypto.getRandomValues(new Uint8Array(4))).map((b) => b.toString(16).padStart(2, "0")).join("");
    document.getElementById("polSlug").value = "r-" + hex;
  });

  document.getElementById("polClose").addEventListener("click", () => document.getElementById("policyModal").classList.add("hidden"));
  document.getElementById("polCancel").addEventListener("click", () => document.getElementById("policyModal").classList.add("hidden"));

  document.getElementById("polAddShare").addEventListener("click", async () => {
    const name = prompt("Share token name:", "guest");
    if (name === null) return;
    try {
      const res = await Tm.api.post("/api/v1/routes/" + activePolicyRouteId + "/share-tokens", { name: name.trim() || "guest" });
      const route = routeCache.find((x) => x.id === activePolicyRouteId);
      document.getElementById("modalTitle").textContent = "Share token created";
      document.getElementById("modalSecret").value = res.secret;
      document.getElementById("modalHint").textContent = (route ? route.publicUrl : "") + "?tmin_share=" + res.secret;
      document.getElementById("secretModal").classList.remove("hidden");
      await load();
      const refreshed = routeCache.find((x) => x.id === activePolicyRouteId);
      if (refreshed) renderShareTokens(refreshed);
    } catch (e) { Tm.toast(e.message, "err"); }
  });

  document.getElementById("polForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    let reqH = {}, resH = {}, addQ = {};
    try {
      const rawReq = document.getElementById("polReqHdrs").value.trim();
      const rawRes = document.getElementById("polResHdrs").value.trim();
      const rawAq = document.getElementById("polAddQuery").value.trim();
      if (rawReq) reqH = JSON.parse(rawReq);
      if (rawRes) resH = JSON.parse(rawRes);
      if (rawAq) addQ = JSON.parse(rawAq);
    } catch {
      Tm.toast("Custom headers and Add Query must be valid JSON objects.", "err");
      return;
    }
    const payload = {
      mode: document.getElementById("polMode").value,
      basicUser: document.getElementById("polBasicUser").value.trim(),
      allowlist: document.getElementById("polAllow").value.split(",").map((x) => x.trim()).filter(Boolean),
      denylist: document.getElementById("polDeny").value.split(",").map((x) => x.trim()).filter(Boolean),
      inspectorEnabled: document.getElementById("polInspector").checked,
      slug: document.getElementById("polSlug").value.trim() || null,
      rateLimitPerMin: Number(document.getElementById("polRateLimit").value || 0),
      paused: document.getElementById("polPaused").checked,
      offlineMessage: document.getElementById("polOfflineMsg").value.trim(),
      offlineTitle: document.getElementById("polOfflineTitle").value.trim(),
      maxBodyBytes: Number(document.getElementById("polMaxBody").value || 0),
      timeoutMs: Number(document.getElementById("polTimeout").value || 0),
      cacheTtlSeconds: Number(document.getElementById("polCacheTtl").value || 0),
      circuitBreaker: {
        enabled: document.getElementById("polCbEnabled").checked,
        failureThreshold: Number(document.getElementById("polCbThreshold").value || 5),
        cooldownSec: Number(document.getElementById("polCbCooldown").value || 30),
      },
      healthCheck: {
        enabled: document.getElementById("polHcEnabled").checked,
        path: document.getElementById("polHcPath").value.trim() || "/",
        expectedStatus: Number(document.getElementById("polHcStatus").value || 200),
        intervalSec: Number(document.getElementById("polHcInterval").value || 60),
      },
      allowedMethods: document.getElementById("polAllowedMethods").value.split(",").map((x) => x.trim().toUpperCase()).filter(Boolean),
      blockedUserAgents: document.getElementById("polBlockedUa").value.split(",").map((x) => x.trim()).filter(Boolean),
      allowedCountries: document.getElementById("polAllowedCountries").value.split(",").map((x) => x.trim().toUpperCase()).filter(Boolean),
      stripQuery: document.getElementById("polStripQuery").value.split(",").map((x) => x.trim()).filter(Boolean),
      redactHeaders: document.getElementById("polRedactHdrs").value.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean),
      addQuery: addQ,
      cors: {
        enabled: document.getElementById("polCorsEnabled").checked,
        origins: document.getElementById("polCorsOrigins").value.split(",").map((x) => x.trim()).filter(Boolean),
        methods: document.getElementById("polCorsMethods").value.split(",").map((x) => x.trim()).filter(Boolean),
        credentials: document.getElementById("polCorsCreds").checked,
      },
      mockResponse: {
        enabled: document.getElementById("polMockEnabled").checked,
        status: Number(document.getElementById("polMockStatus").value || 200),
        contentType: document.getElementById("polMockType").value.trim() || "application/json",
        body: document.getElementById("polMockBody").value,
      },
      rewritePrefix: document.getElementById("polRewrite").value.trim(),
      removeHeaders: document.getElementById("polRemoveHdrs").value.split(",").map((x) => x.trim()).filter(Boolean),
      customHeaders: { request: reqH, response: resH },
    };
    const sec = document.getElementById("polSecret").value.trim();
    if (sec) payload.secret = sec;
    try {
      await Tm.api.patch("/api/v1/routes/" + activePolicyRouteId + "/policy", payload);
      Tm.toast("Route policy saved", "ok");
      document.getElementById("policyModal").classList.add("hidden");
      load();
    } catch (err) { Tm.toast(err.message, "err"); }
  });

  function openInspModal(id) {
    const x = inspCache.find((i) => i.id === id);
    if (!x) return;
    activeInspId = id;
    document.getElementById("inspTitle").textContent = x.method + " " + x.path;
    document.getElementById("inspMeta").textContent = "Status " + x.status + " · " + x.ms + "ms · " + Tm.fmtDate(x.at) + " · IP " + x.clientIp;
    document.getElementById("inspReqH").textContent = JSON.stringify(x.reqHeaders, null, 2);
    document.getElementById("inspReqB").textContent = x.reqPreview || "(empty)";
    document.getElementById("inspResH").textContent = JSON.stringify(x.resHeaders, null, 2);
    document.getElementById("inspResB").textContent = x.resPreview || "(empty)";
    document.getElementById("inspEditMethod").value = x.method;
    document.getElementById("inspEditPath").value = x.path;
    document.getElementById("inspEditHeaders").value = "";
    document.getElementById("inspEditBody").value = x.reqPreview && !x.reqPreview.startsWith("[binary ") ? x.reqPreview : "";
    document.getElementById("inspSaveBookmarkBtn").setAttribute("data-insp-id", x.id);
    document.getElementById("inspDiffBox").classList.add("hidden");
    document.getElementById("inspModal").classList.remove("hidden");
  }
  document.getElementById("inspModalClose").addEventListener("click", () => document.getElementById("inspModal").classList.add("hidden"));
  document.getElementById("inspCurlBtn").addEventListener("click", () => {
    const item = inspCache.find((i) => i.id === activeInspId);
    if (item) Tm.copy(buildCurl(item));
  });
  document.getElementById("inspExportHar").addEventListener("click", () => {
    location.href = "/api/v1/inspector/export";
  });
  document.getElementById("inspReplayBtn").addEventListener("click", async () => {
    let hdrOverride = undefined;
    const rawH = document.getElementById("inspEditHeaders").value.trim();
    if (rawH) {
      try { hdrOverride = JSON.parse(rawH); }
      catch { Tm.toast("Replay headers must be valid JSON object.", "err"); return; }
    }
    try {
      const r = await Tm.api.post("/api/v1/inspector/requests/" + activeInspId + "/replay", {
        method: document.getElementById("inspEditMethod").value,
        path: document.getElementById("inspEditPath").value.trim() || "/",
        ...(hdrOverride ? { headers: hdrOverride } : {}),
        body: document.getElementById("inspEditBody").value,
      });
      const rep = r.replay || r.replayed;
      const diffEl = document.getElementById("inspDiffBox");
      diffEl.textContent = "Replay HTTP " + rep.status + " (was " + (rep.origStatus ?? "?") + ") · " + (rep.durationMs ?? rep.ms) + "ms · bodyChanged=" + !!rep.bodyChanged + "\n" + (rep.bodyPreview ?? rep.preview ?? "");
      diffEl.classList.remove("hidden");
      Tm.toast("Replayed → HTTP " + rep.status, "ok");
      loadInspector();
    } catch (e) { Tm.toast(e.message, "err"); }
  });
  document.getElementById("inspRefresh").addEventListener("click", () => loadInspector().catch((e) => Tm.toast(e.message, "err")));
  document.getElementById("inspMethod").addEventListener("change", () => loadInspector().catch(() => {}));
  document.getElementById("inspStatus").addEventListener("change", () => loadInspector().catch(() => {}));
  document.getElementById("inspSearch").addEventListener("input", () => loadInspector().catch(() => {}));
  document.getElementById("inspClear").addEventListener("click", async () => {
    if (!confirm("Clear all captured requests?")) return;
    await Tm.api.del("/api/v1/inspector/requests");
    Tm.toast("Inspector cleared", "ok");
    loadInspector();
  });

  const rcModal = document.getElementById("routeCreateModal");
  const rcMode = document.getElementById("rcMode");
  rcMode.addEventListener("change", () => {
    document.getElementById("rcSlugWrap").classList.toggle("hidden", rcMode.value !== "custom");
  });
  document.getElementById("reserveSlotBtn").addEventListener("click", () => {
    document.getElementById("rcSlug").value = "";
    document.getElementById("rcSlot").value = "";
    rcMode.value = "standard";
    document.getElementById("rcSlugWrap").classList.add("hidden");
    rcModal.classList.remove("hidden");
  });
  document.getElementById("rcClose").addEventListener("click", () => rcModal.classList.add("hidden"));
  document.getElementById("rcCancel").addEventListener("click", () => rcModal.classList.add("hidden"));
  document.getElementById("rcForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const m = rcMode.value;
    const rawSlot = document.getElementById("rcSlot").value.trim();
    const body = {};
    if (rawSlot) body.slot = Number(rawSlot);
    if (m === "custom") body.slug = document.getElementById("rcSlug").value.trim();
    else if (m === "random") body.random = true;
    else if (!rawSlot) body.slot = 1;
    try {
      const r = await Tm.api.post("/api/v1/routes", body);
      Tm.toast("Route reserved: " + (r.route.aliasUrl || r.route.path), "ok");
      rcModal.classList.add("hidden");
      load();
    } catch (err) { Tm.toast(err.message, "err"); }
  });

  document.getElementById("hookForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = document.getElementById("hookUrl").value.trim();
    const events = Array.from(document.querySelectorAll(".hook-ev:checked")).map((c) => c.value);
    try {
      const r = await Tm.api.post("/api/v1/webhooks", { url, events });
      document.getElementById("hookUrl").value = "";
      document.getElementById("modalTitle").textContent = "Webhook created";
      document.getElementById("modalSecret").value = r.secret;
      document.getElementById("modalHint").textContent = "Verify HMAC-SHA256 via X-Tmin-Signature header";
      document.getElementById("secretModal").classList.remove("hidden");
      loadWebhooks();
    } catch (err) { Tm.toast(err.message, "err"); }
  });

  // Token creation
  document.getElementById("tokenForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("tokenName").value.trim() || "web-token";
    const days = document.getElementById("tokenDays").value;
    const scopes = Array.from(document.querySelectorAll(".tok-scope:checked")).map((c) => c.value);
    const btn = document.getElementById("tokenCreateBtn");
    btn.disabled = true;
    btn.textContent = "Generating…";
    try {
      const body = { name, scopes: scopes.length ? scopes : ["tunnel", "api"] };
      if (days) body.expiresInDays = Number(days);
      const r = await Tm.api.post("/api/v1/tokens", body);
      document.getElementById("tokenName").value = "";
      document.getElementById("tokenSecret").value = r.secret;
      document.getElementById("tokenSecretWrap").classList.remove("hidden");
      document.getElementById("modalTitle").textContent = "Token created";
      document.getElementById("modalSecret").value = r.secret;
      document.getElementById("modalHint").textContent = "$ tmin login --token <secret>";
      document.getElementById("secretModal").classList.remove("hidden");
      load();
    } catch (err) {
      Tm.toast(err.message, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "Generate token";
    }
  });

  const hideModal = () => {
    document.getElementById("secretModal").classList.add("hidden");
    document.getElementById("tokenSecretWrap").classList.add("hidden");
  };
  document.getElementById("modalClose").addEventListener("click", hideModal);
  document.getElementById("modalDone").addEventListener("click", hideModal);
  document.getElementById("tokenSecretClose").addEventListener("click", () => {
    document.getElementById("tokenSecretWrap").classList.add("hidden");
  });
  document.getElementById("secretModal").addEventListener("click", (e) => {
    if (e.target === e.currentTarget) hideModal();
  });

  document.getElementById("pwForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("pwBtn");
    btn.disabled = true;
    try {
      await Tm.api.post("/api/v1/auth/change-password", {
        currentPassword: document.getElementById("currentPw").value,
        newPassword: document.getElementById("newPw").value,
      });
      Tm.toast("Password changed", "ok");
      document.getElementById("currentPw").value = "";
      document.getElementById("newPw").value = "";
    } catch (err) {
      Tm.toast(err.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("totpSetupBtn").addEventListener("click", async () => {
    try {
      const r = await Tm.api.post("/api/v1/auth/totp/setup", {});
      document.getElementById("totpSecretOut").value = r.secret;
      document.getElementById("totpSetupBox").classList.remove("hidden");
    } catch (e) { Tm.toast(e.message, "err"); }
  });
  document.getElementById("totpVerifyForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await Tm.api.post("/api/v1/auth/totp/verify", { code: document.getElementById("totpVerifyCode").value.trim() });
      document.getElementById("totpVerifyCode").value = "";
      document.getElementById("totpSetupBox").classList.add("hidden");
      Tm.toast("2FA enabled", "ok");
      load();
    } catch (err) { Tm.toast(err.message, "err"); }
  });
  document.getElementById("totpDisableForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await Tm.api.post("/api/v1/auth/totp/disable", { code: document.getElementById("totpDisableCode").value.trim() });
      document.getElementById("totpDisableCode").value = "";
      Tm.toast("2FA disabled", "ok");
      load();
    } catch (err) { Tm.toast(err.message, "err"); }
  });
  document.getElementById("emailForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await Tm.api.patch("/api/v1/me", { email: document.getElementById("profileEmail").value.trim() });
      Tm.toast("Email updated", "ok");
      load();
    } catch (err) { Tm.toast(err.message, "err"); }
  });
  document.getElementById("exportDataBtn").addEventListener("click", () => {
    location.href = "/api/v1/me/export";
  });

  if (window.TmWave2) window.TmWave2.bind(() => routeCache, load);
  if (window.TmAnalytics) {
    window.TmAnalytics.initNotifications();
    window.TmAnalytics.initShortcutsModal();
  }
  load();
})();
