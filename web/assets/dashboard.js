/* Dashboard page logic: account, tunnels, usage, route policies, inspector + replay, webhooks, tokens, sessions. */
"use strict";

(function () {
  const esc = Tm.esc;
  let routeCache = [];
  let inspCache = [];
  let activePolicyRouteId = null;
  let activeInspId = null;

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

  async function loadInspector() {
    const q = new URLSearchParams({ limit: "30" });
    const m = document.getElementById("inspMethod").value;
    const s = document.getElementById("inspSearch").value.trim();
    if (m) q.set("method", m);
    if (s) q.set("search", s);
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
          '<td class="text-right"><button class="btn-ghost btn-sm" data-insp="' + esc(x.id) + '">View</button></td>' +
          "</tr>"
        ).join("")
      : '<tr><td colspan="7" class="py-6 text-center text-slate-500">No captured requests yet (enable Inspector in a route\'s Policy).</td></tr>';
    document.querySelectorAll("[data-insp]").forEach((b) =>
      b.addEventListener("click", () => openInspModal(b.getAttribute("data-insp")))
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
          '<td class="text-right whitespace-nowrap"><button class="btn-ghost btn-sm" data-test-hook="' + esc(h.id) + '">Test</button> <button class="btn-danger" data-del-hook="' + esc(h.id) + '">Delete</button></td>' +
          "</tr>"
        ).join("")
      : '<tr><td colspan="5" class="py-5 text-center text-slate-500">No webhooks configured.</td></tr>';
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

    document.getElementById("navUser").textContent = user.username + (user.role === "admin" ? " · admin" : "");
    document.getElementById("navUserMobile").textContent = "Signed in as " + user.username + (user.role === "admin" ? " (admin)" : "");
    document.getElementById("headerBase").textContent = user.baseUrl;

    const [tunnels, usageRes, routes, tokens, sessions] = await Promise.all([
      Tm.api.get("/api/v1/me/tunnels"),
      Tm.api.get("/api/v1/me/usage"),
      Tm.api.get("/api/v1/me/routes"),
      Tm.api.get("/api/v1/tokens"),
      Tm.api.get("/api/v1/sessions"),
    ]);
    routeCache = routes.routes || [];

    const liveCount = tunnels.tunnels.filter((t) => t.status === "online").length;
    const maxT = user.maxTunnels < 0 ? "∞" : user.maxTunnels;
    document.getElementById("kpis").innerHTML =
      '<div class="card p-5"><div class="text-2xl font-bold text-white">' + liveCount + ' <span class="text-base font-normal text-slate-500">/ ' + maxT + '</span></div><div class="mt-1 text-xs text-slate-500">live tunnels</div></div>' +
      '<div class="card p-5"><div class="text-2xl font-bold text-white">' + routeCache.length + ' <span class="text-base font-normal text-slate-500">/ 3</span></div><div class="mt-1 text-xs text-slate-500">route slots allocated</div></div>' +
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
      return '<div class="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-white/10 bg-[#0b1116]/60 px-4 py-3">' +
        '<div class="min-w-0"><div class="flex flex-wrap items-center gap-2"><span class="code">' + esc(r.path) + "</span>" +
        '<span class="badge ' + (pMode === "public" ? "muted" : "ok") + '">' + esc(pMode) + "</span>" +
        (r.inspectorEnabled ? '<span class="badge warn">inspector</span>' : "") + "</div>" +
        '<div class="mt-1 text-xs text-slate-500">slot ' + r.slot + " · " + (r.online ? '<span class="text-brand-300">online</span>' : "offline") + "</div></div>" +
        '<div class="flex shrink-0 flex-wrap gap-1.5">' +
        '<button class="btn-ghost btn-sm" data-policy="' + esc(r.id) + '">Policy</button>' +
        '<button class="btn-ghost btn-sm" data-copy-text="' + esc(r.publicUrl) + '">Copy</button>' +
        (r.online ? "" : '<button class="btn-danger" data-release="' + esc(r.id) + '">Release</button>') +
        "</div></div>";
    }).join("");
    document.getElementById("routeBox").innerHTML =
      (routeHtml || '<p class="text-sm text-slate-500">No route slots allocated yet.</p>') +
      '<div class="border-t border-white/10 pt-3 text-xs text-slate-500">' +
      "Free slots: " + (routes.availableSlots.length ? routes.availableSlots.map((s) => "slot " + s).join(", ") : "none") +
      " — allocate with <span class='code'>tmin http 3000 --slot 2</span></div>";

    document.getElementById("tokenRows").innerHTML = tokens.tokens.length
      ? tokens.tokens.map((t) =>
          "<tr>" +
          '<td class="text-slate-200">' + esc(t.name) + "</td>" +
          '<td><span class="code">' + esc(t.prefix) + "…</span></td>" +
          '<td class="text-xs text-slate-400">' + esc(Tm.fmtDate(t.createdAt)) + "</td>" +
          '<td class="text-xs text-slate-400">' + esc(t.lastUsedAt ? Tm.fmtAgo(t.lastUsedAt) : "never") + "</td>" +
          '<td class="text-xs text-slate-400">' + (t.expiresAt ? esc(Tm.fmtDate(t.expiresAt)) : '<span class="badge muted">never</span>') + "</td>" +
          '<td class="text-right"><button class="btn-danger" data-revoke="' + esc(t.id) + '">Revoke</button></td>' +
          "</tr>"
        ).join("")
      : '<tr><td colspan="6" class="py-6 text-center text-slate-500">No tokens yet.</td></tr>';

    document.getElementById("sessionRows").innerHTML = sessions.sessions.map((s) =>
      "<tr>" +
      '<td><span class="code">' + esc(s.ip) + "</span></td>" +
      '<td class="max-w-[260px] truncate text-xs text-slate-400">' + esc(s.ua || "—") + "</td>" +
      '<td class="text-xs text-slate-400">' + esc(Tm.fmtDate(s.expiresAt)) + "</td>" +
      '<td class="text-right"><button class="btn-danger" data-revoke-session="' + esc(s.id) + '">Revoke</button></td>' +
      "</tr>"
    ).join("");

    bindRowActions();
    await Promise.all([loadInspector(), loadWebhooks()]);
  }

  function bindRowActions() {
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
    document.getElementById("polReqHdrs").value = r.customHeaders && r.customHeaders.request && Object.keys(r.customHeaders.request).length ? JSON.stringify(r.customHeaders.request) : "";
    document.getElementById("polResHdrs").value = r.customHeaders && r.customHeaders.response && Object.keys(r.customHeaders.response).length ? JSON.stringify(r.customHeaders.response) : "";
    renderShareTokens(r);
    syncPolicyFields();
    document.getElementById("policyModal").classList.remove("hidden");
  }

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
    let reqH = {}, resH = {};
    try {
      const rawReq = document.getElementById("polReqHdrs").value.trim();
      const rawRes = document.getElementById("polResHdrs").value.trim();
      if (rawReq) reqH = JSON.parse(rawReq);
      if (rawRes) resH = JSON.parse(rawRes);
    } catch {
      Tm.toast("Custom headers must be valid JSON objects.", "err");
      return;
    }
    const payload = {
      mode: document.getElementById("polMode").value,
      basicUser: document.getElementById("polBasicUser").value.trim(),
      allowlist: document.getElementById("polAllow").value.split(",").map((x) => x.trim()).filter(Boolean),
      inspectorEnabled: document.getElementById("polInspector").checked,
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
    document.getElementById("inspModal").classList.remove("hidden");
  }
  document.getElementById("inspModalClose").addEventListener("click", () => document.getElementById("inspModal").classList.add("hidden"));
  document.getElementById("inspReplayBtn").addEventListener("click", async () => {
    try {
      const r = await Tm.api.post("/api/v1/inspector/requests/" + activeInspId + "/replay", {});
      Tm.toast("Replayed → HTTP " + r.replayed.status + " (" + r.replayed.ms + "ms)", "ok");
      document.getElementById("inspModal").classList.add("hidden");
      loadInspector();
    } catch (e) { Tm.toast(e.message, "err"); }
  });
  document.getElementById("inspRefresh").addEventListener("click", () => loadInspector().catch((e) => Tm.toast(e.message, "err")));
  document.getElementById("inspMethod").addEventListener("change", () => loadInspector().catch(() => {}));
  document.getElementById("inspSearch").addEventListener("input", () => loadInspector().catch(() => {}));
  document.getElementById("inspClear").addEventListener("click", async () => {
    if (!confirm("Clear all captured requests?")) return;
    await Tm.api.del("/api/v1/inspector/requests");
    Tm.toast("Inspector cleared", "ok");
    loadInspector();
  });

  document.getElementById("reserveSlotBtn").addEventListener("click", async () => {
    const slot = Number(prompt("Reserve slot (1, 2, or 3):", "1"));
    if (![1, 2, 3].includes(slot)) return;
    try { await Tm.api.post("/api/v1/routes", { slot }); Tm.toast("Slot " + slot + " reserved", "ok"); load(); }
    catch (e) { Tm.toast(e.message, "err"); }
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
    const btn = document.getElementById("tokenCreateBtn");
    btn.disabled = true;
    btn.textContent = "Generating…";
    try {
      const body = { name };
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

  load();
})();
