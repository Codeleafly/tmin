/* Shared Analytics 24h Traffic Renderer, Notification Bell Drawer, and Keyboard Shortcuts (?) */
"use strict";

(function () {
  const esc = Tm.esc;

  function renderAnalytics(containerId, analytics) {
    const el = document.getElementById(containerId);
    if (!el || !analytics) return;
    const s = analytics.summary || { totalRequests: 0, totalErrors: 0, totalUpBytes: 0, totalDownBytes: 0 };
    const sc = analytics.statusClasses || { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 };
    const lat = analytics.latency || { p50: 0, p95: 0, avg: 0 };
    const buckets = analytics.hourlyBuckets || [];
    const maxReq = Math.max(1, ...buckets.map((b) => b.requests || 0));

    const barsHtml = buckets.map((b) => {
      const h = Math.max(4, Math.round(((b.requests || 0) / maxReq) * 56));
      const err = b.errors > 0;
      const hr = (b.hour || "").slice(11, 13);
      return '<div class="flex flex-1 flex-col items-center gap-1" title="' + esc(b.hour) + ": " + b.requests + " reqs (" + b.errors + ' err)">' +
        '<div class="flex h-14 w-full items-end"><div class="w-full rounded-t ' + (err ? "bg-amber-400/80" : "bg-brand-400/80") + '" style="height:' + h + 'px"></div></div>' +
        '<span class="text-[9px] text-slate-500">' + (Number(hr) % 4 === 0 ? esc(hr) : "") + "</span>" +
        "</div>";
    }).join("");

    const topHtml = (analytics.topPaths || []).slice(0, 5).map((p) =>
      '<div class="flex items-center justify-between gap-2 text-xs py-1 border-b border-white/5 last:border-0">' +
      '<span class="truncate font-mono text-slate-200">' + esc(p.path) + "</span>" +
      '<span class="shrink-0 text-slate-400">' + p.count + " reqs · " + p.avgMs + "ms</span>" +
      "</div>"
    ).join("") || '<div class="text-xs text-slate-500">No requests logged yet.</div>';

    el.innerHTML =
      '<div class="grid gap-3 sm:grid-cols-4">' +
        '<div class="rounded-2xl border border-white/10 bg-[#0b1116]/60 p-3"><div class="text-lg font-bold text-white">' + s.totalRequests + '</div><div class="text-xs text-slate-500">total requests (' + s.totalErrors + ' errors)</div></div>' +
        '<div class="rounded-2xl border border-white/10 bg-[#0b1116]/60 p-3"><div class="text-lg font-bold text-brand-300">' + lat.p50 + 'ms <span class="text-xs font-normal text-slate-400">/ p95 ' + lat.p95 + 'ms</span></div><div class="text-xs text-slate-500">latency (avg ' + lat.avg + 'ms)</div></div>' +
        '<div class="rounded-2xl border border-white/10 bg-[#0b1116]/60 p-3"><div class="text-lg font-bold text-white">' + Tm.fmtBytes((s.totalUpBytes || 0) + (s.totalDownBytes || 0)) + '</div><div class="text-xs text-slate-500">cumulative route traffic</div></div>' +
        '<div class="rounded-2xl border border-white/10 bg-[#0b1116]/60 p-3 flex flex-wrap items-center gap-1.5">' +
          '<span class="badge ok">2xx: ' + sc["2xx"] + "</span>" +
          '<span class="badge muted">3xx: ' + sc["3xx"] + "</span>" +
          '<span class="badge warn">4xx: ' + sc["4xx"] + "</span>" +
          '<span class="badge err">5xx: ' + sc["5xx"] + "</span>" +
        "</div>" +
      "</div>" +
      '<div class="mt-4 grid gap-4 lg:grid-cols-[2fr_1fr]">' +
        '<div class="rounded-2xl border border-white/10 bg-[#0b1116]/60 p-4"><div class="mb-2 text-xs font-medium text-slate-400">Last 24h Traffic (hourly UTC)</div><div class="flex items-end gap-1">' + barsHtml + "</div></div>" +
        '<div class="rounded-2xl border border-white/10 bg-[#0b1116]/60 p-4"><div class="mb-2 text-xs font-medium text-slate-400">Top Paths</div>' + topHtml + "</div>" +
      "</div>";
  }

  async function refreshNotifications() {
    const badge = document.getElementById("notifBadge");
    const listEl = document.getElementById("notifList");
    if (!badge && !listEl) return;
    try {
      const r = await Tm.api.get("/api/v1/me/notifications");
      const count = r.unreadCount || 0;
      if (badge) {
        badge.textContent = String(count);
        badge.classList.toggle("hidden", count === 0);
      }
      if (listEl) {
        const items = r.notifications || [];
        listEl.innerHTML = items.length
          ? items.map((n) =>
              '<div class="rounded-2xl border ' + (n.read ? "border-white/10 bg-[#0b1116]/40" : "border-brand-400/40 bg-emerald-500/10") + ' p-3 text-xs">' +
              '<div class="flex items-center justify-between gap-2"><span class="font-semibold text-white">' + esc(n.title) + '</span><span class="text-slate-500">' + esc(Tm.fmtAgo(n.createdAt)) + "</span></div>" +
              '<div class="mt-1 text-slate-300">' + esc(n.message) + "</div>" +
              "</div>"
            ).join("")
          : '<div class="py-6 text-center text-xs text-slate-500">No notifications yet.</div>';
      }
    } catch (_) {}
  }

  function initNotifications() {
    const btn = document.getElementById("notifBtn");
    const drawer = document.getElementById("notifModal");
    const closeBtn = document.getElementById("notifClose");
    const markAll = document.getElementById("notifMarkAll");
    if (btn && drawer) {
      btn.addEventListener("click", () => {
        drawer.classList.remove("hidden");
        refreshNotifications();
      });
    }
    if (closeBtn && drawer) closeBtn.addEventListener("click", () => drawer.classList.add("hidden"));
    if (drawer) drawer.addEventListener("click", (e) => { if (e.target === drawer) drawer.classList.add("hidden"); });
    if (markAll) {
      markAll.addEventListener("click", async () => {
        try {
          await Tm.api.post("/api/v1/me/notifications/read", { all: true });
          refreshNotifications();
        } catch (e) { Tm.toast(e.message, "err"); }
      });
    }
    refreshNotifications();
  }

  function initShortcutsModal() {
    const modal = document.getElementById("shortcutsModal");
    const btn = document.getElementById("shortcutsBtn");
    const close = document.getElementById("shortcutsClose");
    if (!modal) return;
    const toggle = (show) => modal.classList.toggle("hidden", show === false);
    if (btn) btn.addEventListener("click", () => toggle(true));
    if (close) close.addEventListener("click", () => toggle(false));
    modal.addEventListener("click", (e) => { if (e.target === modal) toggle(false); });
    document.addEventListener("keydown", (e) => {
      const tag = (e.target && e.target.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "?" && !e.ctrlKey && !e.metaKey) {
        e.preventDefault();
        modal.classList.toggle("hidden");
      } else if (e.key === "Escape" && !modal.classList.contains("hidden")) {
        toggle(false);
      }
    });
  }

  window.TmAnalytics = { renderAnalytics: renderAnalytics, initNotifications: initNotifications, refreshNotifications: refreshNotifications, initShortcutsModal: initShortcutsModal };
})();
