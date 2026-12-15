/* Dashboard Command Palette (/ or Cmd+K / Ctrl+K). */
"use strict";

(function () {
  const esc = Tm.esc;
  const ACTIONS = [
    { id: "jump-tunnels", label: "Jump to Tunnels", hint: "section", run: () => scrollToEl("#tunnelRows") },
    { id: "jump-routes", label: "Jump to Route Slots & Policies", hint: "section", run: () => scrollToEl("#routeBox") },
    { id: "jump-inspector", label: "Jump to Request Inspector", hint: "section", run: () => scrollToEl("#inspector") },
    { id: "jump-webhooks", label: "Jump to Webhooks", hint: "section", run: () => scrollToEl("#webhooks") },
    { id: "jump-tokens", label: "Jump to API Tokens", hint: "section", run: () => scrollToEl("#api-tokens") },
    { id: "jump-security", label: "Jump to Security & 2FA", hint: "section", run: () => scrollToEl("#securitySection") },
    { id: "act-new-route", label: "New Route / Custom or Random URL", hint: "action", run: () => clickEl("#reserveSlotBtn") },
    { id: "act-har", label: "Export Inspector as HAR 1.2", hint: "download", run: () => clickEl("#inspExportHar") },
    { id: "act-export", label: "Export My Account Data (JSON)", hint: "download", run: () => clickEl("#exportDataBtn") },
    { id: "act-2fa", label: "Setup / Manage 2FA (TOTP)", hint: "security", run: () => scrollToEl("#securitySection") },
    { id: "nav-chat", label: "Open Collaboration Chat", hint: "/chat", run: () => { location.href = "/chat"; } },
    { id: "nav-admin", label: "Open Admin Console", hint: "/admin", run: () => { location.href = "/admin"; } },
    { id: "nav-docs", label: "Open Documentation", hint: "/docs", run: () => { location.href = "/docs"; } },
    { id: "nav-openapi", label: "View OpenAPI Spec", hint: "/openapi.json", run: () => { location.href = "/openapi.json"; } },
  ];

  let selected = 0;
  let filtered = ACTIONS.slice();

  function scrollToEl(sel) {
    const el = document.querySelector(sel);
    if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  function clickEl(sel) {
    const el = document.querySelector(sel);
    if (el) el.click();
  }

  function render() {
    const list = document.getElementById("cmdList");
    if (!list) return;
    if (!filtered.length) {
      list.innerHTML = '<div class="px-4 py-6 text-center text-xs text-slate-500">No matching commands.</div>';
      return;
    }
    if (selected >= filtered.length) selected = 0;
    list.innerHTML = filtered.map((a, idx) =>
      '<button type="button" data-cmd-idx="' + idx + '" class="flex w-full items-center justify-between rounded-xl px-3.5 py-2.5 text-left text-sm ' +
      (idx === selected ? "bg-emerald-500/20 text-brand-300" : "text-slate-200 hover:bg-white/[0.06]") + '">' +
      "<span>" + esc(a.label) + "</span>" +
      '<span class="code text-[11px] text-slate-400">' + esc(a.hint) + "</span></button>"
    ).join("");
    list.querySelectorAll("[data-cmd-idx]").forEach((b) =>
      b.addEventListener("click", () => runIdx(Number(b.getAttribute("data-cmd-idx"))))
    );
  }

  function runIdx(i) {
    const item = filtered[i];
    closePalette();
    if (item) item.run();
  }

  function openPalette() {
    const modal = document.getElementById("cmdModal");
    const inp = document.getElementById("cmdInput");
    if (!modal || !inp) return;
    modal.classList.remove("hidden");
    inp.value = "";
    filtered = ACTIONS.slice();
    selected = 0;
    render();
    setTimeout(() => inp.focus(), 10);
  }

  function closePalette() {
    const modal = document.getElementById("cmdModal");
    if (modal) modal.classList.add("hidden");
  }

  document.addEventListener("DOMContentLoaded", () => {
    const btn = document.getElementById("cmdBtn");
    const modal = document.getElementById("cmdModal");
    const inp = document.getElementById("cmdInput");
    if (btn) btn.addEventListener("click", openPalette);
    if (modal) modal.addEventListener("click", (e) => { if (e.target === modal) closePalette(); });
    if (inp) {
      inp.addEventListener("input", () => {
        const q = inp.value.trim().toLowerCase();
        filtered = q ? ACTIONS.filter((a) => a.label.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q)) : ACTIONS.slice();
        selected = 0;
        render();
      });
      inp.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") { e.preventDefault(); selected = (selected + 1) % Math.max(1, filtered.length); render(); }
        else if (e.key === "ArrowUp") { e.preventDefault(); selected = (selected - 1 + Math.max(1, filtered.length)) % Math.max(1, filtered.length); render(); }
        else if (e.key === "Enter") { e.preventDefault(); runIdx(selected); }
        else if (e.key === "Escape") { e.preventDefault(); closePalette(); }
      });
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openPalette();
      return;
    }
    const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
    if (e.key === "/" && tag !== "input" && tag !== "textarea" && tag !== "select") {
      e.preventDefault();
      openPalette();
    } else if (e.key === "Escape") {
      closePalette();
    }
  });
})();
