/* Real-time multi-room chat page logic (WebSocket + REST fallback). */
"use strict";

(function () {
  const esc = Tm.esc;
  let me = null;
  let activeRoom = "general";
  let rooms = ["general"];
  let messages = [];
  let ws = null;
  let reconnectTimer = null;

  function logout() {
    Tm.api.post("/api/v1/auth/logout").catch(() => {}).finally(() => location.replace("/login"));
  }
  document.getElementById("logoutBtn").addEventListener("click", logout);
  document.getElementById("logoutBtnMobile").addEventListener("click", logout);

  function setWsBadge(text, cls) {
    const el = document.getElementById("wsState");
    el.textContent = text;
    el.className = "badge " + cls;
  }

  function renderRooms() {
    const box = document.getElementById("roomList");
    box.innerHTML = rooms.map((r) => {
      const active = r === activeRoom;
      return '<button type="button" data-room="' + esc(r) + '" class="flex w-full items-center justify-between rounded-xl px-3 py-2 text-left text-sm ' +
        (active ? "bg-emerald-500/15 font-medium text-brand-300" : "text-slate-300 hover:bg-white/[0.06]") + '">' +
        "<span>" + esc(r) + "</span></button>";
    }).join("");
    box.querySelectorAll("[data-room]").forEach((b) =>
      b.addEventListener("click", () => switchRoom(b.getAttribute("data-room")))
    );
  }

  function renderMessages() {
    const feed = document.getElementById("chatFeed");
    if (!messages.length) {
      feed.innerHTML = '<div class="py-10 text-center text-sm text-slate-500">No messages in ' + esc(activeRoom) + " yet. Say hello!</div>";
      return;
    }
    feed.innerHTML = messages.map((m) => {
      const canDel = me && (m.userId === me.id || me.role === "admin");
      return '<div class="group flex items-start justify-between gap-3 rounded-2xl border border-white/[0.06] bg-[#0b1116]/60 px-4 py-2.5">' +
        '<div class="min-w-0 flex-1">' +
        '<div class="flex items-center gap-2 text-xs">' +
        '<span class="font-semibold text-white">' + esc(m.username) + "</span>" +
        (m.role === "admin" ? '<span class="badge warn">admin</span>' : "") +
        '<span class="text-slate-500">' + esc(Tm.fmtDate(m.at)) + "</span>" +
        "</div>" +
        '<div class="mt-1 whitespace-pre-wrap break-words text-sm text-slate-200">' + esc(m.text) + "</div>" +
        "</div>" +
        (canDel ? '<button type="button" data-del-msg="' + esc(m.id) + '" class="btn-danger shrink-0 opacity-75 hover:opacity-100">Delete</button>' : "") +
        "</div>";
    }).join("");
    feed.scrollTop = feed.scrollHeight;
    feed.querySelectorAll("[data-del-msg]").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          await Tm.api.del("/api/v1/chat/messages/" + b.getAttribute("data-del-msg"));
        } catch (e) { Tm.toast(e.message, "err"); }
      })
    );
  }

  function switchRoom(next) {
    if (!next) return;
    activeRoom = next;
    if (!rooms.includes(next)) rooms.push(next);
    document.getElementById("activeRoomTitle").textContent = activeRoom;
    renderRooms();
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "join", room: activeRoom }));
    } else {
      loadHistoryRest().catch(() => {});
    }
  }

  async function loadHistoryRest() {
    const r = await Tm.api.get("/api/v1/chat/messages?room=" + encodeURIComponent(activeRoom));
    messages = r.messages || [];
    if (Array.isArray(r.rooms)) rooms = r.rooms;
    if (!rooms.includes(activeRoom)) rooms.push(activeRoom);
    renderRooms();
    renderMessages();
  }

  function connectWs() {
    if (ws && ws.readyState <= 1) return;
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const url = proto + "//" + location.host + "/api/v1/chat/ws?room=" + encodeURIComponent(activeRoom);
    setWsBadge("connecting…", "muted");
    ws = new WebSocket(url);
    ws.onopen = () => setWsBadge("live", "ok");
    ws.onmessage = (ev) => {
      try {
        const f = JSON.parse(ev.data);
        if (f.type === "history") {
          messages = f.messages || [];
          if (Array.isArray(f.rooms)) rooms = f.rooms;
          if (!rooms.includes(activeRoom)) rooms.push(activeRoom);
          renderRooms();
          renderMessages();
        } else if (f.type === "message" && f.message) {
          if (f.message.room === activeRoom && !messages.some((x) => x.id === f.message.id)) {
            messages.push(f.message);
            renderMessages();
          }
        } else if (f.type === "delete") {
          messages = messages.filter((x) => x.id !== f.id);
          renderMessages();
        } else if (f.type === "presence") {
          const list = f.users || [];
          document.getElementById("presenceList").innerHTML = list.length
            ? list.map((u) => '<span class="badge ok">' + esc(u) + "</span>").join("")
            : '<span class="text-slate-500">Only you</span>';
        }
      } catch (_) { /* ignore */ }
    };
    ws.onclose = () => {
      setWsBadge("reconnecting…", "warn");
      clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(connectWs, 3000);
    };
    ws.onerror = () => setWsBadge("offline", "err");
  }

  document.getElementById("joinRoomForm").addEventListener("submit", (e) => {
    e.preventDefault();
    let v = document.getElementById("customRoom").value.trim().toLowerCase();
    if (!v) return;
    if (v !== "general" && !v.startsWith("#")) v = "#" + v;
    document.getElementById("customRoom").value = "";
    switchRoom(v);
  });

  document.getElementById("refreshChatBtn").addEventListener("click", () => {
    loadHistoryRest().catch((e) => Tm.toast(e.message, "err"));
  });

  document.getElementById("chatForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = document.getElementById("chatInput");
    const text = inp.value.trim();
    if (!text) return;
    inp.value = "";
    if (ws && ws.readyState === 1) {
      ws.send(JSON.stringify({ type: "message", room: activeRoom, text }));
    } else {
      try {
        await Tm.api.post("/api/v1/chat/messages", { room: activeRoom, text });
        await loadHistoryRest();
      } catch (err) { Tm.toast(err.message, "err"); }
    }
  });

  async function init() {
    me = await Tm.requireAuth("/chat");
    if (!me) return;
    document.getElementById("navUser").textContent = me.username + (me.role === "admin" ? " · admin" : "");
    document.getElementById("navUserMobile").textContent = "Signed in as " + me.username;
    await loadHistoryRest();
    connectWs();
  }

  init();
})();
