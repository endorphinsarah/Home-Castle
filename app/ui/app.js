// Home Castle UI. All dynamic text goes through textContent (no HTML-injection APIs are used), so device names or model text cannot inject markup.
"use strict";
const TOKEN = window.HH_TOKEN || new URLSearchParams(location.hash.slice(1)).get("t") || (document.querySelector('meta[name="hh-session"]') || {}).content || "";
history.replaceState(null, "", location.pathname);   // drop the token from the visible URL
function hhLog(event, detail) { if (window.hhClientLog) window.hhClientLog(event, detail); }
function hhShowBootError(text) { if (window.hhShowBootError) window.hhShowBootError(text); }
function hhHideBootError() { const b = $("booterror"); if (b) b.className = "card hidden"; }
let state = null, lastHistoryLen = -1, lastChipKey = "", lastError = null, overlay = null, overlayData = null;
let approvalBusy = false, nextBusy = false, homeBusy = false;
const localNotes = [], openTech = new Set(), explained = {}, cardKeys = {}, spotDraft = {}, notSure = new Set();
const $ = (id) => document.getElementById(id);

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (props) for (const [k, v] of Object.entries(props)) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e[k] = v;
    else if (v !== null && v !== undefined && v !== false) e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids) { if (k === null || k === undefined || k === false) continue; e.append(k instanceof Node ? k : document.createTextNode(String(k))); }
  return e;
}
async function api(path, body) {
  const opt = { headers: { "X-HH-Token": TOKEN } };
  if (body !== undefined) { opt.method = "POST"; opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  let r;
  try {
    r = await fetch(path, opt);
  } catch (e) {
    hhLog("fetch_failed", path + " " + ((e && e.message) || e));
    throw e;
  }
  let j = {};
  try { j = await r.json(); } catch (e) {
    hhLog("fetch_bad_json", path + " status=" + r.status);
    throw e;
  }
  if (!r.ok) {
    hhLog("fetch_http_error", path + " status=" + r.status + " " + (j.error || r.statusText));
    const e = new Error(j.error || r.statusText); e.friendly = j.friendly || null; throw e;
  }
  return j;
}
function fail(e) { if (e && e.friendly) { lastError = e.friendly; cardKeys.errorcard = null; renderError(); } else addMsg("note", (e && e.message) || String(e)); }
async function act(fn) { try { return await fn(); } catch (e) { hhLog("handler_error", (e && (e.stack || e.message)) || String(e)); fail(e); } finally { refresh(); } }

function addMsg(role, text, replay) {
  if (role === "note" && !replay) localNotes.push(text);
  $("chat").append(el("div", { class: "msg " + role }, text));
  $("chat").scrollTop = $("chat").scrollHeight;
}
function setCard(id, key, build) {
  const c = $(id), k = JSON.stringify(key);
  if (cardKeys[id] === k) return;
  cardKeys[id] = k; c.replaceChildren(); build(c);
}
function tech(cardId, ...kids) {
  const open = !state.settings.plain_language || openTech.has(cardId);
  return el("details", { class: "tech", open: open, ontoggle: (ev) => { if (!state.settings.plain_language) return; if (ev.target.open) openTech.add(cardId); else openTech.delete(cardId); } },
    el("summary", null, "Show more details"), ...kids);
}
const techKey = (id) => [state.settings.plain_language, openTech.has(id)];
function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text);
  const t = el("textarea", null, text); document.body.append(t); t.select(); document.execCommand("copy"); t.remove(); return Promise.resolve();
}

let bootOk = false;
async function refresh() {
  try { state = await api("/api/state"); } catch (e) {
    hhLog("state_failed", (e && e.message) || String(e));
    if (!bootOk) hhShowBootError("Home Castle could not load its starting state. " + ((e && e.message) || ""));
    return;
  }
  if (!bootOk) hhLog("state_loaded", "ok");
  render();
  if (!bootOk) { bootOk = true; window.HH_BOOTED = true; hhHideBootError(); hhLog("cards_rendered", "ok"); }
}

// ---------- header: status bar + stage tracker ----------
function renderHeader() {
  const s = state.status, bar = $("statusbar"); bar.replaceChildren();
  const m = s.model;
  const model = el("span", { class: "pill", title: state.llm.message }, el("span", { class: "dot " + m.dot }), m.label);
  if (m.can_restart && (m.state === "error" || m.state === "unloaded" || (m.state === "ready" && m.dot === "amber")))
    model.append(" ", el("button", { class: "tiny secondary", onclick: () => act(() => api("/api/model/restart", {})) }, "Restart"));
  bar.append(model);
  const n = s.network, hs = n.home.status;
  const nettxt = n.label || (n.ssid ? "Wi-Fi: " + n.ssid : "No home network");
  bar.append(el("span", { class: "pill " + (hs === "mismatch" || hs === "unknown" ? "bad" : ""), title: n.home.plain || "" }, nettxt + (hs === "match" ? " \u00b7 home \u2713" : hs === "mismatch" || hs === "unknown" ? " \u00b7 \u26a0 not your saved home" : "")));
  if (n.vpn_unknown) bar.append(el("span", { class: "pill warnpill", title: "Home Castle could not tell whether a VPN is on. Please try again in a moment." }, "\u26a0 VPN check failed"));
  else if ((n.vpn || []).length) bar.append(el("span", { class: "pill warnpill", title: "Please pause your VPN while checking your home network" }, "\u26a0 VPN on"));
  bar.append(el("span", { class: "pill " + (s.offline.offline ? "" : "warnpill"), title: s.offline.label }, s.offline.offline ? "Offline mode" : "Online: downloading"));
  const st = $("stages"); st.replaceChildren();
  state.stages.forEach((g, i) => {
    if (i) st.append(el("span", { class: "arrow" }, "\u2192"));
    const word = g.status === "done" ? "done" : g.status === "current" ? "now" : "locked";
    st.append(el("span", { class: "stage " + g.status, title: g.hint, "aria-label": "Stage " + g.n + " " + g.label + ", " + g.status },
      g.n + " " + g.label + " (" + word + ")"));
  });
  const steps = state.steps || [];
  const doneN = state.stages.filter((g) => g.status === "done").length;
  const line = $("progressline");
  if (line) {
    const bits = [doneN + " of " + state.stages.length + " stages done"];
    steps.forEach((step) => bits.push(step.label + " (" + (step.status === "done" ? "done" : step.status === "current" ? "now" : "waiting") + ")"));
    line.textContent = bits.join("  ·  ");
  }
  const stageBar = $("stagebar"), fill = $("stagebarfill");
  if (stageBar && fill && state.stages.length) {
    const pct = Math.round(100 * doneN / state.stages.length);
    fill.style.width = pct + "%";
    stageBar.setAttribute("aria-valuenow", String(pct));
    stageBar.setAttribute("aria-label", doneN + " of " + state.stages.length + " stages done");
  }
}

// ---------- chat + chips ----------
function chipAction(c) {
  if (c.kind === "say") return sendText(c.value);
  if (c.kind === "next") return doNext();
  if (c.kind === "ui") return uiAction(c.value);
}
function uiAction(v) {
  if (v === "about" || v === "selfcheck") return openOverlay(v);
  if (v === "summarize") return act(() => api("/api/summarize", {}));
  const target = { spotlight: "spotlight", findings: "findings", changes: "changes", report: "results", hardening: "hardening" }[v];
  if (target) $(target).scrollIntoView({ behavior: "smooth", block: "start" });
}
function renderChat() {
  const h = state.history, chips = h.length ? state.chips : state.starter_chips;
  const key = h.length + "|" + JSON.stringify(chips);
  if (h.length === lastHistoryLen && key === lastChipKey) return;
  const grew = h.length !== lastHistoryLen;
  lastHistoryLen = h.length; lastChipKey = key;
  const chat = $("chat"); chat.replaceChildren();
  if (!h.length) addMsg("assistant", "Hi, I'm Home Castle. I can help you take stock of the devices on your home network, in plain words. Nothing happens until you approve it. Confirm you are on your home network on the right, then press Next step or say \"start\".");
  h.forEach((m) => addMsg(m.role, m.content));
  localNotes.slice(-6).forEach((n) => addMsg("note", n, true));
  if (chips && chips.length) {
    const row = el("div", { class: "chips", role: "group", "aria-label": "Suggested next actions" });
    chips.forEach((c) => row.append(el("button", { class: "chip", onclick: () => chipAction(c) }, c.label)));
    chat.append(row);
  }
  if (grew) chat.scrollTop = chat.scrollHeight;
}
async function sendText(text) {
  if (!text) return;
  $("send").disabled = true;
  try { const r = await api("/api/chat", { message: text }); (r.notes || []).forEach((n) => addMsg("note", n)); } catch (e) { fail(e); }
  $("send").disabled = false; lastHistoryLen = -1; refresh();
}
function send() { const inp = $("msg"); const t = inp.value.trim(); if (!t) return; inp.value = ""; sendText(t); }
async function doNext() {
  if (nextBusy) return;
  nextBusy = true;
  const nextBtn = $("next");
  if (nextBtn) nextBtn.disabled = true;
  try { const r = await api("/api/next", {}); if (!r.proposal) addMsg("note", "No step is available right now. Confirm your home network first, set up the AI helper, or everything allowed has already run."); } catch (e) { fail(e); }
  nextBusy = false;
  if (nextBtn) nextBtn.disabled = false;
  refresh();
}

// ---------- cards ----------
function renderFirstRun() {
  setCard("firstrun", [state.settings.first_run_ack], (c) => {
    if (state.settings.first_run_ack) { c.className = "card hidden"; return; }
    c.className = "card info"; c.append(el("h2", null, "Welcome: what this app does and never does"), aboutBody());
    c.append(el("div", { class: "row" }, el("button", { onclick: () => act(() => api("/api/settings", { patch: { first_run_ack: true } })) }, "Got it")));
  });
}
function aboutBody() {
  const ul = (items) => el("ul", { class: "list" }, ...items.map((t) => el("li", null, t)));
  return el("div", null,
    el("div", { class: "ok" }, "It DOES"), ul(["Looks at the devices on your own home network and shows them in plain words.", "Points out simple things worth fixing, and explains what they mean at home.", "Remembers names you give your devices, and shows what changed since last time.", "Runs a small AI helper on this PC. Nothing leaves your computer.", "Shows what it will do and waits for your Approve click before every look around."]),
    el("div", { class: "bad" }, "It NEVER"), ul(["Scans the internet, or any network that is not your saved home network.", "Changes your router or any device. It only looks.", "Tries passwords or breaks into anything.", "Sends your data anywhere. No tracking. The only internet use is downloading the AI helper once, after you approve.", "Lets the AI helper run anything. The helper can only suggest; you click Approve."]));
}
function pendingCardKey(pend) {
  return (pend || []).map((p) => [p.id, p.action, p.title, p.plain, p.command, p.origin, p.target_count, p.kind]);
}
function lookScopeLine(p) {
  if (p.kind === "change" || p.kind === "audit") return "This step stays on this computer. Nothing else is touched.";
  if (p.action === "inventory_discovery" || (p.kind === "scan" && p.action !== "inventory_ports" && p.action !== "verify_check"))
    return "This look stays on your home network.";
  if (p.target_count) return "This look stays on your home network. Devices in this step: " + p.target_count;
  return "";
}
function setApprovalButtons(approveBtn, declineBtn, running) {
  approveBtn.disabled = !!running;
  declineBtn.disabled = !!running;
  approveBtn.textContent = running ? "Running..." : "Approve and run";
}
async function decideProposal(p, approve, approveBtn, declineBtn) {
  if (approvalBusy) return;
  approvalBusy = true;
  setApprovalButtons(approveBtn, declineBtn, true);
  try {
    if (approve) await api("/api/approve", { id: p.id, elevated: false });
    else await api("/api/decline", { id: p.id });
  } catch (e) {
    const stale = approve && /no longer pending/i.test((e && e.message) || "");
    if (stale) {
      try { state = await api("/api/state"); } catch (_) { /* keep the original error path below */ }
      const stillPending = !!(state && (state.pending || []).some((x) => x.id === p.id));
      const jobRunning = !!(state && state.job && state.job.status === "running");
      if (!jobRunning) fail(e);
    } else fail(e);
  } finally {
    approvalBusy = false;
    refresh();
  }
}
function renderApprovals() {
  const pend = state.pending;
  setCard("approvals", [pendingCardKey(pend), techKey("approvals"), state.job.status, approvalBusy], (ap) => {
    ap.className = "card" + (pend.length ? " approval" : "");
    if (!pend.length) { ap.append(el("h2", null, "Approvals"), el("div", { class: "mut" }, "Nothing waiting. Every step shows up here first, so you can Approve or Decline.")); return; }
    ap.append(el("h2", null, "Your approval is needed"));
    pend.forEach((p) => {
      ap.append(el("div", { class: "big" }, p.title));
      ap.append(el("div", { class: "mut" }, "What will happen:"), el("div", null, p.plain || p.command || ""));
      ((p.meta && p.meta.plan && p.meta.plan.items) || []).forEach((item) => {
        ap.append(el("div", { class: "mut" }, "• " + (item.plain || item.title)));
      });
      const tb = [];
      const scope = lookScopeLine(p);
      if (scope) tb.push(el("div", null, scope));
      const who = p.origin === "model" ? "the AI helper" : p.origin === "rules" ? "Home Castle" : "you";
      tb.push(el("div", { class: "mut" }, "Suggested by " + who + "."));
      ap.append(tech("approvals", ...tb));
      const approveBtn = el("button", null, approvalBusy ? "Running..." : "Approve and run");
      const declineBtn = el("button", { class: "secondary" }, "Decline");
      approveBtn.onclick = () => decideProposal(p, true, approveBtn, declineBtn);
      declineBtn.onclick = () => decideProposal(p, false, approveBtn, declineBtn);
      if (approvalBusy) setApprovalButtons(approveBtn, declineBtn, true);
      ap.append(el("div", { class: "row" }, approveBtn, declineBtn));
    });
  });
}
function fmtMin(sec) { return sec >= 90 ? Math.round(sec / 60) + " min" : Math.max(5, Math.round(sec / 5) * 5) + " s"; }
function renderJob() {
  const j = state.job;
  const key = [j.status, j.label, j.elapsed_s, j.progress, j.estimate, j.cancellable, j.elevated, j.error];
  setCard("job", key, (jb) => {
    jb.append(el("h2", null, "Progress"));
    if (j.status === "running") {
      jb.append(el("div", null, (j.label || "Working") + "... " + (j.elapsed_s || 0) + "s"));
      let pct = null;
      if (j.progress && j.progress.total) { pct = Math.min(100, Math.round(100 * j.progress.done / j.progress.total)); jb.append(el("div", { class: "mut" }, j.progress.phase + " " + pct + "%")); }
      else if (j.estimate) {
        const left = j.estimate.seconds - (j.elapsed_s || 0);
        pct = Math.min(95, Math.round(100 * (j.elapsed_s || 0) / j.estimate.seconds));
        jb.append(el("div", { class: "mut" }, left > 0 ? "About " + fmtMin(left) + " left (estimate from " + j.estimate.basis + ")" : "Taking longer than expected. It is still working; you can cancel."));
      }
      if (pct !== null) { const b = el("div", { class: "bar", role: "progressbar", "aria-valuenow": pct }, el("div")); b.firstChild.style.width = pct + "%"; jb.append(b); }
      if (j.cancellable) {
        const download = /download/i.test(j.label || "");
        jb.append(el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => act(async () => { const r = await api("/api/cancel", {}); if (!r.cancelled) addMsg("note", r.reason); else addMsg("note", download ? "Download stopped. You can start it again whenever you like." : "Look-around cancelled. Nothing was changed on any device."); }) }, download ? "Cancel download" : "Cancel look-around")));
      }
    } else if (j.status === "cancelled") jb.append(el("div", { class: "warn" }, /download/i.test(j.label || "") ? "Download stopped. You can start it again whenever you like." : "Cancelled. Nothing was changed on any device. Press Next step to start again."));
    else if (j.status === "error") {
      const f = j.friendly;
      jb.append(el("div", { class: "bad" }, f ? f.title : "Error: " + j.error));
      if (f) jb.append(el("div", null, f.message), el("div", { class: "mut" }, "Next: " + f.next_step));
    } else if (j.status === "done") jb.append(el("div", { class: "ok" }, "Last step finished."));
    else jb.append(el("div", { class: "mut" }, "Idle."));
  });
}
function renderError() {
  setCard("errorcard", [lastError, lastError && lastError.title, lastError && lastError.message, lastError && lastError.details], (c) => {
    if (!lastError) { c.className = "card hidden"; return; }
    const f = lastError; c.className = "card errorcard";
    c.append(el("h2", null, "Something needs attention"), el("div", { class: "big" }, f.title), el("div", null, f.message), el("div", null, el("b", null, "Next step: "), f.next_step));
    if (f.link) c.append(el("div", null, el("a", { href: f.link, target: "_blank", rel: "noopener noreferrer" }, "Microsoft download page")));
    c.append(el("div", { class: "row" },
      el("button", { class: "secondary", onclick: (ev) => { copyText(f.details || "").then(() => { ev.target.textContent = "Copied"; }); } }, "Copy details"),
      el("button", { class: "secondary", onclick: () => { lastError = null; renderError(); } }, "Dismiss"),
      el("button", { class: "secondary", onclick: () => openOverlay("selfcheck") }, "Is everything working?")));
  });
}
function selectedHomeIndex(connections) {
  const sel = $("homeconn");
  if (sel && sel.value !== "") return parseInt(sel.value, 10);
  return connections.length === 1 ? connections[0].index : (connections[0] ? connections[0].index : 0);
}
function renderNetwork() {
  const s = state, n = s.status.network;
  const connections = s.home_connections || n.connections || [];
  setCard("homenet", [s.home_confirmed, connections, n.home, n.vpn, n.vpn_unknown, n.ssid, n.label, n.private, s.candidates.length], (sn) => {
    sn.append(el("h2", null, "Your home network"));
    if (n.vpn_unknown) {
      sn.append(el("div", { class: "warn" }, "Home Castle could not tell whether a VPN is on. Please try again in a moment."));
      return;
    }
    if ((n.vpn || []).length) {
      sn.append(el("div", { class: "warn" }, "Please pause your VPN while checking your home network."));
      return;
    }
    if (s.home_confirmed) {
      sn.append(el("div", { class: "ok" }, "Home Castle is set to your home network."), el("div", { class: "mut" }, "It will only look at this home network. If you connect somewhere else, it stays locked and will not look around."));
      return;
    }
    if (!s.candidates.length) { sn.append(el("div", { class: "warn" }, "No home network was found. Connect this PC to your home Wi-Fi or cable, then open the app again.")); return; }
    if (!connections.length) { sn.append(el("div", { class: "warn" }, "This doesn't look like a private home network.")); return; }
    if (n.home.status === "mismatch" || n.home.status === "unknown") sn.append(el("div", { class: "bad" }, n.home.plain));
    else if (n.home.status === "match") sn.append(el("div", { class: "ok" }, "This is your saved home network."));
    else sn.append(el("div", { class: "mut" }, "The first home network you confirm is saved. After that, Home Castle stays locked to it."));
    if (connections.length === 1) {
      sn.append(el("div", { class: "big" }, connections[0].label));
    } else {
      const sel = el("select", { id: "homeconn", "aria-label": "Home connection" });
      connections.forEach((c) => sel.append(el("option", { value: c.index }, c.label)));
      sn.append(el("div", { class: "mut" }, "More than one home connection is active. Pick the one you are using:"), sel);
    }
    const row = el("div", { class: "row" });
    if (n.home.status === "mismatch") {
      row.append(el("button", { onclick: () => { if (homeBusy) return; homeBusy = true; act(async () => { const r = await api("/api/home/save", { index: selectedHomeIndex(connections) }); addMsg("note", "Saved " + (r.label || "this connection") + " as your home network."); }).finally(() => { homeBusy = false; }); } }, "This is my home network now"));
    } else if (n.home.status !== "unknown") {
      row.append(el("button", { onclick: () => { if (homeBusy) return; homeBusy = true; act(async () => { const r = await api("/api/home/confirm", { index: selectedHomeIndex(connections) }); if (r.home_saved_now) addMsg("note", "Saved " + (r.label || "this connection") + " as your home network."); }).finally(() => { homeBusy = false; }); } }, "Yes, I'm on my home network"));
    }
    sn.append(row);
  });
}
function renderSpotlight() {
  const sp = state.spotlight.filter((d) => !notSure.has(d.key));
  setCard("spotlight", [sp], (c) => {
    if (!sp.length) { c.className = "card hidden"; return; }
    c.className = "card spot";
    c.append(el("h2", null, "Do you recognise these devices? (" + sp.length + ")"), el("div", { class: "mut" }, "Give each one a name so you can spot strangers next time. Names are saved on this PC only."));
    sp.slice(0, 12).forEach((d) => {
      const draft = spotDraft[d.key] || (spotDraft[d.key] = { nick: "", type: d.type });
      const nick = el("input", { type: "text", value: draft.nick, placeholder: "e.g. Living room TV", "aria-label": "Name for " + d.display_name, oninput: (ev) => { draft.nick = ev.target.value; } });
      const sel = el("select", { "aria-label": "Type", onchange: (ev) => { draft.type = ev.target.value; } });
      state.device_types.forEach((t) => { const o = el("option", { value: t.id }, t.icon + " " + t.label); if (t.id === draft.type) o.setAttribute("selected", ""); sel.append(o); });
      c.append(el("div", { class: "dev" }, el("div", null, d.icon + " " + d.display_name + (d.new ? " \u00b7 NEW" : "")),
        el("div", { class: "mut" }, (d.vendor || "maker unknown") + (d.ports.length ? " \u00b7 some doors answered" : "") + (d.private_mac ? " \u00b7 phones often look new each time they reconnect" : "")), nick, sel,
        el("div", { class: "row" }, el("button", { onclick: () => act(() => api("/api/device", { key: d.key, nickname: draft.nick, type: draft.type, known: true })) }, "That's mine"),
          el("button", { class: "secondary", onclick: () => { notSure.add(d.key); cardKeys.spotlight = null; addMsg("note", "OK. Tip: compare with the device list in your router's app, or switch the device off and scan again to see if it disappears."); refresh(); } }, "Not sure"))));
    });
  });
}
const SEV = { high: "Fix soon", medium: "Worth fixing", low: "Good to know", info: "For your information" };
function renderFindings() {
  const F = state.findings;
  setCard("findings", [F, Object.keys(explained).length, explained, techKey("findings"), state.job.status], (c) => {
    if (!F.length) { c.className = "card hidden"; return; }
    c.className = "card"; c.append(el("h2", null, "Things to look at (" + F.length + ")"));
    const names = {}; (state.inventory ? state.inventory.devices : []).forEach((d) => { names[d.ip] = d.display_name; });
    F.forEach((f) => {
      const box = el("div", { class: "finding " + f.severity });
      box.append(el("div", { class: "big" }, f.title + " ", el("span", { class: "tag" }, SEV[f.severity])), el("div", { class: "mut" }, names[f.device_ip] || "A device on your home network"));
      box.append(el("div", null, el("b", null, "What this means at home: "), f.what_it_means), el("div", null, el("b", null, "What you can do: "), f.fix_hint));
      if (f.status === "still_open") box.append(el("div", { class: "warn" }, "Re-checked: it is still open."));
      if (f.status === "verified_closed") box.append(el("div", { class: "ok" }, "Re-checked: it is no longer open. \u2713"));
      if (explained[f.id]) box.append(el("div", { class: "explain" }, explained[f.id].text, el("div", { class: "mut" }, "(" + explained[f.id].source + ")")));
      box.append(tech("findings", el("div", null, f.technical)));
      box.append(el("div", { class: "row" },
        el("button", { class: "secondary", onclick: () => act(async () => { explained[f.id] = await api("/api/explain", { finding_id: f.id, level: "simpler" }); cardKeys.findings = null; }) }, "Explain more simply"),
        el("button", { class: "secondary", disabled: f.verifiable ? null : "disabled", title: f.verifiable ? "Re-checks only this one item. You approve it first." : "Cannot be re-checked on its own", onclick: () => act(async () => { await api("/api/verify", { finding_id: f.id }); addMsg("note", "Approve the re-check on the right to run it."); }) }, "Check this fix")));
      c.append(box);
    });
  });
}
function renderHardening() {
  const h = state.hardening || {};
  const plan = h.plan || { items: [], count: 0, plain: "" };
  const watch = h.watch || {};
  setCard("hardening", [h, !!state.inventory, plan.count, watch.plain], (c) => {
    if (!state.inventory && !(h.posture && h.posture.score)) { c.className = "card hidden"; return; }
    c.className = "card";
    c.append(el("h2", null, "This computer's safety"));
    const posture = h.posture || {};
    if (posture.plain) c.append(el("div", { class: "big" }, (posture.label || "Not checked yet") + " · " + posture.plain));
    if (h.integrity_plain) c.append(el("div", { class: h.integrity_ok === false ? "warn" : "mut" }, h.integrity_plain));
    c.append(el("div", null, plan.plain || "Nothing to change."));
    (plan.items || []).slice(0, 8).forEach((item) => {
      c.append(el("div", { class: "mut" }, "• " + (item.plain || item.title)));
    });
    if (watch.plain) c.append(el("div", { class: "mut" }, watch.plain));
    const checks = watch.checks || {};
    const labels = { new_failures: "New problem", resolved: "Fixed", regressions: "Came back", stable: "Unchanged" };
    Object.keys(labels).forEach((k) => {
      const n = (checks[k] || []).length;
      if (n) c.append(el("div", { class: "mut" }, labels[k] + ": " + n));
    });
    ((watch.devices || {}).events || []).forEach((ev) => c.append(el("div", { class: "mut" }, "• " + (ev.plain || ev.kind))));
    const row = el("div", { class: "row" });
    row.append(el("button", { class: "secondary", onclick: () => act(async () => { await api("/api/harden/audit", {}); addMsg("note", "Approve the check card on the right. It only looks."); }) }, "Check this computer"));
    if (plan.count) row.append(el("button", { onclick: () => act(async () => { await api("/api/harden/apply", {}); addMsg("note", "Read the change list, then Approve or Decline. Nothing changes until you Approve."); }) }, "Show what would change"));
    row.append(el("button", { class: "secondary", onclick: () => act(async () => { await api("/api/harden/undo", {}); addMsg("note", "Approve the Undo card if you want to put settings back."); }) }, "Undo"));
    row.append(el("button", { class: "secondary", onclick: () => act(async () => { await api("/api/baseline/save", {}); addMsg("note", "Approve saving this check as the watch snapshot."); }) }, "Save watch snapshot"));
    c.append(row);
  });
}
function renderChanges() {
  const ch = state.changes;
  setCard("changes", [ch, !!state.inventory], (c) => {
    if (!state.inventory) { c.className = "card hidden"; return; }
    c.className = "card"; c.append(el("h2", null, "What changed since last time"), el("div", null, ch.headline));
    ch.lines.forEach((l) => c.append(el("div", { class: "mut" }, "\u2022 " + l)));
  });
}
function renderResults() {
  const s = state;
  setCard("results", [s.inventory, s.summary, s.llm.state, techKey("results"), s.last_zip, s.settings.reminder], (rs) => {
    rs.append(el("h2", null, "Results"));
    if (!s.inventory) { rs.append(el("div", { class: "mut" }, "No scan yet.")); return; }
    rs.append(el("div", null, s.inventory.device_count + " devices found"));
    const t = el("table"); t.append(el("tr", null, el("th", null, "Device"), el("th", null, "Maker")));
    s.inventory.devices.slice(0, 40).forEach((d) => t.append(el("tr", null, el("td", null, d.icon + " " + d.display_name + (d.is_this_pc ? " (this PC)" : "")), el("td", null, d.vendor || "unknown"))));
    rs.append(t);
    const tt = el("table"); tt.append(el("tr", null, el("th", null, "Device"), el("th", null, "Maker"), el("th", null, "Doors that answered")));
    s.inventory.devices.slice(0, 40).forEach((d) => tt.append(el("tr", null, el("td", null, d.display_name), el("td", null, d.vendor || "unknown"), el("td", null, String((d.open_ports || []).length || "none")))));
    rs.append(tech("results", tt));
    if (s.summary) rs.append(el("div", { class: "mut" }, "Helper summary:"), el("div", { id: "summary" }, s.summary));
    else if (s.llm.state === "ready") rs.append(el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => act(() => api("/api/summarize", {})) }, "Write summary")));
    const row = el("div", { class: "row" });
    const exp = (mask) => act(async () => { const r = await api("/api/report", { mask: mask }); addMsg("note", "Report saved: " + r.path + " (open it in your browser; Print > Save as PDF)."); });
    row.append(el("button", { onclick: () => exp(false) }, "Export report"), el("button", { class: "secondary", onclick: () => exp(true) }, "Export (hide names and IDs)"));
    rs.append(row);
    rs.append(el("div", { class: "row" },
      el("button", { class: "secondary", onclick: () => act(async () => { const r = await api("/api/collect", { redact: false }); addMsg("note", "Zip written: " + r.path); }) }, "Zip results"),
      el("button", { class: "secondary", onclick: () => act(async () => { const r = await api("/api/collect", { redact: true }); addMsg("note", "Zip written with hardware IDs hidden: " + r.path); }) }, "Zip (hide hardware IDs)")));
    rs.append(el("div", { class: "mut" }, "This visit's notes are saved on this PC. You can fill in feedback.md in the visit folder."));
  });
}

// ---------- overlay panels: about, history, audit, selfcheck, settings ----------
async function openOverlay(name) {
  overlay = name; overlayData = null; renderOverlay();
  try {
    if (name === "history") overlayData = { runs: (await api("/api/history", {})).runs, open: null };
    else if (name === "audit") overlayData = await api("/api/audit", {});
    else if (name === "selfcheck") overlayData = await api("/api/selfcheck", {});
  } catch (e) { fail(e); }
  renderOverlay();
}
function closeOverlay() { overlay = null; renderOverlay(); }
function renderOverlay() {
  const o = $("overlay"); o.replaceChildren();
  if (!overlay) { o.className = "overlay hidden"; return; }
  o.className = "overlay";
  const p = el("div", { class: "panel", role: "dialog", "aria-label": overlay });
  p.append(el("div", { class: "row between" }, el("h2", null, { about: "What this app does and never does", history: "Past look-arounds", audit: "What the app did, in plain words", selfcheck: "Is everything working?", settings: "Settings" }[overlay]),
    el("button", { class: "secondary", onclick: closeOverlay }, "Close")));
  const d = overlayData;
  if (overlay === "about") p.append(aboutBody());
  else if (overlay === "settings") settingsBody(p);
  else if (!d) p.append(el("div", { class: "mut" }, "Loading..."));
  else if (overlay === "selfcheck") {
    p.append(el("div", { class: d.overall === "ok" ? "ok big" : d.overall === "warn" ? "warn big" : "bad big" }, d.summary));
    d.rows.forEach((r) => p.append(el("div", { class: "chk" }, el("span", { class: r.level === "ok" ? "ok" : r.level === "warn" ? "warn" : "bad" }, r.level === "ok" ? "\u2713 " : r.level === "warn" ? "! " : "\u2717 "), el("b", null, r.label + ": "), r.plain,
      r.next_step ? el("div", { class: "mut" }, "Next: " + r.next_step + " ") : null, r.link ? el("a", { href: r.link, target: "_blank", rel: "noopener noreferrer" }, "Microsoft download page") : null)));
    if (d.log_path) p.append(el("div", { class: "mut" }, "Help file to send if something went wrong: " + d.log_path));
    p.append(el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => openOverlay("selfcheck") }, "Check again")));
  } else if (overlay === "audit") {
    if (!d.entries.length) p.append(el("div", { class: "mut" }, "Nothing yet."));
    d.entries.forEach((e) => p.append(el("div", { class: "aud " + e.kind }, el("span", { class: "mut" }, e.when + "  "), e.text)));
  } else if (overlay === "history") historyBody(p);
  o.append(p);
}
function historyBody(p) {
  const d = overlayData;
  if (d.open) {
    const v = d.open;
    p.append(el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => { d.open = null; renderOverlay(); } }, "\u2190 All visits")), el("div", { class: "big" }, v.inventory.device_count + " devices"));
    p.append(el("div", null, v.changes.headline)); v.changes.lines.forEach((l) => p.append(el("div", { class: "mut" }, "\u2022 " + l)));
    v.findings.forEach((f) => p.append(el("div", { class: "finding " + f.severity }, el("b", null, f.title), el("div", { class: "mut" }, f.what_it_means))));
    const t = el("table"); t.append(el("tr", null, el("th", null, "Device"), el("th", null, "Maker")));
    v.inventory.devices.forEach((x) => t.append(el("tr", null, el("td", null, x.icon + " " + x.display_name), el("td", null, x.vendor || "unknown"))));
    p.append(t);
    p.append(el("div", { class: "row" }, el("button", { onclick: () => act(async () => { const r = await api("/api/report", { run_id: v.run_id, mask: false }); addMsg("note", "Report saved: " + r.path); }) }, "Export this report"), el("button", { class: "secondary", onclick: () => act(async () => { const r = await api("/api/report", { run_id: v.run_id, mask: true }); addMsg("note", "Report saved: " + r.path); }) }, "Export (hidden)")));
    return;
  }
  if (!d.runs.length) p.append(el("div", { class: "mut" }, "No saved visits yet."));
  const t = el("table"); t.append(el("tr", null, el("th", null, "When"), el("th", null, "Devices"), el("th", null, "Changes"), el("th", null, "")));
  d.runs.forEach((r) => t.append(el("tr", null, el("td", null, (r.time || r.run_id).replace("T", " ").slice(0, 16)), el("td", null, String(r.device_count)),
    el("td", null, r.has_previous ? r.new + " new, " + r.missing + " not seen, " + r.port_changes + " door changes" : "first visit"),
    el("td", null, el("button", { class: "tiny secondary", onclick: async () => { try { d.open = await api("/api/history/open", { run_id: r.run_id }); renderOverlay(); } catch (e) { fail(e); } } }, "Open")))));
  p.append(t);
}
function settingsBody(p) {
  const S = state.settings;
  const set = (patch) => act(() => api("/api/settings", { patch: patch }));
  const theme = el("button", { class: "secondary", onclick: () => set({ theme: S.theme === "dark" ? "light" : "dark" }) }, "Switch to " + (S.theme === "dark" ? "light" : "dark") + " theme");
  const slider = el("input", { type: "range", min: "0.8", max: "1.6", step: "0.05", value: String(S.text_scale), "aria-label": "Text size", onchange: (ev) => set({ text_scale: parseFloat(ev.target.value) }) });
  const plain = el("input", { type: "checkbox", checked: S.plain_language ? "checked" : null, onchange: (ev) => set({ plain_language: ev.target.checked }) });
  const idle = el("input", { type: "number", min: "0", max: "240", value: String(S.idle_unload_minutes), "aria-label": "Minutes before the helper rests", onchange: (ev) => set({ idle_unload_minutes: parseInt(ev.target.value, 10) || 0 }) });
  p.append(el("div", { class: "row" }, "Theme: ", theme), el("div", { class: "row" }, "Text size: ", slider), el("label", { class: "row" }, plain, " Plain language (hide extra details until I ask)"),
    el("label", { class: "row" }, "Let the AI helper rest after ", idle, " idle minutes (0 = never)"));
  const R = S.reminder;
  p.append(el("h2", null, "Look-around reminder (off by default)"), el("div", { class: "mut" }, "A Windows reminder that only shows a message. It never looks around by itself. Creating it needs your approval on the right."));
  if (R.enabled) p.append(el("div", { class: "ok" }, "On: every " + R.every_days + " days at " + R.time), el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => act(async () => { await api("/api/reminder/remove", {}); closeOverlay(); addMsg("note", "Approve the removal card on the right."); }) }, "Remove reminder")));
  else { const days = el("input", { type: "number", min: "1", max: "365", value: String(R.every_days), "aria-label": "Days between reminders" }), tm = el("input", { type: "text", value: R.time, "aria-label": "Time of day" });
    p.append(el("div", { class: "row" }, "Every ", days, " days at ", tm), el("div", { class: "row" }, el("button", { onclick: () => act(async () => { await api("/api/reminder/propose", { every_days: parseInt(days.value, 10), time: tm.value.trim() }); closeOverlay(); addMsg("note", "Approve the reminder card on the right to create it."); }) }, "Set up reminder"))); }
}
function applySettings() {
  const S = state.settings;
  document.documentElement.setAttribute("data-theme", S.theme);
  document.documentElement.style.fontSize = (15 * S.text_scale) + "px";
}

function render() {
  applySettings(); renderHeader(); renderChat(); renderFirstRun(); renderSetup(); renderApprovals(); renderJob(); renderError(); renderNetwork(); renderModelCard();
  renderSpotlight(); renderFindings(); renderHardening(); renderChanges(); renderResults();
  if (overlay === "settings") renderOverlay();
}
function bindClick(id, fn) {
  const n = $(id);
  if (!n) { hhLog("handler_missing", id); return; }
  n.onclick = function (ev) {
    try { return fn(ev); } catch (e) { hhLog("handler_error", id + " " + ((e && (e.stack || e.message)) || e)); fail(e); }
  };
}
bindClick("send", send);
$("msg").addEventListener("keydown", (e) => { if (e.key === "Enter") send(); });
bindClick("next", doNext);
bindClick("lnkAbout", () => openOverlay("about"));
bindClick("lnkHistory", () => openOverlay("history"));
bindClick("lnkAudit", () => openOverlay("audit"));
bindClick("lnkCheck", () => openOverlay("selfcheck"));
bindClick("lnkSettings", () => openOverlay("settings"));
hhLog("handlers_bound", "ok");


// ---------- Model setup card (installer-first): recommendation + optional picker. Accepting only queues the gated download card. ----------
let plan = null, planFor = "", planBusy = false, selModel = null, modelKey = "";
async function loadPlan() {
  if (planBusy) return; planBusy = true;
  try { plan = await api("/api/setup/plan", {}); } catch (e) { plan = { error: (e.friendly && e.friendly.message) || "Could not check this computer yet." }; }
  planBusy = false; modelKey = ""; renderModelCard();
}
function renderSetup() {
  const card = $("setupwarn");
  if (!card) return;
  const rows = (state.setup || []).filter((x) => !x.ok);
  setCard("setupwarn", [rows.map((x) => x.id + x.detail).join("|")], (c) => {
    if (!rows.length) { c.className = "card hidden"; return; }
    c.className = "card errorcard";
    c.append(el("h2", null, "Before you start"));
    rows.forEach((x) => {
      c.append(el("div", { class: "bad" }, x.label));
      c.append(el("div", null, x.detail));
      if (x.link) c.append(el("div", null, el("a", { href: x.link, target: "_blank", rel: "noopener noreferrer" }, "Microsoft download page")));
    });
  });
}
function practiceButton() {
  return el("button", { class: "secondary", onclick: () => act(async () => {
    await api("/api/model/practice", {});
    addMsg("note", "Practice mode is on. Nothing is downloaded. Confirm your home network, press Next step, then Approve.");
  }) }, "Practice offline (no download)");
}
function renderModelCard() {
  const s = state; if (!s) return;
  const needs = !!s.llm.needs_choice;
  const card = $("modelcard");
  if (needs && planFor !== (s.llm.label || "choice")) { planFor = s.llm.label || "choice"; loadPlan(); }
  const key = (s.llm.label || "") + "|" + (plan ? "p" : "n") + "|" + (needs ? s.pending.length : 0) + "|" + ((s.job && s.job.status) || "") + "|" + ((s.job && s.job.label) || "");
  if (key === modelKey) return;
  modelKey = key; card.replaceChildren(el("h2", null, "AI helper setup"));
  if (!needs) {
    const practice = (s.llm.message || "").toLowerCase().indexOf("practice") >= 0;
    card.append(el("div", { class: s.llm.state === "ready" ? "ok" : "mut" }, "AI helper: " + (s.llm.label || "Ready") + ". " + (s.llm.message || "")));
    if (practice) card.append(el("div", { class: "mut" }, "Replies are built in. Looks around still wait for Approve. Open the app again to use a real helper."));
    else card.append(el("div", { class: "row" }, practiceButton()));
    if (s.llm.state === "error") card.append(el("div", { class: "mut" }, "If the helper program or its file is missing, practice mode lets you try the rest of the app."));
    return;
  }
  if (!plan) { card.append(el("div", { class: "mut" }, "Checking this computer...")); return; }
  if (plan.error) { card.append(el("div", { class: "bad" }, plan.error)); card.append(el("div", { class: "row" }, practiceButton())); return; }
  if (!plan.selection) { card.append(el("div", { class: "mut" }, "Checking this computer...")); return; }
  const hw = plan.hardware || {}, g = hw.best_gpu, sel = plan.selection, plain = plan.plain || {};
  card.append(el("div", { class: "ok" }, plain.headline || "We picked the best AI helper for this computer."));
  if (plain.speed && plain.speed !== plain.headline) card.append(el("div", { class: sel.speed === "fast" ? "ok" : "warn" }, plain.speed));
  if (plain.size) card.append(el("div", null, "Download size: " + plain.size + "."));
  if (plain.time) card.append(el("div", { class: "mut" }, plain.time));
  if (plain.hint) card.append(el("div", { class: "mut" }, plain.hint));
  (plain.warnings || sel.warnings || []).forEach((w) => card.append(el("div", { class: "warn" }, w)));
  const dd = el("select", { id: "modelpick", "aria-label": "Choose a different helper" });
  dd.append(el("option", { value: "" }, "Use the suggested helper"));
  (plan.all_models || []).forEach((m) => dd.append(el("option", { value: m.id }, m.label || ((m.size_gb || "") + " GB helper"))));
  if (selModel) dd.value = selModel;
  dd.onchange = () => { selModel = dd.value || null; };
  const details = el("details", { class: "tech" }, el("summary", null, "Technical details"));
  details.append(el("div", { class: "mut" }, g ? "Graphics card: " + g.name : "Graphics card: none detected"));
  details.append(el("div", { class: "mut" }, "Memory: " + (hw.ram && hw.ram.total_mb ? (hw.ram.total_mb / 1024).toFixed(0) + " GB" : "unknown")));
  details.append(el("div", { class: "mut" }, "Free storage: " + (hw.free_disk_gb != null ? hw.free_disk_gb + " GB" : "unknown")));
  if (plan.custom_path) details.append(el("div", { class: "mut" }, "A custom helper file is set on this computer."));
  details.append(el("div", { class: "mut" }, "Choose a different helper"));
  details.append(dd);
  card.append(details);
  const downloading = s.job && s.job.status === "running" && /download/i.test(s.job.label || "");
  const reuse = !!plain.reuse;
  card.append(el("div", { class: "row" }, el("button", { disabled: downloading ? "disabled" : null, onclick: async () => {
    if (downloading) return;
    const id = dd.value || plain.model_id || (sel.pick && sel.pick.id); if (!id) { addMsg("note", "The helper is not ready to download yet. Try again in a moment."); return; }
    try {
      const r = await api("/api/setup/accept", { model_id: id });
      if (r.started) addMsg("note", "The AI helper download has started. You can stop it at any time.");
      else addMsg("note", "The AI helper already on this computer is ready to use.");
    } catch (e) { addMsg("note", (e.friendly && e.friendly.message) || "Could not start that download. Try again."); }
    modelKey = ""; refresh();
  } }, downloading ? "Downloading the AI helper" : (plain.button || (reuse ? "Use the AI helper already on this computer" : "Download the AI helper")))));
  if (downloading) card.append(el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => act(async () => { const r = await api("/api/cancel", {}); if (r.cancelled) addMsg("note", "Download stopped. You can start it again whenever you like."); }) }, "Cancel download")));
  if (!reuse) card.append(el("div", { class: "mut" }, "You can stop the download at any time."));
  card.append(el("div", { class: "row" }, practiceButton()));
  card.append(el("div", { class: "mut" }, "Practice offline uses a built-in stand-in, so you can try the chat and the first castle step with no helper download."));
}

// ---------- Free up GPU card (optional). Close = ask politely; Force only after 10 s plus a separate, explicit click. ----------
let gpu = { items: null, vram_before: null, vram_now: null, skipped: false, busy: false, msgs: [] };
const picked = new Set(), requestedAt = new Map(), forceArmed = new Set();
async function gpuCall(path, body) { try { return await api(path, body); } catch (e) { gpu.msgs = [(e.friendly && e.friendly.message) || "Could not update that list. Try again."]; return null; } }
async function gpuScan() {
  gpu.busy = true; renderGpuCard();
  const r = await gpuCall("/api/gpu/scan", {});
  if (r) { gpu.items = r.items; gpu.vram_before = r.vram_free_mb; gpu.vram_now = r.vram_free_mb; picked.clear(); requestedAt.clear(); forceArmed.clear(); gpu.msgs = []; }
  gpu.busy = false; renderGpuCard();
}
async function gpuClose() {
  const ids = [...picked]; if (!ids.length) { gpu.msgs = ["Tick at least one app first."]; renderGpuCard(); return; }
  const pids = ids.map((id) => { const it = (gpu.items || []).find((i) => (i.id || String(i.pid)) === id); return it && it.pid; }).filter((p) => p != null);
  const r = await gpuCall("/api/gpu/close", { pids });
  if (r) { gpu.msgs = r.results.map((x) => { const it = (gpu.items || []).find((i) => i.pid === x.pid || i.id === x.id); const name = (it && it.label) || x.label || "App"; if (x.status === "close_requested") return name + ": asked to close."; if (x.status === "no_window") return name + ": did not close yet."; if (x.status === "gone") return name + ": already closed."; return name + ": " + (x.detail || "left open."); }); r.results.forEach((x) => { if (x.status === "close_requested" || x.status === "no_window") requestedAt.set(x.id || String(x.pid), Date.now()); }); }
  renderGpuCard();
  setTimeout(gpuVram, 4000);
}
async function gpuVram() { const r = await gpuCall("/api/gpu/vram", {}); if (r) { gpu.vram_now = r.after_mb; renderGpuCard(); } }
async function gpuForce(pid, gid) {
  const r = await gpuCall("/api/gpu/force", { pid: pid, confirm_unsaved: true });
  if (r) gpu.msgs = [r.status === "force_closed" ? "Closed." : (r.detail || "Could not close that app.")];
  forceArmed.delete(gid || String(pid)); renderGpuCard(); setTimeout(gpuVram, 3000);
}
function forceWait(pid) { const t = requestedAt.get(pid); return t ? Math.max(0, 10 - Math.floor((Date.now() - t) / 1000)) : null; }
function renderGpuCard() {
  const card = $("gpucard"); card.replaceChildren(el("h2", null, "Close other apps (optional)"));
  if (gpu.skipped) { card.append(el("div", { class: "mut" }, "Skipped.")); card.append(el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => { gpu.skipped = false; renderGpuCard(); } }, "Show again"))); return; }
  card.append(el("div", { class: "mut" }, "Closing other apps can help your helper run faster. Only apps you pick will close. Windows and security software are never touched."));
  if (gpu.items) {
    if (!gpu.items.length) card.append(el("div", { class: "ok" }, "Nothing heavy found."));
    gpu.items.forEach((it) => {
      const gid = it.id || String(it.pid);
      const cb = el("input", { type: "checkbox", id: "gp" + gid }); cb.checked = picked.has(gid);
      cb.onchange = () => { if (cb.checked) picked.add(gid); else picked.delete(gid); };
      const line = el("div", null, cb, " " + it.label);
      card.append(line);
      (it.notes || []).forEach((n) => card.append(el("div", { class: "mut" }, n)));
      if (requestedAt.has(gid)) {
        const fb = el("button", { class: "danger", id: "gf" + gid, "data-pid": gid, onclick: () => { forceArmed.add(gid); renderGpuCard(); } }, "Force close");
        card.append(el("div", { class: "row" }, fb)); fb.disabled = forceWait(gid) > 0;
        if (forceArmed.has(gid)) {
          card.append(el("div", { class: "warn" }, "Force close ends the app immediately. Any unsaved work in " + it.label + " will be lost."));
          card.append(el("div", { class: "row" }, el("button", { class: "danger", onclick: () => gpuForce(it.pid, gid) }, "Yes, force close " + it.label), el("button", { class: "secondary", onclick: () => { forceArmed.delete(gid); renderGpuCard(); } }, "Cancel")));
        }
      }
    });
  }
  const row = el("div", { class: "row" });
  row.append(el("button", { class: "secondary", disabled: gpu.busy ? "disabled" : null, onclick: gpuScan }, gpu.items ? "Look again" : "Look for heavy apps"));
  if (gpu.items && gpu.items.length) row.append(el("button", { onclick: gpuClose }, "Close selected"));
  row.append(el("button", { class: "secondary", onclick: () => { gpu.skipped = true; renderGpuCard(); } }, "Skip"));
  card.append(row);
  if (gpu.items && (gpu.vram_before != null || gpu.vram_now != null) && gpu.vram_now != null && gpu.vram_before != null && gpu.vram_now > gpu.vram_before) {
    card.append(el("div", { class: "ok" }, "Your helper may run faster now."));
  }
  gpu.msgs.forEach((m) => card.append(el("div", { class: "mut" }, m)));
}
setInterval(() => { document.querySelectorAll("button[data-pid]").forEach((b) => { const w = forceWait(b.getAttribute("data-pid")); b.disabled = w > 0; b.textContent = w > 0 ? "Force close (in " + w + "s)" : "Force close"; }); }, 1000);
renderGpuCard();

refresh(); setInterval(refresh, 1500);
