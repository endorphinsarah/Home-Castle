// Early UI diagnostics. Loaded before app.js so a later failure still reaches the local log.
"use strict";
(function () {
  const meta = document.querySelector('meta[name="hh-session"]');
  const hashTok = new URLSearchParams(location.hash.slice(1)).get("t") || "";
  window.HH_TOKEN = (meta && meta.getAttribute("content")) || hashTok || "";
  const TOKEN = window.HH_TOKEN;

  function banner(text) {
    const el = document.getElementById("booterror");
    if (!el) return;
    el.className = "card errorcard";
    el.replaceChildren();
    const h = document.createElement("h2");
    h.textContent = "The window opened, but the controls did not start";
    const p = document.createElement("div");
    p.textContent = text || "Close Home Castle and open it again. If this stays, send the log file from the folder named in Is everything working?";
    el.append(h, p);
  }
  window.hhShowBootError = banner;

  function hhLog(event, detail) {
    const body = { event: String(event || "ui"), detail: detail == null ? "" : String(detail).slice(0, 1500) };
    try {
      fetch("/api/client-log", {
        method: "POST",
        headers: { "X-HH-Token": TOKEN, "Content-Type": "application/json" },
        body: JSON.stringify(body)
      }).catch(function () {});
    } catch (e) {}
  }
  window.hhLog = hhLog;
  window.hhClientLog = hhLog;

  window.addEventListener("error", function (ev) {
    const t = ev && ev.target;
    if (t && (t.src || t.href) && t !== window) {
      hhLog("resource_error", (t.tagName || "") + " " + (t.src || t.href || ""));
      if (!window.HH_BOOTED) banner("A required file failed to load (" + (t.src || t.href || "unknown") + ").");
      return;
    }
    hhLog("js_error", [ev.message, ev.filename, ev.lineno, ev.colno, ev.error && ev.error.stack].join(" | "));
    if (!window.HH_BOOTED) banner("A script error stopped the window: " + (ev.message || "unknown error"));
  }, true);

  window.addEventListener("unhandledrejection", function (ev) {
    const r = ev && ev.reason;
    hhLog("unhandled_rejection", (r && (r.stack || r.message)) || String(r));
    if (!window.HH_BOOTED) banner("A background step failed: " + ((r && r.message) || String(r)));
  });

  window.onerror = function (message, source, lineno, colno, error) {
    hhLog("js_error", [message, source, lineno, colno, error && error.stack].join(" | "));
    if (!window.HH_BOOTED) banner("A script error stopped the window: " + message);
    return false;
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { hhLog("dom_ready", location.pathname); });
  } else {
    hhLog("dom_ready", location.pathname);
  }
})();
