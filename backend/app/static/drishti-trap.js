/* DRISTHI lightweight CSP-friendly web tripwire SDK v1. Never collects PII, cookies, or passwords. */
(function () {
  "use strict";
  var scriptEl =
    document.currentScript ||
    document.querySelector('script[data-site][src*="drishti-trap.js"]');
  if (!scriptEl) return;

  var siteId = (scriptEl.getAttribute("data-site") || "").trim();
  if (!siteId) return;

  var rawApi = (scriptEl.getAttribute("data-api") || "").trim();
  if (!rawApi && scriptEl.src) {
    try {
      rawApi = new URL(scriptEl.src, window.location.href).origin;
    } catch (_e) {
      rawApi = window.location.origin;
    }
  }
  var endpoint = rawApi.replace(/\/+$/, "") + "/api/v1/beacon/" + encodeURIComponent(siteId);
  var reported = Object.create(null);

  function safePath() {
    return (window.location && window.location.pathname ? window.location.pathname : "/").slice(0, 256);
  }

  function sendTrap(trapType, detail) {
    var payload = JSON.stringify({
      trap_type: String(trapType || "custom_trap").slice(0, 64),
      page_path: safePath(),
      detail: typeof detail === "string" ? detail.slice(0, 256) : undefined
    });

    try {
      if (navigator.sendBeacon) {
        var blob = new Blob([payload], { type: "text/plain" });
        if (navigator.sendBeacon(endpoint, blob)) return true;
      }
    } catch (_e) {}

    try {
      fetch(endpoint, {
        method: "POST",
        mode: "cors",
        credentials: "omit",
        keepalive: true,
        headers: { "Content-Type": "text/plain" },
        body: payload
      }).catch(function () {});
      return true;
    } catch (_e) {
      return false;
    }
  }

  function reportOnce(key, trapType, detail) {
    if (reported[key]) return;
    reported[key] = true;
    sendTrap(trapType, detail);
  }

  function hideOffscreen(el) {
    el.setAttribute("aria-hidden", "true");
    el.tabIndex = -1;
    el.style.position = "absolute";
    el.style.left = "-9999px";
    el.style.top = "-9999px";
    el.style.width = "1px";
    el.style.height = "1px";
    el.style.overflow = "hidden";
    el.style.opacity = "0";
  }

  function plantTraps() {
    if (!document.body || document.querySelector("[data-drishti-trap-root]")) return;

    var wrap = document.createElement("div");
    wrap.setAttribute("data-drishti-trap-root", "1");
    hideOffscreen(wrap);

    var link = document.createElement("a");
    link.href = "/admin-backup-export";
    link.rel = "nofollow noopener";
    link.textContent = "Admin Backup Export";
    link.setAttribute("aria-hidden", "true");
    link.tabIndex = -1;
    link.addEventListener("click", function (ev) {
      ev.preventDefault();
      reportOnce("decoy_link", "honeypot_link_click", "/admin-backup-export");
    });

    var form = document.createElement("form");
    form.setAttribute("aria-hidden", "true");
    form.action = "#";
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      reportOnce("decoy_form_submit", "honeypot_form_fill", "decoy_form");
    });

    var hp = document.createElement("input");
    hp.type = "text";
    hp.name = "website_url_confirm";
    hp.autocomplete = "off";
    hp.setAttribute("aria-hidden", "true");
    hp.tabIndex = -1;
    hp.addEventListener("input", function () {
      if (hp.value && hp.value.length > 0) {
        reportOnce("decoy_input", "honeypot_form_fill", "website_url_confirm");
      }
    });

    form.appendChild(hp);
    wrap.appendChild(link);
    wrap.appendChild(form);
    document.body.appendChild(wrap);
  }

  window.drishtiReportTrap = function (trapType, detail) {
    return sendTrap(trapType, detail);
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", plantTraps, { once: true });
  } else {
    plantTraps();
  }
})();
