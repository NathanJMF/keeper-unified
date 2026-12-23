"use strict";

(function () {
  const THEME_STORAGE_KEY = "keeper_owner_theme";
  const ENTER_SETTLE_MS = 300;

  const MULTI_PART_TLDS = new Set([
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "com.cn",
    "co.in",
    "co.za",
    "com.sg",
    "com.mx"
  ]);

  const FIELD_LABELS = {
    username: "Username",
    password: "Password",
    token: "Token",
    totp: "Authenticator secret (TOTP)",
    url: "Website URL",
    notes: "Notes"
  };

  const ACRONYM_WORDS = new Set(["api", "id", "url", "uri", "ssh", "otp", "totp", "pin", "mfa", "jwt"]);

  const state = {
    authenticated: false,
    certSha256: "",
    hostLabel: "",
    prompts: [],
    vaults: [],
    paused: false,
    connection: "connecting", // "connecting" | "connected" | "reconnecting"
    activePromptId: null,
    promptMountedAt: 0,
    submitting: false,
    drafts: new Map(), // promptId -> { vaultId, values, secret, error }
    fetchSeq: 0,
    eventSource: null,
    reconnectTimer: null,
    countdownTimer: null,
    toastTimer: null
  };

  const els = {};

  function byId(id) {
    return document.getElementById(id);
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function svgEl(viewBox, width, height, paths) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", String(width));
    svg.setAttribute("height", String(height));
    svg.setAttribute("viewBox", viewBox);
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const item of paths) {
      const child = document.createElementNS(ns, item.tag);
      for (const [k, v] of Object.entries(item.attrs)) {
        child.setAttribute(k, String(v));
      }
      svg.appendChild(child);
    }
    return svg;
  }

  function lockIcon(size) {
    return svgEl("0 0 24 24", size, size, [
      { tag: "rect", attrs: { x: 3, y: 11, width: 18, height: 11, rx: 2 } },
      { tag: "path", attrs: { d: "M7 11V7a5 5 0 0 1 10 0v4" } }
    ]);
  }

  function folderIcon(size) {
    return svgEl("0 0 24 24", size, size, [
      {
        tag: "path",
        attrs: {
          d: "M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"
        }
      }
    ]);
  }

  function clockIcon(size) {
    return svgEl("0 0 24 24", size, size, [
      { tag: "circle", attrs: { cx: 12, cy: 12, r: 10 } },
      { tag: "polyline", attrs: { points: "12 6 12 12 16 14" } }
    ]);
  }

  function appTargetIcon(size) {
    return svgEl("0 0 24 24", size, size, [
      { tag: "rect", attrs: { x: 3, y: 4, width: 18, height: 14, rx: 2 } },
      { tag: "path", attrs: { d: "M8 20h8" } },
      { tag: "path", attrs: { d: "M12 18v2" } }
    ]);
  }

  // Theme management
  function resolveInitialTheme() {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "dark" || saved === "light") {
        return saved;
      }
    } catch (_err) {
      // Ignore storage access errors in restricted contexts.
    }
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      return "light";
    }
    return "dark";
  }

  function applyTheme(theme, persist) {
    const normalized = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", normalized);
    if (persist) {
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, normalized);
      } catch (_err) {
        // Ignore storage errors.
      }
    }
    const isDark = normalized === "dark";
    if (els.themeIconSun && els.themeIconMoon && els.themeToggle) {
      els.themeIconSun.classList.toggle("is-hidden", !isDark);
      els.themeIconMoon.classList.toggle("is-hidden", isDark);
      const label = isDark ? "Switch to light theme" : "Switch to dark theme";
      els.themeToggle.setAttribute("aria-label", label);
      els.themeToggle.setAttribute("title", label);
    }
  }

  // Toast feedback
  function showToast(message, isSuccess) {
    if (!els.toastBar || !els.toastText) {
      return;
    }
    if (state.toastTimer) {
      window.clearTimeout(state.toastTimer);
      state.toastTimer = null;
    }
    els.toastText.textContent = message;
    els.toastBar.classList.remove("is-hidden", "toast-success");
    if (isSuccess) {
      els.toastBar.classList.add("toast-success");
    }
    state.toastTimer = window.setTimeout(function () {
      els.toastBar.classList.add("is-hidden");
      state.toastTimer = null;
    }, 3600);
  }

  // Cryptographically uniform 24-character unambiguous password generator
  function randomInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    while (true) {
      window.crypto.getRandomValues(buf);
      if (buf[0] < limit) {
        return buf[0] % max;
      }
    }
  }

  function generateStrongPassword() {
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lower = "abcdefghijkmnpqrstuvwxyz";
    const digits = "23456789";
    const symbols = "!@#$%^&*-_=+?";
    const all = upper + lower + digits + symbols;
    const chars = [
      upper[randomInt(upper.length)],
      lower[randomInt(lower.length)],
      digits[randomInt(digits.length)],
      symbols[randomInt(symbols.length)]
    ];
    while (chars.length < 24) {
      chars.push(all[randomInt(all.length)]);
    }
    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = randomInt(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join("");
  }

  // Humanize origin without losing punycode or non-default port clarity
  function parseOriginParts(raw) {
    const trimmed = String(raw || "").trim();
    try {
      const parsed = new URL(trimmed);
      const protocol = parsed.protocol;
      const host = parsed.hostname;
      const port = parsed.port;
      const isDefaultPort =
        (protocol === "https:" && (port === "" || port === "443")) ||
        (protocol === "http:" && (port === "" || port === "80")) ||
        (protocol === "ssh:" && (port === "" || port === "22"));

      const showScheme = protocol !== "https:";
      const schemePrefix = showScheme ? protocol + "//" : "";
      const portSuffix = !isDefaultPort && port ? ":" + port : "";

      const isIpOrSingle =
        !host.includes(".") ||
        host.includes(":") ||
        /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);

      if (isIpOrSingle) {
        return {
          prefix: schemePrefix,
          domain: host,
          port: portSuffix
        };
      }

      const labels = host.split(".");
      const lastTwo = labels.slice(-2).join(".").toLowerCase();
      const domainLabelCount =
        labels.length >= 3 && MULTI_PART_TLDS.has(lastTwo) ? 3 : 2;
      const splitAt = Math.max(0, labels.length - domainLabelCount);
      const subdomain = splitAt > 0 ? labels.slice(0, splitAt).join(".") + "." : "";
      const registrable = labels.slice(splitAt).join(".");

      return {
        prefix: schemePrefix + subdomain,
        domain: registrable,
        port: portSuffix
      };
    } catch (_err) {
      return {
        prefix: "",
        domain: trimmed,
        port: ""
      };
    }
  }

  function createOriginBadge(raw) {
    const parts = parseOriginParts(raw);
    const badge = el("span", "keeper-origin-badge");
    badge.title = String(raw || "");
    if (parts.prefix) {
      badge.appendChild(el("span", "keeper-origin-prefix", parts.prefix));
    }
    badge.appendChild(el("span", "keeper-origin-domain", parts.domain));
    if (parts.port) {
      badge.appendChild(el("span", "keeper-origin-port", parts.port));
    }
    return badge;
  }

  function formatGroupPath(raw) {
    return String(raw || "")
      .split("/")
      .map(function (seg) {
        return seg.trim();
      })
      .filter(Boolean)
      .join(" / ");
  }

  function formatFieldLabel(name) {
    if (Object.prototype.hasOwnProperty.call(FIELD_LABELS, name)) {
      return FIELD_LABELS[name];
    }
    return String(name || "")
      .split("_")
      .filter(Boolean)
      .map(function (word) {
        const lower = word.toLowerCase();
        if (ACRONYM_WORDS.has(lower)) {
          return lower.toUpperCase();
        }
        return lower.charAt(0).toUpperCase() + lower.slice(1);
      })
      .join(" ");
  }

  function parseCertOctets(hex) {
    const clean = String(hex || "").trim().toUpperCase();
    if (!clean) {
      return [];
    }
    const hexOnly = clean.replace(/:/g, "");
    if (/^[0-9A-F]+$/.test(hexOnly) && hexOnly.length % 2 === 0) {
      return hexOnly.match(/.{2}/g) || [];
    }
    return clean.split(":").filter(Boolean);
  }

  function formatCertFingerprint(hex) {
    const octets = parseCertOctets(hex);
    if (octets.length === 0) {
      return "";
    }
    const rows = [];
    for (let i = 0; i < octets.length; i += 8) {
      rows.push(octets.slice(i, i + 8).join(":"));
    }
    return rows.join("\n");
  }

  function formatCertFingerprintSingleLine(hex) {
    const octets = parseCertOctets(hex);
    return octets.join(":");
  }

  function formatTtlDuration(ttlSec) {
    const sec = Math.max(1, Math.floor(Number(ttlSec) || 120));
    if (sec < 60) {
      return sec + " sec";
    }
    const mins = Math.floor(sec / 60);
    const rem = sec % 60;
    if (rem === 0) {
      return mins + " min";
    }
    return mins + " min " + rem + " sec";
  }

  function formatRemainingHuman(remainingSec) {
    const sec = Math.max(0, Math.floor(remainingSec));
    if (sec <= 0) {
      return "Expired";
    }
    const mins = Math.floor(sec / 60);
    const rem = sec % 60;
    if (mins > 0) {
      return "Respond within " + mins + "m " + String(rem).padStart(2, "0") + "s";
    }
    return "Respond within " + rem + "s";
  }

  function computePromptRemainingSec(prompt) {
    if (!prompt) {
      return 0;
    }
    if (typeof prompt._deadlineClientMs === "number") {
      return Math.max(0, Math.ceil((prompt._deadlineClientMs - Date.now()) / 1000));
    }
    if (typeof prompt.remaining_sec === "number") {
      return Math.max(0, Math.floor(prompt.remaining_sec));
    }
    if (typeof prompt.expires_at_epoch_ms === "number") {
      return Math.max(0, Math.ceil((prompt.expires_at_epoch_ms - Date.now()) / 1000));
    }
    return 0;
  }

  function getEphemeralHeading(secretKind) {
    if (secretKind === "otp") {
      return "One-Time Code";
    }
    if (secretKind === "password") {
      return "One-Time Password";
    }
    if (secretKind === "token") {
      return "One-Time Token";
    }
    return "One-Time Secret";
  }

  function getEphemeralFieldLabel(secretKind) {
    if (secretKind === "otp") {
      return "One-time code";
    }
    if (secretKind === "password") {
      return "One-time password";
    }
    if (secretKind === "token") {
      return "One-time token";
    }
    return "One-time secret";
  }

  function mapErrorMessage(status, payload, context) {
    const code = payload && typeof payload.code === "string" ? payload.code : "";
    const serverMsg =
      payload && typeof payload.message === "string" ? payload.message.trim() : "";

    if (status === 409 || code === "conflict") {
      return "Already handled on another device.";
    }
    if (status === 410 || code === "expired") {
      return "This request has expired.";
    }
    if (status === 423 || code === "vault_locked") {
      return "Unlock a vault in Keeper before saving.";
    }
    if (status === 429 || code === "rate_limited") {
      return "Too many attempts. Please wait a minute and try again.";
    }
    if (status === 503 || code === "paused") {
      return "Keeper is paused. Resume Keeper before continuing.";
    }
    if (status === 413 || code === "payload_too_large") {
      return "Submitted input exceeds the maximum allowed size.";
    }
    if (status === 401 || code === "unauthorized") {
      if (context === "login") {
        return "Invalid owner token. Check your token and try again.";
      }
      return "Your session expired. Sign in again to continue.";
    }
    if (status === 403 || code === "forbidden") {
      return "Request rejected by server security checks. Reload the page and try again.";
    }
    if (status === 400 || code === "invalid_request") {
      return serverMsg || "Please check your entries and try again.";
    }
    return serverMsg || "Unable to complete request. Try again.";
  }

  // API helpers
  async function apiGet(path) {
    const response = await window.fetch(path, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json"
      }
    });
    let payload = null;
    try {
      payload = await response.json();
    } catch (_err) {
      payload = null;
    }
    return { ok: response.ok, status: response.status, payload };
  }

  async function apiPost(path, body) {
    const response = await window.fetch(path, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        "X-Keeper-Owner": "1",
        Accept: "application/json"
      },
      body: JSON.stringify(body || {})
    });
    let payload = null;
    try {
      payload = await response.json();
    } catch (_err) {
      payload = null;
    }
    return { ok: response.ok, status: response.status, payload };
  }

  // Header & View state management
  function updateHeaderControls() {
    if (!els.statusPill || !els.signOutBtn) {
      return;
    }
    els.statusPill.classList.toggle("is-hidden", !state.authenticated);
    els.signOutBtn.classList.toggle("is-hidden", !state.authenticated);

    if (!state.authenticated) {
      return;
    }

    els.statusPill.classList.remove("status-connected", "status-reconnecting", "status-paused");

    if (state.paused) {
      els.statusPill.classList.add("status-paused");
      els.statusPillText.textContent = "Paused";
      els.statusPill.title = "Agent access is paused";
    } else if (state.connection === "connected") {
      els.statusPill.classList.add("status-connected");
      els.statusPillText.textContent = "Connected";
      els.statusPill.title = "Connected to live prompt updates";
    } else if (state.connection === "connecting") {
      els.statusPillText.textContent = "Connecting";
      els.statusPill.title = "Connecting to live prompt updates";
    } else {
      els.statusPill.classList.add("status-reconnecting");
      els.statusPillText.textContent = "Reconnecting";
      els.statusPill.title = "Click to retry connection";
    }

    if (els.pausedBanner) {
      els.pausedBanner.classList.toggle("is-hidden", !state.paused);
    }
    if (els.reconnectBanner) {
      const showReconnect = state.authenticated && !state.paused && state.connection === "reconnecting";
      els.reconnectBanner.classList.toggle("is-hidden", !showReconnect);
    }
  }

  function showView(viewName) {
    els.viewLoading.classList.toggle("is-hidden", viewName !== "loading");
    els.viewSignin.classList.toggle("is-hidden", viewName !== "signin");
    els.viewConsole.classList.toggle("is-hidden", viewName !== "console");
    updateHeaderControls();
  }

  function updateCertDisclosure() {
    if (!els.certDisclosure || !els.certFingerprint) {
      return;
    }
    const fp = formatCertFingerprint(state.certSha256);
    if (!fp) {
      els.certDisclosure.classList.add("is-hidden");
      return;
    }
    els.certFingerprint.textContent = fp;
    if (state.hostLabel && els.certHostRow && els.certHostLabel) {
      els.certHostLabel.textContent = state.hostLabel;
      els.certHostRow.classList.remove("is-hidden");
    } else if (els.certHostRow) {
      els.certHostRow.classList.add("is-hidden");
    }
    els.certDisclosure.classList.remove("is-hidden");
  }

  function setSigninError(message) {
    if (!els.signinError) {
      return;
    }
    if (!message) {
      els.signinError.textContent = "";
      els.signinError.classList.add("is-hidden");
      return;
    }
    els.signinError.textContent = message;
    els.signinError.classList.remove("is-hidden");
  }

  function clearAllDrafts() {
    state.drafts.clear();
  }

  function closeEventStream() {
    if (state.reconnectTimer) {
      window.clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  function stopCountdownTimer() {
    if (state.countdownTimer) {
      window.clearInterval(state.countdownTimer);
      state.countdownTimer = null;
    }
  }

  function enterSignedOutState(optionalError) {
    closeEventStream();
    stopCountdownTimer();
    clearAllDrafts();
    state.authenticated = false;
    state.prompts = [];
    state.vaults = [];
    state.paused = false;
    state.activePromptId = null;
    state.submitting = false;
    if (els.promptMount) {
      clearChildren(els.promptMount);
    }
    if (els.ownerTokenInput) {
      els.ownerTokenInput.value = "";
      els.ownerTokenInput.type = "password";
      if (els.tokenToggleBtn) {
        els.tokenToggleBtn.textContent = "Show";
        els.tokenToggleBtn.setAttribute("aria-pressed", "false");
        els.tokenToggleBtn.setAttribute("aria-label", "Show owner token");
      }
    }
    setSigninError(optionalError || "");
    updateCertDisclosure();
    showView("signin");
  }

  // SSE management
  function connectEventStream() {
    closeEventStream();
    if (!state.authenticated) {
      return;
    }
    const es = new EventSource("/api/v1/owner/prompts/events");
    state.eventSource = es;

    es.addEventListener("open", function () {
      const wasReconnecting = state.connection !== "connected";
      state.connection = "connected";
      updateHeaderControls();
      if (wasReconnecting) {
        refreshPrompts();
      }
    });

    es.addEventListener("prompts_changed", function () {
      refreshPrompts();
    });

    es.addEventListener("message", function (event) {
      if (event && typeof event.data === "string" && event.data.includes("prompts_changed")) {
        refreshPrompts();
      }
    });

    es.addEventListener("error", function () {
      if (!state.authenticated) {
        return;
      }
      state.connection = "reconnecting";
      updateHeaderControls();
      verifySessionOnStreamError(es);
    });
  }

  async function verifySessionOnStreamError(failedSource) {
    try {
      const res = await apiGet("/api/v1/owner/auth/status");
      if (res.status === 401 || (res.ok && res.payload && res.payload.authenticated === false)) {
        if (res.payload && res.payload.cert_sha256) {
          state.certSha256 = res.payload.cert_sha256;
        }
        enterSignedOutState("Your session expired. Sign in again to continue.");
        return;
      }
    } catch (_err) {
      // Server temporarily unreachable; keep reconnecting.
    }

    if (
      state.authenticated &&
      state.eventSource === failedSource &&
      failedSource.readyState === EventSource.CLOSED &&
      !state.reconnectTimer
    ) {
      state.reconnectTimer = window.setTimeout(function () {
        state.reconnectTimer = null;
        if (state.authenticated) {
          connectEventStream();
        }
      }, 2500);
    }
  }

  // Draft storage (in-memory only, pruned whenever prompt disappears)
  function getOrCreateDraft(prompt) {
    let draft = state.drafts.get(prompt.id);
    if (!draft) {
      const unlockedVaults = state.vaults.filter(function (v) {
        return !v.locked;
      });
      let defaultVaultId = "";
      if (prompt.kind === "vault_credential" && prompt.vault_credential) {
        const pref = prompt.vault_credential.preferred_vault_id;
        if (pref && unlockedVaults.some(function (v) { return v.id === pref; })) {
          defaultVaultId = pref;
        } else if (unlockedVaults.length > 0) {
          defaultVaultId = unlockedVaults[0].id;
        }
      }
      const initialValues = {};
      if (prompt.kind === "vault_credential" && prompt.vault_credential) {
        const fields = Array.isArray(prompt.vault_credential.fields)
          ? prompt.vault_credential.fields
          : [];
        for (const f of fields) {
          initialValues[f] = f === "url" ? String(prompt.vault_credential.url || "") : "";
        }
      }
      draft = {
        vaultId: defaultVaultId,
        values: initialValues,
        secret: "",
        error: ""
      };
      state.drafts.set(prompt.id, draft);
    } else if (prompt.kind === "vault_credential") {
      const unlockedVaults = state.vaults.filter(function (v) {
        return !v.locked;
      });
      if (!unlockedVaults.some(function (v) { return v.id === draft.vaultId; })) {
        draft.vaultId = unlockedVaults.length > 0 ? unlockedVaults[0].id : "";
      }
    }
    return draft;
  }

  function pruneDrafts(validPromptIds) {
    for (const id of state.drafts.keys()) {
      if (!validPromptIds.has(id)) {
        state.drafts.delete(id);
      }
    }
  }

  // Refresh prompts from GET /api/v1/owner/prompts
  async function refreshPrompts() {
    if (!state.authenticated) {
      return;
    }
    const seq = ++state.fetchSeq;
    try {
      const res = await apiGet("/api/v1/owner/prompts");
      if (seq !== state.fetchSeq || !state.authenticated) {
        return;
      }
      if (res.status === 401) {
        enterSignedOutState("Your session expired. Sign in again to continue.");
        return;
      }
      if (res.status === 503) {
        state.paused = true;
        updateHeaderControls();
        return;
      }
      if (!res.ok || !res.payload) {
        return;
      }

      const nowMs = Date.now();
      const prevActiveId = state.activePromptId;
      const prevVaultSig = JSON.stringify(state.vaults);
      const prevPaused = state.paused;

      const rawPrompts = Array.isArray(res.payload.prompts) ? res.payload.prompts : [];
      state.prompts = rawPrompts.map(function (p) {
        const copy = Object.assign({}, p);
        if (typeof copy.remaining_sec === "number") {
          copy._deadlineClientMs = nowMs + Math.max(0, copy.remaining_sec) * 1000;
        } else if (typeof copy.expires_at_epoch_ms === "number") {
          copy._deadlineClientMs = copy.expires_at_epoch_ms;
        } else {
          copy._deadlineClientMs = nowMs + 300000;
        }
        return copy;
      });

      state.vaults = Array.isArray(res.payload.vaults) ? res.payload.vaults : [];
      state.paused = Boolean(res.payload.paused);

      const idSet = new Set(state.prompts.map(function (p) { return p.id; }));
      pruneDrafts(idSet);

      if (state.prompts.length === 0) {
        state.activePromptId = null;
      } else if (!state.activePromptId || !idSet.has(state.activePromptId)) {
        state.activePromptId = state.prompts[0].id;
      }

      updateHeaderControls();

      const vaultsChanged = JSON.stringify(state.vaults) !== prevVaultSig;
      const activeChanged = state.activePromptId !== prevActiveId;
      const pausedChanged = state.paused !== prevPaused;

      // Avoid tearing down the active form while the owner is typing unless the active prompt, vaults, or paused state changed.
      if (
        activeChanged ||
        vaultsChanged ||
        pausedChanged ||
        state.prompts.length === 0 ||
        !els.promptMount.firstChild
      ) {
        renderConsoleBody(activeChanged);
      } else {
        updateQueueIndicatorInPlace();
        updateLiveCountdownInPlace();
      }
    } catch (_err) {
      // Transient network error; SSE error handler manages reconnect status.
    }
  }

  function getActivePromptIndex() {
    if (!state.activePromptId) {
      return -1;
    }
    return state.prompts.findIndex(function (p) {
      return p.id === state.activePromptId;
    });
  }

  function updateQueueIndicatorInPlace() {
    const badge = document.querySelector("[data-role='queue-badge']");
    const nav = document.querySelector("[data-role='queue-nav']");
    const idx = getActivePromptIndex();
    if (!nav) {
      return;
    }
    if (state.prompts.length <= 1 || idx < 0) {
      nav.classList.add("is-hidden");
      return;
    }
    nav.classList.remove("is-hidden");
    if (badge) {
      badge.textContent = idx + 1 + " of " + state.prompts.length;
    }
  }

  function updateLiveCountdownInPlace() {
    const idx = getActivePromptIndex();
    if (idx < 0) {
      return;
    }
    const prompt = state.prompts[idx];
    const remaining = computePromptRemainingSec(prompt);
    const countdownEl = document.querySelector("[data-role='live-countdown']");
    if (countdownEl) {
      countdownEl.textContent = formatRemainingHuman(remaining);
      countdownEl.classList.toggle("is-expiring", remaining > 0 && remaining <= 30);
      countdownEl.classList.toggle("is-expired", remaining <= 0);
    }

    const submitBtn = document.querySelector("[data-role='primary-submit']");
    if (submitBtn && remaining <= 0 && !state.submitting) {
      submitBtn.disabled = true;
    }
  }

  function ensureCountdownTimer() {
    stopCountdownTimer();
    if (!state.authenticated || state.prompts.length === 0) {
      return;
    }
    state.countdownTimer = window.setInterval(function () {
      updateLiveCountdownInPlace();
    }, 1000);
  }

  function switchPromptByOffset(delta) {
    if (state.prompts.length <= 1 || state.submitting) {
      return;
    }
    const idx = getActivePromptIndex();
    const nextIdx = (idx + delta + state.prompts.length) % state.prompts.length;
    state.activePromptId = state.prompts[nextIdx].id;
    renderConsoleBody(true);
  }

  function renderConsoleBody(shouldResetMountTimer) {
    if (state.prompts.length === 0) {
      stopCountdownTimer();
      els.consoleEmpty.classList.remove("is-hidden");
      els.promptMount.classList.add("is-hidden");
      clearChildren(els.promptMount);
      return;
    }

    const idx = getActivePromptIndex();
    const prompt = idx >= 0 ? state.prompts[idx] : state.prompts[0];
    state.activePromptId = prompt.id;

    if (shouldResetMountTimer) {
      state.promptMountedAt = Date.now();
    }

    els.consoleEmpty.classList.add("is-hidden");
    els.promptMount.classList.remove("is-hidden");
    clearChildren(els.promptMount);

    const card = buildPromptCard(prompt, Math.max(0, idx));
    els.promptMount.appendChild(card);

    ensureCountdownTimer();
    updateLiveCountdownInPlace();

    // Focus the first text/password input on non-touch screens (never the primary CTA).
    const isCoarsePointer =
      window.matchMedia && window.matchMedia("(pointer: coarse)").matches;
    if (shouldResetMountTimer && !isCoarsePointer) {
      const firstInput = card.querySelector("input, textarea");
      if (firstInput && !firstInput.disabled) {
        firstInput.focus();
      }
    }
  }

  function buildPromptHeader(prompt, index) {
    const header = el("div", "keeper-prompt-header");
    const headingWrap = el("div", "keeper-prompt-heading-wrap");

    const headingText =
      prompt.kind === "ephemeral_secret"
        ? getEphemeralHeading(prompt.ephemeral && prompt.ephemeral.secret_kind)
        : "Add Account to Keeper";
    headingWrap.appendChild(el("h1", "keeper-prompt-title", headingText));

    const caller = prompt.caller_label ? String(prompt.caller_label) : "Agent";
    headingWrap.appendChild(el("p", "keeper-prompt-caller", "Requested by " + caller));
    header.appendChild(headingWrap);

    const queueNav = el("div", "keeper-queue-nav");
    queueNav.setAttribute("data-role", "queue-nav");
    if (state.prompts.length <= 1) {
      queueNav.classList.add("is-hidden");
    }

    const prevBtn = el("button", "keeper-btn keeper-btn-quiet keeper-queue-btn", "‹");
    prevBtn.type = "button";
    prevBtn.setAttribute("aria-label", "Previous request");
    prevBtn.addEventListener("click", function () {
      switchPromptByOffset(-1);
    });

    const badge = el(
      "span",
      "keeper-queue-badge",
      index + 1 + " of " + state.prompts.length
    );
    badge.setAttribute("data-role", "queue-badge");

    const nextBtn = el("button", "keeper-btn keeper-btn-quiet keeper-queue-btn", "›");
    nextBtn.type = "button";
    nextBtn.setAttribute("aria-label", "Next request");
    nextBtn.addEventListener("click", function () {
      switchPromptByOffset(1);
    });

    queueNav.appendChild(prevBtn);
    queueNav.appendChild(badge);
    queueNav.appendChild(nextBtn);
    header.appendChild(queueNav);

    return header;
  }

  function buildOriginsFactCard(origins) {
    const safeOrigins = Array.isArray(origins) ? origins : [];
    const card = el("div", "keeper-fact-card");
    const label = el("div", "keeper-fact-label");
    label.appendChild(lockIcon(13));
    label.appendChild(
      el("span", "", safeOrigins.length > 1 ? "Locked origins" : "Locked origin")
    );
    card.appendChild(label);

    const list = el("div", "keeper-origin-list");
    for (const origin of safeOrigins) {
      list.appendChild(createOriginBadge(origin));
    }
    card.appendChild(list);
    return card;
  }

  function buildTechnicalDetails(prompt) {
    const details = el("details", "keeper-disclosure");
    details.appendChild(el("summary", "keeper-disclosure-summary", "Technical details"));
    const body = el("div", "keeper-disclosure-body");
    const list = el("div", "keeper-meta-list");

    function addRow(key, value) {
      const row = el("div", "keeper-meta-row");
      row.appendChild(el("span", "keeper-meta-key", key));
      row.appendChild(el("code", "keeper-meta-val keeper-mono", value));
      list.appendChild(row);
    }

    addRow("Request ID", String(prompt.id || ""));
    addRow(
      "Canonical origins",
      Array.isArray(prompt.allowed_origins) ? prompt.allowed_origins.join(", ") : ""
    );

    if (prompt.kind === "vault_credential" && prompt.vault_credential) {
      addRow("Folder path", String(prompt.vault_credential.group_path || ""));
      addRow("Policy", "keeper.tier=broker");
    } else if (prompt.kind === "ephemeral_secret" && prompt.ephemeral) {
      const ttl = Number(prompt.ephemeral.ttl_sec) || 120;
      addRow("Secret TTL", ttl + "s (RAM-only, single-use)");
      if (prompt.ephemeral.consumer_id) {
        addRow("Target consumer", String(prompt.ephemeral.consumer_id));
      }
    }

    body.appendChild(list);
    details.appendChild(body);
    return details;
  }

  function buildMaskedFieldRow(options) {
    const group = el(
      "div",
      options.allowGenerate ? "keeper-input-group has-multi-actions" : "keeper-input-group"
    );

    const isDisabled = Boolean(options.disabled);
    const input = el("input", "keeper-input");
    input.id = options.id;
    input.name = options.name;
    input.type = "password";
    input.value = options.initialValue || "";
    input.placeholder = options.placeholder || "";
    input.autocomplete = options.autocomplete || "off";
    input.spellcheck = false;
    input.autocapitalize = "off";
    input.setAttribute("autocorrect", "off");
    input.disabled = isDisabled;
    input.addEventListener("input", function () {
      options.onChange(input.value);
    });
    group.appendChild(input);

    const actions = el("div", "keeper-input-actions");

    const toggleBtn = el("button", "keeper-btn keeper-input-action", "Show");
    toggleBtn.type = "button";
    toggleBtn.disabled = isDisabled;
    toggleBtn.setAttribute("aria-pressed", "false");
    toggleBtn.setAttribute("aria-label", "Show " + options.label);
    toggleBtn.addEventListener("click", function () {
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      toggleBtn.textContent = reveal ? "Hide" : "Show";
      toggleBtn.setAttribute("aria-pressed", String(reveal));
      toggleBtn.setAttribute("aria-label", (reveal ? "Hide " : "Show ") + options.label);
    });
    actions.appendChild(toggleBtn);

    if (options.allowGenerate) {
      const genBtn = el("button", "keeper-btn keeper-input-action", "Generate");
      genBtn.type = "button";
      genBtn.disabled = isDisabled;
      genBtn.setAttribute("aria-label", "Generate strong 24-character password");
      genBtn.addEventListener("click", function () {
        const generated = generateStrongPassword();
        input.value = generated;
        options.onChange(generated);
        genBtn.textContent = "Generated";
        window.setTimeout(function () {
          if (genBtn.isConnected) {
            genBtn.textContent = "Generate";
          }
        }, 1600);
      });
      actions.appendChild(genBtn);
    }

    group.appendChild(actions);
    return { group, input };
  }

  function buildPromptCard(prompt, index) {
    const draft = getOrCreateDraft(prompt);
    const card = el("article", "keeper-card");
    card.appendChild(buildPromptHeader(prompt, index));

    const form = el("form", "");
    form.noValidate = true;
    form.autocomplete = "off";

    const body = el("div", "keeper-prompt-body");

    // Context Box: What it's for + Why it's needed
    const contextBox = el("div", "keeper-context-box");
    contextBox.appendChild(el("p", "keeper-context-title", String(prompt.title || "")));
    if (prompt.reason) {
      contextBox.appendChild(el("p", "keeper-context-reason", String(prompt.reason)));
    }
    body.appendChild(contextBox);

    const errorBox = el("div", "keeper-inline-alert keeper-alert-error");
    errorBox.setAttribute("role", "alert");
    if (draft.error) {
      errorBox.textContent = draft.error;
    } else {
      errorBox.classList.add("is-hidden");
    }

    function setCardError(msg) {
      draft.error = msg || "";
      if (!msg) {
        errorBox.textContent = "";
        errorBox.classList.add("is-hidden");
      } else {
        errorBox.textContent = msg;
        errorBox.classList.remove("is-hidden");
      }
    }

    let canSubmit = !state.paused && computePromptRemainingSec(prompt) > 0;

    if (prompt.kind === "vault_credential" && prompt.vault_credential) {
      const spec = prompt.vault_credential;

      // Facts row: Locked origin + Target Keeper folder
      const factsRow = el("div", "keeper-facts-row has-two");
      factsRow.appendChild(buildOriginsFactCard(prompt.allowed_origins));

      const folderCard = el("div", "keeper-fact-card");
      const folderLabel = el("div", "keeper-fact-label");
      folderLabel.appendChild(folderIcon(13));
      folderLabel.appendChild(el("span", "", "Target Keeper folder"));
      folderCard.appendChild(folderLabel);
      folderCard.appendChild(
        el("div", "keeper-folder-path", formatGroupPath(spec.group_path))
      );
      factsRow.appendChild(folderCard);
      body.appendChild(factsRow);

      // Vault selector or calm Vault Locked notice
      const unlockedVaults = state.vaults.filter(function (v) {
        return !v.locked;
      });
      const allVaultsLocked = unlockedVaults.length === 0;
      if (allVaultsLocked) {
        canSubmit = false;
        const lockedNotice = el(
          "div",
          "keeper-inline-alert keeper-alert-warning keeper-locked-notice"
        );
        lockedNotice.setAttribute("role", "status");
        lockedNotice.appendChild(el("strong", "keeper-locked-notice-title", "Vault locked"));
        lockedNotice.appendChild(
          el("span", "", "Unlock a KeePass vault in Keeper to save this account securely.")
        );
        body.appendChild(lockedNotice);
      } else {
        const vaultField = el("div", "keeper-field");
        const vaultLabel = el("label", "keeper-label", "Save to vault");
        vaultLabel.htmlFor = "prompt-vault-select";
        vaultField.appendChild(vaultLabel);

        const select = el("select", "keeper-select");
        select.id = "prompt-vault-select";
        select.name = "vault_id";
        for (const v of state.vaults) {
          const opt = document.createElement("option");
          opt.value = v.id;
          opt.textContent = v.locked ? v.name + " (Locked)" : v.name;
          opt.disabled = Boolean(v.locked);
          if (v.id === draft.vaultId && !v.locked) {
            opt.selected = true;
          }
          select.appendChild(opt);
        }
        select.addEventListener("change", function () {
          draft.vaultId = select.value;
          setCardError("");
        });
        vaultField.appendChild(select);
        body.appendChild(vaultField);
      }

      // Dynamic fields per Appendix A.5
      const fields = Array.isArray(spec.fields) ? spec.fields : [];
      const fieldsWrap = el("div", "keeper-form");

      for (const fieldName of fields) {
        const fieldDiv = el("div", "keeper-field");
        const inputId = "prompt-field-" + fieldName;
        const humanLabel = formatFieldLabel(fieldName);

        const label = el("label", "keeper-label", humanLabel);
        label.htmlFor = inputId;
        fieldDiv.appendChild(label);

        const currentVal =
          typeof draft.values[fieldName] === "string" ? draft.values[fieldName] : "";

        if (fieldName === "notes") {
          const textarea = el("textarea", "keeper-textarea");
          textarea.id = inputId;
          textarea.name = fieldName;
          textarea.rows = 3;
          textarea.value = currentVal;
          textarea.placeholder = "Optional notes";
          textarea.disabled = allVaultsLocked;
          textarea.addEventListener("input", function () {
            draft.values[fieldName] = textarea.value;
            setCardError("");
          });
          fieldDiv.appendChild(textarea);
        } else if (fieldName === "username" || fieldName === "url") {
          const input = el("input", "keeper-input");
          input.id = inputId;
          input.name = fieldName;
          input.type = fieldName === "url" ? "url" : "text";
          input.value = currentVal;
          input.autocomplete = fieldName === "username" ? "username" : "url";
          input.spellcheck = false;
          input.autocapitalize = "off";
          input.setAttribute("autocorrect", "off");
          input.disabled = allVaultsLocked;
          input.placeholder =
            fieldName === "username" ? "Account username or email" : "Account URL";
          input.addEventListener("input", function () {
            draft.values[fieldName] = input.value;
            setCardError("");
          });
          fieldDiv.appendChild(input);
        } else {
          const isPassword = fieldName === "password";
          const placeholder =
            fieldName === "totp"
              ? "Base32 secret or otpauth URI"
              : isPassword
                ? "Enter or generate a password"
                : "Enter " + humanLabel.toLowerCase();
          const built = buildMaskedFieldRow({
            id: inputId,
            name: fieldName,
            label: humanLabel,
            initialValue: currentVal,
            placeholder: placeholder,
            autocomplete: isPassword ? "new-password" : "off",
            allowGenerate: isPassword,
            disabled: allVaultsLocked,
            onChange: function (val) {
              draft.values[fieldName] = val;
              setCardError("");
            }
          });
          fieldDiv.appendChild(built.group);
        }

        fieldsWrap.appendChild(fieldDiv);
      }
      body.appendChild(fieldsWrap);
    } else if (prompt.kind === "ephemeral_secret" && prompt.ephemeral) {
      const eph = prompt.ephemeral;
      const secretKind = String(eph.secret_kind || "otp");

      // Calm ephemerality notice with live human countdown
      const ephStrip = el("div", "keeper-ephemeral-strip");
      const ephMain = el("div", "keeper-ephemeral-main");
      const ephIconWrap = el("span", "keeper-ephemeral-icon");
      ephIconWrap.appendChild(clockIcon(15));
      ephMain.appendChild(ephIconWrap);
      ephMain.appendChild(
        el(
          "span",
          "",
          "Never saved · Single-use · Discarded " +
            formatTtlDuration(eph.ttl_sec) +
            " after sending"
        )
      );
      ephStrip.appendChild(ephMain);

      const countdown = el(
        "span",
        "keeper-countdown",
        formatRemainingHuman(computePromptRemainingSec(prompt))
      );
      countdown.setAttribute("data-role", "live-countdown");
      ephStrip.appendChild(countdown);
      body.appendChild(ephStrip);

      // Locked origin + optional target app pill ("For fish")
      const hasConsumer = Boolean(eph.consumer_id && String(eph.consumer_id).trim());
      const factsRow = el("div", hasConsumer ? "keeper-facts-row has-two" : "keeper-facts-row");
      factsRow.appendChild(buildOriginsFactCard(prompt.allowed_origins));

      if (hasConsumer) {
        const targetCard = el("div", "keeper-fact-card");
        const targetLabel = el("div", "keeper-fact-label");
        targetLabel.appendChild(appTargetIcon(13));
        targetLabel.appendChild(el("span", "", "Target app"));
        targetCard.appendChild(targetLabel);
        targetCard.appendChild(
          el("span", "keeper-consumer-pill", "For " + String(eph.consumer_id).trim())
        );
        factsRow.appendChild(targetCard);
      }
      body.appendChild(factsRow);

      // Single masked secret input
      const secretField = el("div", "keeper-field");
      const fieldLabelText = getEphemeralFieldLabel(secretKind);
      const label = el("label", "keeper-label", fieldLabelText);
      label.htmlFor = "prompt-ephemeral-input";
      secretField.appendChild(label);

      const built = buildMaskedFieldRow({
        id: "prompt-ephemeral-input",
        name: "secret",
        label: fieldLabelText,
        initialValue: draft.secret || "",
        placeholder:
          secretKind === "otp" ? "Enter verification code" : "Enter one-time value",
        autocomplete: secretKind === "otp" ? "one-time-code" : "off",
        allowGenerate: false,
        onChange: function (val) {
          draft.secret = val;
          setCardError("");
        }
      });
      secretField.appendChild(built.group);

      if (secretKind === "otp") {
        secretField.appendChild(
          el(
            "p",
            "keeper-field-hint",
            "If this is a 30s authenticator code, wait for a fresh code before submitting."
          )
        );
      }

      body.appendChild(secretField);
    }

    body.appendChild(errorBox);
    body.appendChild(buildTechnicalDetails(prompt));

    // Footer: Quiet secondary Deny + Single Cobalt primary CTA
    const footer = el("div", "keeper-prompt-footer");

    const denyBtn = el("button", "keeper-btn keeper-btn-secondary", "Deny");
    denyBtn.type = "button";
    denyBtn.disabled = state.submitting;
    denyBtn.addEventListener("click", function () {
      handleDenyPrompt(prompt, setCardError, denyBtn, submitBtn);
    });

    const submitLabel =
      prompt.kind === "ephemeral_secret" ? "Send Once" : "Save to Keeper";
    const submitBtn = el("button", "keeper-btn keeper-btn-primary", submitLabel);
    submitBtn.type = "submit";
    submitBtn.setAttribute("data-role", "primary-submit");
    submitBtn.disabled = state.submitting || !canSubmit;

    footer.appendChild(denyBtn);
    footer.appendChild(submitBtn);

    form.appendChild(body);
    form.appendChild(footer);

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (Date.now() - state.promptMountedAt < ENTER_SETTLE_MS) {
        return;
      }
      handleSubmitPrompt(prompt, draft, setCardError, denyBtn, submitBtn);
    });

    card.appendChild(form);
    return card;
  }

  async function handleSubmitPrompt(prompt, draft, setCardError, denyBtn, submitBtn) {
    if (state.submitting) {
      return;
    }

    let payload = null;
    if (prompt.kind === "vault_credential" && prompt.vault_credential) {
      if (!draft.vaultId) {
        setCardError("Unlock a vault in Keeper before saving.");
        return;
      }
      const fields = Array.isArray(prompt.vault_credential.fields)
        ? prompt.vault_credential.fields
        : [];
      const values = {};
      for (const fieldName of fields) {
        const val = typeof draft.values[fieldName] === "string" ? draft.values[fieldName] : "";
        if (fieldName !== "notes" && val.trim().length === 0) {
          setCardError("Enter a value for " + formatFieldLabel(fieldName) + ".");
          return;
        }
        values[fieldName] = val;
      }
      payload = {
        vault_id: draft.vaultId,
        values: values
      };
    } else if (prompt.kind === "ephemeral_secret") {
      if (!draft.secret || draft.secret.trim().length === 0) {
        setCardError("Enter the one-time value before sending.");
        return;
      }
      payload = {
        secret: draft.secret
      };
    } else {
      return;
    }

    state.submitting = true;
    setCardError("");
    denyBtn.disabled = true;
    submitBtn.disabled = true;
    const originalLabel = submitBtn.textContent;
    submitBtn.textContent =
      prompt.kind === "ephemeral_secret" ? "Sending…" : "Saving…";

    try {
      const res = await apiPost(
        "/api/v1/owner/prompts/" + encodeURIComponent(prompt.id) + "/submit",
        payload
      );
      if (res.ok) {
        state.drafts.delete(prompt.id);
        showToast(
          prompt.kind === "ephemeral_secret" ? "One-time secret sent" : "Saved to Keeper",
          true
        );
        await refreshPrompts();
        return;
      }
      if (res.status === 401) {
        enterSignedOutState("Your session expired. Sign in again to continue.");
        return;
      }
      const msg = mapErrorMessage(res.status, res.payload, "submit");
      setCardError(msg);
      if (res.status === 409 || res.status === 410) {
        state.drafts.delete(prompt.id);
        showToast(msg, false);
        await refreshPrompts();
        return;
      }
      if (res.status === 423) {
        await refreshPrompts();
      } else if (res.status === 503) {
        state.paused = true;
        updateHeaderControls();
      }
    } catch (_err) {
      setCardError("Unable to reach Keeper server. Check your connection and try again.");
    } finally {
      state.submitting = false;
      const hasUnlockedVault =
        prompt.kind !== "vault_credential" ||
        state.vaults.some(function (v) {
          return !v.locked;
        });
      if (denyBtn.isConnected) {
        denyBtn.disabled = false;
      }
      if (submitBtn.isConnected) {
        submitBtn.textContent = originalLabel;
        submitBtn.disabled =
          state.paused || !hasUnlockedVault || computePromptRemainingSec(prompt) <= 0;
      }
    }
  }

  async function handleDenyPrompt(prompt, setCardError, denyBtn, submitBtn) {
    if (state.submitting) {
      return;
    }
    state.submitting = true;
    setCardError("");
    denyBtn.disabled = true;
    submitBtn.disabled = true;
    denyBtn.textContent = "Denying…";

    try {
      const res = await apiPost(
        "/api/v1/owner/prompts/" + encodeURIComponent(prompt.id) + "/deny",
        { reason: "Declined by owner" }
      );
      if (res.ok) {
        state.drafts.delete(prompt.id);
        showToast("Request denied", false);
        await refreshPrompts();
        return;
      }
      if (res.status === 401) {
        enterSignedOutState("Your session expired. Sign in again to continue.");
        return;
      }
      const msg = mapErrorMessage(res.status, res.payload, "deny");
      setCardError(msg);
      if (res.status === 409 || res.status === 410) {
        state.drafts.delete(prompt.id);
        showToast(msg, false);
        await refreshPrompts();
      }
    } catch (_err) {
      setCardError("Unable to reach Keeper server. Try again.");
    } finally {
      state.submitting = false;
      const hasUnlockedVault =
        prompt.kind !== "vault_credential" ||
        state.vaults.some(function (v) {
          return !v.locked;
        });
      if (denyBtn.isConnected) {
        denyBtn.textContent = "Deny";
        denyBtn.disabled = false;
      }
      if (submitBtn.isConnected) {
        submitBtn.disabled =
          state.paused || !hasUnlockedVault || computePromptRemainingSec(prompt) <= 0;
      }
    }
  }

  // Authentication flows
  async function performLogin(token) {
    const cleaned = String(token || "").trim();
    if (!cleaned) {
      setSigninError("Enter your owner token to sign in.");
      return false;
    }

    setSigninError("");
    els.signinSubmitBtn.disabled = true;
    els.signinSubmitBtn.textContent = "Signing in…";

    try {
      const res = await apiPost("/api/v1/owner/auth/login", { token: cleaned });
      if (res.ok) {
        els.ownerTokenInput.value = "";
        await enterAuthenticatedConsole();
        return true;
      }
      setSigninError(mapErrorMessage(res.status, res.payload, "login"));
      return false;
    } catch (_err) {
      setSigninError("Unable to reach Keeper server. Check your connection and try again.");
      return false;
    } finally {
      els.signinSubmitBtn.disabled = false;
      els.signinSubmitBtn.textContent = "Sign in";
    }
  }

  async function enterAuthenticatedConsole() {
    state.authenticated = true;
    state.connection = "connecting";
    showView("console");
    await refreshPrompts();
    connectEventStream();
  }

  async function handleSignOut() {
    els.signOutBtn.disabled = true;
    try {
      await apiPost("/api/v1/owner/auth/logout", {});
    } catch (_err) {
      // Proceed to local sign-out even if network drops.
    } finally {
      els.signOutBtn.disabled = false;
      enterSignedOutState("");
      showToast("Signed out", false);
    }
  }

  // Extract and immediately scrub #kown_... fragment token before history/referrer exposure
  function consumeFragmentToken() {
    const hash = window.location.hash || "";
    if (!hash.startsWith("#kown_")) {
      return null;
    }
    let token = "";
    try {
      token = decodeURIComponent(hash.slice(1)).trim();
    } catch (_err) {
      token = hash.slice(1).trim();
    }
    window.history.replaceState(null, "", window.location.pathname);
    return token || null;
  }

  function bindStaticEvents() {
    els.themeToggle.addEventListener("click", function () {
      const current = document.documentElement.getAttribute("data-theme");
      applyTheme(current === "light" ? "dark" : "light", true);
    });

    els.signOutBtn.addEventListener("click", handleSignOut);

    els.statusPill.addEventListener("click", function () {
      if (state.authenticated && state.connection === "reconnecting") {
        connectEventStream();
        refreshPrompts();
      }
    });

    els.reconnectRetryBtn.addEventListener("click", function () {
      if (state.authenticated) {
        connectEventStream();
        refreshPrompts();
      }
    });

    els.tokenToggleBtn.addEventListener("click", function () {
      const reveal = els.ownerTokenInput.type === "password";
      els.ownerTokenInput.type = reveal ? "text" : "password";
      els.tokenToggleBtn.textContent = reveal ? "Hide" : "Show";
      els.tokenToggleBtn.setAttribute("aria-pressed", String(reveal));
      els.tokenToggleBtn.setAttribute(
        "aria-label",
        reveal ? "Hide owner token" : "Show owner token"
      );
    });

    els.signinForm.addEventListener("submit", function (event) {
      event.preventDefault();
      performLogin(els.ownerTokenInput.value);
    });

    els.copyCertBtn.addEventListener("click", async function () {
      const text =
        formatCertFingerprintSingleLine(state.certSha256) ||
        (els.certFingerprint.textContent || "").trim();
      if (!text) {
        return;
      }
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
          els.copyCertBtn.textContent = "Copied";
          window.setTimeout(function () {
            els.copyCertBtn.textContent = "Copy";
          }, 1600);
        }
      } catch (_err) {
        showToast("Select and copy the fingerprint manually.", false);
      }
    });

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden && state.authenticated) {
        refreshPrompts();
        if (!state.eventSource || state.eventSource.readyState === EventSource.CLOSED) {
          connectEventStream();
        }
      }
    });

    window.addEventListener("pagehide", function () {
      clearAllDrafts();
      closeEventStream();
      stopCountdownTimer();
    });
  }

  async function bootstrap() {
    els.statusPill = byId("status-pill");
    els.statusPillText = byId("status-pill-text");
    els.themeToggle = byId("theme-toggle");
    els.themeIconSun = byId("theme-icon-sun");
    els.themeIconMoon = byId("theme-icon-moon");
    els.signOutBtn = byId("sign-out-btn");
    els.toastBar = byId("toast-bar");
    els.toastText = byId("toast-text");
    els.viewLoading = byId("view-loading");
    els.viewSignin = byId("view-signin");
    els.viewConsole = byId("view-console");
    els.signinForm = byId("signin-form");
    els.ownerTokenInput = byId("owner-token-input");
    els.tokenToggleBtn = byId("token-toggle-btn");
    els.signinError = byId("signin-error");
    els.signinSubmitBtn = byId("signin-submit-btn");
    els.certDisclosure = byId("cert-disclosure");
    els.certHostRow = byId("cert-host-row");
    els.certHostLabel = byId("cert-host-label");
    els.certFingerprint = byId("cert-fingerprint");
    els.copyCertBtn = byId("copy-cert-btn");
    els.pausedBanner = byId("paused-banner");
    els.reconnectBanner = byId("reconnect-banner");
    els.reconnectRetryBtn = byId("reconnect-retry-btn");
    els.consoleEmpty = byId("console-empty");
    els.promptMount = byId("prompt-mount");

    applyTheme(resolveInitialTheme(), false);
    bindStaticEvents();

    const fragmentToken = consumeFragmentToken();

    try {
      const statusRes = await apiGet("/api/v1/owner/auth/status");
      if (statusRes.ok && statusRes.payload) {
        state.certSha256 = String(statusRes.payload.cert_sha256 || "");
        state.hostLabel = String(statusRes.payload.host_label || "");
        updateCertDisclosure();
        if (statusRes.payload.authenticated && !fragmentToken) {
          await enterAuthenticatedConsole();
          return;
        }
      }
    } catch (_err) {
      // Proceed to login or fragment auth attempt below.
    }

    if (fragmentToken) {
      showView("signin");
      await performLogin(fragmentToken);
      return;
    }

    enterSignedOutState("");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bootstrap);
  } else {
    bootstrap();
  }
})();
