/* PhishGuard MV3 service worker: API calls, link opening and context menu. */

const DEFAULT_SETTINGS = {
  apiBase: "http://127.0.0.1:8000",
  apiKey: "",
  userEmail: "",
  enabled: true,
};

const REQUEST_TIMEOUT_MS = 9000;

async function getSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  return {
    apiBase: normalizeBase(stored.apiBase || DEFAULT_SETTINGS.apiBase),
    apiKey: String(stored.apiKey || "").trim(),
    userEmail: String(stored.userEmail || "").trim(),
  };
}

function normalizeBase(value) {
  return String(value || DEFAULT_SETTINGS.apiBase).trim().replace(/\/+$/, "");
}

async function requestJson(url, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    let payload = null;
    try {
      payload = await response.json();
    } catch (_error) {
      payload = null;
    }
    return { response, payload };
  } finally {
    clearTimeout(timer);
  }
}

async function checkUrl(rawUrl) {
  const settings = await getSettings();
  if (!settings.apiKey) {
    return {
      ok: false,
      code: "not_configured",
      message: "PhishGuard is not configured yet. Open the extension options and enter the extension API key.",
    };
  }
  const body = { url: rawUrl };
  if (settings.userEmail) {
    body.user_email = settings.userEmail;
  }
  try {
    const { response, payload } = await requestJson(`${settings.apiBase}/api/v1/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": settings.apiKey,
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      return {
        ok: false,
        code: (payload && payload.error && payload.error.code) || `http_${response.status}`,
        message:
          (payload && payload.error && payload.error.message) ||
          `PhishGuard returned HTTP ${response.status}. Check the API URL and key in options.`,
      };
    }
    if (!payload || typeof payload.verdict !== "string" || typeof payload.verdict_id !== "number") {
      return { ok: false, code: "bad_response", message: "PhishGuard returned an unexpected response." };
    }
    return { ok: true, data: payload };
  } catch (error) {
    const aborted = error && error.name === "AbortError";
    return {
      ok: false,
      code: aborted ? "timeout" : "network_error",
      message: aborted
        ? "The PhishGuard service took too long to respond. Check that it is running, then try again."
        : "Could not reach PhishGuard. Check that the service is running and the API URL in options is correct.",
    };
  }
}

async function submitReport(verdictId, note) {
  const settings = await getSettings();
  if (!settings.apiKey) {
    return { ok: false, message: "Add the extension API key in options before sending a report." };
  }
  const body = { verdict_id: Number(verdictId), note: String(note || "").slice(0, 500) };
  if (settings.userEmail) {
    body.reporter_email = settings.userEmail;
  }
  try {
    const { response, payload } = await requestJson(`${settings.apiBase}/api/v1/reports`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": settings.apiKey,
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      return {
        ok: false,
        code: (payload && payload.error && payload.error.code) || "",
        message:
          (payload && payload.error && payload.error.message) || `Report failed (HTTP ${response.status}).`,
      };
    }
    return { ok: true, data: payload };
  } catch (_error) {
    return { ok: false, message: "Could not reach PhishGuard to send the report." };
  }
}

async function testConnection(overrides) {
  const saved = await getSettings();
  const base = normalizeBase((overrides && overrides.apiBase) || saved.apiBase);
  const key = String((overrides && overrides.apiKey) || saved.apiKey || "").trim();
  if (!/^https?:\/\//i.test(base)) {
    return { ok: false, message: "API URL must start with http:// or https://." };
  }
  if (!key) {
    return { ok: false, message: "Enter the extension API key first." };
  }
  try {
    const health = await requestJson(`${base}/health`, { method: "GET" });
    if (health.response.status === 503 && health.payload && health.payload.status === "degraded") {
      return {
        ok: false,
        message: `The service is running but degraded (database: ${
          health.payload.database || "unknown"
        }, active model: ${health.payload.model_version || "none"}). Check the container logs.`,
      };
    }
    if (!health.response.ok) {
      return {
        ok: false,
        message: `The service answered with HTTP ${health.response.status}. Check the API URL.`,
      };
    }
    const me = await requestJson(`${base}/api/v1/me`, {
      method: "GET",
      headers: { "X-API-Key": key },
    });
    if (!me.response.ok) {
      return {
        ok: false,
        message:
          (me.payload && me.payload.error && me.payload.error.message) ||
          "The API key was not accepted. Use the extension key, not the admin key.",
      };
    }
    if (me.payload.role !== "extension") {
      return {
        ok: false,
        message: "That is the admin key. Use the extension key instead, which starts with pg_ext_.",
      };
    }
    const modelVersion = health.payload && health.payload.model_version;
    return {
      ok: true,
      message: `Connected as ${me.payload.client} (${me.payload.role}). Service version ${
        (health.payload && health.payload.version) || "unknown"
      }, active model ${modelVersion || "unknown"}.`,
      role: me.payload.role,
    };
  } catch (error) {
    return {
      ok: false,
      message:
        error && error.name === "AbortError"
          ? "The connection test timed out."
          : "Could not reach the API URL. Check that PhishGuard is running and the URL is correct (an HTTPS page cannot call plain HTTP unless permitted).",
    };
  }
}

async function showDecisionPage(targetUrl, result) {
  const id = crypto.randomUUID();
  const record = result.ok
    ? {
        kind: result.data.verdict === "suspicious" ? "warn" : "block",
        target: targetUrl,
        response: result.data,
        createdAt: Date.now(),
      }
    : {
        kind: "error",
        target: targetUrl,
        error: { code: result.code || "check_failed", message: result.message || "The link could not be checked." },
        createdAt: Date.now(),
      };
  await chrome.storage.session.set({ [`verdict:${id}`]: record });
  await chrome.tabs.create({ url: chrome.runtime.getURL("warning.html") + `?id=${encodeURIComponent(id)}` });
}

async function flashBadge(tabId, text, color) {
  if (typeof tabId !== "number" || !chrome.action) {
    return;
  }
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    await chrome.action.setBadgeText({ tabId, text });
    setTimeout(() => {
      chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    }, 2500);
  } catch (_error) {
    // Badge feedback is optional; navigation must not fail because of it.
  }
}

async function isApiOrigin(rawUrl) {
  const settings = await getSettings();
  try {
    return new URL(rawUrl).origin === new URL(settings.apiBase).origin;
  } catch (_error) {
    return false;
  }
}

async function handleCheckAndOpen(message, sender) {
  if (await isApiOrigin(message.url)) {
    const tabId = sender && sender.tab && sender.tab.id;
    if (typeof tabId === "number") {
      await chrome.tabs.update(tabId, { url: message.url });
    } else {
      await chrome.tabs.create({ url: message.url });
    }
    return { handled: true, action: "opened" };
  }
  const result = await checkUrl(message.url);
  if (result.ok && result.data.verdict === "safe") {
    const tabId = sender && sender.tab && sender.tab.id;
    if (message.newTab) {
      const created = await chrome.tabs.create({ url: message.url, active: false });
      await flashBadge(created && created.id, "OK", "#047857");
    } else if (typeof tabId === "number") {
      await flashBadge(tabId, "OK", "#047857");
      await chrome.tabs.update(tabId, { url: message.url });
    } else {
      const created = await chrome.tabs.create({ url: message.url });
      await flashBadge(created && created.id, "OK", "#047857");
    }
    return { handled: true, action: "opened" };
  }
  await showDecisionPage(message.url, result);
  return { handled: true, action: result.ok ? "warning" : "error" };
}

chrome.runtime.onInstalled.addListener(async (details) => {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULT_SETTINGS));
  const missing = {};
  for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
    if (stored[key] === undefined) {
      missing[key] = value;
    }
  }
  if (Object.keys(missing).length > 0) {
    await chrome.storage.local.set(missing);
  }
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "pg-check-link",
      title: "Check link with PhishGuard",
      contexts: ["link"],
    });
  });
  if (details && details.reason === "install") {
    chrome.runtime.openOptionsPage();
  }
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== "pg-check-link" || !info.linkUrl) {
    return;
  }
  if (!/^https?:\/\//i.test(info.linkUrl)) {
    return;
  }
  if (await isApiOrigin(info.linkUrl)) {
    await chrome.tabs.create({ url: info.linkUrl });
    return;
  }
  const result = await checkUrl(info.linkUrl);
  if (result.ok && result.data.verdict === "safe") {
    const created = await chrome.tabs.create({ url: info.linkUrl });
    await flashBadge(created && created.id, "OK", "#047857");
    return;
  }
  await showDecisionPage(info.linkUrl, result);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }
  if (message.type === "pg:check") {
    checkUrl(String(message.url || "")).then(sendResponse);
    return true;
  }
  if (message.type === "pg:check-and-open") {
    handleCheckAndOpen(message, sender)
      .then(sendResponse)
      .catch((error) =>
        sendResponse({ handled: false, error: { message: String((error && error.message) || error) } })
      );
    return true;
  }
  if (message.type === "pg:report") {
    submitReport(message.verdict_id, message.note).then(sendResponse);
    return true;
  }
  if (message.type === "pg:open-warning") {
    const result = message.result && typeof message.result === "object" ? message.result : { ok: false, message: "No verdict available." };
    showDecisionPage(String(message.url || ""), result)
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "pg:test-connection") {
    testConnection(message.settings || {}).then(sendResponse);
    return true;
  }
  if (message.type === "pg:open-options") {
    chrome.runtime.openOptionsPage();
    sendResponse({ ok: true });
    return false;
  }
  return false;
});
