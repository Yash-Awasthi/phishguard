/* Options page: API URL, extension API key and optional staff email. */

const DEFAULT_SETTINGS = {
  apiBase: "http://127.0.0.1:8000",
  apiKey: "",
  userEmail: "",
  enabled: true,
};

const form = document.getElementById("options-form");
const apiBaseInput = document.getElementById("api-base");
const apiKeyInput = document.getElementById("api-key");
const userEmailInput = document.getElementById("user-email");
const enabledInput = document.getElementById("enabled");
const saveButton = document.getElementById("save-button");
const testButton = document.getElementById("test-button");
const resetButton = document.getElementById("reset-button");
const statusBox = document.getElementById("status");

function setStatus(message, kind) {
  statusBox.replaceChildren();
  const box = document.createElement("div");
  box.className = `callout ${kind === "error" ? "callout-error" : kind === "ok" ? "callout-ok" : ""}`;
  box.setAttribute("role", kind === "error" ? "alert" : "status");
  box.textContent = message;
  statusBox.appendChild(box);
}

function normalizeBase(value) {
  return String(value || "").trim().replace(/\/+$/, "");
}

function validate(values) {
  const base = normalizeBase(values.apiBase);
  if (!base) {
    return { ok: false, message: "Enter the PhishGuard API URL." };
  }
  let parsed;
  try {
    parsed = new URL(base);
  } catch (_error) {
    return { ok: false, message: "The API URL is not a valid URL. Include http:// or https://." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, message: "The API URL must use http:// or https://." };
  }
  const localHost = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost";
  if (parsed.protocol === "http:" && !localHost) {
    return {
      ok: false,
      message: "Use https:// for a remote server so the API key is not sent in clear text. http:// is allowed only for 127.0.0.1 or localhost.",
    };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, message: "The API URL must not contain a query string or fragment." };
  }
  const key = String(values.apiKey || "").trim();
  if (!key) {
    return { ok: false, message: "Enter the extension key. Ask your PhishGuard administrator for it." };
  }
  if (key === "pg_admin_local_demo_key" || key.startsWith("pg_admin_")) {
    return { ok: false, message: "That is the admin key. Use the extension key instead, which starts with pg_ext_." };
  }
  if (/\s/.test(key)) {
    return { ok: false, message: "The API key must not contain spaces." };
  }
  const email = String(values.userEmail || "").trim();
  if (email && (!/^[A-Za-z0-9.!#$%&'+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(email) || email.includes(".."))) {
    return { ok: false, message: "The staff email is not a valid address. Leave it blank if you do not want it recorded." };
  }
  return {
    ok: true,
    values: { apiBase: base, apiKey: key, userEmail: email, enabled: Boolean(enabledInput.checked) },
    origin: parsed.origin,
  };
}

function currentValues() {
  return {
    apiBase: apiBaseInput.value,
    apiKey: apiKeyInput.value,
    userEmail: userEmailInput.value,
    enabled: Boolean(enabledInput.checked),
  };
}

async function ensureHostPermission(origin) {
  if (!chrome.permissions || !chrome.permissions.request) {
    return true;
  }
  // Request directly: awaiting another call first can drop the click's user gesture.
  return chrome.permissions.request({ origins: [`${origin}/*`] });
}

async function loadSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  apiBaseInput.value = stored.apiBase || DEFAULT_SETTINGS.apiBase;
  apiKeyInput.value = stored.apiKey || "";
  userEmailInput.value = stored.userEmail || "";
  enabledInput.checked = stored.enabled !== false;
}

async function init() {
  await loadSettings();
  try {
    const manifest = chrome.runtime.getManifest();
    document.getElementById("ext-version").textContent = manifest.version;
  } catch (_error) {
    // version label is optional
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const checked = validate(currentValues());
    if (!checked.ok) {
      setStatus(checked.message, "error");
      return;
    }
    saveButton.disabled = true;
    try {
      const granted = await ensureHostPermission(checked.origin);
      if (!granted) {
        setStatus(
          "The browser did not grant access to that API address. Allow access when prompted, or use a localhost address.",
          "error"
        );
        return;
      }
      await chrome.storage.local.set(checked.values);
      apiBaseInput.value = checked.values.apiBase;
      apiKeyInput.value = checked.values.apiKey;
      userEmailInput.value = checked.values.userEmail;
      enabledInput.checked = checked.values.enabled;
      setStatus("Settings saved. New checks will use them immediately.", "ok");
    } catch (_error) {
      setStatus("Settings could not be saved. Try again.", "error");
    } finally {
      saveButton.disabled = false;
    }
  });

  testButton.addEventListener("click", async () => {
    const values = currentValues();
    const base = normalizeBase(values.apiBase);
    const key = String(values.apiKey || "").trim();
    if (!key) {
      setStatus("Enter the extension key before testing the connection.", "error");
      return;
    }
    if (key.startsWith("pg_admin_")) {
      setStatus("That is the admin key. Use the extension key instead, which starts with pg_ext_.", "error");
      return;
    }
    try {
      const parsed = new URL(base);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("bad protocol");
      }
    } catch (_error) {
      setStatus("Enter a valid API URL starting with http:// or https:// before testing.", "error");
      return;
    }
    testButton.disabled = true;
    setStatus("Testing the connection…", "info");
    try {
      const parsed = new URL(base);
      const granted = await ensureHostPermission(parsed.origin);
      if (!granted) {
        setStatus("The browser did not grant access to that API address. Save settings first and allow access when prompted.", "error");
        return;
      }
      const response = await chrome.runtime.sendMessage({
        type: "pg:test-connection",
        settings: { apiBase: base, apiKey: values.apiKey },
      });
      if (response && response.ok) {
        setStatus(response.message, "ok");
      } else {
        setStatus((response && response.message) || "The connection test failed.", "error");
      }
    } catch (_error) {
      setStatus("The extension background service did not respond. Reload the extension and try again.", "error");
    } finally {
      testButton.disabled = false;
    }
  });

  resetButton.addEventListener("click", async () => {
    const confirmed = window.confirm(
      "Clear the API URL, extension key and email from this browser profile? The access permission for the API address stays granted."
    );
    if (!confirmed) return;
    await chrome.storage.local.set(DEFAULT_SETTINGS);
    apiBaseInput.value = DEFAULT_SETTINGS.apiBase;
    apiKeyInput.value = DEFAULT_SETTINGS.apiKey;
    userEmailInput.value = DEFAULT_SETTINGS.userEmail;
    enabledInput.checked = DEFAULT_SETTINGS.enabled;
    setStatus("Defaults restored. Add your extension API key before checking links.", "info");
  });
}

document.addEventListener("DOMContentLoaded", init);
