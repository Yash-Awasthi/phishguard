/* Popup: check the active tab URL or a pasted link and report false positives. */

const DEFAULT_SETTINGS = { apiBase: "http://127.0.0.1:8000", apiKey: "", userEmail: "", enabled: true };

const elements = {
  setupCallout: document.getElementById("setup-callout"),
  setupOptions: document.getElementById("setup-options"),
  openOptions: document.getElementById("open-options"),
  currentUrl: document.getElementById("current-url"),
  checkCurrent: document.getElementById("check-current"),
  checkForm: document.getElementById("check-form"),
  urlInput: document.getElementById("url-input"),
  checkButton: document.getElementById("check-button"),
  resultArea: document.getElementById("result-area"),
  resultStatus: document.getElementById("result-status"),
};

let activeTab = null;
let lastResult = null;

function openOptions() {
  chrome.runtime.openOptionsPage();
}

function setText(node, text) {
  node.textContent = text;
}

async function init() {
  elements.openOptions.addEventListener("click", openOptions);
  elements.setupOptions.addEventListener("click", openOptions);
  elements.checkCurrent.addEventListener("click", () => {
    if (activeTab && activeTab.url) {
      runCheck(activeTab.url);
    }
  });
  elements.checkForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const value = elements.urlInput.value.trim();
    if (value) {
      runCheck(value);
    }
  });

  const settings = await chrome.storage.local.get(DEFAULT_SETTINGS);
  if (!String(settings.apiKey || "").trim()) {
    elements.setupCallout.hidden = false;
  }

  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs && tabs[0] ? tabs[0] : null;
  } catch (_error) {
    activeTab = null;
  }
  if (activeTab && /^https?:\/\//i.test(activeTab.url || "")) {
    let host = activeTab.url;
    try {
      const parsed = new URL(activeTab.url);
      host = parsed.hostname + (parsed.pathname !== "/" ? parsed.pathname : "");
    } catch (_error) {
      host = activeTab.url;
    }
    setText(elements.currentUrl, host);
    elements.currentUrl.title = activeTab.url;
    elements.checkCurrent.disabled = false;
  } else {
    setText(elements.currentUrl, "This tab is not an http or https page. Use the form below to check a link.");
  }
}

function clearResult() {
  elements.resultArea.replaceChildren();
}

function announce(text) {
  if (elements.resultStatus) {
    elements.resultStatus.textContent = "";
    elements.resultStatus.textContent = text;
  }
}

function showMessage(text, kind) {
  clearResult();
  const box = document.createElement("div");
  box.className = `callout ${kind === "error" ? "callout-error" : "callout-ok"}`;
  box.setAttribute("role", kind === "error" ? "alert" : "status");
  box.textContent = text;
  elements.resultArea.appendChild(box);
  announce(text);
}

function verdictTitle(verdict) {
  if (verdict === "safe") return "This link looks safe";
  if (verdict === "suspicious") return "This link looks suspicious";
  return "This link was blocked";
}

function buildReportBox(verdictId, verdict) {
  if (verdict === "safe") {
    return null;
  }
  const details = document.createElement("details");
  details.className = "report-box";
  const summary = document.createElement("summary");
  summary.textContent = "This link is safe — tell your admin team";
  details.appendChild(summary);

  const form = document.createElement("form");
  const label = document.createElement("label");
  label.className = "field";
  label.htmlFor = "report-note";
  const labelText = document.createElement("span");
  labelText.className = "small muted";
  labelText.textContent = "Optional note for the admin team";
  label.appendChild(labelText);
  const textarea = document.createElement("textarea");
  textarea.id = "report-note";
  textarea.maxLength = 500;
  textarea.placeholder = "For example: this is our supplier's invoice portal.";
  label.appendChild(textarea);
  form.appendChild(label);

  const button = document.createElement("button");
  button.type = "submit";
  button.className = "btn";
  button.textContent = "Send report";
  form.appendChild(button);

  const message = document.createElement("p");
  message.className = "form-message";
  message.setAttribute("aria-live", "polite");
  form.appendChild(message);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    message.className = "form-message";
    message.textContent = "Sending report…";
    try {
      const response = await chrome.runtime.sendMessage({
        type: "pg:report",
        verdict_id: verdictId,
        note: textarea.value.trim(),
      });
      if (response && response.ok) {
        message.className = "form-message ok";
        message.textContent = "Report received. An admin will review it. You can still report through your admin team if the link stays blocked.";
        button.disabled = true;
        textarea.disabled = true;
      } else if (response && response.code === "already_reported") {
        message.className = "form-message ok";
        message.textContent = "A report for this link was already sent. An admin will review it.";
        button.disabled = true;
        textarea.disabled = true;
      } else {
        message.className = "form-message error";
        message.textContent = (response && response.message) || "The report could not be sent.";
        button.disabled = false;
      }
    } catch (_error) {
      message.className = "form-message error";
      message.textContent = "The report could not be sent. Reload the extension and try again.";
      button.disabled = false;
    }
  });

  details.appendChild(form);
  return details;
}

function renderResult(data) {
  lastResult = data;
  clearResult();
  const card = document.createElement("article");
  card.className = `verdict verdict-${data.verdict}`;

  const head = document.createElement("div");
  head.className = "verdict-head";
  const dot = document.createElement("span");
  dot.className = `dot dot-${data.verdict}`;
  dot.setAttribute("aria-hidden", "true");
  const title = document.createElement("span");
  title.className = "verdict-title";
  title.textContent = verdictTitle(data.verdict);
  const badge = document.createElement("span");
  badge.className = `badge badge-${data.verdict}`;
  badge.textContent = data.verdict;
  head.append(dot, title, badge);
  card.appendChild(head);

  const body = document.createElement("div");
  body.className = "verdict-body";

  const url = document.createElement("p");
  url.className = "verdict-url";
  url.textContent = data.url;
  body.appendChild(url);

  const reasons = document.createElement("ul");
  reasons.className = "reasons";
  for (const reason of data.reasons || []) {
    const item = document.createElement("li");
    item.textContent = reason.text;
    reasons.appendChild(item);
  }
  if (!reasons.childElementCount) {
    const item = document.createElement("li");
    item.textContent = "No explanation was returned. Treat this link as untrusted and tell your admin team.";
    reasons.appendChild(item);
  }
  body.appendChild(reasons);

  const meta = document.createElement("div");
  meta.className = "verdict-meta";
  const sourceLabel =
    data.source === "allowlist"
      ? "allow list"
      : data.source === "blocklist"
        ? "block list"
        : `model ${data.model_version || ""}`.trim();
  const parts = [
    `Action: ${data.action}`,
    data.source === "model" ? `Score: ${Number(data.score).toFixed(3)}` : `Source: ${sourceLabel}`,
    data.cached ? "Cached" : "",
    `Verdict #${data.verdict_id}`,
  ].filter(Boolean);
  for (const part of parts) {
    const span = document.createElement("span");
    span.textContent = part;
    meta.appendChild(span);
  }
  body.appendChild(meta);

  if (data.verdict !== "safe") {
    const warningActions = document.createElement("div");
    warningActions.className = "input-row";
    const openWarning = document.createElement("button");
    openWarning.type = "button";
    openWarning.className = "btn btn-block";
    openWarning.textContent = "Open full warning page";
    openWarning.addEventListener("click", async () => {
      openWarning.disabled = true;
      try {
        const response = await chrome.runtime.sendMessage({
          type: "pg:open-warning",
          url: data.url,
          result: { ok: true, data },
        });
        if (!response || !response.ok) {
          openWarning.disabled = false;
        }
      } catch (_error) {
        openWarning.disabled = false;
      }
    });
    warningActions.appendChild(openWarning);
    body.appendChild(warningActions);
  }

  const report = buildReportBox(data.verdict_id, data.verdict);
  if (report) {
    body.appendChild(report);
  }
  card.appendChild(body);
  elements.resultArea.appendChild(card);
  const firstReason = data.reasons && data.reasons.length ? data.reasons[0].text : "";
  announce(`${verdictTitle(data.verdict)}. ${firstReason}`);
  title.tabIndex = -1;
  title.focus({ preventScroll: true });
}

async function runCheck(url) {
  elements.checkCurrent.disabled = true;
  elements.checkButton.disabled = true;
  clearResult();
  const loading = document.createElement("div");
  loading.className = "callout";
  loading.textContent = "Checking the link with PhishGuard…";
  elements.resultArea.appendChild(loading);
  announce("Checking the link with PhishGuard.");
  try {
    const response = await chrome.runtime.sendMessage({ type: "pg:check", url });
    if (response && response.ok) {
      renderResult(response.data);
    } else if (response && response.code === "not_configured") {
      elements.setupCallout.hidden = false;
      showMessage(response.message, "error");
    } else {
      showMessage((response && response.message) || "The link could not be checked.", "error");
    }
  } catch (_error) {
    showMessage("The extension background service did not respond. Reload the extension and try again.", "error");
  } finally {
    elements.checkButton.disabled = false;
    elements.checkCurrent.disabled = !(activeTab && /^https?:\/\//i.test(activeTab.url || ""));
  }
}

document.addEventListener("DOMContentLoaded", init);
