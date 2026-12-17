/* Warning page: shows block, warning and error decisions stored by the service worker. */

const root = document.getElementById("warning-root");

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function hostOf(value) {
  try {
    return new URL(value).hostname;
  } catch (_error) {
    return value;
  }
}

function openingHostHint(target) {
  // Show the host only when the address bar text differs from the site a browser opens:
  // userinfo before @, a scheme that hides the host, or a backslash trick.
  let url;
  try {
    url = new URL(target);
  } catch (_error) {
    return "";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return "";
  }
  const visible = target.replace(/^[a-z]+:\/\//i, "").split(/[/?#\\]/)[0].toLowerCase();
  const expected = new Set([url.host.toLowerCase(), url.hostname.toLowerCase()]);
  const defaultPort = url.protocol === "https:" ? ":443" : ":80";
  const shown = visible.endsWith(defaultPort) ? visible.slice(0, -defaultPort.length) : visible;
  if (url.username || url.password || !expected.has(shown)) {
    return url.hostname;
  }
  return "";
}

async function closeOrBack() {
  try {
    const current = await chrome.tabs.getCurrent();
    if (current && typeof current.id === "number") {
      await chrome.tabs.remove(current.id);
      return;
    }
  } catch (_error) {
    // fall through to history navigation
  }
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
}

function openTarget(target) {
  if (target && /^https?:\/\//i.test(target)) {
    window.location.replace(target);
  }
}

function renderExpired() {
  root.replaceChildren();
  const card = el("section", "card");
  const banner = el("div", "risk-banner risk-error");
  const icon = el("img");
  icon.src = "icons/icon48.png";
  icon.alt = "";
  banner.append(icon, el("span", "", "Warning no longer available"));
  card.appendChild(banner);
  card.appendChild(el("h1", "", "This warning has expired or was already cleared"));
  card.appendChild(
    el(
      "p",
      "muted",
      "PhishGuard keeps warning details only for the current browser session. Go back to the page where you found the link and click it again to run a fresh check."
    )
  );
  const actions = el("div", "actions");
  const close = el("button", "btn btn-primary", "Close this tab");
  close.type = "button";
  close.addEventListener("click", closeOrBack);
  actions.appendChild(close);
  card.appendChild(actions);
  root.appendChild(card);
}

function renderError(record) {
  const target = String(record.target || "");
  root.replaceChildren();
  const card = el("section", "card");

  const banner = el("div", "risk-banner risk-error");
  const icon = el("img");
  icon.src = "icons/icon48.png";
  icon.alt = "";
  banner.append(icon, el("span", "", "PhishGuard could not check this link"));
  card.appendChild(banner);

  card.appendChild(el("h1", "", "This link has not been checked"));
  card.appendChild(
    el(
      "p",
      "",
      "The check did not complete, so there is no verdict for this link yet. The link was not opened. You can try again once the service is reachable."
    )
  );

  const errorMessage = record.error && record.error.message ? record.error.message : "The check failed.";
  const callout = el("div", "callout callout-error");
  callout.appendChild(el("strong", "", "What went wrong"));
  callout.appendChild(el("span", "", errorMessage));
  if (record.error && record.error.code) {
    callout.appendChild(el("span", "small", `Error code: ${record.error.code}`));
  }
  card.appendChild(callout);

  const targetBox = el("div", "target-box");
  targetBox.append(el("strong", "", "Link you tried to open"), el("br"), document.createTextNode(target || "Unknown address"));
  card.appendChild(targetBox);

  const actions = el("div", "actions");
  const close = el("button", "btn btn-primary", "Go back to safety");
  close.type = "button";
  close.addEventListener("click", closeOrBack);
  actions.appendChild(close);
  if (/^https?:\/\//i.test(target)) {
    const open = el("button", "btn btn-danger", `Open ${hostOf(target)} anyway`);
    open.type = "button";
    open.addEventListener("click", () => openTarget(target));
    actions.appendChild(open);
  }
  card.appendChild(actions);

  if (record.error && record.error.code === "not_configured") {
    const next = el("div", "callout");
    next.appendChild(el("span", "", "The extension still needs its API key. Open the extension options and add the extension key from your PhishGuard setup."));
    const openOptions = el("button", "btn btn-small", "Open extension options");
    openOptions.type = "button";
    openOptions.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "pg:open-options" });
    });
    next.appendChild(openOptions);
    card.appendChild(next);
  }

  root.appendChild(card);
}

function buildReport(verdictId) {
  const details = el("details", "warning-report");
  details.appendChild(el("summary", "", "This link is safe — tell your admin team"));

  const form = el("form");
  const field = el("label", "field");
  field.htmlFor = "warning-report-note";
  const labelText = el("span", "small muted", "Optional note for the admin team");
  field.appendChild(labelText);
  const textarea = el("textarea");
  textarea.id = "warning-report-note";
  textarea.maxLength = 500;
  textarea.placeholder = "For example: this is our supplier's invoice portal and staff need to open it.";
  field.appendChild(textarea);
  form.appendChild(field);

  const button = el("button", "btn btn-primary", "Send false-positive report");
  button.type = "submit";
  form.appendChild(button);

  const message = el("p", "form-message");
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
        message.textContent = "Report received. An admin will review it. Until then, PhishGuard will keep flagging this link.";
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

function renderDecision(record) {
  const data = record.response || {};
  const verdict = data.verdict === "suspicious" ? "suspicious" : "phishing";
  const isBlock = verdict === "phishing";
  const target = String(record.target || data.url || "");
  root.replaceChildren();

  const card = el("section", "card");

  const banner = el("div", `risk-banner ${isBlock ? "risk-block" : "risk-warn"}`);
  const icon = el("img");
  icon.src = "icons/icon48.png";
  icon.alt = "";
  banner.append(icon, el("span", "", isBlock ? "PhishGuard blocked this link" : "PhishGuard flagged this link as suspicious"));
  card.appendChild(banner);

  card.appendChild(el("h1", "", isBlock ? "This link was blocked" : "Be careful with this link"));
  card.appendChild(
    el(
      "p",
      "",
      isBlock
        ? "PhishGuard found strong signs that this page is a phishing attempt. Staff should not enter passwords, payment details or codes on it."
        : "PhishGuard found warning signs on this link. It could be legitimate, but it may be a fake login or payment page. Check with the sender before you continue."
    )
  );

  const targetBox = el("div", "target-box");
  targetBox.append(el("strong", "", "Link you tried to open"), el("br"), document.createTextNode(target));
  const openingHost = openingHostHint(target);
  if (openingHost) {
    targetBox.append(el("span", "opens", `Opens: ${openingHost}`));
  }
  card.appendChild(targetBox);

  card.appendChild(el("h2", "", "Why it was flagged"));
  const reasons = el("ol", "big-reasons");
  for (const reason of data.reasons || []) {
    reasons.appendChild(el("li", "", reason.text));
  }
  if (!reasons.childNodes.length) {
    reasons.appendChild(el("li", "", "PhishGuard could not detail the reason for this decision."));
  }
  card.appendChild(reasons);

  const meta = el("div", "meta-row");
  const source =
    data.source === "allowlist" ? "allow list" : data.source === "blocklist" ? "block list" : `model ${data.model_version || ""}`.trim();
  const metaItems = [`Verdict #${data.verdict_id}`, `Source: ${source}`];
  if (data.source === "model") metaItems.push(`Score: ${Number(data.score).toFixed(3)}`);
  if (data.cached) metaItems.push("Served from decision cache");
  if (data.checked_at) metaItems.push(`Checked ${data.checked_at}`);
  for (const item of metaItems) {
    meta.appendChild(el("span", "", item));
  }
  card.appendChild(meta);

  const actions = el("div", "actions");
  if (!isBlock) {
    const proceed = el("button", "btn btn-continue", `Continue to ${hostOf(target)} anyway`);
    proceed.type = "button";
    proceed.addEventListener("click", () => openTarget(target));
    actions.appendChild(proceed);
  }
  const back = el("button", isBlock ? "btn btn-primary" : "btn", "Go back to safety");
  back.type = "button";
  back.addEventListener("click", closeOrBack);
  actions.appendChild(back);
  card.appendChild(actions);

  if (!isBlock) {
    const hint = el("p", "small muted");
    hint.textContent = "Only continue if you trust this link and expected to open it. When in doubt, close this tab and reach the organisation through its official website or app.";
    card.appendChild(hint);
  }

  if (typeof data.verdict_id === "number") {
    card.appendChild(buildReport(data.verdict_id));
  }
  root.appendChild(card);
}

async function init() {
  const id = new URLSearchParams(window.location.search).get("id");
  if (!id) {
    renderExpired();
    return;
  }
  try {
    const key = `verdict:${id}`;
    const stored = await chrome.storage.session.get(key);
    const record = stored ? stored[key] : null;
    // Remove once read so warning records do not accumulate in session storage.
    await chrome.storage.session.remove(key);
    if (!record) {
      renderExpired();
      return;
    }
    if (record.kind === "error") {
      renderError(record);
    } else {
      renderDecision(record);
    }
  } catch (_error) {
    renderExpired();
  }
}

document.addEventListener("DOMContentLoaded", init);
