/* Intercepts left-clicks on http(s) links and asks PhishGuard before navigating. */

(() => {
  if (window.__phishGuardInstalled) {
    return;
  }
  window.__phishGuardInstalled = true;

  let busy = false;
  let toast = null;
  let enabled = true;

  chrome.storage.local.get({ enabled: true }).then((stored) => {
    enabled = stored.enabled !== false;
  }).catch(() => {});

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.enabled) {
      enabled = changes.enabled.newValue !== false;
    }
  });

  function removeToast() {
    if (toast && toast.parentNode) {
      toast.parentNode.removeChild(toast);
    }
    toast = null;
  }

  function buildToast(message, options) {
    removeToast();
    const root = document.createElement("div");
    root.className = "pg-toast";
    root.setAttribute("role", "status");

    const spinner = document.createElement("span");
    spinner.className = "pg-spinner";
    if (options && options.hideSpinner) {
      spinner.hidden = true;
    }

    const text = document.createElement("span");
    text.className = "pg-toast-text";
    text.textContent = message;
    root.appendChild(spinner);
    root.appendChild(text);

    if (options && options.actionLabel && typeof options.onAction === "function") {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "pg-toast-action";
      button.textContent = options.actionLabel;
      button.addEventListener("click", options.onAction);
      root.appendChild(button);
    }
    if (options && options.dismissible) {
      const close = document.createElement("button");
      close.type = "button";
      close.className = "pg-toast-close";
      close.setAttribute("aria-label", "Dismiss");
      close.textContent = "×";
      close.addEventListener("click", removeToast);
      root.appendChild(close);
    }
    document.documentElement.appendChild(root);
    toast = root;
    return root;
  }

  function eligibleLink(event) {
    const middleClick = event.type === "auxclick" && event.button === 1;
    if (!enabled || event.defaultPrevented) {
      return null;
    }
    if (!middleClick && event.button !== 0) {
      return null;
    }
    if (event.altKey || event.shiftKey) {
      return null;
    }
    const anchor = event.target && event.target.closest ? event.target.closest("a[href]") : null;
    if (!anchor) {
      return null;
    }
    if (anchor.hasAttribute("download") || anchor.dataset.phishguardSkip === "true") {
      return null;
    }
    const rawHref = anchor.getAttribute("href") || "";
    if (!rawHref || rawHref.startsWith("#") || /^javascript:/i.test(rawHref)) {
      return null;
    }
    let url;
    try {
      url = new URL(anchor.href, document.baseURI);
    } catch (_error) {
      return null;
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return null;
    }
    // Ctrl-click, command-click, middle-click and target="_blank" mean a new tab;
    // open the checked link where the browser would have opened it.
    const newTab = middleClick || event.ctrlKey || event.metaKey || anchor.target === "_blank";
    return { anchor, url: url.href, newTab };
  }

  async function handleClick(event) {
    const match = eligibleLink(event);
    if (!match) {
      return;
    }
    const href = match.url;
    const newTab = match.newTab;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (busy) {
      buildToast("A link check is already running. Wait for it to finish, then click again.", {
        hideSpinner: true,
        dismissible: true,
      });
      return;
    }
    busy = true;
    buildToast("PhishGuard is checking this link…");

    const openAnyway = () => {
      if (newTab) {
        window.open(href, "_blank", "noopener");
      } else {
        window.location.assign(href);
      }
    };

    try {
      const response = await chrome.runtime.sendMessage({ type: "pg:check-and-open", url: href, newTab });
      if (!response || !response.handled) {
        const detail =
          response && response.error && response.error.message
            ? ` (${response.error.message})`
            : "";
        buildToast(`PhishGuard could not start the check${detail}.`, {
          hideSpinner: true,
          actionLabel: "Open link anyway",
          onAction: openAnyway,
          dismissible: true,
        });
      } else {
        removeToast();
      }
    } catch (_error) {
      // The extension was reloaded or updated while this page stayed open.
      buildToast("PhishGuard is unavailable on this page. Reload the page, or open the link anyway.", {
        hideSpinner: true,
        actionLabel: "Open link anyway",
        onAction: openAnyway,
        dismissible: true,
      });
    } finally {
      busy = false;
    }
  }

  document.addEventListener("click", handleClick, true);
  document.addEventListener("auxclick", handleClick, true);
})();
