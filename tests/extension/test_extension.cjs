// Unit tests for extension logic that run without a browser.
// Each script is evaluated in a vm context with the minimal DOM/chrome stubs
// its helpers touch.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const EXT = path.resolve(__dirname, "..", "..", "extension");

function read(name) {
  return fs.readFileSync(path.join(EXT, name), "utf8");
}

function stubElement() {
  return {
    value: "",
    checked: false,
    disabled: false,
    textContent: "",
    className: "",
    hidden: false,
    addEventListener: () => {},
    replaceChildren: () => {},
    appendChild: () => {},
    setAttribute: () => {},
    querySelector: () => stubElement(),
  };
}

function loadScript(name, documentStub, chromeOverrides) {
  const elements = {};
  const document = documentStub || {
    getElementById: (id) => {
      if (!elements[id]) elements[id] = stubElement();
      return elements[id];
    },
    createElement: () => stubElement(),
    addEventListener: () => {},
  };
  const context = {
    console,
    URL,
    URLSearchParams,
    setTimeout,
    clearTimeout,
    AbortController,
    document,
    window: {
      location: { assign: () => {}, replace: () => {}, href: "https://site.example/page" },
      open: () => {},
      close: () => {},
      history: { length: 1, back: () => {} },
    },
    chrome: {
      storage: {
        local: { get: async () => ({}), set: async () => {} },
        session: { get: async () => ({}), remove: async () => {} },
        onChanged: { addListener: () => {} },
      },
      runtime: {
        sendMessage: async () => ({ ok: true }),
        onMessage: { addListener: () => {} },
        onInstalled: { addListener: () => {} },
        onStartup: { addListener: () => {} },
        openOptionsPage: () => {},
        lastError: null,
      },
      tabs: {
        create: async () => ({ id: 1 }),
        update: async () => ({}),
        getCurrent: async () => null,
        onActivated: { addListener: () => {} },
      },
      contextMenus: { removeAll: () => {}, create: () => {}, onClicked: { addListener: () => {} } },
      permissions: { request: async () => true, contains: async () => true },
      action: {
        setBadgeText: async () => {},
        setBadgeBackgroundColor: async () => {},
      },
      ...(chromeOverrides || {}),
    },
  };
  vm.createContext(context);
  vm.runInContext(read(name), context, { filename: name });
  return context;
}

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

// --- options.js: validate ---------------------------------------------------

function validateWith(values) {
  const inputs = {
    "api-base": { ...stubElement(), value: values.apiBase },
    "api-key": { ...stubElement(), value: values.apiKey },
    "user-email": { ...stubElement(), value: values.userEmail },
    "enabled": { ...stubElement(), checked: true },
  };
  const document = {
    getElementById: (id) => inputs[id] || stubElement(),
    createElement: () => stubElement(),
    addEventListener: () => {},
  };
  const context = loadScript("options.js", document);
  return vm.runInContext("validate", context)({
    apiBase: values.apiBase,
    apiKey: values.apiKey,
    userEmail: values.userEmail,
    enabled: true,
  });
}

test("options validate accepts localhost http and a real key", () => {
  const result = validateWith({ apiBase: "http://127.0.0.1:8000", apiKey: "pg_ext_abc", userEmail: "a@b.example" });
  assert.equal(result.ok, true);
  assert.equal(result.origin, "http://127.0.0.1:8000");
});

test("options validate rejects remote plain http", () => {
  const result = validateWith({ apiBase: "http://192.168.1.10:8000", apiKey: "pg_ext_abc", userEmail: "" });
  assert.equal(result.ok, false);
  assert.match(result.message, /https/);
});

test("options validate rejects the demo admin key", () => {
  const result = validateWith({ apiBase: "http://127.0.0.1:8000", apiKey: "pg_admin_local_demo_key", userEmail: "" });
  assert.equal(result.ok, false);
  assert.match(result.message, /admin key/);
});

test("options validate rejects any admin-role key", () => {
  const result = validateWith({ apiBase: "http://127.0.0.1:8000", apiKey: "pg_admin_real_production_key", userEmail: "" });
  assert.equal(result.ok, false);
  assert.match(result.message, /admin key/);
});

test("options validate rejects a query string in the base URL", () => {
  const result = validateWith({ apiBase: "http://127.0.0.1:8000/?x=1", apiKey: "pg_ext_abc", userEmail: "" });
  assert.equal(result.ok, false);
  assert.match(result.message, /query/);
});

test("options test connection refuses an admin key before any request", async () => {
  const settings = {
    apiBase: "http://127.0.0.1:8000",
    apiKey: "pg_admin_real_key",
    userEmail: "",
    enabled: true,
  };
  const initialValues = {
    "api-base": settings.apiBase,
    "api-key": "",
    "user-email": "",
    "enabled": true,
  };
  const handlers = {};
  const nodes = {};
  function node(id) {
    if (!nodes[id]) {
      const stub = stubElement();
      stub.id = id;
      stub.value = initialValues[id] !== undefined ? String(initialValues[id]) : "";
      stub.checked = id === "enabled";
      stub.children = [];
      stub.replaceChildren = () => {
        stub.children = [];
      };
      stub.appendChild = (child) => {
        stub.children.push(child);
        return child;
      };
      stub.addEventListener = (type, handler) => {
        handlers[`${id}:${type}`] = handler;
      };
      nodes[id] = stub;
    }
    return nodes[id];
  }
  const sent = [];
  const document = {
    getElementById: (id) => node(id),
    createElement: () => stubElement(),
    addEventListener: () => {},
  };
  const context = loadScript("options.js", document, {
    runtime: {
      sendMessage: async (message) => {
        sent.push(message);
        return { ok: true };
      },
      getManifest: () => ({ version: "1.0.0" }),
    },
    storage: {
      local: { get: async () => settings, set: async () => {} },
      onChanged: { addListener: () => {} },
    },
    permissions: { request: async () => true, contains: async () => true },
  });
  await vm.runInContext("init", context)();
  await handlers["test-button:click"]();
  assert.equal(sent.length, 0);
  assert.match(nodes["status"].children[0].textContent, /admin key/);
});

test("options reset asks for confirmation and restores defaults", async () => {
  const settings = {
    apiBase: "https://custom.example",
    apiKey: "pg_ext_custom",
    userEmail: "staff@client.example",
    enabled: false,
  };
  const initialValues = {
    "api-base": "https://custom.example",
    "api-key": "pg_ext_custom",
    "user-email": "staff@client.example",
    "enabled": false,
  };
  const handlers = {};
  const nodes = {};
  const stored = [];
  let confirmAnswer = false;
  function node(id) {
    if (!nodes[id]) {
      const stub = stubElement();
      stub.id = id;
      stub.value = initialValues[id] !== undefined ? String(initialValues[id]) : "";
      stub.checked = Boolean(initialValues[id]);
      stub.children = [];
      stub.replaceChildren = () => {
        stub.children = [];
      };
      stub.appendChild = (child) => {
        stub.children.push(child);
        return child;
      };
      stub.addEventListener = (type, handler) => {
        handlers[`${id}:${type}`] = handler;
      };
      nodes[id] = stub;
    }
    return nodes[id];
  }
  const document = {
    getElementById: (id) => node(id),
    createElement: () => stubElement(),
    addEventListener: () => {},
  };
  const context = loadScript("options.js", document, {
    runtime: {
      getManifest: () => ({ version: "1.0.0" }),
      sendMessage: async () => ({ ok: true }),
    },
    storage: {
      local: {
        get: async () => settings,
        set: async (value) => {
          stored.push(value);
        },
      },
      onChanged: { addListener: () => {} },
    },
  });
  context.window.confirm = () => confirmAnswer;
  await vm.runInContext("init", context)();

  // Cancelled confirmation keeps the current values and writes nothing.
  await handlers["reset-button:click"]();
  assert.equal(stored.length, 0);
  assert.equal(nodes["api-key"].value, "pg_ext_custom");

  confirmAnswer = true;
  await handlers["reset-button:click"]();
  assert.equal(stored.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(stored[0])), {
    apiBase: "http://127.0.0.1:8000",
    apiKey: "",
    userEmail: "",
    enabled: true,
  });
  assert.equal(nodes["api-base"].value, "http://127.0.0.1:8000");
  assert.equal(nodes["api-key"].value, "");
  assert.equal(nodes["enabled"].checked, true);
  assert.match(nodes["status"].children[0].textContent, /Defaults restored/);
});

// --- content.js: eligibleLink behaviour through a fake DOM -------------------

function contentContext() {
  const listeners = {};
  const sent = [];
  const document = {
    addEventListener: (type, handler) => {
      listeners[type] = handler;
    },
    baseURI: "https://site.example/page",
    documentElement: { appendChild: () => {} },
    createElement: () => stubElement(),
  };
  const context = loadScript("content.js", document, {
    storage: {
      local: { get: async () => ({ enabled: true }), set: async () => {} },
      onChanged: { addListener: () => {} },
    },
    runtime: {
      sendMessage: async (message) => {
        sent.push(message);
        return { handled: true };
      },
    },
  });
  return { context, listeners, sent };
}

async function resetContent() {
  const ctx = contentContext();
  await new Promise((resolve) => setTimeout(resolve, 0));
  return ctx;
}

function makeEvent(overrides) {
  return {
    type: "click",
    button: 0,
    ctrlKey: false,
    metaKey: false,
    altKey: false,
    shiftKey: false,
    defaultPrevented: false,
    preventDefault() {},
    stopImmediatePropagation() {},
    target: null,
    ...overrides,
  };
}

function makeAnchor(href, overrides) {
  return {
    href,
    target: "",
    dataset: {},
    hasAttribute: () => false,
    getAttribute: (name) => (name === "href" ? href : ""),
    closest: function (selector) {
      return selector === "a[href]" ? this : null;
    },
    ...overrides,
  };
}

async function clickAndCollect(overrides) {
  const { listeners, sent } = await resetContent();
  listeners.click(makeEvent(overrides));
  await new Promise((resolve) => setTimeout(resolve, 0));
  return sent;
}

test("content.js ignores shift and alt clicks", async () => {
  const sent = await clickAndCollect({ target: makeAnchor("https://safe.example/"), shiftKey: true });
  assert.equal(sent.length, 0);
});

test("content.js flags ctrl-click, middle-click and target=_blank as new tabs", async () => {
  const plain = await clickAndCollect({ target: makeAnchor("https://safe.example/") });
  assert.equal(plain.length, 1);
  assert.equal(plain[0].type, "pg:check-and-open");
  assert.equal(plain[0].newTab, false);

  const ctrl = await clickAndCollect({ target: makeAnchor("https://safe.example/"), ctrlKey: true });
  assert.equal(ctrl[0].newTab, true);

  const blank = await clickAndCollect({ target: makeAnchor("https://safe.example/", { target: "_blank" }) });
  assert.equal(blank[0].newTab, true);
});

test("content.js ignores non-http links, downloads and same-page anchors", async () => {
  assert.equal((await clickAndCollect({ target: makeAnchor("javascript:alert(1)") })).length, 0);
  assert.equal((await clickAndCollect({ target: makeAnchor("#section") })).length, 0);
  assert.equal(
    (
      await clickAndCollect({
        target: makeAnchor("https://safe.example/", { hasAttribute: (n) => n === "download" }),
      })
    ).length,
    0
  );
});

// --- warning.js: openingHostHint and verdict gating --------------------------

test("warning host hint only shows when the address bar hides the host", () => {
  const context = loadScript("warning.js", {
    getElementById: () => stubElement(),
    createElement: () => stubElement(),
    addEventListener: () => {},
  });
  const hint = vm.runInContext("openingHostHint", context);
  assert.equal(hint("https://www.example.com/login"), "");
  assert.equal(hint("https://supplier.example@evil.example/"), "evil.example");
  assert.equal(hint("https://user:pass@example.com/"), "example.com");
  assert.equal(hint("http://example.com:80/login"), "");
  assert.equal(hint("https://example.com/login"), "");
});

test("warning page offers continue only for suspicious verdicts", () => {
  const source = read("warning.js");
  assert.match(source, /verdict === "suspicious"/);
  assert.match(source, /btn-continue/);
});

function warningContext() {
  const created = [];
  function element(tag) {
    return {
      tag,
      className: "",
      textContent: "",
      childNodes: [],
      children: [],
      listeners: {},
      append(...kids) {
        this.childNodes.push(...kids);
        this.children.push(...kids);
      },
      appendChild(child) {
        this.childNodes.push(child);
        this.children.push(child);
        return child;
      },
      replaceChildren() {
        this.childNodes = [];
        this.children = [];
      },
      addEventListener(type, handler) {
        this.listeners[type] = handler;
      },
      setAttribute() {},
      get childElementCount() {
        return this.children.length;
      },
    };
  }
  const rootNode = element("div");
  const document = {
    getElementById: (id) => (id === "warning-root" ? rootNode : element("div")),
    createElement: (tag) => {
      const node = element(tag);
      created.push(node);
      return node;
    },
    createTextNode: (text) => ({ text }),
    addEventListener: () => {},
  };
  const context = loadScript("warning.js", document, {});
  return { context, rootNode, created };
}

function descendants(node, out = []) {
  out.push(node);
  for (const child of node.children || []) {
    descendants(child, out);
  }
  return out;
}

test("warning renderDecision shows continue only for suspicious and lists reasons", () => {
  const suspicious = warningContext();
  vm.runInContext("renderDecision", suspicious.context)({
    kind: "warn",
    target: "https://supplier.example@evil.example/login",
    response: {
      verdict: "suspicious",
      source: "model",
      score: 0.4,
      verdict_id: 5,
      reasons: [{ text: "Reason one." }, { text: "Reason two." }],
    },
  });
  const suspiciousNodes = descendants(suspicious.rootNode);
  assert.ok(suspiciousNodes.some((node) => String(node.className || "").includes("btn-continue")));
  assert.ok(suspiciousNodes.some((node) => node.textContent === "Opens: evil.example"));
  assert.ok(suspiciousNodes.some((node) => node.textContent === "Reason one."));
  assert.ok(suspiciousNodes.some((node) => node.textContent === "Reason two."));

  const phishing = warningContext();
  vm.runInContext("renderDecision", phishing.context)({
    kind: "block",
    target: "https://www.example.com/login",
    response: {
      verdict: "phishing",
      source: "model",
      score: 0.9,
      verdict_id: 6,
      reasons: [{ text: "Reason one." }, { text: "Reason two." }],
    },
  });
  const phishingNodes = descendants(phishing.rootNode);
  assert.equal(phishingNodes.some((node) => String(node.className || "").includes("btn-continue")), false);
  assert.equal(phishingNodes.some((node) => node.className === "opens"), false);
  assert.ok(phishingNodes.some((node) => node.textContent === "Go back to safety"));
});

// --- popup.js: report box gating ---------------------------------------------

test("popup report box is omitted for safe verdicts", () => {
  const source = read("popup.js");
  assert.match(source, /if \(verdict === "safe"\) \{[\s\S]{0,40}return null;/);
});

// --- background.js: connection test and report error codes -------------------

function backgroundContext(fetchImpl, storageValues) {
  const context = loadScript(
    "background.js",
    {
      getElementById: () => stubElement(),
      createElement: () => stubElement(),
      addEventListener: () => {},
    },
    {
      storage: {
        local: {
          get: async () => storageValues || { apiBase: "http://127.0.0.1:8000", apiKey: "pg_ext_abc" },
          set: async () => {},
        },
        onChanged: { addListener: () => {} },
      },
    }
  );
  context.fetch = fetchImpl;
  return context;
}

test("background testConnection rejects the admin key role", async () => {
  const context = backgroundContext(async (url) => {
    if (String(url).endsWith("/api/v1/me")) {
      return { ok: true, status: 200, json: async () => ({ role: "admin", client: "admin" }) };
    }
    return { ok: true, status: 200, json: async () => ({ status: "ok", version: "1.0.0", model_version: "v1" }) };
  });
  const testConnection = vm.runInContext("testConnection", context);
  const result = await testConnection({ apiBase: "http://127.0.0.1:8000", apiKey: "pg_admin_local_demo_key" });
  assert.equal(result.ok, false);
  assert.match(result.message, /admin key/);
});

test("background testConnection reports degraded 503 health", async () => {
  const context = backgroundContext(async () => ({
    ok: false,
    status: 503,
    json: async () => ({ status: "degraded", database: "error", model_version: null }),
  }));
  const testConnection = vm.runInContext("testConnection", context);
  const result = await testConnection({ apiBase: "http://127.0.0.1:8000", apiKey: "pg_ext_abc" });
  assert.equal(result.ok, false);
  assert.match(result.message, /degraded/);
});

test("background submitReport passes through already_reported error code", async () => {
  const context = backgroundContext(async () => ({
    ok: false,
    status: 409,
    json: async () => ({ error: { code: "already_reported", message: "already reported" } }),
  }));
  const submitReport = vm.runInContext("submitReport", context);
  const result = await submitReport(1, "note");
  assert.equal(result.ok, false);
  assert.equal(result.code, "already_reported");
});

test("background context-menu check ignores non-http links and opens safe ones", async () => {
  const opened = [];
  let clickHandler = null;
  const context = loadScript(
    "background.js",
    {
      getElementById: () => stubElement(),
      createElement: () => stubElement(),
      addEventListener: () => {},
    },
    {
      storage: {
        local: {
          get: async () => ({ apiBase: "http://127.0.0.1:8000", apiKey: "pg_ext_abc" }),
          set: async () => {},
        },
        session: { get: async () => ({}), set: async () => {}, remove: async () => {} },
        onChanged: { addListener: () => {} },
      },
      tabs: {
        create: async (opts) => {
          opened.push(opts.url);
          return { id: 1 };
        },
        update: async () => ({}),
        getCurrent: async () => null,
        onActivated: { addListener: () => {} },
      },
      contextMenus: {
        removeAll: () => {},
        create: () => {},
        onClicked: { addListener: (handler) => (clickHandler = handler) },
      },
    }
  );
  context.fetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ verdict: "safe", verdict_id: 1, reasons: [] }),
  });
  assert.equal(typeof clickHandler, "function");

  await clickHandler({ menuItemId: "pg-check-link", linkUrl: "ftp://example.com/" });
  assert.equal(opened.length, 0);

  await clickHandler({ menuItemId: "pg-check-link", linkUrl: "https://safe.example/page" });
  assert.deepEqual(opened, ["https://safe.example/page"]);
});

// --- popup.js: open full warning page action ---------------------------------

function popupContext(sendMessage) {
  const created = [];
  function element(tag) {
    return {
      tag,
      children: [],
      listeners: {},
      className: "",
      textContent: "",
      disabled: false,
      hidden: false,
      type: "",
      title: "",
      addEventListener(type, handler) {
        this.listeners[type] = handler;
      },
      appendChild(child) {
        this.children.push(child);
        return child;
      },
      append(...kids) {
        this.children.push(...kids);
      },
      get childElementCount() {
        return this.children.length;
      },
      setAttribute() {},
      focus() {},
      replaceChildren() {
        this.children = [];
      },
    };
  }
  const byId = {};
  const document = {
    getElementById(id) {
      if (!byId[id]) byId[id] = element("div");
      return byId[id];
    },
    createElement(tag) {
      const node = element(tag);
      created.push(node);
      return node;
    },
    addEventListener() {},
  };
  const context = loadScript("popup.js", document, {
    runtime: {
      sendMessage,
      openOptionsPage: () => {},
    },
  });
  return { context, created, byId };
}

function findNode(nodes, predicate) {
  for (const node of nodes) {
    if (predicate(node)) return node;
    const found = findNode(node.children || [], predicate);
    if (found) return found;
  }
  return null;
}

test("popup opens the warning page for a risky verdict and keeps the button when it fails", async () => {
  const calls = [];
  const { context, created } = popupContext(async (message) => {
    calls.push(message);
    return { ok: false };
  });
  const renderResult = vm.runInContext("renderResult", context);
  renderResult({
    verdict: "phishing",
    action: "block",
    score: 0.9,
    source: "model",
    verdict_id: 7,
    url: "https://evil.example/login",
    reasons: [{ text: "The link points to a raw IP address." }],
  });
  const button = findNode(created, (node) => node.textContent === "Open full warning page");
  assert.ok(button, "warning page button should be rendered");
  await button.listeners.click();
  assert.equal(calls[0].type, "pg:open-warning");
  assert.equal(calls[0].url, "https://evil.example/login");
  assert.equal(button.disabled, false);
});

test("popup omits the warning page button for a safe verdict", () => {
  const { context, created } = popupContext(async () => ({ ok: true }));
  const renderResult = vm.runInContext("renderResult", context);
  renderResult({
    verdict: "safe",
    action: "allow",
    score: 0.01,
    source: "model",
    verdict_id: 8,
    url: "https://safe.example/",
    reasons: [{ text: "No strong risk signals." }],
  });
  assert.equal(findNode(created, (node) => node.textContent === "Open full warning page"), null);
});

test("popup report form sends the note and handles duplicate reports", async () => {
  const calls = [];
  const { context, created } = popupContext(async (message) => {
    calls.push(message);
    if (message.type === "pg:report") {
      return calls.length === 1
        ? { ok: true, data: { id: 1 } }
        : { ok: false, code: "already_reported", message: "already reported" };
    }
    return { ok: true };
  });
  const buildReportBox = vm.runInContext("buildReportBox", context);
  const box = buildReportBox(42, "phishing");
  const form = box.children.find((node) => node.tag === "form");
  const textarea = findNode(form.children, (node) => node.tag === "textarea");
  const button = findNode(form.children, (node) => node.tag === "button");
  const message = findNode(form.children, (node) => node.className === "form-message");
  assert.ok(form && textarea && button && message);

  textarea.value = "  our supplier portal  ";
  await form.listeners.submit({ preventDefault() {} });
  assert.equal(calls[0].type, "pg:report");
  assert.equal(calls[0].verdict_id, 42);
  assert.equal(calls[0].note, "our supplier portal");
  assert.equal(button.disabled, true);
  assert.equal(textarea.disabled, true);
  assert.match(message.textContent, /Report received/);

  // A duplicate response is treated as a terminal success state too.
  const secondBox = buildReportBox(42, "phishing");
  const secondForm = secondBox.children.find((node) => node.tag === "form");
  const secondTextarea = findNode(secondForm.children, (node) => node.tag === "textarea");
  const secondButton = findNode(secondForm.children, (node) => node.tag === "button");
  const secondMessage = findNode(secondForm.children, (node) => node.className === "form-message");
  secondTextarea.value = "again";
  await secondForm.listeners.submit({ preventDefault() {} });
  assert.equal(secondButton.disabled, true);
  assert.match(secondMessage.textContent, /already sent/);
});

(async () => {
  let passed = 0;
  for (const entry of tests) {
    try {
      await entry.fn();
      passed += 1;
      console.log(`pass ${entry.name}`);
    } catch (error) {
      console.error(`FAIL ${entry.name}: ${error.message}`);
      process.exitCode = 1;
    }
  }
  console.log(`${passed}/${tests.length} extension tests passed`);
})();
