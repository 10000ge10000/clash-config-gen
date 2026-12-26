(function () {
  "use strict";

  var DRAFT_KEYS = [
    "proxies",
    "global_config",
    "custom_rules",
    "custom_rule_providers",
    "selected_rule_type",
    "import_sources"
  ];

  var state = {
    user: null,
    csrfToken: "",
    authCsrf: "",
    authenticated: false,
    loading: true,
    config: emptyDraft(),
    subscription: {},
    nodeFormSchema: {},
    globalConfigSchema: {},
    presets: {},
    dnsPresets: {},
    providerDefaults: {},
    ruleCatalog: {},
    reservedRulesetNames: [],
    ruleEditIndex: null,
    subQrMode: "app",
    allTargets: [],
    // 服务端给出的双协议合并建议（只针对尚未加入 VPS 组的节点）。
    dualSuggestions: [],
    counts: {},
    warnings: [],
    importMethod: "yaml",
    nodeQuery: "",
    nodeForm: { open: false, index: null, protocol: "", raw: false },
    // 当前显示的步骤；非当前步骤的区块变化只标记待渲染，切换或空闲时再渲染。
    activeStep: 1,
    dirtyGeneration: 0,
    savedGeneration: 0,
    saveTimer: null,
    saveSequence: Promise.resolve(),
    savePending: 0,
    saveInFlight: false,
    saveError: null,
    validation: null,
    validatedGeneration: -1,
    validatedSignature: "",
    validateInFlight: false,
    publishInFlight: false,
    globalSaving: false,
    rulesetMode: "http",
    rulesetUrlTest: { url: "", ok: false },
    rulesetMessage: "",
    adminUsers: [],
    adminLoading: false,
    adminLoaded: false,
    adminConfirmDelete: null,
    adminResult: "",
    // 最近一次服务端确认的草稿快照；用户取消覆盖损坏草稿时据此回滚本地修改。
    serverConfig: emptyDraft(),
    // 会话中途过期时记录过期前的用户名，重新登录后据此判断是否保留本地未保存修改。
    sessionExpiredUser: "",
    // 登录主体代数：退出、换号、重新登录时递增；进行中请求的迟到回包据此识别并丢弃，避免写回上一用户数据。
    authEpoch: 0,
    // 节点健康检测（服务器上真连测试）：results 为 {节点名: "ok" | "down" | "skipped"}。
    health: { enabled: null, results: {}, checkedAt: 0, loading: false, error: "" }
  };

  function isStale(epoch) {
    return epoch !== state.authEpoch;
  }

  // 递增代数并释放所有“进行中”标志：旧请求的回包会被丢弃，不会再有机会复位这些标志。
  function bumpAuthEpoch() {
    state.authEpoch += 1;
    state.saveSequence = Promise.resolve();
    state.savePending = 0;
    state.saveInFlight = false;
    state.validateInFlight = false;
    state.publishInFlight = false;
    state.globalSaving = false;
    state.health = { enabled: null, results: {}, checkedAt: 0, loading: false, error: "" };
  }

  // 内部状态默认不挂到全局；仅在测试/调试开关打开时暴露：
  // 页面脚本执行前设置 window.__CCG_DEBUG__ = true（Playwright addInitScript），
  // 或本地 localStorage 中 "ccg-debug" 为 "1"。
  function debugHooksEnabled() {
    if (window.__CCG_DEBUG__ === true) return true;
    try { return window.localStorage.getItem("ccg-debug") === "1"; } catch (_) { return false; }
  }
  var DEBUG_HOOKS = debugHooksEnabled();
  if (DEBUG_HOOKS) window.v2State = state;

  function $(id) {
    return document.getElementById(id);
  }

  function emptyDraft() {
    return {
      proxies: [],
      global_config: {},
      custom_rules: [],
      custom_rule_providers: {},
      selected_rule_type: "",
      import_sources: []
    };
  }

  function isObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function clone(value) {
    if (value === undefined) return value;
    try {
      if (typeof structuredClone === "function") return structuredClone(value);
    } catch (_) {}
    try { return JSON.parse(JSON.stringify(value)); } catch (_) { return value; }
  }

  function canonicalDraft(payload) {
    var source = payload && isObject(payload.config) ? payload.config : (payload || {});
    return {
      proxies: Array.isArray(source.proxies) ? clone(source.proxies) : [],
      global_config: isObject(source.global_config) ? clone(source.global_config) : {},
      custom_rules: Array.isArray(source.custom_rules) ? clone(source.custom_rules) : [],
      custom_rule_providers: isObject(source.custom_rule_providers) ? clone(source.custom_rule_providers) : {},
      selected_rule_type: typeof source.selected_rule_type === "string" ? source.selected_rule_type : "",
      import_sources: Array.isArray(source.import_sources) ? clone(source.import_sources) : []
    };
  }

  function setText(idOrElement, value, fallback) {
    var element = typeof idOrElement === "string" ? $(idOrElement) : idOrElement;
    if (!element) return;
    if (value === undefined || value === null || value === "") {
      element.textContent = fallback === undefined ? "—" : String(fallback);
    } else {
      element.textContent = String(value);
    }
  }

  function clearElement(element) {
    if (!element) return;
    if (typeof element.replaceChildren === "function") element.replaceChildren();
    else element.textContent = "";
  }

  // 为对象分配稳定的短 id，用于区块签名里比较“是否还是同一个对象”（不比较内容）。
  var objectIds = new WeakMap();
  var objectIdSeq = 0;
  function objectId(value) {
    if (!value || typeof value !== "object") return String(value);
    var id = objectIds.get(value);
    if (!id) {
      objectIdSeq += 1;
      id = objectIdSeq;
      objectIds.set(value, id);
    }
    return "#" + id;
  }

  // 单次渲染最多给多少个新元素播放入场动画；一次性出现大量卡片（首屏、换号）时只动画前若干个，
  // 避免上百个动画同时合成。
  var ENTER_ANIMATION_LIMIT = 40;

  // 入场动画只在元素首次出现/新增时播放：加 is-entering，animationend 后移除（400ms 兜底，
  // 处理元素在 display:none 区域内动画不运行的情况）。重建、重排、筛选都不应调用它。
  function markEntering(element) {
    if (!element) return;
    var finished = false;
    var timer = null;
    function finish(event) {
      if (event && event.target !== element) return;
      if (finished) return;
      finished = true;
      if (timer !== null) window.clearTimeout(timer);
      element.classList.remove("is-entering");
      element.removeEventListener("animationend", finish);
      element.removeEventListener("animationcancel", finish);
    }
    element.classList.add("is-entering");
    element.addEventListener("animationend", finish);
    element.addEventListener("animationcancel", finish);
    timer = window.setTimeout(function () { finish(); }, 400);
  }

  function focusInside(hosts) {
    var active = document.activeElement;
    if (!active || active === document.body) return false;
    return hosts.some(function (host) { return Boolean(host) && host.contains(active); });
  }

  function appendText(parent, value, className) {
    var node = document.createElement("span");
    if (className) node.className = className;
    node.textContent = value === undefined || value === null ? "" : String(value);
    parent.appendChild(node);
    return node;
  }

  function makeButton(label, className, handler) {
    var button = document.createElement("button");
    button.type = "button";
    button.className = className || "btn";
    button.textContent = label;
    if (handler) button.addEventListener("click", handler);
    return button;
  }

  function showToast(message, type) {
    // 原生模态框位于顶层，保存错误等提示直接显示在弹窗底部。
    if ($("nodeFormPanel").open) {
      var notice = $("nodeFormNotice");
      notice.textContent = message;
      notice.classList.toggle("is-error", type === "error");
      return;
    }
    var wrap = $("toastWrap");
    if (!wrap) return;
    var item = document.createElement("div");
    item.className = "toast" + (type === "info" ? " info" : (type === "error" ? " error" : ""));
    var icon = document.createElement("span");
    icon.className = "t-ico";
    icon.textContent = type === "error" ? "!" : (type === "info" ? "i" : "✓");
    var text = document.createElement("span");
    text.textContent = message === undefined || message === null ? "请求失败" : String(message);
    item.appendChild(icon);
    item.appendChild(text);
    wrap.appendChild(item);
    window.setTimeout(function () {
      item.classList.add("out");
      window.setTimeout(function () { if (item.parentNode) item.parentNode.removeChild(item); }, 420);
    }, 3200);
  }

  window.toast = showToast;

  // 密码框统一加“显示/隐藏”按钮：包一层 .pw-wrap，按钮只切换 input.type，不改值。
  var PW_ICON_PATHS = {
    show: ["M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z", "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z"],
    hide: ["M3 3l18 18", "M10.6 5.1A10.4 10.4 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-3.2 4.2", "M6.6 6.6A17.4 17.4 0 0 0 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6", "M9.9 9.9a3 3 0 0 0 4.2 4.2"]
  };

  function passwordIcon(kind) {
    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    PW_ICON_PATHS[kind].forEach(function (d) {
      var path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", d);
      svg.appendChild(path);
    });
    return svg;
  }

  function setPasswordVisible(input, visible) {
    if (!input || !input.dataset.pwToggle) return;
    input.type = visible ? "text" : "password";
    var button = input.parentNode && input.parentNode.querySelector(".pw-toggle");
    if (!button) return;
    var text = visible ? "隐藏密码" : "显示密码";
    button.setAttribute("aria-pressed", visible ? "true" : "false");
    button.setAttribute("aria-label", text);
    button.title = text;
    clearElement(button);
    button.appendChild(passwordIcon(visible ? "hide" : "show"));
  }

  function enhancePasswordInput(input) {
    if (!input || input.dataset.pwToggle || !input.parentNode) return;
    input.dataset.pwToggle = "1";
    var wrap = document.createElement("div");
    wrap.className = "pw-wrap";
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    var button = document.createElement("button");
    button.type = "button";
    button.className = "pw-toggle";
    button.addEventListener("click", function () {
      setPasswordVisible(input, input.type === "password");
      input.focus();
    });
    wrap.appendChild(button);
    // 表单重置（登录成功、创建用户后）时恢复为隐藏，避免明文停留在界面上。
    if (input.form) input.form.addEventListener("reset", function () { setPasswordVisible(input, false); });
    setPasswordVisible(input, false);
  }

  function enhancePasswordInputs(root) {
    (root || document).querySelectorAll('input[type="password"]:not([data-pw-toggle])').forEach(enhancePasswordInput);
  }

  function statusLabel(label, tone) {
    var text = $("serviceStatus");
    if (text) text.textContent = label || "—";
    setText("footerServiceStatus", label, "—");
    var top = document.querySelector(".sub-status");
    if (top) {
      top.classList.toggle("status-error", tone === "error");
      top.classList.toggle("status-warn", tone === "warn");
    }
  }

  function updateDraftStatus() {
    if (state.loading) {
      statusLabel("正在加载", "warn");
      setText("draftStatus", "正在加载后端草稿…");
      return;
    }
    if (state.saveError) {
      statusLabel("保存失败", "error");
      setText("draftStatus", "草稿保存失败：" + state.saveError);
      return;
    }
    if (state.draftCorrupted && !state.draftCorruptionAcknowledged) {
      statusLabel("草稿异常", "warn");
      setText("draftStatus", "历史草稿有字段无法读取，原数据已保留");
      return;
    }
    if (state.dirtyGeneration !== state.savedGeneration) {
      statusLabel("草稿未保存", "warn");
      setText("draftStatus", "草稿有未保存修改，正在等待保存");
      return;
    }
    statusLabel(state.authenticated ? "后端已连接" : "未登录", state.authenticated ? "ok" : "warn");
    setText("draftStatus", state.authenticated ? "草稿已保存" : "请登录后继续");
  }

  function legacyError(data) {
    if (!data) return "请求失败";
    if (typeof data.error === "string" && data.error) return data.error;
    if (typeof data.message === "string" && data.message) return data.message;
    if (typeof data.detail === "string" && data.detail) return data.detail;
    if (isObject(data.detail)) {
      if (typeof data.detail.error === "string") return data.detail.error;
      if (typeof data.detail.message === "string") return data.detail.message;
    }
    return "请求失败";
  }

  function errorDetails(data) {
    if (!data) return null;
    if (data.details !== undefined) return data.details;
    if (data.detail && isObject(data.detail)) return data.detail;
    return null;
  }

  function parseResponse(response) {
    return response.text().then(function (raw) {
      if (!raw) return {};
      try { return JSON.parse(raw); } catch (_) { return { ok: false, error: raw }; }
    });
  }

  function ApiError(message, status, details, payload) {
    this.name = "ApiError";
    this.message = message || "请求失败";
    this.status = status || 0;
    this.details = details || null;
    this.payload = payload || null;
  }
  ApiError.prototype = Object.create(Error.prototype);
  ApiError.prototype.constructor = ApiError;

  async function refreshSession() {
    var response = await fetch("/api/session", {
      credentials: "include",
      headers: { Accept: "application/json" }
    });
    var data = await parseResponse(response);
    if (data && data.csrf_token) {
      // /api/session 按登录态签发不同用途的 token：未登录时是 auth 用途（仅登录/注册可用），
      // 已登录时是 api 用途。两者分开存放，避免拿 api token 提交登录而被 403。
      if (data.authenticated) {
        state.csrfToken = data.csrf_token;
      } else {
        state.authCsrf = data.csrf_token;
        state.csrfToken = "";
      }
    }
    if (data && data.authenticated) {
      var previousUser = state.user;
      var accountChanged = Boolean(previousUser && data.user && previousUser.id !== undefined && data.user.id !== undefined && previousUser.id !== data.user.id);
      // 会话已被换成另一个账号（如其他标签页登录了别人）：先清空上一用户的全部本地数据。
      if (accountChanged) {
        resetUserState();
        data.accountChanged = true;
      }
      state.authenticated = true;
      state.user = data.user || state.user;
      renderUserPanel(state.user);
    } else {
      // 从已登录变为未登录说明会话中途过期，记下用户名供重新登录后判断。
      if (state.authenticated && state.user && state.user.username) state.sessionExpiredUser = String(state.user.username);
      state.authenticated = false;
      state.user = null;
    }
    return data;
  }

  async function apiRequest(path, options) {
    var opts = options || {};
    var method = String(opts.method || "GET").toUpperCase();
    var attempt = 0;
    while (true) {
      var headers = {};
      var suppliedHeaders = opts.headers || {};
      Object.keys(suppliedHeaders).forEach(function (key) { headers[key] = suppliedHeaders[key]; });
      headers.Accept = headers.Accept || "application/json";
      var body = opts.body;
      if (body !== undefined && body !== null && !(body instanceof FormData)) {
        if (isObject(body) && opts.csrfField) {
          // 登录/注册只接受 auth 用途 token，不能回退到 api 用途 token。
          body = clone(body);
          body[opts.csrfField] = state.authCsrf || "";
        }
        if (isObject(body) || Array.isArray(body)) {
          headers["Content-Type"] = headers["Content-Type"] || "application/json";
          body = JSON.stringify(body);
        }
      }
      if (method !== "GET" && method !== "HEAD") {
        headers["X-CSRF-Token"] = opts.csrfOverride || state.csrfToken || state.authCsrf || "";
      }
      var response;
      try {
        response = await fetch(path, {
          method: method,
          credentials: "include",
          headers: headers,
          body: body
        });
      } catch (networkError) {
        throw new ApiError("网络请求失败，请检查服务是否可用", 0, null, null);
      }
      var data = await parseResponse(response);
      var session = null;
      if (opts.csrfField) {
        // 登录/注册：403 多为 auth token 过期或用途不符，刷新一次 auth token 后重试；
        // 401 是用户名或密码错误，不重试。
        if (response.status === 403 && attempt === 0) {
          attempt += 1;
          session = await refreshSession();
          if (session && !session.authenticated && session.csrf_token) continue;
        }
      } else if (
        (response.status === 401 || response.status === 403) &&
        attempt === 0 &&
        !opts.skipSessionRefresh &&
        path !== "/api/session"
      ) {
        attempt += 1;
        session = await refreshSession();
        if (session && session.accountChanged) {
          // 换号：绝不重试原写请求（否则旧账号数据会写进新账号）；按新账号重新载入数据。
          var changedError = new ApiError("登录账号已变化，已载入当前账号的数据，请重新操作", response.status, null, null);
          changedError.accountChanged = true;
          showToast(changedError.message, "info");
          loadBootstrap();
          throw changedError;
        }
        if (session && session.authenticated) continue;
      }
      if (!response.ok || (data && data.ok === false && !opts.allowNotOk)) {
        var apiError = new ApiError(legacyError(data), response.status, errorDetails(data), data);
        if ((response.status === 401 || response.status === 403) && session && !session.authenticated && !opts.csrfField) {
          // 会话中途过期（刷新会话后确认已未登录）：弹出登录层，不能只弹 toast 后让后续保存被静默跳过。
          apiError.sessionExpired = true;
          handleSessionExpired(session);
        }
        throw apiError;
      }
      return data || {};
    }
  }

  function displayApiError(error, fallback) {
    var message = error && error.message ? error.message : (fallback || "请求失败");
    // 会话过期已由登录层和专门提示处理，避免重复弹出错误 toast。
    if (error && (error.sessionExpired || error.accountChanged)) return message;
    showToast(message, "error");
    return message;
  }

  function draftPayload() {
    var payload = {};
    DRAFT_KEYS.forEach(function (key) { payload[key] = clone(state.config[key]); });
    if (state.draftCorrupted && state.draftCorruptionAcknowledged) payload.confirm_replace_corrupt_draft = true;
    return payload;
  }

  // 服务端派生字段的 JSON 缓存：内容未变时保留原对象引用，区块签名据此跳过重渲染。
  // 缓存按对象引用失效（这些字段只会被整体替换，不会被原地修改）。
  var serverJsonCache = {};
  function stateJson(key) {
    var entry = serverJsonCache[key];
    if (entry && entry.ref === state[key]) return entry.json;
    var json = JSON.stringify(state[key]);
    serverJsonCache[key] = { ref: state[key], json: json };
    return json;
  }

  // 内容变化时才替换 state[key]；返回是否发生替换。
  function replaceServerField(key, value) {
    var json = JSON.stringify(value);
    if (json === stateJson(key)) return false;
    state[key] = clone(value);
    serverJsonCache[key] = { ref: state[key], json: json };
    return true;
  }

  // 返回本次实际变化的派生字段，供调用方只刷新受影响的区域。
  function updateServerFields(payload) {
    var changed = {};
    if (!payload || !isObject(payload)) return changed;
    if (payload.subscription) changed.subscription = replaceServerField("subscription", payload.subscription);
    if (payload.counts || payload.statistics) changed.counts = replaceServerField("counts", payload.counts || payload.statistics);
    if (Array.isArray(payload.all_targets)) changed.targets = replaceServerField("allTargets", payload.all_targets);
    if (Array.isArray(payload.dual_protocol_suggestions)) changed.dualSuggestions = replaceServerField("dualSuggestions", payload.dual_protocol_suggestions);
    if (Array.isArray(payload.warnings)) replaceServerField("warnings", payload.warnings);
    if (payload.draft_corrupted === true || (Array.isArray(payload.warnings) && payload.warnings.some(function (warning) {
      return String(warning).indexOf("历史草稿字段损坏") >= 0;
    }))) {
      state.draftCorrupted = true;
      state.draftCorruptionAcknowledged = false;
    } else if (payload.config || payload.proxies) {
      state.draftCorrupted = false;
      state.draftCorruptionAcknowledged = false;
    }
    if (isObject(payload.provider_defaults)) changed.providerDefaults = replaceServerField("providerDefaults", payload.provider_defaults);
    if (isObject(payload.presets)) replaceServerField("presets", payload.presets);
    if (isObject(payload.dns_presets)) replaceServerField("dnsPresets", payload.dns_presets);
    if (payload.user) {
      state.user = clone(payload.user);
      state.authenticated = true;
      renderUserPanel(state.user);
    }
    return changed;
  }

  // 节点表单 / 全局设置 schema：内容不变时保留引用，避免每次保存回包都重建表单与协议按钮。
  function updateSchemas(payload) {
    var changed = {};
    if (!payload) return changed;
    if (isObject(payload.node_form_schema)) changed.nodeFormSchema = replaceServerField("nodeFormSchema", payload.node_form_schema);
    if (isObject(payload.global_config_schema)) changed.globalConfigSchema = replaceServerField("globalConfigSchema", payload.global_config_schema);
    return changed;
  }

  // 把服务端回包中的草稿与本地草稿逐项比对：内容一致的部分沿用本地对象引用（节点卡片复用、
  // 节点表单定位都依赖引用），只有服务端规范化后确实不同的部分才替换。返回发生替换的草稿键。
  function reconcileDraft(incoming) {
    var changed = {};
    var local = state.config;
    var localProxies = Array.isArray(local.proxies) ? local.proxies : [];
    var nextProxies = Array.isArray(incoming.proxies) ? incoming.proxies : [];
    var pool = new Map();
    localProxies.forEach(function (node) {
      var key = stableStringify(node);
      if (!pool.has(key)) pool.set(key, []);
      pool.get(key).push(node);
    });
    var proxiesSame = nextProxies.length === localProxies.length && Array.isArray(local.proxies);
    var mergedProxies = nextProxies.map(function (node, index) {
      var bucket = pool.get(stableStringify(node));
      var reuse = bucket && bucket.length ? bucket.shift() : null;
      if (!reuse || reuse !== localProxies[index]) proxiesSame = false;
      return reuse || node;
    });
    if (!proxiesSame) {
      local.proxies = mergedProxies;
      changed.proxies = true;
    }
    ["global_config", "custom_rules", "custom_rule_providers", "import_sources"].forEach(function (key) {
      if (stableStringify(local[key]) === stableStringify(incoming[key])) return;
      local[key] = incoming[key];
      changed[key] = true;
    });
    if (local.selected_rule_type !== incoming.selected_rule_type) {
      local.selected_rule_type = incoming.selected_rule_type;
      changed.selected_rule_type = true;
    }
    return changed;
  }

  function applyBootstrap(payload, resetGeneration) {
    if (!payload) return;
    state.config = canonicalDraft(payload);
    state.serverConfig = clone(state.config);
    updateServerFields(payload);
    replaceServerField("nodeFormSchema", isObject(payload.node_form_schema) ? payload.node_form_schema : {});
    replaceServerField("globalConfigSchema", isObject(payload.global_config_schema) ? payload.global_config_schema : {});
    replaceServerField("presets", isObject(payload.presets) ? payload.presets : {});
    if (isObject(payload.dns_presets)) replaceServerField("dnsPresets", payload.dns_presets);
    else state.dnsPresets = state.presets;
    replaceServerField("providerDefaults", isObject(payload.provider_defaults) ? payload.provider_defaults : {});
    replaceServerField("ruleCatalog", isObject(payload.rule_catalog) ? payload.rule_catalog : {});
    if (Array.isArray(payload.reserved_ruleset_names)) state.reservedRulesetNames = payload.reserved_ruleset_names.slice();
    state.loading = false;
    state.saveError = null;
    if (resetGeneration) {
      state.dirtyGeneration = 0;
      state.savedGeneration = 0;
      state.validation = null;
      state.validatedGeneration = -1;
      state.validatedSignature = "";
      // 上一用户的校验结果与导入提示不能残留在页面上。
      renderValidation(null);
      if ($("importMessages")) { clearElement($("importMessages")); $("importMessages").hidden = true; }
    }
    renderAll();
    updateDraftStatus();
  }

  // 保存/发布回包：本地代数与回包一致（期间没有更新的修改）时才落地。
  // 不整页重建：用户编辑的数据按内容比对保留本地引用，只刷新服务端派生信息（统计、订阅、
  // 状态栏、目标列表）以及服务端规范化后确实变化的区块。
  function applyServerResponse(payload, generation) {
    if (!payload || generation !== state.dirtyGeneration) return false;
    var incoming = canonicalDraft(payload);
    if (state.health.checkedAt && healthInputs(incoming) !== healthInputs(state.serverConfig)) {
      resetHealthResults();
    }
    state.serverConfig = clone(incoming);
    var changedKeys = reconcileDraft(incoming);
    var derived = updateServerFields(payload);
    var schemas = updateSchemas(payload);
    if (isObject(payload.presets) && !isObject(payload.dns_presets)) state.dnsPresets = state.presets;
    state.savedGeneration = generation;
    state.saveError = null;
    refreshDerivedViews(changedKeys, derived, schemas);
    updateDraftStatus();
    return true;
  }

  // 只刷新受变化影响的区域；各区块仍经 renderBlock 做签名比对与“非当前步骤延后渲染”。
  function refreshDerivedViews(changedKeys, derived, schemas) {
    var keys = changedKeys || {};
    var server = derived || {};
    var schema = schemas || {};
    renderStats();
    renderSubscription();
    renderImport();
    if (keys.proxies || schema.nodeFormSchema) {
      renderBlock("nodes");
      renderNodeForm(false);
    }
    if (keys.proxies || keys.global_config || server.dualSuggestions) renderBlock("vps");
    if (!keys.proxies && (keys.global_config || server.dualSuggestions)) renderBlock("nodes");
    if (keys.custom_rules || server.targets) renderBlock("rules");
    if (keys.selected_rule_type || keys.global_config || server.providerDefaults || server.targets) renderBlock("ruleSource");
    if (keys.custom_rule_providers) renderBlock("rulesets");
    if (server.targets) refreshRulesetTargetSelect();
    if (keys.global_config || schema.globalConfigSchema) {
      renderBlock("global");
      updateModeView();
    }
    updateGlobalActionButtons();
    updatePublishButton();
  }

  function scheduleDraftSave() {
    if (state.saveTimer) window.clearTimeout(state.saveTimer);
    state.saveTimer = window.setTimeout(function () {
      state.saveTimer = null;
      // 失败已通过 saveError 状态与提示呈现；这里吞掉拒绝，避免未处理的 Promise 拒绝。
      if (state.dirtyGeneration > state.savedGeneration) saveChain(state.dirtyGeneration).catch(function () {});
    }, 650);
  }

  function queueDraftSave(generation) {
    if (!state.authenticated || generation !== state.dirtyGeneration) {
      // 排队期间又有新修改：跳过过期快照，但必须重新排队，否则最新修改会静默丢失。
      if (state.authenticated && state.dirtyGeneration > state.savedGeneration) scheduleDraftSave();
      return state.saveSequence;
    }
    var snapshot = draftPayload();
    var epoch = state.authEpoch;
    state.savePending += 1;
    state.saveInFlight = true;
    state.saveSequence = state.saveSequence
      .catch(function () {})
      .then(function () {
        if (isStale(epoch)) return;
        return apiRequest("/api/config", {
          method: "PUT",
          body: snapshot
        }).then(function (payload) {
          if (!isStale(epoch) && generation === state.dirtyGeneration) {
            applyServerResponse(payload, generation);
          }
          return payload;
        });
      })
      .catch(function (error) {
        if (!isStale(epoch) && generation === state.dirtyGeneration) {
          state.saveError = error && error.message ? error.message : "保存失败";
          updateDraftStatus();
          // 会话过期时已弹出登录层并提示，这里不再重复 toast。
          if (!(error && error.sessionExpired)) showToast(state.saveError, "error");
        }
        throw error;
      })
      .then(function (payload) {
        if (isStale(epoch)) return payload;
        state.savePending = Math.max(0, state.savePending - 1);
        state.saveInFlight = state.savePending > 0;
        // renderAll() runs before this flag is cleared; refresh the controls again
        // so a completed save cannot leave global actions disabled.
        updateGlobalActionButtons();
        return payload;
      }, function (error) {
        if (isStale(epoch)) throw error;
        state.savePending = Math.max(0, state.savePending - 1);
        state.saveInFlight = state.savePending > 0;
        // A failed save must release the same global mode/DNS controls.
        updateGlobalActionButtons();
        throw error;
      });
    return state.saveSequence;
  }

  // 调用方已改动本地状态后才进入 markDirty：用户取消时把本地草稿回滚到最近一次
  // 服务端确认的版本并重绘，保持本地与服务端一致。
  function rollbackToServerDraft() {
    state.config = canonicalDraft(state.serverConfig || emptyDraft());
    renderAll(true);
    updateDraftStatus();
    showToast("已取消修改，服务器上的原草稿未被覆盖", "info");
  }

  // 返回 true 表示修改已登记并排队保存；返回 false 表示用户取消、本地修改已回滚，
  // 调用方应停止后续的保存/提示流程。
  function markDirty() {
    // 部分字段无法恢复时，第一次保存前提示用户会覆盖原始数据。
    if (state.draftCorrupted && !state.draftCorruptionAcknowledged) {
      var proceed = window.confirm("历史草稿有字段无法读取，当前显示的内容可能不完整。建议先备份数据库。\n\n继续保存会覆盖原始草稿，无法读取的节点或规则可能丢失。确定继续吗？");
      if (!proceed) {
        rollbackToServerDraft();
        return false;
      }
      state.draftCorruptionAcknowledged = true;
    }
    state.dirtyGeneration += 1;
    state.validation = null;
    state.validatedGeneration = -1;
    state.validatedSignature = "";
    state.saveError = null;
    renderValidation(null);
    updateDraftStatus();
    scheduleDraftSave();
    // 节点增删改名、全局开关变化都会影响 VPS 卡片；区块有签名比对与焦点保护，开销很小。
    renderBlock("vps");
    return true;
  }

  // 是否存在尚未落盘的修改（含 650ms 去抖窗口内待保存、正在保存中的请求）。
  function hasUnsavedChanges() {
    return Boolean(state.saveTimer) || state.saveInFlight || state.dirtyGeneration > state.savedGeneration;
  }

  async function flushDraftSave() {
    if (state.saveTimer) {
      window.clearTimeout(state.saveTimer);
      state.saveTimer = null;
    }
    if (!state.authenticated) return;
    var epoch = state.authEpoch;
    while (state.dirtyGeneration > state.savedGeneration) {
      var generation = state.dirtyGeneration;
      try {
        await queueDraftSave(generation);
      } catch (error) {
        throw error;
      }
      if (isStale(epoch)) return;
      if (generation === state.dirtyGeneration) break;
    }
    await state.saveSequence;
    if (isStale(epoch)) return;
    updateDraftStatus();
  }

  function saveChain(generation) {
    return queueDraftSave(generation === undefined ? state.dirtyGeneration : generation);
  }
  saveChain.markDirty = markDirty;
  saveChain.flushDraftSave = flushDraftSave;
  saveChain.queueDraftSave = queueDraftSave;
  if (DEBUG_HOOKS) window.saveChain = saveChain;

  // 登录层打开时让背景区域不可聚焦、不可交互（配合焦点陷阱，Tab 只在对话框内循环）。
  function setBackgroundInert(inert) {
    [document.querySelector(".topbar"), $("layout"), document.querySelector(".statusbar")].forEach(function (element) {
      if (!element) return;
      element.inert = inert;
      if (inert) element.setAttribute("aria-hidden", "true");
      else element.removeAttribute("aria-hidden");
    });
  }

  function loginFocusableElements() {
    var card = document.querySelector("#loginOverlay .login-card");
    if (!card) return [];
    return Array.prototype.slice.call(card.querySelectorAll("button, input, select, textarea, a[href], [tabindex]")).filter(function (element) {
      if (element.disabled || element.hidden || element.getAttribute("tabindex") === "-1") return false;
      // display:none 的面板（未激活的登录/注册页）不参与焦点循环。
      return element.getClientRects().length > 0;
    });
  }

  function focusFirstLoginInput() {
    var pane = document.querySelector("#loginOverlay .login-pane.active");
    var input = pane && pane.querySelector("input:not([type=checkbox])");
    var target = input || loginFocusableElements()[0];
    if (target && typeof target.focus === "function") target.focus();
  }

  // 焦点陷阱：登录是强制的，Tab / Shift+Tab 在对话框内循环，Esc 不关闭。
  function trapLoginFocus(event) {
    var overlay = $("loginOverlay");
    if (!overlay || !overlay.classList.contains("active")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      return;
    }
    if (event.key !== "Tab") return;
    var items = loginFocusableElements();
    if (!items.length) {
      event.preventDefault();
      return;
    }
    var first = items[0];
    var last = items[items.length - 1];
    var active = document.activeElement;
    var inside = overlay.contains(active);
    if (event.shiftKey && (active === first || !inside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || !inside)) {
      event.preventDefault();
      first.focus();
    }
  }

  function showAuthOverlay(session) {
    if ($("nodeFormPanel").open) $("nodeFormPanel").close();
    state.loading = false;
    state.authenticated = false;
    writeAuthHint(false);
    state.authCsrf = (session && session.csrf_token) || state.authCsrf || "";
    closeUserDropdown();
    document.body.classList.add("login-overlay");
    var overlay = $("loginOverlay");
    var wasActive = Boolean(overlay && overlay.classList.contains("active"));
    // 登录层首次出现时清空全部密码框，避免上一用户的明文密码残留在 DOM 中。
    if (!wasActive) {
      ["loginPassword", "registerPassword", "registerPasswordConfirm"].forEach(function (id) {
        if ($(id)) {
          $(id).value = "";
          setPasswordVisible($(id), false);
        }
      });
    }
    if (overlay) overlay.classList.add("active");
    setBackgroundInert(true);
    var registerAllowed = !session || session.allow_registration !== false;
    var registerTab = $("registerTabBtn");
    if (registerTab) registerTab.hidden = !registerAllowed;
    if (!registerAllowed) showAuthPane("login");
    setText("serviceStatus", "未登录");
    setText("draftStatus", "登录后加载你的独立草稿");
    if (!wasActive) focusFirstLoginInput();
  }

  function hideAuthOverlay() {
    document.body.classList.remove("login-overlay");
    var overlay = $("loginOverlay");
    if (overlay) overlay.classList.remove("active");
    setBackgroundInert(false);
  }

  // 会话中途过期（接口返回 401 且会话刷新后仍未登录）：弹出登录层。
  // 本地草稿与未保存修改保留在内存中，重新登录后由 completeAuthentication 决定保留或重载。
  function handleSessionExpired(session) {
    var overlay = $("loginOverlay");
    if (overlay && overlay.classList.contains("active")) return;
    showAuthOverlay(session);
    showToast(hasUnsavedChanges() ? "登录已过期，请重新登录；未保存的修改仍保留在本页" : "登录已过期，请重新登录", "error");
  }

  function showAuthPane(name) {
    var login = name === "login";
    if ($("loginTabBtn")) {
      $("loginTabBtn").classList.toggle("active", login);
      $("loginTabBtn").setAttribute("aria-selected", login ? "true" : "false");
    }
    if ($("registerTabBtn")) {
      $("registerTabBtn").classList.toggle("active", !login);
      $("registerTabBtn").setAttribute("aria-selected", login ? "false" : "true");
    }
    if ($("loginPane")) $("loginPane").classList.toggle("active", login);
    if ($("registerPane")) $("registerPane").classList.toggle("active", !login);
  }

  function renderUserPanel(user) {
    var avatar = $("userAvatar");
    var dropdown = $("userDropdown");
    if (!avatar || !dropdown) return;
    clearElement(dropdown);
    if (!user || !user.username) {
      avatar.textContent = "U";
      avatar.title = "未登录";
      closeUserDropdown();
      return;
    }
    avatar.textContent = String(user.username).slice(0, 1).toUpperCase();
    avatar.title = String(user.username);
    var name = document.createElement("div");
    name.className = "ud-name";
    name.textContent = "欢迎，" + String(user.username);
    dropdown.appendChild(name);
    dropdown.appendChild(makeButton("退出登录", "danger", logout));
  }

  function setSubMenuOpen(open) {
    var popover = $("subPopover");
    var trigger = $("subMenuBtn");
    if (popover) popover.classList.toggle("open", open);
    if (trigger) trigger.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) closeUserDropdown();
    renderSubscriptionImport();
  }

  function setUserDropdownOpen(open) {
    var dropdown = $("userDropdown");
    var avatar = $("userAvatar");
    if (open) setSubMenuOpen(false);
    if (dropdown) dropdown.classList.toggle("open", open);
    if (avatar) avatar.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function closeUserDropdown() {
    setUserDropdownOpen(false);
  }

  function toggleUserDropdown() {
    var dropdown = $("userDropdown");
    if (dropdown) setUserDropdownOpen(!dropdown.classList.contains("open"));
  }

  // 清空上一用户在本页留下的全部数据（草稿、订阅链接、校验结果、管理员操作结果中的明文 Token 等），
  // 不处理登录态与 CSRF token，由调用方负责。
  function resetUserState() {
    if (state.saveTimer) {
      window.clearTimeout(state.saveTimer);
      state.saveTimer = null;
    }
    clearNodeSearch();
    setSubMenuOpen(false);
    state.config = emptyDraft();
    state.serverConfig = emptyDraft();
    state.subscription = {};
    state.counts = {};
    state.warnings = [];
    state.allTargets = [];
    state.dualSuggestions = [];
    clearNodeDialog();
    state.nodeForm = { open: false, index: null, protocol: "", raw: false };
    state.ruleEditIndex = null;
    state.dirtyGeneration = 0;
    state.savedGeneration = 0;
    state.saveError = null;
    state.validation = null;
    state.validatedGeneration = -1;
    state.validatedSignature = "";
    state.rulesetUrlTest = { url: "", ok: false };
    state.rulesetMessage = "";
    state.adminUsers = [];
    state.adminLoading = false;
    state.adminLoaded = false;
    state.adminConfirmDelete = null;
    state.adminResult = "";
    state.draftCorrupted = false;
    state.draftCorruptionAcknowledged = false;
    state.sessionExpiredUser = "";
    bumpAuthEpoch();
    // 以下内容直接写在 DOM 中、不随 renderAll 重建，需要单独清空。
    if ($("importInput")) $("importInput").value = "";
    if ($("ruleValue")) $("ruleValue").value = "";
    if ($("ruleTarget")) $("ruleTarget").value = "";
    if ($("ruleNoResolve")) $("ruleNoResolve").checked = false;
    updateRuleForm();
    var dialerList = $("dialerNodeList");
    if (dialerList && dialerList.parentNode) dialerList.parentNode.removeChild(dialerList);
    if ($("importMessages")) { clearElement($("importMessages")); $("importMessages").hidden = true; }
    if ($("nodeRawEditor")) $("nodeRawEditor").value = "";
    renderValidation(null);
    setText("validationStatus", "尚未校验");
    setText("importSummary", "尚未导入节点");
    // 强制立即重绘所有区块（含非当前步骤），确保上一用户的数据不会残留在 DOM 中。
    renderAll(true);
    updateDraftStatus();
  }

  async function logout() {
    closeUserDropdown();
    if (hasUnsavedChanges()) {
      try {
        await flushDraftSave();
      } catch (saveError) {
        var message = saveError && saveError.message ? saveError.message : "保存失败";
        if (!window.confirm("草稿保存失败：" + message + "\n\n仍要退出登录吗？未保存的修改将丢失。")) return;
      }
    }
    // 空闲超过 CSRF 有效期后旧 token 会让退出一直 403：先刷新会话取得新的 api token；
    // 若会话已失效则直接按已退出处理。
    var current = null;
    try {
      current = await refreshSession();
    } catch (_) {}
    if (!current || current.authenticated) {
      try {
        await apiRequest("/api/auth/logout", {
          method: "POST",
          skipSessionRefresh: true
        });
      } catch (error) {
        // 401 表示会话已失效，视同已退出；其它错误保持登录状态并提示。
        if (!error || error.status !== 401) {
          displayApiError(error, "退出登录失败");
          return;
        }
      }
    }
    state.user = null;
    state.authenticated = false;
    state.csrfToken = "";
    writeAuthHint(false);
    resetUserState();
    renderUserPanel(null);
    var session = null;
    try {
      // 退出后立即换取 auth 用途的 csrf_token，否则再次登录首个请求会因 token 用途不符被 403。
      session = await refreshSession();
    } catch (_) {}
    showAuthOverlay(session || { csrf_token: "" });
    showToast("已退出登录", "info");
  }

  // 登录/注册成功后的统一收尾：处理会话过期期间换账号、保留未保存修改等情况。
  async function completeAuthentication(payload) {
    // 登录成功后清空登录表单，避免退出后登录层仍预填用户名与明文密码。
    if ($("loginForm")) $("loginForm").reset();
    bumpAuthEpoch();
    var expiredUser = state.sessionExpiredUser;
    state.sessionExpiredUser = "";
    var nextUser = payload.user || null;
    var sameUser = Boolean(expiredUser) && Boolean(nextUser) && String(nextUser.username) === expiredUser;
    // 会话过期后换了账号登录：先清空上一用户的全部本地数据，避免串号。
    if (expiredUser && !sameUser) resetUserState();
    state.authenticated = true;
    state.user = nextUser;
    state.csrfToken = payload.csrf_token || state.csrfToken;
    writeAuthHint(true);
    renderUserPanel(state.user);
    hideAuthOverlay();
    if (sameUser && state.nodeForm.open) {
      $("nodeFormNotice").textContent = "";
      $("nodeFormPanel").showModal();
    }
    if (sameUser && hasUnsavedChanges() && window.confirm("登录过期前有尚未保存的修改。\n\n确定：保留这些修改并保存到服务器。\n取消：放弃这些修改，重新加载服务器上的草稿。")) {
      state.saveError = null;
      updateDraftStatus();
      try {
        await flushDraftSave();
        showToast("已重新登录，未保存的修改已保存", "info");
      } catch (saveError) {
        displayApiError(saveError, "草稿保存失败");
      }
      return;
    }
    await loadBootstrap();
  }

  async function login(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var button = form.querySelector("button[type=submit]");
    if (button) button.disabled = true;
    try {
      var payload = await apiRequest("/api/auth/login", {
        method: "POST",
        body: {
          username: form.elements.username.value,
          password: form.elements.password.value,
          remember: Boolean(form.elements.remember && form.elements.remember.checked)
        },
        csrfField: "csrf_token"
      });
      await completeAuthentication(payload);
    } catch (error) {
      displayApiError(error, "登录失败");
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function register(event) {
    event.preventDefault();
    var form = event.currentTarget;
    if (form.elements.password.value !== form.elements.passwordConfirm.value) {
      showToast("两次输入的密码不一致", "error");
      return;
    }
    var button = form.querySelector("button[type=submit]");
    if (button) button.disabled = true;
    try {
      var payload = await apiRequest("/api/auth/register", {
        method: "POST",
        body: {
          username: form.elements.username.value,
          password: form.elements.password.value,
          password_confirm: form.elements.passwordConfirm.value
        },
        csrfField: "csrf_token"
      });
      form.reset();
      await completeAuthentication(payload);
      showToast("注册成功，已加载你的草稿", "info");
    } catch (error) {
      displayApiError(error, "注册失败");
    } finally {
      if (button) button.disabled = false;
    }
  }

  // 首屏并行预取：只有本浏览器上次处于登录状态（本地提示位）时才与 /api/session 并行请求
  // /api/config，避免未登录访问时多出一个 401。提示位只是便利缓存，读写失败一律按未登录处理。
  var AUTH_HINT_KEY = "ccg-auth-hint";
  function readAuthHint() {
    try { return window.localStorage.getItem(AUTH_HINT_KEY) === "1"; } catch (_) { return false; }
  }

  function writeAuthHint(on) {
    try {
      if (on) window.localStorage.setItem(AUTH_HINT_KEY, "1");
      else window.localStorage.removeItem(AUTH_HINT_KEY);
    } catch (_) {}
  }

  // 用原生 fetch 预取，不走 apiRequest：失败（含 401）时不触发会话刷新与提示，由 loadBootstrap 正常重试。
  function prefetchConfig() {
    return fetch("/api/config", { credentials: "include", headers: { Accept: "application/json" } })
      .then(function (response) {
        return parseResponse(response).then(function (data) {
          return { ok: response.ok && !(data && data.ok === false), data: data };
        });
      })
      .catch(function () { return null; });
  }

  async function loadBootstrap(prefetched) {
    var epoch = state.authEpoch;
    state.loading = true;
    updateDraftStatus();
    try {
      var payload = null;
      if (prefetched) {
        var early = await prefetched;
        if (isStale(epoch)) return;
        if (early && early.ok) payload = early.data;
      }
      if (!payload) payload = await apiRequest("/api/config");
      if (isStale(epoch)) return;
      state.authenticated = true;
      writeAuthHint(true);
      applyBootstrap(payload, true);
      hideAuthOverlay();
      // 管理员用户列表不阻塞首屏：后台加载，面板自行显示加载状态。
      if (state.user && state.user.is_admin === true) loadAdminUsers().catch(function () {});
    } catch (error) {
      if (isStale(epoch) || (error && error.accountChanged)) return;
      if (error && (error.status === 401 || error.status === 403)) {
        var nextSession = await refreshSession();
        if (isStale(epoch)) return;
        showAuthOverlay(nextSession);
      } else {
        state.loading = false;
        state.saveError = error && error.message ? error.message : "配置加载失败";
        updateDraftStatus();
        displayApiError(error, "获取配置失败");
      }
    }
  }

  function showStep(step) {
    var value = Math.max(1, Math.min(4, Number(step) || 1));
    document.querySelectorAll("#workspaceNav .wnav-item").forEach(function (button) {
      var active = Number(button.dataset.step) === value;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
      if (active) button.setAttribute("tabindex", "0");
      else button.setAttribute("tabindex", "-1");
    });
    document.querySelectorAll(".step-section").forEach(function (panel) {
      var active = panel.id === "step" + value;
      panel.classList.toggle("active", active);
      panel.setAttribute("aria-hidden", active ? "false" : "true");
    });
    state.activeStep = value;
    // 切换到某步骤时补渲染该步骤下被延后的区块。
    flushDirtyBlocks(value);
    if (value === 2) window.setTimeout(healthTick, 0);
  }

  function initNavigation() {
    var nav = $("workspaceNav");
    if (!nav) return;
    nav.addEventListener("click", function (event) {
      var button = event.target.closest(".wnav-item");
      if (button) showStep(button.dataset.step);
    });
    nav.addEventListener("keydown", function (event) {
      var buttons = Array.prototype.slice.call(nav.querySelectorAll(".wnav-item"));
      var current = buttons.indexOf(document.activeElement);
      if (current < 0) return;
      var next = current;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (current + 1) % buttons.length;
      if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = (current - 1 + buttons.length) % buttons.length;
      if (event.key === "Home") next = 0;
      if (event.key === "End") next = buttons.length - 1;
      if (next !== current) {
        event.preventDefault();
        buttons[next].focus();
        showStep(buttons[next].dataset.step);
      }
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        showStep(document.activeElement.dataset.step);
      }
    });
    showStep(1);
  }

  function renderStats() {
    var counts = state.counts || {};
    var ready = !state.loading && state.authenticated;
    var nodeCount = ready && Array.isArray(state.config.proxies) ? state.config.proxies.length : undefined;
    // 节点页的完整统计由 renderNodes 维护，保存回包不能覆盖分组和筛选计数。
    if (!ready) setText("nodeSummary", "正在加载");
    setText("ruleCount", ready ? state.config.custom_rules.filter(function (raw) { return !isMatchRule(raw); }).length : undefined, "—");
    setText("footerNodeCount", nodeCount, "—");
    setText("footerRuleCount", ready ? counts.rules : undefined, "—");
  }

  function renderSubscription() {
    var subscription = state.subscription || {};
    var url = typeof subscription.url === "string" ? subscription.url : "";
    setText("subUrl", url, "尚未发布订阅");
    var title = $("subscriptionCardStatus");
    if (title) {
      title.textContent = subscription.status === "published" ? "● 已发布" : (subscription.status === "draft" ? "● 草稿" : "● 未发布");
      title.style.color = subscription.status === "published" ? "var(--success)" : "var(--warn)";
      var trigger = $("subMenuBtn");
      if (trigger) trigger.title = "订阅链接：" + title.textContent.replace("● ", "");
    }
    var dot = $("subDot");
    if (dot) dot.dataset.status = String(subscription.status || "");
    var copy = $("subCopyBtn");
    if (copy) copy.disabled = !url;
    renderSubscriptionImport();
  }

  var SUB_QR_HINTS = {
    app: "在客户端的添加配置页选择扫码，内容就是订阅链接。适用于 FlClash、Hiddify；Clash Meta for Android 这样导入需手动填写名称。",
    camera: "用手机相机扫码，由已安装的客户端接管导入。适用于 Stash、Clash Meta for Android、FlClash、Hiddify。"
  };

  // clash://install-config 是 Clash 系客户端通用的导入协议，url 必须完整编码。
  function subscriptionDeepLink(url) {
    return "clash://install-config?url=" + encodeURIComponent(url) + "&name=" + encodeURIComponent((state.user && state.user.username) || "Clash Config Gen");
  }

  function drawSubscriptionQr(host, text) {
    var qr = window.ClashQr.encode(text);
    var quiet = 4;
    var path = "";
    qr.modules.forEach(function (row, y) {
      row.forEach(function (dark, x) {
        if (dark) path += "M" + (x + quiet) + " " + (y + quiet) + "h1v1h-1z";
      });
    });
    var total = qr.size + quiet * 2;
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + total + " " + total);
    svg.setAttribute("shape-rendering", "crispEdges");
    svg.setAttribute("aria-hidden", "true");
    var modules = document.createElementNS(ns, "path");
    modules.setAttribute("d", path);
    modules.setAttribute("fill", "#000");
    svg.appendChild(modules);
    clearElement(host);
    host.appendChild(svg);
  }

  // 只有已发布的订阅才能拉取（未发布时接口返回 409）。二维码含 Token，只在弹层打开时生成，关闭即移除。
  function renderSubscriptionImport() {
    var subscription = state.subscription || {};
    var url = typeof subscription.url === "string" ? subscription.url : "";
    var ready = Boolean(url) && subscription.status === "published";
    var open = $("subMenuBtn") && $("subMenuBtn").getAttribute("aria-expanded") === "true";
    var host = $("subQr");
    var cameraMode = state.subQrMode === "camera";
    if ($("subQrBlock")) $("subQrBlock").hidden = !ready;
    if ($("subQrEmpty")) $("subQrEmpty").hidden = ready;
    var openApp = $("subOpenApp");
    if (openApp) {
      openApp.hidden = !ready;
      if (ready) openApp.setAttribute("href", subscriptionDeepLink(url));
      else openApp.removeAttribute("href");
    }
    if ($("subQrAppBtn")) $("subQrAppBtn").setAttribute("aria-pressed", cameraMode ? "false" : "true");
    if ($("subQrCameraBtn")) $("subQrCameraBtn").setAttribute("aria-pressed", cameraMode ? "true" : "false");
    setText("subQrHint", cameraMode ? SUB_QR_HINTS.camera : SUB_QR_HINTS.app);
    if (!host) return;
    if (!ready || !open) {
      clearElement(host);
      return;
    }
    try {
      drawSubscriptionQr(host, cameraMode ? subscriptionDeepLink(url) : url);
    } catch (_) {
      clearElement(host);
      setText("subQrHint", "二维码生成失败，请复制下方链接手动导入。");
    }
  }

  function renderImport() {
    var input = $("importInput");
    if (!input) return;
    var placeholders = {
      yaml: "粘贴完整 config.yaml、proxies 片段或节点列表",
      url: "输入订阅 URL",
      share: "每行一条 ss://、vless://、vmess://、trojan://、hysteria2://、tuic://、anytls:// 或 tt://?"
    };
    input.placeholder = placeholders[state.importMethod] || placeholders.yaml;
    input.setAttribute("aria-label", state.importMethod === "url" ? "订阅 URL" : "导入内容");
    document.querySelectorAll(".method-card").forEach(function (card) {
      var active = card.dataset.method === state.importMethod;
      card.classList.toggle("active", active);
      card.setAttribute("aria-selected", active ? "true" : "false");
    });
    setText("importSummary", state.loading ? "正在加载后端草稿…" : (state.config.proxies.length ? "当前草稿已有 " + state.config.proxies.length + " 个节点" : "尚未导入节点"));
  }

  function renderRuleSource() {
    var select = $("ruleSource");
    if (!select) return;
    var options = [
      ["dustinwin规则", "内置规则（DustinWin + MetaCubeX）"],
      ["none", "无基础规则（完全自己写）"]
    ];
    clearElement(select);
    options.forEach(function (item) {
      var option = document.createElement("option");
      option.value = item[0];
      option.textContent = item[1];
      select.appendChild(option);
    });
    if (state.config.selected_rule_type) {
      select.value = state.config.selected_rule_type === "自定义规则" ? "none" : normalizedRuleType(state.config.selected_rule_type);
    }
    if (!select.value) select.value = options[0][0];
    renderProviderTargets();
    renderRuleFallback();
    renumberRuleFlow();
  }

  // lhie1 规则源已并入内置规则；旧草稿在下次保存前仍可能带着旧值。
  function normalizedRuleType(value) {
    return value === "lhie1规则" ? "dustinwin规则" : value;
  }

  function selectedProviderSource() {
    if (normalizedRuleType(state.config.selected_rule_type) === "dustinwin规则") return "dustinwin";
    return "";
  }

  // 当前规则源的基础规则（来自服务端 build_rule_catalog，顺序与生成结果一致）。
  function selectedRuleCatalog() {
    var catalog = isObject(state.ruleCatalog) ? state.ruleCatalog[normalizedRuleType(state.config.selected_rule_type)] : null;
    return isObject(catalog) ? catalog : { key: "", label: "", rules: [], fallback: null };
  }

  function isMatchRule(raw) {
    return String(raw).split(",", 1)[0].trim().toUpperCase() === "MATCH";
  }

  // 规则格式：类型,值,目标[,no-resolve]；MATCH 没有值；AND/OR 这类规则的值里本身带逗号，取中间全部。
  function parseRule(raw) {
    var parts = String(raw).split(",");
    var noResolve = parts.length > 2 && parts[parts.length - 1].trim() === "no-resolve";
    if (noResolve) parts.pop();
    if (isMatchRule(raw)) return { type: "MATCH", value: "", target: parts.slice(1).join(","), noResolve: false };
    return { type: parts[0] || "", value: parts.slice(1, -1).join(","), target: parts.length > 1 ? parts[parts.length - 1] : "", noResolve: noResolve };
  }

  var BUILTIN_RULE_TARGETS = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"];
  function isKnownTarget(target) {
    var list = targetOptions().list;
    return !list.length || list.indexOf(target) >= 0 || BUILTIN_RULE_TARGETS.indexOf(target) >= 0;
  }

  // 各分区独立渲染，序号统一在这里按 DOM 顺序重排，保证与实际匹配顺序连续一致。
  function renumberRuleFlow() {
    var total = 0;
    document.querySelectorAll("#ruleFlow [data-rule-seq], #ruleFlow [data-rule-omitted]").forEach(function (row) {
      if (row.dataset.ruleOmitted) {
        total += Number(row.dataset.ruleOmitted);
        return;
      }
      total += 1;
      var seq = row.querySelector(".rule-idx");
      if (seq) seq.textContent = String(total).padStart(2, "0");
    });
    setText("ruleSourceStatus", "共 " + total + " 条规则");
  }

  function flowHead(parent, titleText, hintText) {
    var head = document.createElement("div");
    head.className = "flow-head";
    appendText(head, titleText, "flow-title");
    if (hintText) appendText(head, hintText, "flow-hint");
    parent.appendChild(head);
    return head;
  }

  // 规则目标候选（去掉 no-resolve、空值并去重）：按 allTargets 引用缓存，每次变化只用 Set 计算一次，
  // 规则目标 datalist、规则源目标下拉、规则集目标下拉共用同一份结果。
  var targetOptionsCache = { source: null, list: [], key: "" };
  function targetOptions() {
    var source = Array.isArray(state.allTargets) ? state.allTargets : [];
    if (targetOptionsCache.source !== source) {
      var seen = new Set();
      var list = [];
      source.forEach(function (value) {
        var text = String(value);
        if (!text || text === "no-resolve" || seen.has(text)) return;
        seen.add(text);
        list.push(text);
      });
      targetOptionsCache = { source: source, list: list, key: list.join("\u0001") };
    }
    return targetOptionsCache;
  }

  function appendOptions(select, values) {
    var fragment = document.createDocumentFragment();
    values.forEach(function (value) {
      var option = document.createElement("option");
      option.value = value;
      option.textContent = value;
      fragment.appendChild(option);
    });
    select.appendChild(fragment);
  }

  // 基础规则默认交给客户端分流，这里只读展示前几条让用户了解规则源，其余折算进序号。
  var RULE_PREVIEW_COUNT = 4;

  function renderProviderTargets() {
    var panel = $("providerTargetsPanel");
    if (!panel) return;
    clearElement(panel);
    var sourceKey = selectedProviderSource();
    panel.hidden = !sourceKey;
    if (!sourceKey) {
      renumberRuleFlow();
      blockRendered("ruleSource");
      return;
    }
    var catalog = selectedRuleCatalog();
    var rules = Array.isArray(catalog.rules) ? catalog.rules : [];
    var overrideKey = sourceKey + "_provider_targets";
    var overrides = isObject(state.config.global_config[overrideKey]) ? state.config.global_config[overrideKey] : {};
    function isOverridden(rule) {
      return rule.overridable && Object.prototype.hasOwnProperty.call(overrides, rule.value);
    }
    var head = flowHead(panel, (catalog.label || sourceKey) + " 基础规则", "共 " + rules.length + " 条，都会写入配置，这里只展示前 " + Math.min(RULE_PREVIEW_COUNT, rules.length) + " 条");
    // 旧草稿可能改过目标，这些修改仍会生成到配置里，不能让它在界面上消失。
    var overriddenCount = rules.filter(isOverridden).length;
    if (overriddenCount) {
      var restore = makeButton("恢复默认目标", "btn btn-ghost", function () {
        state.config.global_config[overrideKey] = {};
        if (!markDirty()) return;
        renderProviderTargets();
        showToast("已恢复当前规则源默认目标，正在排队保存", "info");
      });
      restore.setAttribute("aria-label", "恢复当前规则源默认目标");
      head.appendChild(restore);
      appendText(panel, "有 " + overriddenCount + " 条规则的目标被改过，生成时仍会生效。", "rule-warn flow-override-note");
    }
    var editor = document.createElement("div");
    editor.className = "target-editor flow-preview";
    if (!rules.length) {
      var empty = document.createElement("div");
      empty.className = "phase2-empty";
      empty.textContent = "服务端尚未提供该规则源的规则列表。";
      editor.appendChild(empty);
    }
    rules.slice(0, RULE_PREVIEW_COUNT).forEach(function (rule) {
      var overridden = isOverridden(rule);
      var row = document.createElement("div");
      row.className = "target-row" + (overridden ? " is-overridden" : "");
      row.dataset.ruleSeq = "";
      appendText(row, "", "rule-idx");
      appendText(row, rule.type, "rule-type");
      var text = document.createElement("span");
      text.className = "target-text";
      appendText(text, rule.value, "target-name");
      if (rule.no_resolve) appendText(text, "no-resolve", "rule-tag");
      appendText(text, [rule.label, overridden ? "默认 " + rule.target : ""].filter(Boolean).join(" · "), "target-default");
      row.appendChild(text);
      appendText(row, "→ " + String(overridden ? overrides[rule.value] : rule.target), "rule-target");
      editor.appendChild(row);
    });
    if (rules.length > RULE_PREVIEW_COUNT) {
      var omitted = appendText(editor, "… 其余 " + (rules.length - RULE_PREVIEW_COUNT) + " 条已省略", "flow-omitted");
      omitted.dataset.ruleOmitted = String(rules.length - RULE_PREVIEW_COUNT);
    }
    panel.appendChild(editor);
    renumberRuleFlow();
    blockRendered("ruleSource");
  }

  // 规则源默认兜底不展示也不提供设置，只计入总数。用户自己加了 MATCH 或没有任何兜底时才显示：
  // 前者会替换默认兜底，后者会让未命中流量直连，都需要让用户看得到。
  function renderRuleFallback() {
    var box = $("ruleFallback");
    if (!box) return;
    clearElement(box);
    delete box.dataset.ruleOmitted;
    var defaultTarget = String(selectedRuleCatalog().fallback || "");
    var rules = Array.isArray(state.config.custom_rules) ? state.config.custom_rules : [];
    var custom = rules.find(isMatchRule);
    if (custom === undefined) {
      box.hidden = Boolean(defaultTarget);
      if (defaultTarget) box.dataset.ruleOmitted = "1";
      else appendText(box, "没有兜底规则，未命中的流量会直连。需要时可在上方添加 MATCH 规则。", "rule-warn");
      return;
    }
    box.hidden = false;
    var target = parseRule(custom).target;
    flowHead(box, "自定义兜底", defaultTarget ? "替换规则源默认的兜底" : "前面都没命中时走这里");
    var row = document.createElement("div");
    row.className = "target-row";
    row.dataset.ruleSeq = "";
    appendText(row, "", "rule-idx");
    appendText(row, "MATCH", "rule-type");
    var text = document.createElement("span");
    text.className = "target-text";
    appendText(text, "其余全部流量", "target-name");
    if (!isKnownTarget(target)) appendText(text, "目标不存在", "rule-warn rule-tag");
    row.appendChild(text);
    appendText(row, "→ " + target, "rule-target");
    row.appendChild(makeButton("删除", "rule-del", function () {
      state.config.custom_rules = state.config.custom_rules.filter(function (raw) { return !isMatchRule(raw); });
      if (!markDirty()) return;
      renderRules();
      renderStats();
    }));
    box.appendChild(row);
  }

  // 规则目标 datalist：只在候选列表变化时重建。
  var ruleTargetListKey = null;
  function refreshRuleTargetDatalist() {
    var datalist = $("ruleTargetOptions");
    if (!datalist) return;
    var options = targetOptions();
    if (ruleTargetListKey === options.key && datalist.childNodes.length === options.list.length) return;
    clearElement(datalist);
    var fragment = document.createDocumentFragment();
    options.list.forEach(function (value) {
      var option = document.createElement("option");
      option.value = value;
      fragment.appendChild(option);
    });
    datalist.appendChild(fragment);
    ruleTargetListKey = options.key;
  }

  // 上次渲染的规则字符串（多重集比对），用于只给新增的规则项播放入场动画。
  var renderedRuleList = null;

  function renderRules() {
    var target = $("ruleTarget");
    var targets = Array.isArray(state.allTargets) ? state.allTargets : [];
    if (target) {
      // 目标策略支持从列表选择与手动输入（对齐 V1 双模式），datalist 提供候选。
      refreshRuleTargetDatalist();
      if (!target.value) {
        var preferred = targets.find(function (value) { return String(value) === "Proxy"; }) || targets[0];
        if (preferred !== undefined) target.value = String(preferred);
      }
      target.placeholder = targets.length ? "选择或输入策略组名称" : "输入策略组名称";
    }
    var list = $("ruleList");
    if (!list) return;
    clearElement(list);
    var rules = Array.isArray(state.config.custom_rules) ? state.config.custom_rules : [];
    // MATCH 单独显示在兜底分区；这里保留在 custom_rules 中的原下标，移动和删除都按原下标操作。
    var entries = [];
    rules.forEach(function (raw, index) {
      if (!isMatchRule(raw)) entries.push({ raw: String(raw), index: index });
    });
    var previousCounts = new Map();
    (renderedRuleList || []).forEach(function (raw) { previousCounts.set(raw, (previousCounts.get(raw) || 0) + 1); });
    renderedRuleList = entries.map(function (entry) { return entry.raw; });
    var entering = 0;
    if (!entries.length) {
      var empty = document.createElement("div");
      empty.className = "check-empty";
      empty.textContent = "暂无自定义规则";
      list.appendChild(empty);
    }
    var fragment = document.createDocumentFragment();
    entries.forEach(function (entry, position) {
      var parsed = parseRule(entry.raw);
      var item = document.createElement("div");
      item.className = "rule-item" + (state.ruleEditIndex === entry.index ? " is-editing" : "");
      item.dataset.ruleSeq = "";
      var seen = previousCounts.get(entry.raw) || 0;
      if (seen > 0) previousCounts.set(entry.raw, seen - 1);
      else if (entering < ENTER_ANIMATION_LIMIT) {
        markEntering(item);
        entering += 1;
      }
      appendText(item, "", "rule-idx");
      appendText(item, parsed.type, "rule-type");
      var value = appendText(item, parsed.value, "rule-value");
      if (parsed.noResolve && value) appendText(value, "no-resolve", "rule-tag");
      appendText(item, "→ " + parsed.target, "rule-target");
      if (!isKnownTarget(parsed.target)) appendText(item, "目标不存在", "rule-warn");
      item.appendChild(makeButton("编辑", "chip-btn", function () { beginRuleEdit(entry.index); }));
      var moveUp = makeButton("上移", "chip-btn", function () { moveRule(position, -1); });
      moveUp.disabled = position === 0;
      var moveDown = makeButton("下移", "chip-btn", function () { moveRule(position, 1); });
      moveDown.disabled = position === entries.length - 1;
      item.appendChild(moveUp);
      item.appendChild(moveDown);
      var remove = makeButton("删除", "rule-del", function () {
        state.config.custom_rules.splice(entry.index, 1);
        clearRuleEdit();
        if (!markDirty()) return;
        renderRules();
        renderStats();
      });
      item.appendChild(remove);
      fragment.appendChild(item);
    });
    list.appendChild(fragment);
    renderRuleFallback();
    renumberRuleFlow();
    blockRendered("rules");
  }

  // position 是在“非 MATCH 规则”列表中的位置，交换时换回 custom_rules 的原下标。
  function moveRule(position, direction) {
    var rules = state.config.custom_rules;
    if (!Array.isArray(rules)) return;
    var indices = [];
    rules.forEach(function (raw, index) { if (!isMatchRule(raw)) indices.push(index); });
    var from = indices[position];
    var to = indices[position + direction];
    if (from === undefined || to === undefined) return;
    var current = rules[from];
    rules[from] = rules[to];
    rules[to] = current;
    clearRuleEdit();
    if (!markDirty()) return;
    renderRules();
    renderStats();
  }

  var RULE_PLACEHOLDERS = {
    "DOMAIN-SUFFIX": "example.com",
    "DOMAIN": "www.example.com",
    "DOMAIN-KEYWORD": "example",
    "DOMAIN-REGEX": "^.*\\.example\\.com$",
    "GEOSITE": "category-ads-all",
    "IP-CIDR": "192.168.0.0/16",
    "IP-CIDR6": "2001:db8::/32",
    "GEOIP": "CN",
    "DST-PORT": "443",
    "PROCESS-NAME": "chrome.exe",
    "MATCH": "MATCH 为兜底规则，无需填写值"
  };
  var NO_RESOLVE_RULE_TYPES = ["IP-CIDR", "IP-CIDR6", "GEOIP"];

  function updateRuleForm() {
    var type = $("ruleType");
    if (!type) return;
    var isMatch = type.value === "MATCH";
    var value = $("ruleValue");
    if (value) {
      value.disabled = isMatch;
      value.placeholder = RULE_PLACEHOLDERS[type.value] || "";
    }
    var supportsNoResolve = NO_RESOLVE_RULE_TYPES.indexOf(type.value) >= 0;
    var editing = state.ruleEditIndex !== null;
    if ($("ruleNoResolveWrap")) $("ruleNoResolveWrap").hidden = !supportsNoResolve;
    if (!supportsNoResolve && $("ruleNoResolve")) $("ruleNoResolve").checked = false;
    // IP 规则默认带 no-resolve：自定义规则排在最前，不加的话后面每个域名请求都要先做一次 DNS 解析。
    // 只在新建规则且类型刚切换时自动勾选，用户手动取消后不再改回。
    if (supportsNoResolve && !editing && type.dataset.lastType !== type.value && $("ruleNoResolve")) $("ruleNoResolve").checked = true;
    type.dataset.lastType = type.value;
    setText("addRuleBtn", editing ? "保存修改" : (isMatch ? "设为兜底" : "添加规则"));
    if ($("cancelRuleEditBtn")) $("cancelRuleEditBtn").hidden = !editing;
  }

  function clearRuleEdit() {
    if (state.ruleEditIndex === null) return;
    state.ruleEditIndex = null;
    if ($("ruleValue")) $("ruleValue").value = "";
    if ($("ruleNoResolve")) $("ruleNoResolve").checked = false;
    updateRuleForm();
  }

  function beginRuleEdit(index) {
    var raw = state.config.custom_rules[index];
    if (raw === undefined) return;
    var parsed = parseRule(raw);
    var type = $("ruleType");
    // 导入来的规则可能是表单未列出的类型（如 AND、IP-ASN），补一个选项以便原样编辑。
    if (!Array.prototype.some.call(type.options, function (option) { return option.value === parsed.type; })) {
      appendOptions(type, [parsed.type]);
    }
    type.value = parsed.type;
    $("ruleValue").value = parsed.value;
    $("ruleTarget").value = parsed.target;
    if ($("ruleNoResolve")) $("ruleNoResolve").checked = parsed.noResolve;
    state.ruleEditIndex = index;
    updateRuleForm();
    if ($("ruleNoResolveWrap") && parsed.noResolve) $("ruleNoResolveWrap").hidden = false;
    if ($("ruleNoResolve")) $("ruleNoResolve").checked = parsed.noResolve;
    renderRules();
    $("ruleValue").focus();
  }

  function rulesetField(parent, id, labelText, type, value, options) {
    var field = document.createElement("div");
    field.className = "field";
    var label = document.createElement("label");
    label.htmlFor = id;
    label.textContent = labelText;
    field.appendChild(label);
    var control = document.createElement(type === "select" ? "select" : "input");
    control.id = id;
    control.name = id;
    if (type !== "select") control.type = type;
    if (type === "select") {
      // 选项可写成 [值, 显示文本]，值与展示不同时使用。
      (options || []).forEach(function (optionValue) {
        var pair = Array.isArray(optionValue) ? optionValue : [optionValue, optionValue];
        var option = document.createElement("option");
        option.value = String(pair[0]);
        option.textContent = String(pair[1]);
        control.appendChild(option);
      });
    }
    if (type === "file") control.className = "ruleset-file";
    if (type !== "file") control.value = value === undefined || value === null ? "" : String(value);
    field.appendChild(control);
    parent.appendChild(field);
    return control;
  }

  function rulesetTargetOptions(current) {
    var options = targetOptions().list;
    var selected = String(current || "Proxy");
    if (selected === "no-resolve") selected = "Proxy";
    return options.indexOf(selected) < 0 ? [selected].concat(options) : options.slice();
  }

  // 目标候选变化时只刷新规则集表单里的目标下拉（保留当前选择），不重建整个规则集面板。
  function refreshRulesetTargetSelect() {
    var select = $("rulesetTarget");
    if (!select || document.activeElement === select) return;
    var key = targetOptions().key;
    if (select.dataset.targetsKey === key) return;
    var current = select.value || "Proxy";
    clearElement(select);
    appendOptions(select, rulesetTargetOptions(current));
    select.value = current;
    select.dataset.targetsKey = key;
  }

  var RULESET_FIRST_ORDER = "优先 (覆盖)";

  // 规则集在分流列表中的只读展示；增删在下方“自定义规则集”面板。
  function renderRulesetFlow() {
    var providers = isObject(state.config.custom_rule_providers) ? state.config.custom_rule_providers : {};
    var names = Object.keys(providers);
    function fill(id, title, hint, sectionNames) {
      var section = $(id);
      if (!section) return;
      clearElement(section);
      section.hidden = !sectionNames.length;
      if (!sectionNames.length) return;
      flowHead(section, title, hint);
      var rows = document.createElement("div");
      rows.className = "target-editor";
      sectionNames.forEach(function (name) {
        var provider = isObject(providers[name]) ? providers[name] : {};
        var row = document.createElement("div");
        row.className = "target-row";
        row.dataset.ruleSeq = "";
        appendText(row, "", "rule-idx");
        appendText(row, "RULE-SET", "rule-type");
        var text = document.createElement("span");
        text.className = "target-text";
        appendText(text, name, "target-name");
        row.appendChild(text);
        appendText(row, "→ " + String(provider.target || "Proxy"), "rule-target");
        rows.appendChild(row);
      });
      section.appendChild(rows);
    }
    function isFirst(name) { return isObject(providers[name]) && providers[name].order === RULESET_FIRST_ORDER; }
    fill("rulesetFirstFlow", "优先规则集", "排在基础规则之前", names.filter(isFirst));
    fill("rulesetLastFlow", "追加规则集", "排在基础规则之后", names.filter(function (name) { return !isFirst(name); }));
    renumberRuleFlow();
  }

  function renderRulesets() {
    var panel = $("rulesetPanel");
    if (!panel) return;
    clearElement(panel);
    var providers = isObject(state.config.custom_rule_providers) ? state.config.custom_rule_providers : {};
    var head = document.createElement("div");
    head.className = "panel-head";
    var title = document.createElement("div");
    title.className = "panel-title";
    title.textContent = "自定义规则集";
    head.appendChild(title);
    var hint = document.createElement("span");
    hint.className = "panel-hint";
    hint.textContent = Object.keys(providers).length + " 个规则集";
    head.appendChild(hint);
    panel.appendChild(head);
    var listSection = document.createElement("div");
    listSection.className = "phase2-section";
    var listHead = document.createElement("div");
    listHead.className = "phase2-section-head";
    var listTitle = document.createElement("div");
    listTitle.className = "phase2-section-title";
    listTitle.textContent = "当前规则集";
    listHead.appendChild(listTitle);
    var listHint = document.createElement("div");
    listHint.className = "phase2-section-hint";
    listHint.textContent = "在上方分流规则中的位置由“匹配顺序”决定";
    listHead.appendChild(listHint);
    listSection.appendChild(listHead);
    var list = document.createElement("div");
    list.className = "ruleset-list";
    var names = Object.keys(providers);
    if (!names.length) {
      var empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "暂无自定义规则集，可在下方添加 HTTP 或本地文件规则集。";
      list.appendChild(empty);
    }
    names.forEach(function (name) {
      var provider = isObject(providers[name]) ? providers[name] : {};
      var row = document.createElement("div");
      row.className = "ruleset-row";
      var main = document.createElement("div");
      main.className = "ruleset-row-main";
      var nameNode = document.createElement("div");
      nameNode.className = "ruleset-name";
      nameNode.textContent = name;
      main.appendChild(nameNode);
      var meta = document.createElement("div");
      meta.className = "ruleset-meta";
      var source = provider.type === "http" ? (provider.url || "HTTP") : (provider.path || "本地文件");
      meta.textContent = String(provider.type || "file") + " · " + String(provider.behavior || "classical") + " · " + String(provider.format || "") + " · " + (provider.order === RULESET_FIRST_ORDER ? "优先" : "追加") + " · 目标：" + String(provider.target || "Proxy") + " · " + String(source);
      main.appendChild(meta);
      row.appendChild(main);
      var actions = document.createElement("div");
      actions.className = "ruleset-row-actions";
      var remove = makeButton("移除", "chip-btn danger", function () { removeRuleset(name); });
      remove.setAttribute("aria-label", "移除规则集 " + name);
      actions.appendChild(remove);
      row.appendChild(actions);
      list.appendChild(row);
    });
    listSection.appendChild(list);
    panel.appendChild(listSection);

    var formSection = document.createElement("div");
    formSection.className = "phase2-section";
    var formHead = document.createElement("div");
    formHead.className = "phase2-section-head";
    var formTitle = document.createElement("div");
    formTitle.className = "phase2-section-title";
    formTitle.textContent = "添加规则集";
    formHead.appendChild(formTitle);
    var formHint = document.createElement("div");
    formHint.className = "phase2-section-hint";
    formHint.textContent = "保存前会校验必填字段；URL 可单独测试";
    formHead.appendChild(formHint);
    formSection.appendChild(formHead);
    var mode = document.createElement("div");
    mode.className = "ruleset-mode";
    var httpMode = makeButton("HTTP 规则集", "btn btn-ghost" + (state.rulesetMode === "http" ? " active" : ""), function () {
      state.rulesetMode = "http";
      renderRulesets();
    });
    httpMode.id = "rulesetHttpModeBtn";
    httpMode.setAttribute("aria-pressed", state.rulesetMode === "http" ? "true" : "false");
    var fileMode = makeButton("本地文件规则集", "btn btn-ghost" + (state.rulesetMode === "file" ? " active" : ""), function () {
      state.rulesetMode = "file";
      renderRulesets();
    });
    fileMode.id = "rulesetFileModeBtn";
    fileMode.setAttribute("aria-pressed", state.rulesetMode === "file" ? "true" : "false");
    mode.appendChild(httpMode);
    mode.appendChild(fileMode);
    formSection.appendChild(mode);
    var form = document.createElement("div");
    form.className = "ruleset-form";
    rulesetField(form, "rulesetAlias", "规则集别名", "text", "");
    if (state.rulesetMode === "http") {
      rulesetField(form, "rulesetUrl", "规则集 URL", "url", "");
    } else {
      var fileField = rulesetField(form, "rulesetFile", "规则集文件", "file", "");
      fileField.accept = ".yaml,.yml,.txt,.list,.mrs";
    }
    rulesetField(form, "rulesetBehavior", "behavior", "select", "domain", ["classical", "domain", "ipcidr"]);
    rulesetField(form, "rulesetFormat", "format", "select", "yaml", ["text", "yaml", "mrs"]);
    var interval = rulesetField(form, "rulesetInterval", "更新间隔（秒）", "number", "86400");
    interval.min = "1";
    interval.max = "31536000";
    var order = rulesetField(form, "rulesetOrder", "匹配顺序", "select", RULESET_FIRST_ORDER, [[RULESET_FIRST_ORDER, "优先：排在基础规则之前"], ["追加", "追加：排在基础规则之后"]]);
    order.setAttribute("aria-describedby", "rulesetOrderHelp");
    var target = rulesetField(form, "rulesetTarget", "目标策略", "select", "Proxy", rulesetTargetOptions("Proxy"));
    target.setAttribute("aria-label", "规则集目标策略");
    target.dataset.targetsKey = targetOptions().key;
    formSection.appendChild(form);
    var orderHelp = document.createElement("div");
    orderHelp.id = "rulesetOrderHelp";
    orderHelp.className = "schema-note";
    orderHelp.textContent = "一般选“优先”。选“追加”时规则集排在国内、国外等大名单之后，已被这些名单收录的域名不会走这里的目标，只有基础规则都没命中的流量才会用到它。";
    formSection.appendChild(orderHelp);
    var actions = document.createElement("div");
    actions.className = "ruleset-actions";
    if (state.rulesetMode === "http") {
      var test = makeButton("测试 URL", "btn btn-ghost", testRulesetUrl);
      test.id = "rulesetTestUrlBtn";
      actions.appendChild(test);
    }
    var save = makeButton(state.rulesetMode === "http" ? "保存 HTTP 规则集" : "上传并保存文件规则集", "btn btn-primary", state.rulesetMode === "http" ? saveHttpRuleset : uploadFileRuleset);
    save.id = state.rulesetMode === "http" ? "rulesetSaveBtn" : "rulesetUploadBtn";
    actions.appendChild(save);
    formSection.appendChild(actions);
    var message = document.createElement("div");
    message.id = "rulesetMessage";
    message.className = "ruleset-message status-note";
    message.textContent = state.rulesetMessage || "";
    formSection.appendChild(message);
    panel.appendChild(formSection);
    renderRulesetFlow();
    blockRendered("rulesets");
  }

  function rulesetFormValues() {
    function value(id, fallback) {
      var control = $(id);
      return control ? String(control.value || "").trim() : fallback;
    }
    return {
      alias: value("rulesetAlias", ""),
      url: value("rulesetUrl", ""),
      behavior: value("rulesetBehavior", "domain"),
      format: value("rulesetFormat", "yaml"),
      interval: value("rulesetInterval", "86400"),
      order: value("rulesetOrder", RULESET_FIRST_ORDER),
      target: value("rulesetTarget", "Proxy")
    };
  }

  function validateRulesetValues(values, requireUrl) {
    if (!values.alias || !/^[A-Za-z0-9._-]+$/.test(values.alias)) throw new ApiError("规则集别名只能使用字母、数字、点、下划线或短横线", 400);
    if ((state.reservedRulesetNames || []).indexOf(values.alias) >= 0) throw new ApiError("规则集别名 " + values.alias + " 与内置规则集重名，请换一个名字", 400);
    var interval = Number(values.interval);
    if (!Number.isInteger(interval) || interval < 1 || interval > 31536000) throw new ApiError("更新间隔必须是 1 到 31536000 秒之间的整数", 400);
    if (!values.target) throw new ApiError("请选择规则集目标策略", 400);
    if (values.target === "no-resolve") throw new ApiError("no-resolve 只能作为规则修饰符，不能作为目标策略", 400);
    if (requireUrl) {
      if (!values.url) throw new ApiError("请输入规则集 URL", 400);
      try {
        var parsed = new URL(values.url, window.location.origin);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new Error("protocol");
      } catch (_) {
        throw new ApiError("规则集 URL 必须是 http 或 https 地址", 400);
      }
    }
    return interval;
  }

  async function testRulesetUrl() {
    var epoch = state.authEpoch;
    var values = rulesetFormValues();
    try {
      validateRulesetValues(values, true);
      var button = $("rulesetTestUrlBtn");
      if (button) button.disabled = true;
      var payload = await apiRequest("/api/ruleset/test-url", { method: "POST", body: { url: values.url } });
      if (isStale(epoch)) return;
      state.rulesetUrlTest = { url: values.url, ok: true };
      state.rulesetMessage = "URL 检查通过：" + String(payload.content_type || "可访问") + "，" + String(payload.size || 0) + " bytes";
      var message = $("rulesetMessage");
      if (message) message.textContent = state.rulesetMessage;
    } catch (error) {
      if (isStale(epoch)) return;
      state.rulesetUrlTest = { url: values.url, ok: false };
      state.rulesetMessage = error && error.message ? error.message : "URL 检查失败";
      var errorMessage = $("rulesetMessage");
      if (errorMessage) errorMessage.textContent = state.rulesetMessage;
      displayApiError(error, "规则集 URL 检查失败");
    } finally {
      var testButton = $("rulesetTestUrlBtn");
      if (testButton) testButton.disabled = false;
    }
  }

  async function saveHttpRuleset() {
    var epoch = state.authEpoch;
    var values = rulesetFormValues();
    var button = $("rulesetSaveBtn");
    if (button) button.disabled = true;
    try {
      var interval = validateRulesetValues(values, true);
      var provider = {
        type: "http",
        behavior: values.behavior,
        format: values.format,
        url: values.url,
        interval: interval,
        order: values.order,
        target: values.target
      };
      state.config.custom_rule_providers[values.alias] = provider;
      if (!markDirty()) return;
      await flushDraftSave();
      if (isStale(epoch)) return;
      state.rulesetMessage = "HTTP 规则集已保存到草稿。";
      // 保存回包已刷新派生信息；这里只重绘规则集面板（清空表单并显示提示）。
      renderRulesets();
      showToast("HTTP 规则集已保存", "info");
    } catch (error) {
      if (isStale(epoch)) return;
      displayApiError(error, "HTTP 规则集保存失败");
    } finally {
      var saveButton = $("rulesetSaveBtn");
      if (saveButton) saveButton.disabled = false;
    }
  }

  async function uploadFileRuleset() {
    var epoch = state.authEpoch;
    var values = rulesetFormValues();
    var fileInput = $("rulesetFile");
    var file = fileInput && fileInput.files && fileInput.files[0];
    var button = $("rulesetUploadBtn");
    if (button) button.disabled = true;
    try {
      var interval = validateRulesetValues(values, false);
      if (!file) throw new ApiError("请选择规则集文件", 400);
      var form = new FormData();
      form.append("file", file);
      form.append("alias", values.alias);
      form.append("behavior", values.behavior);
      form.append("format", values.format);
      form.append("interval", String(interval));
      form.append("order", values.order);
      form.append("target", values.target);
      var payload = await apiRequest("/api/ruleset/upload", { method: "POST", body: form });
      if (isStale(epoch)) return;
      var incoming = isObject(payload.custom_rule_providers) ? payload.custom_rule_providers : {};
      if (!Object.keys(incoming).length && isObject(payload.custom_rule_provider)) incoming = payload.custom_rule_provider;
      if (!Object.keys(incoming).length && isObject(payload.provider)) incoming[values.alias] = payload.provider;
      if (!Object.keys(incoming).length) throw new ApiError("服务端未返回可保存的规则集", 502);
      state.config.custom_rule_providers = Object.assign({}, state.config.custom_rule_providers, clone(incoming));
      if (!markDirty()) return;
      await flushDraftSave();
      if (isStale(epoch)) return;
      var serverWarnings = Array.isArray(payload.warnings) ? payload.warnings : [];
      state.rulesetMessage = serverWarnings.length ? "文件已保存；服务端提示：" + serverWarnings.join("；") : "文件规则集已保存到草稿。";
      renderRulesets();
      if (serverWarnings.length) showToast("文件规则集已保存，但有服务端提示", "info");
      else showToast("文件规则集已保存", "info");
    } catch (error) {
      if (isStale(epoch)) return;
      displayApiError(error, "文件规则集保存失败");
    } finally {
      var uploadButton = $("rulesetUploadBtn");
      if (uploadButton) uploadButton.disabled = false;
    }
  }

  async function restoreRemovedRuleset(name, provider, reason) {
    var epoch = state.authEpoch;
    state.config.custom_rule_providers[name] = provider;
    if (!markDirty()) return;
    renderRulesets();
    // 会话已过期（登录层已弹出）：只在本地恢复，不保存也不提示“草稿已恢复”。
    if (!state.authenticated) return;
    try {
      await flushDraftSave();
      if (isStale(epoch)) return;
      displayApiError(new ApiError(reason + "，草稿已恢复"), "规则集移除失败");
    } catch (restoreError) {
      if (isStale(epoch)) return;
      displayApiError(new ApiError(reason + "，且草稿恢复失败，请刷新页面确认"), "规则集移除失败");
    }
  }

  async function removeRuleset(name) {
    var providers = isObject(state.config.custom_rule_providers) ? state.config.custom_rule_providers : {};
    if (!Object.prototype.hasOwnProperty.call(providers, name)) return;
    var previousProvider = clone(providers[name]);
    var isPrivateVersion = /^\.\/ruleset\/users\/\d+\//.test(String(previousProvider && previousProvider.path || ""));
    var epoch = state.authEpoch;
    delete state.config.custom_rule_providers[name];
    if (!markDirty()) return;
    try {
      // 只先保存草稿移除；当前 published YAML 可能仍引用旧版本，物理
      // 文件必须等发布成功后的 draft ∪ published 引用清理再处理。
      await flushDraftSave();
      if (isStale(epoch)) return;
      state.rulesetMessage = isPrivateVersion ? "规则集已从草稿移除；发布后清理旧版本。" : "规则集已从草稿移除。";
      renderRulesets();
      showToast(state.rulesetMessage, "info");
    } catch (error) {
      if (isStale(epoch)) return;
      await restoreRemovedRuleset(name, previousProvider, "规则集移除保存失败");
    }
  }

  function conditionMatches(condition, values) {
    if (!condition || typeof condition !== "object") return true;
    var actual = values[condition.key];
    if (Object.prototype.hasOwnProperty.call(condition, "equals")) return actual === condition.equals;
    if (Object.prototype.hasOwnProperty.call(condition, "not_equals")) return actual !== condition.not_equals;
    return true;
  }

  function controlValues(root) {
    var values = {};
    if (!root) return values;
    root.querySelectorAll("[data-field-key]").forEach(function (control) {
      var key = control.dataset.fieldKey;
      values[key] = control.type === "checkbox" ? control.checked : control.value;
    });
    return values;
  }

  function updateSchemaVisibility(root) {
    if (!root) return;
    var isGlobal = root.id === "globalSchemaPanel";
    // 全局设置的部分条件字段（is_desktop）没有控件，由生成模式开关写入草稿，需要从草稿取值。
    var values = isGlobal ? Object.assign({}, state.config.global_config, controlValues(root)) : controlValues(root);
    var conditional = [];
    root.querySelectorAll("[data-condition]").forEach(function (field) {
      var condition;
      try { condition = JSON.parse(field.dataset.condition); } catch (_) { condition = null; }
      var hidden = !conditionMatches(condition, values);
      field.classList.toggle("schema-field-hidden", hidden);
      conditional.push({ field: field, key: condition && condition.key, hidden: hidden });
    });
    // 条件依赖的开关自身被隐藏时，子字段也隐藏（软路由模式下“启用 DNS”隐藏，DNS 子项不能留着）。
    var hiddenKeys = {};
    var changed = true;
    while (changed) {
      changed = false;
      conditional.forEach(function (item) {
        if (!item.hidden && hiddenKeys[item.key]) {
          item.hidden = true;
          item.field.classList.add("schema-field-hidden");
        }
        var control = item.field.querySelector("[data-field-key]");
        if (item.hidden && control && !hiddenKeys[control.dataset.fieldKey]) {
          hiddenKeys[control.dataset.fieldKey] = true;
          changed = true;
        }
      });
    }
    root.querySelectorAll("details[data-group]").forEach(function (details) {
      details.hidden = !details.querySelector(".schema-field:not(.schema-field-hidden)");
    });
  }

  function valueForField(field, values, fallback) {
    var key = field.key;
    if (Object.prototype.hasOwnProperty.call(values, key) && values[key] !== undefined && values[key] !== null) return values[key];
    if (Object.prototype.hasOwnProperty.call(field, "default")) return field.default;
    return fallback;
  }

  // 字段可见条件引用到的 key 集合：只有这些字段变化时才需要重算可见性。
  function conditionKeysOf(fields) {
    var keys = {};
    (fields || []).forEach(function (field) {
      var condition = field && (field.visible_condition || field.visible);
      if (condition && typeof condition === "object" && condition.key) keys[condition.key] = true;
    });
    return keys;
  }

  // 控件显示值，与 addSchemaControl 的初始回填规则一致（就地刷新全局设置时复用）。
  function schemaDisplayValue(field, values) {
    var type = field.type || "input";
    var value = valueForField(field, values, type === "checkbox" ? false : "");
    if (type === "checkbox") return Boolean(value);
    if (type === "textarea") return isObject(value) ? JSON.stringify(value, null, 2) : (value === undefined || value === null ? "" : String(value));
    return value === undefined || value === null ? "" : String(value);
  }

  // visibility：{ root, keys }。root 为可见性计算范围（全局设置是整个面板，跨分组条件才能取到值），
  // keys 为被条件引用的字段；未提供时按旧行为以 parent 为范围、任意变化都重算。
  function addSchemaControl(parent, field, values, onChange, visibility) {
    var wrapper = document.createElement("div");
    wrapper.className = "field schema-field";
    var condition = field.visible_condition || field.visible;
    if (condition && typeof condition === "object") wrapper.dataset.condition = JSON.stringify(condition);
    var label = document.createElement("label");
    label.textContent = (field.label || field.key || "") + (field.required ? " *" : "");
    wrapper.appendChild(label);
    var type = field.type || "input";
    var control;
    var value = valueForField(field, values, type === "checkbox" ? false : "");
    if (type === "select") {
      control = document.createElement("select");
      var optionValues = Array.isArray(field.options) ? field.options : [];
      var selectValue = value === undefined || value === null ? "" : String(value);
      // 编辑既有节点时，字段值可能不在后端枚举里（如订阅带来的旧 flow 值）。
      // 保留原值为首个选项，避免 select 回填为空导致保存时被误判缺字段。
      if (selectValue !== "" && !optionValues.some(function (optionValue) { return String(Array.isArray(optionValue) ? optionValue[0] : optionValue) === selectValue; })) {
        var currentOption = document.createElement("option");
        currentOption.value = selectValue;
        currentOption.textContent = selectValue + "（当前值）";
        control.appendChild(currentOption);
      }
      // 选项可以是纯值，也可以是 [值, 显示文字]。
      optionValues.forEach(function (optionValue) {
        var option = document.createElement("option");
        var pair = Array.isArray(optionValue);
        option.value = String(pair ? optionValue[0] : optionValue);
        option.textContent = String(pair ? optionValue[1] : optionValue);
        control.appendChild(option);
      });
      control.value = selectValue;
    } else if (type === "textarea") {
      control = document.createElement("textarea");
      control.rows = 3;
      control.value = isObject(value) ? JSON.stringify(value, null, 2) : (value === undefined || value === null ? "" : String(value));
    } else {
      control = document.createElement("input");
      control.type = type === "checkbox" ? "checkbox" : (field.input_type || "text");
      if (control.type === "checkbox") control.checked = Boolean(value);
      else {
        control.value = value === undefined || value === null ? "" : String(value);
        if (field.min !== undefined) control.min = String(field.min);
        if (field.max !== undefined) control.max = String(field.max);
      }
    }
    control.dataset.fieldKey = field.key;
    if (field.required && type !== "checkbox") control.required = true;
    control.id = (field._idPrefix || "schema") + "-" + String(field.key || "field").replace(/[^a-zA-Z0-9_-]/g, "-");
    label.htmlFor = control.id;
    var visibilityRoot = visibility && visibility.root ? visibility.root : parent;
    var affectsVisibility = !visibility || !visibility.keys || Boolean(visibility.keys[field.key]);
    control.addEventListener("change", function () {
      if (field.key === "trusttunnel_quic") {
        var alpn = visibilityRoot.querySelector('[data-field-key="trusttunnel_alpn"]');
        if (alpn) {
          alpn.value = control.checked ? "h3" : "h2";
          alpn.dispatchEvent(new Event("change", { bubbles: true }));
        }
      }
      onChange(field, control);
      if (affectsVisibility) updateSchemaVisibility(visibilityRoot);
    });
    if (control.type !== "checkbox" && affectsVisibility) {
      control.addEventListener("input", function () { updateSchemaVisibility(visibilityRoot); });
    }
    wrapper.appendChild(control);
    if (control.type === "password") enhancePasswordInput(control);
    if (field.help) {
      var help = document.createElement("div");
      help.className = "schema-note";
      help.textContent = field.help;
      wrapper.appendChild(help);
    }
    parent.appendChild(wrapper);
  }

  function serializeTextValue(control, field) {
    if (control.type === "checkbox") return Boolean(control.checked);
    if ((field.input_type || control.type) === "number") {
      // 留空要原样传回，Number("") 是 0，会被当成填了 0
      if (String(control.value).trim() === "") return "";
      var number = Number(control.value);
      return Number.isFinite(number) ? number : control.value;
    }
    if (field.type === "textarea" && (field.key === "lhie1_provider_targets" || field.key === "dustinwin_provider_targets")) {
      var raw = control.value.trim();
      if (!raw) return {};
      try { return JSON.parse(raw); } catch (_) { return raw; }
    }
    return control.value;
  }

  var GLOBAL_GROUPS = [
    { id: "basic", label: "基础与端口", keys: ["include_inbound_ports", "include_global_compat", "include_router_options", "enable_core_options", "port", "socks_port", "mixed_port", "allow_lan", "bind_address", "mode", "log_level", "ipv6_support"] },
    { id: "controller", label: "控制器", keys: ["include_controller", "external_controller", "secret", "external_ui", "external_ui_name", "external_ui_url"] },
    { id: "speed", label: "测速与性能", keys: ["find_process_mode", "url_test_url", "url_test_interval", "url_test_tolerance", "tcp_concurrent", "unified_delay", "geodata_mode", "geodata_loader", "keep_alive_interval", "keep_alive_idle"] },
    { id: "tun", label: "TUN 与路由", keys: ["enable_tun", "tun_stack", "tun_device", "tun_auto_route", "tun_auto_detect_interface", "tun_dns_hijack", "tun_dns_hijack_value", "tun_endpoint_independent_nat", "tun_auto_redirect", "tun_strict_route", "redir_port", "tproxy_port", "interface_name"] },
    { id: "dns", label: "DNS", keys: ["enable_dns", "dns_listen", "dns_ipv6", "enhanced_mode", "fake_ip_range", "fake_ip_range6", "fake_ip_filter_mode", "dns_respect_rules", "direct_nameserver", "proxy_server_nameserver", "default_nameserver", "nameserver", "fallback", "nameserver_policy"] },
    { id: "sniffer", label: "嗅探", keys: ["enable_sniffer", "sniff_override_dest", "sniffer_parse_pure_ip", "sniffer_force_dns_mapping"] },
    { id: "profile", label: "配置与其他", keys: ["profile_store_selected", "profile_store_fake_ip", "ntp_enable", "ntp_server", "ntp_port", "ntp_interval", "ntp_write_to_system", "authentication"] }
  ];

  // 全局设置面板的渲染状态：schema 引用不变时只就地刷新控件值，不重建（保留展开状态、焦点与未提交输入）。
  // values 记录每个字段最近一次写入控件的值（稳定序列化），用于判断哪些控件需要刷新。
  var globalRender = { schema: null, built: false, values: {}, pendingRebuild: false };

  // 不作为普通字段展示：目标覆盖在分流规则中编辑；模式由生成模式开关写入；
  // optional_globals_v2 被后端强制为 true；openclash_preset 由推荐配置写入。
  // 双协议回落的开关、默认主用协议与 VPS 组都在“节点管理”的 VPS 回落组区设置。
  var GLOBAL_HIDDEN_KEYS = { lhie1_provider_targets: true, dustinwin_provider_targets: true, generation_profile: true, is_desktop: true, optional_globals_v2: true, openclash_preset: true, dual_protocol_fallback: true, dual_protocol_priority: true, dual_protocol_groups: true, client_hidden: true };
  function isProviderTargetKey(key) {
    return GLOBAL_HIDDEN_KEYS[key] === true;
  }

  function globalFieldFor(schema, key) {
    return Object.assign({ key: key, label: key, _idPrefix: "global" }, schema[key] || {});
  }

  function renderGlobalConfig(forceRebuild) {
    var container = $("globalSchemaPanel");
    if (!container) return;
    var schema = state.globalConfigSchema || {};
    var values = state.config.global_config || {};
    var canPatch = !forceRebuild && !globalRender.pendingRebuild && globalRender.built && globalRender.schema === schema;
    if (canPatch && patchGlobalConfigValues(container, schema, values)) {
      blockRendered("global");
      return;
    }
    // 必须重建，但用户正在面板内输入：先不重建，等焦点离开面板后再刷新。
    if (!forceRebuild && focusInside([container])) {
      globalRender.pendingRebuild = true;
      renderWhenFocusLeaves("global", [container]);
      return;
    }
    rebuildGlobalConfig(container, schema, values);
    blockRendered("global");
  }

  // 就地刷新：只改动值发生变化且当前未聚焦的控件；返回 false 表示需要整体重建（如下拉缺少新值的选项）。
  function patchGlobalConfigValues(container, schema, values) {
    var active = document.activeElement;
    var needRebuild = false;
    container.querySelectorAll("[data-field-key]").forEach(function (control) {
      if (needRebuild) return;
      var key = control.dataset.fieldKey;
      var stamp = stableStringify(values[key]);
      if (globalRender.values[key] === stamp) return;
      // 正在编辑的控件保留用户输入，记录保持旧值，下一次刷新再同步。
      if (control === active) return;
      var display = schemaDisplayValue(globalFieldFor(schema, key), values);
      if (control.type === "checkbox") {
        control.checked = display;
      } else if (control.tagName === "SELECT") {
        var hasOption = Array.prototype.some.call(control.options, function (option) { return option.value === display; });
        if (!hasOption && display !== "") {
          needRebuild = true;
          return;
        }
        control.value = display;
      } else if (control.value !== display) {
        control.value = display;
      }
      globalRender.values[key] = stamp;
    });
    if (needRebuild) return false;
    // 生成模式没有对应控件，上面的循环感知不到，所以每次都重算可见性。
    updateSchemaVisibility(container);
    return true;
  }

  function rebuildGlobalConfig(container, schema, values) {
    // 记录重建前的界面状态：分组展开、焦点与光标位置、页面滚动位置。
    var openState = {};
    container.querySelectorAll("details[data-group]").forEach(function (details) { openState[details.dataset.group] = details.open; });
    var active = document.activeElement;
    var focusId = active && container.contains(active) && active.id ? active.id : "";
    var selectionStart = null;
    var selectionEnd = null;
    if (focusId) {
      try {
        selectionStart = active.selectionStart;
        selectionEnd = active.selectionEnd;
      } catch (_) {}
    }
    var scrollX = window.scrollX;
    var scrollY = window.scrollY;
    globalRender = { schema: schema, built: false, values: {}, pendingRebuild: false };
    var keys = Object.keys(schema);
    if (!keys.length) {
      clearElement(container);
      var empty = document.createElement("div");
      empty.className = "phase2-empty";
      empty.textContent = "服务端尚未提供全局设置字段定义，暂无可编辑的设置。";
      container.appendChild(empty);
      return;
    }
    var groups = GLOBAL_GROUPS.map(function (group) { return { id: group.id, label: group.label, keys: group.keys.slice() }; });
    var assigned = {};
    groups.forEach(function (group) { group.keys.forEach(function (key) { assigned[key] = true; }); });
    var remaining = keys.filter(function (key) { return !assigned[key] && !isProviderTargetKey(key); });
    if (remaining.length) groups[groups.length - 1].keys = groups[groups.length - 1].keys.concat(remaining);
    var visibility = {
      root: container,
      keys: conditionKeysOf(keys.map(function (key) { return schema[key]; }))
    };
    var fragment = document.createDocumentFragment();
    groups.forEach(function (group, groupIndex) {
      var groupKeys = group.keys.filter(function (key) { return Object.prototype.hasOwnProperty.call(schema, key) && !isProviderTargetKey(key); });
      if (!groupKeys.length) return;
      var details = document.createElement("details");
      details.className = "schema-group";
      details.dataset.group = group.id;
      details.open = Object.prototype.hasOwnProperty.call(openState, group.id) ? openState[group.id] : (groupIndex === 0 || group.id === "dns");
      var summary = document.createElement("summary");
      summary.textContent = group.label;
      details.appendChild(summary);
      var grid = document.createElement("div");
      grid.className = "schema-grid schema-group-grid";
      groupKeys.forEach(function (key) {
        addSchemaControl(grid, globalFieldFor(schema, key), values, function (field, control) {
          state.config.global_config[field.key] = serializeTextValue(control, field);
          // 控件已显示该值，记录下来，保存回包后无需再刷新此控件。
          globalRender.values[field.key] = stableStringify(state.config.global_config[field.key]);
          markDirty();
        }, visibility);
        globalRender.values[key] = stableStringify(values[key]);
      });
      details.appendChild(grid);
      fragment.appendChild(details);
    });
    clearElement(container);
    container.appendChild(fragment);
    updateSchemaVisibility(container);
    globalRender.built = true;
    if (focusId) {
      var target = document.getElementById(focusId);
      if (target && container.contains(target)) {
        try { target.focus({ preventScroll: true }); } catch (_) { target.focus(); }
        try {
          if (selectionStart !== null && selectionStart !== undefined) target.setSelectionRange(selectionStart, selectionEnd);
        } catch (_) {}
      }
    }
    if (window.scrollX !== scrollX || window.scrollY !== scrollY) window.scrollTo(scrollX, scrollY);
  }

  function nodeToFields(node) {
    // 新增节点（空对象）时不回填任何字段值，让 schema default 决定初始状态，
    // 避免显式 false 覆盖后端声明的默认开关（如 anytls 跳过证书验证、端口跳跃）。
    if (!node || !Object.keys(node).length) return {};
    var value = node;
    var ws = isObject(value["ws-opts"]) ? value["ws-opts"] : {};
    var h2 = isObject(value["h2-opts"]) ? value["h2-opts"] : {};
    var grpc = isObject(value["grpc-opts"]) ? value["grpc-opts"] : {};
    var xhttp = isObject(value["xhttp-opts"]) ? value["xhttp-opts"] : {};
    var windowBytes = xhttp["max-receive-buffer-per-stream"];
    var windowPreset = windowBytes === undefined ? "default" :
      ([4, 8, 16, 32].includes(windowBytes / 1048576) ? String(windowBytes) : "custom");
    var quic = isObject(value["quic-params"]) ? value["quic-params"] : {};
    var fields = {
      node_name: value.name || "",
      node_server: value.server || "",
      node_port: value.port || 443,
      // mihomo 中 udp 缺失即关闭；按实际值回显，避免打开再保存就悄悄开启 UDP。
      node_udp: value.udp === true,
      node_password: value.password || "",
      // 所有协议共用的链式代理字段：节点已有 dialer-proxy 时必须回显为开启，否则编辑时看不到。
      use_dialer_proxy: Boolean(String(value["dialer-proxy"] || "").trim()),
      dialer_proxy_name: String(value["dialer-proxy"] || "")
    };
    var type = String(value.type || "").toLowerCase();
    if (type === "ss" || type === "vless" || type === "vmess") {
      var smux = isObject(value.smux) ? value.smux : {};
      var brutal = isObject(smux["brutal-opts"]) ? smux["brutal-opts"] : {};
      Object.assign(fields, {
        enable_smux: isObject(value.smux),
        // 已有 smux 但没写 enabled 时 mihomo 视为关闭；没有 smux 时保持开启默认，方便勾选启用。
        smux_enabled: isObject(value.smux) ? smux.enabled === true : true,
        smux_protocol: smux.protocol || "h2mux",
        smux_max_connections: smux["max-connections"] || 4,
        smux_brutal_enabled: Boolean(brutal.enabled),
        smux_brutal_up: Number(String(brutal.up || "").split(" ")[0]) || 100,
        smux_brutal_down: Number(String(brutal.down || "").split(" ")[0]) || 100
      });
    }
    if (type === "ss") Object.assign(fields, {
      ss_encryption: value.cipher || "aes-128-gcm",
      ss_udp_over_tcp: Boolean(value["udp-over-tcp"]),
      ss_tfo: Boolean(value.tfo),
      ss_ip_version: value["ip-version"] || "默认",
      ss_mux: Boolean(value.mux)
    });
    if (type === "ssr") Object.assign(fields, {
      ssr_encryption: value.cipher || "",
      ssr_protocol: value.protocol || "",
      ssr_protocol_param: value["protocol-param"] || "",
      ssr_obfs: value.obfs || "",
      ssr_obfs_param: value["obfs-param"] || ""
    });
    if (type === "vless") Object.assign(fields, {
      node_uuid: value.uuid || "",
      vless_tls: Boolean(value.tls),
      vless_flow: value.flow || "none",
      vless_servername: value.servername || "",
      vless_network: value.network || "tcp",
      vless_packet_encoding: value["packet-encoding"] || "",
      vless_tfo: Boolean(value.tfo),
      vless_fp: value["client-fingerprint"] || "chrome",
      vless_ip_version: value["ip-version"] || "默认",
      // 已有 ws-opts 但没写 path 时实际是 "/"，不能回显成新建默认的 "/vless"。
      vless_ws_path: ws.path || (isObject(value["ws-opts"]) ? "/" : "/vless"),
      vless_ws_host: ws.headers && ws.headers.Host || "",
      vless_h2_path: h2.path || "/",
      vless_h2_host: Array.isArray(h2.host) ? h2.host[0] : (h2.host || ""),
      vless_grpc_service_name: grpc["grpc-service-name"] || "",
      vless_xhttp_path: xhttp.path || "/",
      vless_xhttp_window: windowPreset,
      vless_xhttp_window_bytes: windowPreset === "custom" ? windowBytes : "",
      vless_xhttp_host: xhttp.host || "",
      vless_xhttp_mode: xhttp.mode || "stream-one",
      vless_encryption: value.encryption || "",
      vless_alpn: Array.isArray(value.alpn) ? value.alpn.join(",") : "",
      vless_public_key: value["reality-opts"] && value["reality-opts"]["public-key"] || "",
      vless_short_id: value["reality-opts"] && value["reality-opts"]["short-id"] || "",
      vless_skip_cert_verify: Boolean(value["skip-cert-verify"])
    });
    if (type === "vmess") Object.assign(fields, {
      node_uuid: value.uuid || "",
      node_alterid: value.alterId || 0,
      vmess_encryption: value.cipher || "auto",
      node_tls: Boolean(value.tls),
      node_skip_cert: Boolean(value["skip-cert-verify"]),
      node_tfo: Boolean(value.tfo),
      network_type: value.network || "tcp",
      ip_version: value["ip-version"] || "默认",
      ws_path: ws.path || "/",
      ws_host: ws.headers && ws.headers.Host || "",
      h2_path: h2.path || "/",
      h2_host: Array.isArray(h2.host) ? h2.host[0] : (h2.host || ""),
      grpc_service_name: value["grpc-service-name"] || grpc["grpc-service-name"] || ""
    });
    if (type === "trojan") Object.assign(fields, {
      trojan_udp_over_tcp: Boolean(value["udp-over-tcp"]),
      trojan_tfo: Boolean(value.tfo),
      trojan_network: value.network || "tcp",
      trojan_ip_version: value["ip-version"] || "默认",
      ws_path: ws.path || "/",
      ws_host: ws.headers && ws.headers.Host || "",
      grpc_service_name: grpc["grpc-service-name"] || ""
    });
    if (type === "anytls") Object.assign(fields, {
      anytls_password: value.password || "",
      anytls_sni: value.sni || "",
      anytls_fp: value["client-fingerprint"] || "chrome",
      anytls_skip_cert_verify: Boolean(value["skip-cert-verify"]),
      anytls_alpn: Array.isArray(value.alpn) ? value.alpn.join(",") : (value.alpn || "h2,http/1.1"),
      anytls_tfo: Boolean(value.tfo),
      anytls_ip_version: value["ip-version"] || "默认",
      anytls_idle_session_check_interval: value["idle-session-check-interval"] || 30,
      anytls_idle_session_timeout: value["idle-session-timeout"] || 180,
      // 0 是合法值，不能用 || 兜底。
      anytls_min_idle_session: value["min-idle-session"] === undefined || value["min-idle-session"] === null ? 2 : value["min-idle-session"],
      anytls_ech_enabled: Boolean(value["ech-opts"] && value["ech-opts"].enable),
      anytls_ech_config: value["ech-opts"] && value["ech-opts"].config || "",
      anytls_ech_query_server_name: value["ech-opts"] && value["ech-opts"]["query-server-name"] || ""
    });
    if (type === "trusttunnel") Object.assign(fields, {
      trusttunnel_username: value.username || "",
      trusttunnel_password: value.password || "",
      trusttunnel_sni: value.sni || "",
      trusttunnel_pin: value.fingerprint || "",
      trusttunnel_fp: value["client-fingerprint"] || "none",
      trusttunnel_skip_cert_verify: Boolean(value["skip-cert-verify"]),
      trusttunnel_name_cert_verify: value["name-cert-verify"] || "",
      trusttunnel_quic: Boolean(value.quic),
      trusttunnel_alpn: Array.isArray(value.alpn) ? value.alpn.join(",") : (value.alpn || "none"),
      trusttunnel_congestion: value["congestion-controller"] || "bbr",
      trusttunnel_bbr_profile: value["bbr-profile"] || "standard",
      trusttunnel_health_check: Boolean(value["health-check"]),
      trusttunnel_max_connections: value["max-connections"] === undefined || value["max-connections"] === null ? "" : value["max-connections"],
      trusttunnel_min_streams: value["min-streams"] === undefined || value["min-streams"] === null ? "" : value["min-streams"],
      trusttunnel_max_streams: value["max-streams"] === undefined || value["max-streams"] === null ? "" : value["max-streams"],
      trusttunnel_ip_version: value["ip-version"] || "默认"
    });
    if (type === "tuic") Object.assign(fields, {
      tuic_uuid: value.uuid || "",
      tuic_password: value.password || "",
      tuic_server_ip: value.ip || "",
      tuic_congestion: value["congestion-controller"] || "bbr",
      tuic_alpn: Array.isArray(value.alpn) ? value.alpn.join(",") : (value.alpn || "h3"),
      tuic_sni: value.sni || "",
      tuic_udp_relay_mode: value["udp-relay-mode"] || "native",
      tuic_heartbeat_interval: value["heartbeat-interval"] || 10000,
      tuic_close_sni: Boolean(value["disable-sni"]),
      // 已有节点按实际值回显：键缺失在 mihomo 中即为关闭，不能套用新建节点的默认开启，
      // 否则只是打开再保存就会悄悄写入 skip-cert-verify: true 等。
      tuic_reduce_rtt: Boolean(value["reduce-rtt"]),
      tuic_skip_cert_verify: Boolean(value["skip-cert-verify"]),
      tuic_fast_open: Boolean(value["fast-open"]),
      tuic_ip_version: value["ip-version"] || "默认"
    });
    if (type === "hysteria2") Object.assign(fields, {
      node_password: value.password || "",
      hy2_sni: value.sni || "",
      hy2_obfs_type: value.obfs || "none",
      hy2_obfs_password: value["obfs-password"] || "",
      // 节点没写带宽时留空，保存时不能凭空写入默认值，否则客户端会被限速
      hy2_up_mbps: Number(String(value.up || "").split(" ")[0]) || "",
      hy2_down_mbps: Number(String(value.down || "").split(" ")[0]) || "",
      hy2_skip_cert: Boolean(value["skip-cert-verify"]),
      hy2_alpn: Array.isArray(value.alpn) ? value.alpn.join(",") : (value.alpn || "h3"),
      enable_port_hopping: Boolean(value.ports),
      port_hopping_range: value.ports || "",
      hy2_hop_interval: value["hop-interval"] || "30",
      hy2_fingerprint: value["client-fingerprint"] || "chrome",
      hy2_ip_version: value["ip-version"] || "默认",
      enable_quic_params: Boolean(value["quic-params"]),
      initial_stream_receive_window: quic["initial-stream-receive-window"] || 8388608,
      max_stream_receive_window: quic["max-stream-receive-window"] || 8388608,
      initial_connection_receive_window: quic["initial-connection-receive-window"] || 20971520,
      max_connection_receive_window: quic["max-connection-receive-window"] || 20971520
    });
    return fields;
  }

  function stripImportMetadata(node) {
    var clean = clone(node) || {};
    delete clean._source_id;
    delete clean._source_name;
    delete clean._origin_name;
    return clean;
  }

  function yamlScalar(value) {
    if (typeof value === "number" || typeof value === "boolean" || value === null) return String(value);
    var text = String(value);
    // 首字符为 YAML 特殊符号、含冒号+空格、井号注释、换行或首尾空白时用双引号包裹。
    if (text === "" || /[:#{}\[\],&*!|>'"%@`\n]/.test(text) || /^[-?:]/.test(text) || text.trim() !== text) {
      return JSON.stringify(text);
    }
    return text;
  }

  function yamlDumpValue(value, indent) {
    if (Array.isArray(value)) {
      if (!value.length) return "[]";
      return value.map(function (item) {
        return "\n" + " ".repeat(indent) + "- " + yamlDumpValue(item, indent + 2);
      }).join("");
    }
    if (isObject(value)) {
      var keys = Object.keys(value);
      if (!keys.length) return "{}";
      return keys.map(function (key) {
        return "\n" + " ".repeat(indent) + key + ": " + yamlDumpValue(value[key], indent + 2);
      }).join("");
    }
    return yamlScalar(value);
  }

  function rawYaml(value) {
    return yamlDumpValue(stripImportMetadata(value || {}), 0).replace(/^\n/, "");
  }

  function wrapRawNodeYaml(rawValue) {
    var trimmed = String(rawValue || "").trim();
    if (trimmed.charAt(0) === "{" && trimmed.charAt(trimmed.length - 1) === "}") {
      try {
        var parsedJson = JSON.parse(trimmed);
        if (isObject(parsedJson)) return "proxies:\n  - " + JSON.stringify(parsedJson);
      } catch (_) {}
    }
    var rawLines = trimmed.split("\n");
    return "proxies:\n  - " + rawLines[0] + (rawLines.length > 1 ? "\n" + rawLines.slice(1).map(function (line) { return "    " + line; }).join("\n") : "");
  }

  // 键序无关的稳定序列化，用于在 state.config 被整体替换后按内容比对节点。
  function stableStringify(value) {
    if (Array.isArray(value)) return "[" + value.map(stableStringify).join(",") + "]";
    if (isObject(value)) {
      return "{" + Object.keys(value).sort().map(function (key) {
        return JSON.stringify(key) + ":" + stableStringify(value[key]);
      }).join(",") + "}";
    }
    return JSON.stringify(value === undefined ? null : value);
  }

  // 节点表单打开期间，自动保存回包会整体替换 state.config（对象引用失效），排序也会改变索引。
  // 按“打开时的对象引用 → 最近快照内容比对 → 唯一同名同协议”的顺序重新定位原节点；
  // 定位失败返回 -1，由调用方提示冲突，绝不按旧索引改写其它节点。
  function locateFormNode(form) {
    var target = form || state.nodeForm;
    if (!target || !target.open || target.index === null) return -1;
    var proxies = Array.isArray(state.config.proxies) ? state.config.proxies : [];
    if (target.ref) {
      var byRef = proxies.indexOf(target.ref);
      if (byRef >= 0) return byRef;
    }
    var snapshot = target.snapshot || {};
    var snapshotKey = stableStringify(snapshot);
    var matches = [];
    proxies.forEach(function (node, itemIndex) {
      if (stableStringify(node) === snapshotKey) matches.push(itemIndex);
    });
    if (matches.length === 1) return matches[0];
    var name = String(snapshot.name || "").trim();
    var type = String(snapshot.type || "");
    if (!name) return -1;
    matches = [];
    proxies.forEach(function (node, itemIndex) {
      if (String(node && node.name || "").trim() === name && String(node && node.type || "") === type) matches.push(itemIndex);
    });
    return matches.length === 1 ? matches[0] : -1;
  }

  // 重新定位表单对应的节点并刷新引用/快照/索引；返回当前索引，定位失败返回 -1。
  function syncNodeFormTarget() {
    var form = state.nodeForm;
    if (!form.open || form.index === null) return -1;
    var current = locateFormNode(form);
    if (current >= 0) {
      form.ref = state.config.proxies[current];
      form.snapshot = clone(form.ref);
      form.lost = false;
    } else {
      form.lost = true;
    }
    form.index = current;
    var note = $("nodeFormConflict");
    if (note) {
      note.hidden = !form.lost;
      note.textContent = form.lost ? "正在编辑的节点已被删除或替换，无法定位原节点。保存不会写入草稿，请取消后重新编辑。" : "";
    }
    return current;
  }

  // 表单当前编辑的节点索引（新增或未打开时为 -1）。
  function editingNodeIndex() {
    if (!state.nodeForm.open || state.nodeForm.index === null) return -1;
    return state.nodeForm.index;
  }

  function renderNodeFormMode() {
    var rawMode = $("nodeRawMode");
    if (rawMode) rawMode.hidden = !state.nodeForm.raw;
    var schemaMode = $("nodeSchemaMode");
    if (schemaMode) schemaMode.hidden = state.nodeForm.raw;
    var toggle = $("toggleRawNodeBtn");
    if (toggle) toggle.textContent = state.nodeForm.raw ? "使用字段表单" : "编辑原始 YAML";
  }

  // rebuild 为 true 时按原节点重建字段；否则（如 renderAll 被保存回包触发）只同步定位与显示，
  // 不重建表单，避免用户正在输入的内容被覆盖。
  function renderNodeForm(rebuild) {
    if (!state.nodeForm.open) return;
    var adding = state.nodeForm.index === null;
    var current = adding ? -1 : syncNodeFormTarget();
    if (!rebuild && state.nodeForm.built) {
      renderNodeFormMode();
      return;
    }
    var original = adding ? {} : (current >= 0 ? state.config.proxies[current] : (state.nodeForm.snapshot || {}));
    var type = state.nodeForm.protocol;
    setText("nodeFormTitle", adding ? "手动添加节点" : "编辑节点 · " + type);
    var select = $("nodeProtocolSelect");
    select.disabled = !adding;
    var protocols = Object.keys(state.nodeFormSchema || {});
    if (!protocols.includes(type)) protocols.push(type);
    clearElement(select);
    protocols.forEach(function (key) {
      var label = { ss: "Shadowsocks (SS)", ssr: "ShadowsocksR (SSR)", vless: "VLESS", vmess: "VMess",
        trojan: "Trojan", anytls: "AnyTLS", trusttunnel: "TrustTunnel", tuic: "TUIC", hysteria2: "Hysteria2" }[key];
      select.add(new Option(label || key, key));
    });
    select.value = type;
    var cached = state.nodeForm.inputs.get(type);
    var schemaRoot = $("nodeSchemaFields");
    if (schemaRoot) {
      var basic = $("nodeBasicFields");
      var settings = $("nodeProtocolFields");
      clearElement(basic);
      clearElement(settings);
      var fields = (state.nodeFormSchema && state.nodeFormSchema[type]) || [];
      var values = cached ? cached.values : nodeToFields(original);
      if (!fields.length) {
        var empty = document.createElement("div");
        empty.className = "phase2-empty";
        empty.textContent = "服务端尚未提供该协议的字段表单，请改用原始 YAML 编辑。";
        settings.appendChild(empty);
      } else {
        var visibility = { root: schemaRoot, keys: conditionKeysOf(fields) };
        var basicKeys = ["node_name", "node_server", "node_port"];
        var protocolFields = [];
        var switches = [];
        var extra = [];
        fields.forEach(function (field) {
          if (basicKeys.includes(field.key)) {
            addSchemaControl(basic, field, values, function () {}, visibility);
          } else if (field.key === "ss_mux" || field.key === "enable_smux" || field.key === "use_dialer_proxy" || extra.length) {
            extra.push(field);
          } else if (field.key === "node_udp" || field.key.endsWith("_tfo") || field.key.endsWith("_udp_over_tcp")) {
            switches.push(field);
          } else {
            protocolFields.push(field);
          }
        });
        function section(title, list) {
          if (!list.length) return;
          appendText(settings, title, "node-field-title");
          list.forEach(function (field) {
            addSchemaControl(settings, field, values, function () {}, visibility);
          });
        }
        if (type === "ss" && switches.length) protocolFields.push(switches.shift());
        section("协议参数", protocolFields);
        section("高级设置", switches.concat(extra));
        updateSchemaVisibility(schemaRoot);
        attachDialerSuggestions(schemaRoot);
        attachQuicAdvisor(schemaRoot);
      }
    }
    var raw = $("nodeRawEditor");
    if (raw) raw.value = cached ? cached.raw : (adding ? "type: " + type + "\n" : rawYaml(original));
    $("nodeFormBody").scrollTop = 0;
    $("nodeFormNotice").textContent = "";
    state.nodeForm.built = true;
    renderNodeFormMode();
  }

  // Hysteria2 QUIC 窗口推荐（BDP 模型，对齐 V1）：带宽 × RTT 推算四项窗口值。
  function attachQuicAdvisor(schemaRoot) {
    if (state.nodeForm.protocol !== "hysteria2") return;
    var quicToggle = schemaRoot.querySelector('[data-field-key="enable_quic_params"]');
    if (!quicToggle) return;
    var wrapper = quicToggle.closest(".schema-field");
    if (!wrapper || schemaRoot.querySelector("#quicBdpTool")) return;
    var tool = document.createElement("div");
    tool.id = "quicBdpTool";
    tool.className = "bdp-tool";
    var title = document.createElement("div");
    title.className = "bdp-title";
    title.textContent = "按 BDP 推荐窗口（可选）";
    // 这两个输入只参与计算，不带 data-field-key，不会写入节点配置。
    function bdpInput(id, labelText, placeholder, value) {
      var item = document.createElement("div");
      item.className = "bdp-input";
      var itemLabel = document.createElement("label");
      itemLabel.htmlFor = id;
      itemLabel.textContent = labelText;
      var input = document.createElement("input");
      input.id = id; input.type = "number"; input.min = "1"; input.inputMode = "numeric";
      input.placeholder = placeholder; input.value = value;
      item.appendChild(itemLabel); item.appendChild(input);
      return { item: item, input: input };
    }
    var bwField = bdpInput("quicBdpBandwidth", "带宽（Mbps）", "如 1000", "1000");
    var rttField = bdpInput("quicBdpRtt", "延迟 RTT（ms）", "如 50", "50");
    var bw = bwField.input;
    var rtt = rttField.input;
    var calc = makeButton("计算并填入", "btn btn-ghost bdp-calc", function () {
      var bandwidth = Number(bw.value) || 0;
      var latency = Number(rtt.value) || 0;
      if (bandwidth < 1 || latency < 1) { showToast("请填写有效的带宽与 RTT", "error"); return; }
      var bdp = Math.round(bandwidth * latency * 125);
      var stream = Math.max(2097152, bdp);
      var values = {
        initial_stream_receive_window: stream,
        max_stream_receive_window: Math.round(stream * 1.5),
        initial_connection_receive_window: Math.round(stream * 2.5),
        max_connection_receive_window: Math.round(stream * 4),
      };
      Object.keys(values).forEach(function (key) {
        var control = schemaRoot.querySelector('[data-field-key="' + key + '"]');
        if (control) control.value = String(values[key]);
      });
      if (!quicToggle.checked) quicToggle.click();
      showToast("已按 " + bandwidth + "Mbps / " + latency + "ms 推荐窗口（BDP " + (bdp / 1048576).toFixed(2) + " MB）", "info");
    });
    var row = document.createElement("div");
    row.className = "bdp-row";
    row.appendChild(bwField.item); row.appendChild(rttField.item); row.appendChild(calc);
    var note = document.createElement("div");
    note.className = "schema-note bdp-note";
    [
      "BDP = 带宽 × 延迟，用来估算 QUIC 接收窗口。上面两个值只参与计算，不会写入配置；点「计算并填入」会勾选 QUIC 参数并填好四项窗口。",
      "带宽填你到节点实际能跑到的速度（本地宽带与 VPS 带宽取较小值），延迟填到节点的 ping 值。",
      "优点：跨洋等高延迟、高带宽线路上，窗口足够大，单连接更容易跑满带宽。",
      "缺点：窗口越大，每条连接占用的内存越多，路由器等小内存设备要谨慎；带宽或延迟估错，窗口会偏大或偏小。线路一般时不勾选、保持默认即可。"
    ].forEach(function (line) {
      var item = document.createElement("p");
      item.textContent = line;
      note.appendChild(item);
    });
    tool.appendChild(title); tool.appendChild(row); tool.appendChild(note);
    wrapper.appendChild(tool);
  }

  function attachDialerSuggestions(schemaRoot) {
    var input = schemaRoot.querySelector('[data-field-key="dialer_proxy_name"]');
    if (!input || input.tagName !== "INPUT") return;
    var datalist = document.getElementById("dialerNodeList");
    if (!datalist) {
      datalist = document.createElement("datalist");
      datalist.id = "dialerNodeList";
      document.body.appendChild(datalist);
    }
    clearElement(datalist);
    (state.config.proxies || []).forEach(function (node) {
      var name = String(node && node.name || "").trim();
      if (!name) return;
      var option = document.createElement("option");
      option.value = name;
      datalist.appendChild(option);
    });
    input.setAttribute("list", "dialerNodeList");
  }

  // 缓存仅在本次添加弹窗内有效，协议之间不共享密码或其他字段。
  function switchNodeProtocol(type) {
    var form = state.nodeForm;
    if (!form.open || form.index !== null || form.saving || type === form.protocol) return;
    var values = {};
    $("nodeSchemaFields").querySelectorAll("[data-field-key]").forEach(function (control) {
      values[control.dataset.fieldKey] = control.type === "checkbox" ? control.checked : control.value;
    });
    form.inputs.set(form.protocol, { values: values, raw: $("nodeRawEditor").value });
    form.protocol = type;
    renderNodeForm(true);
  }

  function clearNodeDialog() {
    var panel = $("nodeFormPanel");
    if (panel.open) panel.close();
    clearElement($("nodeBasicFields"));
    clearElement($("nodeProtocolFields"));
    $("nodeRawEditor").value = "";
    $("nodeFormNotice").textContent = "";
    if (state.nodeForm.inputs) state.nodeForm.inputs.clear();
    var list = $("dialerNodeList");
    if (list) list.remove();
  }

  function openNodeForm(index) {
    var original = index === null ? {} : (state.config.proxies[index] || {});
    state.nodeForm = {
      open: true,
      index: index,
      protocol: original.type || Object.keys(state.nodeFormSchema || {})[0] || "",
      inputs: new Map(),
      raw: false,
      // 稳定定位依据：打开时的对象引用与内容快照（节点本身没有稳定 id）。
      ref: index === null ? null : state.config.proxies[index] || null,
      snapshot: index === null ? null : clone(original),
      lost: false,
      built: false,
      saving: false
    };
    renderNodeForm(true);
    // 刷新卡片，锁定正在编辑节点的排序/删除按钮。
    renderNodes();
    var panel = $("nodeFormPanel");
    $("saveNodeBtn").disabled = false;
    $("toggleRawNodeBtn").disabled = false;
    panel.showModal();
    if (index !== null) {
      var first = $("nodeBasicFields").querySelector("input");
      if (first) first.focus({ preventScroll: true });
    }
  }

  function closeNodeForm() {
    clearNodeDialog();
    state.nodeForm = { open: false, index: null, protocol: "", raw: false };
    var note = $("nodeFormConflict");
    if (note) { note.hidden = true; note.textContent = ""; }
    renderNodes();
  }

  function deepMergeNodeFields(base, updates) {
    var result = isObject(base) ? clone(base) : {};
    Object.keys(updates || {}).forEach(function (key) {
      var incoming = updates[key];
      if (isObject(incoming) && isObject(result[key])) {
        result[key] = deepMergeNodeFields(result[key], incoming);
      } else {
        result[key] = clone(incoming);
      }
    });
    return result;
  }

  // 表单负责、但只在开启/非空时才由 /api/node/build 写出的可选键：
  // 表单提交了对应控件而构建结果里没有该键，表示用户清空或关闭了它，合并时必须删除原值。
  var FORM_OPTIONAL_KEYS = {
    "dialer-proxy": ["use_dialer_proxy"],
    "ip-version": ["ss_ip_version", "vless_ip_version", "ip_version", "trojan_ip_version", "anytls_ip_version", "trusttunnel_ip_version", "tuic_ip_version", "hy2_ip_version"],
    "sni": ["hy2_sni", "anytls_sni", "trusttunnel_sni", "tuic_sni"],
    "obfs": ["hy2_obfs_type"],
    "obfs-password": ["hy2_obfs_type"],
    "ports": ["enable_port_hopping"],
    "client-fingerprint": ["hy2_fingerprint", "trusttunnel_fp"],
    "fingerprint": ["trusttunnel_pin"],
    "quic": ["trusttunnel_quic"],
    "name-cert-verify": ["trusttunnel_name_cert_verify"],
    "congestion-controller": ["trusttunnel_quic"],
    "bbr-profile": ["trusttunnel_quic"],
    "max-connections": ["trusttunnel_max_connections"],
    "min-streams": ["trusttunnel_min_streams"],
    "max-streams": ["trusttunnel_max_streams"],
    "ip": ["tuic_server_ip"],
    "servername": ["vless_servername"],
    "flow": ["vless_flow"],
    "packet-encoding": ["vless_packet_encoding"],
    "protocol-param": ["ssr_protocol_param"],
    "obfs-param": ["ssr_obfs_param"],
    "alpn": ["anytls_alpn", "trusttunnel_alpn", "vless_alpn"]
  };
  // 传输容器内的可选子键（路径）：容器仍在但子键缺失，表示用户清空了对应输入框。
  // ws 只删 headers.Host，保留订阅里可能带的其他请求头。
  var FORM_OPTIONAL_NESTED = [
    [["ws-opts", "headers", "Host"], ["ws_host", "vless_ws_host"]],
    [["h2-opts", "host"], ["h2_host", "vless_h2_host"]],
    [["xhttp-opts", "max-receive-buffer-per-stream"], ["vless_xhttp_window"]],
    [["xhttp-opts", "host"], ["vless_xhttp_host"]]
  ];
  var IMPORT_METADATA_KEYS = ["_source_id", "_source_name", "_origin_name"];

  function formHasAny(formFields, keys) {
    return keys.some(function (key) { return Object.prototype.hasOwnProperty.call(formFields, key); });
  }

  function mergeEditedNode(original, parsed, formFields) {
    var source = original || {};
    var next = parsed || {};
    if (!formFields) {
      // 原始 YAML 展示的是完整节点（仅去掉导入来源元数据），保存时以 YAML 内容为准，
      // 用户删掉的行才能真正删除；导入来源元数据从原节点保留。
      var replaced = clone(next) || {};
      IMPORT_METADATA_KEYS.forEach(function (key) {
        if (Object.prototype.hasOwnProperty.call(source, key) && !Object.prototype.hasOwnProperty.call(replaced, key)) {
          replaced[key] = clone(source[key]);
        }
      });
      return replaced;
    }
    var merged = deepMergeNodeFields(source, next);
    Object.keys(FORM_OPTIONAL_KEYS).forEach(function (key) {
      if (formHasAny(formFields, FORM_OPTIONAL_KEYS[key]) && !Object.prototype.hasOwnProperty.call(next, key)) delete merged[key];
    });
    FORM_OPTIONAL_NESTED.forEach(function (item) {
      var path = item[0];
      if (!formHasAny(formFields, item[1]) || !isObject(next[path[0]])) return;
      var built = next, target = merged;
      for (var depth = 0; depth < path.length - 1; depth += 1) {
        built = isObject(built) ? built[path[depth]] : undefined;
        target = isObject(target) ? target[path[depth]] : undefined;
      }
      var leaf = path[path.length - 1];
      if (!isObject(target) || (isObject(built) && Object.prototype.hasOwnProperty.call(built, leaf))) return;
      delete target[leaf];
      // headers 只剩空对象时一并去掉。
      if (path.length > 2 && !Object.keys(target).length) delete merged[path[0]][path[1]];
    });
    var changedType = String(source.type || "") !== String(next.type || "");
    var changedNetwork = String(source.network || "") !== String(next.network || "");
    if (changedType || changedNetwork) {
      // These are known transport containers.  When the user explicitly
      // switches transport, remove stale containers absent from the new
      // builder output; unknown top-level keys remain intact.
      ["ws-opts", "h2-opts", "grpc-opts", "grpc-service-name", "xhttp-opts"].forEach(function (key) {
        if (!Object.prototype.hasOwnProperty.call(next, key)) delete merged[key];
      });
    }
    if (formFields && String(next.type || "") === "hysteria2" && !formFields.enable_quic_params) {
      delete merged["quic-params"];
    }
    if (formFields && Object.prototype.hasOwnProperty.call(formFields, "enable_smux")) {
      // 表单取消勾选表示关闭，合并时不能保留原值
      if (!formFields.enable_smux) delete merged.smux;
      else if (!formFields.smux_brutal_enabled && isObject(merged.smux)) delete merged.smux["brutal-opts"];
    }
    if (formFields && String(next.type || "") === "hysteria2") {
      if (!Object.prototype.hasOwnProperty.call(next, "up")) delete merged.up;
      if (!Object.prototype.hasOwnProperty.call(next, "down")) delete merged.down;
    }
    if (formFields && String(next.type || "") === "anytls" && !formFields.anytls_ech_enabled) {
      delete merged["ech-opts"];
    }
    if (formFields && String(next.type || "") === "vless") {
      // 表单清空这两项表示关闭，合并时不能保留原值。
      if (!Object.prototype.hasOwnProperty.call(next, "encryption")) delete merged.encryption;
      if (!Object.prototype.hasOwnProperty.call(next, "alpn")) delete merged.alpn;
      // `flow: none` is not an instruction to discard Reality credentials.
      // Some valid subscriptions carry reality-opts without a flow value, and
      // the field form must round-trip them.  Only an explicit clear of both
      // visible Reality values is treated as the user's request to remove the
      // nested object.
      var realityWasPresent = isObject(source["reality-opts"]);
      var realityExplicitlyCleared = Object.prototype.hasOwnProperty.call(formFields, "vless_public_key") &&
        Object.prototype.hasOwnProperty.call(formFields, "vless_short_id") &&
        String(formFields.vless_public_key || "").trim() === "" &&
        String(formFields.vless_short_id || "").trim() === "";
      if (realityWasPresent && realityExplicitlyCleared) delete merged["reality-opts"];
    }
    return merged;
  }

  async function saveNodeForm() {
    var form = state.nodeForm;
    if (!form.open || form.saving) return;
    var adding = form.index === null;
    var startIndex = adding ? -1 : syncNodeFormTarget();
    if (!adding && startIndex < 0) {
      showToast("无法定位正在编辑的节点（可能已被删除或替换），未写入草稿；请取消后重新编辑", "error");
      return;
    }
    var original = adding ? {} : state.config.proxies[startIndex];
    var type = form.protocol || original.type;
    var others = state.config.proxies.filter(function (_, itemIndex) { return itemIndex !== startIndex; });
    var parsed;
    var formFields = null;
    var saveButton = $("saveNodeBtn");
    var epoch = state.authEpoch;
    form.saving = true;
    if (saveButton) saveButton.disabled = true;
    $("nodeFormNotice").classList.remove("is-error");
    $("nodeProtocolSelect").disabled = true;
    $("toggleRawNodeBtn").disabled = true;
    $("nodeFormNotice").textContent = "正在保存…";
    try {
      if (form.raw) {
        var rawValue = ($("nodeRawEditor") && $("nodeRawEditor").value || "").trim();
        if (!rawValue) throw new ApiError("原始 YAML 不能为空", 400);
        var wrapped = wrapRawNodeYaml(rawValue);
        var imported = await apiRequest("/api/import", {
          method: "POST",
          body: {
            mode: "yaml",
            content: wrapped,
            name: "raw-edit",
            existing_proxies: others
          }
        });
        if (isStale(epoch)) return;
        if (!Array.isArray(imported.proxies) || !imported.proxies.length) throw new ApiError("原始 YAML 未解析出节点", 400);
        parsed = stripImportMetadata(imported.proxies[0]);
        type = parsed.type || type;
        // raw YAML 经 /api/import 权威解析后直接使用，不再走 node/build 严格表单校验：
        // 订阅导入的合法节点（如 reality 无 short-id、旧 flow 值）不满足表单必填约束，
        // 二次构建会把可编辑保存误判为失败。
      } else {
        var root = $("nodeSchemaFields");
        var fields = {};
        formFields = fields;
        if (root) {
          root.querySelectorAll("[data-field-key]").forEach(function (control) {
            var field = (state.nodeFormSchema[type] || []).find(function (item) { return item.key === control.dataset.fieldKey; }) || {};
            fields[control.dataset.fieldKey] = serializeTextValue(control, field);
          });
        }
        var built = await apiRequest("/api/node/build", {
          method: "POST",
          body: { type: type, fields: fields, existing_proxies: others }
        });
        if (isStale(epoch)) return;
        parsed = built.node;
      }
      // await 期间用户可能已取消或改开了别的节点表单：不再写入，避免改错节点。
      if (state.nodeForm !== form || !form.open) return;
      // await 期间 state.config 可能被保存回包整体替换、或列表被重排：重新定位原节点，
      // 无法定位时提示冲突，绝不追加重复节点或按旧索引覆盖其它节点。
      var currentIndex = adding ? -1 : syncNodeFormTarget();
      if (!adding && currentIndex < 0) {
        throw new ApiError("原节点已被删除或替换，无法定位，本次修改未写入草稿；请取消后重新编辑", 409);
      }
      var base = adding ? {} : state.config.proxies[currentIndex];
      var merged = mergeEditedNode(base, parsed, formFields);
      var name = String(merged.name || "").trim();
      if (!name) throw new ApiError("节点名称不能为空", 400);
      var latestOthers = state.config.proxies.filter(function (_, itemIndex) { return itemIndex !== currentIndex; });
      var duplicate = latestOthers.some(function (node) { return String(node.name || "").trim() === name; });
      if (duplicate) throw new ApiError("节点名称已存在，请使用不同名称", 409);
      if (adding) {
        // 手动添加的节点与导入节点一样携带来源元数据，供来源列展示与统计。
        if (!merged._source_id) {
          merged._source_id = "manual-" + Date.now();
          merged._source_name = "手动添加";
          merged._origin_name = name;
        }
        state.config.proxies.push(merged);
        clearNodeSearch();
      } else {
        state.config.proxies[currentIndex] = merged;
      }
      // 改名时同步其它节点的链式代理上游，否则 mihomo 会因找不到上游而拒绝整份配置。
      var oldName = adding ? "" : String(base.name || "").trim();
      var relinked = 0;
      if (oldName && oldName !== name) {
        updateHiddenKey("node:" + oldName, "node:" + name);
        state.config.proxies.forEach(function (node) {
          if (node && node !== merged && String(node["dialer-proxy"] || "").trim() === oldName) {
            node["dialer-proxy"] = name;
            relinked += 1;
          }
        });
        // 已确认的 VPS 组按名称引用成员，改名时同步，避免节点悄悄掉出回落组。
        var vpsGroups = state.config.global_config && state.config.global_config.dual_protocol_groups;
        if (Array.isArray(vpsGroups)) {
          vpsGroups.forEach(function (group) {
            if (group && Array.isArray(group.members)) {
              group.members = group.members.map(function (member) { return member === oldName ? name : member; });
            }
          });
        }
      }
      if (!markDirty()) return;
      closeNodeForm();
      renderStats();
      showToast(adding ? "节点已加入草稿" : (relinked ? "节点草稿已更新，" + relinked + " 个节点的链式代理已同步改为新名称" : "节点草稿已更新"), "info");
    } catch (error) {
      if (isStale(epoch) || state.nodeForm !== form || !form.open) return;
      displayApiError(error, "节点保存失败");
    } finally {
      form.saving = false;
      if (state.nodeForm === form) {
        if (saveButton) saveButton.disabled = false;
        $("nodeProtocolSelect").disabled = !adding;
        $("toggleRawNodeBtn").disabled = false;
      }
    }
  }

  // 节点卡片复用：按节点对象引用缓存卡片 DOM；排序/删除只移动或移除对应卡片，筛选只切换隐藏，
  // 只有新出现的节点才新建卡片并播放入场动画。
  var nodeCards = new WeakMap();
  // 卡片 → { key: 内容签名, buttons: 操作按钮 }
  var nodeCardParts = new WeakMap();
  // 最近一次渲染的节点与卡片顺序：节点对象被替换（编辑保存、服务端规范化）时按位置沿用原卡片。
  var nodeGridView = { nodes: [], cards: [] };
  var nodeGridStatus = null;
  // 节点筛选输入的去抖定时器（退出/换号时需清除，避免把上一用户的筛选词写回）。
  var nodeSearchTimer = null;
  function clearNodeSearch() {
    if (nodeSearchTimer !== null) window.clearTimeout(nodeSearchTimer);
    nodeSearchTimer = null;
    state.nodeQuery = "";
    $("nodeSearch").value = "";
  }

  function nodeCardInfo(proxy, index, single) {
    var node = proxy || {};
    var name = String(node.name || ("节点 " + (index + 1)));
    var type = String(node.type || "");
    var server = String(node.server || node.ip || "");
    var port = node.port === undefined || node.port === null ? "" : String(node.port);
    var source = String(node._source_name || "");
    return {
      name: name,
      type: type,
      server: server,
      port: port,
      source: source,
      single: Boolean(single),
      quic: node.quic === true,
      key: [name, type, server, port, source, node.quic === true, single ? "single" : ""].join("\u0001"),
      haystack: (name + " " + type + " " + server + " " + port + " " + source).toLowerCase()
    };
  }

  function fillNodeCard(card, info) {
    var fragment = document.createDocumentFragment();
    var top = document.createElement("div");
    top.className = "node-top";
    top.appendChild(healthDot(info.name));
    // 卡片不再显示地址和来源，悬停名称时可以看到地址。
    appendText(top, info.name, "node-name").title = info.name + (info.server ? "\n" + info.server + (info.port ? ":" + info.port : "") : "");
    if (info.single) appendText(top, "单节点", "vps-status single");
    appendText(top, info.type || "未指定协议", "badge b-" + info.type.replace(/[^a-z0-9_-]/gi, ""));
    appendText(top, transportOf(info.type, info.quic), "node-transport");
    fragment.appendChild(top);
    var actions = document.createElement("div");
    actions.className = "node-actions";
    var buttons = [
      ["up", "上移", "chip-btn"],
      ["down", "下移", "chip-btn"],
      ["edit", "编辑", "chip-btn"],
      ["delete", "删除", "chip-btn danger"]
    ].map(function (item) {
      var button = makeButton(item[1], item[2], null);
      button.dataset.nodeAction = item[0];
      actions.appendChild(button);
      return button;
    });
    fragment.appendChild(actions);
    clearElement(card);
    card.appendChild(fragment);
    card.dataset.nodeName = info.name;
    nodeCardParts.set(card, { key: info.key, buttons: buttons, index: null, editing: null });
  }

  // 每次渲染都要同步的动态状态：真实索引、编辑锁定、筛选隐藏。只在值变化时写 DOM。
  function syncNodeCardState(card, index, editing, filteredOut) {
    var parts = nodeCardParts.get(card);
    var indexText = String(index);
    if (card.dataset.index !== indexText) card.dataset.index = indexText;
    if (filteredOut) {
      if (card.dataset.hidden !== "true") {
        card.dataset.hidden = "true";
        card.hidden = true;
      }
    } else if (card.dataset.hidden) {
      delete card.dataset.hidden;
      card.hidden = false;
    }
    if (parts.index === indexText && parts.editing === editing) return;
    card.classList.toggle("editing", editing);
    card.draggable = !editing;
    parts.buttons.forEach(function (button) {
      button.dataset.index = indexText;
      var locked = editing && button.dataset.nodeAction !== "edit";
      button.disabled = locked;
      if (locked) button.title = "该节点正在编辑，保存或取消后才能排序或删除";
      else button.removeAttribute("title");
    });
    parts.index = indexText;
    parts.editing = editing;
  }

  function renderNodes() {
    var grid = $("nodeGrid");
    if (!grid) return;
    var proxies = Array.isArray(state.config.proxies) ? state.config.proxies : [];
    var query = String(state.nodeQuery || "").trim().toLowerCase();
    var visible = 0;
    var matches = query ? new Set() : null;
    // 表单编辑中的节点禁止排序、拖拽与删除；先按稳定依据重新定位它的当前索引。
    if (state.nodeForm.open && state.nodeForm.index !== null) syncNodeFormTarget();
    var editingIndex = editingNodeIndex();
    // 开启双协议回落后，已加入 VPS 组的节点只在上面的卡片里出现，这里只列单节点。
    var dualView = dualProtocolView();
    var singles = 0;
    var present = new Set(proxies);
    var previous = nodeGridView;
    var used = new Set();
    var cards = [];
    var entering = 0;
    proxies.forEach(function (proxy, index) {
      var grouped = Boolean(proxy && dualView.assigned[String(proxy.name)]);
      if (!grouped) singles += 1;
      var info = nodeCardInfo(proxy, index, dualView.enabled && !grouped);
      var hit = !query || info.haystack.includes(query);
      if (query && hit) matches.add(info.name);
      var matched = !grouped && hit;
      if (matched) visible += 1;
      var cacheable = proxy !== null && typeof proxy === "object";
      var card = cacheable ? nodeCards.get(proxy) : null;
      if (card && used.has(card)) card = null;
      if (!card) {
        // 同一位置上的旧节点已不在列表中：视为被替换，沿用其卡片并更新内容，不重播入场动画。
        var oldCard = previous.cards[index];
        var oldNode = previous.nodes[index];
        if (oldCard && !used.has(oldCard) && !present.has(oldNode)) card = oldCard;
      }
      if (!card) {
        card = document.createElement("div");
        card.className = "node-card";
        fillNodeCard(card, info);
        if (entering < ENTER_ANIMATION_LIMIT) {
          markEntering(card);
          entering += 1;
        }
      } else if (nodeCardParts.get(card).key !== info.key) {
        fillNodeCard(card, info);
      }
      if (cacheable) nodeCards.set(proxy, card);
      used.add(card);
      syncNodeCardState(card, index, index === editingIndex, !matched);
      cards.push(card);
    });
    var statusText = "";
    if (dualView.enabled) filterVpsCards(query, matches);
    if (!proxies.length) statusText = state.loading ? "正在加载节点…" : "暂无节点，请使用导入或手动添加";
    else if (!visible && query && dualView.enabled && matches.size) statusText = "匹配的节点在上方回落组中";
    else if (!visible && !singles && !query) statusText = "所有节点都已加入 VPS 回落组";
    else if (!visible) statusText = "没有匹配当前筛选条件的节点";
    var desired = cards.slice();
    if (statusText) {
      if (!nodeGridStatus) {
        nodeGridStatus = document.createElement("div");
        nodeGridStatus.className = "empty-state";
      }
      nodeGridStatus.textContent = statusText;
      desired.push(nodeGridStatus);
    }
    if (!grid.querySelector(".node-card") && desired.length > 1) {
      // 首次批量出现：一次性插入，避免逐个插入。
      var fragment = document.createDocumentFragment();
      desired.forEach(function (node) { fragment.appendChild(node); });
      clearElement(grid);
      grid.appendChild(fragment);
    } else {
      // 按目标顺序就地调整：位置正确的卡片不动，只移动错位的、移除多余的。
      var cursor = grid.firstChild;
      desired.forEach(function (node) {
        if (node === cursor) {
          cursor = cursor.nextSibling;
          return;
        }
        grid.insertBefore(node, cursor);
      });
      while (cursor) {
        var next = cursor.nextSibling;
        grid.removeChild(cursor);
        cursor = next;
      }
    }
    nodeGridView = { nodes: proxies.slice(), cards: cards };
    var combinedCount = dualView.groups.filter(function (group) { return group.subgroups; }).length;
    setText("nodeSummary", String(proxies.length) + " 个节点" +
      (dualView.enabled ? " · " + (dualView.groups.length - combinedCount) + " 个 VPS 组" : "") +
      (dualView.enabled && combinedCount ? " · " + combinedCount + " 个组合" : "") +
      (query ? " · 匹配 " + matches.size + " 个节点" : ""));
    renderSingleNodeDivider(singles);
    renderSortPanel();
    blockRendered("nodes");
  }

  // ============ 双协议回落：VPS 组卡片 ============
  // 同一台 VPS 的 UDP / TCP 节点合成一个 fallback 组，排第一的成员是主用；卡片顺序就是 VPS 在各分组里的顺序。
  // 用户确认的分组存在 global_config.dual_protocol_groups；该字段缺失（老账号）时，
  // 生成器按 server 自动合并，这里也把服务端的合并建议当作当前分组展示，首次编辑时才写入草稿。
  // 开关（dual_protocol_fallback）与新组默认主用协议（dual_protocol_priority）也在这里设置，不再放在全局设置。
  var UDP_NODE_TYPES = { hysteria2: true, hysteria: true, tuic: true, wireguard: true };
  // 与后端 RESERVED_GROUP_NAMES 保持一致：生成器自带的策略组名，VPS 组不能使用。
  var RESERVED_VPS_NAMES = ["Auto - UrlTest", "Proxy", "Domestic", "Others", "Microsoft", "AI Suite", "Apple",
    "Apple TV", "Google", "Google FCM", "Scholar", "Bilibili", "Bahamut", "HBO Max", "Pornhub", "Netflix",
    "Disney Plus", "Discovery Plus", "DAZN", "Spotify", "Game", "TikTok", "miHoYo", "Telegram", "Crypto",
    "Discord", "Speedtest", "PayPal", "Youtube", "AdBlock", "Global TV", "Asian TV", "CN Mainland TV",
    "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"];
  var vpsDrag = null;

  function dualProtocolView() {
    var gc = state.config.global_config || {};
    var enabled = gc.dual_protocol_fallback === true;
    var explicit = Array.isArray(gc.dual_protocol_groups) ? gc.dual_protocol_groups : null;
    var suggestions = Array.isArray(state.dualSuggestions) ? state.dualSuggestions : [];
    var groups = explicit || (enabled ? suggestions : []);
    // 只有开启时，组成员才会从“单节点”区隐藏。
    var assigned = Object.create(null);
    if (enabled) {
      groups.forEach(function (group) {
        (group.members || []).forEach(function (member) { assigned[member] = true; });
      });
    }
    return {
      enabled: enabled,
      explicit: explicit,
      groups: groups,
      pending: explicit || !enabled ? suggestions : [],
      assigned: assigned,
      priority: gc.dual_protocol_priority === "tcp" ? "tcp" : "udp"
    };
  }

  function proxyByName() {
    var map = Object.create(null);
    (Array.isArray(state.config.proxies) ? state.config.proxies : []).forEach(function (node) {
      if (node && node.name !== undefined) map[String(node.name)] = node;
    });
    return map;
  }

  // 组合按各台 VPS 的主备顺序展开，客户端同时保留组合和原组。
  function vpsPlan(groups, nodes) {
    var members = Object.create(null);
    var groupOf = Object.create(null);
    var parent = Object.create(null);
    var combined = new Set();
    var leaves = groups.filter(function (group) { return !group.subgroups; });
    leaves.forEach(function (group) {
      var valid = (group.members || []).filter(function (name) { return nodes[name] && !groupOf[name]; });
      if (!group.name || valid.length < 2) return;
      members[group.name] = valid;
      valid.forEach(function (name) { groupOf[name] = group.name; });
    });
    groups.forEach(function (group) {
      if (!group.subgroups) return;
      group.subgroups.forEach(function (name) { parent[name] = group.name; });
      var valid = group.subgroups.filter(function (name) { return members[name]; });
      if (!group.name || valid.length < 2) return;
      combined.add(group.name);
      members[group.name] = valid.flatMap(function (name) { return members[name]; });
    });
    var available = leaves.filter(function (group) { return members[group.name] && !parent[group.name]; });
    return { members: members, groupOf: groupOf, parent: parent, combined: combined, available: available.map(function (g) { return g.name; }) };
  }

  function refreshVpsViews() {
    renderVpsPanel();
    renderNodes();
  }

  // 修改 VPS 组：先把当前展示的分组（可能来自自动建议）写成显式分组，再交给 mutator 修改。
  function editVpsGroups(mutator) {
    if (!state.config.global_config) state.config.global_config = {};
    var gc = state.config.global_config;
    var groups = clone(dualProtocolView().groups) || [];
    if (mutator(groups, gc) === false) return;
    gc.dual_protocol_groups = groups;
    if (!markDirty()) return;
    refreshVpsViews();
  }

  // 只改开关或默认优先协议，不把建议写成显式分组。
  function setDualSetting(key, value) {
    if (!state.config.global_config) state.config.global_config = {};
    state.config.global_config[key] = value;
    if (!markDirty()) return;
    refreshVpsViews();
  }

  function vpsNameProblem(name, groups, selfIndex) {
    if (!name) return "VPS 组名不能为空";
    if (name.length > 128) return "VPS 组名不能超过 128 个字符";
    if (proxyByName()[name]) return "VPS 组名不能与节点重名";
    if (RESERVED_VPS_NAMES.indexOf(name) >= 0) return "VPS 组名不能与内置策略组重名";
    var clash = groups.some(function (group, index) { return index !== selfIndex && group && group.name === name; });
    return clash ? "已有同名的 VPS 组" : "";
  }

  function uniqueVpsName(base, groups) {
    var name = base;
    var index = 2;
    while (vpsNameProblem(name, groups, -1)) {
      name = base + " " + index;
      index += 1;
    }
    return name;
  }

  function vpsButton(label, action, groupName, memberName, className) {
    var button = makeButton(label, className || "chip-btn", null);
    button.dataset.vpsAction = action;
    if (groupName !== undefined) button.dataset.group = groupName;
    if (memberName !== undefined) button.dataset.member = memberName;
    return button;
  }

  function vpsMemberRow(member, groupName, memberIndex, node, childMembers) {
    var row = document.createElement("div");
    row.className = "vps-member";
    row.draggable = true;
    row.dataset.group = groupName;
    row.dataset.member = member;
    row.title = childMembers ? "拖动调整成员顺序" : "拖动调整主备顺序";
    var line = document.createElement("div");
    line.className = "vps-member-line";
    appendText(line, "⋮⋮", "vps-grip").setAttribute("aria-hidden", "true");
    line.appendChild(childMembers ? healthGroupDot(member, childMembers) : healthDot(member));
    if (!childMembers) appendText(line, memberIndex === 0 ? "主用" : "备用", memberIndex === 0 ? "vps-tag vps-tag-primary" : "vps-tag");
    var type = String(node && node.type || "").toLowerCase();
    var server = String(node && (node.server || node.ip) || "");
    var port = node && node.port !== undefined && node.port !== null ? ":" + node.port : "";
    appendText(line, member, "vps-member-name").title = member + "\n" + (type || "未知协议") + (server ? " · " + server + port : "");
    if (childMembers) {
      line.querySelector(".vps-member-name").title = childMembers.join(" → ") || "该组成员不足，生成时跳过";
      appendText(line, childMembers.length ? childMembers.length + " 个节点" : "成员不足", "node-transport");
    } else {
      appendText(line, transportOf(type, node && node.quic), "node-transport");
    }
    row.appendChild(line);
    var actions = document.createElement("div");
    actions.className = "vps-member-actions";
    if (!childMembers && memberIndex > 0) actions.appendChild(vpsButton("设主用", "primary", groupName, member));
    if (childMembers) {
      if (memberIndex > 0) actions.appendChild(vpsButton("上移", "up", groupName, member));
    } else {
      actions.appendChild(vpsButton("编辑", "edit", groupName, member));
    }
    var remove = vpsButton("移出", "remove", groupName, member);
    remove.setAttribute("aria-label", "把 " + member + " 移出该 VPS 组");
    actions.appendChild(remove);
    row.appendChild(actions);
    return row;
  }

  function vpsGroupCard(group, nodes, freeNodes, plan) {
    var groupName = String(group.name || "");
    var card = document.createElement("div");
    card.className = "vps-card";
    card.dataset.card = groupName;
    var members = (group.members || []).filter(function (member) { return nodes[member]; });
    var combined = Array.isArray(group.subgroups);
    if (combined) {
      members = group.subgroups;
      freeNodes = plan.available;
      card.classList.add("vps-combined");
    }
    var head = document.createElement("div");
    head.className = "vps-card-head";
    if (!combined && plan.members[groupName]) {
      var grip = makeButton("", "vps-card-grip", null);
      grip.title = "拖动调整 VPS 组顺序，或按方向键移动";
      grip.setAttribute("aria-label", "调整 " + groupName + " 的顺序");
      grip.setAttribute("aria-keyshortcuts", "ArrowLeft ArrowRight ArrowUp ArrowDown");
      head.appendChild(grip);
    }
    head.appendChild(healthGroupDot(groupName, combined ? plan.members[groupName] || [] : members, combined));
    var nameInput = document.createElement("input");
    nameInput.className = "vps-name-input";
    nameInput.value = groupName;
    nameInput.dataset.vpsName = groupName;
    nameInput.setAttribute("aria-label", "VPS 组名");
    nameInput.maxLength = 128;
    head.appendChild(nameInput);
    var active = !!plan.members[groupName];
    var status = appendText(head, active ? (combined ? "自动优选" : "VPS") : "成员不足",
      active ? "vps-status ok" : "vps-status warn");
    status.title = active ? (combined ? "多 VPS 组合" : "主用不可用时自动切到备用") : "有效成员不足 2 个，不会生成";
    var split = vpsButton("拆分", "split", groupName, undefined, "chip-btn danger");
    split.title = combined ? "解除组合，保留各 VPS 组" : "解散该 VPS 组，成员恢复为单节点";
    head.appendChild(split);
    card.appendChild(head);
    if (combined && !active) {
      appendText(card, "至少添加两个 VPS 组，离线组也可加入。", "vps-caption");
    } else if (plan.parent[groupName]) {
      appendText(card, "所属组合 · " + plan.parent[groupName], "vps-caption");
    }
    var rows = card;
    if (combined && members.length) {
      rows = document.createElement("div");
      rows.className = "vps-combo-members";
      card.appendChild(rows);
    }
    members.forEach(function (member, memberIndex) {
      rows.appendChild(vpsMemberRow(member, groupName, memberIndex, nodes[member], combined ? plan.members[member] || [] : null));
    });
    if (freeNodes.length) {
      var add = document.createElement("select");
      add.className = "vps-add-select";
      add.dataset.vpsAdd = groupName;
      add.setAttribute("aria-label", combined ? "添加 VPS 组到组合" : "向该 VPS 组添加节点");
      var placeholder = document.createElement("option");
      placeholder.value = "";
      placeholder.textContent = combined ? "＋ 添加 VPS 组…" : "＋ 添加单节点到该组…";
      add.appendChild(placeholder);
      freeNodes.forEach(function (name) {
        var option = document.createElement("option");
        option.value = name;
        // 只按结构和归属筛选，离线组照常可选，健康变化不能改写组合。
        if (combined) {
          option.dataset.vpsChoice = name;
          updateVpsOption(option, plan.members[name]);
        } else option.textContent = name;
        add.appendChild(option);
      });
      if (combined) head.insertBefore(add, split);
      else card.appendChild(add);
    }
    return card;
  }

  // 搜索只切换现有卡片的可见性。匹配成员时展示整张卡片，保留主备上下文。
  function filterVpsCards(query, matches) {
    var panel = $("vpsPanel");
    if (!query) {
      panel.querySelectorAll(".vps-card[hidden]").forEach(function (card) { card.hidden = false; });
      return;
    }
    var found = new Set();
    var children = new Set();
    panel.querySelectorAll(".vps-combined").forEach(function (card) {
      if (card.dataset.card.toLowerCase().includes(query)) {
        card.querySelectorAll(".vps-member").forEach(function (row) { children.add(row.dataset.member); });
      }
    });
    panel.querySelectorAll(".vps-leaf-panel .vps-card").forEach(function (card) {
      var byName = children.has(card.dataset.card) || card.dataset.card.toLowerCase().includes(query);
      var members = Array.from(card.querySelectorAll(".vps-member"), function (row) { return row.dataset.member; });
      if (byName) members.forEach(function (name) { matches.add(name); });
      card.hidden = !byName && !members.some(function (name) { return matches.has(name); });
      if (!card.hidden) found.add(card.dataset.card);
    });
    panel.querySelectorAll(".vps-combined").forEach(function (card) {
      card.hidden = !card.dataset.card.toLowerCase().includes(query) &&
        !Array.from(card.querySelectorAll(".vps-member")).some(function (row) { return found.has(row.dataset.member); });
    });
  }

  function renderVpsPanel() {
    var root = $("vpsPanel");
    if (!root) return;
    var view = dualProtocolView();
    var nodes = proxyByName();
    var nodeNames = (state.config.proxies || []).map(function (node) { return String(node.name); });
    var plan = vpsPlan(view.groups, nodes);
    // 重绘会移除正在拖动的元素，dragend 不再冒泡到面板：在这里复位拖动状态。
    clearCardDrag();
    vpsDrag = null;
    root.hidden = state.loading || !nodeNames.length;
    clearElement(root);
    if (root.hidden) {
      blockRendered("vps");
      return;
    }
    var comboPanel = document.createElement("section");
    if (view.enabled) {
      comboPanel.className = "vps-panel vps-combo-panel";
      comboPanel.setAttribute("aria-label", "多 VPS 回落组");
      var comboHead = document.createElement("div");
      comboHead.className = "vps-head";
      appendText(comboHead, "多 VPS 回落组", "vps-title");
      appendText(comboHead, plan.available.length < 2 && !view.groups.some(function (g) { return g.subgroups; })
        ? "下方至少需要两个未组合的 VPS 组，每组至少两个节点。离线组也可加入。"
        : "自动检测全部节点。其他节点延迟低于当前节点超过 50 毫秒，或当前节点超时时，自动切换。", "panel-hint");
      var combine = vpsButton("＋ 新建组合", "combine");
      combine.disabled = plan.available.length < 2;
      combine.title = combine.disabled ? "需要两个未加入组合的 VPS 组，每组至少两个节点。离线也可加入" : "将多台 VPS 组合成一个入口";
      comboHead.appendChild(combine);
      comboPanel.appendChild(comboHead);
      root.appendChild(comboPanel);
    }
    var panel = document.createElement("section");
    panel.className = "vps-panel vps-leaf-panel";
    panel.setAttribute("aria-label", "VPS 回落组");
    root.appendChild(panel);
    var head = document.createElement("div");
    head.className = "vps-head";
    appendText(head, "VPS 回落组", "vps-title");
    appendText(head, view.enabled ? "已开启" : "未开启", view.enabled ? "vps-status ok" : "vps-status off");
    appendText(head, view.enabled
      ? "拖动卡片左上角调整组顺序，拖动组内节点调整主备。"
      : "开启后可把同一台 VPS 的 UDP / TCP 节点合成自动回落组", "panel-hint");
    var tools = document.createElement("span");
    tools.className = "vps-tools";
    if (view.enabled) {
      var priority = document.createElement("select");
      priority.className = "vps-priority";
      priority.dataset.vpsPriority = "1";
      priority.setAttribute("aria-label", "新合并 VPS 组的默认主用协议");
      priority.title = view.explicit
        ? "新合并的 VPS 组默认哪种协议做主用；已有卡片以卡片顺序为准"
        : "所有 VPS 组默认哪种协议做主用；编辑卡片后以卡片顺序为准";
      [["udp", "新组 UDP 主用"], ["tcp", "新组 TCP 主用"]].forEach(function (item) {
        var option = document.createElement("option");
        option.value = item[0];
        option.textContent = item[1];
        option.selected = item[0] === view.priority;
        priority.appendChild(option);
      });
      tools.appendChild(priority);
      tools.appendChild(vpsButton("＋ 新建 VPS 组", "create"));
      tools.appendChild(vpsButton("关闭回落", "disable", undefined, undefined, "chip-btn danger"));
    } else {
      // 关闭时始终可以“只开启”：已保存的分组（或老账号的自动合并）原样恢复，不必连同新建议一起合并。
      tools.appendChild(vpsButton("开启双协议回落", "enable"));
    }
    head.appendChild(tools);
    panel.appendChild(head);

    if (view.pending.length) {
      var banner = document.createElement("div");
      banner.className = "vps-banner";
      appendText(banner, "发现 " + view.pending.length + " 台 VPS 同时有 UDP 和 TCP 协议，可以合并成自动回落组：" +
        view.pending.map(function (item) { return item.name; }).join("、"), "vps-banner-text");
      banner.appendChild(vpsButton(view.enabled ? "全部合并" : "开启并合并", "accept", undefined, undefined, "btn btn-primary"));
      panel.appendChild(banner);
    }
    if (!view.enabled && view.explicit && view.explicit.length) {
      var note = document.createElement("div");
      note.className = "vps-banner";
      appendText(note, "双协议回落已关闭，已保存的 " + view.explicit.length + " 个 VPS 组暂不生成，重新开启后恢复", "vps-banner-text");
      panel.appendChild(note);
    }

    if (view.enabled) {
      var freeNodes = nodeNames.filter(function (name) { return !view.assigned[name]; });
      var list = document.createElement("div");
      list.className = "vps-list";
      // 卡片按客户端顺序展示（组的位置 = 第一个成员在节点列表里的位置），与右侧排序窗口一致。
      var firstIndex = function (group) {
        var best = Infinity;
        (plan.members[group.name] || group.members || []).forEach(function (member) {
          var index = nodeNames.indexOf(member);
          if (index >= 0 && index < best) best = index;
        });
        return best;
      };
      view.groups.slice().sort(function (left, right) {
        return firstIndex(left) - firstIndex(right);
      }).forEach(function (group) {
        (group.subgroups ? comboPanel : list).appendChild(vpsGroupCard(group, nodes, freeNodes, plan));
      });
      if (!view.groups.length) appendText(list, "还没有 VPS 组。点“新建 VPS 组”把同一台 VPS 的节点放在一起。", "vps-empty");
      panel.appendChild(list);
    }
    if (state.nodeQuery) {
      var query = state.nodeQuery.trim().toLowerCase();
      var matching = nodeNames.filter(function (name) { return nodeCardInfo(nodes[name]).haystack.includes(query); });
      filterVpsCards(query, new Set(matching));
    }
    blockRendered("vps");
  }

  // 单节点区的分隔标题：只在开启双协议回落时显示，和上面的 VPS 回落组区分开。
  function renderSingleNodeDivider(singleCount) {
    var divider = $("singleNodeDivider");
    if (!divider) return;
    var view = dualProtocolView();
    divider.hidden = state.loading || !view.enabled;
    if (divider.hidden) return;
    clearElement(divider);
    appendText(divider, "单节点", "node-divider-label");
    appendText(divider, "", "node-divider-line").setAttribute("aria-hidden", "true");
    appendText(divider, singleCount + " 个 · 未加入 VPS 回落组；与 VPS 组的先后顺序在右侧“客户端顺序”窗口调整", "node-divider-hint");
  }

  // 按组名定位：界面过期（例如回包前节点被删、建议列表变化）时找不到就放弃并重绘，绝不改错组。
  function findVpsGroup(groups, name) {
    for (var index = 0; index < groups.length; index += 1) {
      if (groups[index] && groups[index].name === name) return groups[index];
    }
    return null;
  }

  function staleVpsPanel() {
    showToast("VPS 卡片已更新，请重新操作", "info");
    refreshVpsViews();
  }

  function editVpsGroup(groupName, mutator) {
    if (!findVpsGroup(dualProtocolView().groups, groupName)) {
      staleVpsPanel();
      return;
    }
    editVpsGroups(function (groups, gc) {
      var group = findVpsGroup(groups, groupName);
      if (!group) return false;
      var nodes = proxyByName();
      group.members = (group.members || []).filter(function (member) { return nodes[member]; });
      return mutator(group, groups, gc);
    });
  }

  function moveInList(list, item, target) {
    var from = list.indexOf(item);
    if (from < 0 || list.indexOf(target) < 0 || item === target) return false;
    list.splice(from, 1);
    var to = list.indexOf(target);
    // 往后拖放到目标之后，往前拖放到目标之前。
    list.splice(from <= to ? to + 1 : to, 0, item);
    return true;
  }

  function handleVpsAction(action, groupName, memberName) {
    if (action === "create" || action === "combine" || action === "accept") clearNodeSearch();
    if (action === "accept") {
      var accepted = 0;
      editVpsGroups(function (groups, gc) {
        var assigned = {};
        groups.forEach(function (group) {
          (group.members || []).forEach(function (member) { assigned[member] = true; });
        });
        var nodes = proxyByName();
        // 建议来自上一次回包：过滤掉之后已手动入组或已删除的节点，避免同一节点进两个组。
        (clone(dualProtocolView().pending) || []).forEach(function (item) {
          var members = (item.members || []).filter(function (member) { return nodes[member] && !assigned[member]; });
          if (members.length < 2) return;
          members.forEach(function (member) { assigned[member] = true; });
          groups.push({ name: uniqueVpsName(item.name, groups), members: members });
          accepted += 1;
        });
        gc.dual_protocol_fallback = true;
      });
      showToast(accepted ? "已合并 " + accepted + " 个 VPS 组" : "已开启双协议回落", "info");
      return;
    }
    if (action === "enable" || action === "disable") {
      setDualSetting("dual_protocol_fallback", action === "enable");
      showToast(action === "enable" ? "已开启双协议回落" : "已关闭双协议回落，VPS 组保留，重新开启后恢复", "info");
      return;
    }
    if (action === "combine") {
      var empty = dualProtocolView().groups.find(function (group) { return group.subgroups && !group.subgroups.length; });
      if (empty) {
        var select = $("vpsPanel").querySelector('[data-vps-add="' + cssEscape(empty.name) + '"]');
        if (select) { renderNodes(); select.focus(); }
        showToast("请先向“" + empty.name + "”添加 VPS 组", "info");
        return;
      }
      var comboName = uniqueVpsName("新组合", dualProtocolView().groups);
      editVpsGroups(function (groups) {
        if (vpsPlan(groups, proxyByName()).available.length < 2) return false;
        groups.unshift({ name: comboName, members: [], subgroups: [] });
      });
      var input = $("vpsPanel").querySelector('[data-vps-name="' + cssEscape(comboName) + '"]');
      if (input) input.select();
      return;
    }
    if (action === "create") {
      editVpsGroups(function (groups) {
        groups.push({ name: uniqueVpsName("新 VPS 组", groups), members: [] });
      });
      return;
    }
    if (action === "edit") {
      var index = (state.config.proxies || []).findIndex(function (node) { return node && String(node.name) === memberName; });
      if (index < 0) return staleVpsPanel();
      openNodeForm(index);
      return;
    }
    if (action === "split") {
      if (!findVpsGroup(dualProtocolView().groups, groupName)) return staleVpsPanel();
      editVpsGroups(function (groups) {
        var position = groups.indexOf(findVpsGroup(groups, groupName));
        if (position < 0) return false;
        groups.splice(position, 1);
        updateHiddenKey("vps:" + groupName);
        groups.forEach(function (other) {
          if (other.subgroups) other.subgroups = other.subgroups.filter(function (name) { return name !== groupName; });
        });
      });
      return;
    }
    editVpsGroup(groupName, function (group) {
      var entries = group.subgroups || group.members;
      var position = entries.indexOf(memberName);
      if (position < 0) return false;
      if (action === "primary") {
        entries.splice(position, 1);
        entries.unshift(memberName);
      } else if (action === "up" && position > 0) {
        return moveInList(entries, memberName, entries[position - 1]);
      } else if (action === "remove") {
        entries.splice(position, 1);
      } else {
        return false;
      }
    });
  }

  function renameVpsGroup(oldName, input) {
    var groups = dualProtocolView().groups;
    if (!findVpsGroup(groups, oldName)) {
      input.value = oldName;
      return staleVpsPanel();
    }
    var name = String(input.value || "").trim();
    if (name === oldName) return;
    var problem = vpsNameProblem(name, groups, groups.indexOf(findVpsGroup(groups, oldName)));
    if (problem) {
      showToast(problem, "error");
      input.value = oldName;
      return;
    }
    var relinked = 0;
    editVpsGroup(oldName, function (group, allGroups) {
      group.name = name;
      updateHiddenKey("vps:" + oldName, "vps:" + name);
      allGroups.forEach(function (other) {
        if (other.subgroups) other.subgroups = other.subgroups.map(function (child) { return child === oldName ? name : child; });
      });
      // 链式代理可以指向 VPS 组，改名时一并同步。
      (state.config.proxies || []).forEach(function (node) {
        if (node && String(node["dialer-proxy"] || "").trim() === oldName) {
          node["dialer-proxy"] = name;
          relinked += 1;
        }
      });
    });
    if (relinked) showToast(relinked + " 个节点的链式代理已同步改为新组名", "info");
  }

  function vpsDropTarget(event) {
    if (!vpsDrag || !event.target.closest) return null;
    var row = event.target.closest(".vps-member");
    return row && row.dataset.group === vpsDrag.group ? row : null;
  }

  function clearVpsDrag(panel) {
    vpsDrag = null;
    panel.querySelectorAll(".dragging, .drop-target").forEach(function (item) {
      item.classList.remove("dragging");
      item.classList.remove("drop-target");
    });
  }

  // 只交换当前显示的 VPS 卡片对应的位置。单节点、组合和搜索未命中项都留在原位。
  function reorderVpsCards(from, to) {
    var names = Array.from(document.querySelectorAll(".vps-list .vps-card:not([hidden]) .vps-card-grip"),
      function (grip) { return grip.closest(".vps-card").dataset.card; });
    var index = names.indexOf(from);
    if (index < 0) return;
    var target = typeof to === "number" ? names[index + to] : to;
    if (!moveInList(names, from, target)) return;
    var items = sortItems(true);
    var slots = items.filter(function (item) { return item.kind === "vps" && !item.combined && names.includes(item.name); });
    if (slots.length !== names.length || slots.some(sortItemLocked)) return;
    var byName = new Map(slots.map(function (item) { return [item.name, item]; }));
    var cursor = 0;
    var ordered = items.map(function (item) {
      return item.kind === "vps" && byName.has(item.name) ? byName.get(names[cursor++]) : item;
    });
    if (!applySortOrder(ordered, true)) return;
    var grip = document.querySelector('.vps-list [data-card="' + cssEscape(from) + '"] .vps-card-grip');
    if (grip) grip.focus({ preventScroll: true });
  }

  var cardDrag = null;
  function clearCardDrag() {
    if (!cardDrag) return;
    var drag = cardDrag;
    cardDrag = null;
    cancelAnimationFrame(drag.frame);
    drag.card.classList.remove("card-dragging");
    if (drag.target) drag.target.classList.remove("card-drop");
    if (drag.preview) drag.preview.remove();
    if (drag.grip.hasPointerCapture(drag.id)) drag.grip.releasePointerCapture(drag.id);
  }

  function updateCardDrag() {
    var drag = cardDrag;
    if (!drag || !drag.preview) return;
    var hit = document.elementFromPoint(drag.x, drag.y);
    var card = hit && hit.closest(".vps-list .vps-card");
    if (card === drag.card || (card && !card.querySelector(".vps-card-grip"))) card = null;
    if (card !== drag.target) {
      if (drag.target) drag.target.classList.remove("card-drop");
      drag.target = card;
      if (card) card.classList.add("card-drop");
    }
    drag.preview.style.transform = "translate(" + (drag.x + 10) + "px," + (drag.y + 12) + "px)";
    cancelAnimationFrame(drag.frame);
    var dy = drag.y < 95 ? -10 : drag.y > window.innerHeight - 72 ? 10 : 0;
    if (dy) drag.frame = requestAnimationFrame(function () {
      var before = window.scrollY;
      window.scrollBy(0, dy);
      if (before !== window.scrollY) updateCardDrag();
    });
  }

  function bindVpsPanel() {
    var panel = $("vpsPanel");
    if (!panel) return;
    panel.addEventListener("click", function (event) {
      var button = event.target.closest("[data-vps-action]");
      if (!button || !panel.contains(button)) return;
      handleVpsAction(button.dataset.vpsAction, button.dataset.group, button.dataset.member);
    });
    panel.addEventListener("change", function (event) {
      var target = event.target;
      if (target.dataset.vpsName !== undefined) {
        renameVpsGroup(target.dataset.vpsName, target);
      } else if (target.dataset.vpsPriority !== undefined) {
        setDualSetting("dual_protocol_priority", target.value === "tcp" ? "tcp" : "udp");
      } else if (target.dataset.vpsAdd !== undefined && target.value) {
        var member = target.value;
        editVpsGroup(target.dataset.vpsAdd, function (group, groups) {
          if (group.subgroups) {
            if (!vpsPlan(groups, proxyByName()).available.includes(member)) return false;
            group.subgroups.push(member);
            return;
          }
          if (!proxyByName()[member]) return false;
          // 一个节点只能属于一个组：从其他组移过来。
          groups.forEach(function (other) {
            if (other !== group) other.members = (other.members || []).filter(function (item) { return item !== member; });
          });
          if (group.members.indexOf(member) < 0) group.members.push(member);
        });
      }
    });
    panel.addEventListener("pointerdown", function (event) {
      var grip = event.target.closest(".vps-card-grip");
      if (!grip || !event.isPrimary || event.button !== 0) return;
      clearCardDrag();
      grip.setPointerCapture(event.pointerId);
      cardDrag = { id: event.pointerId, grip: grip, card: grip.closest(".vps-card"), x: event.clientX, y: event.clientY };
    });
    panel.addEventListener("pointermove", function (event) {
      var drag = cardDrag;
      if (!drag || event.pointerId !== drag.id) return;
      if (!drag.preview) {
        if (Math.hypot(event.clientX - drag.x, event.clientY - drag.y) < 5) return;
        drag.card.classList.add("card-dragging");
        drag.preview = appendText(document.body, drag.card.dataset.card, "vps-drag-preview");
        drag.preview.setAttribute("aria-hidden", "true");
      }
      drag.x = event.clientX;
      drag.y = event.clientY;
      updateCardDrag();
    });
    panel.addEventListener("pointerup", function (event) {
      var drag = cardDrag;
      if (!drag || event.pointerId !== drag.id) return;
      drag.x = event.clientX;
      drag.y = event.clientY;
      updateCardDrag();
      clearCardDrag();
      if (drag.target) reorderVpsCards(drag.card.dataset.card, drag.target.dataset.card);
    });
    panel.addEventListener("lostpointercapture", clearCardDrag);
    window.addEventListener("blur", clearCardDrag);
    panel.addEventListener("keydown", function (event) {
      if (event.key === "Escape") clearCardDrag();
      if (event.target.classList.contains("vps-card-grip") && /^Arrow(Left|Right|Up|Down)$/.test(event.key)) {
        event.preventDefault();
        reorderVpsCards(event.target.closest(".vps-card").dataset.card, /Left|Up/.test(event.key) ? -1 : 1);
      }
      if (event.key === "Enter" && event.target.dataset.vpsName !== undefined) event.target.blur();
    });
    // 成员行拖动只调整同组内的主备顺序。客户端入口独立排序。
    panel.addEventListener("dragstart", function (event) {
      var row = event.target.closest && event.target.closest(".vps-member");
      if (!row) return;
      vpsDrag = { kind: "member", group: row.dataset.group, member: row.dataset.member };
      row.classList.add("dragging");
      if (event.dataTransfer) {
        event.dataTransfer.effectAllowed = "move";
        event.dataTransfer.setData("text/plain", vpsDrag.member || vpsDrag.group);
      }
    });
    panel.addEventListener("dragover", function (event) {
      var target = vpsDropTarget(event);
      if (!target) return;
      event.preventDefault();
      panel.querySelectorAll(".drop-target").forEach(function (item) { if (item !== target) item.classList.remove("drop-target"); });
      target.classList.add("drop-target");
    });
    panel.addEventListener("drop", function (event) {
      var target = vpsDropTarget(event);
      var drag = vpsDrag;
      clearVpsDrag(panel);
      if (!target || !drag) return;
      event.preventDefault();
      var to = target.dataset.member;
      editVpsGroup(drag.group, function (group) {
        return moveInList(group.subgroups || group.members, drag.member, to);
      });
    });
    panel.addEventListener("dragend", function () { clearVpsDrag(panel); });
  }

  // ============ 节点健康检测 ============
  // 服务器上临时启动 mihomo 真连测试地址：绿点可用，红点闪烁不可用。只代表节点服务本身在运行，
  // 不代表用户本地网络一定能连上。节点页可见时每 60 秒检测一次，节点有变化时尽快补测。
  var HEALTH_INTERVAL = 60000;
  var HEALTH_LABELS = { ok: "可用", down: "不可用", warn: "主用不可用，已回落到备用", idle: "检测中", skipped: "未检测" };
  var HEALTH_SKIP_REASONS = {
    private: "未检测：内网或本机地址",
    unsupported: "未检测：该类型不需要检测",
    ipv6: "未检测：服务器暂无 IPv6 出口",
    limit: "未检测：超过检测数量上限",
    upstream: "未检测：链式代理上游不存在或无法检测",
    cycle: "未检测：链式代理存在循环",
    conflict: "未检测：节点与策略组或内置策略重名"
  };

  function transportOf(type, quic) {
    if (String(type).toLowerCase() === "trusttunnel" && quic === true) return "UDP";
    return UDP_NODE_TYPES[String(type || "").toLowerCase()] ? "UDP" : "TCP";
  }

  function nodeHealth(name) {
    var result = state.health.results[name];
    if (result === "ok" || result === "down" || result === "skipped") return result;
    return "idle";
  }

  // 组：主用可用 → 绿；主用不可用但有备用可用 → 黄；全部不可用 → 红；其余（检测中、未检测）→ 灰。
  function groupHealth(members, combined) {
    var statuses = members.map(nodeHealth);
    if (!statuses.length) return "idle";
    if (combined && statuses.includes("ok")) return "ok";
    if (statuses[0] === "ok") return "ok";
    if (statuses[0] === "down" && statuses.indexOf("ok") > 0) return "warn";
    if (statuses.every(function (status) { return status === "down"; })) return "down";
    return "idle";
  }

  function setHealthClass(dot, status, name) {
    var className = "health-dot is-" + status;
    if (dot.className !== className) dot.className = className;
    var reasons = state.health.reasons || {};
    var label = (status === "skipped" && name && HEALTH_SKIP_REASONS[reasons[name]]) || HEALTH_LABELS[status] || "";
    if (dot.title !== label) {
      dot.title = label;
      dot.setAttribute("aria-label", "健康状态：" + label);
    }
  }

  function healthDot(name) {
    var dot = document.createElement("span");
    dot.setAttribute("role", "img");
    dot.dataset.healthNode = name;
    dot.hidden = state.health.enabled === false;
    setHealthClass(dot, nodeHealth(name), name);
    return dot;
  }

  function healthGroupDot(groupName, members, combined) {
    var dot = document.createElement("span");
    dot.setAttribute("role", "img");
    dot.dataset.healthGroup = groupName;
    if (combined) dot.dataset.healthCombined = "1";
    dot.dataset.healthMembers = members.join("\u0001");
    dot.hidden = state.health.enabled === false;
    setHealthClass(dot, groupHealth(members, !!dot.dataset.healthCombined));
    return dot;
  }

  function updateVpsOption(option, members) {
    var offline = state.health.enabled !== false && groupHealth(members) === "down";
    var label = option.value + (offline ? "（离线）" : "");
    if (option.textContent !== label) option.textContent = label;
  }

  function applyHealthDots() {
    var options = document.querySelectorAll("option[data-vps-choice]");
    if (options.length) {
      var plan = vpsPlan(dualProtocolView().groups, proxyByName());
      options.forEach(function (option) { updateVpsOption(option, plan.members[option.value] || []); });
    }
    var off = state.health.enabled === false;
    document.querySelectorAll("[data-health-node]").forEach(function (dot) {
      dot.hidden = off;
      setHealthClass(dot, nodeHealth(dot.dataset.healthNode), dot.dataset.healthNode);
    });
    document.querySelectorAll("[data-health-group]").forEach(function (dot) {
      dot.hidden = off;
      var members = dot.dataset.healthMembers ? dot.dataset.healthMembers.split("\u0001") : [];
      setHealthClass(dot, groupHealth(members, !!dot.dataset.healthCombined));
    });
    renderHealthBar();
  }

  function renderHealthBar() {
    var bar = $("healthBar");
    if (!bar) return;
    var health = state.health;
    bar.hidden = health.enabled === false || !state.authenticated;
    if (bar.hidden) return;
    var text = $("healthText");
    var button = $("healthCheckBtn");
    var message;
    if (health.loading) message = "正在检测节点…";
    else if (health.error) message = health.error;
    else if (health.checkedAt) {
      var seconds = Math.max(0, Math.round((Date.now() - health.checkedAt) / 1000));
      message = "健康检测 · " + (seconds < 60 ? seconds + " 秒前" : Math.round(seconds / 60) + " 分钟前");
    } else message = "健康检测 · 等待检测";
    if (text && text.textContent !== message) text.textContent = message;
    if (button) button.disabled = health.loading;
  }

  function healthMissing() {
    var proxies = Array.isArray(state.config.proxies) ? state.config.proxies : [];
    return proxies.some(function (node) { return node && !state.health.results[String(node.name)]; });
  }

  function healthInputs(draft) {
    var config = draft || {};
    var globals = config.global_config || {};
    return stableStringify([config.proxies, globals.dual_protocol_fallback,
      globals.dual_protocol_groups, globals.dual_protocol_priority]);
  }

  function resetHealthResults() {
    Object.assign(state.health, { results: {}, reasons: {}, checkedAt: 0, error: "" });
    applyHealthDots();
  }

  async function runHealthCheck(force) {
    var health = state.health;
    if (!state.authenticated || health.loading || health.enabled === false) return;
    var epoch = state.authEpoch;
    health.loading = true;
    applyHealthDots();
    try {
      // 检测按服务器上已保存的草稿进行，先把未保存的修改落盘。
      await flushDraftSave();
      if (isStale(epoch)) return;
      var inputs = healthInputs(state.config);
      var data = await apiRequest("/api/nodes/health", { method: "POST", body: { force: Boolean(force) } });
      if (isStale(epoch)) return;
      if (inputs !== healthInputs(state.config)) {
        resetHealthResults();
        return;
      }
      health.enabled = data.enabled !== false;
      if (data.busy) {
        // 只复用服务器确认属于同一份草稿的结果，避免同名节点换地址后仍显示旧状态。
        health.results = isObject(data.results) ? data.results : {};
        health.reasons = isObject(data.reasons) ? data.reasons : {};
        health.checkedAt = Date.now() - HEALTH_INTERVAL + 10000;
        return;
      }
      health.results = isObject(data.results) ? data.results : {};
      health.reasons = isObject(data.reasons) ? data.reasons : {};
      health.error = data.error ? String(data.error) : "";
      health.checkedAt = Date.now();
    } catch (error) {
      if (isStale(epoch)) return;
      health.results = {};
      health.reasons = {};
      health.error = state.saveError ? "草稿保存失败，未检测节点" : "健康检测失败";
      health.checkedAt = Date.now();
    } finally {
      if (!isStale(epoch)) {
        health.loading = false;
        applyHealthDots();
      }
    }
  }

  function healthTick() {
    renderHealthBar();
    if (!state.authenticated || state.loading || state.activeStep !== 2) return;
    if (document.visibilityState && document.visibilityState !== "visible") return;
    var age = Date.now() - state.health.checkedAt;
    // 有新节点还没结果时 8 秒后补测；上次检测出错就只按 60 秒间隔重试，避免反复让服务器启动 mihomo。
    if (age >= HEALTH_INTERVAL || (age >= 8000 && !state.health.error && healthMissing())) runHealthCheck(false);
  }

  function initHealthCheck() {
    var button = $("healthCheckBtn");
    if (button) button.addEventListener("click", function () { runHealthCheck(true); });
    window.setInterval(healthTick, 5000);
    document.addEventListener("visibilitychange", healthTick);
  }

  // ============ 客户端顺序：排序小窗口 ============
  // 删除只隐藏客户端候选项。保留节点与组定义，原组、组合和单节点分别排序。
  var sortDrag = null;

  function updateHiddenKey(oldKey, newKey) {
    var gc = state.config.global_config || {};
    if (!Array.isArray(gc.client_hidden)) return;
    gc.client_hidden = gc.client_hidden.map(function (key) { return key === oldKey ? newKey : key; }).filter(Boolean);
    if (!gc.client_hidden.length) delete gc.client_hidden;
  }

  function sortItems(includeHidden) {
    var view = dualProtocolView();
    var proxies = Array.isArray(state.config.proxies) ? state.config.proxies : [];
    var plan = vpsPlan(view.enabled ? view.groups : [], proxyByName());
    var groupOf = plan.groupOf;
    var items = [];
    var seen = new Set();
    var positioned = [];
    function addGroup(name) {
      if (!name || seen.has(name)) return;
      seen.add(name);
      var item = { kind: "vps", name: name, combined: plan.combined.has(name), key: "vps:" + name, groupOf: groupOf };
      if (item.combined) {
        var group = findVpsGroup(view.groups, name);
        if (Number.isInteger(group.client_index)) {
          positioned.push({ index: group.client_index, item: item });
          return;
        }
      }
      items.push(item);
    }
    proxies.forEach(function (node) {
      if (!node) return;
      var name = String(node.name);
      var group = groupOf[name];
      if (group) {
        var parent = plan.parent[group];
        if (plan.combined.has(parent)) addGroup(parent);
        addGroup(group);
      } else {
        items.push({ kind: "node", name: name, key: "node:" + name, node: node, groupOf: groupOf });
      }
    });
    positioned.sort(function (a, b) { return a.index - b.index; }).forEach(function (entry) {
      items.splice(entry.index, 0, entry.item);
    });
    if (includeHidden) return items;
    var hidden = new Set((state.config.global_config || {}).client_hidden || []);
    return items.filter(function (item) { return !hidden.has(item.key); });
  }

  function changeClientVisibility(key) {
    var gc = state.config.global_config;
    if (key) {
      var items = sortItems();
      var current = items.find(function (item) { return item.key === key; });
      if (items.length < 2 || !current) return;
      highlightSortTarget(current, false);
      gc.client_hidden = (gc.client_hidden || []).concat(key);
    } else {
      delete gc.client_hidden;
    }
    if (!markDirty()) return;
    renderSortPanel();
    var focus = $("sortPanel").querySelector(key ? ".sort-restore" : ".sort-item");
    if (focus) focus.focus({ preventScroll: true });
  }

  function applySortOrder(items, includeHidden) {
    var list = state.config.proxies;
    if (!Array.isArray(list) || !items.length) return false;
    var groupOf = items[0].groupOf || {};
    // 只重排可见位置，让隐藏项恢复时回到原来的位置。组合本身不重复移动原组的节点。
    var hidden = new Set((state.config.global_config || {}).client_hidden || []);
    var cursor = 0;
    var movedCombo = false;
    var ordered = includeHidden ? items : sortItems(true).map(function (item) { return hidden.has(item.key) ? item : items[cursor++]; });
    ordered.forEach(function (item, index) {
      if (!item.combined) return;
      var group = findVpsGroup(state.config.global_config.dual_protocol_groups, item.name);
      if (group && group.client_index !== index) {
        group.client_index = index;
        movedCombo = true;
      }
    });
    var next = [];
    ordered.forEach(function (item) {
      if (item.combined) return;
      if (item.kind === "node") {
        if (item.node && list.indexOf(item.node) >= 0) next.push(item.node);
        return;
      }
      list.forEach(function (node) {
        if (node && groupOf[String(node.name)] === item.name) next.push(node);
      });
    });
    // 兜底：任何没被条目覆盖的节点保持原相对顺序追加在后面，绝不丢节点。
    list.forEach(function (node) { if (next.indexOf(node) < 0) next.push(node); });
    var changed = next.some(function (node, index) { return node !== list[index]; });
    if (!changed && !movedCombo) return false;
    list.length = 0;
    Array.prototype.push.apply(list, next);
    if (!markDirty()) return false;
    refreshVpsViews();
    return true;
  }

  // 与网格的编辑锁一致：正在表单里编辑的节点（或包含它的 VPS 组）不能挪动。
  function sortItemLocked(item) {
    var index = editingNodeIndex();
    var node = index >= 0 ? state.config.proxies[index] : null;
    if (!node) return false;
    var name = String(node.name);
    var locked = item.kind === "node" ? item.node === node : item.groupOf[name] === item.name;
    if (locked) showToast("该节点正在编辑，请先保存或取消表单", "error");
    return locked;
  }

  function moveSortItem(key, targetKey, after) {
    var items = sortItems();
    var from = items.findIndex(function (item) { return item.key === key; });
    if (from < 0 || sortItemLocked(items[from])) return;
    var moved = items.splice(from, 1)[0];
    var to = targetKey === null ? items.length : items.findIndex(function (item) { return item.key === targetKey; });
    if (to < 0) return;
    items.splice(after ? to + 1 : to, 0, moved);
    applySortOrder(items);
  }

  function stepSortItem(key, direction) {
    var items = sortItems();
    var index = items.findIndex(function (item) { return item.key === key; });
    var target = index + direction;
    if (index < 0 || target < 0 || target >= items.length || sortItemLocked(items[index])) return;
    var moved = items.splice(index, 1)[0];
    items.splice(target, 0, moved);
    if (!applySortOrder(items)) return;
    // 面板已重建：把焦点还给同一条目的按钮，键盘可以连续移动；到头时换成另一个方向。
    var row = $("sortPanel").querySelector('.sort-item[data-sort-key="' + cssEscape(key) + '"]');
    if (!row) return;
    var button = row.querySelector('[data-sort-step="' + direction + '"]');
    if (!button || button.disabled) button = row.querySelector('[data-sort-step="' + (-direction) + '"]');
    if (button && !button.disabled) button.focus();
  }

  function highlightSortTarget(item, on) {
    var selector = item.kind === "vps"
      ? '#vpsPanel .vps-card[data-card="' + cssEscape(item.name) + '"]'
      : '#nodeGrid .node-card[data-node-name="' + cssEscape(item.name) + '"]';
    var target = document.querySelector(selector);
    if (target) target.classList.toggle("sort-hl", on);
    return target;
  }

  function cssEscape(value) {
    return window.CSS && CSS.escape ? CSS.escape(value) : String(value).replace(/["\\]/g, "\\$&");
  }

  function renderSortPanel() {
    var panel = $("sortPanel");
    if (!panel) return;
    var items = sortItems();
    sortDrag = null;
    var hiddenCount = ((state.config.global_config || {}).client_hidden || []).length;
    panel.hidden = state.loading || (items.length < 2 && !hiddenCount);
    var toggle = $("sortToggleBtn");
    if (toggle) toggle.hidden = panel.hidden;
    clearElement(panel);
    if (panel.hidden) {
      setSortDrawer(false);
      return;
    }
    var head = document.createElement("div");
    head.className = "sort-head";
    appendText(head, "客户端顺序", "sort-title");
    var restore = makeButton("一键恢复", "chip-btn sort-restore", function () { changeClientVisibility(); });
    restore.disabled = !hiddenCount;
    restore.title = hiddenCount ? "恢复已删除的 " + hiddenCount + " 个客户端入口" : "没有已删除的入口";
    head.appendChild(restore);
    var close = makeButton("×", "chip-btn sort-close", function () { setSortDrawer(false); });
    close.setAttribute("aria-label", "收起排序窗口");
    head.appendChild(close);
    panel.appendChild(head);
    appendText(panel, hiddenCount ? "已移除 " + hiddenCount + " 个入口，节点和分组仍保留" :
      "拖动排序，删除仅移除客户端入口", "sort-desc").setAttribute("role", "status");
    var list = document.createElement("ol");
    list.className = "sort-list";
    items.forEach(function (item, index) {
      var row = document.createElement("li");
      row.className = "sort-item" + (item.kind === "vps" ? " is-vps" : "");
      row.draggable = true;
      row.tabIndex = 0;
      row.title = "点击定位到卡片，拖动调整顺序";
      row.dataset.sortKey = item.key;
      appendText(row, String(index + 1), "sort-no");
      appendText(row, "⋮⋮", "sort-grip").setAttribute("aria-hidden", "true");
      appendText(row, item.name, "sort-name").title = item.name;
      if (item.combined) appendText(row, "组合", "sort-tag combo");
      else appendText(row, item.kind === "vps" ? "VPS" : "单", item.kind === "vps" ? "sort-tag vps" : "sort-tag single");
      var up = makeButton("↑", "sort-step", null);
      up.dataset.sortStep = "-1";
      up.disabled = index === 0;
      up.setAttribute("aria-label", "把 " + item.name + " 上移一位");
      var down = makeButton("↓", "sort-step", null);
      down.dataset.sortStep = "1";
      down.disabled = index === items.length - 1;
      down.setAttribute("aria-label", "把 " + item.name + " 下移一位");
      row.appendChild(up);
      row.appendChild(down);
      var remove = makeButton("删除", "sort-step sort-remove", null);
      remove.disabled = items.length < 2;
      remove.title = remove.disabled ? "至少保留一个客户端入口" : "只从客户端顺序删除，保留节点和分组";
      remove.setAttribute("aria-label", "从客户端顺序删除 " + item.name);
      row.appendChild(remove);
      list.appendChild(row);
    });
    panel.appendChild(list);
  }

  function setSortDrawer(open) {
    var panel = $("sortPanel");
    var toggle = $("sortToggleBtn");
    var wasOpen = !!(panel && panel.classList.contains("open"));
    if (panel) panel.classList.toggle("open", open);
    if (toggle) toggle.setAttribute("aria-expanded", open ? "true" : "false");
    if (open && !wasOpen && panel) {
      var first = panel.querySelector(".sort-item");
      if (first) first.focus();
    } else if (!open && wasOpen && toggle && panel.contains(document.activeElement)) {
      toggle.focus();
    }
  }

  function sortItemByKey(key) {
    return sortItems().find(function (item) { return item.key === key; }) || null;
  }

  function bindSortPanel() {
    var panel = $("sortPanel");
    if (!panel) return;
    var toggle = $("sortToggleBtn");
    if (toggle) toggle.addEventListener("click", function (event) {
      event.stopPropagation();
      setSortDrawer(!panel.classList.contains("open"));
    });
    // 抽屉：Esc 或点外部收起。
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && panel.classList.contains("open")) setSortDrawer(false);
    });
    document.addEventListener("click", function (event) {
      // 用派发时的路径判断：点 ↑↓ 会重建面板，事件冒泡到这里时按钮已脱离文档。
      var path = event.composedPath ? event.composedPath() : [event.target];
      if (panel.classList.contains("open") && path.indexOf(panel) < 0) setSortDrawer(false);
    });
    panel.addEventListener("keydown", function (event) {
      if (event.key !== "Enter" || !event.target.classList || !event.target.classList.contains("sort-item")) return;
      event.preventDefault();
      event.target.click();
    });
    panel.addEventListener("click", function (event) {
      var step = event.target.closest("[data-sort-step]");
      var row = event.target.closest(".sort-item");
      if (!row) return;
      if (event.target.closest(".sort-remove")) {
        changeClientVisibility(row.dataset.sortKey);
        return;
      }
      if (step) {
        stepSortItem(row.dataset.sortKey, Number(step.dataset.sortStep));
        return;
      }
      var item = sortItemByKey(row.dataset.sortKey);
      if (state.nodeQuery) {
        clearNodeSearch();
        renderNodes();
      }
      var target = item && highlightSortTarget(item, true);
      if (target && target.scrollIntoView) target.scrollIntoView({ behavior: "smooth", block: "center" });
      if (target) window.setTimeout(function () { target.classList.remove("sort-hl"); }, 1200);
    });
    panel.addEventListener("mouseover", function (event) {
      var row = event.target.closest(".sort-item");
      if (!row || row.contains(event.relatedTarget)) return;
      var item = sortItemByKey(row.dataset.sortKey);
      if (item) highlightSortTarget(item, true);
    });
    panel.addEventListener("mouseout", function (event) {
      var row = event.target.closest(".sort-item");
      if (!row || row.contains(event.relatedTarget)) return;
      document.querySelectorAll(".sort-hl").forEach(function (item) { item.classList.remove("sort-hl"); });
    });
    panel.addEventListener("dragstart", function (event) {
      var row = event.target.closest && event.target.closest(".sort-item");
      if (!row) return;
      sortDrag = row.dataset.sortKey;
      row.classList.add("dragging");
      if (event.dataTransfer) {
        event.dataTransfer.effectAllowed = "move";
        event.dataTransfer.setData("text/plain", sortDrag);
      }
    });
    panel.addEventListener("dragover", function (event) {
      var row = event.target.closest && event.target.closest(".sort-item");
      if (!row || !sortDrag) return;
      event.preventDefault();
      var after = event.clientY > row.getBoundingClientRect().top + row.offsetHeight / 2;
      panel.querySelectorAll(".drop-before, .drop-after").forEach(function (item) {
        item.classList.remove("drop-before");
        item.classList.remove("drop-after");
      });
      row.classList.add(after ? "drop-after" : "drop-before");
    });
    panel.addEventListener("drop", function (event) {
      var row = event.target.closest && event.target.closest(".sort-item");
      var key = sortDrag;
      sortDrag = null;
      if (!row || !key) return;
      event.preventDefault();
      var after = event.clientY > row.getBoundingClientRect().top + row.offsetHeight / 2;
      if (row.dataset.sortKey !== key) moveSortItem(key, row.dataset.sortKey, after);
      else renderSortPanel();
    });
    panel.addEventListener("dragend", function () {
      sortDrag = null;
      panel.querySelectorAll(".dragging, .drop-before, .drop-after").forEach(function (item) {
        item.classList.remove("dragging");
        item.classList.remove("drop-before");
        item.classList.remove("drop-after");
      });
    });
  }

  // 拖拽排序（对齐 V1）：事件委托在 #nodeGrid 上，基于卡片 data-index 的真实索引交换，
  // 筛选状态下也可用；正在编辑的节点不可拖动。
  function nodeCardFromEvent(event) {
    var target = event.target;
    var card = target && target.closest ? target.closest(".node-card") : null;
    var grid = $("nodeGrid");
    return card && grid && grid.contains(card) ? card : null;
  }

  function initNodeDragEvents() {
    var grid = $("nodeGrid");
    if (!grid) return;
    grid.addEventListener("dragstart", function (event) {
      var card = nodeCardFromEvent(event);
      if (!card) return;
      var index = Number(card.dataset.index);
      if (card.classList.contains("editing") || index === editingNodeIndex()) {
        event.preventDefault();
        return;
      }
      dragState.fromIndex = index;
      card.classList.add("dragging");
      if (event.dataTransfer) {
        event.dataTransfer.effectAllowed = "move";
        event.dataTransfer.setData("text/plain", String(index));
      }
    });
    grid.addEventListener("dragend", function (event) {
      var card = nodeCardFromEvent(event);
      if (card) card.classList.remove("dragging");
      grid.querySelectorAll(".node-card.drop-target, .node-card.dragging").forEach(function (item) {
        item.classList.remove("drop-target");
        item.classList.remove("dragging");
      });
      dragState.fromIndex = null;
    });
    grid.addEventListener("dragover", function (event) {
      var card = nodeCardFromEvent(event);
      if (!card) return;
      var index = Number(card.dataset.index);
      if (dragState.fromIndex === null || dragState.fromIndex === index) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = "move";
      card.classList.add("drop-target");
    });
    grid.addEventListener("dragleave", function (event) {
      var card = nodeCardFromEvent(event);
      if (card) card.classList.remove("drop-target");
    });
    grid.addEventListener("drop", function (event) {
      var card = nodeCardFromEvent(event);
      if (!card) return;
      event.preventDefault();
      card.classList.remove("drop-target");
      var index = Number(card.dataset.index);
      if (dragState.fromIndex === null || dragState.fromIndex === index) return;
      moveNodeTo(dragState.fromIndex, index);
    });
  }

  // 正在表单中编辑的节点不允许排序/删除（按钮已禁用，这里再兜底一次）。
  function rejectIfEditing(index) {
    if (index !== editingNodeIndex() || index < 0) return false;
    showToast("该节点正在编辑，请先保存或取消表单", "error");
    return true;
  }

  function changeNodeOrder(index, direction) {
    var next = index + direction;
    // 开启双协议回落时，已入组的节点在网格里是隐藏的：跳过它们，与相邻的可见单节点交换。
    var assigned = dualProtocolView().assigned;
    while (next >= 0 && next < state.config.proxies.length &&
           state.config.proxies[next] && assigned[String(state.config.proxies[next].name)]) {
      next += direction;
    }
    if (next < 0 || next >= state.config.proxies.length) return;
    if (rejectIfEditing(index)) return;
    var list = state.config.proxies;
    var current = list[index];
    list[index] = list[next];
    list[next] = current;
    if (!markDirty()) return;
    renderNodes();
  }

  // 拖拽排序：把 from 移动到 to（跨任意距离），保持其余节点相对顺序。
  var dragState = { fromIndex: null };
  function moveNodeTo(from, to) {
    var list = state.config.proxies;
    if (from === to || from < 0 || to < 0 || from >= list.length || to >= list.length) return;
    if (rejectIfEditing(from)) return;
    var moved = list.splice(from, 1)[0];
    list.splice(to, 0, moved);
    if (!markDirty()) return;
    renderNodes();
    showToast("节点顺序已更新", "info");
  }

  function deleteNode(index) {
    var node = state.config.proxies[index];
    if (!node) return;
    if (rejectIfEditing(index)) return;
    if (!window.confirm("确定删除节点“" + String(node.name || "") + "”？")) return;
    state.config.proxies.splice(index, 1);
    updateHiddenKey("node:" + node.name);
    if (!markDirty()) return;
    renderNodes();
    renderStats();
    showToast("节点已从草稿移除", "info");
  }

  async function importNodes() {
    var input = $("importInput");
    var value = input ? input.value.trim() : "";
    if (!value) {
      showToast("请输入要导入的内容", "error");
      return;
    }
    var button = $("importBtn");
    var epoch = state.authEpoch;
    if (button) button.disabled = true;
    try {
      var body = {
        mode: state.importMethod,
        content: state.importMethod === "url" ? "" : value,
        url: state.importMethod === "url" ? value : "",
        name: state.importMethod === "url" ? "远程订阅" : (state.importMethod === "share" ? "分享链接" : "YAML 导入"),
        existing_proxies: clone(state.config.proxies),
        on_conflict: importReplaceChecked() ? "replace" : "skip"
      };
      var result = await apiRequest("/api/import", { method: "POST", body: body });
      if (isStale(epoch)) return;
      if (stableStringify(body.existing_proxies) !== stableStringify(state.config.proxies)) {
        showToast("导入期间节点列表已变化，请确认后重新导入", "error");
        return;
      }
      var incoming = Array.isArray(result.proxies) ? result.proxies : [];
      var replacing = Array.isArray(result.replaced_proxies) ? result.replaced_proxies : [];
      var skipped = Array.isArray(result.skipped) ? result.skipped.length : 0;
      var warnings = Array.isArray(result.warnings) ? result.warnings.length : 0;
      var summary = "本次导入 " + incoming.length + " 个节点；覆盖 " + replacing.length + " 个；跳过 " + skipped + " 个；警告 " + warnings + " 条";
      if (!incoming.length && !replacing.length) {
        // 全部重名时不创建空来源、不改动草稿，保留输入便于勾选覆盖后重试。
        setText("importSummary", summary);
        renderImportMessages(result);
        showToast("没有新增节点，已跳过 " + skipped + " 个同名节点", "info");
        return;
      }
      var emptiedSourceIds = applyReplacedProxies(replacing);
      state.config.proxies = state.config.proxies.concat(incoming);
      if (result.source && isObject(result.source)) {
        var sources = Array.isArray(state.config.import_sources) ? state.config.import_sources : [];
        sources = sources.filter(function (source) { return emptiedSourceIds.indexOf(source.id) < 0; });
        var existing = sources.findIndex(function (source) { return source.id === result.source.id; });
        if (existing >= 0) sources[existing] = clone(result.source);
        else sources.push(clone(result.source));
        state.config.import_sources = sources;
      }
      if (!markDirty()) return;
      await flushDraftSave();
      if (isStale(epoch)) return;
      if (input) input.value = "";
      resetImportReplace();
      // 保存回包已刷新派生信息；这里只渲染节点相关区域（新卡片才播放入场动画）。
      renderBlock("nodes");
      renderStats();
      renderImport();
      setText("importSummary", summary);
      if (warnings) showToast("导入完成，存在 " + warnings + " 条警告", "info");
      else showToast("导入完成，新增 " + incoming.length + " 个，覆盖 " + replacing.length + " 个节点", "info");
      renderImportMessages(result);
    } catch (error) {
      if (isStale(epoch)) return;
      displayApiError(error, "导入失败");
    } finally {
      if (button) button.disabled = false;
    }
  }

  function importReplaceChecked() {
    var box = $("importReplace");
    return Boolean(box && box.checked);
  }

  // 就地替换同名节点，顺序不变，策略组按名称引用也就不会失效。
  // 返回替换后不再有节点的旧来源 id，这些来源要从列表里去掉。
  function applyReplacedProxies(replacing) {
    var byName = Object.create(null);
    replacing.forEach(function (node) { byName[String(node.name)] = node; });
    var oldSourceIds = [];
    state.config.proxies = state.config.proxies.map(function (node) {
      var replacement = byName[String(node.name)];
      if (!replacement) return node;
      if (node._source_id) oldSourceIds.push(node._source_id);
      return replacement;
    });
    return oldSourceIds.filter(function (id, index) {
      return oldSourceIds.indexOf(id) === index && !state.config.proxies.some(function (node) { return node._source_id === id; });
    });
  }

  // onekey `x export` 的内容首行带标记：同一台 VPS 重新导出后默认覆盖更新。
  // 用户手动改过勾选后不再自动改动。
  function syncImportReplaceDefault() {
    var input = $("importInput");
    var box = $("importReplace");
    if (!input || !box || box.dataset.userSet === "true") return;
    box.checked = input.value.indexOf("# onekey-export") >= 0;
  }

  function resetImportReplace() {
    var box = $("importReplace");
    if (!box) return;
    box.checked = false;
    delete box.dataset.userSet;
  }

  function renderImportMessages(result) {
    var box = $("importMessages");
    if (!box) return;
    clearElement(box);
    var skipped = Array.isArray(result && result.skipped) ? result.skipped : [];
    var warnings = Array.isArray(result && result.warnings) ? result.warnings : [];
    if (!skipped.length && !warnings.length) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    if (skipped.length) appendText(box, "跳过重复节点：" + skipped.join("、"), "status-note");
    if (warnings.length) appendText(box, "导入警告：" + warnings.join("；"), "status-note");
  }

  function addRule() {
    var type = $("ruleType");
    var value = $("ruleValue");
    var target = $("ruleTarget");
    if (!type || !target) return;
    var targetValue = String(target.value || "").trim();
    if (!targetValue) {
      showToast("请填写目标策略", "error");
      return;
    }
    if (targetValue.indexOf(",") >= 0) {
      showToast("目标策略不能包含逗号", "error");
      return;
    }
    var editing = state.ruleEditIndex;
    var rules = state.config.custom_rules;
    // MATCH 是兜底规则，固定两段 MATCH,target，没有也不需要规则值；只保留一条，由新值替换旧值。
    if (type.value === "MATCH") {
      var kept = rules.filter(function (raw, index) { return index !== editing && !isMatchRule(raw); });
      kept.push("MATCH," + targetValue);
      state.config.custom_rules = kept;
    } else {
      var ruleValue = value ? value.value.trim() : "";
      if (!ruleValue) {
        showToast("请填写规则值", "error");
        return;
      }
      // AND/OR/NOT 这类逻辑规则的值本身带逗号，其余类型出现逗号会被拆错字段。
      if (ruleValue.indexOf(",") >= 0 && !/^(AND|OR|NOT|SUB-RULE)$/.test(type.value)) {
        showToast("规则值不能包含逗号", "error");
        return;
      }
      var noResolve = $("ruleNoResolve");
      var raw = type.value + "," + ruleValue + "," + targetValue + (noResolve && noResolve.checked ? ",no-resolve" : "");
      if (rules.some(function (item, index) { return index !== editing && String(item) === raw; })) {
        showToast("这条规则已经存在", "error");
        return;
      }
      if (editing !== null) rules[editing] = raw;
      else rules.push(raw);
    }
    state.ruleEditIndex = null;
    if (!markDirty()) return;
    if (value) value.value = "";
    if ($("ruleNoResolve")) $("ruleNoResolve").checked = false;
    // 清空 lastType，让同一 IP 类型的下一条规则重新默认勾选 no-resolve。
    type.dataset.lastType = "";
    updateRuleForm();
    renderRules();
    renderStats();
  }

  function changeRuleSource(value) {
    state.config.selected_rule_type = value;
    if (!markDirty()) return;
    renderRuleSource();
  }

  function updateGlobalActionButtons() {
    ["modeDesktopBtn", "modeRouterBtn", "presetDesktopBtn", "presetRouterBtn"].forEach(function (id) {
      var button = $(id);
      if (button) button.disabled = state.globalSaving || state.saveInFlight;
    });
  }

  async function setMode(router) {
    if (state.globalSaving || state.saveInFlight) return;
    var epoch = state.authEpoch;
    state.globalSaving = true;
    updateGlobalActionButtons();
    var config = state.config.global_config;
    config.generation_profile = router ? "openclash-router" : "desktop-full";
    config.is_desktop = !router;
    if (!markDirty()) {
      state.globalSaving = false;
      updateGlobalActionButtons();
      return;
    }
    renderGlobalConfig();
    updateModeView();
    try {
      await flushDraftSave();
      if (!isStale(epoch)) showToast("生成模式已保存", "info");
    } catch (error) {
      if (!isStale(epoch)) displayApiError(error, "生成模式保存失败");
    } finally {
      if (!isStale(epoch)) state.globalSaving = false;
      updateGlobalActionButtons();
    }
  }

  function updateModeView() {
    var config = state.config.global_config || {};
    var router = config.generation_profile === "openclash-router" || config.is_desktop === false;
    var modeSwitch = $("modeSwitch");
    if (modeSwitch) modeSwitch.classList.toggle("router", router);
    setText("modeDesc", router ? "DNS、TUN、嗅探由 OpenClash 接管，YAML 只输出节点、策略组和规则，相关设置已隐藏。" : "YAML 自带 DNS、TUN、嗅探等完整设置，导入客户端即可使用。");
  }

  async function applyPreset(key) {
    if (state.globalSaving || state.saveInFlight) return;
    var source = state.dnsPresets && Object.keys(state.dnsPresets).length ? state.dnsPresets : state.presets;
    var preset = source && source[key];
    if (!isObject(preset)) {
      showToast("后端未提供该预设", "error");
      return;
    }
    // 预设必须连同生成模式一起落盘：config_builder 以 is_desktop 反推 profile 并
    // 门控 DNS/TUN 输出，只 merge 预设字段会让跨模式点击后 TUN/DNS 静默失效。
    preset = clone(preset);
    if (key === "full_client") {
      preset.is_desktop = true;
      preset.generation_profile = "desktop-full";
      preset.target_mode_user_selected = true;
    } else if (key === "openclash_router") {
      preset.is_desktop = false;
      preset.generation_profile = "openclash-router";
      preset.target_mode_user_selected = true;
    }
    var epoch = state.authEpoch;
    state.globalSaving = true;
    updateGlobalActionButtons();
    state.config.global_config = Object.assign({}, state.config.global_config, clone(preset));
    if (!markDirty()) {
      state.globalSaving = false;
      updateGlobalActionButtons();
      return;
    }
    renderGlobalConfig();
    updateModeView();
    try {
      await flushDraftSave();
      if (!isStale(epoch)) showToast("推荐配置已应用", "info");
    } catch (error) {
      if (!isStale(epoch)) displayApiError(error, "推荐配置保存失败");
    } finally {
      if (!isStale(epoch)) state.globalSaving = false;
      updateGlobalActionButtons();
    }
  }

  function renderChecks(checks) {
    var box = $("checkResults");
    if (!box) return;
    clearElement(box);
    var list = Array.isArray(checks) ? checks : [];
    if (!list.length) {
      var empty = document.createElement("div");
      empty.className = "check-empty";
      empty.textContent = "尚未校验，点击“校验草稿”开始";
      box.appendChild(empty);
      box.classList.add("show");
      return;
    }
    box.classList.add("show");
    list.forEach(function (check) {
      var item = document.createElement("div");
      item.className = "check-item " + (check.status === "ok" ? "ok" : (check.status === "warn" ? "warn" : "error"));
      var icon = document.createElement("span");
      icon.className = "icon-circle";
      icon.textContent = check.status === "ok" ? "✓" : (check.status === "warn" ? "!" : "×");
      item.appendChild(icon);
      appendText(item, check.label || "检查", "");
      appendText(item, check.detail || "", "detail");
      box.appendChild(item);
    });
  }

  // 最近一次写入 #yamlCode 的 YAML 文本；相同内容不重复构建。
  var renderedYamlText = null;

  function renderValidation(payload) {
    var meta = $("validationStats");
    var warningBox = $("validationWarnings");
    var yamlWrap = $("yamlWrap");
    var yamlCode = $("yamlCode");
    var diff = $("publishDiff");
    if (!payload) {
      setText("validationStatus", "尚未校验");
      setText("runtimeMihomo", "mihomo 尚未校验");
      renderChecks([]);
      if (meta) clearElement(meta);
      if (warningBox) { clearElement(warningBox); warningBox.hidden = true; }
      if (yamlWrap) yamlWrap.classList.remove("show");
      if (yamlCode) clearElement(yamlCode);
      renderedYamlText = null;
      setText("yamlMeta", "", "");
      if (diff) { diff.textContent = ""; diff.classList.remove("show"); }
      updatePublishButton();
      return;
    }
    renderChecks(payload.checks || []);
    if (meta) {
      clearElement(meta);
      var stats = payload.stats || payload.statistics || {};
      Object.keys(stats).forEach(function (key) {
        var cell = document.createElement("div");
        cell.className = "meta-cell";
        appendText(cell, key, "meta-label");
        appendText(cell, stats[key], "meta-value");
        meta.appendChild(cell);
      });
    }
    if (warningBox) {
      clearElement(warningBox);
      var warnings = Array.isArray(payload.warnings) ? payload.warnings : [];
      warningBox.hidden = !warnings.length;
      warnings.forEach(function (warning) { appendText(warningBox, "提示：" + warning, "status-note"); });
    }
    if (yamlWrap && yamlCode && typeof payload.yaml === "string" && payload.yaml) {
      yamlWrap.classList.add("show");
      // YAML 内容不变时不重建；变化时只生成“行号列 + 正文列”两个文本节点，而不是每行一组元素。
      if (renderedYamlText !== payload.yaml || !yamlCode.firstChild) {
        var lineCount = payload.yaml.split("\n").length;
        var numbers = new Array(lineCount);
        for (var lineIndex = 0; lineIndex < lineCount; lineIndex += 1) numbers[lineIndex] = String(lineIndex + 1);
        var block = document.createElement("div");
        block.className = "yaml-block";
        // 复用 .yaml-line 的排版（flex + pre），但不挂 .yaml-line 类，避免整块触发逐行悬停高亮。
        block.style.cssText = "display:flex;padding:0 18px;white-space:pre";
        appendText(block, numbers.join("\n"), "ln");
        appendText(block, payload.yaml, "yaml-text");
        clearElement(yamlCode);
        yamlCode.appendChild(block);
        renderedYamlText = payload.yaml;
      }
      setText("yamlMeta", String(new TextEncoder().encode(payload.yaml).byteLength) + " bytes");
    }
    if (diff) {
      var publishDiff = payload.publish_diff || payload.diff;
      var diffText = "";
      if (publishDiff && typeof publishDiff === "object") {
        diffText = publishDiff.unified || (publishDiff.has_changes ? "草稿与已发布配置存在差异。" : "草稿与已发布配置没有差异。");
        var added = Array.isArray(publishDiff.added_proxies) ? publishDiff.added_proxies : [];
        var removed = Array.isArray(publishDiff.removed_proxies) ? publishDiff.removed_proxies : [];
        if (added.length) diffText = "新增节点：" + added.join("、") + "\n移除节点：" + (removed.length ? removed.join("、") : "无") + "\n\n" + diffText;
        else if (removed.length) diffText = "移除节点：" + removed.join("、") + "\n\n" + diffText;
      } else if (publishDiff) diffText = String(publishDiff);
      diff.textContent = diffText;
      diff.classList.toggle("show", Boolean(diffText));
    }
    var kernelStatus = payload.mihomo && payload.mihomo.status;
    var kernelLabels = {
      passed: "校验通过", skipped: "已跳过校验", failed: "校验失败", missing: "内核缺失", timeout: "校验超时"
    };
    setText("runtimeMihomo", "mihomo " + (kernelLabels[kernelStatus] || "未完成校验"));
    var okText = kernelStatus === "skipped" ? "结构检查通过，已跳过 mihomo 内核校验" : "校验通过，可选择发布";
    setText("validationStatus", payload.ok ? okText : "校验未通过，请查看检查项");
    updatePublishButton();
  }

  function currentValidation() {
    return Boolean(
      state.validation &&
      state.validation.ok === true &&
      state.validatedGeneration === state.dirtyGeneration &&
      state.validatedSignature
    );
  }

  function updatePublishButton() {
    var button = $("publishBtn");
    if (!button) return;
    button.disabled = state.publishInFlight || state.validateInFlight || !currentValidation();
    setText("publishGuard", currentValidation() ? "当前草稿与最近一次校验一致。" : "发布需要先校验当前未修改草稿。");
  }

  async function validateDraft() {
    if (state.validateInFlight || state.publishInFlight) return;
    if (state.draftCorrupted && !state.draftCorruptionAcknowledged) {
      showToast("校验会保存草稿。请先备份或恢复数据库，再编辑并确认是否覆盖。", "error");
      return;
    }
    state.validateInFlight = true;
    state.validation = null;
    state.validatedGeneration = -1;
    state.validatedSignature = "";
    renderValidation(null);
    var epoch = state.authEpoch;
    var button = $("validateBtn");
    if (button) { button.disabled = true; button.classList.add("loading"); }
    try {
      await flushDraftSave();
      if (isStale(epoch)) return;
      var generation = state.dirtyGeneration;
      var payload = await apiRequest("/api/validate", {
        method: "POST",
        body: draftPayload(),
        allowNotOk: true
      });
      if (isStale(epoch)) return;
      if (generation !== state.dirtyGeneration) {
        state.validation = null;
        state.validatedGeneration = -1;
        state.validatedSignature = "";
        renderValidation(null);
        showToast("校验响应对应旧草稿，请重新校验", "error");
        return;
      }
      state.validation = payload;
      state.validatedGeneration = payload.ok === true ? generation : -1;
      state.validatedSignature = payload.ok === true ? (payload.draft_signature || "") : "";
      // 校验回包按内容比对合并草稿（保留未变化部分的对象引用），只刷新受影响区域。
      var changedKeys = payload.config ? reconcileDraft(canonicalDraft(payload.config)) : {};
      var derived = updateServerFields(payload);
      refreshDerivedViews(changedKeys, derived, {});
      renderValidation(payload);
      showToast(payload.ok ? "校验完成，可单独发布" : "校验未通过，请查看检查项", payload.ok ? "info" : "error");
    } catch (error) {
      if (isStale(epoch)) return;
      var details = error && error.details;
      if (details && Array.isArray(details.checks)) {
        state.validation = details.validation || { ok: false, checks: details.checks };
        renderValidation(state.validation);
      }
      displayApiError(error, "校验失败");
    } finally {
      if (!isStale(epoch)) state.validateInFlight = false;
      if (button) { button.disabled = false; button.classList.remove("loading"); }
      updatePublishButton();
    }
  }

  async function publishDraft() {
    // 先置位并禁用按钮再 await 保存，防止重复点击在 flush 期间并发发布。
    if (state.publishInFlight) return;
    state.publishInFlight = true;
    var epoch = state.authEpoch;
    updatePublishButton();
    try {
      await flushDraftSave();
      if (isStale(epoch)) return;
      if (!currentValidation()) {
        showToast("请先校验当前未修改草稿", "error");
        return;
      }
      var generation = state.dirtyGeneration;
      var payload = await apiRequest("/api/publish", {
        method: "POST",
        body: draftPayload()
      });
      if (isStale(epoch)) return;
      if (generation !== state.dirtyGeneration) {
        showToast("发布完成，但本地已有更新草稿；请再次保存和校验", "info");
        scheduleDraftSave();
        return;
      }
      state.validation = payload;
      state.validatedGeneration = generation;
      state.validatedSignature = payload.draft_signature || state.validatedSignature;
      applyServerResponse(payload, generation);
      renderValidation(payload);
      showToast("发布完成，订阅状态已刷新", "info");
    } catch (error) {
      if (isStale(epoch)) return;
      var details = error && error.details;
      if (details && details.validation) {
        state.validation = null;
        state.validatedGeneration = -1;
        state.validatedSignature = "";
        renderValidation(null);
        renderValidation(details.validation);
      }
      else if (details && details.checks) renderChecks(details.checks);
      displayApiError(error, "发布失败");
    } finally {
      if (!isStale(epoch)) state.publishInFlight = false;
      updatePublishButton();
    }
  }

  function downloadYaml() {
    if (!state.validation || typeof state.validation.yaml !== "string" || !state.validation.yaml) {
      showToast("暂无已校验 YAML", "error");
      return;
    }
    var blob = new Blob([state.validation.yaml], { type: "text/yaml;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = "config.yaml";
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  async function copySubscription() {
    var url = state.subscription && state.subscription.url;
    if (!url) {
      showToast("暂无已发布订阅链接", "error");
      return;
    }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(url);
      else {
        var input = document.createElement("textarea");
        input.value = url;
        document.body.appendChild(input);
        input.select();
        document.execCommand("copy");
        input.remove();
      }
      showToast("订阅链接已复制", "info");
    } catch (error) {
      showToast("复制失败，请手动复制链接", "error");
    }
  }

  async function resetToken() {
    if (!window.confirm("确定重置订阅 Token 吗？旧链接会失效。")) return;
    var button = $("resetTokenBtn");
    var epoch = state.authEpoch;
    if (button) button.disabled = true;
    try {
      var payload = await apiRequest("/api/token/reset", { method: "POST" });
      if (isStale(epoch)) return;
      state.subscription = clone(payload.subscription || {});
      renderSubscription();
      renderStats();
      showToast("订阅 Token 已重置", "info");
    } catch (error) {
      if (isStale(epoch)) return;
      displayApiError(error, "Token 重置失败");
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function loadAdminUsers() {
    if (!state.user || state.user.is_admin !== true) return;
    if (state.adminLoading) return;
    var epoch = state.authEpoch;
    state.adminLoading = true;
    renderAdminPanel();
    try {
      var payload = await apiRequest("/api/users");
      if (isStale(epoch)) return;
      state.adminUsers = Array.isArray(payload.users) ? clone(payload.users) : [];
      state.adminLoaded = true;
    } catch (error) {
      if (isStale(epoch)) return;
      state.adminResult = error && error.message ? error.message : "用户列表加载失败";
      displayApiError(error, "用户列表加载失败");
    } finally {
      if (!isStale(epoch)) {
        state.adminLoading = false;
        renderAdminPanel();
      }
    }
  }

  async function createAdminUser(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var username = String(form.elements.username.value || "").trim();
    var password = String(form.elements.password.value || "");
    var isAdmin = Boolean(form.elements.is_admin.checked);
    if (!username || !password) {
      showToast("请输入用户名和密码", "error");
      return;
    }
    var epoch = state.authEpoch;
    state.adminLoading = true;
    renderAdminPanel();
    try {
      await apiRequest("/api/users/" + encodeURIComponent(username), {
        method: "POST",
        body: { password: password, is_admin: isAdmin }
      });
      if (isStale(epoch)) return;
      state.adminResult = "用户已创建：" + username;
      form.reset();
    } catch (error) {
      if (isStale(epoch)) return;
      state.adminResult = error && error.message ? error.message : "创建用户失败";
      displayApiError(error, "创建用户失败");
    } finally {
      if (!isStale(epoch)) {
        state.adminLoading = false;
        await loadAdminUsers();
      }
    }
  }

  async function toggleAdminUser(userId) {
    if (state.adminLoading) return;
    var epoch = state.authEpoch;
    state.adminLoading = true;
    renderAdminPanel();
    try {
      var payload = await apiRequest("/api/users/" + encodeURIComponent(String(userId)) + "/toggle", { method: "POST" });
      if (isStale(epoch)) return;
      state.adminResult = "用户状态已更新：" + (payload.is_enabled ? "启用" : "停用");
    } catch (error) {
      if (isStale(epoch)) return;
      state.adminResult = error && error.message ? error.message : "更新用户状态失败";
      displayApiError(error, "更新用户状态失败");
    } finally {
      if (!isStale(epoch)) {
        state.adminLoading = false;
        await loadAdminUsers();
      }
    }
  }

  async function resetAdminUserToken(userId) {
    if (state.adminLoading) return;
    var epoch = state.authEpoch;
    state.adminLoading = true;
    renderAdminPanel();
    try {
      var payload = await apiRequest("/api/users/" + encodeURIComponent(String(userId)) + "/reset-token", { method: "POST" });
      if (isStale(epoch)) return;
      state.adminResult = "临时订阅 URL：" + String(payload.subscription_url || (payload.subscription && payload.subscription.url) || "未返回") + "\nToken：" + String(payload.token || "未返回");
    } catch (error) {
      if (isStale(epoch)) return;
      state.adminResult = error && error.message ? error.message : "重置用户 Token 失败";
      displayApiError(error, "重置用户 Token 失败");
    } finally {
      if (!isStale(epoch)) {
        state.adminLoading = false;
        await loadAdminUsers();
      }
    }
  }

  async function deleteAdminUser(userId) {
    if (state.adminLoading || state.adminConfirmDelete === null) return;
    var epoch = state.authEpoch;
    state.adminLoading = true;
    renderAdminPanel();
    try {
      await apiRequest("/api/users/" + encodeURIComponent(String(userId)) + "/delete", { method: "POST" });
      if (isStale(epoch)) return;
      state.adminResult = "用户已删除";
      state.adminConfirmDelete = null;
    } catch (error) {
      if (isStale(epoch)) return;
      state.adminResult = error && error.message ? error.message : "删除用户失败";
      displayApiError(error, "删除用户失败");
    } finally {
      if (!isStale(epoch)) {
        state.adminLoading = false;
        await loadAdminUsers();
      }
    }
  }

  function renderAdminPanel() {
    var host = $("adminPanelHost");
    if (!host) return;
    clearElement(host);
    var isAdmin = Boolean(state.user && state.user.is_admin === true);
    host.hidden = !isAdmin;
    // 侧栏现在只放管理员面板：普通用户没有侧栏，主内容占满整行。
    if ($("layout")) $("layout").classList.toggle("no-sidebar", !isAdmin);
    if ($("sidebarToggle")) $("sidebarToggle").hidden = !isAdmin;
    if (!isAdmin) {
      blockRendered("admin");
      return;
    }
    var card = document.createElement("div");
    card.className = "sp-card";
    var head = document.createElement("div");
    head.className = "sp-title";
    head.textContent = "管理员用户";
    var refresh = makeButton(state.adminLoading ? "加载中…" : "刷新用户", "btn btn-ghost", loadAdminUsers);
    refresh.disabled = state.adminLoading;
    head.appendChild(refresh);
    card.appendChild(head);
    var form = document.createElement("form");
    form.id = "adminCreateForm";
    form.className = "admin-form";
    var username = rulesetField(form, "adminUsername", "用户名", "text", "");
    username.name = "username";
    var password = rulesetField(form, "adminPassword", "初始密码", "password", "");
    password.name = "password";
    enhancePasswordInput(password);
    var adminField = document.createElement("div");
    adminField.className = "field field-wide";
    var adminLabel = document.createElement("label");
    adminLabel.className = "f-check";
    var adminCheckbox = document.createElement("input");
    adminCheckbox.id = "adminIsAdmin";
    adminCheckbox.name = "is_admin";
    adminCheckbox.type = "checkbox";
    adminLabel.htmlFor = "adminIsAdmin";
    adminLabel.appendChild(adminCheckbox);
    appendText(adminLabel, " 创建为管理员", "");
    adminField.appendChild(adminLabel);
    form.appendChild(adminField);
    var actions = document.createElement("div");
    actions.className = "admin-actions field-wide";
    var create = makeButton("创建用户", "btn btn-primary", null);
    create.type = "submit";
    create.disabled = state.adminLoading;
    actions.appendChild(create);
    form.appendChild(actions);
    form.addEventListener("submit", createAdminUser);
    card.appendChild(form);
    var list = document.createElement("div");
    list.className = "admin-list phase2-section";
    if (!state.adminLoaded && !state.adminLoading) {
      var prompt = document.createElement("div");
      prompt.className = "phase2-empty";
      prompt.textContent = "点击刷新用户读取管理员列表。";
      list.appendChild(prompt);
    } else if (!state.adminUsers.length && !state.adminLoading) {
      var empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "暂无用户记录。";
      list.appendChild(empty);
    }
    state.adminUsers.forEach(function (user) {
      var row = document.createElement("div");
      row.className = "admin-row";
      var main = document.createElement("div");
      main.className = "admin-row-main";
      var name = document.createElement("div");
      name.className = "admin-name";
      name.textContent = String(user.username || "");
      main.appendChild(name);
      var meta = document.createElement("div");
      meta.className = "admin-meta";
      meta.textContent = (user.is_admin ? "管理员" : "普通用户") + " · " + (user.is_enabled ? "已启用" : "已停用");
      main.appendChild(meta);
      row.appendChild(main);
      var rowActions = document.createElement("div");
      rowActions.className = "admin-row-actions";
      var toggle = makeButton(user.is_enabled ? "停用" : "启用", "chip-btn", function () { toggleAdminUser(user.id); });
      toggle.disabled = state.adminLoading;
      rowActions.appendChild(toggle);
      var reset = makeButton("重置 Token", "chip-btn", function () { resetAdminUserToken(user.id); });
      reset.disabled = state.adminLoading;
      rowActions.appendChild(reset);
      var remove = makeButton("删除", "chip-btn danger", function () {
        state.adminConfirmDelete = user.id;
        renderAdminPanel();
      });
      remove.disabled = state.adminLoading;
      rowActions.appendChild(remove);
      row.appendChild(rowActions);
      list.appendChild(row);
      if (state.adminConfirmDelete === user.id) {
        var confirm = document.createElement("div");
        confirm.className = "admin-confirm";
        confirm.textContent = "确认删除用户“" + String(user.username || "") + "”？此操作不可恢复。";
        var confirmActions = document.createElement("div");
        confirmActions.className = "admin-actions";
        confirmActions.appendChild(makeButton("确认删除", "btn btn-ghost danger", function () { deleteAdminUser(user.id); }));
        confirmActions.appendChild(makeButton("取消", "btn btn-ghost", function () { state.adminConfirmDelete = null; renderAdminPanel(); }));
        confirm.appendChild(confirmActions);
        list.appendChild(confirm);
      }
    });
    card.appendChild(list);
    if (state.adminResult) {
      var result = document.createElement("div");
      result.className = "admin-result";
      result.textContent = state.adminResult;
      card.appendChild(result);
    }
    host.appendChild(card);
    blockRendered("admin");
  }

  // ============ 区块级脏检查 ============
  // 每个区块有签名（决定它渲染结果的输入）；签名未变则跳过。step 非 0 的区块只在其步骤可见时渲染，
  // 否则标记待渲染，切换到该步骤或浏览器空闲时再补。containers 内有焦点时延后到焦点离开再重建，
  // 避免打断输入。各 render 函数结束时调用 blockRendered 记录签名，因此直接调用 render 函数
  // （用户操作后的局部刷新）也会同步签名。
  var BLOCKS = {
    nodes: {
      step: 2,
      signature: function () {
        var proxies = Array.isArray(state.config.proxies) ? state.config.proxies : [];
        var form = state.nodeForm || {};
        return [
          objectId(proxies),
          proxies.map(objectId).join(","),
          state.nodeQuery,
          form.open ? String(form.index) + objectId(form.ref) : "-",
          state.loading,
          JSON.stringify(dualProtocolView().groups),
          JSON.stringify((state.config.global_config || {}).client_hidden),
          dualProtocolView().enabled
        ].join("|");
      },
      render: function () { renderNodes(); }
    },
    vps: {
      step: 2,
      containers: ["vpsPanel"],
      signature: function () {
        var gc = state.config.global_config || {};
        var proxies = Array.isArray(state.config.proxies) ? state.config.proxies : [];
        return JSON.stringify([
          gc.dual_protocol_fallback === true,
          gc.dual_protocol_priority,
          gc.dual_protocol_groups === undefined ? null : gc.dual_protocol_groups,
          proxies.map(function (node) { return node ? [node.name, node.type, node.server, node.ip, node.port] : null; }),
          state.dualSuggestions,
          state.loading
        ]);
      },
      render: function () { renderVpsPanel(); }
    },
    rules: {
      step: 3,
      signature: function () {
        var rules = Array.isArray(state.config.custom_rules) ? state.config.custom_rules : [];
        return rules.join("\u0002") + "|" + targetOptions().key;
      },
      render: function () { renderRules(); }
    },
    ruleSource: {
      step: 3,
      containers: ["providerTargetsPanel", "ruleSource"],
      signature: function () {
        var sourceKey = selectedProviderSource();
        var overrides = sourceKey ? state.config.global_config[sourceKey + "_provider_targets"] : null;
        return [
          state.config.selected_rule_type,
          objectId(state.ruleCatalog),
          JSON.stringify(overrides === undefined ? null : overrides),
          targetOptions().key
        ].join("|");
      },
      render: function () { renderRuleSource(); }
    },
    rulesets: {
      step: 3,
      containers: ["rulesetPanel"],
      signature: function () { return JSON.stringify(state.config.custom_rule_providers || {}) + "|" + state.rulesetMode; },
      render: function () { renderRulesets(); }
    },
    global: {
      step: 3,
      // 无签名：schema 不变时 renderGlobalConfig 只就地刷新变化的控件，开销很小。
      signature: null,
      render: function (force) { renderGlobalConfig(Boolean(force)); }
    },
    admin: {
      step: 0,
      containers: ["adminPanelHost"],
      signature: function () {
        return [
          Boolean(state.user && state.user.is_admin === true),
          objectId(state.adminUsers),
          state.adminLoading,
          state.adminLoaded,
          state.adminConfirmDelete,
          state.adminResult
        ].join("|");
      },
      render: function () { renderAdminPanel(); }
    }
  };
  var blockMeta = {};
  Object.keys(BLOCKS).forEach(function (name) { blockMeta[name] = { sig: undefined, dirty: false }; });

  function blockRendered(name) {
    var block = BLOCKS[name];
    var meta = blockMeta[name];
    if (!block || !meta) return;
    meta.sig = block.signature ? block.signature() : null;
    meta.dirty = false;
  }

  // options.force：无视签名/步骤/焦点立即渲染；options.allowHidden：允许渲染非当前步骤（空闲补渲染用）。
  function renderBlock(name, options) {
    var opts = options || {};
    var block = BLOCKS[name];
    var meta = blockMeta[name];
    if (!block || !meta) return false;
    if (!opts.force) {
      if (block.signature && !meta.dirty && meta.sig === block.signature()) return false;
      if (!opts.allowHidden && block.step && block.step !== state.activeStep) {
        meta.dirty = true;
        scheduleIdleBlocks();
        return false;
      }
      if (block.containers) {
        var hosts = block.containers.map($).filter(Boolean);
        if (focusInside(hosts)) {
          meta.dirty = true;
          renderWhenFocusLeaves(name, hosts);
          return false;
        }
      }
    }
    block.render(Boolean(opts.force));
    return true;
  }

  // 补渲染被延后的区块；传入 step 时只处理该步骤（及常驻区块）。
  function flushDirtyBlocks(step) {
    Object.keys(BLOCKS).forEach(function (name) {
      var meta = blockMeta[name];
      if (!meta || !meta.dirty) return;
      if (step !== undefined && BLOCKS[name].step && BLOCKS[name].step !== step) return;
      renderBlock(name, { allowHidden: step === undefined });
    });
  }

  var idleBlocksScheduled = false;
  function scheduleIdleBlocks() {
    if (idleBlocksScheduled) return;
    idleBlocksScheduled = true;
    var run = function () {
      idleBlocksScheduled = false;
      flushDirtyBlocks();
    };
    if (typeof window.requestIdleCallback === "function") window.requestIdleCallback(run, { timeout: 800 });
    else window.setTimeout(run, 150);
  }

  // 容器内有焦点时延后重建：焦点离开所有容器后再渲染一次（监听只挂一次）。
  var focusWaiters = {};
  function renderWhenFocusLeaves(name, hosts) {
    if (focusWaiters[name]) return;
    focusWaiters[name] = true;
    var onFocusOut = function () {
      window.setTimeout(function () {
        if (!focusWaiters[name] || focusInside(hosts)) return;
        hosts.forEach(function (host) { host.removeEventListener("focusout", onFocusOut); });
        focusWaiters[name] = false;
        if (name === "global") renderGlobalConfig(false);
        else renderBlock(name, { allowHidden: true });
      }, 0);
    };
    hosts.forEach(function (host) { host.addEventListener("focusout", onFocusOut); });
  }

  // force 为 true 时立即重绘全部区块（换号/退出/回滚等需要彻底刷新的场景）。
  function renderAll(force) {
    var options = force ? { force: true } : undefined;
    renderStats();
    renderSubscription();
    renderImport();
    Object.keys(BLOCKS).forEach(function (name) { renderBlock(name, options); });
    // 表单打开时不重建（renderNodeForm 只同步定位），保护用户正在输入的内容。
    renderNodeForm(false);
    updateModeView();
    updateGlobalActionButtons();
    updatePublishButton();
  }

  function initializeEvents() {
    initNavigation();
    enhancePasswordInputs(document);
    var themeToggle = $("themeToggle");
    if (themeToggle) themeToggle.addEventListener("click", function () {
      var root = document.documentElement;
      var dark = !root.classList.contains("dark");
      root.classList.toggle("dark", dark);
      try { localStorage.setItem("v2-theme", dark ? "dark" : "light"); } catch (_) {}
    });
    try {
      document.documentElement.classList.toggle("dark", localStorage.getItem("v2-theme") === "dark");
    } catch (_) {}
    var sidebar = $("sidebarToggle");
    if (sidebar) sidebar.addEventListener("click", function () {
      var layout = $("layout");
      if (layout) layout.classList.toggle("side-hidden");
    });
    var avatar = $("userAvatar");
    if (avatar) avatar.addEventListener("click", function (event) {
      event.stopPropagation();
      toggleUserDropdown();
    });
    document.addEventListener("click", function (event) {
      var dropdown = $("userDropdown");
      if (dropdown && dropdown.classList.contains("open") && !dropdown.contains(event.target) && event.target !== avatar) closeUserDropdown();
      var subMenu = $("subMenu");
      if (subMenu && !subMenu.contains(event.target)) setSubMenuOpen(false);
    });
    var subTrigger = $("subMenuBtn");
    if (subTrigger) subTrigger.addEventListener("click", function () {
      setSubMenuOpen(subTrigger.getAttribute("aria-expanded") !== "true");
    });
    [["subQrAppBtn", "app"], ["subQrCameraBtn", "camera"]].forEach(function (item) {
      $(item[0]) && $(item[0]).addEventListener("click", function () {
        state.subQrMode = item[1];
        renderSubscriptionImport();
      });
    });
    $("subMenu") && $("subMenu").addEventListener("keydown", function (event) {
      if (event.key !== "Escape" || !subTrigger || subTrigger.getAttribute("aria-expanded") !== "true") return;
      setSubMenuOpen(false);
      subTrigger.focus();
    });
    $("userMenu") && $("userMenu").addEventListener("keydown", function (event) {
      var dropdown = $("userDropdown");
      if (event.key !== "Escape" || !dropdown || !dropdown.classList.contains("open")) return;
      closeUserDropdown();
      if (avatar) avatar.focus();
    });
    document.addEventListener("keydown", trapLoginFocus);
    // 有未落盘修改（含去抖窗口内待保存、保存中）时离开页面给出浏览器原生确认。
    window.addEventListener("beforeunload", function (event) {
      if (!hasUnsavedChanges()) return;
      event.preventDefault();
      event.returnValue = "";
      return "";
    });
    $("loginTabBtn") && $("loginTabBtn").addEventListener("click", function () { showAuthPane("login"); });
    $("registerTabBtn") && $("registerTabBtn").addEventListener("click", function () { showAuthPane("register"); });
    $("loginForm") && $("loginForm").addEventListener("submit", login);
    $("registerForm") && $("registerForm").addEventListener("submit", register);
    document.querySelectorAll(".method-card").forEach(function (card) {
      card.addEventListener("click", function () {
        state.importMethod = card.dataset.method || "yaml";
        renderImport();
      });
      card.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          state.importMethod = card.dataset.method || "yaml";
          renderImport();
        }
      });
    });
    $("importBtn") && $("importBtn").addEventListener("click", importNodes);
    $("importInput") && $("importInput").addEventListener("input", syncImportReplaceDefault);
    $("importReplace") && $("importReplace").addEventListener("change", function (event) {
      event.target.dataset.userSet = "true";
    });
    $("clearImportBtn") && $("clearImportBtn").addEventListener("click", function () {
      if ($("importInput")) $("importInput").value = "";
      resetImportReplace();
      if ($("importMessages")) $("importMessages").hidden = true;
      setText("importSummary", "输入已清空");
    });
    // 上传本工具导出的旧配置文件：读入后填入 YAML 导入框，复用 YAML 导入管线（对齐 V1 恢复入口）。
    // 按钮与 change 监听各只注册一次，避免同一文件触发两次导入。
    $("uploadConfigBtn") && $("uploadConfigBtn").addEventListener("click", function () {
      var input = $("uploadConfigInput");
      if (input) input.click();
    });
    $("uploadConfigInput") && $("uploadConfigInput").addEventListener("change", async function (event) {
      var file = event.target.files && event.target.files[0];
      // 先清空 value，允许再次选择同一文件时仍能触发 change。
      event.target.value = "";
      if (!file) return;
      var fileEpoch = state.authEpoch;
      if (file.size > 5 * 1024 * 1024) {
        showToast("配置文件超过 5MB，请检查是否选择了正确文件", "error");
        return;
      }
      try {
        var text = await file.text();
        if (isStale(fileEpoch)) return;
        if (!text.trim()) {
          showToast("配置文件为空", "error");
          return;
        }
        state.importMethod = "yaml";
        renderImport();
        var area = $("importInput");
        if (area) area.value = text;
        await importNodes();
      } catch (error) {
        displayApiError(error, "配置文件读取失败");
      }
    });
    // 节点筛选 120ms 去抖；renderNodes 复用卡片，只切换不匹配卡片的隐藏状态。
    $("nodeSearch") && $("nodeSearch").addEventListener("input", function (event) {
      var value = event.target.value;
      if (nodeSearchTimer !== null) window.clearTimeout(nodeSearchTimer);
      nodeSearchTimer = window.setTimeout(function () {
        nodeSearchTimer = null;
        state.nodeQuery = value;
        renderNodes();
      }, 120);
    });
    initNodeDragEvents();
    $("nodeProtocolSelect").addEventListener("change", function (event) {
      switchNodeProtocol(event.target.value);
    });
    $("nodeFormPanel").addEventListener("cancel", function (event) {
      event.preventDefault();
      closeNodeForm();
    });
    $("closeNodeBtn").addEventListener("click", closeNodeForm);
    bindVpsPanel();
    bindSortPanel();
    initHealthCheck();
    $("nodeGrid") && $("nodeGrid").addEventListener("click", function (event) {
      var button = event.target.closest("[data-node-action]");
      if (!button) return;
      var index = Number(button.dataset.index);
      var action = button.dataset.nodeAction;
      if (action === "up") changeNodeOrder(index, -1);
      if (action === "down") changeNodeOrder(index, 1);
      if (action === "edit") openNodeForm(index);
      if (action === "delete") deleteNode(index);
    });
    $("addNodeBtn") && $("addNodeBtn").addEventListener("click", function () {
      openNodeForm(null);
    });
    $("toggleRawNodeBtn") && $("toggleRawNodeBtn").addEventListener("click", function () {
      state.nodeForm.raw = !state.nodeForm.raw;
      $("nodeFormNotice").textContent = "";
      $("nodeFormBody").scrollTop = 0;
      // 只切换显示模式，不重建表单，两种模式下已输入的内容都保留。
      renderNodeFormMode();
    });
    $("saveNodeBtn") && $("saveNodeBtn").addEventListener("click", saveNodeForm);
    $("cancelNodeBtn") && $("cancelNodeBtn").addEventListener("click", closeNodeForm);
    $("addRuleBtn") && $("addRuleBtn").addEventListener("click", addRule);
    $("ruleType") && $("ruleType").addEventListener("change", updateRuleForm);
    $("cancelRuleEditBtn") && $("cancelRuleEditBtn").addEventListener("click", function () {
      clearRuleEdit();
      renderRules();
    });
    updateRuleForm();
    $("ruleSource") && $("ruleSource").addEventListener("change", function (event) { changeRuleSource(event.target.value); });
    $("validateBtn") && $("validateBtn").addEventListener("click", validateDraft);
    $("publishBtn") && $("publishBtn").addEventListener("click", publishDraft);
    $("downloadYamlBtn") && $("downloadYamlBtn").addEventListener("click", downloadYaml);
    $("copySubBtn") && $("copySubBtn").addEventListener("click", copySubscription);
    $("subCopyBtn") && $("subCopyBtn").addEventListener("click", copySubscription);
    $("resetTokenBtn") && $("resetTokenBtn").addEventListener("click", resetToken);
    $("saveDraftBtn") && $("saveDraftBtn").addEventListener("click", async function () {
      try {
        await flushDraftSave();
        showToast("草稿已保存", "info");
      } catch (error) {
        displayApiError(error, "草稿保存失败");
      }
    });
    $("modeDesktopBtn") && $("modeDesktopBtn").addEventListener("click", function () { setMode(false); });
    $("modeRouterBtn") && $("modeRouterBtn").addEventListener("click", function () { setMode(true); });
    $("presetDesktopBtn") && $("presetDesktopBtn").addEventListener("click", function () { applyPreset("full_client"); });
    $("presetRouterBtn") && $("presetRouterBtn").addEventListener("click", function () { applyPreset("openclash_router"); });
  }

  async function init() {
    initializeEvents();
    renderAll();
    // 上次处于登录状态时与 /api/session 并行预取草稿；未登录则丢弃预取结果。
    var prefetched = readAuthHint() ? prefetchConfig() : null;
    try {
      var session = await apiRequest("/api/session", { skipSessionRefresh: true });
      if (!session.authenticated) {
        showAuthOverlay(session);
        return;
      }
      state.authenticated = true;
      state.user = session.user || null;
      state.csrfToken = session.csrf_token || "";
      renderUserPanel(state.user);
      await loadBootstrap(prefetched);
    } catch (error) {
      state.loading = false;
      showAuthOverlay({ csrf_token: state.authCsrf });
      displayApiError(error, "会话加载失败");
    }
  }

  init();
})();
