const hostName = "cc.onenod.form_fill";
let nativePort;
let prepared;
const locatedTabs = new Map();

function rememberLocatedTab(tabId, url) {
  const token = crypto.randomUUID();
  locatedTabs.set(token, { tabId, url });
  while (locatedTabs.size > 64) {
    const oldest = locatedTabs.keys().next().value;
    if (!oldest) break;
    locatedTabs.delete(oldest);
  }
  return token;
}

function resolveTabPageUrl(tab, request) {
  if (request.match_token) {
    const entry = locatedTabs.get(request.match_token);
    if (!entry || entry.tabId !== tab.id || tab.url !== entry.url) {
      return null;
    }
    return entry.url;
  }
  if (request.url) {
    const expected = new URL(request.url).href;
    return tab.url === expected ? expected : null;
  }
  return null;
}

function connect() {
  if (nativePort) return;
  const port = chrome.runtime.connectNative(hostName);
  nativePort = port;
  port.onMessage.addListener(async (message) => {
    let reply;
    try {
      reply = await handle(message);
    } catch {
      reply = { status: "browser_operation_failed" };
    }
    if (nativePort === port) port.postMessage(reply);
  });
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    if (nativePort === port) {
      nativePort = undefined;
      prepared = undefined;
      locatedTabs.clear();
    }
  });
}

function start() {
  chrome.alarms.create("reconnect", { periodInMinutes: 1 });
  connect();
}
chrome.runtime.onInstalled.addListener(start);
chrome.runtime.onStartup.addListener(start);
chrome.action.onClicked.addListener(connect);
chrome.alarms.onAlarm.addListener(connect);
connect();

function cleanInlineText(value) {
  let raw = "";
  for (const ch of String(value || "")) {
    const cp = ch.codePointAt(0);
    raw += cp < 0x20 || cp === 0x7f ? " " : ch;
  }
  return raw.replace(/\s+/g, " ").trim();
}

function trimText(value, maxLen) {
  const text = cleanInlineText(value);
  if (!text) return "";
  const chars = [...text];
  return chars.length > maxLen ? chars.slice(0, Math.max(1, maxLen - 1)).join("") + "…" : text;
}

function uniqueQueryValues(searchParams, key) {
  const seen = new Set();
  const out = [];
  for (const raw of searchParams.getAll(key)) {
    const cleaned = cleanInlineText(raw);
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
  }
  return out;
}

function extractUrlFacts(pageUrl) {
  const parsed = new URL(pageUrl);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return null;
  }
  const rawPath = parsed.pathname || "/";
  const path = trimText(rawPath.startsWith("/") ? rawPath : "/" + rawPath, 256) || "/";
  const client = trimText(
    parsed.searchParams.get("client_id") ||
      parsed.searchParams.get("client_name") ||
      parsed.searchParams.get("app_id") ||
      "",
    160
  );
  const MAX_OAUTH_SCOPES_CHARS = 2048;
  const scopeRaw = uniqueQueryValues(parsed.searchParams, "scope").join(" ");
  const resources = uniqueQueryValues(parsed.searchParams, "resource");
  const resourceRaw = resources.join(", ");
  const rawScopes =
    scopeRaw && resourceRaw ? `${scopeRaw} (${resourceRaw})` : scopeRaw || resourceRaw;
  const oauthScopesTruncated = [...rawScopes].length > MAX_OAUTH_SCOPES_CHARS;
  const scopes = trimText(rawScopes, MAX_OAUTH_SCOPES_CHARS);
  let redirectHost = "";
  const redirectRaw = parsed.searchParams.get("redirect_uri");
  if (redirectRaw) {
    try {
      const redirectUrl = new URL(redirectRaw);
      redirectHost = trimText(
        redirectUrl.host || `${redirectUrl.protocol}//${redirectUrl.pathname}`,
        160
      );
    } catch {
      redirectHost = "";
    }
  }
  return {
    origin: parsed.origin,
    path,
    ...(client ? { oauth_client: client } : {}),
    ...(scopes ? { oauth_scopes: scopes } : {}),
    ...(redirectHost ? { oauth_redirect_host: redirectHost } : {}),
    ...(oauthScopesTruncated ? { oauth_scopes_truncated: true } : {}),
  };
}

async function resolveFrameTarget(tab, frameUrl) {
  const frame = frameUrl ? new URL(frameUrl).href : tab.url;
  let target = { tabId: tab.id, frameIds: [0] };
  if (frameUrl) {
    const frames = await chrome.scripting.executeScript({
      target: { tabId: tab.id, allFrames: true },
      func: () => location.href
    });
    const matches = frames.filter(result => result.result === frame);
    if (matches.length !== 1) return { error: "frame_missing_or_ambiguous" };
    target = { tabId: tab.id, documentIds: [matches[0].documentId] };
  }
  return { target, frame };
}

async function locate(request) {
  let predicate;
  if (request.url_prefix) {
    const parsedPrefix = new URL(request.url_prefix);
    if (parsedPrefix.protocol !== "https:" && parsedPrefix.protocol !== "http:") {
      return { status: "unsupported_origin" };
    }
    const prefix = parsedPrefix.href;
    predicate = tab => typeof tab.url === "string" && tab.url.startsWith(prefix);
  } else {
    const target = new URL(request.url).href;
    predicate = tab => tab.url === target;
  }
  const tabs = (await chrome.tabs.query({})).filter(tab =>
    predicate(tab) && (request.tab == null || tab.id === request.tab));
  if (!tabs.length) return { status: "no_tab" };
  return {
    status: "matches",
    tabs: tabs.map(tab => tab.id),
    details: tabs.map(tab => {
      const facts = extractUrlFacts(tab.url);
      // Never return raw query strings or URL fragments (may carry OAuth codes/tokens) to CLI.
      return {
        id: tab.id,
        match_token: rememberLocatedTab(tab.id, tab.url),
        origin: facts ? facts.origin : "",
        path: facts ? facts.path : "",
        title: trimText(tab.title || "", 200),
      };
    }),
  };
}

async function handle(request) {
  if (request.op === "locate") return locate(request);
  if (request.op === "cancel") {
    prepared = undefined;
    return { status: "cancelled" };
  }
  if (request.op === "inspect") {
    const tab = await chrome.tabs.get(request.tab);
    const page = resolveTabPageUrl(tab, request);
    if (!page) return { status: "target_changed" };
    const resolved = await resolveFrameTarget(tab, request.frame);
    if (resolved.error) return { status: resolved.error };
    const topFacts = extractUrlFacts(page);
    const frameFacts = extractUrlFacts(resolved.frame);
    if (!topFacts || !frameFacts) return { status: "unsupported_origin" };
    if (request.frame && frameFacts.origin !== topFacts.origin) {
      return { status: "cross_origin_frame_rejected" };
    }
    const [injection] = await chrome.scripting.executeScript({ target: resolved.target, files: ["fields.js"] });
    const result = await chrome.tabs.sendMessage(
      tab.id,
      { op: "inspect", frame: resolved.frame },
      { documentId: injection.documentId }
    );
    if (result?.status !== "inspected") return result || { status: "browser_operation_failed" };
    const { oauth_scopes_truncated: _truncated, ...publicFrameFacts } = frameFacts;
    return {
      ...result,
      tab: tab.id,
      ...publicFrameFacts,
    };
  }
  if (request.op === "prepare") {
    prepared = undefined;
    const tab = await chrome.tabs.get(request.tab);
    const page = new URL(request.url).href;
    if (tab.url !== page) return { status: "target_changed" };
    const resolved = await resolveFrameTarget(tab, request.frame);
    if (resolved.error) return { status: resolved.error };
    const [injection] = await chrome.scripting.executeScript({ target: resolved.target, files: ["fields.js"] });
    const opts = { documentId: injection.documentId };
    const result = await chrome.tabs.sendMessage(tab.id, {
      op: "prepare", id: request.id, frame: resolved.frame, fields: request.fields, submit: request.submit
    }, opts);
    if (result?.status === "ready") prepared = { kind: "fill", id: request.id, tab: tab.id, page, opts };
    return result;
  }
  if (request.op === "apply") {
    const job = prepared;
    prepared = undefined;
    if (!job || job.kind !== "fill" || job.id !== request.id || (await chrome.tabs.get(job.tab)).url !== job.page)
      return { status: "target_changed" };
    return await chrome.tabs.sendMessage(job.tab, request, job.opts);
  }
  if (request.op === "prepare_action") {
    prepared = undefined;
    const tab = await chrome.tabs.get(request.tab);
    const page = resolveTabPageUrl(tab, request);
    if (!page) return { status: "target_changed" };
    const resolved = await resolveFrameTarget(tab, request.frame);
    if (resolved.error) return { status: resolved.error };
    const topFacts = extractUrlFacts(page);
    const frameFacts = extractUrlFacts(resolved.frame);
    if (!topFacts || !frameFacts) return { status: "unsupported_origin" };
    if (request.frame && frameFacts.origin !== topFacts.origin) {
      return { status: "cross_origin_frame_rejected" };
    }
    if (frameFacts.oauth_scopes_truncated) {
      return { status: "oauth_scopes_too_long" };
    }
    const [injection] = await chrome.scripting.executeScript({ target: resolved.target, files: ["fields.js"] });
    const opts = { documentId: injection.documentId };
    const result = await chrome.tabs.sendMessage(tab.id, {
      op: "prepare_action",
      id: request.id,
      frame: resolved.frame,
      selector: request.selector,
      checkboxes: request.checkboxes || [],
      inputs: request.inputs || [],
    }, opts);
    if (result?.status !== "ready" || !result.facts) return result || { status: "browser_operation_failed" };
    const target = {
      kind: "browser.action",
      origin: frameFacts.origin,
      path: frameFacts.path,
      page_title: trimText(result.facts.page_title || tab.title || frameFacts.origin, 200),
      action_label: trimText(result.facts.action_label, 120),
      ...(frameFacts.oauth_client ? { oauth_client: frameFacts.oauth_client } : {}),
      ...(frameFacts.oauth_scopes ? { oauth_scopes: frameFacts.oauth_scopes } : {}),
      ...(frameFacts.oauth_redirect_host ? { oauth_redirect_host: frameFacts.oauth_redirect_host } : {}),
      ...(result.facts.page_summary ? { page_summary: trimText(result.facts.page_summary, 420) } : {}),
      ...(result.facts.inputs_summary ? { inputs_summary: trimText(result.facts.inputs_summary, 240) } : {}),
    };
    prepared = { kind: "action", id: request.id, tab: tab.id, page, opts };
    return { status: "ready", target };
  }
  if (request.op === "apply_action") {
    const job = prepared;
    prepared = undefined;
    const deadlineMs = Date.parse(String(request.authorized_until || ""));
    if (!Number.isFinite(deadlineMs) || Date.now() > deadlineMs) {
      return { status: "approval_expired" };
    }
    if (!job || job.kind !== "action" || job.id !== request.id || (await chrome.tabs.get(job.tab)).url !== job.page)
      return { status: "target_changed" };
    return await chrome.tabs.sendMessage(
      job.tab,
      { op: "apply_action", id: request.id, deadline_ms: deadlineMs },
      job.opts
    );
  }
  if (request.op === "verify") {
    const tab = await chrome.tabs.get(request.tab);
    if (tab.url !== new URL(request.url).href) return { status: "not_matched" };
    if (request.text) {
      const [result] = await chrome.scripting.executeScript({
        target: { tabId: tab.id, frameIds: [0] },
        func: (url, text) => location.href === url && document.body.innerText.includes(text),
        args: [tab.url, request.text]
      });
      if (!result.result) return { status: "not_matched" };
    }
    return { status: "verified" };
  }
  return { status: "bad_request" };
}
