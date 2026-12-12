const hostName = "cc.onenod.form_fill";
let nativePort;
let prepared;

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

function trimText(value, maxLen) {
  let raw = "";
  for (const ch of String(value || "")) {
    const cp = ch.codePointAt(0);
    raw += cp < 0x20 || cp === 0x7f ? " " : ch;
  }
  const text = raw.replace(/\s+/g, " ").trim();
  if (!text) return "";
  const chars = [...text];
  return chars.length > maxLen ? chars.slice(0, Math.max(1, maxLen - 1)).join("") + "…" : text;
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
  const scopePart = trimText(parsed.searchParams.get("scope") || "", 180);
  const resourcePart = trimText(parsed.searchParams.get("resource") || "", 120);
  const scopes = trimText(
    scopePart && resourcePart ? `${scopePart} (${resourcePart})` : scopePart || resourcePart,
    240
  );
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
    details: tabs.map(tab => ({ id: tab.id, url: tab.url, title: trimText(tab.title || "", 200) })),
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
    const page = new URL(request.url).href;
    if (tab.url !== page) return { status: "target_changed" };
    const urlFacts = extractUrlFacts(tab.url);
    if (!urlFacts) return { status: "unsupported_origin" };
    const resolved = await resolveFrameTarget(tab, request.frame);
    if (resolved.error) return { status: resolved.error };
    const [injection] = await chrome.scripting.executeScript({ target: resolved.target, files: ["fields.js"] });
    const result = await chrome.tabs.sendMessage(tab.id, { op: "inspect" }, { documentId: injection.documentId });
    if (result?.status !== "inspected") return result || { status: "browser_operation_failed" };
    return {
      ...result,
      tab: tab.id,
      url: tab.url,
      ...urlFacts,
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
    const page = new URL(request.url).href;
    if (tab.url !== page) return { status: "target_changed" };
    const urlFacts = extractUrlFacts(tab.url);
    if (!urlFacts) return { status: "unsupported_origin" };
    const resolved = await resolveFrameTarget(tab, request.frame);
    if (resolved.error) return { status: resolved.error };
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
      origin: urlFacts.origin,
      path: urlFacts.path,
      page_title: trimText(result.facts.page_title || tab.title || urlFacts.origin, 200),
      action_label: trimText(result.facts.action_label, 120),
      ...(urlFacts.oauth_client ? { oauth_client: urlFacts.oauth_client } : {}),
      ...(urlFacts.oauth_scopes ? { oauth_scopes: urlFacts.oauth_scopes } : {}),
      ...(urlFacts.oauth_redirect_host ? { oauth_redirect_host: urlFacts.oauth_redirect_host } : {}),
      ...(result.facts.page_summary ? { page_summary: trimText(result.facts.page_summary, 420) } : {}),
      ...(result.facts.inputs_summary ? { inputs_summary: trimText(result.facts.inputs_summary, 240) } : {}),
    };
    prepared = { kind: "action", id: request.id, tab: tab.id, page, opts };
    return { status: "ready", target };
  }
  if (request.op === "apply_action") {
    const job = prepared;
    prepared = undefined;
    if (!job || job.kind !== "action" || job.id !== request.id || (await chrome.tabs.get(job.tab)).url !== job.page)
      return { status: "target_changed" };
    return await chrome.tabs.sendMessage(job.tab, { op: "apply_action", id: request.id }, job.opts);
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
