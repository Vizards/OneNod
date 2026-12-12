import type {
  SystemAuthBrowserActionTarget,
  SystemAuthDialogTarget,
  SystemAuthSudoTarget,
  SystemAuthTarget,
} from "@onenod/protocol";
import {
  GatewayHttpError,
  assertExactKeys,
  record,
  safeText,
} from "./approval-http.js";

export interface StoredSystemAuthMetadata {
  action_label?: string;
  command?: string;
  cwd?: string;
  initiator?: string;
  initiator_signing_id?: string;
  initiator_team_id?: string;
  initiator_verified?: boolean;
  inputs_summary?: string;
  kind: "macos.dialog" | "macos.sudo" | "browser.action";
  oauth_client?: string;
  oauth_redirect_host?: string;
  oauth_scopes?: string;
  origin?: string;
  page_summary?: string;
  page_title?: string;
  path?: string;
  reason?: string;
  scope_summary?: string;
  target_user?: string;
  vault_item_title?: string;
}

const SYSTEM_AUTH_METADATA_PREFIX = "onenod.system.auth.v1:";

export function parseSystemAuthTarget(value: unknown): SystemAuthTarget {
  const input = record(value);
  if (input.kind === "macos.dialog") {
    assertExactKeys(input, [
      "initiator",
      ...(input.initiator_signing_id === undefined ? [] : ["initiator_signing_id"]),
      ...(input.initiator_team_id === undefined ? [] : ["initiator_team_id"]),
      ...(input.initiator_verified === undefined ? [] : ["initiator_verified"]),
      "kind",
      "reason",
      ...(input.scope_summary === undefined ? [] : ["scope_summary"]),
    ]);
    if (
      input.initiator_verified !== undefined &&
      typeof input.initiator_verified !== "boolean"
    ) {
      throw new GatewayHttpError("system_auth_target_invalid", 400);
    }
    const target: SystemAuthDialogTarget = {
      initiator: safeText(input.initiator, 160),
      ...(input.initiator_signing_id === undefined
        ? {}
        : { initiator_signing_id: safeText(input.initiator_signing_id, 160) }),
      ...(input.initiator_team_id === undefined
        ? {}
        : { initiator_team_id: safeText(input.initiator_team_id, 64) }),
      ...(input.initiator_verified === undefined
        ? {}
        : { initiator_verified: input.initiator_verified }),
      kind: "macos.dialog",
      reason: safeText(input.reason, 512),
      ...(input.scope_summary === undefined
        ? {}
        : { scope_summary: safeText(input.scope_summary, 240) }),
    };
    return target;
  }
  if (input.kind === "macos.sudo") {
    assertExactKeys(input, [
      "command",
      ...(input.cwd === undefined ? [] : ["cwd"]),
      "kind",
      ...(input.target_user === undefined ? [] : ["target_user"]),
    ]);
    const target: SystemAuthSudoTarget = {
      command: safeText(input.command, 512),
      ...(input.cwd === undefined ? {} : { cwd: safeText(input.cwd, 256) }),
      kind: "macos.sudo",
      ...(input.target_user === undefined
        ? {}
        : { target_user: safeText(input.target_user, 64) }),
    };
    return target;
  }
  if (input.kind === "browser.action") {
    assertExactKeys(input, [
      "action_label",
      ...(input.inputs_summary === undefined ? [] : ["inputs_summary"]),
      "kind",
      ...(input.oauth_client === undefined ? [] : ["oauth_client"]),
      ...(input.oauth_redirect_host === undefined ? [] : ["oauth_redirect_host"]),
      ...(input.oauth_scopes === undefined ? [] : ["oauth_scopes"]),
      "origin",
      ...(input.page_summary === undefined ? [] : ["page_summary"]),
      "page_title",
      "path",
    ]);
    const originText = safeText(input.origin, 256);
    let parsedOrigin: URL;
    try {
      parsedOrigin = new URL(originText);
    } catch {
      throw new GatewayHttpError("system_auth_target_invalid", 400);
    }
    if (
      (parsedOrigin.protocol !== "https:" && parsedOrigin.protocol !== "http:") ||
      parsedOrigin.origin !== originText
    ) {
      throw new GatewayHttpError("system_auth_target_invalid", 400);
    }
    const pathText = safeText(input.path, 256);
    if (!pathText.startsWith("/")) {
      throw new GatewayHttpError("system_auth_target_invalid", 400);
    }
    const target: SystemAuthBrowserActionTarget = {
      action_label: safeText(input.action_label, 120),
      ...(input.inputs_summary === undefined
        ? {}
        : { inputs_summary: safeText(input.inputs_summary, 240) }),
      kind: "browser.action",
      ...(input.oauth_client === undefined
        ? {}
        : { oauth_client: safeText(input.oauth_client, 160) }),
      ...(input.oauth_redirect_host === undefined
        ? {}
        : { oauth_redirect_host: safeText(input.oauth_redirect_host, 160) }),
      ...(input.oauth_scopes === undefined
        ? {}
        : { oauth_scopes: safeText(input.oauth_scopes, 2048) }),
      origin: originText,
      ...(input.page_summary === undefined
        ? {}
        : { page_summary: safeText(input.page_summary, 420) }),
      page_title: safeText(input.page_title, 200),
      path: pathText,
    };
    return target;
  }
  throw new GatewayHttpError("system_auth_target_invalid", 400);
}

export function systemAuthTitle(target: SystemAuthTarget): string {
  if (target.kind === "macos.sudo") {
    return target.command.length > 96
      ? target.command.slice(0, 95) + "…"
      : target.command;
  }
  if (target.kind === "browser.action") {
    let host = target.origin;
    try {
      host = new URL(target.origin).host;
    } catch {
      // keep raw origin
    }
    return `${host} · ${target.action_label}`;
  }
  return target.initiator;
}

export function systemAuthFieldLabel(
  target: SystemAuthTarget,
  vaultItemTitle?: string,
): string {
  if (target.kind === "browser.action") {
    return target.page_title;
  }
  const kindLabel = target.kind === "macos.sudo" ? "sudo" : "macOS dialog";
  return vaultItemTitle ? `${kindLabel} · ${vaultItemTitle}` : kindLabel;
}

export function systemAuthTargetLabel(metadata: StoredSystemAuthMetadata): string {
  if (metadata.kind === "macos.sudo") {
    const cmd = metadata.command ?? "sudo";
    const title = cmd.length > 96 ? cmd.slice(0, 95) + "…" : cmd;
    const field = metadata.vault_item_title ? `sudo · ${metadata.vault_item_title}` : "sudo";
    return `${title} · ${field}`;
  }
  if (metadata.kind === "browser.action") {
    let host = metadata.origin ?? "browser";
    try {
      if (metadata.origin) host = new URL(metadata.origin).host;
    } catch {
      // keep fallback host
    }
    const title = `${host} · ${metadata.action_label ?? "confirm"}`;
    return metadata.page_title ? `${title} · ${metadata.page_title}` : title;
  }
  const title = metadata.initiator ?? "macOS system dialog";
  const field = metadata.vault_item_title
    ? `macOS dialog · ${metadata.vault_item_title}`
    : "macOS dialog";
  return `${title} · ${field}`;
}

export function encodeSystemAuthOperationSummary(
  target: SystemAuthTarget,
  vaultItemTitle?: string,
): string {
  let metadata: StoredSystemAuthMetadata;
  if (target.kind === "macos.dialog") {
    metadata = {
      initiator: target.initiator,
      ...(target.initiator_signing_id ? { initiator_signing_id: target.initiator_signing_id } : {}),
      ...(target.initiator_team_id ? { initiator_team_id: target.initiator_team_id } : {}),
      ...(target.initiator_verified !== undefined ? { initiator_verified: target.initiator_verified } : {}),
      kind: "macos.dialog",
      reason: target.reason,
      ...(target.scope_summary ? { scope_summary: target.scope_summary } : {}),
      ...(vaultItemTitle ? { vault_item_title: vaultItemTitle } : {}),
    };
  } else if (target.kind === "macos.sudo") {
    metadata = {
      command: target.command,
      ...(target.cwd ? { cwd: target.cwd } : {}),
      kind: "macos.sudo",
      ...(target.target_user ? { target_user: target.target_user } : {}),
      ...(vaultItemTitle ? { vault_item_title: vaultItemTitle } : {}),
    };
  } else {
    metadata = {
      action_label: target.action_label,
      ...(target.inputs_summary ? { inputs_summary: target.inputs_summary } : {}),
      kind: "browser.action",
      ...(target.oauth_client ? { oauth_client: target.oauth_client } : {}),
      ...(target.oauth_redirect_host ? { oauth_redirect_host: target.oauth_redirect_host } : {}),
      ...(target.oauth_scopes ? { oauth_scopes: target.oauth_scopes } : {}),
      origin: target.origin,
      ...(target.page_summary ? { page_summary: target.page_summary } : {}),
      page_title: target.page_title,
      path: target.path,
    };
  }
  return SYSTEM_AUTH_METADATA_PREFIX + JSON.stringify(metadata);
}

export function parseSystemAuthOperationSummary(
  value: string | null | undefined,
): StoredSystemAuthMetadata | undefined {
  if (!value || !value.startsWith(SYSTEM_AUTH_METADATA_PREFIX)) return undefined;
  try {
    const parsed = JSON.parse(value.slice(SYSTEM_AUTH_METADATA_PREFIX.length)) as Partial<StoredSystemAuthMetadata>;
    if (
      !parsed ||
      typeof parsed !== "object" ||
      (parsed.kind !== "macos.dialog" &&
        parsed.kind !== "macos.sudo" &&
        parsed.kind !== "browser.action")
    ) {
      return undefined;
    }
    return parsed as StoredSystemAuthMetadata;
  } catch {
    return undefined;
  }
}

export function systemAuthMetadataFacts(
  metadata: StoredSystemAuthMetadata,
): Array<{ label: string; value: string }> {
  const facts: Array<{ label: string; value: string }> = [
    {
      label: "Mode",
      value:
        metadata.kind === "macos.sudo"
          ? "macOS sudo"
          : metadata.kind === "browser.action"
            ? "Browser action"
            : "macOS system dialog",
    },
  ];
  if (metadata.kind === "macos.dialog") {
    if (metadata.initiator) facts.push({ label: "Initiator", value: metadata.initiator });
    if (metadata.initiator_signing_id) {
      facts.push({
        label: "Initiator signature",
        value: [
          metadata.initiator_verified ? "Verified" : "Unverified",
          metadata.initiator_team_id,
          metadata.initiator_signing_id,
        ].filter(Boolean).join(" · "),
      });
    }
    if (metadata.reason) facts.push({ label: "System prompt", value: metadata.reason });
    if (metadata.scope_summary) facts.push({ label: "Scope", value: metadata.scope_summary });
  } else if (metadata.kind === "macos.sudo") {
    if (metadata.command) facts.push({ label: "Command", value: metadata.command });
    if (metadata.target_user) facts.push({ label: "Target user", value: metadata.target_user });
    if (metadata.cwd) facts.push({ label: "Working directory", value: metadata.cwd });
  } else {
    if (metadata.origin) facts.push({ label: "Site", value: `${metadata.origin}${metadata.path ?? ""}` });
    if (metadata.page_title) facts.push({ label: "Page", value: metadata.page_title });
    if (metadata.action_label) facts.push({ label: "Action", value: metadata.action_label });
    if (metadata.oauth_client) facts.push({ label: "OAuth client", value: metadata.oauth_client });
    if (metadata.oauth_scopes) facts.push({ label: "Requested scope", value: metadata.oauth_scopes });
    if (metadata.oauth_redirect_host) facts.push({ label: "Redirect host", value: metadata.oauth_redirect_host });
    if (metadata.inputs_summary) facts.push({ label: "Non-secret input", value: metadata.inputs_summary });
    if (metadata.page_summary) facts.push({ label: "Page excerpt", value: metadata.page_summary });
  }
  if (metadata.vault_item_title) {
    facts.push({ label: "Sealed Vault item", value: metadata.vault_item_title });
  }
  return facts;
}

export function isValidSealedSystemAuthEnvelope(
  raw: string,
  expectedDeviceId: string,
): boolean {
  const trimmed = raw.trim();
  if (!trimmed || !expectedDeviceId) return false;
  const candidates: string[] = [trimmed];
  // OneNodSystemAuth stores SealedEnvelope JSON base64-encoded in 1Password.
  try {
    const binary = atob(trimmed);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    candidates.push(new TextDecoder().decode(bytes));
  } catch {
    // Not base64; still check raw JSON.
  }
  for (const text of candidates) {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (
        parsed !== null &&
        typeof parsed === "object" &&
        parsed.version === "onenod-system-auth-v1" &&
        parsed.deviceID === expectedDeviceId &&
        typeof parsed.combinedCiphertextB64 === "string" &&
        parsed.combinedCiphertextB64.length > 0
      ) {
        return true;
      }
    } catch {
      // Try next candidate
    }
  }
  return false;
}
