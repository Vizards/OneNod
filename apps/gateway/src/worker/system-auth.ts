import type {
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
  command?: string;
  cwd?: string;
  initiator?: string;
  initiator_signing_id?: string;
  initiator_team_id?: string;
  initiator_verified?: boolean;
  kind: "macos.dialog" | "macos.sudo";
  reason?: string;
  scope_summary?: string;
  target_user?: string;
  vault_item_title: string;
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
  throw new GatewayHttpError("system_auth_target_invalid", 400);
}

export function systemAuthTitle(target: SystemAuthTarget): string {
  if (target.kind === "macos.sudo") {
    return target.command.length > 96
      ? target.command.slice(0, 95) + "…"
      : target.command;
  }
  return target.initiator;
}

export function systemAuthFieldLabel(
  target: SystemAuthTarget,
  vaultItemTitle: string,
): string {
  const kindLabel = target.kind === "macos.sudo" ? "sudo" : "macOS dialog";
  return `${kindLabel} · ${vaultItemTitle}`;
}

export function encodeSystemAuthOperationSummary(
  target: SystemAuthTarget,
  vaultItemTitle: string,
): string {
  const metadata: StoredSystemAuthMetadata = target.kind === "macos.dialog"
    ? {
        initiator: target.initiator,
        ...(target.initiator_signing_id ? { initiator_signing_id: target.initiator_signing_id } : {}),
        ...(target.initiator_team_id ? { initiator_team_id: target.initiator_team_id } : {}),
        ...(target.initiator_verified !== undefined ? { initiator_verified: target.initiator_verified } : {}),
        kind: "macos.dialog",
        reason: target.reason,
        ...(target.scope_summary ? { scope_summary: target.scope_summary } : {}),
        vault_item_title: vaultItemTitle,
      }
    : {
        command: target.command,
        ...(target.cwd ? { cwd: target.cwd } : {}),
        kind: "macos.sudo",
        ...(target.target_user ? { target_user: target.target_user } : {}),
        vault_item_title: vaultItemTitle,
      };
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
      (parsed.kind !== "macos.dialog" && parsed.kind !== "macos.sudo") ||
      typeof parsed.vault_item_title !== "string"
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
      value: metadata.kind === "macos.sudo" ? "macOS sudo" : "macOS system dialog",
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
  } else {
    if (metadata.command) facts.push({ label: "Command", value: metadata.command });
    if (metadata.target_user) facts.push({ label: "Target user", value: metadata.target_user });
    if (metadata.cwd) facts.push({ label: "Working directory", value: metadata.cwd });
  }
  facts.push({ label: "Sealed Vault item", value: metadata.vault_item_title });
  return facts;
}
