import type {
  ApplicationIdentity,
  ApprovalAction,
  ApprovalStatus,
  RequestDetail,
  RequestSummary,
  SystemAuthSummary,
} from "@onenod/protocol";

import type {
  HumanManagement,
  HumanState,
} from "./api-types.js";

export function normalizeHumanState(value: unknown): HumanState {
  const record = asRecord(value);
  const bootstrapRequestId = readString(record, "bootstrap_request_id");
  const currentDeviceId = readString(record, "current_device_id");
  return {
    authenticated: readBoolean(record, "authenticated") ?? false,
    ...(bootstrapRequestId ? { bootstrapRequestId } : {}),
    initialized: readBoolean(record, "initialized") ?? false,
    ...(currentDeviceId ? { currentDeviceId } : {}),
    deviceTrusted: readBoolean(record, "device_trusted") ?? false,
    locked: readBoolean(record, "locked") ?? false,
  };
}

export function normalizeHumanManagement(value: unknown): HumanManagement {
  const record = asRecord(value);
  const credentials = arrayField(record, "credentials");
  const devices = arrayField(record, "devices");
  const requesters = arrayField(record, "requesters");
  return {
    credentials: credentials.map((entry) => {
      const item = asRecord(entry);
      const lastUsedAt = readString(item, "last_used_at");
      return {
        backedUp: readBoolean(item, "backed_up") ?? false,
        createdAt: readRequiredString(item, "created_at"),
        current: readBoolean(item, "current") ?? false,
        deviceType: readRequiredString(item, "device_type"),
        id: readRequiredString(item, "id"),
        label: readRequiredString(item, "label"),
        ...(lastUsedAt ? { lastUsedAt } : {}),
      };
    }),
    devices: devices.map((entry) => {
      const item = asRecord(entry);
      return {
        createdAt: readRequiredString(item, "created_at"),
        current: readBoolean(item, "current") ?? false,
        id: readRequiredString(item, "id"),
        label: readRequiredString(item, "label"),
        lastSeenAt: readRequiredString(item, "last_seen_at"),
        platform: readRequiredString(item, "platform"),
        pushEnabled: readBoolean(item, "push_enabled") ?? false,
      };
    }),
    requesters: requesters.map((entry) => {
      const item = asRecord(entry);
      return {
        createdAt: readRequiredString(item, "created_at"),
        deviceId: readRequiredString(item, "device_id"),
        displayName: readRequiredString(item, "display_name"),
        publicKeyFingerprint: readRequiredString(item, "public_key_fingerprint"),
      };
    }),
    serverTime: readRequiredString(record, "server_time"),
  };
}

export function normalizeRequestSummary(value: unknown): RequestSummary {
  const record = asRecord(value);
  const client = asRecord(record.client);
  const source = readRequiredString(client, "source");
  if (source !== "process-ancestry" && source !== "unavailable") {
    throw new Error("The server returned an unknown client observation source.");
  }
  const systemAuth = normalizeSystemAuthSummary(record.system_auth);
  return {
    action: readRequiredString(record, "action") as ApprovalAction,
    authorizationSource: readAuthorizationSource(record),
    applicationRecognition: readApplicationRecognition(record),
    client: {
      ...normalizeBeholderDiagnostic(client.beholder_diagnostic),
      application: readRequiredString(client, "application"),
      identity: readApplicationIdentity(client.identity),
      source,
    },
    createdAt: readRequiredString(record, "created_at"),
    expiresAt: readRequiredString(record, "expires_at"),
    requestId: readRequiredString(record, "request_id"),
    requesterName: readRequiredString(record, "requester_name"),
    status: readRequiredString(record, "status") as ApprovalStatus,
    ...(systemAuth ? { systemAuth } : {}),
    targetLabel: readRequiredString(record, "target_label"),
    verifiedVersion: readRequiredNumber(record, "verified_version"),
  };
}

function normalizeSystemAuthSummary(value: unknown): SystemAuthSummary | undefined {
  if (!isRecord(value)) return undefined;
  const kind = readString(value, "kind");
  if (kind !== "macos.dialog" && kind !== "macos.sudo" && kind !== "browser.action") {
    return undefined;
  }
  const actionLabel = readString(value, "action_label");
  const command = readString(value, "command");
  const cwd = readString(value, "cwd");
  const initiator = readString(value, "initiator");
  const initiatorSigningId = readString(value, "initiator_signing_id");
  const initiatorTeamId = readString(value, "initiator_team_id");
  const initiatorVerified = readBoolean(value, "initiator_verified");
  const inputsSummary = readString(value, "inputs_summary");
  const oauthClient = readString(value, "oauth_client");
  const oauthRedirectHost = readString(value, "oauth_redirect_host");
  const oauthScopes = readString(value, "oauth_scopes");
  const origin = readString(value, "origin");
  const pageSummary = readString(value, "page_summary");
  const pageTitle = readString(value, "page_title");
  const path = readString(value, "path");
  const reason = readString(value, "reason");
  const scopeSummary = readString(value, "scope_summary");
  const targetUser = readString(value, "target_user");
  const vaultItemTitle = readString(value, "vault_item_title");
  return {
    ...(actionLabel ? { actionLabel } : {}),
    ...(command ? { command } : {}),
    ...(cwd ? { cwd } : {}),
    ...(initiator ? { initiator } : {}),
    ...(initiatorSigningId ? { initiatorSigningId } : {}),
    ...(initiatorTeamId ? { initiatorTeamId } : {}),
    ...(initiatorVerified !== undefined ? { initiatorVerified } : {}),
    ...(inputsSummary ? { inputsSummary } : {}),
    kind,
    ...(oauthClient ? { oauthClient } : {}),
    ...(oauthRedirectHost ? { oauthRedirectHost } : {}),
    ...(oauthScopes ? { oauthScopes } : {}),
    ...(origin ? { origin } : {}),
    ...(pageSummary ? { pageSummary } : {}),
    ...(pageTitle ? { pageTitle } : {}),
    ...(path ? { path } : {}),
    ...(reason ? { reason } : {}),
    ...(scopeSummary ? { scopeSummary } : {}),
    ...(targetUser ? { targetUser } : {}),
    ...(vaultItemTitle ? { vaultItemTitle } : {}),
  };
}

function readAuthorizationSource(
  record: Record<string, unknown>,
): NonNullable<RequestSummary["authorizationSource"]> {
  const source = readString(record, "authorization_source") ?? "unknown";
  if (
    source !== "beholder-authoritative" &&
    source !== "pwa-interactive" &&
    source !== "remembered-grant" &&
    source !== "pending" &&
    source !== "unknown"
  ) {
    throw new Error("The server returned an unknown authorization source.");
  }
  return source;
}

function readApplicationRecognition(
  record: Record<string, unknown>,
): "approved-before" | "first-approval" | "unverified" {
  const recognition = readRequiredString(record, "application_recognition");
  if (
    recognition !== "approved-before" &&
    recognition !== "first-approval" &&
    recognition !== "unverified"
  ) {
    throw new Error("The server returned an unknown application recognition state.");
  }
  return recognition;
}

export function normalizeRequestDetail(value: unknown): RequestDetail {
  const record = asRecord(value);
  const facts = Array.isArray(record.verified_facts) ? record.verified_facts : [];
  return {
    ...normalizeRequestSummary(record),
    verifiedFacts: facts.map((fact) => {
      const factRecord = asRecord(fact);
      return {
        label: readRequiredString(factRecord, "label"),
        value: readRequiredString(factRecord, "value"),
      };
    }),
  };
}

function readApplicationIdentity(value: unknown): ApplicationIdentity {
  if (!isRecord(value)) {
    return { assurance: "unverified", platform: "unsupported" };
  }
  const assurance = readRequiredString(value, "assurance");
  const platform = readRequiredString(value, "platform");
  if (assurance === "unverified") {
    if (platform !== "macos" && platform !== "unsupported") {
      throw new Error("The server returned an unknown application platform.");
    }
    return { assurance, platform };
  }
  if (
    assurance !== "verified-code-signature" ||
    platform !== "macos" ||
    readRequiredString(value, "principal_scheme") !==
      "macos-designated-requirement-v1"
  ) {
    throw new Error("The server returned an unknown application identity.");
  }
  const signerName = readString(value, "signer_name");
  const teamIdentifier = readString(value, "team_identifier");
  return {
    assurance,
    platform,
    principalId: readRequiredString(value, "principal_id"),
    principalScheme: "macos-designated-requirement-v1",
    ...(signerName ? { signerName } : {}),
    signingIdentifier: readRequiredString(value, "signing_identifier"),
    ...(teamIdentifier ? { teamIdentifier } : {}),
  };
}

function arrayField(record: Record<string, unknown>, key: string): unknown[] {
  const value = record[key];
  return Array.isArray(value) ? value : [];
}

function asRecord(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new Error("The server returned unrecognized data.");
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readRequiredString(record: Record<string, unknown>, key: string): string {
  const value = readString(record, key);
  if (value === undefined) throw new Error(`Server response is missing field: ${key}`);
  return value;
}

function readRequiredNumber(record: Record<string, unknown>, key: string): number {
  const value = record[key];
  if (typeof value === "number" && Number.isFinite(value)) return value;
  throw new Error(`Server response is missing numeric field: ${key}`);
}

function readString(
  record: Record<string, unknown> | undefined,
  key: string,
): string | undefined {
  if (!record) return undefined;
  const value = record[key];
  return typeof value === "string" ? value : undefined;
}

function readBoolean(
  record: Record<string, unknown> | undefined,
  key: string,
): boolean | undefined {
  if (!record) return undefined;
  const value = record[key];
  return typeof value === "boolean" ? value : undefined;
}

function normalizeBeholderDiagnostic(
  value: unknown,
): Pick<RequestSummary["client"], "beholderDiagnostic"> {
  if (!isRecord(value)) return {};
  const { schema_version, trace_id, stage, code, model_called, evidence_id } = value;
  if (
    schema_version !== 1 ||
    typeof trace_id !== "string" || !/^[a-f0-9]{32}$/.test(trace_id) ||
    (stage !== "lease" && stage !== "proxy" && stage !== "binding" && stage !== "core" && stage !== "model") ||
    typeof code !== "string" || !/^[a-z0-9._-]{1,96}$/.test(code) ||
    (model_called !== undefined && typeof model_called !== "boolean") ||
    (evidence_id !== undefined && (
      typeof evidence_id !== "string" || !/^[a-zA-Z0-9._:-]{8,96}$/.test(evidence_id)
    ))
  ) return {};
  return {
    beholderDiagnostic: {
      schema_version, trace_id, stage, code,
      ...(typeof model_called === "boolean" ? { model_called } : {}),
      ...(typeof evidence_id === "string" ? { evidence_id } : {}),
    },
  };
}
