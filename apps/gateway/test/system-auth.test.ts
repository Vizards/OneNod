import assert from "node:assert/strict";
import test from "node:test";

import {
  encodeSystemAuthOperationSummary,
  isValidSealedSystemAuthEnvelope,
  parseSystemAuthOperationSummary,
  parseSystemAuthTarget,
  systemAuthFieldLabel,
  systemAuthMetadataFacts,
  systemAuthTitle,
} from "../src/worker/system-auth.js";
import { GatewayHttpError } from "../src/worker/approval-http.js";
import {
  projectHumanRequestDetail,
  projectHumanRequestSummary,
  readOnlyRequestState,
} from "../src/worker/approval-projection.js";
import type { RequestRow } from "../src/worker/approval-types.js";

test("parseSystemAuthTarget validates macOS dialog and sudo targets strictly", () => {
  const dialog = parseSystemAuthTarget({
    initiator: "authcenter-platform",
    initiator_signing_id: "com.iftech.authcenter-platform",
    initiator_team_id: "TEAM123456",
    initiator_verified: true,
    kind: "macos.dialog",
    reason: "Allow Codex to use authcenter",
    scope_summary: "Authorizes the current Codex instance for up to 72 hours.",
  });
  assert.equal(dialog.kind, "macos.dialog");
  assert.equal(systemAuthTitle(dialog), "authcenter-platform");
  assert.equal(
    systemAuthFieldLabel(dialog, "OneNod System Auth — Mac mini"),
    "macOS dialog · OneNod System Auth — Mac mini",
  );

  const sudo = parseSystemAuthTarget({
    command: "sudo -A -k id",
    cwd: "/Users/Vizards/Developer/1password-remote",
    kind: "macos.sudo",
    target_user: "root",
  });
  assert.equal(sudo.kind, "macos.sudo");
  assert.equal(systemAuthTitle(sudo), "sudo -A -k id");
  assert.equal(
    systemAuthFieldLabel(sudo, "OneNod System Auth — Mac mini"),
    "sudo · OneNod System Auth — Mac mini",
  );

  assert.throws(
    () => parseSystemAuthTarget({ kind: "unknown", command: "id" }),
    (error: unknown) =>
      error instanceof GatewayHttpError &&
      error.code === "system_auth_target_invalid" &&
      error.status === 400,
  );
  assert.throws(
    () => parseSystemAuthTarget({ kind: "macos.sudo", command: "id", extra: 1 }),
    (error: unknown) =>
      error instanceof GatewayHttpError &&
      error.code === "request_schema_invalid" &&
      error.status === 400,
  );
});

test("system.auth metadata round-trips into request summary, detail facts, and unknown timeout", () => {
  const target = parseSystemAuthTarget({
    initiator: "authcenter-platform",
    initiator_signing_id: "com.iftech.authcenter-platform",
    initiator_verified: true,
    kind: "macos.dialog",
    reason: "Allow Lody to use authcenter",
    scope_summary: "Authorizes current app instance for up to 72 hours",
  });
  const encoded = encodeSystemAuthOperationSummary(
    target,
    "OneNod System Auth — Mac mini",
  );
  const decoded = parseSystemAuthOperationSummary(encoded);
  assert.ok(decoded);
  assert.equal(decoded.kind, "macos.dialog");
  assert.equal(decoded.vault_item_title, "OneNod System Auth — Mac mini");

  const facts = systemAuthMetadataFacts(decoded);
  assert.ok(facts.some((fact) => fact.label === "Initiator" && fact.value === "authcenter-platform"));
  assert.ok(facts.some((fact) => fact.label === "Scope" && fact.value.includes("72 hours")));

  const now = 1_800_000_000_000;
  const row: RequestRow = {
    action: "system.auth",
    application_assurance: "verified-code-signature",
    application_principal_id: "principal-1",
    application_principal_scheme: "macos-designated-requirement-v1",
    application_scope_id: null,
    application_signer_name: "OneNod Local Code Signing",
    application_signing_identifier: "dev.onenod.system-auth",
    application_team_identifier: null,
    authorization_source: "pwa-interactive",
    authorized_until: now + 30_000,
    beholder_evidence_id: null,
    beholder_key_id: null,
    client_application: "OneNodSystemAuth",
    client_source: "process-ancestry",
    consumed_at: null,
    created_at: now - 5_000,
    decided_at: now - 1_000,
    error_code: null,
    execution_started_at: now,
    expected_version: 1,
    expires_at: now + 115_000,
    field_id: "sealed_envelope",
    field_label: "macOS dialog · OneNod System Auth — Mac mini",
    field_type: "Concealed",
    id: "01950000-0000-7000-8000-000000000001",
    item_id: "item-mac-mini",
    item_title: "authcenter-platform",
    legacy_ssh_signed_consume: 0,
    operation_summary: encoded,
    requester_device_id: "device-mac-mini",
    requester_name: "Mac mini",
    secret_grant_id: null,
    ssh_agent_instance_public_key: null,
    ssh_grant_id: null,
    ssh_scope_id: null,
    ssh_scope_kind: null,
    status: "executing",
  };

  const summary = projectHumanRequestSummary(row);
  assert.equal(summary.action, "system.auth");
  assert.equal(summary.status, "checking");
  assert.equal(summary.system_auth?.initiator, "authcenter-platform");
  assert.equal(summary.system_auth?.vault_item_title, "OneNod System Auth — Mac mini");

  const detail = projectHumanRequestDetail(row);
  assert.ok(detail.verified_facts.some((f) => f.label === "Sealed Vault item"));

  const timedOut = readOnlyRequestState(row, now + 31_000);
  assert.equal(timedOut.status, "error");
  assert.equal(timedOut.error_code, "execution_outcome_unknown");
  assert.equal(projectHumanRequestSummary(timedOut).status, "unknown");
});

test("parseSystemAuthTarget validates generic browser.action OAuth/consent targets", () => {
  const browser = parseSystemAuthTarget({
    action_label: "Allow",
    inputs_summary: "code=ABCD-1234",
    kind: "browser.action",
    oauth_client: "wrangler-cli",
    oauth_redirect_host: "localhost:8976",
    oauth_scopes: "account:read workers_scripts:write",
    origin: "https://dash.cloudflare.com",
    page_summary: "Wrangler wants access to your Cloudflare account.",
    page_title: "Authorize Wrangler · Cloudflare",
    path: "/oauth2/auth",
  });
  assert.equal(browser.kind, "browser.action");
  assert.equal(systemAuthTitle(browser), "dash.cloudflare.com · Allow");
  assert.equal(systemAuthFieldLabel(browser), "Authorize Wrangler · Cloudflare");

  const encoded = encodeSystemAuthOperationSummary(browser);
  const decoded = parseSystemAuthOperationSummary(encoded);
  assert.ok(decoded);
  assert.equal(decoded.kind, "browser.action");
  assert.equal(decoded.oauth_client, "wrangler-cli");
  assert.equal(decoded.vault_item_title, undefined);
  const facts = systemAuthMetadataFacts(decoded);
  assert.ok(facts.some((f) => f.label === "Site" && f.value === "https://dash.cloudflare.com/oauth2/auth"));
  assert.ok(facts.some((f) => f.label === "Non-secret input" && f.value === "code=ABCD-1234"));

  assert.throws(
    () =>
      parseSystemAuthTarget({
        action_label: "Allow",
        kind: "browser.action",
        origin: "javascript:alert(1)",
        page_title: "Bad",
        path: "/oauth",
      }),
    (error: unknown) =>
      error instanceof GatewayHttpError &&
      error.code === "system_auth_target_invalid" &&
      error.status === 400,
  );

  const longScopes = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/drive.readonly",
    "https://www.googleapis.com/auth/contacts.readonly",
    "https://www.googleapis.com/auth/spreadsheets.readonly",
    "https://www.googleapis.com/auth/cloud-platform",
  ].join(" ");
  assert.ok(longScopes.length > 240);
  const longBrowser = parseSystemAuthTarget({
    action_label: "Allow",
    kind: "browser.action",
    oauth_scopes: longScopes,
    origin: "https://accounts.google.com",
    page_title: "Sign in with Google",
    path: "/o/oauth2/v2/auth",
  });
  assert.equal(longBrowser.kind, "browser.action");
  assert.equal(longBrowser.oauth_scopes, longScopes);

  assert.throws(
    () =>
      parseSystemAuthTarget({
        action_label: "Allow",
        kind: "browser.action",
        oauth_scopes: "a".repeat(2049),
        origin: "https://accounts.google.com",
        page_title: "Too long",
        path: "/o/oauth2/v2/auth",
      }),
    (error: unknown) =>
      error instanceof GatewayHttpError &&
      error.code === "text_invalid" &&
      error.status === 400,
  );
  assert.throws(
    () =>
      parseSystemAuthTarget({
        action_label: "Allow",
        kind: "browser.action",
        origin: "https://dash.cloudflare.com/extra",
        page_title: "Bad",
        path: "/oauth",
      }),
    (error: unknown) =>
      error instanceof GatewayHttpError &&
      error.code === "system_auth_target_invalid" &&
      error.status === 400,
  );
});

test("isValidSealedSystemAuthEnvelope accepts base64-encoded and raw sealed envelopes bound to requester", () => {
  const envelopeJson = JSON.stringify({
    combinedCiphertextB64: "YWJjZGVm",
    createdAt: "2026-12-12T00:00:00Z",
    deviceID: "device-mac-mini",
    ephemeralPublicKeyB64: "MTIzNDU2",
    hostUUID: "host-1",
    keyFingerprint: "fp-1",
    uid: 501,
    username: "Vizards",
    version: "onenod-system-auth-v1",
  });
  const base64Envelope = Buffer.from(envelopeJson, "utf8").toString("base64");
  assert.equal(isValidSealedSystemAuthEnvelope(base64Envelope, "device-mac-mini"), true);
  assert.equal(isValidSealedSystemAuthEnvelope(envelopeJson, "device-mac-mini"), true);
  assert.equal(isValidSealedSystemAuthEnvelope(base64Envelope, "device-macbook"), false);
  assert.equal(isValidSealedSystemAuthEnvelope("plain-password", "device-mac-mini"), false);
});
