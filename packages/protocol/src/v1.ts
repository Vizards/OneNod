export type EmptyRequest = Record<string, never>;
export type WebAuthnJsonObject = Record<string, unknown>;

export interface HumanStateResponse {
  authenticated: boolean;
  bootstrap_request_id?: string;
  csrf_token?: string;
  initialized: boolean;
  locked?: boolean;
}

export interface WebAuthnChallengeOptionsResponse {
  challenge_id: string;
  options: WebAuthnJsonObject;
}

export interface WebAuthnChallengeVerifyRequest {
  challenge_id: string;
  response: WebAuthnJsonObject;
}

export interface HumanBootstrapRequest {
  label: string;
}

export type HumanBootstrapResponse = WebAuthnChallengeOptionsResponse;
export type HumanBootstrapVerifyRequest = WebAuthnChallengeVerifyRequest;

export interface HumanBootstrapVerifyResponse {
  csrf_token: string;
  ok: true;
}

export type HumanSessionOptionsRequest = EmptyRequest;
export type HumanSessionOptionsResponse = WebAuthnChallengeOptionsResponse;
export type HumanSessionVerifyRequest = WebAuthnChallengeVerifyRequest;

export interface HumanSessionVerifyResponse {
  csrf_token: string;
  ok: true;
}

export interface RequesterEnrollmentRequest {
  device_id: string;
  display_name: string;
  /** Unpadded base64url of the raw 32-byte Ed25519 public key. */
  public_key: string;
}

export interface RequesterEnrollmentResponse {
  enrollment_id: string;
  expires_at: string;
  public_key_fingerprint: string;
  status: "pending";
}

export type RequesterEnrollmentStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "expired";

export interface RequesterEnrollmentStatusResponse {
  created_at: string;
  device_id: string;
  display_name: string;
  expires_at: string;
  id: string;
  public_key_fingerprint: string;
  status: RequesterEnrollmentStatus;
}

export interface RequesterEnrollmentListResponse {
  enrollments: RequesterEnrollmentStatusResponse[];
}

export interface RequesterSelfResponse {
  device_id: string;
  public_key_fingerprint: string;
  registered: true;
}

export type Decision = "approve" | "reject";
export type AuthorizationSource =
  | "beholder-authoritative"
  | "pwa-interactive"
  // Retained for reading legacy historical activity rows; new remembered grants are no longer issued.
  | "remembered-grant"
  | "pending"
  | "unknown";

export interface DecisionOptionsRequest {
  decision: Decision;
}

export type DecisionOptionsResponse = WebAuthnChallengeOptionsResponse;

export interface DecisionVerifyRequest {
  challenge_id: string;
  decision: Decision;
  response: WebAuthnJsonObject;
}

export interface DecisionVerifyResponse {
  ok: true;
  status: "approved" | "rejected";
}

export type RequesterEnrollmentOptionsRequest = DecisionOptionsRequest;
export type RequesterEnrollmentOptionsResponse = DecisionOptionsResponse;
export type RequesterEnrollmentVerifyRequest = DecisionVerifyRequest;
export type RequesterEnrollmentVerifyResponse = DecisionVerifyResponse;

export interface CatalogFieldResult {
  field_id: string;
  field_type: string;
  label: string;
}

export interface CatalogItemResult {
  category: string;
  fields: CatalogFieldResult[];
  item_id: string;
  ssh?: {
    algorithm: string;
    fingerprint: string;
    public_key: string;
    public_key_blob: string;
  };
  title: string;
  updated_at: string;
  version: number;
}

export interface CatalogSearchRequest {
  query: string;
}

export interface CatalogSearchResponse {
  items: CatalogItemResult[];
}

export interface CatalogItemRequest {
  item_id: string;
}

export interface CatalogItemResponse {
  item: CatalogItemResult;
}

/** Requester-reported diagnostics only; never evidence of authorization. */
export interface BeholderDiagnostic {
  schema_version: 1;
  trace_id: string;
  stage: "lease" | "proxy" | "binding" | "core" | "model";
  code: string;
  model_called?: boolean;
  evidence_id?: string;
}

export interface ClientObservationRequest {
  beholder_diagnostic?: BeholderDiagnostic;
  application: string;
  identity?: ApplicationIdentityRequest;
  source: "process-ancestry" | "unavailable";
}

export interface VerifiedMacOSApplicationIdentityRequest {
  assurance: "verified-code-signature";
  platform: "macos";
  principal_id: string;
  principal_scheme: "macos-designated-requirement-v1";
  signer_name?: string;
  signing_identifier: string;
  team_identifier?: string;
}

export interface UnverifiedApplicationIdentityRequest {
  assurance: "unverified";
  platform: "macos" | "unsupported";
}

export type ApplicationIdentityRequest =
  | VerifiedMacOSApplicationIdentityRequest
  | UnverifiedApplicationIdentityRequest;

export interface ApplicationAuthorizationScopeRequest {
  scope_id: string;
  scope_kind: "application";
}

export interface SshAuthorizationSessionRequest {
  agent_instance_public_key: string;
  proof: string;
  scope_id: string;
  // Protocol 1 clients used terminal-session. The Gateway accepts that shape
  // only as a rolling-upgrade bridge and never turns it into reusable authority.
  scope_kind: "application" | "terminal-session";
}

export interface SshAuthenticationOperationRequest {
  authentication_method:
    | "publickey"
    | "publickey-hostbound-v00@openssh.com";
  kind: "ssh.authentication";
  remote_username: string;
  server_host_key_fingerprint?: string;
  session_binding: "verified" | "unavailable";
  service: "ssh-connection";
  session_id_fingerprint: string;
}

export interface SshOpaqueSignatureOperationRequest {
  kind: "ssh.opaque-signature";
}

export interface GitSshSignatureOperationRequest {
  kind: "git.ssh-signature";
  namespace: "git";
}

export type SshOperationRequest =
  | GitSshSignatureOperationRequest
  | SshAuthenticationOperationRequest
  | SshOpaqueSignatureOperationRequest;

/**
 * A short-lived, single-use authorization issued by the root-controlled
 * Beholder Core. The signed target is the SHA-256 of the canonical request
 * body with this envelope omitted, so the Gateway can independently rebuild
 * and verify the exact operation that the model evaluated.
 */
export interface BeholderAuthorizationRequest {
  schema_version: 1;
  decision: "allow";
  evidence_id: string;
  expires_at: number;
  issued_at: number;
  key_id: string;
  operation_target_sha256: string;
  requester_device_id: string;
  signature: string;
}

/** Non-privileged, interactive-only check. The challenge is generated by the Gateway. */
export interface SystemAuthCheckCreateRequest {
  action: "system.auth.check";
  client: ClientObservationRequest;
  idempotency_key: string;
  public_key: string;
}

export interface SystemAuthChallenge {
  request_id: string;
  sender_key: string;
  iv: string;
  ciphertext: string;
}

export type SystemAuthCheckResult =
  | { outcome: "cancelled" | "failed" }
  | { outcome: "answered"; proof: string };

export type SystemAuthKind = "macos.dialog" | "macos.sudo" | "browser.action";

export interface SystemAuthDialogTarget {
  initiator: string;
  initiator_signing_id?: string;
  initiator_team_id?: string;
  initiator_verified?: boolean;
  kind: "macos.dialog";
  reason: string;
  scope_summary?: string;
}

export interface SystemAuthSudoTarget {
  command: string;
  cwd?: string;
  kind: "macos.sudo";
  target_user?: string;
}

export interface SystemAuthBrowserActionTarget {
  action_label: string;
  inputs_summary?: string;
  kind: "browser.action";
  oauth_client?: string;
  oauth_redirect_host?: string;
  oauth_scopes?: string;
  origin: string;
  page_summary?: string;
  page_title: string;
  path: string;
}

export type SystemAuthTarget =
  | SystemAuthDialogTarget
  | SystemAuthSudoTarget
  | SystemAuthBrowserActionTarget;

/** Interactive-only macOS system auth (sealed Vault item) or browser action approval. */
export interface SystemAuthCreateRequest {
  action: "system.auth";
  client: ClientObservationRequest;
  expected_version?: number;
  field_id?: string;
  idempotency_key: string;
  item_id?: string;
  target: SystemAuthTarget;
}

export interface SystemAuthResultRequest {
  detail?: string;
  outcome: "completed" | "failed" | "cancelled";
}

export interface SecretReadCreateRequest {
  action: "secret.read";
  authorization_scope?: ApplicationAuthorizationScopeRequest;
  beholder_authorization?: BeholderAuthorizationRequest;
  client: ClientObservationRequest;
  expected_version: number;
  field_id: string;
  idempotency_key: string;
  item_id: string;
}

/**
 * Resolve a bounded set of fields from one pinned item version as one
 * approval and one Executor operation. The field IDs are sorted and unique so
 * the signed request has one canonical representation.
 */
export interface CredentialUseCreateRequest {
  action: "credential.use";
  authorization_scope?: ApplicationAuthorizationScopeRequest;
  beholder_authorization?: BeholderAuthorizationRequest;
  client: ClientObservationRequest;
  expected_version: number;
  field_ids: string[];
  idempotency_key: string;
  item_id: string;
}

export type WritableItemCategory =
  | "ApiCredentials"
  | "Login"
  | "Password"
  | "SecureNote"
  | "SshKey";

export type WritableItemFieldType = "Concealed" | "Email" | "Text" | "Url";
export type WritableItemCreateFieldType = WritableItemFieldType | "SshKey";

export type SshSignatureAlgorithm =
  | "rsa-sha2-256"
  | "rsa-sha2-512"
  | "ssh-ed25519";

export interface ItemCreateFieldRequest {
  field_id: string;
  field_type: WritableItemCreateFieldType;
  label: string;
  value: string;
}

export interface ItemCreateRequest {
  action: "item.create";
  beholder_authorization?: BeholderAuthorizationRequest;
  category: WritableItemCategory;
  client: ClientObservationRequest;
  fields: ItemCreateFieldRequest[];
  idempotency_key: string;
  title: string;
}

export type ItemPatchOperationRequest =
  | {
      field_id: string;
      field_type: WritableItemFieldType;
      label: string;
      op: "add";
      value: string;
    }
  | {
      field_id: string;
      op: "replace";
      value: string;
    }
  | {
      field_id: string;
      op: "remove";
    };

export interface ItemPatchRequest {
  action: "item.patch";
  beholder_authorization?: BeholderAuthorizationRequest;
  client: ClientObservationRequest;
  expected_version: number;
  idempotency_key: string;
  item_id: string;
  operations: ItemPatchOperationRequest[];
}

export interface ItemArchiveRequest {
  action: "item.archive";
  beholder_authorization?: BeholderAuthorizationRequest;
  client: ClientObservationRequest;
  expected_version: number;
  idempotency_key: string;
  item_id: string;
}

export type ItemMutationRequest =
  | ItemCreateRequest
  | ItemPatchRequest
  | ItemArchiveRequest;

export interface SshSignCreateRequest {
  action: "ssh.sign";
  algorithm: SshSignatureAlgorithm;
  authorization_session?: SshAuthorizationSessionRequest;
  beholder_authorization?: BeholderAuthorizationRequest;
  client: ClientObservationRequest;
  data: string;
  expected_fingerprint: string;
  expected_version: number;
  idempotency_key: string;
  item_id: string;
  operation: SshOperationRequest;
}

export interface SshSignConsumeResponse {
  algorithm: SshSignatureAlgorithm;
  fingerprint: string;
  item_id: string;
  ok: true;
  public_key_blob: string;
  request_id: string;
  signature_blob: string;
  status: "consumed";
  version: number;
}

export type ItemMutationConsumeResponse =
  | {
      item_id: string;
      ok: true;
      request_id: string;
      status: "consumed";
      version?: number;
    }
  | {
      ok: true;
      request_id: string;
      status: "unknown";
    };

export type SecretReadStatus =
  | "pending"
  | "approved"
  | "rejected"
  | "expired"
  | "executing"
  | "consumed"
  | "error"
  | "unknown";

export interface SecretReadCreateResponse {
  authorization_source?: AuthorizationSource;
  expires_at: string;
  request_id: string;
  status: SecretReadStatus;
}

export interface SecretReadStatusResponse {
  authorization_source?: AuthorizationSource;
  authorized_until?: string;
  error?: string;
  expires_at: string;
  item_id?: string;
  request_id: string;
  status: SecretReadStatus;
  version?: number;
}

export interface SecretReadDetailResponse {
  action: "secret.read";
  authorized_until?: string;
  client: {
    application: string;
    source: "process-ancestry" | "unavailable";
  };
  created_at: string;
  error?: string;
  expected_version: number;
  expires_at: string;
  field_id: string;
  item_id: string;
  request_id: string;
  requester_name: string;
  status:
    | "pending"
    | "authenticating"
    | "submitting"
    | "approved"
    | "consumed"
    | "denied"
    | "expired"
    | "error";
  target_label: string;
  verified_facts: Array<{
    label: string;
    value: string;
  }>;
  verified_version: number;
}

export type ApprovalDecision = Decision;
export type ApprovalOptionsRequest = DecisionOptionsRequest;
export type ApprovalOptionsResponse = DecisionOptionsResponse;
export type ApprovalVerifyRequest = DecisionVerifyRequest;
export type ApprovalVerifyResponse = DecisionVerifyResponse;

export interface ConsumeResponse {
  ok: true;
  request_id: string;
  status: "consumed";
  value: string;
}

export interface CredentialUseFieldValue {
  field_id: string;
  value: string;
}

export interface CredentialUseConsumeResponse {
  item_id: string;
  ok: true;
  request_id: string;
  status: "consumed";
  values: CredentialUseFieldValue[];
  version: number;
}
