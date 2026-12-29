import {
  canonicalJsonSha256Base64Url,
  decodeBase64Url,
  type BeholderAuthorizationRequest,
  type CatalogItemRequest,
  type CatalogSearchRequest,
  type CredentialUseCreateRequest,
  type ItemMutationRequest,
  type SecretReadCreateRequest,
  type SshSignCreateRequest,
  type SystemAuthCheckCreateRequest,
  type SystemAuthCreateRequest,
} from "@onenod/protocol";

import { sealSystemCheck } from "./system-auth-check.js";
import {
  encodeSystemAuthOperationSummary,
  parseSystemAuthTarget,
  systemAuthFieldLabel,
  systemAuthTitle,
} from "./system-auth.js";
import { ownedBytes } from "../shared/owned-bytes.js";
import {
  type CatalogExecutorItem,
} from "./gateway-envelope.js";
import {
  describeItemMutation,
  mutationExecutorBody,
  parseItemMutationRequest,
} from "./item-mutation.js";
import {
  publicRequestState,
  projectRequesterStatus,
  readOnlyRequestState,
} from "./approval-projection.js";
import {
  GatewayHttpError,
  advanceRateWindow,
  applicationIdentityColumns,
  assertExactKeys,
  classifyStorageError,
  iso,
  json,
  readJsonObject,
  safeApplicationAuthorizationScope,
  safeErrorName,
  safeIdentifier,
  safePositiveInteger,
  safeText,
  verifiedClientObservation,
} from "./approval-http.js";
import {
  claimBeholderAuthorization,
  insertRequest,
} from "./approval-request-repository.js";
import { ApprovalRequestStore } from "./approval-request-store.js";
import { ApprovalExecutor } from "./approval-executor.js";
import { ApprovalNotifications } from "./approval-notifications.js";
import { HumanAccess } from "./human-access.js";
import { legacySshSignedConsumeEligible } from "./legacy-consume-bridge.js";
import {
  encryptPendingPayload,
  type EncryptedPendingPayload,
} from "./pending-payload.js";
import {
  applicationBoundSshAuthorizationSession,
  describeSshSign,
  parseSshSignRequest,
  sshAuthorizationProofMaterial,
  sshSignExecutorBody,
} from "./ssh-sign.js";
import {
  pollingTokensMatch,
  readRequestPollingBearer,
} from "./request-polling.js";
import { RequesterAccess } from "./requester-access.js";
import type { RequesterIdentity } from "./requester-auth.js";
import type {
  RateWindow,
  RequestCreationReservation,
  ValidatedClientObservation,
} from "./approval-types.js";
import {
  storeTrustedCatalogItems,
  trustedCatalogFields,
} from "./trusted-catalog-metadata.js";
import {
  evaluateBeholderAuthorization,
  separateBeholderAuthorization,
  type BeholderAuthorizationEvaluation,
} from "./beholder-authorization.js";

const APPROVAL_TTL_MS = 2 * 60_000;
const AUTHORIZATION_TTL_MS = 30_000;
const CATALOG_RATE_WINDOW_MS = 60_000;
const CATALOG_RATE_MAX = 30;
const CATALOG_RATE_MAX_ENTRIES = 2_048;

export interface ApprovalRequestAdmissionCallbacks {
  assertStorageGrowthAllowed(): void;
  audit(event: string, requestId?: string, actorId?: string): void;
  releaseRequestCreationRate(reservation: RequestCreationReservation): void;
  reserveNewApproval(requesterDeviceId: string, mutation: boolean): () => void;
  reserveRequestCreationRate(
    requesterDeviceId: string,
    body: unknown,
  ): RequestCreationReservation | undefined;
}

/** Authenticated request admission and idempotent creation. */
export class ApprovalRequestAdmission {
  private readonly catalogWindows = new Map<string, RateWindow>();

  constructor(
    private readonly ctx: DurableObjectState,
    private readonly env: Env,
    private readonly executor: ApprovalExecutor,
    private readonly human: HumanAccess,
    private readonly notifications: ApprovalNotifications,
    private readonly requester: RequesterAccess,
    private readonly requestStore: ApprovalRequestStore,
    private readonly callbacks: ApprovalRequestAdmissionCallbacks,
  ) {}

  private get sql(): SqlStorage { return this.ctx.storage.sql; }

  private first<T>(query: string, ...bindings: unknown[]): T | undefined {
    return this.sql.exec<Record<string, SqlStorageValue>>(query, ...bindings)
      .toArray()[0] as unknown as T | undefined;
  }

  private assertCatalogRate(requesterDeviceId: string): void {
    const now = Date.now();
    const current = this.catalogWindows.get(requesterDeviceId) ?? {
      count: 0,
      startedAt: now,
    };
    this.catalogWindows.delete(requesterDeviceId);
    this.catalogWindows.set(
      requesterDeviceId,
      advanceRateWindow(
        current,
        now,
        CATALOG_RATE_WINDOW_MS,
        CATALOG_RATE_MAX,
        "catalog_rate_limited",
      ),
    );
    while (this.catalogWindows.size > CATALOG_RATE_MAX_ENTRIES) {
      const oldest = this.catalogWindows.keys().next().value as
        | string
        | undefined;
      if (!oldest) break;
      this.catalogWindows.delete(oldest);
    }
  }

  async catalogSearch(
    request: Request,
    path: string,
  ): Promise<Response> {
    const body = await readJsonObject<CatalogSearchRequest>(request);
    const requester = await this.requester.authenticateSignedRequest(
      request,
      path,
      body,
    );
    if (this.human.gatewayRuntimeState().locked === 1) {
      throw new GatewayHttpError("gateway_locked", 423);
    }
    this.callbacks.assertStorageGrowthAllowed();
    // Best-effort protection for the external 1Password quota and runaway
    // requester loops. This in-memory window is deliberately not an auth gate.
    this.assertCatalogRate(requester.deviceId);
    const query =
      body.query === ""
        ? ""
        : safeText(body.query, 128);
    const items = await this.executor.executeCatalog(query);
    storeTrustedCatalogItems(this.ctx.storage, items);
    this.human.assertGatewayUnlocked();
    this.requester.assertRequesterActive(requester.deviceId);
    return json({ items });
  }

  async catalogItem(request: Request, path: string): Promise<Response> {
    const body = await readJsonObject<CatalogItemRequest>(request);
    const requester = await this.requester.authenticateSignedRequest(
      request,
      path,
      body,
    );
    if (this.human.gatewayRuntimeState().locked === 1) {
      throw new GatewayHttpError("gateway_locked", 423);
    }
    this.callbacks.assertStorageGrowthAllowed();
    assertExactKeys(body, ["item_id"]);
    this.assertCatalogRate(requester.deviceId);
    const item = await this.executor.executeItemMetadata(
      safeIdentifier(body.item_id, "item_id"),
    );
    storeTrustedCatalogItems(this.ctx.storage, [item]);
    this.human.assertGatewayUnlocked();
    this.requester.assertRequesterActive(requester.deviceId);
    return json({ item });
  }

  async createApprovalRequest(
    request: Request,
    path: string,
  ): Promise<Response> {
    const signedBody = await readJsonObject<
      (CredentialUseCreateRequest | SecretReadCreateRequest | ItemMutationRequest | SshSignCreateRequest | SystemAuthCheckCreateRequest | SystemAuthCreateRequest) &
        { beholder_authorization?: BeholderAuthorizationRequest }
    >(request);
    let rateReservation: RequestCreationReservation | undefined;
    try {
      const requester = await this.requester.authenticateSignedRequest(
        request,
        path,
        signedBody,
        (identity) => {
          // Storage pressure is independent of requester identity, but running
          // this hook after signature verification avoids exposing diagnostics
          // to unauthenticated callers while still rejecting before nonce growth.
          this.callbacks.assertStorageGrowthAllowed();
          rateReservation = this.callbacks.reserveRequestCreationRate(identity.deviceId, signedBody);
        },
      );
      const runtime = this.human.gatewayRuntimeState();
      if (runtime.locked === 1) {
        this.callbacks.audit("locked_request_rejected", undefined, requester.deviceId);
        throw new GatewayHttpError("gateway_locked", 423);
      }
      // System auth and diagnostics must always receive their own interactive
      // human decision. Validate the original signed body before removing any
      // optional authority envelope.
      if (signedBody.action === "system.auth.check") {
        return await this.createSystemCheck(
          signedBody, requester, runtime.lock_generation,
          await verifiedClientObservation(signedBody.client, request, requester),
        );
      }
      if (signedBody.action === "system.auth") {
        return await this.createSystemAuth(
          signedBody, requester, runtime.lock_generation,
          await verifiedClientObservation(signedBody.client, request, requester),
        );
      }
      const separated = separateBeholderAuthorization(
        signedBody as unknown as Record<string, unknown>,
      );
      const body = separated.semanticBody as unknown as
        CredentialUseCreateRequest | SecretReadCreateRequest | ItemMutationRequest | SshSignCreateRequest;
      const beholder = await evaluateBeholderAuthorization({
        authorization: separated.authorization,
        ...(this.env.BEHOLDER_AUTHORITY_KEYS
          ? { authorityKeysJson: this.env.BEHOLDER_AUTHORITY_KEYS }
          : {}),
        ...(this.env.BEHOLDER_AUTHORITY_MODE
          ? { authorityMode: this.env.BEHOLDER_AUTHORITY_MODE }
          : {}),
        requesterDeviceId: requester.deviceId,
        semanticBody: body,
      });
      const context = await verifiedClientObservation(
        body.client,
        request,
        requester,
      );
      const legacySshSignedConsume =
        legacySshSignedConsumeEligible(body) &&
        Boolean(this.first<{ device_id: string }>(
          `SELECT device_id FROM legacy_bearerless_ssh_requesters
           WHERE device_id = ? AND expires_at > ?`,
          requester.deviceId,
          Date.now(),
        ));
      if (
        body.action === "item.create" ||
        body.action === "item.patch" ||
        body.action === "item.archive"
      ) {
        return await this.createItemMutationRequest(body, requester, context, beholder);
      }
      if (body.action === "ssh.sign") {
        return await this.createSshSignRequest(
          body,
          requester,
          context,
          legacySshSignedConsume,
          beholder,
        );
      }
      if (body.action === "credential.use") {
        return await this.createCredentialUseRequest(body, requester, context, beholder);
      }
      if (body.action !== "secret.read") {
        throw new GatewayHttpError("unsupported_action", 400);
      }
      assertExactKeys(body, [
        "action",
        ...(body.authorization_scope === undefined ? [] : ["authorization_scope"]),
        "client",
        "expected_version",
        "field_id",
        "idempotency_key",
        "item_id",
      ]);
      const authorizationScope = body.authorization_scope === undefined
        ? undefined
        : safeApplicationAuthorizationScope(body.authorization_scope);
      if (
        authorizationScope &&
        (context.identity.assurance !== "verified-code-signature" ||
          authorizationScope.scope_id !== context.identity.principal_id)
      ) {
        throw new GatewayHttpError("authorization_scope_invalid", 400);
      }
      const itemId = safeIdentifier(body.item_id, "item_id");
      const fieldId = safeIdentifier(body.field_id, "field_id");
      const expectedVersion = safePositiveInteger(
        body.expected_version,
        "expected_version",
      );
      const idempotencyKey = safeIdentifier(
        body.idempotency_key,
        "idempotency_key",
      );
      const bodyHash = await canonicalJsonSha256Base64Url(body);
      const existing = this.first<{
        authorization_source: string;
        body_hash: string;
        expires_at: number;
        id: string;
        status: string;
      }>(
        `SELECT id, status, expires_at, body_hash, authorization_source FROM requests
         WHERE requester_device_id = ? AND idempotency_key = ?`,
        requester.deviceId,
        idempotencyKey,
      );
      if (existing) {
        if (existing.body_hash !== bodyHash) {
          throw new GatewayHttpError("idempotency_conflict", 409);
        }
        return json({
          authorization_source: existing.authorization_source,
          expires_at: iso(existing.expires_at),
          poll_token: await this.requester.requestPollingToken(
            existing.id,
            requester.deviceId,
          ),
          request_id: existing.id,
          status: publicRequestState(existing.status),
        });
      }
      const releaseApproval = this.callbacks.reserveNewApproval(requester.deviceId, false);
      try {
        const metadata =
          this.executor.cachedSecretMetadata(itemId, fieldId, expectedVersion) ??
          (await this.executor.executeSecretMetadata(itemId, fieldId));
        if (metadata.version !== expectedVersion) {
          throw new GatewayHttpError("item_stale", 409);
        }
        const now = Date.now();
        const expiresAt = now + APPROVAL_TTL_MS;
        const requestId = crypto.randomUUID();
        let modelAuthorized = beholder.accepted !== undefined;
        let initialStatus = modelAuthorized ? "approved" : "pending";
        let authorizedUntil = initialStatus === "approved" ? now + AUTHORIZATION_TTL_MS : null;
        let authorizationSource = modelAuthorized
          ? "beholder-authoritative"
          : "pending";
        const requestRecord = {
          action: "secret.read",
          authorization_source: authorizationSource,
          application_scope_id: authorizationScope?.scope_id ?? null,
          authorized_until: authorizedUntil,
          body_hash: bodyHash,
          beholder_evidence_id: modelAuthorized ? beholder.accepted!.evidenceId : null,
          beholder_key_id: modelAuthorized ? beholder.accepted!.keyId : null,
          client_application: context.application,
          client_source: context.source,
        beholder_diagnostic: context.beholder_diagnostic ? JSON.stringify(context.beholder_diagnostic) : null,
          consumed_at: null,
          created_at: now,
          decided_at: initialStatus === "approved" ? now : null,
          error_code: null,
          execution_started_at: null,
          expected_version: expectedVersion,
          expires_at: expiresAt,
          field_id: fieldId,
          field_label: metadata.field_label,
          field_type: metadata.field_type,
          id: requestId,
          idempotency_key: idempotencyKey,
          item_id: itemId,
          item_title: metadata.item_title,
          legacy_ssh_signed_consume: 0,
          requester_device_id: requester.deviceId,
          requester_name: requester.displayName,
          secret_grant_id: null,
          ssh_agent_instance_public_key: null,
          ssh_grant_id: null,
          ssh_scope_id: null,
          ssh_scope_kind: null,
          status: initialStatus,
          ...applicationIdentityColumns(context.identity),
        };
        try {
          this.ctx.storage.transactionSync(() => {
            this.callbacks.assertStorageGrowthAllowed();
            this.human.assertGatewayUnlocked();
            if (modelAuthorized && !claimBeholderAuthorization(
              this.sql,
              requestId,
              requester.deviceId,
              beholder.accepted!,
              Date.now(),
            )) {
              modelAuthorized = false;
              initialStatus = "pending";
              authorizedUntil = null;
              authorizationSource = "pending";
              requestRecord.authorization_source = authorizationSource;
              requestRecord.authorized_until = authorizedUntil;
              requestRecord.beholder_evidence_id = null;
              requestRecord.beholder_key_id = null;
              requestRecord.decided_at = null;
              requestRecord.status = initialStatus;
            }
            insertRequest(this.sql, requestRecord);
          });
        } catch (error) {
          console.error(
            JSON.stringify({
              errorName: safeErrorName(error),
              event: "request_creation_stage_failed",
              stage: "persist_request",
              storageErrorClass: classifyStorageError(error),
            }),
          );
          throw error;
        }
        try {
          this.callbacks.audit(
            modelAuthorized ? "request_beholder_approved" : "request_created",
            requestId,
            modelAuthorized ? beholder.accepted!.evidenceId : requester.deviceId,
          );
        } catch (error) {
          console.error(
            JSON.stringify({
              errorName: safeErrorName(error),
              event: "request_creation_stage_failed",
              stage: "persist_audit",
            }),
          );
          throw error;
        }
        this.notifications.broadcastHumanEvent("request.changed", requestId);
        if (initialStatus === "pending") {
          this.notifications.queueApprovalPush({
            body: "Open the approval queue to approve or deny this request.",
            requestId,
            tag: `request-${requestId}`,
            title: "New 1Password approval request",
            url: `/requests#request-${requestId}`,
          });
        }
        return json(
          {
            expires_at: iso(expiresAt),
            authorization_source: authorizationSource,
            poll_token: await this.requester.requestPollingToken(requestId, requester.deviceId),
            request_id: requestId,
            status: initialStatus,
          },
          201,
        );
      } finally {
        releaseApproval();
      }
    } finally {
      if (rateReservation) this.callbacks.releaseRequestCreationRate(rateReservation);
    }
  }

  private async createSystemCheck(
    body: SystemAuthCheckCreateRequest,
    requester: RequesterIdentity,
    lockGeneration: number,
    context: ValidatedClientObservation,
  ): Promise<Response> {
    assertExactKeys(body, ["action", "client", "idempotency_key", "public_key"]);
    if (context.identity.assurance !== "verified-code-signature" || context.beholder_diagnostic) {
      throw new GatewayHttpError("check_application_invalid", 400);
    }
    const idempotencyKey = safeIdentifier(body.idempotency_key, "idempotency_key");
    const bodyHash = await canonicalJsonSha256Base64Url(body);
    const deviceId = requester.deviceId;
    const requestId = crypto.randomUUID();
    const release = this.callbacks.reserveNewApproval(deviceId, false);
    try {
      const { challenge, proofDigest } = await sealSystemCheck(
        body.public_key, requestId, deviceId, bodyHash,
      );
      // Re-check mutable state after crypto and keep the idempotency lookup
      // and the insert in the same synchronous transaction.
      const row = this.ctx.storage.transactionSync(() => {
        this.callbacks.assertStorageGrowthAllowed();
        this.human.assertGatewayUnlocked();
        if (this.human.gatewayRuntimeState().lock_generation !== lockGeneration) {
          throw new GatewayHttpError("check_interrupted", 409);
        }
        this.requester.assertRequesterActive(deviceId);
        const previous = this.first<{
          authorization_source: string; body_hash: string; expires_at: number; id: string; status: string;
        }>(
          `SELECT id, status, expires_at, body_hash, authorization_source FROM requests
           WHERE requester_device_id = ? AND idempotency_key = ?`,
          deviceId, idempotencyKey,
        );
        if (previous) {
          if (previous.body_hash !== bodyHash) throw new GatewayHttpError("idempotency_conflict", 409);
          return previous;
        }
        const now = Date.now();
        const record = {
          action: body.action,
          authorization_source: "pending",
          application_scope_id: null,
          authorized_until: null,
          body_hash: bodyHash,
          beholder_evidence_id: null,
          beholder_key_id: null,
          client_application: context.application,
          client_source: context.source,
          consumed_at: null,
          created_at: now,
          decided_at: null,
          error_code: null,
          execution_started_at: null,
          expected_version: 1,
          expires_at: now + APPROVAL_TTL_MS,
          field_id: "challenge",
          field_label: "Single use",
          field_type: "CHECK",
          id: requestId,
          idempotency_key: idempotencyKey,
          item_id: body.action,
          item_title: "Mac check " + requestId.slice(0, 8).toUpperCase(),
          legacy_ssh_signed_consume: 0,
          requester_device_id: deviceId,
          requester_name: requester.displayName,
          secret_grant_id: null,
          ssh_agent_instance_public_key: null,
          ssh_grant_id: null,
          ssh_scope_id: null,
          ssh_scope_kind: null,
          status: "pending",
          ...applicationIdentityColumns(context.identity),
        };
        insertRequest(this.sql, record);
        this.sql.exec(
          `INSERT INTO request_operations
            (request_id, operation_summary, payload_aad, payload_ciphertext, payload_digest, payload_iv)
           VALUES (?, ?, ?, ?, ?, ?)`,
          requestId, JSON.stringify([
            { label: "Scope", value: "One random challenge. No Vault access or system privileges." },
          ]), challenge.sender_key, challenge.ciphertext, proofDigest, challenge.iv,
        );
        this.callbacks.audit("request_created", requestId, deviceId);
        return record;
      });
      const created = row.id === requestId;
      if (created) {
        this.notifications.broadcastHumanEvent("request.changed", requestId);
        this.notifications.queueApprovalPush({
          body: "Review a one-time device check. No passwords or system privileges.",
          requestId,
          tag: "request-" + requestId,
          title: "Mac check requested",
          url: "/requests#request-" + requestId,
        });
      }
      return json({
        expires_at: iso(row.expires_at),
        authorization_source: row.authorization_source,
        poll_token: await this.requester.requestPollingToken(row.id, deviceId),
        request_id: row.id,
        status: publicRequestState(row.status),
      }, created ? 201 : 200);
    } finally {
      release();
    }
  }

  private async createSystemAuth(
    body: SystemAuthCreateRequest,
    requester: RequesterIdentity,
    lockGeneration: number,
    context: ValidatedClientObservation,
  ): Promise<Response> {
    const target = parseSystemAuthTarget(body.target);
    const isBrowserAction = target.kind === "browser.action";
    assertExactKeys(
      body,
      isBrowserAction
        ? ["action", "client", "idempotency_key", "target"]
        : [
            "action",
            "client",
            "expected_version",
            "field_id",
            "idempotency_key",
            "item_id",
            "target",
          ],
    );
    const itemId = isBrowserAction
      ? "browser.action"
      : safeIdentifier(body.item_id, "item_id");
    const fieldId = isBrowserAction
      ? "click"
      : safeIdentifier(body.field_id, "field_id");
    const expectedVersion = isBrowserAction
      ? 1
      : safePositiveInteger(body.expected_version, "expected_version");
    const idempotencyKey = safeIdentifier(body.idempotency_key, "idempotency_key");
    const bodyHash = await canonicalJsonSha256Base64Url(body);
    const deviceId = requester.deviceId;
    const findExisting = () =>
      this.first<{
        authorization_source: string;
        body_hash: string;
        expires_at: number;
        id: string;
        status: string;
      }>(
        `SELECT id, body_hash, status, authorization_source, expires_at
         FROM requests
         WHERE requester_device_id = ? AND idempotency_key = ? LIMIT 1`,
        deviceId,
        idempotencyKey,
      );
    const existing = findExisting();
    if (existing) {
      if (existing.body_hash !== bodyHash) {
        throw new GatewayHttpError("idempotency_conflict", 409);
      }
      return json({
        authorization_source: existing.authorization_source,
        expires_at: iso(existing.expires_at),
        poll_token: await this.requester.requestPollingToken(existing.id, deviceId),
        request_id: existing.id,
        status: publicRequestState(existing.status),
      });
    }
    const release = this.callbacks.reserveNewApproval(deviceId, false);
    try {
      let vaultItemTitle: string | undefined;
      let storedItemTitle = systemAuthTitle(target);
      let storedFieldLabel = systemAuthFieldLabel(target);
      let fieldType = "BROWSER";
      if (!isBrowserAction) {
        if (fieldId !== "sealed_envelope") {
          throw new GatewayHttpError("system_auth_field_invalid", 400);
        }
        const metadata =
          this.executor.cachedSecretMetadata(itemId, fieldId, expectedVersion) ??
          (await this.executor.executeSecretMetadata(itemId, fieldId));
        if (metadata.version !== expectedVersion) {
          throw new GatewayHttpError("item_stale", 409);
        }
        if (metadata.field_type.toLowerCase() !== "concealed") {
          throw new GatewayHttpError("system_auth_field_invalid", 400);
        }
        vaultItemTitle = metadata.item_title;
        // Preserve authentic Vault metadata so executeSecretRead envelope verification matches.
        storedItemTitle = metadata.item_title;
        storedFieldLabel = metadata.field_label;
        fieldType = metadata.field_type;
      }
      const requestId = crypto.randomUUID();
      const row = this.ctx.storage.transactionSync(() => {
        this.callbacks.assertStorageGrowthAllowed();
        this.human.assertGatewayUnlocked();
        if (this.human.gatewayRuntimeState().lock_generation !== lockGeneration) {
          throw new GatewayHttpError("gateway_locked", 423);
        }
        this.requester.assertRequesterActive(deviceId);
        const dup = findExisting();
        if (dup) {
          if (dup.body_hash !== bodyHash) {
            throw new GatewayHttpError("idempotency_conflict", 409);
          }
          return dup;
        }
        const now = Date.now();
        const record = {
          action: "system.auth",
          authorization_source: "pending",
          application_scope_id: null,
          authorized_until: null,
          body_hash: bodyHash,
          beholder_evidence_id: null,
          beholder_key_id: null,
          client_application: context.application,
          client_source: context.source,
          consumed_at: null,
          created_at: now,
          decided_at: null,
          error_code: null,
          execution_started_at: null,
          expected_version: expectedVersion,
          expires_at: now + APPROVAL_TTL_MS,
          field_id: fieldId,
          field_label: storedFieldLabel,
          field_type: fieldType,
          id: requestId,
          idempotency_key: idempotencyKey,
          item_id: itemId,
          item_title: storedItemTitle,
          legacy_ssh_signed_consume: 0,
          requester_device_id: deviceId,
          requester_name: requester.displayName,
          secret_grant_id: null,
          ssh_agent_instance_public_key: null,
          ssh_grant_id: null,
          ssh_scope_id: null,
          ssh_scope_kind: null,
          status: "pending",
          ...applicationIdentityColumns(context.identity),
        };
        insertRequest(this.sql, record);
        this.sql.exec(
          `INSERT INTO request_operations
            (request_id, operation_summary, payload_aad, payload_ciphertext, payload_digest, payload_iv)
           VALUES (?, ?, NULL, NULL, NULL, NULL)`,
          requestId,
          encodeSystemAuthOperationSummary(target, vaultItemTitle),
        );
        this.callbacks.audit("request_created", requestId, deviceId);
        return record;
      });
      const created = row.id === requestId;
      if (created) {
        this.notifications.broadcastHumanEvent("request.changed", requestId);
        const pushTitle =
          target.kind === "macos.sudo"
            ? "sudo approval requested"
            : target.kind === "browser.action"
              ? "Browser approval requested"
              : "Mac system auth requested";
        const shortCode = requestId.slice(0, 8).toUpperCase();
        const pushBody = `${requester.displayName} · ${shortCode} — Open OneNod to review.`;
        this.notifications.queueApprovalPush({
          body: pushBody,
          requestId,
          tag: "request-" + requestId,
          title: pushTitle,
          url: "/requests#request-" + requestId,
        });
      }
      return json({
        expires_at: iso(row.expires_at),
        authorization_source: row.authorization_source,
        poll_token: await this.requester.requestPollingToken(row.id, deviceId),
        request_id: row.id,
        status: publicRequestState(row.status),
      }, created ? 201 : 200);
    } finally {
      release();
    }
  }

  private async createCredentialUseRequest(
    body: CredentialUseCreateRequest,
    requester: RequesterIdentity,
    context: ValidatedClientObservation,
    beholder: BeholderAuthorizationEvaluation,
  ): Promise<Response> {
    assertExactKeys(body, [
      "action",
      ...(body.authorization_scope === undefined ? [] : ["authorization_scope"]),
      "client",
      "expected_version",
      "field_ids",
      "idempotency_key",
      "item_id",
    ]);
    const authorizationScope = body.authorization_scope === undefined
      ? undefined
      : safeApplicationAuthorizationScope(body.authorization_scope);
    if (
      authorizationScope &&
      (context.identity.assurance !== "verified-code-signature" ||
        authorizationScope.scope_id !== context.identity.principal_id)
    ) {
      throw new GatewayHttpError("authorization_scope_invalid", 400);
    }
    const itemId = safeIdentifier(body.item_id, "item_id");
    const expectedVersion = safePositiveInteger(
      body.expected_version,
      "expected_version",
    );
    if (
      !Array.isArray(body.field_ids) ||
      body.field_ids.length === 0 ||
      body.field_ids.length > 16
    ) {
      throw new GatewayHttpError("credential_fields_invalid", 400);
    }
    const fieldIds = body.field_ids.map((fieldId) =>
      safeIdentifier(fieldId, "field_id")
    );
    const canonicalFieldIds = [...new Set(fieldIds)].sort();
    if (
      canonicalFieldIds.length !== fieldIds.length ||
      canonicalFieldIds.some((fieldId, index) => fieldId !== fieldIds[index])
    ) {
      throw new GatewayHttpError("credential_fields_invalid", 400);
    }
    const idempotencyKey = safeIdentifier(
      body.idempotency_key,
      "idempotency_key",
    );
    const bodyHash = await canonicalJsonSha256Base64Url(body);
    const existing = this.first<{
      authorization_source: string;
      body_hash: string;
      expires_at: number;
      id: string;
      status: string;
    }>(
      `SELECT id, status, expires_at, body_hash, authorization_source FROM requests
       WHERE requester_device_id = ? AND idempotency_key = ?`,
      requester.deviceId,
      idempotencyKey,
    );
    if (existing) {
      if (existing.body_hash !== bodyHash) {
        throw new GatewayHttpError("idempotency_conflict", 409);
      }
      return json({
        authorization_source: existing.authorization_source,
        expires_at: iso(existing.expires_at),
        poll_token: await this.requester.requestPollingToken(
          existing.id,
          requester.deviceId,
        ),
        request_id: existing.id,
        status: publicRequestState(existing.status),
      });
    }

    const releaseApproval = this.callbacks.reserveNewApproval(
      requester.deviceId,
      false,
    );
    try {
      const metadataByField = new Map(
        trustedCatalogFields(this.sql, itemId, expectedVersion, fieldIds).map(
          (row) => [row.field_id, row] as const,
        ),
      );
      if (metadataByField.size !== fieldIds.length) {
        const item = await this.executor.executeItemMetadata(itemId);
        storeTrustedCatalogItems(this.ctx.storage, [item]);
        if (item.version !== expectedVersion) {
          throw new GatewayHttpError("item_stale", 409);
        }
        metadataByField.clear();
        for (const row of trustedCatalogFields(
          this.sql,
          itemId,
          expectedVersion,
          fieldIds,
        )) {
          metadataByField.set(row.field_id, row);
        }
      }
      if (metadataByField.size !== fieldIds.length) {
        throw new GatewayHttpError("field_not_found", 404);
      }
      const metadata = fieldIds.map((fieldId) => metadataByField.get(fieldId)!);
      const itemTitle = metadata[0]!.item_title;
      if (metadata.some((field) => field.item_title !== itemTitle)) {
        throw new GatewayHttpError("executor_untrusted_response", 502);
      }

      const now = Date.now();
      const expiresAt = now + APPROVAL_TTL_MS;
      const requestId = crypto.randomUUID();
      let modelAuthorized = beholder.accepted !== undefined;
      let initialStatus = modelAuthorized ? "approved" : "pending";
      let authorizationSource = modelAuthorized
        ? "beholder-authoritative"
        : "pending";
      const requestRecord = {
        action: "credential.use",
        authorization_source: authorizationSource,
        application_scope_id: authorizationScope?.scope_id ?? null,
        authorized_until: initialStatus === "approved" ? now + AUTHORIZATION_TTL_MS : null,
        beholder_evidence_id: modelAuthorized ? beholder.accepted!.evidenceId : null,
        beholder_key_id: modelAuthorized ? beholder.accepted!.keyId : null,
        body_hash: bodyHash,
        client_application: context.application,
        client_source: context.source,
        beholder_diagnostic: context.beholder_diagnostic ? JSON.stringify(context.beholder_diagnostic) : null,
        consumed_at: null,
        created_at: now,
        decided_at: initialStatus === "approved" ? now : null,
        error_code: null,
        execution_started_at: null,
        expected_version: expectedVersion,
        expires_at: expiresAt,
        field_id: fieldIds[0]!,
        field_label: metadata.map((field) => field.field_label).join(", "),
        field_type: "Credential",
        id: requestId,
        idempotency_key: idempotencyKey,
        item_id: itemId,
        item_title: itemTitle,
        legacy_ssh_signed_consume: 0,
        requester_device_id: requester.deviceId,
        requester_name: requester.displayName,
        secret_grant_id: null,
        ssh_agent_instance_public_key: null,
        ssh_grant_id: null,
        ssh_scope_id: null,
        ssh_scope_kind: null,
        status: initialStatus,
        ...applicationIdentityColumns(context.identity),
      };
      this.ctx.storage.transactionSync(() => {
        this.callbacks.assertStorageGrowthAllowed();
        this.human.assertGatewayUnlocked();
        if (modelAuthorized && !claimBeholderAuthorization(
          this.sql,
          requestId,
          requester.deviceId,
          beholder.accepted!,
          Date.now(),
        )) {
          modelAuthorized = false;
          initialStatus = "pending";
          authorizationSource = "pending";
          requestRecord.authorization_source = authorizationSource;
          requestRecord.authorized_until = null;
          requestRecord.beholder_evidence_id = null;
          requestRecord.beholder_key_id = null;
          requestRecord.decided_at = null;
          requestRecord.status = initialStatus;
        }
        insertRequest(this.sql, requestRecord);
        metadata.forEach((field, ordinal) => {
          this.sql.exec(
            `INSERT INTO request_secret_fields
              (request_id, ordinal, field_id, field_label, field_type,
               secret_grant_id)
             VALUES (?, ?, ?, ?, ?, NULL)`,
            requestId,
            ordinal,
            field.field_id,
            field.field_label,
            field.field_type,
          );
        });
        this.callbacks.audit(
          modelAuthorized ? "request_beholder_approved" : "request_created",
          requestId,
          modelAuthorized ? beholder.accepted!.evidenceId : requester.deviceId,
        );
      });
      this.notifications.broadcastHumanEvent("request.changed", requestId);
      if (initialStatus === "pending") {
        this.notifications.queueApprovalPush({
          body: "Open the approval queue to approve or deny this request.",
          requestId,
          tag: `request-${requestId}`,
          title: "New 1Password approval request",
          url: `/requests#request-${requestId}`,
        });
      }
      return json(
        {
          expires_at: iso(expiresAt),
          authorization_source: authorizationSource,
          poll_token: await this.requester.requestPollingToken(
            requestId,
            requester.deviceId,
          ),
          request_id: requestId,
          status: initialStatus,
        },
        201,
      );
    } finally {
      releaseApproval();
    }
  }

  private async createItemMutationRequest(
    rawBody: ItemMutationRequest,
    requester: RequesterIdentity,
    context: ValidatedClientObservation,
    beholder: BeholderAuthorizationEvaluation,
  ): Promise<Response> {
    let body: ItemMutationRequest;
    try {
      body = parseItemMutationRequest(rawBody);
    } catch {
      throw new GatewayHttpError("item_operation_invalid", 400);
    }
    const bodyHash = await canonicalJsonSha256Base64Url(rawBody);
    const existing = this.first<{
      authorization_source: string;
      body_hash: string;
      expires_at: number;
      id: string;
      status: string;
    }>(
      `SELECT id, status, expires_at, body_hash, authorization_source FROM requests
       WHERE requester_device_id = ? AND idempotency_key = ?`,
      requester.deviceId,
      body.idempotency_key,
    );
    if (existing) {
      if (existing.body_hash !== bodyHash) {
        throw new GatewayHttpError("idempotency_conflict", 409);
      }
      return json({
        authorization_source: existing.authorization_source,
        expires_at: iso(existing.expires_at),
        poll_token: await this.requester.requestPollingToken(
          existing.id,
          requester.deviceId,
        ),
        request_id: existing.id,
        status: publicRequestState(existing.status),
      });
    }

    const releaseApproval = this.callbacks.reserveNewApproval(requester.deviceId, true);
    try {
      const requestId = crypto.randomUUID();
      const now = Date.now();
      const expiresAt = now + APPROVAL_TTL_MS;
      let metadata: CatalogExecutorItem | undefined;
      if (body.action !== "item.create") {
        metadata = await this.executor.executeItemMetadata(body.item_id);
        if (metadata.version !== body.expected_version) {
          throw new GatewayHttpError("item_stale", 409);
        }
      }
      let encrypted: EncryptedPendingPayload | undefined;
      if (body.action !== "item.archive") {
        if (!this.env.GATEWAY_MASTER_KEY) {
          throw new GatewayHttpError("gateway_master_key_not_configured", 503);
        }
        try {
          encrypted = await encryptPendingPayload(
            this.env.GATEWAY_MASTER_KEY,
            {
              action: body.action,
              environment: this.env.APP_ENV,
              expiresAt,
              requestId,
              requesterDeviceId: requester.deviceId,
            },
            mutationExecutorBody(body, requestId),
          );
        } catch {
          throw new GatewayHttpError("gateway_master_key_invalid", 503);
        }
      }
      let description;
      try {
        description = describeItemMutation(body, metadata, encrypted?.digest);
      } catch (error) {
        if (error instanceof Error && error.message === "item_stale") {
          throw new GatewayHttpError("item_stale", 409);
        }
        if (error instanceof Error && error.message === "field_not_found") {
          throw new GatewayHttpError("field_not_found", 404);
        }
        throw new GatewayHttpError("item_operation_invalid", 400);
      }
      let modelAuthorized = beholder.accepted !== undefined;
      let initialStatus = modelAuthorized ? "approved" : "pending";
      let authorizationSource = modelAuthorized ? "beholder-authoritative" : "pending";
      const requestRecord = {
        action: body.action,
        authorization_source: authorizationSource,
        application_scope_id: null,
        authorized_until: modelAuthorized ? now + AUTHORIZATION_TTL_MS : null,
        beholder_evidence_id: modelAuthorized ? beholder.accepted!.evidenceId : null,
        beholder_key_id: modelAuthorized ? beholder.accepted!.keyId : null,
        body_hash: bodyHash,
        client_application: context.application,
        client_source: context.source,
        beholder_diagnostic: context.beholder_diagnostic ? JSON.stringify(context.beholder_diagnostic) : null,
        consumed_at: null,
        created_at: now,
        decided_at: modelAuthorized ? now : null,
        error_code: null,
        execution_started_at: null,
        expected_version: description.expectedVersion,
        expires_at: expiresAt,
        field_id: "",
        field_label: description.fieldLabel,
        field_type: description.fieldType,
        id: requestId,
        idempotency_key: body.idempotency_key,
        item_id: description.itemId,
        item_title: description.itemTitle,
        legacy_ssh_signed_consume: 0,
        requester_device_id: requester.deviceId,
        requester_name: requester.displayName,
        secret_grant_id: null,
        ssh_agent_instance_public_key: null,
        ssh_grant_id: null,
        ssh_scope_id: null,
        ssh_scope_kind: null,
        status: initialStatus,
        ...applicationIdentityColumns(context.identity),
      };
      this.ctx.storage.transactionSync(() => {
        this.callbacks.assertStorageGrowthAllowed();
        this.human.assertGatewayUnlocked();
        if (modelAuthorized && !claimBeholderAuthorization(
          this.sql,
          requestId,
          requester.deviceId,
          beholder.accepted!,
          Date.now(),
        )) {
          modelAuthorized = false;
          initialStatus = "pending";
          authorizationSource = "pending";
          requestRecord.authorization_source = authorizationSource;
          requestRecord.authorized_until = null;
          requestRecord.beholder_evidence_id = null;
          requestRecord.beholder_key_id = null;
          requestRecord.decided_at = null;
          requestRecord.status = initialStatus;
        }
        insertRequest(this.sql, requestRecord);
        this.sql.exec(
          `INSERT INTO request_operations
            (request_id, operation_summary, payload_aad, payload_ciphertext,
             payload_digest, payload_iv, reconcile_state, result_item_id,
             result_version)
           VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)`,
          requestId,
          JSON.stringify(description.summary),
          encrypted?.aad ?? null,
          encrypted?.ciphertext ?? null,
          encrypted?.digest ?? null,
          encrypted?.iv ?? null,
        );
        this.callbacks.audit(
          modelAuthorized ? "request_beholder_approved" : "request_created",
          requestId,
          modelAuthorized ? beholder.accepted!.evidenceId : requester.deviceId,
        );
      });
      this.notifications.broadcastHumanEvent("request.changed", requestId);
      if (initialStatus === "pending") {
        this.notifications.queueApprovalPush({
          body: "Open the approval queue to approve or deny this request.",
          requestId,
          tag: `request-${requestId}`,
          title: "New 1Password approval request",
          url: `/requests#request-${requestId}`,
        });
      }
      return json(
        {
          expires_at: iso(expiresAt),
          authorization_source: authorizationSource,
          poll_token: await this.requester.requestPollingToken(requestId, requester.deviceId),
          request_id: requestId,
          status: initialStatus,
        },
        201,
      );
    } finally {
      releaseApproval();
    }
  }

  private async createSshSignRequest(
    rawBody: SshSignCreateRequest,
    requester: RequesterIdentity,
    context: ValidatedClientObservation,
    legacySshSignedConsume: boolean,
    beholder: BeholderAuthorizationEvaluation,
  ): Promise<Response> {
    let body: SshSignCreateRequest;
    try {
      body = parseSshSignRequest(rawBody);
    } catch {
      throw new GatewayHttpError("ssh_sign_request_invalid", 400);
    }
    const claimedAuthorizationSession =
      await this.verifySshAuthorizationSession(body);
    let authorizationSession: SshSignCreateRequest["authorization_session"];
    try {
      authorizationSession = applicationBoundSshAuthorizationSession(
        context.identity,
        claimedAuthorizationSession,
      );
    } catch {
      throw new GatewayHttpError("ssh_authorization_session_invalid", 401);
    }
    const bodyHash = await canonicalJsonSha256Base64Url(rawBody);
    const existing = this.first<{
      authorization_source: string;
      body_hash: string;
      expires_at: number;
      id: string;
      status: string;
    }>(
      `SELECT id, status, expires_at, body_hash, authorization_source FROM requests
       WHERE requester_device_id = ? AND idempotency_key = ?`,
      requester.deviceId,
      body.idempotency_key,
    );
    if (existing) {
      if (existing.body_hash !== bodyHash) {
        throw new GatewayHttpError("idempotency_conflict", 409);
      }
      return json({
        authorization_source: existing.authorization_source,
        expires_at: iso(existing.expires_at),
        poll_token: await this.requester.requestPollingToken(
          existing.id,
          requester.deviceId,
        ),
        request_id: existing.id,
        status: publicRequestState(existing.status),
      });
    }
    const releaseApproval = this.callbacks.reserveNewApproval(requester.deviceId, false);
    try {
      const metadata = await this.executor.executeItemMetadata(body.item_id);
      if (!this.env.GATEWAY_MASTER_KEY) {
        throw new GatewayHttpError("gateway_master_key_not_configured", 503);
      }
      const requestId = crypto.randomUUID();
      const now = Date.now();
      const expiresAt = now + APPROVAL_TTL_MS;
      let encrypted: EncryptedPendingPayload;
      try {
        encrypted = await encryptPendingPayload(
          this.env.GATEWAY_MASTER_KEY,
          {
            action: "ssh.sign",
            environment: this.env.APP_ENV,
            expiresAt,
            requestId,
            requesterDeviceId: requester.deviceId,
          },
          sshSignExecutorBody(body),
        );
      } catch {
        throw new GatewayHttpError("gateway_master_key_invalid", 503);
      }
      let description;
      try {
        description = describeSshSign(body, metadata, encrypted.digest);
      } catch (error) {
        if (error instanceof Error && error.message === "item_stale") {
          throw new GatewayHttpError("item_stale", 409);
        }
        if (error instanceof Error && error.message === "ssh_key_mismatch") {
          throw new GatewayHttpError("ssh_key_mismatch", 409);
        }
        if (error instanceof Error && error.message === "ssh_algorithm_mismatch") {
          throw new GatewayHttpError("ssh_algorithm_mismatch", 400);
        }
        throw new GatewayHttpError("ssh_sign_request_invalid", 400);
      }
      let modelAuthorized = beholder.accepted !== undefined;
      let initialStatus = modelAuthorized ? "approved" : "pending";
      let authorizedUntil = initialStatus === "approved" ? now + AUTHORIZATION_TTL_MS : null;
      let authorizationSource = modelAuthorized
        ? "beholder-authoritative"
        : "pending";
      const requestRecord = {
        action: "ssh.sign",
        authorization_source: authorizationSource,
        application_scope_id: null,
        authorized_until: authorizedUntil,
        beholder_evidence_id: modelAuthorized ? beholder.accepted!.evidenceId : null,
        beholder_key_id: modelAuthorized ? beholder.accepted!.keyId : null,
        body_hash: bodyHash,
        client_application: context.application,
        client_source: context.source,
        beholder_diagnostic: context.beholder_diagnostic ? JSON.stringify(context.beholder_diagnostic) : null,
        consumed_at: null,
        created_at: now,
        decided_at: initialStatus === "approved" ? now : null,
        error_code: null,
        execution_started_at: null,
        expected_version: description.expectedVersion,
        expires_at: expiresAt,
        field_id: "",
        field_label: description.fingerprint,
        field_type: description.signatureAlgorithm,
        id: requestId,
        idempotency_key: body.idempotency_key,
        item_id: description.itemId,
        item_title: description.itemTitle,
        legacy_ssh_signed_consume: legacySshSignedConsume ? 1 : 0,
        requester_device_id: requester.deviceId,
        requester_name: requester.displayName,
        secret_grant_id: null,
        ssh_agent_instance_public_key:
          authorizationSession?.agent_instance_public_key ?? null,
        ssh_grant_id: null,
        ssh_scope_id: authorizationSession?.scope_id ?? null,
        ssh_scope_kind: authorizationSession?.scope_kind ?? null,
        status: initialStatus,
        ...applicationIdentityColumns(context.identity),
      };
      this.ctx.storage.transactionSync(() => {
        this.callbacks.assertStorageGrowthAllowed();
        this.human.assertGatewayUnlocked();
        if (modelAuthorized && !claimBeholderAuthorization(
          this.sql,
          requestId,
          requester.deviceId,
          beholder.accepted!,
          Date.now(),
        )) {
          modelAuthorized = false;
          initialStatus = "pending";
          authorizedUntil = null;
          authorizationSource = "pending";
          requestRecord.authorization_source = authorizationSource;
          requestRecord.authorized_until = authorizedUntil;
          requestRecord.beholder_evidence_id = null;
          requestRecord.beholder_key_id = null;
          requestRecord.decided_at = null;
          requestRecord.status = initialStatus;
        }
        insertRequest(this.sql, requestRecord);
        this.sql.exec(
          `INSERT INTO request_operations
            (request_id, operation_summary, payload_aad, payload_ciphertext,
             payload_digest, payload_iv, reconcile_state, result_item_id,
             result_version)
           VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)`,
          requestId,
          JSON.stringify(description.summary),
          encrypted.aad,
          encrypted.ciphertext,
          encrypted.digest,
          encrypted.iv,
        );
        this.callbacks.audit(
          modelAuthorized ? "request_beholder_approved" : "request_created",
          requestId,
          modelAuthorized ? beholder.accepted!.evidenceId : requester.deviceId,
        );
      });
      this.notifications.broadcastHumanEvent("request.changed", requestId);
      if (initialStatus === "pending") {
        this.notifications.queueApprovalPush({
          body: "Open the approval queue to approve or deny this request.",
          requestId,
          tag: `request-${requestId}`,
          title: "New 1Password approval request",
          url: `/requests#request-${requestId}`,
        });
      }
      return json(
        {
          expires_at: iso(expiresAt),
          authorization_source: authorizationSource,
          poll_token: await this.requester.requestPollingToken(requestId, requester.deviceId),
          request_id: requestId,
          status: initialStatus,
        },
        201,
      );
    } finally {
      releaseApproval();
    }
  }

  private async verifySshAuthorizationSession(
    body: SshSignCreateRequest,
  ): Promise<SshSignCreateRequest["authorization_session"] | undefined> {
    const session = body.authorization_session;
    if (!session) return undefined;
    let publicKeyBytes: Uint8Array<ArrayBuffer>;
    let proofBytes: Uint8Array<ArrayBuffer>;
    try {
      publicKeyBytes = ownedBytes(
        decodeBase64Url(session.agent_instance_public_key),
      );
      proofBytes = ownedBytes(decodeBase64Url(session.proof));
    } catch {
      throw new GatewayHttpError("ssh_authorization_session_invalid", 400);
    }
    if (publicKeyBytes.byteLength !== 32 || proofBytes.byteLength !== 64) {
      throw new GatewayHttpError("ssh_authorization_session_invalid", 400);
    }
    let valid = false;
    try {
      const key = await crypto.subtle.importKey(
        "raw",
        publicKeyBytes,
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      valid = await crypto.subtle.verify(
        "Ed25519",
        key,
        proofBytes,
        ownedBytes(sshAuthorizationProofMaterial(body)),
      );
    } catch {
      valid = false;
    }
    if (!valid) {
      throw new GatewayHttpError("ssh_authorization_session_invalid", 401);
    }
    return session;
  }

  async requesterRequestStatus(
    request: Request,
    requestId: string,
  ): Promise<Response> {
    const row = this.requestStore.findRequestRow(requestId);
    if (!row) throw new GatewayHttpError("request_not_found", 404);
    const activeRequester = this.first<{ device_id: string }>(
      `SELECT device_id FROM requesters
       WHERE device_id = ? AND revoked_at IS NULL`,
      row.requester_device_id,
    );
    if (!activeRequester) {
      // A polling capability is scoped to its requester identity. Revocation
      // invalidates it immediately without adding a nonce or any other write.
      throw new GatewayHttpError("request_not_found", 404);
    }
    const expected = await this.requester.requestPollingToken(
      requestId,
      row.requester_device_id,
    );
    if (!pollingTokensMatch(readRequestPollingBearer(request), expected)) {
      throw new GatewayHttpError("request_not_found", 404);
    }
    const projected = readOnlyRequestState(row, Date.now());
    return json(
      projectRequesterStatus(
        projected,
        projected.action === "secret.read" || projected.action === "credential.use"
          ? undefined
          : this.requestStore.requestOperation(projected.id),
      ),
    );
  }






}
