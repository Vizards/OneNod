import {
  sha256Base64Url,
  type SystemAuthCheckResult,
  type SystemAuthResultRequest,
} from "@onenod/protocol";
import type {
  CredentialUseExecutorResult,
  ItemMutationExecutorResult,
  ItemReconciliationExecutorResult,
  SecretReadExecutorResult,
  SshSignExecutorResult,
} from "./gateway-envelope.js";
import {
  GatewayHttpError,
  assertExactKeys,
  constantTimeStringEquals,
  safeBase64Url,
  safeText,
  isUncertainWriteFailure,
  json,
  readJsonObject,
} from "./approval-http.js";
import type { RequestOperationRow, RequestRow } from "./approval-types.js";
import { ApprovalExecutor } from "./approval-executor.js";
import { ApprovalRequestStore } from "./approval-request-store.js";
import { HumanAccess } from "./human-access.js";
import { requestPollingAuthorizationAccepted } from "./legacy-consume-bridge.js";
import { decryptPendingPayload } from "./pending-payload.js";
import type { RequesterIdentity } from "./requester-auth.js";

declare const RECONCILIATION_IMMEDIATE_ENABLED: boolean;
const MAX_AUTOMATIC_RECONCILIATION_ATTEMPTS = 3;

export interface ApprovalExecutionCallbacks {
  audit(event: string, requestId?: string, actorId?: string): void;
  authenticateSignedRequest(
    request: Request,
    path: string,
    body: unknown,
  ): Promise<RequesterIdentity>;
  broadcastHumanEvent(type: string, entityId?: string): void;
  requestPollingToken(requestId: string, requesterDeviceId: string): Promise<string>;
  scheduleNextAlarm(): Promise<void>;
}

export class ApprovalExecution {
  constructor(
    private readonly ctx: DurableObjectState,
    private readonly env: Env,
    private readonly executor: ApprovalExecutor,
    private readonly human: HumanAccess,
    private readonly requestStore: ApprovalRequestStore,
    private readonly callbacks: ApprovalExecutionCallbacks,
  ) {}

  private get sql(): SqlStorage {
    return this.ctx.storage.sql;
  }

  private rows<T>(query: string, ...bindings: unknown[]): T[] {
    return this.sql
      .exec<Record<string, SqlStorageValue>>(query, ...bindings)
      .toArray() as unknown as T[];
  }

  private async authorizedRequest(
    request: Request,
    path: string,
    requestId: string,
    body: unknown,
  ) {
    const requester = await this.callbacks.authenticateSignedRequest(
      request,
      path,
      body,
    );
    if (this.human.gatewayRuntimeState().locked === 1) {
      throw new GatewayHttpError("gateway_locked", 423);
    }
    const row = this.requestStore.requestRow(requestId);
    if (row.requester_device_id !== requester.deviceId) {
      throw new GatewayHttpError("request_not_found", 404);
    }
    const expectedPollingToken = await this.callbacks.requestPollingToken(
      requestId,
      requester.deviceId,
    );
    const authorizationHeader = request.headers.get("authorization");
    if (!requestPollingAuthorizationAccepted({
      action: row.action,
      authorizationHeader,
      expectedToken: expectedPollingToken,
      legacySshSignedConsume: row.legacy_ssh_signed_consume,
      secretGrantId: row.secret_grant_id,
      sshGrantId: row.ssh_grant_id,
    })) {
      throw new GatewayHttpError("request_not_found", 404);
    }
    if (authorizationHeader === null) {
      this.callbacks.audit(
        "legacy_bearerless_ssh_consume",
        requestId,
        requester.deviceId,
      );
    }
    return { row, requester };
  }

  async consumeApprovalRequest(
    request: Request,
    path: string,
    requestId: string,
  ): Promise<Response> {
    const body = await readJsonObject(request);
    assertExactKeys(body, []);
    const { row, requester } = await this.authorizedRequest(request, path, requestId, body);
    if (row.action === "system.auth.check") {
      return this.claimSystemCheck(row);
    }
    if (row.action === "system.auth") {
      return this.claimSystemAuth(row, requester);
    }
    if (row.action === "ssh.sign") {
      return this.consumeSshSign(row, requester);
    }
    if (row.action === "credential.use") {
      return this.consumeCredentialUse(row, requester);
    }
    if (row.action !== "secret.read") {
      return this.consumeItemMutation(row, requester);
    }
    const now = Date.now();
    const updated = this.rows<{ id: string }>(
      `UPDATE requests SET status = 'executing', execution_started_at = ?
       WHERE id = ? AND requester_device_id = ? AND status = 'approved'
         AND authorized_until > ?
       RETURNING id`,
      now,
      requestId,
      requester.deviceId,
      now,
    );
    if (updated.length !== 1) {
      throw new GatewayHttpError("authorization_not_consumable", 409);
    }
    this.callbacks.audit("request_execution_started", requestId, requester.deviceId);
    this.callbacks.broadcastHumanEvent("request.changed", requestId);

    let result: SecretReadExecutorResult;
    try {
      result = await this.executor.executeSecretRead(row);
    } catch (error) {
      const code =
        error instanceof GatewayHttpError ? error.code : "executor_unavailable";
      this.sql.exec(
        `UPDATE requests SET status = 'error', error_code = ?
         WHERE id = ? AND status = 'executing'`,
        code,
        requestId,
      );
      this.requestStore.recordTerminalActivity(requestId);
      this.callbacks.audit("request_execution_failed", requestId, code);
      this.callbacks.broadcastHumanEvent("request.changed", requestId);
      throw error;
    }

    const consumedAt = Date.now();
    this.ctx.storage.transactionSync(() => {
      const consumed = this.rows<{ id: string }>(
        `UPDATE requests
         SET status = 'consumed', consumed_at = ?, error_code = NULL
         WHERE id = ? AND status = 'executing'
         RETURNING id`,
        consumedAt,
        requestId,
      );
      if (consumed.length !== 1) {
        throw new GatewayHttpError("execution_state_conflict", 409);
      }
      this.callbacks.audit("request_consumed", requestId, requester.deviceId);
    });
    this.requestStore.recordTerminalActivity(requestId);
    this.callbacks.broadcastHumanEvent("request.changed", requestId);
    return json({
      ok: true,
      request_id: requestId,
      status: "consumed",
      value: result.value,
    });
  }

  private claimSystemCheck(row: RequestRow): Response {
    const challenge = this.ctx.storage.transactionSync(() => {
      this.human.assertGatewayUnlocked();
      const now = Date.now();
      const updated = this.rows<{ id: string }>(
        `UPDATE requests SET status = 'executing', execution_started_at = ?
         WHERE id = ? AND requester_device_id = ? AND action = 'system.auth.check'
           AND status = 'approved' AND authorization_source = 'pwa-interactive'
           AND authorized_until > ?
         RETURNING id`,
        now, row.id, row.requester_device_id, now,
      );
      if (updated.length !== 1) throw new GatewayHttpError("authorization_not_consumable", 409);
      const op = this.requestStore.requestOperation(row.id);
      if (!op.payload_ciphertext || !op.payload_iv || !op.payload_aad || !op.payload_digest) {
        throw new GatewayHttpError("check_challenge_missing", 409);
      }
      // Keep only the receipt digest. A dropped claim cannot be retried.
      this.sql.exec(
        `UPDATE request_operations SET payload_ciphertext = NULL, payload_iv = NULL, payload_aad = NULL
         WHERE request_id = ?`, row.id,
      );
      this.callbacks.audit("check_claimed", row.id, row.requester_device_id);
      return {
        request_id: row.id,
        sender_key: op.payload_aad,
        iv: op.payload_iv,
        ciphertext: op.payload_ciphertext,
      };
    });
    this.callbacks.broadcastHumanEvent("request.changed", row.id);
    return json(challenge);
  }

  private async claimSystemAuth(
    row: RequestRow,
    requester: RequesterIdentity,
  ): Promise<Response> {
    const now = Date.now();
    const updated = this.rows<{ id: string }>(
      `UPDATE requests SET status = 'executing', execution_started_at = ?
       WHERE id = ? AND requester_device_id = ? AND action = 'system.auth'
         AND status = 'approved' AND authorization_source = 'pwa-interactive'
         AND authorized_until > ?
       RETURNING id`,
      now,
      row.id,
      requester.deviceId,
      now,
    );
    if (updated.length !== 1) {
      throw new GatewayHttpError("authorization_not_consumable", 409);
    }
    this.callbacks.audit("system_auth_claimed", row.id, requester.deviceId);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);

    // Browser action approvals carry no Vault secret; the extension performs
    // the approved click and reports the final receipt via /system-auth-result.
    if (row.item_id === "browser.action" && row.field_id === "click") {
      return json({
        ok: true,
        request_id: row.id,
        status: "executing",
      });
    }

    let result: SecretReadExecutorResult;
    try {
      result = await this.executor.executeSecretRead(row);
    } catch (error) {
      const code =
        error instanceof GatewayHttpError ? error.code : "executor_unavailable";
      this.sql.exec(
        `UPDATE requests SET status = 'error', error_code = ?, authorized_until = NULL
         WHERE id = ? AND status = 'executing'`,
        code,
        row.id,
      );
      this.requestStore.recordTerminalActivity(row.id);
      this.callbacks.audit("request_execution_failed", row.id, code);
      this.callbacks.broadcastHumanEvent("request.changed", row.id);
      throw error;
    }

    // Re-verify live authorization state after awaiting Executor so Lock/revocation/expiry
    // during the remote read cannot release the sealed envelope.
    const stillValid = this.ctx.storage.transactionSync(() => {
      if (this.human.gatewayRuntimeState().locked) return false;
      const requesterRow = this.rows<{ revoked_at: number | null }>(
        `SELECT revoked_at FROM requesters WHERE device_id = ? LIMIT 1`,
        requester.deviceId,
      )[0];
      if (!requesterRow || requesterRow.revoked_at !== null) return false;
      const live = this.rows<{ status: string; authorized_until: number | null }>(
        `SELECT status, authorized_until FROM requests WHERE id = ? LIMIT 1`,
        row.id,
      )[0];
      return Boolean(
        live &&
          live.status === "executing" &&
          (live.authorized_until ?? 0) > Date.now(),
      );
    });
    if (!stillValid) {
      throw new GatewayHttpError("authorization_not_consumable", 409);
    }

    // Ensure the released Vault value is a sealed system-auth envelope bound to this requester.
    let validEnvelope = false;
    try {
      const parsed = JSON.parse(result.value) as Record<string, unknown>;
      validEnvelope =
        parsed !== null &&
        typeof parsed === "object" &&
        parsed.version === "onenod-system-auth-v1" &&
        parsed.deviceID === requester.deviceId &&
        typeof parsed.combinedCiphertextB64 === "string" &&
        parsed.combinedCiphertextB64.length > 0;
    } catch {
      validEnvelope = false;
    }
    if (!validEnvelope) {
      this.sql.exec(
        `UPDATE requests SET status = 'error', error_code = 'system_auth_envelope_invalid', authorized_until = NULL
         WHERE id = ? AND status = 'executing'`,
        row.id,
      );
      this.requestStore.recordTerminalActivity(row.id);
      this.callbacks.audit("request_execution_failed", row.id, "system_auth_envelope_invalid");
      this.callbacks.broadcastHumanEvent("request.changed", row.id);
      throw new GatewayHttpError("system_auth_envelope_invalid", 422);
    }

    return json({
      ok: true,
      request_id: row.id,
      status: "executing",
      value: result.value,
    });
  }

  async finishSystemAuth(
    request: Request,
    path: string,
    requestId: string,
  ): Promise<Response> {
    const body = await readJsonObject<SystemAuthResultRequest>(request);
    const { row, requester } = await this.authorizedRequest(request, path, requestId, body);
    if (row.action !== "system.auth") {
      throw new GatewayHttpError("request_not_found", 404);
    }
    const { outcome } = body;
    if (outcome !== "completed" && outcome !== "failed" && outcome !== "cancelled") {
      throw new GatewayHttpError("request_schema_invalid", 400);
    }
    assertExactKeys(body, [
      ...(body.detail === undefined ? [] : ["detail"]),
      "outcome",
    ]);
    if (body.detail !== undefined) {
      safeText(body.detail, 240);
    }
    const status = this.ctx.storage.transactionSync(() => {
      this.human.assertGatewayUnlocked();
      const now = Date.now();
      const cancelled = outcome === "cancelled";
      const completed = outcome === "completed";
      const result = completed ? "consumed" : "error";
      const code = completed
        ? null
        : cancelled
          ? "system_auth_cancelled"
          : "system_auth_failed";
      const updated = this.rows<{ id: string }>(
        `UPDATE requests SET status = ?, error_code = ?, consumed_at = ?, authorized_until = NULL
         WHERE id = ? AND requester_device_id = ? AND action = 'system.auth'
           AND ${cancelled
             ? "((status = 'pending' AND expires_at > ?) OR (status = 'approved' AND authorized_until > ?))"
             : "(status = 'executing' AND authorization_source = 'pwa-interactive' AND authorized_until > ?)"}
         RETURNING id`,
        result,
        code,
        completed ? now : null,
        requestId,
        requester.deviceId,
        now,
        ...(cancelled ? [now] : []),
      );
      if (updated.length !== 1) {
        throw new GatewayHttpError("authorization_not_consumable", 409);
      }
      this.callbacks.audit(
        completed
          ? "system_auth_completed"
          : cancelled
            ? "system_auth_cancelled"
            : "system_auth_failed",
        requestId,
        requester.deviceId,
      );
      return result;
    });
    this.requestStore.recordTerminalActivity(requestId);
    this.callbacks.broadcastHumanEvent("request.changed", requestId);
    return json({ ok: true, request_id: requestId, status });
  }

  async finishSystemCheck(request: Request, path: string, requestId: string): Promise<Response> {
    const body = await readJsonObject<SystemAuthCheckResult>(request);
    const { row, requester } = await this.authorizedRequest(request, path, requestId, body);
    if (row.action !== "system.auth.check") throw new GatewayHttpError("request_not_found", 404);
    const { outcome } = body;
    if (outcome !== "answered" && outcome !== "failed" && outcome !== "cancelled") {
      throw new GatewayHttpError("request_schema_invalid", 400);
    }
    assertExactKeys(body, outcome === "answered" ? ["outcome", "proof"] : ["outcome"]);
    const digest = outcome === "answered"
      ? await sha256Base64Url(safeBase64Url(body.proof, 32, "proof"))
      : undefined;
    const status = this.ctx.storage.transactionSync(() => {
      this.human.assertGatewayUnlocked();
      const now = Date.now();
      const expected = this.requestStore.requestOperation(requestId).payload_digest;
      const valid = digest && expected && constantTimeStringEquals(digest, expected);
      const cancelled = outcome === "cancelled";
      const result = valid ? "consumed" : "error";
      const code = valid ? null : cancelled ? "check_cancelled" : "check_failed";
      const updated = this.rows<{ id: string }>(
        `UPDATE requests SET status = ?, error_code = ?, consumed_at = ?, authorized_until = NULL
         WHERE id = ? AND requester_device_id = ? AND action = 'system.auth.check'
           AND ${cancelled
             ? "((status = 'pending' AND expires_at > ?) OR (status = 'approved' AND authorized_until > ?))"
             : "(status = 'executing' AND authorization_source = 'pwa-interactive' AND authorized_until > ?)"}
         RETURNING id`,
        result, code, valid ? now : null, requestId, requester.deviceId, now, ...(cancelled ? [now] : []),
      );
      if (updated.length !== 1) throw new GatewayHttpError("authorization_not_consumable", 409);
      this.requestStore.clearPendingPayload(requestId);
      this.callbacks.audit(code ?? "check_verified", requestId, requester.deviceId);
      return result;
    });
    this.requestStore.recordTerminalActivity(requestId);
    this.callbacks.broadcastHumanEvent("request.changed", requestId);
    return json({ request_id: requestId, status });
  }

  private async consumeCredentialUse(
    row: RequestRow,
    requester: RequesterIdentity,
  ): Promise<Response> {
    const fields = this.requestStore.requestSecretFields(row.id);
    if (
      fields.length === 0 ||
      fields.length > 16 ||
      new Set(fields.map((field) => field.field_id)).size !== fields.length
    ) {
      throw new GatewayHttpError("credential_fields_invalid", 500);
    }
    const now = Date.now();
    const updated = this.rows<{ id: string }>(
      `UPDATE requests SET status = 'executing', execution_started_at = ?
       WHERE id = ? AND requester_device_id = ? AND action = 'credential.use'
         AND status = 'approved' AND authorized_until > ?
       RETURNING id`,
      now,
      row.id,
      requester.deviceId,
      now,
    );
    if (updated.length !== 1) {
      throw new GatewayHttpError("authorization_not_consumable", 409);
    }
    this.callbacks.audit("request_execution_started", row.id, requester.deviceId);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);

    let result: CredentialUseExecutorResult;
    try {
      result = await this.executor.executeCredentialUse(row, fields);
    } catch (error) {
      const code =
        error instanceof GatewayHttpError ? error.code : "executor_unavailable";
      this.sql.exec(
        `UPDATE requests SET status = 'error', error_code = ?
         WHERE id = ? AND status = 'executing'`,
        code,
        row.id,
      );
      this.requestStore.recordTerminalActivity(row.id);
      this.callbacks.audit("request_execution_failed", row.id, code);
      this.callbacks.broadcastHumanEvent("request.changed", row.id);
      throw error;
    }

    this.ctx.storage.transactionSync(() => {
      const consumed = this.rows<{ id: string }>(
        `UPDATE requests
         SET status = 'consumed', consumed_at = ?, error_code = NULL
         WHERE id = ? AND status = 'executing'
         RETURNING id`,
        Date.now(),
        row.id,
      );
      if (consumed.length !== 1) {
        throw new GatewayHttpError("execution_state_conflict", 409);
      }
      this.callbacks.audit("request_consumed", row.id, requester.deviceId);
    });
    this.requestStore.recordTerminalActivity(row.id);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);
    return json({
      item_id: result.item_id,
      ok: true,
      request_id: row.id,
      status: "consumed",
      values: result.fields.map((field) => ({
        field_id: field.field_id,
        value: field.value,
      })),
      version: result.version,
    });
  }

  async consumeItemMutation(
    row: RequestRow,
    requester: RequesterIdentity,
  ): Promise<Response> {
    if (
      row.action !== "item.create" &&
      row.action !== "item.patch" &&
      row.action !== "item.archive"
    ) {
      throw new GatewayHttpError("unsupported_action", 400);
    }
    const now = Date.now();
    const updated = this.rows<{ id: string }>(
      `UPDATE requests SET status = 'executing', execution_started_at = ?
       WHERE id = ? AND requester_device_id = ? AND status = 'approved'
         AND authorized_until > ?
       RETURNING id`,
      now,
      row.id,
      requester.deviceId,
      now,
    );
    if (updated.length !== 1) {
      throw new GatewayHttpError("authorization_not_consumable", 409);
    }
    this.callbacks.audit("request_execution_started", row.id, requester.deviceId);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);

    const operation = this.requestStore.requestOperation(row.id);
    let executorBody: Record<string, unknown>;
    try {
      executorBody = await this.readMutationExecutorBody(row, operation);
    } catch {
      this.failMutation(row.id, "pending_payload_unavailable");
      throw new GatewayHttpError("pending_payload_unavailable", 500);
    }

    try {
      const result = await this.executor.executeItemMutation(row, executorBody);
      return this.completeMutation(row, requester.deviceId, result);
    } catch (error) {
      const code = error instanceof GatewayHttpError
        ? error.code
        : "executor_unavailable";
      if (!isUncertainWriteFailure(code)) {
        this.failMutation(row.id, code);
        throw error;
      }
      this.sql.exec(
        `UPDATE requests SET status = 'unknown', error_code = 'write_outcome_unknown'
         WHERE id = ? AND status = 'executing'`,
        row.id,
      );
      this.sql.exec(
        `UPDATE request_operations SET reconcile_state = 'UNKNOWN'
         WHERE request_id = ?`,
        row.id,
      );
      this.callbacks.audit("request_execution_unknown", row.id, code);
      this.callbacks.broadcastHumanEvent("request.changed", row.id);
    }

    if (!RECONCILIATION_IMMEDIATE_ENABLED) {
      this.ctx.waitUntil(this.callbacks.scheduleNextAlarm());
      return json(
        { ok: true, request_id: row.id, status: "unknown" },
        202,
      );
    }

    let reconciliation: ItemReconciliationExecutorResult;
    try {
      this.recordReconciliationAttempt(row.id);
      reconciliation = await this.executor.reconcileItemMutation(row, executorBody);
    } catch (error) {
      this.callbacks.audit(
        "request_reconcile_deferred",
        row.id,
        error instanceof GatewayHttpError ? error.code : "executor_unavailable",
      );
      this.ctx.waitUntil(this.callbacks.scheduleNextAlarm());
      return json(
        { ok: true, request_id: row.id, status: "unknown" },
        202,
      );
    }
    this.sql.exec(
      `UPDATE request_operations
       SET reconcile_state = ?, result_item_id = ?, result_version = ?
       WHERE request_id = ?`,
      reconciliation.reconciliation,
      reconciliation.item_id ?? null,
      reconciliation.version ?? null,
      row.id,
    );
    if (reconciliation.reconciliation === "APPLIED") {
      if (!reconciliation.item_id) {
        this.failMutation(row.id, "executor_untrusted_response");
        throw new GatewayHttpError("executor_untrusted_response", 502);
      }
      return this.completeMutation(row, requester.deviceId, {
        item_id: reconciliation.item_id,
        ...(reconciliation.version === undefined
          ? {}
          : { version: reconciliation.version }),
      });
    }
    if (reconciliation.reconciliation === "NOT_APPLIED") {
      this.failMutation(row.id, "write_not_applied");
      throw new GatewayHttpError("write_not_applied", 502);
    }
    this.sql.exec(
      `UPDATE requests SET error_code = 'write_outcome_ambiguous'
       WHERE id = ? AND status = 'unknown'`,
      row.id,
    );
    this.callbacks.audit("request_reconcile_ambiguous", row.id, requester.deviceId);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);
    this.ctx.waitUntil(this.callbacks.scheduleNextAlarm());
    return json({ ok: true, request_id: row.id, status: "unknown" }, 202);
  }

  async consumeSshSign(
    row: RequestRow,
    requester: RequesterIdentity,
  ): Promise<Response> {
    const now = Date.now();
    const updated = this.rows<{ id: string }>(
      `UPDATE requests SET status = 'executing', execution_started_at = ?
       WHERE id = ? AND requester_device_id = ? AND status = 'approved'
         AND authorized_until > ? AND action = 'ssh.sign'
       RETURNING id`,
      now,
      row.id,
      requester.deviceId,
      now,
    );
    if (updated.length !== 1) {
      throw new GatewayHttpError("authorization_not_consumable", 409);
    }
    this.callbacks.audit("request_execution_started", row.id, requester.deviceId);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);

    let executorBody: Record<string, unknown>;
    try {
      executorBody = await this.readSshSignExecutorBody(
        row,
        this.requestStore.requestOperation(row.id),
      );
    } catch {
      this.failMutation(row.id, "pending_payload_unavailable");
      throw new GatewayHttpError("pending_payload_unavailable", 500);
    }

    let result: SshSignExecutorResult;
    try {
      result = await this.executor.executeSshSign(row, executorBody);
    } catch (error) {
      const code =
        error instanceof GatewayHttpError ? error.code : "executor_unavailable";
      this.failMutation(row.id, code);
      throw error;
    }
    this.ctx.storage.transactionSync(() => {
      const consumed = this.rows<{ id: string }>(
        `UPDATE requests
         SET status = 'consumed', consumed_at = ?, error_code = NULL
         WHERE id = ? AND status = 'executing'
         RETURNING id`,
        Date.now(),
        row.id,
      );
      if (consumed.length !== 1) {
        throw new GatewayHttpError("execution_state_conflict", 409);
      }
      this.requestStore.clearPendingPayload(row.id);
      this.callbacks.audit("request_consumed", row.id, requester.deviceId);
    });
    this.requestStore.recordTerminalActivity(row.id);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);
    return json({
      algorithm: result.algorithm,
      fingerprint: result.fingerprint,
      item_id: result.item_id,
      ok: true,
      public_key_blob: result.public_key_blob,
      request_id: row.id,
      signature_blob: result.signature_blob,
      status: "consumed",
      version: result.version,
    });
  }

  async tryReconcileUnknownMutation(
    row: RequestRow,
    actorId: string,
    minimumDelayMs: number,
  ): Promise<void> {
    if (
      row.status !== "unknown" ||
      (row.action !== "item.create" &&
        row.action !== "item.patch" &&
        row.action !== "item.archive")
    ) {
      return;
    }
    const operation = this.requestStore.requestOperation(row.id);
    if (
      operation.reconcile_attempt_count >=
      MAX_AUTOMATIC_RECONCILIATION_ATTEMPTS
    ) {
      this.callbacks.audit("request_reconcile_limit_reached", row.id, actorId);
      return;
    }
    if (
      operation.reconcile_attempted_at !== null &&
      operation.reconcile_attempted_at > Date.now() - minimumDelayMs
    ) {
      return;
    }
    this.recordReconciliationAttempt(row.id);
    let executorBody: Record<string, unknown>;
    try {
      executorBody = await this.readMutationExecutorBody(row, operation);
    } catch {
      this.callbacks.audit("request_reconcile_deferred", row.id, "pending_payload_unavailable");
      return;
    }
    let reconciliation: ItemReconciliationExecutorResult;
    try {
      reconciliation = await this.executor.reconcileItemMutation(row, executorBody);
    } catch (error) {
      this.callbacks.audit(
        "request_reconcile_deferred",
        row.id,
        error instanceof GatewayHttpError ? error.code : "executor_unavailable",
      );
      return;
    }
    this.sql.exec(
      `UPDATE request_operations
       SET reconcile_state = ?, result_item_id = ?, result_version = ?
       WHERE request_id = ?`,
      reconciliation.reconciliation,
      reconciliation.item_id ?? null,
      reconciliation.version ?? null,
      row.id,
    );
    if (reconciliation.reconciliation === "APPLIED") {
      if (!reconciliation.item_id) {
        this.failMutation(row.id, "executor_untrusted_response");
        return;
      }
      this.completeMutation(row, actorId, {
        item_id: reconciliation.item_id,
        ...(reconciliation.version === undefined
          ? {}
          : { version: reconciliation.version }),
      });
      return;
    }
    if (reconciliation.reconciliation === "NOT_APPLIED") {
      this.failMutation(row.id, "write_not_applied");
      return;
    }
    this.sql.exec(
      `UPDATE requests SET error_code = 'write_outcome_ambiguous'
       WHERE id = ? AND status = 'unknown'`,
      row.id,
    );
    this.callbacks.audit("request_reconcile_ambiguous", row.id, actorId);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);
  }

  recordReconciliationAttempt(requestId: string): void {
    this.sql.exec(
      `UPDATE request_operations
       SET reconcile_attempt_count = reconcile_attempt_count + 1,
           reconcile_attempted_at = ?
       WHERE request_id = ?`,
      Date.now(),
      requestId,
    );
  }

  async readMutationExecutorBody(
    row: RequestRow,
    operation: RequestOperationRow,
  ): Promise<Record<string, unknown>> {
    if (row.action === "item.archive") {
      return {
        action: "item.archive",
        expected_version: row.expected_version,
        item_id: row.item_id,
      };
    }
    if (
      !this.env.GATEWAY_MASTER_KEY ||
      !operation.payload_aad ||
      !operation.payload_ciphertext ||
      !operation.payload_digest ||
      !operation.payload_iv ||
      (row.action !== "item.create" && row.action !== "item.patch")
    ) {
      throw new Error("pending_payload_unavailable");
    }
    const value = await decryptPendingPayload(
      this.env.GATEWAY_MASTER_KEY,
      {
        action: row.action,
        environment: this.env.APP_ENV,
        expiresAt: row.expires_at,
        requestId: row.id,
        requesterDeviceId: row.requester_device_id,
      },
      {
        aad: operation.payload_aad,
        ciphertext: operation.payload_ciphertext,
        digest: operation.payload_digest,
        iv: operation.payload_iv,
      },
    );
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("pending_payload_invalid");
    }
    return value as Record<string, unknown>;
  }

  async readSshSignExecutorBody(
    row: RequestRow,
    operation: RequestOperationRow,
  ): Promise<Record<string, unknown>> {
    if (
      row.action !== "ssh.sign" ||
      !this.env.GATEWAY_MASTER_KEY ||
      !operation.payload_aad ||
      !operation.payload_ciphertext ||
      !operation.payload_digest ||
      !operation.payload_iv
    ) {
      throw new Error("pending_payload_unavailable");
    }
    const value = await decryptPendingPayload(
      this.env.GATEWAY_MASTER_KEY,
      {
        action: "ssh.sign",
        environment: this.env.APP_ENV,
        expiresAt: row.expires_at,
        requestId: row.id,
        requesterDeviceId: row.requester_device_id,
      },
      {
        aad: operation.payload_aad,
        ciphertext: operation.payload_ciphertext,
        digest: operation.payload_digest,
        iv: operation.payload_iv,
      },
    );
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("pending_payload_invalid");
    }
    return value as Record<string, unknown>;
  }

  completeMutation(
    row: RequestRow,
    actorId: string,
    result: ItemMutationExecutorResult,
  ): Response {
    const consumedAt = Date.now();
    this.ctx.storage.transactionSync(() => {
      const updated = this.rows<{ id: string }>(
        `UPDATE requests
         SET status = 'consumed', consumed_at = ?, error_code = NULL
         WHERE id = ? AND status IN ('executing', 'unknown')
         RETURNING id`,
        consumedAt,
        row.id,
      );
      if (updated.length !== 1) {
        throw new GatewayHttpError("execution_state_conflict", 409);
      }
      this.sql.exec(
        `UPDATE request_operations
         SET payload_aad = NULL, payload_ciphertext = NULL, payload_digest = NULL,
             payload_iv = NULL,
             result_item_id = ?, result_version = ?
         WHERE request_id = ?`,
        result.item_id,
        result.version ?? null,
        row.id,
      );
      this.sql.exec(
        `DELETE FROM trusted_catalog_metadata WHERE item_id IN (?, ?)`,
        row.item_id,
        result.item_id,
      );
      this.callbacks.audit("request_consumed", row.id, actorId);
    });
    this.executor.invalidateCatalogMetadata(row.item_id, result.item_id);
    this.requestStore.recordTerminalActivity(row.id);
    this.callbacks.broadcastHumanEvent("request.changed", row.id);
    return json({
      item_id: result.item_id,
      ok: true,
      request_id: row.id,
      status: "consumed",
      ...(result.version === undefined ? {} : { version: result.version }),
    });
  }

  failMutation(requestId: string, code: string): void {
    this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        `UPDATE requests SET status = 'error', error_code = ?
         WHERE id = ? AND status IN ('executing', 'unknown')`,
        code,
        requestId,
      );
      this.sql.exec(
        `UPDATE request_operations
         SET payload_aad = NULL, payload_ciphertext = NULL, payload_digest = NULL,
             payload_iv = NULL
         WHERE request_id = ?`,
        requestId,
      );
      this.callbacks.audit("request_execution_failed", requestId, code);
    });
    this.requestStore.recordTerminalActivity(requestId);
    this.callbacks.broadcastHumanEvent("request.changed", requestId);
  }
}
