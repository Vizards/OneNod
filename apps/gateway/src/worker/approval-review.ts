import { generateAuthenticationOptions } from "@simplewebauthn/server";
import {
  canonicalJsonSha256Base64Url,
  encodeBase64Url,
  type ApprovalDecision,
} from "@onenod/protocol";

import { recordApprovedApplicationIdentity } from "./approved-application-identities.js";
import {
  GatewayHttpError,
  json,
  parseTransports,
  readDecisionBody,
  readDecisionVerifyBody,
} from "./approval-http.js";
import { ApprovalNotifications } from "./approval-notifications.js";
import {
  projectHumanActivityDetail,
  projectHumanActivitySummary,
  projectHumanRequestDetail,
  projectHumanRequestSummary,
} from "./approval-projection.js";
import { ApprovalRequestStore } from "./approval-request-store.js";
import type { RequestActivityRow, RequestRow } from "./approval-types.js";
import { HumanAccess } from "./human-access.js";
import {
  ACTIVITY_PAGE_SIZE,
  decodeActivityCursor,
  encodeActivityCursor,
  type ActivityCursor,
} from "./retention-policy.js";

const AUTHORIZATION_TTL_MS = 30_000;

export interface ApprovalReviewCallbacks {
  audit(event: string, requestId?: string, actorId?: string): void;
}

/** Human approval queue projections and WebAuthn decision ceremony. */
export class ApprovalReview {
  constructor(
    private readonly ctx: DurableObjectState,
    private readonly env: Env,
    private readonly human: HumanAccess,
    private readonly notifications: ApprovalNotifications,
    private readonly requestStore: ApprovalRequestStore,
    private readonly callbacks: ApprovalReviewCallbacks,
  ) {}

  private get sql(): SqlStorage { return this.ctx.storage.sql; }

  private rows<T>(query: string, ...bindings: unknown[]): T[] {
    return this.sql.exec<Record<string, SqlStorageValue>>(query, ...bindings)
      .toArray() as unknown as T[];
  }

  async humanRequests(request: Request): Promise<Response> {
    await this.human.requireHumanSession(request);
    const searchParams = new URL(request.url).searchParams;
    const now = Date.now();
    if (searchParams.get("pending") === "true") {
      const pending = this.rows<RequestRow>(
        `SELECT id, requester_device_id, requester_name, action,
                authorization_source, beholder_evidence_id, beholder_key_id,
                client_application, client_source, beholder_diagnostic, application_assurance,
                application_principal_scheme, application_principal_id,
                application_signing_identifier, application_team_identifier,
                application_signer_name,
                EXISTS(
                  SELECT 1 FROM approved_application_identities approved
                  WHERE approved.principal_scheme = requests.application_principal_scheme
                    AND approved.principal_id = requests.application_principal_id
                ) AS application_approved_before,
                application_scope_id, secret_grant_id,
                ssh_agent_instance_public_key, ssh_scope_id, ssh_scope_kind,
                ssh_grant_id, item_id, field_id, expected_version,
                item_title, field_label, field_type,
                (SELECT operation_summary FROM request_operations o
                 WHERE o.request_id = requests.id) AS operation_summary,
                status, created_at, expires_at, decided_at, authorized_until,
                execution_started_at, consumed_at, error_code
         FROM requests
         WHERE status = 'pending' AND expires_at > ?
         ORDER BY created_at DESC, id DESC LIMIT 100`,
        now,
      );
      return json({
        requests: pending.map(projectHumanRequestSummary),
        server_time: new Date(now).toISOString(),
      });
    }
    const cursorValue = searchParams.get("cursor");
    let cursor: ActivityCursor | undefined;
    if (cursorValue !== null) {
      try {
        cursor = decodeActivityCursor(cursorValue);
      } catch {
        throw new GatewayHttpError("activity_cursor_invalid", 400);
      }
    }
    const cursorWhere = cursor
      ? `AND (created_at < ? OR (created_at = ? AND id < ?))`
      : "";
    const cursorBindings = cursor
      ? [cursor.createdAt, cursor.createdAt, cursor.requestId]
      : [];
    const active = this.rows<RequestRow>(
      `SELECT id, requester_device_id, requester_name, action,
              authorization_source, beholder_evidence_id, beholder_key_id,
              client_application, client_source, beholder_diagnostic, application_assurance,
              application_principal_scheme, application_principal_id,
              application_signing_identifier, application_team_identifier,
              application_signer_name,
              EXISTS(
                SELECT 1 FROM approved_application_identities approved
                WHERE approved.principal_scheme = requests.application_principal_scheme
                  AND approved.principal_id = requests.application_principal_id
              ) AS application_approved_before,
              application_scope_id, secret_grant_id,
              ssh_agent_instance_public_key, ssh_scope_id, ssh_scope_kind,
              ssh_grant_id, item_id, field_id, expected_version,
              item_title, field_label, field_type,
              (SELECT operation_summary FROM request_operations o
               WHERE o.request_id = requests.id) AS operation_summary,
              status, created_at, expires_at, decided_at, authorized_until,
              execution_started_at, consumed_at, error_code
       FROM requests
       WHERE status IN ('pending', 'approved', 'executing', 'unknown')
         ${cursorWhere}
       ORDER BY created_at DESC, id DESC LIMIT ?`,
      ...cursorBindings,
      ACTIVITY_PAGE_SIZE + 1,
    ).map((row) => ({
      createdAt: row.created_at,
      requestId: row.id,
      summary: projectHumanRequestSummary(row),
    }));
    const activityCursorWhere = cursor
      ? `AND (created_at < ? OR (created_at = ? AND request_id < ?))`
      : "";
    const activity = this.rows<RequestActivityRow>(
      `SELECT request_id, action, status, created_at, terminal_at, expires_at,
              authorization_source, beholder_evidence_id, beholder_key_id,
              decided_at, consumed_at, item_title, field_label,
              expected_version, requester_name, client_application,
              client_source, beholder_diagnostic, application_assurance,
              application_principal_scheme, application_principal_id,
              application_signing_identifier, application_team_identifier,
              application_signer_name,
              EXISTS(
                SELECT 1 FROM approved_application_identities approved
                WHERE approved.principal_scheme = request_activity.application_principal_scheme
                  AND approved.principal_id = request_activity.application_principal_id
              ) AS application_approved_before,
              operation_summary,
              error_code
       FROM request_activity
       WHERE 1 = 1 ${activityCursorWhere}
       ORDER BY created_at DESC, request_id DESC LIMIT ?`,
      ...cursorBindings,
      ACTIVITY_PAGE_SIZE + 1,
    ).map((row) => ({
      createdAt: row.created_at,
      requestId: row.request_id,
      summary: projectHumanActivitySummary(row),
    }));
    const merged = [...active, ...activity]
      .sort((left, right) =>
        right.createdAt - left.createdAt || right.requestId.localeCompare(left.requestId),
      )
      .slice(0, ACTIVITY_PAGE_SIZE + 1);
    const page = merged.slice(0, ACTIVITY_PAGE_SIZE);
    const last = page.at(-1);
    return json({
      ...(merged.length > ACTIVITY_PAGE_SIZE && last
        ? {
            next_cursor: encodeActivityCursor({
              createdAt: last.createdAt,
              requestId: last.requestId,
            }),
          }
        : {}),
      requests: page.map((entry) => entry.summary),
      server_time: new Date(now).toISOString(),
    });
  }

  async humanRequestDetail(
    request: Request,
    requestId: string,
  ): Promise<Response> {
    await this.human.requireHumanSession(request);
    const operational = this.requestStore.findRequestRow(requestId);
    if (operational) return json(projectHumanRequestDetail(operational));
    const activity = this.requestStore.requestActivityRow(requestId);
    if (!activity) throw new GatewayHttpError("request_not_found", 404);
    return json(projectHumanActivityDetail(activity));
  }

  async approvalOptions(
    request: Request,
    requestId: string,
  ): Promise<Response> {
    await this.human.requireHumanMutation(request);
    const body = await readDecisionBody(request);
    const row = this.requestStore.requestRow(requestId);
    if (row.status !== "pending" || row.expires_at <= Date.now()) {
      throw new GatewayHttpError("request_not_pending", 409);
    }
    return this.decisionOptions(
      "approval",
      requestId,
      body.decision,
    );
  }

  async approvalVerify(
    request: Request,
    requestId: string,
  ): Promise<Response> {
    await this.human.requireHumanMutation(request);
    const body = await readDecisionVerifyBody(request);
    const challenge = this.human.getChallenge(
      body.challenge_id,
      "approval",
      requestId,
      body.decision,
    );
    const credentialId = await this.human.verifyHumanAuthentication(
      body.response,
      challenge.challenge,
    );
    const now = Date.now();
    const status = body.decision === "approve" ? "approved" : "rejected";
    const authorizedUntil =
      status === "approved" ? now + AUTHORIZATION_TTL_MS : null;
    const row = this.requestStore.requestRow(requestId);
    if (row.action === "credential.use") {
      const credentialFields = this.requestStore.requestSecretFields(requestId);
      if (credentialFields.length === 0 || credentialFields.length > 16) {
        throw new GatewayHttpError("credential_fields_invalid", 500);
      }
    }
    this.ctx.storage.transactionSync(() => {
      const updated = this.rows<{ id: string }>(
        `UPDATE requests
         SET status = ?, decided_at = ?, authorized_until = ?,
             authorization_source = 'pwa-interactive'
         WHERE id = ? AND status = 'pending' AND expires_at > ?
         RETURNING id`,
        status,
        now,
        authorizedUntil,
        requestId,
        now,
      );
      if (updated.length !== 1) {
        throw new GatewayHttpError("request_not_pending", 409);
      }
      if (status === "rejected") this.requestStore.clearPendingPayload(requestId);
      if (status === "approved" && row.action !== "system.auth.check" && row.action !== "system.auth") {
        recordApprovedApplicationIdentity(this.sql, row, now);
      }
      this.human.markChallengeUsed(body.challenge_id);
      this.callbacks.audit(
        status === "approved" ? "request_approved" : "request_rejected",
        requestId,
        credentialId,
      );
    });
    if (status === "rejected") this.requestStore.recordTerminalActivity(requestId);
    this.notifications.broadcastHumanEvent("request.changed", requestId);
    return json({
      ok: true,
      status,
    });
  }

  async decisionOptions(
    kind: "requester_enrollment" | "approval",
    targetId: string,
    decision: ApprovalDecision,
  ): Promise<Response> {
    const credentials = this.human.listHumanCredentials();
    const challengeSeed = {
      decision,
      kind,
      nonce: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
      target_id: targetId,
    };
    const challenge = await canonicalJsonSha256Base64Url(challengeSeed);
    const options = await generateAuthenticationOptions({
      allowCredentials: credentials.map((credential) => ({
        id: credential.id,
        transports: parseTransports(credential.transports),
      })),
      challenge,
      rpID: this.env.RP_ID,
      timeout: 60_000,
      userVerification: "required",
    });
    const challengeId = this.human.storeChallenge({
      challenge: options.challenge,
      decision,
      kind,
      targetId,
    });
    return json({ challenge_id: challengeId, options });
  }



}
