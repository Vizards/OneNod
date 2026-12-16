import type {
  ApplicationIdentity,
  ApprovalAction,
  ApprovalStatus,
  RequestSummary,
} from "@onenod/protocol";

import { ApiError } from "../api";

export { formatCountdown, shortIdentifier } from "./presentation-core";

export const statusCopy: Record<ApprovalStatus, string> = {
  approved: "Approved",
  consumed: "Released",
  checking: "Waiting for Mac",
  verified: "Verified",
  cancelled: "Cancelled",
  failed: "Failed",
  unknown: "Result unknown",
  authenticating: "Authenticating",
  denied: "Denied",
  error: "Needs attention",
  expired: "Expired",
  pending: "Pending",
  submitting: "Submitting",
};

export const statusClass: Record<ApprovalStatus, string> = {
  approved: "border-success-border bg-success-muted text-success",
  consumed: "border-success-border bg-success-muted text-success",
  checking: "border-focus/40 bg-focus/10 text-focus",
  verified: "border-success-border bg-success-muted text-success",
  cancelled: "border-subtle bg-muted text-secondary",
  failed: "border-danger-border bg-danger-muted text-danger-text",
  unknown: "border-warning-border bg-warning-muted text-warning",
  authenticating: "border-focus/40 bg-focus/10 text-focus",
  denied: "border-danger-border bg-danger-muted text-danger-text",
  error: "border-danger-border bg-danger-muted text-danger-text",
  expired: "border-subtle bg-muted text-secondary",
  pending: "border-warning-border bg-warning-muted text-warning",
  submitting: "border-focus/40 bg-focus/10 text-focus",
};

export function approvalActionCopy(action: ApprovalAction): string {
  switch (action) {
    case "system.auth":
      return "Mac system auth";
    case "system.auth.check":
      return "One-time device check";
    case "credential.use":
      return "Use credential";
    case "secret.read":
      return "Read secret";
    case "item.create":
      return "Create item";
    case "item.patch":
      return "Update item";
    case "item.archive":
      return "Archive item";
    case "ssh.sign":
      return "Use SSH key";
    case "catalog.search":
      return "Search catalog";
    case "process.run":
      return "Run process";
  }
}

export function applicationSignerCopy(
  identity: Extract<ApplicationIdentity, { assurance: "verified-code-signature" }>,
): string {
  return [
    identity.signerName,
    identity.teamIdentifier,
    identity.signingIdentifier,
  ].filter(Boolean).join(" · ");
}

export function approvalQuestion(request: RequestSummary): string {
  const application = request.client.application;
  switch (request.action) {
    case "system.auth":
      if (request.systemAuth?.kind === "macos.sudo") {
        return `Allow sudo on ${request.requesterName}?`;
      }
      if (request.systemAuth?.kind === "browser.action") {
        let host = request.systemAuth.origin ?? "browser";
        try {
          if (request.systemAuth.origin) host = new URL(request.systemAuth.origin).host;
        } catch {
          // keep fallback host
        }
        return `Allow “${request.systemAuth.actionLabel ?? "confirm"}” on ${host} (${request.requesterName})?`;
      }
      return `Allow ${request.systemAuth?.initiator ?? application} system auth on ${request.requesterName}?`;
    case "system.auth.check":
      return `Run a Mac check for ${application}?`;
    case "credential.use":
      return `Allow ${application} to use “${request.targetLabel}”?`;
    case "secret.read":
      return `Allow ${application} to read “${request.targetLabel}”?`;
    case "item.create":
      return `Allow ${application} to create “${request.targetLabel}”?`;
    case "item.patch":
      return `Allow ${application} to update “${request.targetLabel}”?`;
    case "item.archive":
      return `Allow ${application} to archive “${request.targetLabel}”?`;
    case "ssh.sign":
      return `Allow ${application} to use “${request.targetLabel}”?`;
    case "catalog.search":
      return `Allow ${application} to search “${request.targetLabel}”?`;
    case "process.run":
      return `Allow ${application} to run “${request.targetLabel}”?`;
  }
}
export function environmentCopy(value: string): string {
  if (value === "dev") return "Development";
  if (value === "prod") return "Production";
  return `${value} environment`;
}

export function effectiveStatus(
  request: RequestSummary,
  now = Date.now(),
): ApprovalStatus {
  return request.status === "pending" && isPast(request.expiresAt, now)
    ? "expired"
    : request.status;
}

export function isRefreshableDecisionError(error: unknown): boolean {
  return error instanceof ApiError && [401, 404, 409, 410].includes(error.status);
}

export function isPast(value: string, now = Date.now()): boolean {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && timestamp <= now;
}

export function toErrorMessage(error: unknown): string {
  if (error instanceof Error && error.name === "NotAllowedError") {
    return "Passkey verification was cancelled or timed out, or this passkey is unavailable for the current site.";
  }
  if (error instanceof Error) return error.message;
  return "An unknown error occurred. Reload the page and try again.";
}

export function formatTime(value: string): string {
  return new Intl.DateTimeFormat("en-US", { hour: "2-digit", minute: "2-digit" }).format(
    new Date(value),
  );
}

export function formatDateTime(value: string): string {
  return new Intl.DateTimeFormat("en-US", {
    dateStyle: "medium",
    timeStyle: "medium",
  }).format(new Date(value));
}
