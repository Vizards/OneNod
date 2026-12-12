import { BeholderReviewLink } from "../components/beholder-diagnostic.js";
import { startAuthentication } from "../utils/passkey";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "@tanstack/react-router";
import { useCallback, useEffect, useMemo, useState } from "react";
import type {
  ApplicationRecognition,
  RequestSummary,
} from "@onenod/protocol";

import {
  beginApprovalDecision,
  beginGatewayUnlock,
  beginRequesterEnrollmentDecision,
  getHumanState,
  getRequesterEnrollments,
  getRequests,
  lockGateway,
  verifyApprovalDecision,
  verifyGatewayUnlock,
  verifyRequesterEnrollmentDecision,
  type ApprovalDecision,
  type RequesterEnrollment,
} from "../api";
import {
  ActionError,
  EmptyQueue,
  InlineError,
  PageHeading,
  RequestListSkeleton,
  StatusBadge,
} from "../components/common";
import { LiveCountdown } from "../components/live-countdown";
import {
  useExpiryRefresh,
  useServerClock,
} from "../hooks/live-clock";
import { usePageTitle, useSessionExpiryRecovery } from "../hooks/human";
import {
  approvalQuestion,
  effectiveStatus,
  formatDateTime,
  isPast,
  isRefreshableDecisionError,
  toErrorMessage,
} from "../utils/presentation";

export function RequestsPage() {
  usePageTitle("Approvals · OneNod");
  const queryClient = useQueryClient();
  const requests = useQuery({
    queryKey: ["requests"],
    queryFn: () => getRequests(undefined, true),
  });
  const enrollments = useQuery({
    queryKey: ["requester-enrollments"],
    queryFn: getRequesterEnrollments,
  });
  useSessionExpiryRecovery(requests.error ?? enrollments.error);
  const refreshQueue = useCallback((): void => {
    void Promise.all([
      queryClient.invalidateQueries({ queryKey: ["requests"] }),
      queryClient.invalidateQueries({ queryKey: ["requester-enrollments"] }),
    ]);
  }, [queryClient]);
  const serverTime = requests.data?.serverTime ?? enrollments.data?.serverTime;
  const now = useServerClock(serverTime, refreshQueue);
  const pendingRequests =
    requests.data?.requests.filter(
      (request) => effectiveStatus(request, now) === "pending",
    ) ?? [];
  const pendingEnrollments =
    enrollments.data?.enrollments.filter(
      (enrollment) =>
        enrollment.status === "pending" && !isPast(enrollment.expiresAt, now),
    ) ?? [];
  const deadlines = useMemo(
    () => [
      ...(requests.data?.requests.map((request) => ({
        expiresAt: request.expiresAt,
        id: `request:${request.requestId}`,
      })) ?? []),
      ...(enrollments.data?.enrollments.map((enrollment) => ({
        expiresAt: enrollment.expiresAt,
        id: `enrollment:${enrollment.id}`,
      })) ?? []),
    ],
    [enrollments.data?.enrollments, requests.data?.requests],
  );
  useExpiryRefresh(deadlines, now, refreshQueue);
  useRequestDeepLinkFocus(requests.isSuccess, pendingRequests);

  return (
    <section aria-labelledby="requests-title">
      <PageHeading
        id="requests-title"
        title="Approvals"
        description="Review requests waiting for you."
      />

      <LockModeControl />

      {pendingEnrollments.length > 0 ? (
        <section aria-labelledby="enrollment-title" className="mb-6">
          <div className="mb-2 flex items-center justify-between gap-3">
            <h2 id="enrollment-title" className="text-sm font-medium">
              Pending Agent registration
            </h2>
            <span className="font-mono text-xs tabular-nums text-secondary">
              {pendingEnrollments.length}
            </span>
          </div>
          <ul className="grid gap-3">
            {pendingEnrollments.map((enrollment) => (
              <RequesterEnrollmentCard
                enrollment={enrollment}
                key={enrollment.id}
                now={now}
              />
            ))}
          </ul>
        </section>
      ) : null}

      {requests.isPending || enrollments.isPending ? <RequestListSkeleton /> : null}
      {requests.isError ? (
        <InlineError
          message={toErrorMessage(requests.error)}
          onRetry={() => void requests.refetch()}
        />
      ) : null}
      {enrollments.isError && !requests.isError ? (
        <InlineError
          title="Unable to load device registrations"
          message={toErrorMessage(enrollments.error)}
          onRetry={() => void enrollments.refetch()}
        />
      ) : null}
      {requests.isSuccess &&
      enrollments.isSuccess &&
      pendingRequests.length === 0 &&
      pendingEnrollments.length === 0 ? (
        <EmptyQueue />
      ) : null}
      {pendingRequests.length > 0 ? (
        <ul className="grid gap-3">
          {pendingRequests.map((request) => (
            <RequestCard key={request.requestId} now={now} request={request} />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function useRequestDeepLinkFocus(
  ready: boolean,
  pendingRequests: RequestSummary[],
): void {
  const locationHash = useLocation({ select: (location) => location.hash });
  const normalizedHash = locationHash
    ? locationHash.startsWith("#")
      ? locationHash
      : `#${locationHash}`
    : "";
  const [targetHash, setTargetHash] = useState(() =>
    normalizedHash.startsWith("#request-") ? normalizedHash : "",
  );

  useEffect(() => {
    if (normalizedHash.startsWith("#request-")) {
      setTargetHash(normalizedHash);
    }
  }, [normalizedHash]);

  useEffect(() => {
    const handleFocusEvent = (event: Event): void => {
      const detail = (event as CustomEvent<{ hash?: unknown }>).detail;
      if (typeof detail?.hash === "string" && detail.hash.startsWith("#request-")) {
        setTargetHash(detail.hash);
      }
    };
    window.addEventListener("onenod:focus-request", handleFocusEvent);
    return () => {
      window.removeEventListener("onenod:focus-request", handleFocusEvent);
    };
  }, []);

  const targetRequestId = targetHash.startsWith("#request-")
    ? targetHash.slice("#request-".length)
    : "";
  const targetPresent = Boolean(
    targetRequestId &&
      pendingRequests.some((request) => request.requestId === targetRequestId),
  );

  useEffect(() => {
    if (!ready || !targetHash.startsWith("#request-") || !targetPresent) return;
    const frame = window.requestAnimationFrame(() => {
      const target = document.getElementById(targetHash.slice(1));
      if (!target) return;
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.focus({ preventScroll: true });
      setTargetHash("");
    });
    return () => window.cancelAnimationFrame(frame);
  }, [ready, targetHash, targetPresent]);
}

function RequesterEnrollmentCard({
  enrollment,
  now,
}: {
  enrollment: RequesterEnrollment;
  now: number;
}) {
  const queryClient = useQueryClient();
  const decision = useMutation({
    mutationFn: async (value: ApprovalDecision) => {
      const challenge = await beginRequesterEnrollmentDecision(enrollment.id, value);
      const response = await startAuthentication({ optionsJSON: challenge.options });
      return verifyRequesterEnrollmentDecision(
        enrollment.id,
        challenge.challenge_id,
        value,
        response,
      );
    },
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["requester-enrollments"] }),
        queryClient.invalidateQueries({ queryKey: ["management"] }),
      ]);
    },
    onError: async (error) => {
      if (isRefreshableDecisionError(error)) {
        await queryClient.invalidateQueries({ queryKey: ["requester-enrollments"] });
      }
    },
  });
  useSessionExpiryRecovery(decision.error);

  const expired = isPast(enrollment.expiresAt, now);
  const disabled = decision.isPending || expired || enrollment.status !== "pending";

  return (
    <li className="rounded-card border border-warning-border bg-warning-muted/40 p-4">
      <div className="min-w-0">
        <span className="text-xs font-medium text-warning">
          {expired ? "Expired" : "New requester Mac"}
        </span>
        <h3 className="mt-1 truncate text-base font-medium">{enrollment.displayName}</h3>
      </div>
      <details className="group mt-2 border-t border-warning-border/60 pt-1">
        <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-3 text-sm text-secondary marker:content-none">
          <span>Registration details</span>
          <DisclosureChevron />
        </summary>
        <dl className="grid gap-3 pb-3 text-xs">
          <IdentityFact label="Device ID" value={enrollment.deviceId} />
          <IdentityFact label="Enrollment ID" value={enrollment.id} />
          <IdentityFact
            label="Public-key fingerprint"
            value={enrollment.publicKeyFingerprint}
          />
          <IdentityFact label="Requested" value={formatDateTime(enrollment.createdAt)} />
          <IdentityFact label="Expires" value={formatDateTime(enrollment.expiresAt)} />
        </dl>
      </details>
      <div className="grid grid-cols-2 gap-2">
        <button
          type="button"
          disabled={disabled}
          onClick={() => decision.mutate("reject")}
          className="grid min-h-12 place-items-center rounded-control border border-subtle bg-background px-3 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50"
        >
          {decision.isPending && decision.variables === "reject" ? (
            "Verifying…"
          ) : expired ? (
            "Expired"
          ) : (
            <span className="grid leading-tight">
              <span>Reject</span>
              <span className="mt-0.5 text-[10px] font-normal tabular-nums text-secondary">
                <LiveCountdown expiresAt={enrollment.expiresAt} label="Expires" now={now} />
              </span>
            </span>
          )}
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={() => decision.mutate("approve")}
          className="h-11 rounded-control bg-foreground px-3 text-sm font-medium text-background disabled:cursor-not-allowed disabled:opacity-50"
        >
          {decision.isPending && decision.variables === "approve" ? "Verifying…" : "Register"}
        </button>
      </div>
      {decision.isError ? (
        <ActionError error={decision.error} onDismiss={() => decision.reset()} compact />
      ) : null}
    </li>
  );
}

function LockModeControl() {
  const queryClient = useQueryClient();
  const state = useQuery({
    queryKey: ["human-state"],
    queryFn: getHumanState,
  });
  const lockMode = useMutation({
    mutationFn: async (locked: boolean) => {
      if (locked) return lockGateway();
      const challenge = await beginGatewayUnlock();
      const response = await startAuthentication({ optionsJSON: challenge.options });
      return verifyGatewayUnlock(challenge.challenge_id, response);
    },
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["human-state"] }),
        queryClient.invalidateQueries({ queryKey: ["requests"] }),
        queryClient.invalidateQueries({ queryKey: ["management"] }),
      ]);
    },
  });
  useSessionExpiryRecovery(state.error ?? lockMode.error);
  const locked = state.data?.locked ?? false;
  const status = lockMode.isPending
    ? locked
      ? "Verify with your passkey…"
      : "Blocking new requests…"
    : locked
      ? "New requests blocked"
      : "Requests allowed";

  return (
    <section
      aria-labelledby="lock-mode-title"
      className={`mb-4 flex min-h-14 flex-wrap items-center justify-between gap-x-4 rounded-card border px-3 py-1.5 ${
        locked
          ? "border-danger-border bg-danger-muted"
          : "border-subtle bg-surface"
      }`}
    >
      <div className="min-w-0">
        <h2 id="lock-mode-title" className="text-sm font-medium">Lock mode</h2>
        <p className="truncate text-xs text-secondary">{status}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={locked}
        aria-label={locked ? "Unlock gateway" : "Lock gateway"}
        disabled={state.isPending || lockMode.isPending}
        onClick={() => lockMode.mutate(!locked)}
        className="relative h-11 w-12 shrink-0 disabled:opacity-50"
      >
        <span
          aria-hidden="true"
          className={`absolute inset-x-0 top-2 h-7 rounded-pill border transition-colors ${
            locked
              ? "border-danger-border bg-danger-text"
              : "border-subtle bg-muted"
          }`}
        >
          <span
            className={`absolute left-[3px] top-[3px] size-5 rounded-full bg-background transition-transform ${
              locked ? "translate-x-5" : "translate-x-0"
            }`}
          />
        </span>
      </button>
      {lockMode.isError ? (
        <div className="basis-full">
          <ActionError error={lockMode.error} onDismiss={() => lockMode.reset()} compact />
        </div>
      ) : null}
    </section>
  );
}

function RequestCard({ now, request }: { now: number; request: RequestSummary }) {
  const status = effectiveStatus(request, now);
  const decision = useRequestDecision(request.requestId);
  const canDecide = status === "pending";

  return (
    <li
      id={`request-${request.requestId}`}
      tabIndex={-1}
      className="scroll-mt-24 rounded-dialog border border-subtle bg-surface p-4 outline-none transition-[border-color,box-shadow] target:border-focus target:shadow-[0_0_0_1px_var(--color-focus)] sm:p-5"
    >
      <h2 className="text-lg font-semibold leading-6 tracking-[-0.02em] [overflow-wrap:anywhere]">
        {approvalQuestion(request)}
      </h2>
      {request.action === "system.auth" && request.systemAuth ? (
        <div className="mt-3 grid gap-2.5 rounded-control bg-muted px-3 py-3 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="min-w-0 font-medium [overflow-wrap:anywhere]">
              {request.systemAuth.kind === "macos.sudo"
                ? `sudo${request.systemAuth.targetUser ? ` as ${request.systemAuth.targetUser}` : ""}`
                : request.systemAuth.kind === "browser.action"
                  ? `${request.systemAuth.origin ?? ""}${request.systemAuth.path ?? ""}`
                  : request.systemAuth.initiator ?? "macOS system dialog"}
            </span>
            <code className="font-mono text-base font-semibold tracking-wider">
              {request.requestId.slice(0, 8).toUpperCase()}
            </code>
          </div>
          {request.systemAuth.kind === "macos.sudo" && request.systemAuth.command ? (
            <>
              <pre className="overflow-x-auto rounded-control border border-subtle bg-background/70 px-2.5 py-2 font-mono text-xs leading-5 text-foreground whitespace-pre-wrap break-all">
                {request.systemAuth.command}
              </pre>
              {request.systemAuth.cwd ? (
                <p className="font-mono text-xs text-secondary [overflow-wrap:anywhere]">
                  Directory: {request.systemAuth.cwd}
                </p>
              ) : null}
            </>
          ) : null}
          {request.systemAuth.kind === "browser.action" ? (
            <>
              {request.systemAuth.pageTitle ? (
                <p className="text-sm font-medium leading-5 text-foreground [overflow-wrap:anywhere]">
                  {request.systemAuth.pageTitle}
                </p>
              ) : null}
              {request.systemAuth.oauthClient || request.systemAuth.oauthScopes || request.systemAuth.oauthRedirectHost ? (
                <div className="grid gap-1 rounded-control border border-subtle bg-background/60 px-2.5 py-2 text-xs text-secondary [overflow-wrap:anywhere]">
                  {request.systemAuth.oauthClient ? (
                    <span>OAuth client: <strong className="font-mono text-foreground">{request.systemAuth.oauthClient}</strong></span>
                  ) : null}
                  {request.systemAuth.oauthScopes ? (
                    <span>Requested scope: <span className="text-foreground">{request.systemAuth.oauthScopes}</span></span>
                  ) : null}
                  {request.systemAuth.oauthRedirectHost ? (
                    <span>Redirect host: <span className="font-mono text-foreground">{request.systemAuth.oauthRedirectHost}</span></span>
                  ) : null}
                </div>
              ) : null}
              {request.systemAuth.inputsSummary ? (
                <p className="font-mono text-xs text-foreground [overflow-wrap:anywhere]">
                  Input: {request.systemAuth.inputsSummary}
                </p>
              ) : null}
              {request.systemAuth.pageSummary ? (
                <p className="text-xs leading-5 text-secondary [overflow-wrap:anywhere]">
                  {request.systemAuth.pageSummary}
                </p>
              ) : null}
            </>
          ) : null}
          {request.systemAuth.reason ? (
            <p className="text-sm leading-5 text-foreground [overflow-wrap:anywhere]">
              {request.systemAuth.reason}
            </p>
          ) : null}
          {request.systemAuth.scopeSummary ? (
            <p className="text-xs leading-5 text-warning [overflow-wrap:anywhere]">
              Scope: {request.systemAuth.scopeSummary}
            </p>
          ) : null}
          {request.systemAuth.initiatorSigningId ? (
            <p className="font-mono text-[11px] text-secondary [overflow-wrap:anywhere]">
              {request.systemAuth.initiatorVerified ? "Verified signature" : "Observed process (unverified correlation)"}
              {request.systemAuth.initiatorTeamId ? ` · ${request.systemAuth.initiatorTeamId}` : ""}
              {` · ${request.systemAuth.initiatorSigningId}`}
            </p>
          ) : null}
          {request.systemAuth.vaultItemTitle ? (
            <p className="text-xs text-secondary [overflow-wrap:anywhere]">
              Sealed Vault item: {request.systemAuth.vaultItemTitle}
            </p>
          ) : null}
        </div>
      ) : null}
      {request.action === "system.auth.check" ? (
        <>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-control bg-muted px-3 py-2">
            <span className="min-w-0 text-sm font-medium [overflow-wrap:anywhere]">
              {request.requesterName}
            </span>
            <code className="font-mono text-base font-semibold tracking-wider">
              {request.requestId.slice(0, 8).toUpperCase()}
            </code>
          </div>
          <p className="mt-3 text-sm leading-5 text-secondary">
            Match the code in the request. Approval covers one encrypted challenge.
            No passwords, app sign-in, or administrator privileges.
          </p>
        </>
      ) : null}
      <ApplicationIdentityDisclosure request={request} />
      {request.action !== "system.auth.check" && request.action !== "system.auth" ? (
        <BeholderReviewLink request={request} />
      ) : null}
      <p className="mt-2 truncate text-xs text-secondary">
        {request.action !== "system.auth.check" && request.action !== "system.auth"
          ? request.requesterName + " · "
          : ""}
        {formatDateTime(request.createdAt)}
      </p>
      <div className="mt-4">
        {canDecide ? (
          <ApprovalControls canDecide decision={decision} now={now} request={request} />
        ) : (
          <StatusBadge status={status} />
        )}
      </div>
      {decision.isError ? (
        <ActionError error={decision.error} onDismiss={() => decision.reset()} compact />
      ) : null}
    </li>
  );
}

function ApplicationIdentityDisclosure({ request }: { request: RequestSummary }) {
  const identity = request.client.identity;
  const recognition = request.applicationRecognition;
  const warning = recognition !== "approved-before";
  const copy = applicationRecognitionCopy(recognition);
  const signer = applicationIdentitySigner(request);

  return (
    <details className="group mt-3 rounded-control border border-subtle bg-background/40">
      <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2 px-3 py-2 marker:content-none">
        {warning ? (
          <span
            aria-hidden="true"
            className="grid size-4 shrink-0 place-items-center rounded-full border border-danger-border text-[10px] font-semibold text-danger-text"
          >
            !
          </span>
        ) : null}
        <span className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <span
            className={`shrink-0 text-xs font-medium ${
              warning ? "text-danger-text" : "text-secondary"
            }`}
          >
            {copy}
          </span>
          <span className="min-w-0 break-words text-sm text-foreground">{signer}</span>
        </span>
        <DisclosureChevron />
      </summary>
      <dl className="grid gap-3 border-t border-subtle px-3 py-3 text-xs">
        <IdentityFact label="Application" value={request.client.application} />
        <IdentityFact
          label="Assurance"
          value={
            identity.assurance === "verified-code-signature"
              ? "Verified code signature"
              : "Not cryptographically verified"
          }
        />
        {identity.assurance === "verified-code-signature" ? (
          <>
            {identity.signerName ? (
              <IdentityFact label="Signer" value={identity.signerName} />
            ) : null}
            {identity.teamIdentifier ? (
              <IdentityFact label="Team ID" value={identity.teamIdentifier} />
            ) : null}
            <IdentityFact label="Signing identifier" value={identity.signingIdentifier} />
            <IdentityFact
              label="Application principal"
              value={identity.principalId}
            />
          </>
        ) : null}
      </dl>
    </details>
  );
}

function applicationRecognitionCopy(recognition: ApplicationRecognition): string {
  if (recognition === "unverified") {
    return "Unverified app";
  }
  if (recognition === "first-approval") {
    return "First request";
  }
  return "Known app";
}

function applicationIdentitySigner(request: RequestSummary): string {
  const identity = request.client.identity;
  if (identity.assurance !== "verified-code-signature") {
    return request.client.application;
  }
  return identity.signerName?.trim() || identity.signingIdentifier;
}

function IdentityFact({ label, value }: { label: string; value: string }) {
  return (
    <div className="grid min-w-0 grid-cols-[7rem_minmax(0,1fr)] gap-3">
      <dt className="text-secondary">{label}</dt>
      <dd className="min-w-0 break-all font-mono text-foreground">{value}</dd>
    </div>
  );
}

function DisclosureChevron() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 16 16"
      className="size-4 shrink-0 transition-transform group-open:rotate-180"
      fill="none"
    >
      <path
        d="m4 6 4 4 4-4"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth="1.5"
      />
    </svg>
  );
}

interface RequestDecisionInput {
  decision: ApprovalDecision;
}

function useRequestDecision(requestId: string) {
  const queryClient = useQueryClient();
  const decision = useMutation({
    mutationFn: async (value: RequestDecisionInput) => {
      const challenge = await beginApprovalDecision(
        requestId,
        value.decision,
      );
      const response = await startAuthentication({ optionsJSON: challenge.options });
      return verifyApprovalDecision(
        requestId,
        challenge.challenge_id,
        value.decision,
        response,
      );
    },
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["request", requestId] }),
        queryClient.invalidateQueries({ queryKey: ["requests"] }),
        queryClient.invalidateQueries({ queryKey: ["management"] }),
      ]);
    },
    onError: async (error) => {
      if (isRefreshableDecisionError(error)) {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ["request", requestId] }),
          queryClient.invalidateQueries({ queryKey: ["requests"] }),
        ]);
      }
    },
  });
  useSessionExpiryRecovery(decision.error);
  return decision;
}

function ApprovalControls({
  canDecide,
  decision,
  now,
  request,
}: {
  canDecide: boolean;
  decision: ReturnType<typeof useRequestDecision>;
  now: number;
  request: RequestSummary;
}) {
  const humanState = useQuery({
    queryKey: ["human-state"],
    queryFn: getHumanState,
  });
  const locked = humanState.data?.locked ?? false;
  const disabled = !canDecide || decision.isPending || locked;

  return (
    <div className="grid w-full grid-cols-2 gap-2 sm:ml-auto sm:max-w-[560px]">
      <button
        type="button"
        aria-label={`Deny ${request.targetLabel}`}
        disabled={disabled}
        onClick={() => decision.mutate({ decision: "reject" })}
        className="grid min-h-12 place-items-center rounded-control border border-subtle bg-background px-4 py-1.5 text-sm font-medium disabled:cursor-not-allowed disabled:opacity-50"
      >
        {decision.isPending && decision.variables?.decision === "reject"
          ? "Verifying…"
          : (
              <span className="grid leading-tight">
                <span>Deny</span>
                <span className="mt-0.5 text-[10px] font-normal tabular-nums text-secondary">
                  <LiveCountdown expiresAt={request.expiresAt} label="Expires" now={now} />
                </span>
              </span>
            )}
      </button>
      <button
        type="button"
        aria-label={`Approve ${request.targetLabel}`}
        title="Approve once with Passkey verification"
        disabled={disabled}
        onClick={() => decision.mutate({ decision: "approve" })}
        className="h-12 min-w-0 whitespace-nowrap rounded-control bg-foreground px-4 text-sm font-medium text-background disabled:cursor-not-allowed disabled:opacity-50"
      >
        {decision.isPending && decision.variables?.decision === "approve"
          ? "Verifying…"
          : "Approve"}
      </button>
    </div>
  );
}
