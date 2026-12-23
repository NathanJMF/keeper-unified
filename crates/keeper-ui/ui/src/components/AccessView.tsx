import React, { useEffect, useRef, useState } from "react";
import type {
  ActivityRow,
  GrantRow,
  GrantStatus,
  NextApprovalDecisionChoice,
  NextApprovalDecisionInput,
  NextPendingApprovalDto,
  PairConsumerResponse,
  PairedConsumer,
  PendingReviewItem,
  SavedRuleDto,
  TrustedUiInteraction,
  VaultSummary,
} from "../types";
import { formatPromptCountdown, humanizeOrigin } from "../utils/ownerPrompt";
import { renderAutonomousBadge, renderSecurityAlertBadge } from "./ActivityView";
import {
  AlertIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ClockIcon,
  CloseIcon,
  LockIcon,
  SearchIcon,
  ShieldCheckIcon,
  ShieldIcon,
  TrashIcon,
} from "./Icons";
import { RemoteSourceBanner } from "./OwnerPromptModal";
import { PairedConsumersPanel } from "./PairedConsumersPanel";
import { formatTableTime } from "./VaultsView";

export const KEYBOARD_SETTLE_DELAY_MS = 750;

type AccessSubTab = "pending" | "rules" | "consumers" | "alerts";

interface AccessViewProps {
  agentPaused: boolean;
  grants: GrantRow[];
  vaults?: VaultSummary[];
  consumers?: PairedConsumer[];
  pendingReviews: PendingReviewItem[];
  nextPendingApprovals?: NextPendingApprovalDto[];
  savedRules?: SavedRuleDto[];
  securityAlerts?: ActivityRow[];
  recentActivity?: ActivityRow[];
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onResumeAgentAccess: () => Promise<void>;
  onOpenReview: (requestId: string) => Promise<void>;
  onDecideNextApproval?: (input: NextApprovalDecisionInput) => Promise<void>;
  onSetSavedRuleEnabled?: (ruleId: string, enabled: boolean) => Promise<void>;
  onRevokeSavedRule?: (ruleId: string) => Promise<void>;
  onPairConsumer?: (
    vaultId: string,
    password: string,
    consumerId: string,
    allowedExePath: string,
    interaction?: TrustedUiInteraction,
  ) => Promise<PairConsumerResponse>;
  onRevokeConsumer?: (
    consumerId: string,
    interaction?: TrustedUiInteraction,
  ) => Promise<boolean | void>;
  onPickExeFile?: () => Promise<string | null>;
  onExtendGrant: (grantId: string) => Promise<GrantRow>;
  onSetGrantStatus: (grantId: string, status: GrantStatus) => Promise<void>;
  onReapproveCredentials: (grantId: string) => Promise<void>;
}

export function resolveGrantDisplayStatus(grant: GrantRow): string {
  const raw = grant.display_status.trim();
  if (raw && raw !== "Active") {
    return raw;
  }
  if (grant.pending_review_kind === "permission_change") {
    return "Permission Change Pending";
  }
  if (grant.pending_review_kind === "extension_request") {
    return "Extension Pending";
  }
  if (grant.credential_changed) {
    return "Credentials Changed";
  }
  if (grant.workflow_name) {
    return "Workflow Only";
  }
  return raw || "Active";
}

export function statusBadgeTone(displayStatus: string): string {
  if (displayStatus === "Active") return "success";
  if (displayStatus === "Workflow Only" || displayStatus === "Applying Edit") return "accent";
  if (
    displayStatus === "Permission Change Pending" ||
    displayStatus === "Extension Pending" ||
    displayStatus.includes("Pending") ||
    /credentials?\s+changed/i.test(displayStatus)
  ) {
    return "warning";
  }
  if (displayStatus === "Denied") return "failure";
  return "muted";
}

export function renderTierBadge(tierGroup: string, tierLabel: string): React.ReactNode {
  if (tierGroup === "tier1") {
    return (
      <span className="keeper-badge success">
        <ShieldIcon size={12} />
        Tier 1 · Secret Hidden from Process
      </span>
    );
  }
  if (tierGroup === "tier2") {
    return (
      <span className="keeper-badge warning">
        <AlertIcon size={12} />
        Tier 2 · Process Receives Raw Secret (Output Redacted)
      </span>
    );
  }
  if (tierGroup === "tier3") {
    return <span className="keeper-badge accent">Tier 3 · {tierLabel}</span>;
  }
  return <span className="keeper-badge failure">Tier 4 · {tierLabel}</span>;
}

function getProtectionSummary(card: NextPendingApprovalDto): string {
  if (card.tier_group === "tier1") {
    return card.tier.includes("ssh")
      ? "Password hidden · Host key pinned"
      : "Password hidden · Origin-locked";
  }
  if (card.tier_group === "tier2") {
    return "Process receives secret · Output redacted";
  }
  return card.tier_label;
}

export interface NextApprovalCardProps {
  card: NextPendingApprovalDto;
  autoFocusDeny: boolean;
  standalone?: boolean;
  totalCount?: number;
  activeIndex?: number;
  onSelectIndex?: (index: number) => void;
  onDismiss?: () => void;
  onDecide: (input: NextApprovalDecisionInput) => Promise<void>;
}

export const NextApprovalCard: React.FC<NextApprovalCardProps> = ({
  card,
  autoFocusDeny,
  standalone = false,
  totalCount = 1,
  activeIndex = 0,
  onSelectIndex,
  onDismiss,
  onDecide,
}) => {
  const denyBtnRef = useRef<HTMLButtonElement | null>(null);
  const openedAtRef = useRef<number>(Date.now());
  const pointerProofRef = useRef<{ isTrusted: boolean; pointerType: string; ts: number } | null>(
    null,
  );
  const [submitting, setSubmitting] = useState(false);
  const [cardError, setCardError] = useState<string | null>(null);
  const [nowSecs, setNowSecs] = useState(() => Math.floor(Date.now() / 1000));

  useEffect(() => {
    openedAtRef.current = Date.now();
    setCardError(null);
    if (autoFocusDeny) {
      denyBtnRef.current?.focus();
    }
    const tickTimer = window.setInterval(() => setNowSecs(Math.floor(Date.now() / 1000)), 1000);
    return () => {
      window.clearInterval(tickTimer);
    };
  }, [card.request_id, autoFocusDeny]);

  const recordPointer = (e: React.PointerEvent<HTMLButtonElement>) => {
    pointerProofRef.current = {
      isTrusted: e.isTrusted,
      pointerType: e.pointerType,
      ts: Date.now(),
    };
  };

  const handleAction = async (
    e: React.MouseEvent<HTMLButtonElement>,
    decision: NextApprovalDecisionChoice,
  ) => {
    e.preventDefault();
    const native = e.nativeEvent as PointerEvent & { detail?: number };
    const directType = typeof native.pointerType === "string" ? native.pointerType : "";
    const recent = pointerProofRef.current;
    pointerProofRef.current = null;
    const pointerType =
      directType ||
      (recent && Date.now() - recent.ts < 800 && recent.isTrusted ? recent.pointerType : "");

    if (!native.isTrusted) {
      setCardError(
        "Mouse or keyboard confirmation required: synthetic or unsupported touch/pen activations are blocked.",
      );
      return;
    }

    const elapsed = Date.now() - openedAtRef.current;
    const isMouse = pointerType === "mouse";
    const isKeyboard = pointerType === "keyboard" || (pointerType === "" && native.detail === 0);

    if (!isMouse && !isKeyboard) {
      setCardError(
        "Mouse or keyboard confirmation required: synthetic or unsupported touch/pen activations are blocked.",
      );
      return;
    }

    if (isKeyboard && elapsed < KEYBOARD_SETTLE_DELAY_MS) {
      setCardError(`Please wait at least ${KEYBOARD_SETTLE_DELAY_MS}ms before confirming with keyboard.`);
      return;
    }

    setCardError(null);
    setSubmitting(true);
    try {
      await onDecide({
        request_id: card.request_id,
        decision,
        interaction_type: isMouse ? "mouse" : "keyboard",
        settle_elapsed_ms: elapsed,
        is_trusted: native.isTrusted,
      });
    } catch (err) {
      setCardError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const remainingSecs = Math.max(0, card.expires_at_unix - nowSecs);
  const isExpired = remainingSecs <= 0;
  const countdownText = formatPromptCountdown(remainingSecs);
  const tierClass =
    card.tier_group === "tier1" ||
    card.tier_group === "tier2" ||
    card.tier_group === "tier3" ||
    card.tier_group === "tier4"
      ? card.tier_group
      : "tier1";

  const humanizedOrigins = card.origins.map(humanizeOrigin);
  const destinationDisplay =
    humanizedOrigins.length > 0
      ? humanizedOrigins.map((o) => o.displayText).join(", ")
      : card.executable_name ?? "Local execution";

  const callerLabel = card.remote_source?.reported_agent || card.consumer_id || "MCP Agent";
  const hideAlwaysAllow = Boolean(card.remote_return_mode && !card.can_always_allow);

  const bodyContent = (
    <>
      {card.remote_source && <RemoteSourceBanner source={card.remote_source} />}

      <div className="keeper-reason-box">{card.summary}</div>

      <div className="keeper-meta-strip">
        {humanizedOrigins.map((origin) => (
          <span
            key={origin.raw}
            className="keeper-origin-chip keeper-trust-chip locked"
            title={origin.raw}
          >
            <LockIcon size={12} />
            <span>
              {origin.schemePrefix && (
                <span className="keeper-origin-subtle">{origin.schemePrefix}</span>
              )}
              {origin.subdomainPrefix && (
                <span className="keeper-origin-subtle">{origin.subdomainPrefix}</span>
              )}
              <strong className="keeper-origin-domain">{origin.registrableDomain}</strong>
              {origin.portSuffix && (
                <span className="keeper-origin-subtle">{origin.portSuffix}</span>
              )}
            </span>
          </span>
        ))}

        {card.tier_group === "tier2" && (
          <span className="keeper-caution-badge">
            <AlertIcon size={11} />
            Extra caution
          </span>
        )}

        <span
          className={`keeper-trust-chip${
            isExpired ? " expired" : remainingSecs <= 30 ? " expiring" : ""
          }`}
        >
          <ClockIcon size={12} />
          <span>{isExpired ? "Expired" : `Respond within ${countdownText}`}</span>
        </span>
      </div>

      <div className="keeper-summary-list">
        <div className="keeper-summary-row">
          <span className="keeper-summary-k">Account</span>
          <span className="keeper-summary-v">{card.entry_title}</span>
        </div>
        <div className="keeper-summary-row">
          <span className="keeper-summary-k">Destination</span>
          <span className="keeper-summary-v">{destinationDisplay}</span>
        </div>
        <div className="keeper-summary-row">
          <span className="keeper-summary-k">Protection</span>
          <span className="keeper-summary-v accent">{getProtectionSummary(card)}</span>
        </div>
      </div>

      {!card.can_always_allow && card.always_allow_blocked_reason && (
        <div className="keeper-muted" style={{ fontSize: 11.5 }}>
          {card.always_allow_blocked_reason}
        </div>
      )}

      {cardError && (
        <div className="keeper-owner-error" role="alert">
          <AlertIcon size={14} />
          <span>{cardError}</span>
        </div>
      )}

      <details className="keeper-tech-disclosure">
        <summary>
          <span>Technical details</span>
          <ChevronDownIcon size={13} />
        </summary>
        <div className="keeper-tech-body">
          <span className="keeper-tech-k">Transport</span>
          <span className="keeper-tech-v">{card.tier_label}</span>
          {card.origins.length > 0 && (
            <>
              <span className="keeper-tech-k">Origin pin</span>
              <span className="keeper-tech-v">{card.origins.join(", ")}</span>
            </>
          )}
          {card.executable_name && (
            <>
              <span className="keeper-tech-k">Executable</span>
              <span className="keeper-tech-v">{card.executable_name}</span>
            </>
          )}
          {card.consumer_id && (
            <>
              <span className="keeper-tech-k">Consumer</span>
              <span className="keeper-tech-v">{card.consumer_id}</span>
            </>
          )}
          <span className="keeper-tech-k">Rule preview</span>
          <span className="keeper-tech-v">{card.rule_preview}</span>
        </div>
      </details>
    </>
  );

  const footerContent = (
    <>
      <button
        ref={denyBtnRef}
        type="button"
        className="keeper-btn keeper-btn-deny"
        disabled={submitting}
        onPointerUp={recordPointer}
        onClick={(e) => void handleAction(e, "deny")}
      >
        Deny
      </button>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 8,
          flexWrap: "wrap",
          justifyContent: "flex-end",
        }}
      >
        <button
          type="button"
          className="keeper-btn"
          disabled={submitting}
          onPointerUp={recordPointer}
          onClick={(e) => void handleAction(e, "allow_session")}
        >
          Allow Session
        </button>
        <button
          type="button"
          className="keeper-btn keeper-btn-primary"
          disabled={submitting}
          onPointerUp={recordPointer}
          onClick={(e) => void handleAction(e, "allow_once")}
        >
          Allow Once
        </button>
        {!hideAlwaysAllow && (
          <button
            type="button"
            className="keeper-btn keeper-btn-accent"
            disabled={submitting || !card.can_always_allow}
            title={card.always_allow_blocked_reason ?? card.rule_preview}
            onPointerUp={recordPointer}
            onClick={(e) => void handleAction(e, "always_allow_rule")}
          >
            Always Allow Rule
          </button>
        )}
      </div>
    </>
  );

  if (standalone) {
    return (
      <div
        className="keeper-modal keeper-owner-modal keeper-owner-modal-standalone"
        role="dialog"
        aria-modal="true"
        aria-label="Agent Approval Request"
      >
        <div className="keeper-modal-head">
          <div className="keeper-modal-head-left">
            <div className="keeper-modal-icon-badge">
              <ShieldCheckIcon size={19} />
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div className="keeper-modal-kicker">
                <span>Approve Access</span>
                <span className="keeper-modal-caller">
                  · Requested by <span>{callerLabel}</span>
                </span>
              </div>
              <h2 className="keeper-modal-title">{card.entry_title}</h2>
            </div>
          </div>

          <div className="keeper-owner-header-right">
            {totalCount > 1 && onSelectIndex && (
              <div className="keeper-owner-pager" aria-label="Pending approvals">
                <button
                  type="button"
                  className="keeper-owner-pager-btn"
                  aria-label="Previous approval"
                  onClick={() => onSelectIndex((activeIndex - 1 + totalCount) % totalCount)}
                >
                  <ChevronLeftIcon size={13} />
                </button>
                <span className="keeper-owner-pager-count">
                  {activeIndex + 1} of {totalCount}
                </span>
                <button
                  type="button"
                  className="keeper-owner-pager-btn"
                  aria-label="Next approval"
                  onClick={() => onSelectIndex((activeIndex + 1) % totalCount)}
                >
                  <ChevronRightIcon size={13} />
                </button>
              </div>
            )}
            {onDismiss && (
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                aria-label="Close approval popup"
                onClick={onDismiss}
              >
                <CloseIcon size={15} />
              </button>
            )}
          </div>
        </div>

        <div
          className="keeper-modal-body keeper-owner-body"
          role="region"
          aria-label={`Approval request for ${card.entry_title}`}
        >
          {bodyContent}
        </div>

        <div className="keeper-modal-footer keeper-owner-footer">{footerContent}</div>
      </div>
    );
  }

  return (
    <div
      className={`keeper-tier-card ${tierClass}`}
      role="region"
      aria-label={`Approval request for ${card.entry_title}`}
    >
      <div className="keeper-modal-head-left">
        <div className="keeper-modal-icon-badge">
          <ShieldCheckIcon size={19} />
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="keeper-modal-kicker">
            <span>Approve Access</span>
            <span className="keeper-modal-caller">
              · Requested by <span>{callerLabel}</span>
            </span>
          </div>
          <div className="keeper-modal-title">{card.entry_title}</div>
        </div>
      </div>

      {bodyContent}

      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          flexWrap: "wrap",
          paddingTop: 6,
          borderTop: "1px solid var(--line)",
        }}
      >
        {footerContent}
      </div>
    </div>
  );
};

export const AccessView: React.FC<AccessViewProps> = ({
  agentPaused,
  grants,
  vaults = [],
  consumers = [],
  pendingReviews,
  nextPendingApprovals = [],
  savedRules = [],
  securityAlerts = [],
  recentActivity = [],
  searchQuery,
  onSearchChange,
  onResumeAgentAccess,
  onOpenReview,
  onDecideNextApproval,
  onSetSavedRuleEnabled,
  onRevokeSavedRule,
  onPairConsumer,
  onRevokeConsumer,
  onPickExeFile,
  onExtendGrant,
  onSetGrantStatus,
  onReapproveCredentials,
}) => {
  const [subTab, setSubTab] = useState<AccessSubTab>("pending");
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [detailGrant, setDetailGrant] = useState<GrantRow | null>(null);
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);
  const [ruleBusyId, setRuleBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const toggleExpand = (grantId: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(grantId)) next.delete(grantId);
      else next.add(grantId);
      return next;
    });
  };

  const handleMouseResume = async (e: React.MouseEvent<HTMLButtonElement>) => {
    const pointerType = (e.nativeEvent as PointerEvent).pointerType ?? "";
    if (!e.nativeEvent.isTrusted || pointerType === "") return;
    await onResumeAgentAccess();
  };

  const totalPendingCount = nextPendingApprovals.length + pendingReviews.length;
  const alertCount = securityAlerts.length;

  const combinedTimeline: ActivityRow[] = React.useMemo(() => {
    const seen = new Set<number>();
    const out: ActivityRow[] = [];
    for (const row of [...securityAlerts, ...recentActivity]) {
      if (!seen.has(row.id)) {
        seen.add(row.id);
        out.push(row);
      }
    }
    return out;
  }, [securityAlerts, recentActivity]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14, flex: 1, minHeight: 0 }}>
      {agentPaused && (
        <div className="keeper-review-notice">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <AlertIcon size={17} />
            <div>
              <strong>Agent access is paused</strong>
              <div className="keeper-muted" style={{ fontSize: 12 }}>
                Discovery and credential requests are blocked until you resume agent access.
              </div>
            </div>
          </div>
          <button
            type="button"
            tabIndex={-1}
            className="keeper-btn keeper-btn-primary keeper-btn-sm"
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") e.preventDefault();
            }}
            onClick={handleMouseResume}
          >
            Resume Agent Access
          </button>
        </div>
      )}

      <div className="keeper-section-header">
        <div className="keeper-section-heading">
          <div className="keeper-section-icon">
            <ShieldIcon size={18} />
          </div>
          <div>
            <div className="keeper-breadcrumb">Approvals, Rules &amp; Alerts</div>
            <h1 className="keeper-title">Agent Access</h1>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <div className="keeper-search-wrap">
            <SearchIcon size={14} className="keeper-search-icon" />
            <input
              type="search"
              className="keeper-search"
              placeholder="Search tokens…"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              aria-label="Search tokens"
            />
          </div>
          {pendingReviews.length > 0 && (
            <button
              type="button"
              className="keeper-btn keeper-btn-primary keeper-btn-sm"
              onClick={() => {
                if (pendingReviews[0]) void onOpenReview(pendingReviews[0].request_id);
              }}
            >
              Review Legacy ({pendingReviews.length})
            </button>
          )}
        </div>
      </div>

      <div className="keeper-subtabs" role="tablist" aria-label="Agent Access Sections">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "pending"}
          className={`keeper-subtab ${subTab === "pending" ? "active" : ""}`}
          onClick={() => setSubTab("pending")}
        >
          Pending Approvals
          {totalPendingCount > 0 && <span className="keeper-badge warning">{totalPendingCount}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "rules"}
          className={`keeper-subtab ${subTab === "rules" ? "active" : ""}`}
          onClick={() => setSubTab("rules")}
        >
          Saved Rules
          <span className="keeper-badge muted">{savedRules.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "consumers"}
          className={`keeper-subtab ${subTab === "consumers" ? "active" : ""}`}
          onClick={() => setSubTab("consumers")}
        >
          Paired Consumers
          <span className="keeper-badge muted">{consumers.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "alerts"}
          className={`keeper-subtab ${subTab === "alerts" ? "active" : ""}`}
          onClick={() => setSubTab("alerts")}
        >
          Activity &amp; Alerts
          {alertCount > 0 && <span className="keeper-badge failure">{alertCount}</span>}
        </button>
      </div>

      {actionError && (
        <div className="keeper-notice" style={{ borderColor: "var(--danger-border)" }}>
          <span>{actionError}</span>
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet keeper-btn-sm"
            onClick={() => setActionError(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {subTab === "pending" && (
        <div style={{ display: "flex", flexDirection: "column", gap: 14, flex: 1, minHeight: 0, overflowY: "auto" }}>
          {nextPendingApprovals.length > 0 && onDecideNextApproval && (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              {nextPendingApprovals.map((card, idx) => (
                <NextApprovalCard
                  key={card.request_id}
                  card={card}
                  autoFocusDeny={idx === 0}
                  onDecide={onDecideNextApproval}
                />
              ))}
            </div>
          )}

          {pendingReviews.length > 0 && (
            <div
              className="keeper-event-section"
              style={{ flexDirection: "row", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap" }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <span className="keeper-badge warning">{pendingReviews.length} pending</span>
                <span style={{ fontWeight: 600 }}>
                  {pendingReviews.map((r) => `${r.title} (${r.identity})`).join(" · ")}
                </span>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                {pendingReviews.map((item) => (
                  <button
                    key={item.request_id}
                    type="button"
                    className="keeper-btn keeper-btn-accent keeper-btn-sm"
                    onClick={() => void onOpenReview(item.request_id)}
                  >
                    Review {item.identity}…
                  </button>
                ))}
              </div>
            </div>
          )}

          {nextPendingApprovals.length === 0 && pendingReviews.length === 0 && (
            <div className="keeper-event-section" style={{ alignItems: "center", padding: "22px 16px" }}>
              <ShieldIcon size={22} />
              <strong>No pending approvals</strong>
              <span className="keeper-muted" style={{ fontSize: 12 }}>
                New agent requests appear here for your approval.
              </span>
            </div>
          )}

          <div className="keeper-card">
            <div className="keeper-card-toolbar">
              <strong style={{ fontSize: 13 }}>Scoped Access Tokens</strong>
              <span className="keeper-muted" style={{ fontSize: 12 }}>
                {grants.length} {grants.length === 1 ? "token" : "tokens"}
              </span>
            </div>
            {grants.length === 0 ? (
              <div className="keeper-empty">
                <ShieldIcon size={24} />
                <div>{searchQuery.trim() ? "No tokens match this search" : "No scoped access tokens"}</div>
              </div>
            ) : (
              <div className="keeper-table-scroll">
                <table className="keeper-table">
                  <thead>
                    <tr>
                      <th>Requested</th>
                      <th>Last Used</th>
                      <th>Identity</th>
                      <th>Model</th>
                      <th>Project</th>
                      <th>Chat</th>
                      <th>Life Span</th>
                      <th>Status</th>
                      <th>Extend</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {grants.map((grant) => {
                      const hasScopes = grant.scopes.length > 0;
                      const expanded = expandedIds.has(grant.id);
                      return (
                        <React.Fragment key={grant.id}>
                          <tr
                            onClick={() =>
                              grant.pending_review_id
                                ? void onOpenReview(grant.pending_review_id)
                                : setDetailGrant(grant)
                            }
                          >
                            <td className="keeper-muted">
                              <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                                {hasScopes && (
                                  <button
                                    type="button"
                                    className="keeper-btn keeper-btn-quiet"
                                    style={{ padding: 2, minHeight: 20 }}
                                    aria-label={expanded ? "Collapse scopes" : "Expand scopes"}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      toggleExpand(grant.id);
                                    }}
                                  >
                                    {expanded ? (
                                      <ChevronDownIcon size={13} />
                                    ) : (
                                      <ChevronRightIcon size={13} />
                                    )}
                                  </button>
                                )}
                                {formatTableTime(grant.requested_at)}
                              </span>
                            </td>
                            <td className="keeper-muted">{formatTableTime(grant.last_used_at)}</td>
                            <td style={{ fontWeight: 650 }}>{grant.identity} (reported)</td>
                            <td className="keeper-muted">
                              {grant.model ? `${grant.model} (reported)` : "—"}
                            </td>
                            <td className="keeper-muted">{grant.project} (reported)</td>
                            <td className="keeper-muted">
                              {grant.chat ? `${grant.chat} (reported)` : "—"}
                            </td>
                            <td
                              style={{
                                color: grant.expiring_soon ? "var(--caution-ink)" : "var(--ink-muted)",
                                fontWeight: grant.expiring_soon ? 700 : 500,
                              }}
                            >
                              {grant.lifespan_label}
                            </td>
                            <td>
                              {(() => {
                                const statusText = resolveGrantDisplayStatus(grant);
                                return (
                                  <span className={`keeper-badge ${statusBadgeTone(statusText)}`}>
                                    {statusText}
                                  </span>
                                );
                              })()}
                            </td>
                            <td onClick={(e) => e.stopPropagation()}>
                              {grant.can_extend && (
                                <button
                                  type="button"
                                  className="keeper-extend-btn"
                                  onClick={() => void onExtendGrant(grant.id)}
                                >
                                  Extend
                                </button>
                              )}
                            </td>
                            <td onClick={(e) => e.stopPropagation()}>
                              <div style={{ display: "flex", gap: 6 }}>
                                {grant.pending_review_id ? (
                                  <button
                                    type="button"
                                    className="keeper-btn keeper-btn-primary keeper-btn-sm"
                                    onClick={() => void onOpenReview(grant.pending_review_id!)}
                                  >
                                    Review…
                                  </button>
                                ) : (
                                  <>
                                    {grant.credential_changed && (
                                      <button
                                        type="button"
                                        className="keeper-btn keeper-btn-accent keeper-btn-sm"
                                        onClick={() => void onReapproveCredentials(grant.id)}
                                      >
                                        Re-approve
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      className="keeper-btn keeper-btn-sm"
                                      onClick={() =>
                                        void onSetGrantStatus(
                                          grant.id,
                                          grant.status === "active" ? "disabled" : "active",
                                        )
                                      }
                                    >
                                      {grant.status === "active" ? "Disable" : "Re-enable"}
                                    </button>
                                    <button
                                      type="button"
                                      className="keeper-btn keeper-btn-danger keeper-btn-sm"
                                      aria-label={`Remove token ${grant.identity}`}
                                      onClick={() => setConfirmRemoveId(grant.id)}
                                    >
                                      <TrashIcon size={13} />
                                    </button>
                                  </>
                                )}
                              </div>
                            </td>
                          </tr>
                          {expanded &&
                            grant.scopes.map((scope) => (
                              <tr
                                key={scope.id}
                                className="keeper-scope-row"
                                onClick={() => setDetailGrant(grant)}
                              >
                                <td colSpan={4} style={{ paddingLeft: 36 }}>
                                  {scope.resource_path.map((segment, idx) => (
                                    <React.Fragment key={`${scope.id}-${idx}`}>
                                      {idx > 0 && <span className="keeper-scope-sep">&gt;</span>}
                                      <span
                                        style={{
                                          fontWeight:
                                            idx === scope.resource_path.length - 1 ? 650 : 500,
                                        }}
                                      >
                                        {segment}
                                      </span>
                                    </React.Fragment>
                                  ))}
                                  {scope.vault_locked && (
                                    <span className="keeper-muted" style={{ marginLeft: 6 }}>
                                      (Locked)
                                    </span>
                                  )}
                                </td>
                                <td colSpan={6} className="keeper-muted">
                                  {scope.permissions.join(", ")}
                                  {scope.origins.length > 0 ? ` · ${scope.origins.join("; ")}` : ""}
                                </td>
                              </tr>
                            ))}
                        </React.Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {subTab === "rules" && (
        <div className="keeper-card">
          {savedRules.length === 0 ? (
            <div className="keeper-empty">
              <ShieldIcon size={28} />
              <div>No saved rules yet</div>
              <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                Choosing &ldquo;Always Allow Rule&rdquo; on an approval request saves a scoped rule here.
              </div>
            </div>
          ) : (
            <div className="keeper-table-scroll">
              <table className="keeper-table">
                <thead>
                  <tr>
                    <th>Tier</th>
                    <th>Rule Summary</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {savedRules.map((rule) => (
                    <tr key={rule.id} style={{ cursor: "default" }}>
                      <td>{renderTierBadge(rule.tier_group, rule.tier_label)}</td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{rule.summary}</div>
                        <div className="keeper-muted" style={{ fontSize: 12 }}>
                          {rule.origins.length > 0 ? rule.origins.join(", ") : "Local execution"}
                          {rule.executable_name ? ` · ${rule.executable_name}` : ""}
                          {rule.consumer_id ? ` · consumer: ${rule.consumer_id}` : ""}
                        </div>
                      </td>
                      <td>
                        <span className={`keeper-badge ${rule.enabled ? "success" : "muted"}`}>
                          {rule.enabled ? "Active" : "Paused"}
                        </span>
                      </td>
                      <td className="keeper-muted">{formatTableTime(rule.created_at)}</td>
                      <td>
                        <div style={{ display: "flex", gap: 6 }}>
                          {onSetSavedRuleEnabled && (
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-sm"
                              disabled={ruleBusyId === rule.id}
                              onClick={async () => {
                                setRuleBusyId(rule.id);
                                setActionError(null);
                                try {
                                  await onSetSavedRuleEnabled(rule.id, !rule.enabled);
                                } catch (err) {
                                  setActionError(err instanceof Error ? err.message : String(err));
                                } finally {
                                  setRuleBusyId(null);
                                }
                              }}
                            >
                              {rule.enabled ? "Pause" : "Resume"}
                            </button>
                          )}
                          {onRevokeSavedRule && (
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-danger keeper-btn-sm"
                              disabled={ruleBusyId === rule.id}
                              onClick={async () => {
                                setRuleBusyId(rule.id);
                                setActionError(null);
                                try {
                                  await onRevokeSavedRule(rule.id);
                                } catch (err) {
                                  setActionError(err instanceof Error ? err.message : String(err));
                                } finally {
                                  setRuleBusyId(null);
                                }
                              }}
                            >
                              Revoke
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {subTab === "consumers" && (
        <div style={{ overflowY: "auto", flex: 1, minHeight: 0 }}>
          {onPairConsumer && onRevokeConsumer ? (
            <PairedConsumersPanel
              consumers={consumers}
              vaults={vaults}
              onPairConsumer={onPairConsumer}
              onRevokeConsumer={onRevokeConsumer}
              onPickExeFile={onPickExeFile}
            />
          ) : (
            <div className="keeper-card">
              <div className="keeper-empty">
                <ShieldIcon size={28} />
                <div>Paired consumer management is available in desktop mode.</div>
              </div>
            </div>
          )}
        </div>
      )}

      {subTab === "alerts" && (
        <div className="keeper-card">
          {combinedTimeline.length === 0 ? (
            <div className="keeper-empty">
              <ShieldIcon size={28} />
              <div>No activity or security alerts recorded yet</div>
            </div>
          ) : (
            <div className="keeper-table-scroll">
              <table className="keeper-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event</th>
                    <th>Identity</th>
                    <th>Key</th>
                    <th>Destination</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {combinedTimeline.map((row) => (
                    <tr key={row.id} style={{ cursor: "default" }}>
                      <td className="keeper-muted">
                        {formatTableTime(row.completed_at ?? row.decided_at ?? row.requested_at)}
                      </td>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          {renderSecurityAlertBadge(row)}
                          {renderAutonomousBadge(row)}
                          <span style={{ fontWeight: 600 }}>{row.action}</span>
                        </div>
                        {row.detail && (
                          <div className="keeper-muted" style={{ fontSize: 12, marginTop: 2 }}>
                            {row.detail}
                          </div>
                        )}
                      </td>
                      <td className="keeper-muted">{row.identity ?? "—"}</td>
                      <td className="keeper-muted">{row.entry_title ?? "—"}</td>
                      <td className="keeper-muted">{row.destination ?? "—"}</td>
                      <td>
                        <span className={`keeper-badge ${row.outcome_tone}`}>{row.outcome}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {detailGrant && (
        <div className="keeper-modal-backdrop" onClick={() => setDetailGrant(null)}>
          <div className="keeper-modal" style={{ width: 640 }} onClick={(e) => e.stopPropagation()}>
            <div className="keeper-modal-header">
              <strong>Access Token Details</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                onClick={() => setDetailGrant(null)}
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <div className="keeper-event-section">
                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Identity</span>
                  <span>{detailGrant.identity} (reported)</span>
                  <span className="keeper-facts-label">Project</span>
                  <span>{detailGrant.project} (reported)</span>
                  <span className="keeper-facts-label">Status</span>
                  <span>{resolveGrantDisplayStatus(detailGrant)}</span>
                  <span className="keeper-facts-label">Life Span</span>
                  <span>{detailGrant.lifespan_label}</span>
                </div>
              </div>
              {detailGrant.scopes.map((scope) => (
                <div key={scope.id} className="keeper-event-section">
                  <strong>{scope.resource_path.join(" / ")}</strong>
                  <div className="keeper-muted" style={{ fontSize: 12 }}>
                    {scope.permissions.join(", ")}
                  </div>
                </div>
              ))}
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setDetailGrant(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmRemoveId && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmRemoveId(null)}>
          <div
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label="Remove Access Token"
            style={{ width: 420 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="keeper-modal-header">
              <strong>Remove Access Token?</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                onClick={() => setConfirmRemoveId(null)}
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <div>Revoking this token immediately ends its scoped agent access.</div>
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setConfirmRemoveId(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const targetId = confirmRemoveId;
                  setConfirmRemoveId(null);
                  void onSetGrantStatus(targetId, "removed");
                }}
              >
                Remove Token
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
