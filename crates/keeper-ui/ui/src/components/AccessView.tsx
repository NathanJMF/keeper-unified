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
import { renderAutonomousBadge, renderSecurityAlertBadge } from "./ActivityView";
import {
  AlertIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CloseIcon,
  SearchIcon,
  ShieldIcon,
  TrashIcon,
} from "./Icons";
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
        <ShieldIcon size={13} />
        Tier 1 · Secret Hidden from Process
      </span>
    );
  }
  if (tierGroup === "tier2") {
    return (
      <span className="keeper-badge warning">
        <AlertIcon size={13} />
        Tier 2 · Process Receives Raw Secret (Output Redacted)
      </span>
    );
  }
  if (tierGroup === "tier3") {
    return <span className="keeper-badge accent">Tier 3 · {tierLabel}</span>;
  }
  return <span className="keeper-badge failure">Tier 4 · {tierLabel}</span>;
}

export interface NextApprovalCardProps {
  card: NextPendingApprovalDto;
  autoFocusDeny: boolean;
  onDecide: (input: NextApprovalDecisionInput) => Promise<void>;
}

export const NextApprovalCard: React.FC<NextApprovalCardProps> = ({ card, autoFocusDeny, onDecide }) => {
  const denyBtnRef = useRef<HTMLButtonElement | null>(null);
  const openedAtRef = useRef<number>(Date.now());
  const pointerProofRef = useRef<{ isTrusted: boolean; pointerType: string; ts: number } | null>(null);
  const [keyboardReady, setKeyboardReady] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [cardError, setCardError] = useState<string | null>(null);
  const [nowSecs, setNowSecs] = useState(() => Math.floor(Date.now() / 1000));

  useEffect(() => {
    openedAtRef.current = Date.now();
    setKeyboardReady(false);
    setCardError(null);
    if (autoFocusDeny) {
      denyBtnRef.current?.focus();
    }
    const settleTimer = window.setTimeout(() => setKeyboardReady(true), KEYBOARD_SETTLE_DELAY_MS);
    const tickTimer = window.setInterval(() => setNowSecs(Math.floor(Date.now() / 1000)), 1000);
    return () => {
      window.clearTimeout(settleTimer);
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
      directType || (recent && Date.now() - recent.ts < 800 && recent.isTrusted ? recent.pointerType : "");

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
  const tierClass =
    card.tier_group === "tier1" || card.tier_group === "tier2" || card.tier_group === "tier3" || card.tier_group === "tier4"
      ? card.tier_group
      : "tier1";

  return (
    <div className={`keeper-tier-card ${tierClass}`} role="region" aria-label={`Approval request for ${card.entry_title}`}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
        {renderTierBadge(card.tier_group, card.tier_label)}
        <span className="keeper-muted" style={{ fontSize: 12 }}>
          Expires in {remainingSecs}s
        </span>
      </div>

      <div>
        <div style={{ fontSize: 16, fontWeight: 800 }}>{card.entry_title}</div>
        <div style={{ fontSize: 13, marginTop: 2 }}>{card.summary}</div>
      </div>

      <div className="keeper-facts-grid">
        <span className="keeper-facts-label">Secret</span>
        <span>{card.entry_title}</span>
        {card.origins.length > 0 && (
          <>
            <span className="keeper-facts-label">Target Origin</span>
            <span style={{ wordBreak: "break-word" }}>{card.origins.join(", ")}</span>
          </>
        )}
        {card.executable_name && (
          <>
            <span className="keeper-facts-label">Tool / Executable</span>
            <code>{card.executable_name}</code>
          </>
        )}
        {card.consumer_id && (
          <>
            <span className="keeper-facts-label">Consumer</span>
            <code>{card.consumer_id}</code>
          </>
        )}
      </div>

      <div className="keeper-rule-preview">
        <strong style={{ fontSize: 11.5, textTransform: "uppercase", letterSpacing: "0.03em" }}>
          Rule preview if saved:
        </strong>{" "}
        <span>{card.rule_preview}</span>
      </div>

      {!card.can_always_allow && card.always_allow_blocked_reason && (
        <div className="keeper-muted" style={{ fontSize: 12 }}>
          {card.always_allow_blocked_reason}
        </div>
      )}

      {cardError && (
        <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
          {cardError}
        </div>
      )}

      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <span className="keeper-muted" style={{ fontSize: 11.5 }}>
          {keyboardReady
            ? "Default focus: Deny · Keyboard Enter/Space ready"
            : "Default focus: Deny · Keyboard unlocks after 750ms…"}
        </span>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            ref={denyBtnRef}
            type="button"
            className="keeper-btn keeper-btn-danger"
            disabled={submitting}
            onPointerUp={recordPointer}
            onClick={(e) => void handleAction(e, "deny")}
          >
            Deny
          </button>
          <button
            type="button"
            className="keeper-btn"
            disabled={submitting}
            onPointerUp={recordPointer}
            onClick={(e) => void handleAction(e, "allow_once")}
          >
            Allow Once
          </button>
          <button
            type="button"
            className="keeper-btn keeper-btn-accent"
            disabled={submitting}
            onPointerUp={recordPointer}
            onClick={(e) => void handleAction(e, "allow_session")}
          >
            Allow Session
          </button>
          <button
            type="button"
            className="keeper-btn keeper-btn-primary"
            disabled={submitting || !card.can_always_allow}
            title={card.always_allow_blocked_reason ?? card.rule_preview}
            onPointerUp={recordPointer}
            onClick={(e) => void handleAction(e, "always_allow_rule")}
          >
            Always Allow Rule
          </button>
        </div>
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
    <div style={{ display: "flex", flexDirection: "column", gap: 16, flex: 1, minHeight: 0 }}>
      {agentPaused && (
        <div className="keeper-review-notice">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <AlertIcon size={18} />
            <div>
              <strong>Agent access is paused</strong>
              <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                Discovery and credential requests are blocked until you resume agent access.
              </div>
            </div>
          </div>
          <button
            type="button"
            tabIndex={-1}
            className="keeper-btn keeper-btn-primary"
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
            <ShieldIcon size={20} />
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
              className="keeper-btn keeper-btn-primary"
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
        <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
          <span>{actionError}</span>
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            style={{ minHeight: 22, padding: "2px 8px" }}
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
                    className="keeper-btn keeper-btn-accent"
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
              <ShieldIcon size={24} />
              <strong>No pending approvals</strong>
              <span className="keeper-muted" style={{ fontSize: 12.5 }}>
                New agent requests appear here as Trust-Tier Decision Cards.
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
                <ShieldIcon size={26} />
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
                          <tr onClick={() => (grant.pending_review_id ? void onOpenReview(grant.pending_review_id) : setDetailGrant(grant))}>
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
                                    {expanded ? <ChevronDownIcon size={13} /> : <ChevronRightIcon size={13} />}
                                  </button>
                                )}
                                {formatTableTime(grant.requested_at)}
                              </span>
                            </td>
                            <td className="keeper-muted">{formatTableTime(grant.last_used_at)}</td>
                            <td style={{ fontWeight: 650 }}>{grant.identity} (reported)</td>
                            <td className="keeper-muted">{grant.model ? `${grant.model} (reported)` : "—"}</td>
                            <td className="keeper-muted">{grant.project} (reported)</td>
                            <td className="keeper-muted">{grant.chat ? `${grant.chat} (reported)` : "—"}</td>
                            <td
                              style={{
                                color: grant.expiring_soon ? "var(--keeper-warning)" : "var(--keeper-muted)",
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
                                    className="keeper-btn keeper-btn-primary"
                                    style={{ minHeight: 26, padding: "2px 9px", fontSize: 12 }}
                                    onClick={() => void onOpenReview(grant.pending_review_id!)}
                                  >
                                    Review…
                                  </button>
                                ) : (
                                  <>
                                    {grant.credential_changed && (
                                      <button
                                        type="button"
                                        className="keeper-btn keeper-btn-accent"
                                        style={{ minHeight: 26, padding: "2px 8px", fontSize: 12 }}
                                        onClick={() => void onReapproveCredentials(grant.id)}
                                      >
                                        Re-approve
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      className="keeper-btn"
                                      style={{ minHeight: 26, padding: "2px 8px", fontSize: 12 }}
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
                                      className="keeper-btn keeper-btn-danger"
                                      style={{ minHeight: 26, padding: "2px 8px", fontSize: 12 }}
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
                              <tr key={scope.id} className="keeper-scope-row" onClick={() => setDetailGrant(grant)}>
                                <td colSpan={4} style={{ paddingLeft: 36 }}>
                                  {scope.resource_path.map((segment, idx) => (
                                    <React.Fragment key={`${scope.id}-${idx}`}>
                                      {idx > 0 && <span className="keeper-scope-sep">&gt;</span>}
                                      <span style={{ fontWeight: idx === scope.resource_path.length - 1 ? 650 : 500 }}>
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
              <ShieldIcon size={30} />
              <div>No saved rules yet</div>
              <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                Choosing &ldquo;Always Allow Rule&rdquo; on a Decision Card adds a scoped plain-English rule here.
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
                              className="keeper-btn"
                              style={{ minHeight: 26, padding: "2px 9px", fontSize: 12 }}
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
                              className="keeper-btn keeper-btn-danger"
                              style={{ minHeight: 26, padding: "2px 9px", fontSize: 12 }}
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
        <div style={{ display: "flex", flexDirection: "column", gap: 14, flex: 1, minHeight: 0, overflowY: "auto" }}>
          <PairedConsumersPanel
            consumers={consumers}
            vaults={vaults}
            onPairConsumer={
              onPairConsumer ??
              (() => Promise.reject(new Error("Consumer pairing handler is unavailable.")))
            }
            onRevokeConsumer={
              onRevokeConsumer ??
              (() => Promise.reject(new Error("Consumer revocation handler is unavailable.")))
            }
            onPickExeFile={onPickExeFile}
          />
        </div>
      )}

      {subTab === "alerts" && (
        <div className="keeper-card">
          {combinedTimeline.length === 0 ? (
            <div className="keeper-empty">
              <ShieldIcon size={30} />
              <div>No recent activity or security alerts</div>
            </div>
          ) : (
            <div className="keeper-table-scroll">
              <table className="keeper-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Event / Alert</th>
                    <th>Secret</th>
                    <th>Destination / Tool</th>
                    <th>Detail</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {combinedTimeline.map((row) => (
                    <tr key={row.id} style={{ cursor: "default" }}>
                      <td className="keeper-muted">
                        {formatTableTime(row.completed_at ?? row.decided_at ?? row.requested_at)}
                      </td>
                      <td style={{ fontWeight: 600 }}>
                        <span style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          {renderSecurityAlertBadge(row)}
                          {renderAutonomousBadge(row)}
                          <span>{row.action}</span>
                        </span>
                      </td>
                      <td className="keeper-muted">{row.entry_title ?? "—"}</td>
                      <td className="keeper-muted" style={{ wordBreak: "break-word" }}>
                        {row.destination ?? "—"}
                      </td>
                      <td className="keeper-muted" style={{ maxWidth: 320 }}>
                        {row.detail ?? row.note ?? "—"}
                      </td>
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
          <div className="keeper-modal" onClick={(e) => e.stopPropagation()}>
            <div className="keeper-modal-header">
              <strong>Access Token · {resolveGrantDisplayStatus(detailGrant)}</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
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
                  <span className="keeper-facts-label">Model</span>
                  <span>{detailGrant.model ? `${detailGrant.model} (reported)` : "—"}</span>
                  <span className="keeper-facts-label">Chat</span>
                  <span>{detailGrant.chat ? `${detailGrant.chat} (reported)` : "—"}</span>
                  <span className="keeper-facts-label">Requested</span>
                  <span>{formatTableTime(detailGrant.requested_at)}</span>
                  <span className="keeper-facts-label">Last Used</span>
                  <span>{detailGrant.last_used_at ? formatTableTime(detailGrant.last_used_at) : "Never"}</span>
                  <span className="keeper-facts-label">Life Span</span>
                  <span>{detailGrant.lifespan_label}</span>
                </div>
              </div>
              <div className="keeper-event-section">
                <strong>Approved Entries</strong>
                {detailGrant.scopes.length === 0 ? (
                  <span className="keeper-muted">No approved entries or groups.</span>
                ) : (
                  detailGrant.scopes.map((s) => (
                    <div key={s.id} style={{ padding: "6px 0", borderTop: "1px solid var(--keeper-line)" }}>
                      <div style={{ fontWeight: 650 }}>{s.resource_path.join(" › ")}</div>
                      <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                        {s.permissions.join(", ")}
                        {s.origins.length > 0 ? ` · Approved Destinations: ${s.origins.join("; ")}` : ""}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
            <div className="keeper-modal-footer">
              {detailGrant.can_extend && (
                <button
                  type="button"
                  className="keeper-btn"
                  onClick={async () => {
                    const updated = await onExtendGrant(detailGrant.id);
                    setDetailGrant(updated);
                  }}
                >
                  Extend
                </button>
              )}
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const id = detailGrant.id;
                  setDetailGrant(null);
                  setConfirmRemoveId(id);
                }}
              >
                Remove Token…
              </button>
              <button type="button" className="keeper-btn" onClick={() => setDetailGrant(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmRemoveId && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmRemoveId(null)}>
          <div className="keeper-modal" style={{ width: 420 }} onClick={(e) => e.stopPropagation()}>
            <div className="keeper-modal-header">
              <strong>Remove this token?</strong>
            </div>
            <div className="keeper-modal-body">
              <div>The agent runner will need a fresh access request and approval.</div>
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setConfirmRemoveId(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={async () => {
                  const id = confirmRemoveId;
                  setConfirmRemoveId(null);
                  await onSetGrantStatus(id, "removed");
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
