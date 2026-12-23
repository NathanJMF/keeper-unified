import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { isTauriRuntime, workspaceApi } from "./api/bridge";
import { AccessView, NextApprovalCard } from "./components/AccessView";
import { ActivityView } from "./components/ActivityView";
import {
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ClockIcon,
  CloseIcon,
  FolderIcon,
  KeyMarkIcon,
  LockIcon,
  SettingsIcon,
  ShieldIcon,
  SunMoonIcon,
  UnlockIcon,
  VaultIcon,
} from "./components/Icons";
import { OwnerPromptModal } from "./components/OwnerPromptModal";
import { ReviewModal } from "./components/ReviewModal";
import { SettingsModal } from "./components/SettingsModal";
import { VaultsView } from "./components/VaultsView";
import type {
  AccessSettingsDto,
  ActivityFilter,
  ActivityRow,
  AgentStatusDto,
  EntryRow,
  GrantRow,
  GrantStatus,
  GroupNode,
  NextPendingApprovalDto,
  OwnerPromptsListDto,
  OwnerPromptsSnapshotDto,
  PairedConsumer,
  PendingReviewItem,
  ReviewDecisionInput,
  SavedRuleDto,
  SettingsUpdateDto,
  SubmitOwnerPromptPayload,
  VaultSummary,
} from "./types";

type ActiveTab = "browse" | "access" | "activity";

function findGroup(groups: GroupNode[], groupId: string | null): GroupNode | null {
  if (!groupId) return null;
  for (const g of groups) {
    if (g.id === groupId) return g;
    const nested = findGroup(g.children, groupId);
    if (nested) return nested;
  }
  return null;
}

function collectGroupIds(nodes: GroupNode[], target: Set<string>): void {
  for (const node of nodes) {
    target.add(node.id);
    if (node.children.length > 0) {
      collectGroupIds(node.children, target);
    }
  }
}

export const App: React.FC = () => {
  const mode =
    typeof window !== "undefined"
      ? new URLSearchParams(window.location.search).get("mode")
      : null;
  const isStandaloneReview = mode === "review";
  const isStandaloneOwnerPrompt = mode === "owner-prompt";

  const [theme, setTheme] = useState<"dark" | "light">(() => {
    if (typeof window !== "undefined") {
      const param = new URLSearchParams(window.location.search).get("theme");
      if (param === "light" || param === "dark") {
        return param;
      }
    }
    return "dark";
  });
  const [activeTab, setActiveTab] = useState<ActiveTab>("browse");
  const [status, setStatus] = useState<AgentStatusDto | null>(null);
  const [vaults, setVaults] = useState<VaultSummary[]>([]);
  const [selectedVaultId, setSelectedVaultId] = useState<string | null>(null);
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);
  const [groupsByVault, setGroupsByVault] = useState<Record<string, GroupNode[]>>({});
  const [expandedSidebarVaults, setExpandedSidebarVaults] = useState<Set<string>>(() => new Set());
  const [expandedSidebarGroups, setExpandedSidebarGroups] = useState<Set<string>>(() => new Set());

  const [entries, setEntries] = useState<EntryRow[]>([]);
  const [entrySearch, setEntrySearch] = useState("");
  const [grants, setGrants] = useState<GrantRow[]>([]);
  const [grantSearch, setGrantSearch] = useState("");
  const [activity, setActivity] = useState<ActivityRow[]>([]);
  const [activityFilter, setActivityFilter] = useState<ActivityFilter>({});
  const [pendingReviews, setPendingReviews] = useState<PendingReviewItem[]>([]);
  const [nextPendingApprovals, setNextPendingApprovals] = useState<NextPendingApprovalDto[]>([]);
  const [ownerPromptSnapshot, setOwnerPromptSnapshot] = useState<OwnerPromptsSnapshotDto | null>(null);
  const [ownerPromptOpen, setOwnerPromptOpen] = useState(false);
  const [selectedStandaloneJitId, setSelectedStandaloneJitId] = useState<string | null>(null);
  const [savedRules, setSavedRules] = useState<SavedRuleDto[]>([]);
  const [consumers, setConsumers] = useState<PairedConsumer[]>([]);
  const [securityAlerts, setSecurityAlerts] = useState<ActivityRow[]>([]);
  const [activeReview, setActiveReview] = useState<PendingReviewItem | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settings, setSettings] = useState<AccessSettingsDto | null>(null);
  const [addVaultOpen, setAddVaultOpen] = useState(false);
  const [addVaultName, setAddVaultName] = useState("");
  const [addVaultDbPath, setAddVaultDbPath] = useState("");
  const [addVaultKeyPath, setAddVaultKeyPath] = useState("");
  const [addVaultPassword, setAddVaultPassword] = useState("");
  const [addVaultRemember, setAddVaultRemember] = useState(true);
  const [addVaultError, setAddVaultError] = useState<string | null>(null);
  const [addVaultCreatedId, setAddVaultCreatedId] = useState<string | null>(null);
  const [addVaultNeedsUnlockRetry, setAddVaultNeedsUnlockRetry] = useState(false);
  const [addVaultBusy, setAddVaultBusy] = useState(false);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [refreshSeq, setRefreshSeq] = useState(0);

  const entrySearchRef = useRef<HTMLInputElement>(null);
  const selectedVaultIdRef = useRef<string | null>(null);
  const prevVaultLockedRef = useRef<Record<string, boolean>>({});
  const seenOwnerPromptIdsRef = useRef<Set<string>>(new Set());
  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const refreshQueuedRef = useRef(false);
  const addVaultSessionRef = useRef(0);
  const hadStandalonePendingRef = useRef(false);
  const standaloneEpochRef = useRef(0);
  const standaloneOwnerPromptsRef = useRef<OwnerPromptsListDto>({
    prompts: [],
    vaults: [],
    paused: false,
  });
  const standaloneNextApprovalsRef = useRef<NextPendingApprovalDto[]>([]);

  useEffect(() => {
    selectedVaultIdRef.current = selectedVaultId;
  }, [selectedVaultId]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const refreshAll = useCallback(async () => {
    if (refreshInFlightRef.current) {
      refreshQueuedRef.current = true;
      await refreshInFlightRef.current;
      return;
    }

    const run = (async () => {
      try {
        do {
          refreshQueuedRef.current = false;
          const [
            nextStatus,
            nextVaults,
            nextPending,
            nextJitApprovals,
            nextOwnerPrompts,
            nextRules,
            nextConsumers,
            nextAlerts,
            nextSettings,
          ] = await Promise.all([
            workspaceApi.getStatus(),
            workspaceApi.listVaults(),
            workspaceApi.listPendingReviews(),
            workspaceApi.listPendingNextApprovals(),
            workspaceApi.listPendingOwnerPrompts().catch(
              (): OwnerPromptsSnapshotDto => ({
                prompts: [],
                vaults: [],
                paused: false,
              }),
            ),
            workspaceApi.listSavedRules(),
            workspaceApi.listConsumers().catch((err) => {
              const msg = err instanceof Error ? err.message : String(err);
              if (/locked/i.test(msg)) {
                return [] as PairedConsumer[];
              }
              throw err;
            }),
            workspaceApi.listSecurityAlerts(50),
            workspaceApi.getSettings(),
          ]);
          const groupMap: Record<string, GroupNode[]> = {};
          await Promise.all(
            nextVaults.map(async (v) => {
              groupMap[v.id] = v.locked ? [] : await workspaceApi.listGroups(v.id);
            }),
          );

          const prevLocked = prevVaultLockedRef.current;
          const unlockedVaultIds = new Set<string>();
          const validUnlockedGroupIds = new Set<string>();
          const vaultsToExpand: string[] = [];
          const wrapperGroupsToExpand: string[] = [];

          for (const v of nextVaults) {
            if (!v.locked) {
              unlockedVaultIds.add(v.id);
              const groups = groupMap[v.id] ?? [];
              collectGroupIds(groups, validUnlockedGroupIds);
              if (prevLocked[v.id] !== false && groups.length > 0) {
                vaultsToExpand.push(v.id);
                if (
                  groups.length === 1 &&
                  groups[0].children.length > 0 &&
                  groups[0].entry_count === 0 &&
                  (groups[0].name.toLowerCase() === "root" ||
                    groups[0].name.toLowerCase() === v.name.toLowerCase())
                ) {
                  wrapperGroupsToExpand.push(groups[0].id);
                }
              }
            }
          }

          const nextLockedState: Record<string, boolean> = {};
          for (const v of nextVaults) {
            nextLockedState[v.id] = v.locked;
          }
          prevVaultLockedRef.current = nextLockedState;

          setExpandedSidebarVaults((prev) => {
            const next = new Set<string>();
            for (const id of prev) {
              if (unlockedVaultIds.has(id)) {
                next.add(id);
              }
            }
            for (const id of vaultsToExpand) {
              next.add(id);
            }
            return next;
          });

          setExpandedSidebarGroups((prev) => {
            const next = new Set<string>();
            for (const id of prev) {
              if (validUnlockedGroupIds.has(id)) {
                next.add(id);
              }
            }
            for (const id of wrapperGroupsToExpand) {
              next.add(id);
            }
            return next;
          });

          const currVaultId = selectedVaultIdRef.current;
          const resolvedVaultId =
            currVaultId && nextVaults.some((v) => v.id === currVaultId)
              ? currVaultId
              : (nextVaults.find((v) => !v.locked) ?? nextVaults[0] ?? null)?.id ?? null;

          const hasNewOwnerPrompt = nextOwnerPrompts.prompts.some(
            (p) => !seenOwnerPromptIdsRef.current.has(p.id),
          );
          seenOwnerPromptIdsRef.current = new Set(
            nextOwnerPrompts.prompts.map((p) => p.id),
          );

          const hasDemoPromptParam =
            typeof window !== "undefined" &&
            Boolean(new URLSearchParams(window.location.search).get("demoPrompt"));
          const shouldAutoOpenOwnerPrompt =
            !isTauriRuntime() && (nextSettings.request_popups || hasDemoPromptParam);

          setStatus(nextStatus);
          setVaults(nextVaults);
          setPendingReviews(nextPending);
          setNextPendingApprovals(nextJitApprovals);
          setOwnerPromptSnapshot(nextOwnerPrompts);
          if (nextOwnerPrompts.prompts.length === 0) {
            setOwnerPromptOpen(false);
          } else if (hasNewOwnerPrompt && shouldAutoOpenOwnerPrompt) {
            setOwnerPromptOpen(true);
          }
          setSavedRules(nextRules);
          setConsumers(nextStatus.desktop_locked ? [] : nextConsumers);
          setSecurityAlerts(nextAlerts);
          setSettings(nextSettings);
          setGroupsByVault(groupMap);
          setSelectedVaultId(resolvedVaultId);
          setSelectedGroupId((currGroupId) => {
            if (!currGroupId || !resolvedVaultId) return null;
            const targetVault = nextVaults.find((v) => v.id === resolvedVaultId);
            if (!targetVault || targetVault.locked) return null;
            return findGroup(groupMap[resolvedVaultId] ?? [], currGroupId) ? currGroupId : null;
          });
          setRefreshSeq((n) => n + 1);
        } while (refreshQueuedRef.current);
      } finally {
        refreshInFlightRef.current = null;
      }
    })();

    refreshInFlightRef.current = run;
    await run;
  }, []);

  const applyStandaloneOwnerPromptState = useCallback(
    (nextPrompts: OwnerPromptsListDto, nextApprovals: NextPendingApprovalDto[]) => {
      standaloneOwnerPromptsRef.current = nextPrompts;
      standaloneNextApprovalsRef.current = nextApprovals;
      setOwnerPromptSnapshot(nextPrompts);
      setNextPendingApprovals(nextApprovals);

      const hasPending = nextPrompts.prompts.length > 0 || nextApprovals.length > 0;
      if (hasPending) {
        hadStandalonePendingRef.current = true;
      } else if (hadStandalonePendingRef.current) {
        hadStandalonePendingRef.current = false;
        void workspaceApi.closeOwnerPromptWindow();
      }
    },
    [],
  );

  const refreshStandaloneOwnerPrompt = useCallback(async () => {
    const epoch = ++standaloneEpochRef.current;
    const [nextOwnerPrompts, nextJitApprovals] = await Promise.all([
      workspaceApi.listPendingOwnerPrompts().catch(
        (): OwnerPromptsListDto => ({
          prompts: [],
          vaults: [],
          paused: false,
        }),
      ),
      workspaceApi.listPendingNextApprovals().catch((): NextPendingApprovalDto[] => []),
    ]);
    if (standaloneEpochRef.current !== epoch) {
      return;
    }
    applyStandaloneOwnerPromptState(nextOwnerPrompts, nextJitApprovals);
  }, [applyStandaloneOwnerPromptState]);

  const dismissStandaloneOwnerPrompt = useCallback(async () => {
    hadStandalonePendingRef.current = false;
    await workspaceApi.closeOwnerPromptWindow();
  }, []);

  const activeStandaloneJitIndex = useMemo(() => {
    if (nextPendingApprovals.length === 0) return -1;
    const idx = selectedStandaloneJitId
      ? nextPendingApprovals.findIndex((a) => a.request_id === selectedStandaloneJitId)
      : -1;
    return idx >= 0 ? idx : 0;
  }, [nextPendingApprovals, selectedStandaloneJitId]);

  useEffect(() => {
    if (isStandaloneOwnerPrompt) return;
    void refreshAll();
  }, [isStandaloneOwnerPrompt, refreshAll]);

  useEffect(() => {
    if (!isStandaloneOwnerPrompt) return;
    void refreshStandaloneOwnerPrompt();
    let cancelled = false;
    let unlistenOwnerLoad: (() => void) | undefined;
    let unlistenNextLoad: (() => void) | undefined;
    let unlistenRefresh: (() => void) | undefined;
    let unlistenStatus: (() => void) | undefined;

    void workspaceApi
      .listenEvent<OwnerPromptsListDto>("owner-prompt:load", (snapshot) => {
        standaloneEpochRef.current += 1;
        applyStandaloneOwnerPromptState(snapshot, standaloneNextApprovalsRef.current);
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenOwnerLoad = fn;
      });

    void workspaceApi
      .listenEvent<NextPendingApprovalDto[]>("next-approval:load", (approvals) => {
        standaloneEpochRef.current += 1;
        applyStandaloneOwnerPromptState(
          standaloneOwnerPromptsRef.current,
          Array.isArray(approvals) ? approvals : [],
        );
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenNextLoad = fn;
      });

    void workspaceApi
      .listenEvent<unknown>("workspace:refresh", () => {
        void refreshStandaloneOwnerPrompt();
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenRefresh = fn;
      });

    void workspaceApi
      .listenEvent<AgentStatusDto>("workspace:status", (nextStatus) => {
        setStatus(nextStatus);
        const current = standaloneOwnerPromptsRef.current;
        if (current.paused !== nextStatus.agent_paused) {
          const updated: OwnerPromptsListDto = {
            ...current,
            paused: nextStatus.agent_paused,
          };
          standaloneOwnerPromptsRef.current = updated;
          setOwnerPromptSnapshot(updated);
        }
      })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenStatus = fn;
      });

    return () => {
      cancelled = true;
      unlistenOwnerLoad?.();
      unlistenNextLoad?.();
      unlistenRefresh?.();
      unlistenStatus?.();
    };
  }, [isStandaloneOwnerPrompt, applyStandaloneOwnerPromptState, refreshStandaloneOwnerPrompt]);

  useEffect(() => {
    if (!isStandaloneOwnerPrompt) return;
    if ((ownerPromptSnapshot?.prompts.length ?? 0) > 0 || nextPendingApprovals.length === 0) {
      return;
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        void dismissStandaloneOwnerPrompt();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    isStandaloneOwnerPrompt,
    ownerPromptSnapshot,
    nextPendingApprovals.length,
    dismissStandaloneOwnerPrompt,
  ]);

  useEffect(() => {
    if (!isStandaloneReview) return;
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    void workspaceApi.listenEvent<PendingReviewItem>("review:load", (item) => {
      setActiveReview(item);
    }).then((fn) => {
      if (cancelled) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [isStandaloneReview]);

  useEffect(() => {
    if (isStandaloneReview || isStandaloneOwnerPrompt) return;
    let cancelled = false;
    let unlistenStatus: (() => void) | undefined;
    let unlistenRefresh: (() => void) | undefined;
    let unlistenOwnerPrompt: (() => void) | undefined;
    void workspaceApi.listenEvent<AgentStatusDto>("workspace:status", (nextStatus) => {
      setStatus(nextStatus);
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenStatus = fn;
    });
    void workspaceApi.listenEvent<unknown>("workspace:refresh", () => {
      void refreshAll();
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenRefresh = fn;
    });
    void workspaceApi.listenEvent<unknown>("owner-prompt:open", () => {
      setOwnerPromptOpen(true);
      void refreshAll();
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenOwnerPrompt = fn;
    });
    return () => {
      cancelled = true;
      unlistenStatus?.();
      unlistenRefresh?.();
      unlistenOwnerPrompt?.();
    };
  }, [isStandaloneReview, isStandaloneOwnerPrompt, refreshAll]);

  useEffect(() => {
    if (isStandaloneReview || isStandaloneOwnerPrompt) return;
    if (!selectedVaultId) {
      setEntries([]);
      return;
    }
    let cancelled = false;
    void workspaceApi
      .listEntries(selectedVaultId, selectedGroupId ?? undefined, entrySearch)
      .then((rows) => {
        if (!cancelled) setEntries(rows);
      });
    return () => {
      cancelled = true;
    };
  }, [isStandaloneReview, isStandaloneOwnerPrompt, selectedVaultId, selectedGroupId, entrySearch, vaults, refreshSeq]);

  useEffect(() => {
    if (isStandaloneReview || isStandaloneOwnerPrompt) return;
    let cancelled = false;
    void workspaceApi.listGrants(grantSearch).then((rows) => {
      if (!cancelled) setGrants(rows);
    });
    return () => {
      cancelled = true;
    };
  }, [isStandaloneReview, isStandaloneOwnerPrompt, grantSearch, pendingReviews, status, refreshSeq]);

  useEffect(() => {
    if (isStandaloneReview || isStandaloneOwnerPrompt) return;
    let cancelled = false;
    void workspaceApi.listActivity(activityFilter).then((rows) => {
      if (!cancelled) setActivity(rows);
    });
    return () => {
      cancelled = true;
    };
  }, [isStandaloneReview, isStandaloneOwnerPrompt, activityFilter, pendingReviews, status, refreshSeq]);

  useEffect(() => {
    if (isStandaloneReview || isStandaloneOwnerPrompt) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f" && activeTab === "browse") {
        e.preventDefault();
        entrySearchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isStandaloneReview, isStandaloneOwnerPrompt, activeTab]);

  const handleUnlockVaultByNameOrId = useCallback(
    async (vaultNameOrId: string, password?: string | null, reviewRequestId?: string) => {
      const target = vaults.find((v) => v.id === vaultNameOrId || v.name === vaultNameOrId);
      if (!target) {
        throw new Error(`Vault "${vaultNameOrId}" not found.`);
      }
      await workspaceApi.unlockVault(target.id, password ?? null, true);
      await refreshAll();
      if (reviewRequestId) {
        const refreshed = await workspaceApi.openReviewModal(reviewRequestId);
        setActiveReview(refreshed);
      }
    },
    [vaults, refreshAll],
  );

  const pickConsumerExecutable = useCallback(() => {
    const isWindows =
      typeof navigator !== "undefined" &&
      /\bwin(?:32|64|dows)\b/i.test(navigator.platform || navigator.userAgent);
    return isWindows
      ? workspaceApi.pickFile("Select Allowed Consumer Executable", "Executables (*.exe)", "*.exe")
      : workspaceApi.pickFile("Select Allowed Consumer Executable", "All Files (*)", "*");
  }, []);

  const demoPromptParam =
    !isTauriRuntime() && typeof window !== "undefined"
      ? new URLSearchParams(window.location.search).get("demoPrompt")
      : null;
  const demoInitialError =
    demoPromptParam === "validation"
      ? "Enter a value for Username before saving."
      : demoPromptParam === "conflict"
        ? "This request was already handled on another device."
        : null;
  const demoInitialInvalidField =
    demoPromptParam === "validation" ? "username" : null;

  if (isStandaloneOwnerPrompt) {
    if (ownerPromptSnapshot && ownerPromptSnapshot.prompts.length > 0) {
      return (
        <OwnerPromptModal
          standalone
          prompts={ownerPromptSnapshot.prompts}
          vaults={ownerPromptSnapshot.vaults}
          paused={ownerPromptSnapshot.paused || Boolean(status?.agent_paused)}
          initialError={demoInitialError}
          initialInvalidField={demoInitialInvalidField}
          onSubmit={async (promptId: string, payload: SubmitOwnerPromptPayload) => {
            await workspaceApi.submitOwnerPrompt(promptId, payload);
            await refreshStandaloneOwnerPrompt();
          }}
          onDeny={async (promptId: string, reason: string) => {
            await workspaceApi.denyOwnerPrompt(promptId, reason);
            await refreshStandaloneOwnerPrompt();
          }}
          onDismiss={() => {
            void dismissStandaloneOwnerPrompt();
          }}
          onGeneratePassword={() => workspaceApi.generateOwnerPassword()}
        />
      );
    }

    if (activeStandaloneJitIndex >= 0) {
      const activeApproval = nextPendingApprovals[activeStandaloneJitIndex];
      return (
        <div
          className="keeper-modal keeper-owner-modal keeper-owner-modal-standalone"
          role="dialog"
          aria-modal="true"
          aria-label="Agent Approval Request"
        >
          <div className="keeper-modal-header">
            <div className="keeper-owner-header-left">
              <div className="keeper-section-icon keeper-owner-icon">
                <ShieldIcon size={17} />
              </div>
              <strong className="keeper-owner-heading">Agent Approval Request</strong>
            </div>

            <div className="keeper-owner-header-right">
              {nextPendingApprovals.length > 1 && (
                <div className="keeper-owner-pager" aria-label="Pending approvals">
                  <button
                    type="button"
                    className="keeper-owner-pager-btn"
                    aria-label="Previous approval"
                    onClick={() => {
                      const prevIdx =
                        (activeStandaloneJitIndex - 1 + nextPendingApprovals.length) %
                        nextPendingApprovals.length;
                      setSelectedStandaloneJitId(nextPendingApprovals[prevIdx].request_id);
                    }}
                  >
                    <ChevronLeftIcon size={13} />
                  </button>
                  <span className="keeper-owner-pager-count">
                    {activeStandaloneJitIndex + 1} of {nextPendingApprovals.length}
                  </span>
                  <button
                    type="button"
                    className="keeper-owner-pager-btn"
                    aria-label="Next approval"
                    onClick={() => {
                      const nextIdx =
                        (activeStandaloneJitIndex + 1) % nextPendingApprovals.length;
                      setSelectedStandaloneJitId(nextPendingApprovals[nextIdx].request_id);
                    }}
                  >
                    <ChevronRightIcon size={13} />
                  </button>
                </div>
              )}
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-owner-close-btn"
                aria-label="Close approval popup"
                onClick={() => void dismissStandaloneOwnerPrompt()}
              >
                <CloseIcon size={15} />
              </button>
            </div>
          </div>

          <div className="keeper-modal-body keeper-owner-body">
            <NextApprovalCard
              key={activeApproval.request_id}
              card={activeApproval}
              autoFocusDeny
              onDecide={async (input) => {
                await workspaceApi.decideNextApproval(input);
                await refreshStandaloneOwnerPrompt();
              }}
            />
          </div>
        </div>
      );
    }

    return (
      <div className="keeper-shell keeper-standalone-empty">
        <div className="keeper-standalone-empty-card">
          <div className="keeper-section-icon keeper-owner-icon">
            <KeyMarkIcon size={17} />
          </div>
          <span className="keeper-muted">Waiting for owner prompt…</span>
        </div>
      </div>
    );
  }

  if (isStandaloneReview) {
    const reviewItem = activeReview ?? pendingReviews[0] ?? null;
    if (!reviewItem) {
      return (
        <div className="keeper-shell" style={{ alignItems: "center", justifyContent: "center" }}>
          <span className="keeper-muted">Waiting for agent review request…</span>
        </div>
      );
    }
    return (
      <ReviewModal
        key={reviewItem.request_id}
        item={reviewItem}
        standalone
        vaults={vaults}
        onDismiss={async () => {
          await workspaceApi.closeReviewModal();
          setActiveReview(null);
        }}
        onResumeAgentAccess={async () => {
          await workspaceApi.setAgentPaused(false);
          await refreshAll();
          const refreshed = await workspaceApi.openReviewModal(reviewItem.request_id);
          setActiveReview(refreshed);
        }}
        onUnlockVault={async (vaultNameOrId, password) => {
          await handleUnlockVaultByNameOrId(vaultNameOrId, password, reviewItem.request_id);
        }}
        onSubmitDecision={async (input) => {
          await workspaceApi.submitReviewDecision(input);
          setActiveReview(null);
          await refreshAll();
        }}
      />
    );
  }

  const selectedVault = vaults.find((v) => v.id === selectedVaultId) ?? null;
  const selectedVaultGroups = selectedVaultId ? groupsByVault[selectedVaultId] ?? [] : [];
  const selectedGroup = findGroup(selectedVaultGroups, selectedGroupId);
  const anyUnlocked = vaults.some((v) => !v.locked);

  const openReview = async (requestId: string) => {
    const opened = await workspaceApi.openReviewModal(requestId);
    setActiveReview(opened);
  };

  const handleReviewDecision = async (input: ReviewDecisionInput) => {
    const outcome = await workspaceApi.submitReviewDecision(input);
    setActiveReview(null);
    setBannerMsg(outcome.message);
    await refreshAll();
  };

  const closeAddVaultModal = () => {
    if (addVaultBusy) return;
    addVaultSessionRef.current += 1;
    setAddVaultPassword("");
    setAddVaultError(null);
    setAddVaultCreatedId(null);
    setAddVaultNeedsUnlockRetry(false);
    setAddVaultOpen(false);
  };

  const openAddVaultModal = () => {
    addVaultSessionRef.current += 1;
    setAddVaultName("");
    setAddVaultDbPath("");
    setAddVaultKeyPath("");
    setAddVaultPassword("");
    setAddVaultRemember(true);
    setAddVaultError(null);
    setAddVaultCreatedId(null);
    setAddVaultNeedsUnlockRetry(false);
    setAddVaultOpen(true);
  };

  const handleRemoveVault = async (vaultId: string) => {
    await workspaceApi.removeVault(vaultId);
    if (selectedVaultId === vaultId) {
      setSelectedGroupId(null);
    }
    await refreshAll();
  };

  const isWindowsHost =
    typeof navigator !== "undefined" &&
    /\bwin(?:32|64|dows)\b/i.test(navigator.platform || navigator.userAgent);

  const submitAddVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (addVaultBusy) return;
    const session = addVaultSessionRef.current;
    setAddVaultError(null);
    setAddVaultBusy(true);
    let targetVaultId = addVaultCreatedId;
    try {
      if (!targetVaultId) {
        const added = await workspaceApi.addVault(
          addVaultName.trim() || null,
          addVaultDbPath,
          addVaultKeyPath.trim() || null,
        );
        targetVaultId = added.id;
        if (addVaultSessionRef.current === session) {
          setAddVaultCreatedId(added.id);
          setSelectedVaultId(added.id);
          setSelectedGroupId(null);
          setActiveTab("browse");
        }
      }
      if (addVaultPassword) {
        await workspaceApi.unlockVault(targetVaultId, addVaultPassword, addVaultRemember);
      }
      if (addVaultSessionRef.current === session) {
        setAddVaultPassword("");
        setAddVaultNeedsUnlockRetry(false);
        setAddVaultOpen(false);
      }
      void refreshAll();
    } catch (err) {
      if (addVaultSessionRef.current === session) {
        if (targetVaultId) {
          setAddVaultNeedsUnlockRetry(true);
        }
        setAddVaultError(err instanceof Error ? err.message : String(err));
      }
      void refreshAll();
    } finally {
      if (addVaultSessionRef.current === session) {
        setAddVaultBusy(false);
      }
    }
  };

  const renderGroupTree = (vaultId: string, nodes: GroupNode[], depth: number) =>
    nodes.map((node) => {
      const hasChildren = node.children.length > 0;
      const expanded = expandedSidebarGroups.has(node.id);
      const isSelected = selectedVaultId === vaultId && selectedGroupId === node.id && activeTab === "browse";
      return (
        <React.Fragment key={node.id}>
          <button
            type="button"
            className={`keeper-tree-item ${isSelected ? "selected" : ""}`}
            style={{ paddingLeft: 20 + depth * 14 }}
            onClick={() => {
              setSelectedVaultId(vaultId);
              setSelectedGroupId(node.id);
              setEntrySearch("");
              setActiveTab("browse");
            }}
          >
            <span
              className="keeper-tree-chevron"
              onClick={(e) => {
                if (!hasChildren) return;
                e.stopPropagation();
                setExpandedSidebarGroups((prev) => {
                  const next = new Set(prev);
                  if (next.has(node.id)) next.delete(node.id);
                  else next.add(node.id);
                  return next;
                });
              }}
            >
              {hasChildren ? (expanded ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />) : null}
            </span>
            <FolderIcon size={14} />
            <span className="keeper-tree-label">{node.name}</span>
            {node.entry_count > 0 && <span className="keeper-tree-count">{node.entry_count}</span>}
          </button>
          {hasChildren && expanded && renderGroupTree(vaultId, node.children, depth + 1)}
        </React.Fragment>
      );
    });

  const paused = status?.agent_paused ?? true;
  const autoApproveOn = status?.auto_approve_enabled ?? false;
  const pendingCount = pendingReviews.length + nextPendingApprovals.length;

  return (
    <div className="keeper-shell">
      <header className="keeper-header">
        <div className="keeper-header-group">
          <div className="keeper-brand">
            <div className="keeper-brand-mark">
              <KeyMarkIcon size={16} />
            </div>
            <span className="keeper-brand-title">Keeper</span>
          </div>
          <button
            type="button"
            className="keeper-btn"
            onClick={async () => {
              if (anyUnlocked) await workspaceApi.lockAllVaults();
              else await workspaceApi.unlockAllVaults();
              await refreshAll();
            }}
          >
            {anyUnlocked ? <LockIcon size={14} /> : <UnlockIcon size={14} />}
            {anyUnlocked ? "Lock All Vaults" : "Unlock All Vaults"}
          </button>
        </div>

        <div className="keeper-header-group">
          <button
            type="button"
            className={`keeper-btn ${autoApproveOn ? "keeper-usage-allow" : "keeper-usage-review"}`}
            title={
              autoApproveOn
                ? "Auto approve enabled actions within token permissions"
                : "Ask for approval on each agent action"
            }
            onClick={async () => {
              await workspaceApi.updateSettings({ review_usage: autoApproveOn });
              await refreshAll();
            }}
          >
            {autoApproveOn ? "Auto Approve: On" : "Auto Approve: Off"}
          </button>

          <button
            type="button"
            className={`keeper-btn ${paused ? "keeper-paused" : "keeper-live"}`}
            onClick={async () => {
              await workspaceApi.setAgentPaused(!paused);
              await refreshAll();
            }}
          >
            {paused ? <LockIcon size={14} /> : <UnlockIcon size={14} />}
            {paused ? "Resume Agent Access" : "Pause Agent Access"}
          </button>

          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            title="Toggle Dark / Light Theme"
            aria-label="Toggle Theme"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            <SunMoonIcon size={15} />
          </button>

          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            title="Keeper Settings"
            aria-label="Keeper Settings"
            onClick={() => setSettingsOpen(true)}
          >
            <SettingsIcon size={16} />
          </button>
        </div>
      </header>

      <div className="keeper-body">
        <aside className="keeper-sidebar" aria-label="Vaults Sidebar">
          <div
            className="keeper-sidebar-title"
            style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}
          >
            <span>Vaults</span>
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet"
              style={{ padding: "2px 8px", fontSize: 11.5 }}
              title="Add KeePass Database (.kdbx)"
              onClick={openAddVaultModal}
            >
              + Add
            </button>
          </div>
          {vaults.map((vault) => {
            const vGroups = groupsByVault[vault.id] ?? [];
            const vExpanded = expandedSidebarVaults.has(vault.id);
            const vSelected = selectedVaultId === vault.id && selectedGroupId === null && activeTab === "browse";
            return (
              <React.Fragment key={vault.id}>
                <button
                  type="button"
                  className={`keeper-tree-item keeper-tree-vault ${vSelected ? "selected" : ""}`}
                  onClick={() => {
                    setSelectedVaultId(vault.id);
                    setSelectedGroupId(null);
                    setEntrySearch("");
                    setActiveTab("browse");
                  }}
                >
                  <span
                    className="keeper-tree-chevron"
                    onClick={(e) => {
                      if (vault.locked || vGroups.length === 0) return;
                      e.stopPropagation();
                      setExpandedSidebarVaults((prev) => {
                        const next = new Set(prev);
                        if (next.has(vault.id)) next.delete(vault.id);
                        else next.add(vault.id);
                        return next;
                      });
                    }}
                  >
                    {!vault.locked && vGroups.length > 0 ? (
                      vExpanded ? <ChevronDownIcon size={12} /> : <ChevronRightIcon size={12} />
                    ) : null}
                  </span>
                  {vault.locked ? <LockIcon size={14} /> : <VaultIcon size={14} />}
                  <span className="keeper-tree-label">
                    {vault.locked ? `${vault.name} · Locked` : vault.name}
                  </span>
                  {vault.autonomous_sandbox && (
                    <span
                      className="keeper-badge autonomous keeper-sidebar-badge"
                      title="Autonomous Sandbox Mode"
                    >
                      Autonomous
                    </span>
                  )}
                  {vault.startup_unlock_status === "retrying" && (
                    <span
                      className="keeper-badge warning keeper-sidebar-badge"
                      title="Waiting for vault file (SMB retry active)..."
                    >
                      Retrying…
                    </span>
                  )}
                </button>
                {!vault.locked && vExpanded && renderGroupTree(vault.id, vGroups, 1)}
              </React.Fragment>
            );
          })}
        </aside>

        <main className="keeper-pane">
          {status?.session_lock_unavailable && (
            <div className="keeper-notice" role="status">
              <span>
                <strong>Desktop lock monitor unavailable:</strong> No OS ScreenSaver/logind lock
                service detected. Vaults will auto-lock after {status.idle_auto_lock_minutes ?? 15}{" "}
                minutes of inactivity.
              </span>
            </div>
          )}

          {(bannerMsg || status?.notice) && (
            <div className="keeper-notice">
              <span>{bannerMsg ?? status?.notice}</span>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                style={{ minHeight: 22, padding: "2px 8px" }}
                onClick={() => setBannerMsg(null)}
              >
                Dismiss
              </button>
            </div>
          )}

          {!ownerPromptOpen && !activeReview && (ownerPromptSnapshot?.prompts.length ?? 0) > 0 && (
            <div className="keeper-notice" role="status">
              <span>
                {ownerPromptSnapshot!.prompts.length === 1
                  ? `Pending owner request: ${ownerPromptSnapshot!.prompts[0].title}`
                  : `${ownerPromptSnapshot!.prompts.length} pending owner requests awaiting input`}
              </span>
              <button
                type="button"
                className="keeper-btn keeper-btn-primary"
                style={{ minHeight: 24, padding: "3px 10px" }}
                onClick={() => setOwnerPromptOpen(true)}
              >
                Open Request
              </button>
            </div>
          )}

          {activeTab === "browse" && (
            <VaultsView
              vault={selectedVault}
              allVaults={vaults}
              groups={selectedVaultGroups}
              groupsByVault={groupsByVault}
              selectedGroup={selectedGroup}
              entries={entries}
              refreshVersion={refreshSeq}
              searchQuery={entrySearch}
              searchInputRef={entrySearchRef}
              onSearchChange={setEntrySearch}
              onUnlockVault={async (vaultId, password, remember) => {
                await workspaceApi.unlockVault(vaultId, password, remember);
                void refreshAll();
              }}
              onLockVault={async (vaultId) => {
                await workspaceApi.lockVault(vaultId);
                await refreshAll();
              }}
              onForgetSavedPassword={async (vaultId) => {
                await workspaceApi.forgetSavedPassword(vaultId);
                await refreshAll();
              }}
              onSetVaultAutoUnlock={async (vaultId, enabled) => {
                await workspaceApi.setVaultAutoUnlock(vaultId, enabled);
                await refreshAll();
              }}
              onSetVaultAutonomousMode={async (vaultId, enabled, password, interaction) => {
                await workspaceApi.setVaultAutonomousMode(
                  vaultId,
                  enabled,
                  password ?? null,
                  interaction ?? null,
                );
                setBannerMsg(
                  enabled
                    ? "Autonomous Sandbox Mode enabled for vault."
                    : "Autonomous Sandbox Mode disabled for vault.",
                );
                await refreshAll();
              }}
              onOpenAddVault={openAddVaultModal}
              onRemoveVault={handleRemoveVault}
              onLoadDetail={(vaultId, entryId) => workspaceApi.getEntryDetail(vaultId, entryId)}
              onCopyPassword={async (vaultId, entryId) => {
                const receipt = await workspaceApi.copyEntryPassword(vaultId, entryId);
                setBannerMsg(receipt.message);
                await refreshAll();
                return receipt;
              }}
              onCopyTotp={async (vaultId, entryId) => {
                const receipt = await workspaceApi.copyEntryTotp(vaultId, entryId);
                setBannerMsg(receipt.message);
                await refreshAll();
                return receipt;
              }}
              onCreateEntry={async (input) => {
                const detail = await workspaceApi.createEntry(input);
                setBannerMsg(`Created "${detail.title}".`);
                await refreshAll();
                return detail;
              }}
              onUpdateEntry={async (input) => {
                const detail = await workspaceApi.updateEntry(input);
                setBannerMsg(`Saved "${detail.title}".`);
                await refreshAll();
                return detail;
              }}
              onDeleteEntry={async (vaultId, entryId) => {
                await workspaceApi.deleteEntry(vaultId, entryId);
                setBannerMsg("Entry permanently deleted.");
                await refreshAll();
              }}
              onMoveEntryToVault={async (input) => {
                const outcome = await workspaceApi.moveEntryToVault(input);
                setBannerMsg(outcome.message);
                await refreshAll();
                return outcome;
              }}
              onCreateGroup={async (input) => {
                const node = await workspaceApi.createGroup(input);
                setBannerMsg(`Created folder "${node.name}".`);
                await refreshAll();
                return node;
              }}
            />
          )}

          {activeTab === "access" && (
            <AccessView
              agentPaused={paused}
              grants={grants}
              vaults={vaults}
              consumers={consumers}
              pendingReviews={pendingReviews}
              nextPendingApprovals={nextPendingApprovals}
              savedRules={savedRules}
              securityAlerts={securityAlerts}
              recentActivity={activity}
              searchQuery={grantSearch}
              onSearchChange={setGrantSearch}
              onResumeAgentAccess={async () => {
                await workspaceApi.setAgentPaused(false);
                await refreshAll();
              }}
              onOpenReview={openReview}
              onDecideNextApproval={async (input) => {
                const outcome = await workspaceApi.decideNextApproval(input);
                setBannerMsg(outcome.message);
                await refreshAll();
              }}
              onSetSavedRuleEnabled={async (ruleId, enabled) => {
                await workspaceApi.setSavedRuleEnabled(ruleId, enabled);
                await refreshAll();
              }}
              onRevokeSavedRule={async (ruleId) => {
                await workspaceApi.revokeSavedRule(ruleId);
                setBannerMsg("Saved rule revoked.");
                await refreshAll();
              }}
              onPairConsumer={async (vaultId, password, consumerId, allowedExePath, interaction) => {
                const paired = await workspaceApi.pairConsumer(
                  vaultId,
                  password,
                  consumerId,
                  allowedExePath,
                  interaction ?? null,
                );
                setBannerMsg(`Paired consumer "${paired.consumer_id}".`);
                await refreshAll();
                return paired;
              }}
              onRevokeConsumer={async (consumerId, interaction) => {
                const removed = await workspaceApi.revokeConsumer(consumerId, interaction ?? null);
                setBannerMsg(
                  removed
                    ? `Revoked consumer "${consumerId}".`
                    : `Consumer "${consumerId}" was not found.`,
                );
                await refreshAll();
                return removed;
              }}
              onPickExeFile={pickConsumerExecutable}
              onExtendGrant={async (grantId) => {
                const updated = await workspaceApi.extendGrant(grantId);
                await refreshAll();
                return updated;
              }}
              onSetGrantStatus={async (grantId: string, nextStatus: GrantStatus) => {
                await workspaceApi.setGrantStatus(grantId, nextStatus);
                await refreshAll();
              }}
              onReapproveCredentials={async (grantId) => {
                await workspaceApi.reapproveGrantCredentials(grantId);
                await refreshAll();
              }}
            />
          )}

          {activeTab === "activity" && (
            <ActivityView
              rows={activity}
              filter={activityFilter}
              onFilterChange={setActivityFilter}
            />
          )}
        </main>
      </div>

      <footer className="keeper-footer">
        <div className="keeper-muted" style={{ fontSize: 12.5 }}>
          {activeTab === "browse" && selectedVault && !selectedVault.locked
            ? `${entries.length} ${entries.length === 1 ? "entry" : "entries"}`
            : `${status?.active_token_count ?? 0} active tokens`}
          {status?.clipboard_clear_in_secs ? ` · Clipboard clears in ${status.clipboard_clear_in_secs}s` : ""}
        </div>

        <nav className="keeper-footer-nav" aria-label="Workspace Views">
          <button
            type="button"
            className={`keeper-btn keeper-footer-btn ${activeTab === "browse" ? "keeper-current" : ""}`}
            onClick={() => setActiveTab("browse")}
          >
            <VaultIcon size={14} />
            Vaults
          </button>
          <button
            type="button"
            className={`keeper-btn keeper-footer-btn ${activeTab === "activity" ? "keeper-current" : ""}`}
            onClick={() => setActiveTab("activity")}
          >
            <ClockIcon size={14} />
            Activity
          </button>
          <button
            type="button"
            className={`keeper-btn keeper-footer-btn ${activeTab === "access" ? "keeper-current" : ""}`}
            onClick={() => setActiveTab("access")}
          >
            <ShieldIcon size={14} />
            {pendingCount > 0 ? `Access (${pendingCount})` : "Access"}
          </button>
        </nav>
      </footer>

      {settingsOpen && settings && (
        <SettingsModal
          settings={settings}
          vaults={vaults}
          consumers={consumers}
          sessionLockUnavailable={Boolean(status?.session_lock_unavailable)}
          idleAutoLockMinutes={status?.idle_auto_lock_minutes ?? null}
          onClose={() => setSettingsOpen(false)}
          onUpdateSettings={async (patch: SettingsUpdateDto) => {
            const updated = await workspaceApi.updateSettings(patch);
            setSettings(updated);
            await refreshAll();
          }}
          onSetAutoApproveTier2={async (enabled) => {
            const updated = await workspaceApi.setAutoApproveTier2(enabled);
            setSettings(updated);
            await refreshAll();
          }}
          onLockVault={async (vaultId) => {
            await workspaceApi.lockVault(vaultId);
            await refreshAll();
          }}
          onUnlockVault={async (vaultId) => {
            await workspaceApi.unlockVault(vaultId, null, true);
            await refreshAll();
          }}
          onForgetSavedPassword={async (vaultId) => {
            await workspaceApi.forgetSavedPassword(vaultId);
            await refreshAll();
          }}
          onSetVaultAutoUnlock={async (vaultId, enabled) => {
            await workspaceApi.setVaultAutoUnlock(vaultId, enabled);
            await refreshAll();
          }}
          onSetVaultAutonomousMode={async (vaultId, enabled, password, interaction) => {
            await workspaceApi.setVaultAutonomousMode(
              vaultId,
              enabled,
              password ?? null,
              interaction ?? null,
            );
            setBannerMsg(
              enabled
                ? "Autonomous Sandbox Mode enabled for vault."
                : "Autonomous Sandbox Mode disabled for vault.",
            );
            await refreshAll();
          }}
          onPairConsumer={async (vaultId, password, consumerId, allowedExePath, interaction) => {
            const paired = await workspaceApi.pairConsumer(
              vaultId,
              password,
              consumerId,
              allowedExePath,
              interaction ?? null,
            );
            setBannerMsg(`Paired consumer "${paired.consumer_id}".`);
            await refreshAll();
            return paired;
          }}
          onRevokeConsumer={async (consumerId, interaction) => {
            const removed = await workspaceApi.revokeConsumer(consumerId, interaction ?? null);
            setBannerMsg(
              removed
                ? `Revoked consumer "${consumerId}".`
                : `Consumer "${consumerId}" was not found.`,
            );
            await refreshAll();
            return removed;
          }}
          onPickExeFile={pickConsumerExecutable}
          onAddVault={() => {
            setSettingsOpen(false);
            openAddVaultModal();
          }}
          onRemoveVault={handleRemoveVault}
          onInstallClientIntegration={async (clientId) => {
            const result = await workspaceApi.installClientIntegration(clientId);
            const updated = await workspaceApi.getSettings();
            setSettings(updated);
            await refreshAll();
            return result;
          }}
          onCheckForUpdates={() => workspaceApi.checkForUpdates()}
          onApplyUpdate={(downloadUrl, expectedSha256) =>
            workspaceApi.applyUpdate(downloadUrl, expectedSha256)
          }
        />
      )}

      {addVaultOpen && (
        <div className="keeper-modal-backdrop" onClick={closeAddVaultModal}>
          <form
            className="keeper-modal"
            style={{ width: 520 }}
            onClick={(e) => e.stopPropagation()}
            onSubmit={submitAddVault}
          >
            <div className="keeper-modal-header">
              <strong>
                {addVaultNeedsUnlockRetry ? "Unlock Registered KeePass Vault" : "Add KeePass Vault"}
              </strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet"
                disabled={addVaultBusy}
                onClick={closeAddVaultModal}
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">KeePass Database (.kdbx)</span>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    type="text"
                    className="keeper-input"
                    style={{ flex: 1 }}
                    value={addVaultDbPath}
                    disabled={Boolean(addVaultCreatedId) || addVaultBusy}
                    onChange={(e) => setAddVaultDbPath(e.target.value)}
                    placeholder={
                      isWindowsHost
                        ? "C:\\Users\\you\\Documents\\Vault.kdbx"
                        : "/path/to/Vault.kdbx"
                    }
                  />
                  <button
                    type="button"
                    className="keeper-btn"
                    disabled={Boolean(addVaultCreatedId) || addVaultBusy}
                    onClick={async () => {
                      setAddVaultError(null);
                      try {
                        const picked = await workspaceApi.pickFile(
                          "Select KeePass Database",
                          "KeePass Databases (*.kdbx)",
                          "*.kdbx",
                        );
                        if (picked) {
                          setAddVaultDbPath(picked);
                        }
                      } catch (err) {
                        setAddVaultError(err instanceof Error ? err.message : String(err));
                      }
                    }}
                  >
                    Browse...
                  </button>
                </div>
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Key File (optional)</span>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    type="text"
                    className="keeper-input"
                    style={{ flex: 1 }}
                    value={addVaultKeyPath}
                    disabled={Boolean(addVaultCreatedId) || addVaultBusy}
                    onChange={(e) => setAddVaultKeyPath(e.target.value)}
                    placeholder="Optional .keyx or .key file path"
                  />
                  <button
                    type="button"
                    className="keeper-btn"
                    disabled={Boolean(addVaultCreatedId) || addVaultBusy}
                    onClick={async () => {
                      setAddVaultError(null);
                      try {
                        const picked = await workspaceApi.pickFile(
                          "Select KeePass Key File",
                          "Key Files (*.keyx;*.key)",
                          "*.keyx;*.key",
                        );
                        if (picked) {
                          setAddVaultKeyPath(picked);
                        }
                      } catch (err) {
                        setAddVaultError(err instanceof Error ? err.message : String(err));
                      }
                    }}
                  >
                    Browse...
                  </button>
                </div>
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Display Name (optional)</span>
                <input
                  type="text"
                  className="keeper-input"
                  value={addVaultName}
                  disabled={Boolean(addVaultCreatedId) || addVaultBusy}
                  onChange={(e) => setAddVaultName(e.target.value)}
                  placeholder="Derived from file name if omitted"
                />
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Master Password (optional — unlock now)</span>
                <input
                  type="password"
                  className="keeper-input"
                  value={addVaultPassword}
                  disabled={addVaultBusy}
                  onChange={(e) => setAddVaultPassword(e.target.value)}
                  placeholder="Leave blank to unlock later"
                />
              </label>

              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={addVaultRemember}
                  disabled={addVaultBusy}
                  onChange={(e) => setAddVaultRemember(e.target.checked)}
                />
                <span>
                  {isWindowsHost
                    ? "Remember in Windows Credential Manager (DPAPI)"
                    : "Remember in OS Keyring"}
                </span>
              </label>

              {addVaultError && (
                <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
                  {addVaultError}
                </div>
              )}
            </div>
            <div className="keeper-modal-footer">
              <button
                type="button"
                className="keeper-btn"
                disabled={addVaultBusy}
                onClick={closeAddVaultModal}
              >
                Cancel
              </button>
              <button type="submit" className="keeper-btn keeper-btn-primary" disabled={addVaultBusy}>
                {addVaultBusy
                  ? addVaultNeedsUnlockRetry
                    ? "Unlocking…"
                    : addVaultPassword
                      ? "Adding & Unlocking…"
                      : "Adding…"
                  : addVaultNeedsUnlockRetry
                    ? "Retry Unlock"
                    : "Add Vault"}
              </button>
            </div>
          </form>
        </div>
      )}

      {activeReview && (
        <ReviewModal
          key={activeReview.request_id}
          item={activeReview}
          vaults={vaults}
          onDismiss={async () => {
            await workspaceApi.closeReviewModal();
            setActiveReview(null);
          }}
          onResumeAgentAccess={async () => {
            await workspaceApi.setAgentPaused(false);
            await refreshAll();
            const refreshed = await workspaceApi.openReviewModal(activeReview.request_id);
            setActiveReview(refreshed);
          }}
          onUnlockVault={async (vaultNameOrId, password) => {
            await handleUnlockVaultByNameOrId(vaultNameOrId, password, activeReview.request_id);
          }}
          onSubmitDecision={handleReviewDecision}
        />
      )}

      {ownerPromptOpen &&
        !activeReview &&
        ownerPromptSnapshot &&
        ownerPromptSnapshot.prompts.length > 0 && (
          <OwnerPromptModal
            prompts={ownerPromptSnapshot.prompts}
            vaults={
              ownerPromptSnapshot.vaults.length > 0
                ? ownerPromptSnapshot.vaults
                : vaults.map((v) => ({ id: v.id, name: v.name, locked: v.locked }))
            }
            paused={ownerPromptSnapshot.paused || paused}
            initialError={demoInitialError}
            initialInvalidField={demoInitialInvalidField}
            onSubmit={async (promptId: string, payload: SubmitOwnerPromptPayload) => {
              await workspaceApi.submitOwnerPrompt(promptId, payload);
              setBannerMsg(
                "vault_id" in payload
                  ? "Account saved securely to Keeper."
                  : "One-time secret sent for single-use.",
              );
              await refreshAll();
            }}
            onDeny={async (promptId: string, reason: string) => {
              await workspaceApi.denyOwnerPrompt(promptId, reason);
              setBannerMsg("Request declined.");
              await refreshAll();
            }}
            onDismiss={() => setOwnerPromptOpen(false)}
            onGeneratePassword={() => workspaceApi.generateOwnerPassword()}
            onUnlockVault={(vaultId: string) => {
              setSelectedVaultId(vaultId);
              setSelectedGroupId(null);
              setActiveTab("browse");
              setOwnerPromptOpen(false);
            }}
          />
        )}
    </div>
  );
};
