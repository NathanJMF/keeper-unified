import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccessView, resolveGrantDisplayStatus, statusBadgeTone } from "../AccessView";
import type { ActivityRow, GrantRow, NextPendingApprovalDto, SavedRuleDto } from "../../types";

afterEach(() => {
  cleanup();
});

function makeGrant(overrides: Partial<GrantRow> = {}): GrantRow {
  return {
    id: "g-1",
    status: "active",
    display_status: "Active",
    identity: "agent",
    project: "KeeperWindows",
    model: null,
    chat: null,
    requested_at: 1730000000,
    last_used_at: null,
    expires_at: null,
    lifespan_label: "3d",
    expiring_soon: false,
    credential_changed: false,
    workflow_name: null,
    can_extend: true,
    pending_review_id: null,
    pending_review_kind: null,
    scopes: [],
    ...overrides,
  };
}

describe("AccessView status badges", () => {
  it("renders amber warning tone for both Credentials Changed and Credential Changed", () => {
    expect(statusBadgeTone("Credentials Changed")).toBe("warning");
    expect(statusBadgeTone("Active · Credential Changed")).toBe("warning");
    expect(statusBadgeTone("Credential Changed")).toBe("warning");
  });

  it("supports Permission Change Pending, Extension Pending, and Workflow Only badges", () => {
    expect(statusBadgeTone("Permission Change Pending")).toBe("warning");
    expect(statusBadgeTone("Extension Pending")).toBe("warning");
    expect(statusBadgeTone("Workflow Only")).toBe("accent");

    expect(
      resolveGrantDisplayStatus(
        makeGrant({ display_status: "Active", pending_review_kind: "permission_change" }),
      ),
    ).toBe("Permission Change Pending");
    expect(
      resolveGrantDisplayStatus(
        makeGrant({ display_status: "Active", pending_review_kind: "extension_request" }),
      ),
    ).toBe("Extension Pending");
    expect(
      resolveGrantDisplayStatus(
        makeGrant({ display_status: "Active", workflow_name: "proxmox-vm-setup" }),
      ),
    ).toBe("Workflow Only");
  });

  it("renders Agent Access sub-tabs, Trust-Tier JIT cards with Deny focus, Saved Rules, and Security Alerts", async () => {
    const onDecide = vi.fn().mockResolvedValue(undefined);
    const onSetRuleEnabled = vi.fn().mockResolvedValue(undefined);
    const onRevokeRule = vi.fn().mockResolvedValue(undefined);

    const nextPending: NextPendingApprovalDto[] = [
      {
        request_id: "req-t1",
        tier: "tier1_proxy",
        tier_group: "tier1",
        tier_label: "Proxy-only (secret hidden)",
        summary: "Run git push using GitHub Token",
        rule_preview: "Allow Proxy-only (secret hidden) use of 'GitHub Token' to https://api.github.com via 'git'",
        can_always_allow: true,
        always_allow_blocked_reason: null,
        vault_id: "v1",
        entry_id: "e1",
        entry_title: "GitHub Token",
        origins: ["https://api.github.com"],
        executable_name: "git",
        status: "pending",
        expires_at_unix: Math.floor(Date.now() / 1000) + 250,
      },
      {
        request_id: "req-t2",
        tier: "tier2_run",
        tier_group: "tier2",
        tier_label: "Command Runner (process receives secret, output redacted)",
        summary: "Run bash script with Staging DB password",
        rule_preview: "Allow Command Runner use of 'Staging DB' via 'bash'",
        can_always_allow: false,
        always_allow_blocked_reason: "'Always allow' rules are blocked for generic shell/interpreter 'bash'.",
        vault_id: "v1",
        entry_id: "e2",
        entry_title: "Staging DB",
        origins: [],
        executable_name: "bash",
        status: "pending",
        expires_at_unix: Math.floor(Date.now() / 1000) + 250,
      },
    ];

    const savedRules: SavedRuleDto[] = [
      {
        id: "rule-1",
        vault_uuid: "v1",
        entry_uuid: "e1",
        entry_title: "GitHub Token",
        tier: "tier1_http",
        tier_group: "tier1",
        tier_label: "HTTPS-only (secret hidden)",
        origins: ["https://api.github.com"],
        executable_name: null,
        created_at: 1730000000,
        enabled: true,
        summary: "Allow HTTPS-only (secret hidden) use of 'GitHub Token' to https://api.github.com",
      },
    ];

    const alerts: ActivityRow[] = [
      {
        id: 1,
        group_key: "alert:1",
        group_title: "Exfil",
        requested_at: 1730000000,
        decided_at: 1730000000,
        completed_at: 1730000000,
        action: "exfil_blocked",
        outcome: "Alert",
        outcome_tone: "failure",
        identity: "agent",
        project: "Keeper",
        model: null,
        chat: null,
        chat_id: null,
        vault_id: "v1",
        vault_name: "Work",
        group_id: null,
        group_name: null,
        entry_id: "e1",
        entry_title: "GitHub Token",
        destination: "https://evil.example",
        decision: "Security Alert",
        detail: "Blocked 403",
        note: null,
        token_id: null,
        scope: null,
        http_status: 403,
        workflow_step: null,
        edit_request_id: null,
        security_alert: "exfil_blocked",
      },
      {
        id: 2,
        group_key: "alert:2",
        group_title: "Redact",
        requested_at: 1730000001,
        decided_at: 1730000001,
        completed_at: 1730000001,
        action: "redaction_triggered",
        outcome: "Alert",
        outcome_tone: "warning",
        identity: "agent",
        project: "Keeper",
        model: null,
        chat: null,
        chat_id: null,
        vault_id: "v1",
        vault_name: "Work",
        group_id: null,
        group_name: null,
        entry_id: "e2",
        entry_title: "Staging DB",
        destination: "psql",
        decision: "Security Alert",
        detail: "Redacted stdout",
        note: null,
        token_id: null,
        scope: null,
        http_status: null,
        workflow_step: null,
        edit_request_id: null,
        security_alert: "redaction_triggered",
      },
    ];

    render(
      <AccessView
        agentPaused={false}
        grants={[]}
        pendingReviews={[]}
        nextPendingApprovals={nextPending}
        savedRules={savedRules}
        securityAlerts={alerts}
        recentActivity={[]}
        searchQuery=""
        onSearchChange={vi.fn()}
        onResumeAgentAccess={vi.fn().mockResolvedValue(undefined)}
        onOpenReview={vi.fn().mockResolvedValue(undefined)}
        onDecideNextApproval={onDecide}
        onSetSavedRuleEnabled={onSetRuleEnabled}
        onRevokeSavedRule={onRevokeRule}
        onExtendGrant={vi.fn().mockResolvedValue(makeGrant())}
        onSetGrantStatus={vi.fn().mockResolvedValue(undefined)}
        onReapproveCredentials={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    // Plain-English protection summaries and rule preview rendered; first Deny button has default focus!
    expect(screen.getByText(/Password hidden · Origin-locked/i)).toBeTruthy();
    expect(screen.getByText(/Process receives secret · Output redacted/i)).toBeTruthy();
    expect(screen.getByText("Extra caution")).toBeTruthy();
    expect(screen.queryByText(/Default focus: Deny/i)).toBeNull();
    expect(screen.getByText(/Allow Proxy-only \(secret hidden\) use of 'GitHub Token'/i)).toBeTruthy();
    const denyButtons = screen.getAllByRole("button", { name: "Deny" });
    expect(document.activeElement).toBe(denyButtons[0]);

    // Tier 2 generic interpreter blocks Always Allow Rule button
    const alwaysBtns = screen.getAllByRole("button", { name: "Always Allow Rule" }) as HTMLButtonElement[];
    expect(alwaysBtns[0].disabled).toBe(false);
    expect(alwaysBtns[1].disabled).toBe(true);

    // Switch to Saved Rules tab -> Pause & Revoke work
    fireEvent.click(screen.getByRole("tab", { name: /Saved Rules/i }));
    expect(screen.getByText(/Allow HTTPS-only \(secret hidden\) use of 'GitHub Token'/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => expect(onSetRuleEnabled).toHaveBeenCalledWith("rule-1", false));
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(onRevokeRule).toHaveBeenCalledWith("rule-1"));

    // Switch to Activity & Alerts tab -> Crimson & Amber security alert pills visible
    fireEvent.click(screen.getByRole("tab", { name: /Activity & Alerts/i }));
    expect(screen.getByText("Exfil Blocked")).toBeTruthy();
    expect(screen.getByText("Output Redacted")).toBeTruthy();
  });

  it("blocks untrusted, touch, pen, and premature keyboard activations on NextApprovalCard, allowing trusted mouse or settled keyboard", async () => {
    vi.useFakeTimers();
    try {
      const onDecide = vi.fn().mockResolvedValue(undefined);
      const nextPending: NextPendingApprovalDto[] = [
        {
          request_id: "req-sec-1",
          tier: "tier1_proxy",
          tier_group: "tier1",
          tier_label: "Proxy-only (secret hidden)",
          summary: "Run git push using GitHub Token",
          rule_preview: "Allow Proxy-only use of 'GitHub Token'",
          can_always_allow: true,
          always_allow_blocked_reason: null,
          vault_id: "v1",
          entry_id: "e1",
          entry_title: "GitHub Token",
          origins: ["https://api.github.com"],
          executable_name: "git",
          status: "pending",
          expires_at_unix: Math.floor(Date.now() / 1000) + 250,
        },
      ];

      render(
        <AccessView
          agentPaused={false}
          grants={[]}
          pendingReviews={[]}
          nextPendingApprovals={nextPending}
          savedRules={[]}
          securityAlerts={[]}
          recentActivity={[]}
          searchQuery=""
          onSearchChange={vi.fn()}
          onResumeAgentAccess={vi.fn().mockResolvedValue(undefined)}
          onOpenReview={vi.fn().mockResolvedValue(undefined)}
          onDecideNextApproval={onDecide}
          onSetSavedRuleEnabled={vi.fn().mockResolvedValue(undefined)}
          onRevokeSavedRule={vi.fn().mockResolvedValue(undefined)}
          onExtendGrant={vi.fn().mockResolvedValue(makeGrant())}
          onSetGrantStatus={vi.fn().mockResolvedValue(undefined)}
          onReapproveCredentials={vi.fn().mockResolvedValue(undefined)}
        />,
      );

      const allowOnceBtn = screen.getByRole("button", { name: "Allow Once" });
      const reactPropsKey = Object.keys(allowOnceBtn).find((k) => k.startsWith("__reactProps$"))!;
      const props = (allowOnceBtn as unknown as Record<string, Record<string, (...args: unknown[]) => void>>)[
        reactPropsKey
      ];

      // 1. Synthetic untrusted click must be blocked.
      fireEvent.click(allowOnceBtn);
      expect(onDecide).not.toHaveBeenCalled();
      expect(screen.getByText(/Mouse or keyboard confirmation required/i)).toBeTruthy();

      // 2. Trusted touch and pen pointer clicks must be blocked.
      for (const badType of ["touch", "pen"]) {
        act(() => {
          props.onPointerUp?.({ isTrusted: true, pointerType: badType });
          props.onClick?.({
            preventDefault: () => {},
            nativeEvent: { isTrusted: true, pointerType: badType, detail: 1 },
          });
        });
      }
      expect(onDecide).not.toHaveBeenCalled();

      // 3. Premature trusted keyboard click (<750ms) must be blocked.
      act(() => {
        props.onClick?.({
          preventDefault: () => {},
          nativeEvent: { isTrusted: true, pointerType: "", detail: 0 },
        });
      });
      expect(onDecide).not.toHaveBeenCalled();
      expect(screen.getByText(/wait at least 750ms/i)).toBeTruthy();

      // 4. Immediate trusted mouse click succeeds!
      await act(async () => {
        props.onPointerUp?.({ isTrusted: true, pointerType: "mouse" });
        await props.onClick?.({
          preventDefault: () => {},
          nativeEvent: { isTrusted: true, pointerType: "mouse", detail: 1 },
        });
      });
      expect(onDecide).toHaveBeenCalledTimes(1);
      expect(onDecide).toHaveBeenLastCalledWith(
        expect.objectContaining({
          request_id: "req-sec-1",
          decision: "allow_once",
          interaction_type: "mouse",
          is_trusted: true,
        }),
      );

      // 5. After >=750ms settle delay, trusted keyboard click succeeds!
      act(() => {
        vi.advanceTimersByTime(800);
      });
      await act(async () => {
        await props.onClick?.({
          preventDefault: () => {},
          nativeEvent: { isTrusted: true, pointerType: "", detail: 0 },
        });
      });
      expect(onDecide).toHaveBeenCalledTimes(2);
      expect(onDecide).toHaveBeenLastCalledWith(
        expect.objectContaining({
          request_id: "req-sec-1",
          decision: "allow_once",
          interaction_type: "keyboard",
          is_trusted: true,
        }),
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("renders Paired Consumers sub-tab and Autonomous pill on Activity & Alerts timeline", async () => {
    const onRevokeConsumer = vi.fn().mockResolvedValue(true);
    const autoRow: ActivityRow = {
      id: 77,
      group_key: "auto:77",
      group_title: "Autonomous HTTPS",
      requested_at: 1730000010,
      decided_at: 1730000010,
      completed_at: 1730000010,
      action: "tier1_http",
      outcome: "Succeeded",
      outcome_tone: "success",
      identity: "agent",
      project: "Keeper",
      model: null,
      chat: null,
      chat_id: null,
      vault_id: "v1",
      vault_name: "Sandbox",
      group_id: null,
      group_name: null,
      entry_id: "e1",
      entry_title: "CI Token",
      destination: "https://api.github.com",
      decision: "Autonomous",
      detail: null,
      note: null,
      token_id: null,
      scope: "tier1_http",
      http_status: 200,
      workflow_step: null,
      edit_request_id: null,
      autonomous: true,
    };

    render(
      <AccessView
        agentPaused={false}
        grants={[]}
        vaults={[
          {
            id: "v1",
            name: "Sandbox",
            database_path: "C:\\Vaults\\Sandbox.kdbx",
            key_file_path: null,
            locked: false,
            has_saved_password: true,
            entry_count: 1,
            group_count: 1,
            recycle_bin_enabled: true,
            autonomous_sandbox: true,
          },
        ]}
        consumers={[
          {
            consumer_id: "fishtank",
            allowed_exe_path: "C:\\Program Files\\Fishtank\\Fishtank.exe",
            created_at: 1730000000,
          },
        ]}
        pendingReviews={[]}
        nextPendingApprovals={[]}
        savedRules={[]}
        securityAlerts={[]}
        recentActivity={[autoRow]}
        searchQuery=""
        onSearchChange={vi.fn()}
        onResumeAgentAccess={vi.fn().mockResolvedValue(undefined)}
        onOpenReview={vi.fn().mockResolvedValue(undefined)}
        onPairConsumer={vi.fn()}
        onRevokeConsumer={onRevokeConsumer}
        onExtendGrant={vi.fn().mockResolvedValue(makeGrant())}
        onSetGrantStatus={vi.fn().mockResolvedValue(undefined)}
        onReapproveCredentials={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    fireEvent.click(screen.getByRole("tab", { name: /Paired Consumers/i }));
    expect(screen.getByText("Paired Consumers (Tier 3 Secret Fill)")).toBeTruthy();
    expect(screen.getByText("fishtank")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }), { detail: 1 });
    await waitFor(() =>
      expect(onRevokeConsumer).toHaveBeenCalledWith(
        "fishtank",
        expect.objectContaining({
          interaction_type: "pointer",
          settle_elapsed_ms: expect.any(Number),
          is_trusted: false,
        }),
      ),
    );

    fireEvent.click(screen.getByRole("tab", { name: /Activity & Alerts/i }));
    const autoPill = screen.getByText("Autonomous");
    expect(autoPill.className).toContain("autonomous");
  });

  it("renders Remote Tailscale badge and hides Always Allow Rule for remote JIT approvals", () => {
    const remoteJit: NextPendingApprovalDto = {
      request_id: "req-remote-jit-1",
      tier: "tier1_ssh",
      tier_group: "tier1",
      tier_label: "SSH broker (secret hidden)",
      summary: "Connect to Production Web Server",
      rule_preview: "Allow SSH broker use of 'Production Web Server'",
      can_always_allow: false,
      always_allow_blocked_reason: "Remote approvals allow once or for this session only.",
      vault_id: "v1",
      entry_id: "e1",
      entry_title: "Production Web Server",
      origins: ["ssh://web01.example.com:22"],
      executable_name: null,
      status: "pending",
      expires_at_unix: Math.floor(Date.now() / 1000) + 180,
      remote_return_mode: true,
      remote_source: {
        pairing_label: "dev-vm-01",
        peer_ip: "192.168.50.15",
        transport: "tailscale",
        reported_host: "dev-vm-01",
        reported_agent: "Code Agent",
      },
    };

    render(
      <AccessView
        agentPaused={false}
        grants={[]}
        pendingReviews={[]}
        nextPendingApprovals={[remoteJit]}
        savedRules={[]}
        securityAlerts={[]}
        recentActivity={[]}
        searchQuery=""
        onSearchChange={vi.fn()}
        onResumeAgentAccess={vi.fn().mockResolvedValue(undefined)}
        onOpenReview={vi.fn().mockResolvedValue(undefined)}
        onDecideNextApproval={vi.fn().mockResolvedValue(undefined)}
        onExtendGrant={vi.fn().mockResolvedValue(makeGrant())}
        onSetGrantStatus={vi.fn().mockResolvedValue(undefined)}
        onReapproveCredentials={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const remoteBadge = screen.getByRole("status", { name: "Remote request source" });
    expect(remoteBadge.textContent).toContain("Remote · Tailscale · dev-vm-01");
    expect(remoteBadge.textContent).toContain("192.168.50.15");
    expect(remoteBadge.textContent).toContain("Agent: Code Agent");
    expect(remoteBadge.textContent).not.toContain("Reported by VM: dev-vm-01");
    expect(screen.queryByRole("button", { name: "Always Allow Rule" })).toBeNull();
    expect(screen.getByRole("button", { name: "Allow Once" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Allow Session" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Deny" })).toBeTruthy();
  });
});
