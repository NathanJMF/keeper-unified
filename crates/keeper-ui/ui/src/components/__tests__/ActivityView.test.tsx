import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ActivityView } from "../ActivityView";
import type { ActivityRow } from "../../types";

afterEach(() => {
  cleanup();
});

function makeRow(overrides: Partial<ActivityRow>): ActivityRow {
  return {
    id: 1,
    group_key: "evt:1",
    group_title: "HTTPS Request",
    requested_at: 1764300000,
    decided_at: 1764300001,
    completed_at: 1764300002,
    action: "Use password · HTTPS",
    outcome: "Succeeded",
    outcome_tone: "success",
    identity: "codex-runner",
    project: "Keeper",
    model: "gpt-5",
    chat: "Automation",
    chat_id: "chat-1",
    vault_id: "vault-sandbox",
    vault_name: "Sandbox Vault",
    group_id: "grp-1",
    group_name: "APIs",
    entry_id: "ent-1",
    entry_title: "CI Token",
    destination: "https://api.github.com",
    decision: "Allowed by Autonomous Sandbox Vault",
    detail: null,
    note: null,
    token_id: null,
    scope: "tier1_http",
    http_status: 200,
    workflow_step: null,
    edit_request_id: null,
    ...overrides,
  };
}

describe("ActivityView autonomous badge", () => {
  it("renders an amber Autonomous pill only for activity rows with autonomous: true", () => {
    const rows: ActivityRow[] = [
      makeRow({
        id: 10,
        group_key: "evt:10",
        action: "Autonomous API Call",
        autonomous: true,
      }),
      makeRow({
        id: 11,
        group_key: "evt:11",
        action: "Manual Approved Call",
        autonomous: false,
      }),
    ];

    render(<ActivityView rows={rows} filter={{}} onFilterChange={vi.fn()} />);

    const badges = screen.getAllByText("Autonomous");
    expect(badges).toHaveLength(1);
    expect(badges[0].className).toContain("keeper-badge");
    expect(badges[0].className).toContain("autonomous");

    // Clicking the autonomous row opens Activity Details modal with Autonomous badge
    fireEvent.click(screen.getByText("Autonomous API Call"));
    expect(screen.getByText("Activity Details")).toBeTruthy();
    expect(screen.getAllByText("Autonomous").length).toBeGreaterThanOrEqual(2);
  });
});
