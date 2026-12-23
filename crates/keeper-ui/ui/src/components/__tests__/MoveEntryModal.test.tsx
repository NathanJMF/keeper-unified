import React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MoveEntryModal } from "../MoveEntryModal";
import { VaultsView } from "../VaultsView";
import type { EntryDetail, EntryRow, GroupNode, MoveEntryOutcome, VaultSummary } from "../../types";

afterEach(() => {
  cleanup();
});

const personalVault: VaultSummary = {
  id: "vault-personal",
  name: "Personal Vault",
  database_path: "C:\\Users\\owner\\Personal.kdbx",
  key_file_path: null,
  locked: false,
  has_saved_password: true,
  entry_count: 1,
  group_count: 1,
  recycle_bin_enabled: true,
  autonomous_sandbox: false,
};

const sandboxVault: VaultSummary = {
  id: "vault-sandbox",
  name: "Agent Sandbox",
  database_path: "Z:\\SharedVault\\sandbox.kdbx",
  key_file_path: null,
  locked: false,
  has_saved_password: true,
  entry_count: 2,
  group_count: 1,
  recycle_bin_enabled: true,
  autonomous_sandbox: true,
};

const lockedVault: VaultSummary = {
  id: "vault-archive",
  name: "Cold Archive",
  database_path: "C:\\Users\\owner\\Archive.kdbx",
  key_file_path: null,
  locked: true,
  has_saved_password: false,
  entry_count: 0,
  group_count: 0,
  recycle_bin_enabled: true,
  autonomous_sandbox: false,
};

const sandboxGroups: GroupNode[] = [
  {
    id: "grp-services",
    vault_id: "vault-sandbox",
    parent_id: null,
    name: "Services",
    path: ["Services"],
    entry_count: 1,
    children: [
      {
        id: "grp-github",
        vault_id: "vault-sandbox",
        parent_id: "grp-services",
        name: "GitHub",
        path: ["Services", "GitHub"],
        entry_count: 1,
        children: [],
      },
    ],
  },
];

const sampleEntry: EntryRow = {
  id: "ent-1",
  vault_id: "vault-personal",
  group_id: "grp-p1",
  group_path: ["General"],
  title: "GitHub PAT",
  username: "demo-user",
  url: "https://github.com",
  created_at: 1764300000,
  modified_at: 1764300000,
  has_password: true,
  has_totp: true,
};

const sampleDetail: EntryDetail = {
  ...sampleEntry,
  notes: "Personal dev token",
  totp_remaining_seconds: 24,
  custom_attribute_keys: ["keeper.origins"],
  attachments: [],
  actions: [],
};

describe("MoveEntryModal & VaultsView cross-vault transfer", () => {
  it("shows autonomous warning, folder options, disabled locked vault, and submits move payload", async () => {
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    const onCancel = vi.fn();

    render(
      <MoveEntryModal
        entry={{ id: "ent-1", vault_id: "vault-personal", title: "GitHub PAT", username: "demo-user" }}
        sourceVault={personalVault}
        allVaults={[personalVault, sandboxVault, lockedVault]}
        groupsByVault={{ "vault-sandbox": sandboxGroups }}
        onCancel={onCancel}
        onConfirm={onConfirm}
      />,
    );

    // Guarded -> Autonomous warning is shown immediately because Agent Sandbox is preselected.
    expect(screen.getByText(/Moving into Autonomous Sandbox Vault/i)).toBeTruthy();

    // Locked vault option is disabled.
    const lockedOpt = screen.getByRole("option", {
      name: /Cold Archive \(Locked — unlock first\)/i,
    }) as HTMLOptionElement;
    expect(lockedOpt.disabled).toBe(true);

    // Choose nested destination folder and toggle Copy mode.
    const folderSelect = screen.getByLabelText("Destination Folder");
    fireEvent.change(folderSelect, { target: { value: "grp-github" } });
    fireEvent.click(screen.getByLabelText(/Keep a copy in/i));
    expect(screen.getByText(/Copying into Autonomous Sandbox Vault/i)).toBeTruthy();

    const submitBtn = screen.getByRole("button", { name: "Copy Entry" });
    fireEvent.click(submitBtn);

    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
    expect(onConfirm).toHaveBeenCalledWith(
      expect.objectContaining({
        source_vault_id: "vault-personal",
        entry_id: "ent-1",
        target_vault_id: "vault-sandbox",
        target_group_id: "grp-github",
        copy_only: true,
        interaction: expect.objectContaining({
          interaction_type: expect.any(String),
          settle_elapsed_ms: expect.any(Number),
        }),
      }),
    );
  });

  it("opens MoveEntryModal from VaultsView table row and closes drawer when moved", async () => {
    const moveOutcome: MoveEntryOutcome = {
      entry: { ...sampleDetail, id: "ent-moved-1", vault_id: "vault-sandbox" },
      source_vault_id: "vault-personal",
      target_vault_id: "vault-sandbox",
      copied: false,
      source_deleted: true,
      message: 'Moved "GitHub PAT" from "Personal Vault" to "Agent Sandbox".',
    };
    const onMoveEntryToVault = vi.fn().mockResolvedValue(moveOutcome);

    render(
      <VaultsView
        vault={personalVault}
        allVaults={[personalVault, sandboxVault]}
        groups={[]}
        groupsByVault={{ "vault-sandbox": sandboxGroups }}
        selectedGroup={null}
        entries={[sampleEntry]}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={vi.fn().mockResolvedValue(sampleDetail)}
        onCopyPassword={vi.fn().mockResolvedValue({
          vault_id: "vault-personal",
          entry_id: "ent-1",
          kind: "password",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-personal",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onMoveEntryToVault={onMoveEntryToVault}
      />,
    );

    // Click Move button in the inline detail pane for the auto-selected entry.
    const moveBtn = await screen.findByRole("button", { name: /Move GitHub PAT to another vault/i });
    fireEvent.click(moveBtn);
    expect(screen.getByRole("dialog", { name: /Move GitHub PAT to another vault/i })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Move Entry" }));
    await waitFor(() => expect(onMoveEntryToVault).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(screen.queryByRole("dialog", { name: /Move GitHub PAT to another vault/i })).toBeNull(),
    );
  });

  it("disables submission when all other vaults are locked and dismisses on Escape", () => {
    const onCancel = vi.fn();
    render(
      <MoveEntryModal
        entry={{ id: "ent-1", vault_id: "vault-personal", title: "GitHub PAT" }}
        sourceVault={personalVault}
        allVaults={[personalVault, lockedVault]}
        groupsByVault={{}}
        onCancel={onCancel}
        onConfirm={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    expect(screen.getByText(/All other registered vaults are currently locked/i)).toBeTruthy();
    const submitBtn = screen.getByRole("button", { name: "Move Entry" }) as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(true);

    fireEvent.keyDown(window, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("omits interaction provenance when moving Guarded -> Guarded", async () => {
    const guardedDest: VaultSummary = {
      ...sandboxVault,
      id: "vault-work",
      name: "Work Guarded",
      autonomous_sandbox: false,
    };
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    render(
      <MoveEntryModal
        entry={{ id: "ent-1", vault_id: "vault-personal", title: "GitHub PAT" }}
        sourceVault={personalVault}
        allVaults={[personalVault, guardedDest]}
        groupsByVault={{}}
        onCancel={vi.fn()}
        onConfirm={onConfirm}
      />,
    );

    expect(screen.queryByText(/Autonomous Sandbox Vault/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Move Entry" }));
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
    expect(onConfirm).toHaveBeenCalledWith(
      expect.objectContaining({
        target_vault_id: "vault-work",
        interaction: null,
      }),
    );
  });
});
