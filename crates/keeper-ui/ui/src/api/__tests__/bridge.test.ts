import { afterEach, describe, expect, it, vi } from "vitest";

const invokeMock = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => {}),
}));

import { workspaceApi } from "../bridge";

afterEach(() => {
  invokeMock.mockReset();
  delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
});

describe("workspaceApi v0.3.1 Tauri IPC contract", () => {
  it("invokes exact v0.3.1 commands with camelCase parameters matching Tauri v2", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    invokeMock.mockResolvedValue({});

    await workspaceApi.setVaultAutoUnlock("vault-1", true);
    expect(invokeMock).toHaveBeenLastCalledWith("set_vault_auto_unlock", {
      vaultId: "vault-1",
      enabled: true,
    });

    await workspaceApi.setVaultAutonomousMode("vault-1", true, "secret-pw", {
      interaction_type: "pointer",
      settle_elapsed_ms: 900,
      is_trusted: true,
    });
    expect(invokeMock).toHaveBeenLastCalledWith("set_vault_autonomous_mode", {
      vaultId: "vault-1",
      enabled: true,
      password: "secret-pw",
      interaction: {
        interaction_type: "pointer",
        settle_elapsed_ms: 900,
        is_trusted: true,
      },
    });

    await workspaceApi.setVaultAutonomousMode("vault-1", false, null);
    expect(invokeMock).toHaveBeenLastCalledWith("set_vault_autonomous_mode", {
      vaultId: "vault-1",
      enabled: false,
      password: null,
      interaction: null,
    });

    await workspaceApi.pairConsumer(
      "vault-1",
      "secret-pw",
      "fishtank",
      "C:\\Program Files\\Fishtank\\Fishtank.exe",
      {
        interaction_type: "keyboard",
        settle_elapsed_ms: 850,
        is_trusted: true,
      },
    );
    expect(invokeMock).toHaveBeenLastCalledWith("pair_consumer", {
      vaultId: "vault-1",
      password: "secret-pw",
      consumerId: "fishtank",
      allowedExePath: "C:\\Program Files\\Fishtank\\Fishtank.exe",
      interaction: {
        interaction_type: "keyboard",
        settle_elapsed_ms: 850,
        is_trusted: true,
      },
    });

    await workspaceApi.listConsumers();
    expect(invokeMock).toHaveBeenLastCalledWith("list_consumers");

    await workspaceApi.revokeConsumer("fishtank", {
      interaction_type: "pointer",
      settle_elapsed_ms: 1200,
      is_trusted: true,
    });
    expect(invokeMock).toHaveBeenLastCalledWith("revoke_consumer", {
      consumerId: "fishtank",
      interaction: {
        interaction_type: "pointer",
        settle_elapsed_ms: 1200,
        is_trusted: true,
      },
    });

    await workspaceApi.copyProtectedSecret("kpc_secret_value");
    expect(invokeMock).toHaveBeenLastCalledWith("copy_protected_secret", {
      secret: "kpc_secret_value",
    });
  });

  it("invokes exact v0.4.0 Owner Prompt Tauri commands", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    invokeMock.mockResolvedValue({});

    await workspaceApi.listPendingOwnerPrompts();
    expect(invokeMock).toHaveBeenLastCalledWith("list_pending_owner_prompts");

    await workspaceApi.submitOwnerPrompt("550e8400-e29b-41d4-a716-446655440000", {
      vault_id: "11111111-1111-4111-8111-111111111111",
      values: { username: "ops@example.com", password: "demo-password" },
    });
    expect(invokeMock).toHaveBeenLastCalledWith("submit_owner_prompt", {
      promptId: "550e8400-e29b-41d4-a716-446655440000",
      payload: {
        vault_id: "11111111-1111-4111-8111-111111111111",
        values: { username: "ops@example.com", password: "demo-password" },
      },
    });

    await workspaceApi.denyOwnerPrompt(
      "660e8400-e29b-41d4-a716-446655440001",
      "Declined by owner",
    );
    expect(invokeMock).toHaveBeenLastCalledWith("deny_owner_prompt", {
      promptId: "660e8400-e29b-41d4-a716-446655440001",
      payload: { reason: "Declined by owner" },
    });

    await workspaceApi.generateOwnerPassword();
    expect(invokeMock).toHaveBeenLastCalledWith("generate_owner_password");

    await workspaceApi.closeOwnerPromptWindow();
    expect(invokeMock).toHaveBeenLastCalledWith("close_owner_prompt_window");
  });

  it("invokes exact v0.5.0 Remote User Prompts Tauri commands", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    invokeMock.mockResolvedValue({});

    await workspaceApi.submitRemoteOwnerPrompt("550e8400-e29b-41d4-a716-446655440000", {
      values: { username: "alice@example.com", password: "demo-password" },
    });
    expect(invokeMock).toHaveBeenLastCalledWith("submit_remote_owner_prompt", {
      promptId: "550e8400-e29b-41d4-a716-446655440000",
      payload: { values: { username: "alice@example.com", password: "demo-password" } },
    });

    await workspaceApi.getRemoteReceiverStatus();
    expect(invokeMock).toHaveBeenLastCalledWith("get_remote_receiver_status");

    await workspaceApi.updateRemoteReceiver({
      enabled: true,
      owner_label: "alice",
      bind_addr: "192.168.50.10:49321",
      advertise_host: "192.168.50.10",
      allow_loopback: false,
    });
    expect(invokeMock).toHaveBeenLastCalledWith("update_remote_receiver", {
      input: {
        enabled: true,
        owner_label: "alice",
        bind_addr: "192.168.50.10:49321",
        advertise_host: "192.168.50.10",
        allow_loopback: false,
      },
    });

    await workspaceApi.createRemoteReceiverPairing("dev-vm-01");
    expect(invokeMock).toHaveBeenLastCalledWith("create_remote_receiver_pairing", {
      label: "dev-vm-01",
    });

    await workspaceApi.copyPairingUriProtected(
      "keeper-pair://v1?user=alice&url=https://192.168.50.10:49321&pin=0&token=kp_rt_test",
    );
    expect(invokeMock).toHaveBeenLastCalledWith("copy_pairing_uri_protected", {
      uri: "keeper-pair://v1?user=alice&url=https://192.168.50.10:49321&pin=0&token=kp_rt_test",
    });

    await workspaceApi.revokeRemoteReceiverPairing("pair-vm-01");
    expect(invokeMock).toHaveBeenLastCalledWith("revoke_remote_receiver_pairing", {
      id: "pair-vm-01",
    });

    await workspaceApi.listRemoteUsers();
    expect(invokeMock).toHaveBeenLastCalledWith("list_remote_users");

    await workspaceApi.addRemoteUser({
      pairing_uri: "keeper-pair://v1?user=alice&url=https://192.168.50.10:49321&pin=0&token=kp_rt_test",
      set_default: true,
    });
    expect(invokeMock).toHaveBeenLastCalledWith("add_remote_user", {
      input: {
        pairing_uri: "keeper-pair://v1?user=alice&url=https://192.168.50.10:49321&pin=0&token=kp_rt_test",
        set_default: true,
      },
    });

    await workspaceApi.removeRemoteUser("alice");
    expect(invokeMock).toHaveBeenLastCalledWith("remove_remote_user", { alias: "alice" });

    await workspaceApi.setDefaultRemoteUser("bob");
    expect(invokeMock).toHaveBeenLastCalledWith("set_default_remote_user", { alias: "bob" });

    await workspaceApi.testRemoteUser("bob");
    expect(invokeMock).toHaveBeenLastCalledWith("test_remote_user", { alias: "bob" });
  });
});
