import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { workspaceApi } from "../../api/bridge";
import { PairedConsumersPanel } from "../PairedConsumersPanel";
import type { PairConsumerResponse, PairedConsumer, VaultSummary } from "../../types";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const sampleVaults: VaultSummary[] = [
  {
    id: "vault-1",
    name: "Agent Sandbox",
    database_path: "C:\\Users\\owner\\Sandbox.kdbx",
    key_file_path: null,
    locked: false,
    has_saved_password: true,
    entry_count: 3,
    group_count: 1,
    recycle_bin_enabled: true,
    autonomous_sandbox: true,
  },
  {
    id: "vault-2",
    name: "Personal Vault",
    database_path: "C:\\Users\\owner\\Personal.kdbx",
    key_file_path: null,
    locked: true,
    has_saved_password: false,
    entry_count: 10,
    group_count: 2,
    recycle_bin_enabled: true,
  },
];

const existingConsumers: PairedConsumer[] = [
  {
    consumer_id: "fishtank",
    allowed_exe_path: "C:\\Program Files\\Fishtank\\Fishtank.exe",
    created_at: 1764300000,
  },
];

describe("PairedConsumersPanel", () => {
  it("lists paired consumers, pairs with interaction provenance, copies via protected clipboard (never navigator.clipboard), clears secret on close, and revokes with provenance", async () => {
    const mockSecret = "kpc_super_secret_one_time_token_value_999";
    const pairResponse: PairConsumerResponse = {
      consumer_id: "fishtank-dev",
      consumer_secret: mockSecret,
      allowed_exe_path: "C:\\Tools\\FishtankDev\\Fishtank.exe",
      created_at: 1764350000,
    };
    const onPairConsumer = vi.fn().mockResolvedValue(pairResponse);
    const onRevokeConsumer = vi.fn().mockResolvedValue(true);

    const copyProtectedSpy = vi.spyOn(workspaceApi, "copyProtectedSecret").mockResolvedValue({
      vault_id: "",
      entry_id: "",
      kind: "protected_secret",
      ttl_seconds: 30,
      message: "Secret copied. Auto-clears in 30s.",
    });

    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(
      <PairedConsumersPanel
        consumers={existingConsumers}
        vaults={sampleVaults}
        onPairConsumer={onPairConsumer}
        onRevokeConsumer={onRevokeConsumer}
      />,
    );

    // Lists existing paired consumer row
    expect(screen.getByText("Paired Consumers (Tier 3 Secret Fill)")).toBeTruthy();
    expect(screen.getByText("fishtank")).toBeTruthy();
    expect(screen.getByText("C:\\Program Files\\Fishtank\\Fishtank.exe")).toBeTruthy();

    // Open Pair New Consumer modal
    fireEvent.click(screen.getByRole("button", { name: "Pair New Consumer" }));
    expect(screen.getByRole("dialog", { name: "Pair New Consumer" })).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Authorizing Vault"), {
      target: { value: "vault-1" },
    });
    fireEvent.change(screen.getByLabelText("Vault Master Password"), {
      target: { value: "master-pass-123" },
    });
    fireEvent.change(screen.getByLabelText("Consumer ID"), {
      target: { value: "fishtank-dev" },
    });
    fireEvent.change(screen.getByLabelText("Allowed Executable Path"), {
      target: { value: "C:\\Tools\\FishtankDev\\Fishtank.exe" },
    });

    // Pointer click (detail: 1) -> interaction_type: "pointer"
    fireEvent.click(screen.getByRole("button", { name: "Pair Consumer" }), { detail: 1 });

    await waitFor(() =>
      expect(onPairConsumer).toHaveBeenCalledWith(
        "vault-1",
        "master-pass-123",
        "fishtank-dev",
        "C:\\Tools\\FishtankDev\\Fishtank.exe",
        expect.objectContaining({
          interaction_type: "pointer",
          settle_elapsed_ms: expect.any(Number),
          is_trusted: false,
        }),
      ),
    );

    // One-time secret is displayed with shown-once warning and Copy button
    expect(screen.getByText(/Shown once/i)).toBeTruthy();
    expect(screen.getByTestId("consumer-secret-value").textContent).toBe(mockSecret);

    // Copy Secret MUST invoke workspaceApi.copyProtectedSecret and NEVER raw navigator.clipboard.writeText!
    fireEvent.click(screen.getByRole("button", { name: "Copy Secret" }));
    await waitFor(() => expect(copyProtectedSpy).toHaveBeenCalledWith(mockSecret));
    expect(writeText).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Copied Secret" })).toBeTruthy();

    // Dismissing clears the secret from React state and DOM
    fireEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(screen.queryByTestId("consumer-secret-value")).toBeNull();
    expect(screen.queryByText(mockSecret)).toBeNull();

    // Re-opening modal starts clean with empty password & no previous secret
    fireEvent.click(screen.getByRole("button", { name: "Pair New Consumer" }));
    expect(screen.queryByTestId("consumer-secret-value")).toBeNull();
    expect((screen.getByLabelText("Vault Master Password") as HTMLInputElement).value).toBe("");
    expect((screen.getByLabelText("Consumer ID") as HTMLInputElement).value).toBe("");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // Revoke existing consumer passes interaction provenance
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
  });

  it("captures trusted pointer vs keyboard interaction provenance and settle_elapsed_ms", async () => {
    vi.useFakeTimers();
    try {
      const pairResponse: PairConsumerResponse = {
        consumer_id: "fishtank-kb",
        consumer_secret: "kpc_kb_secret",
        allowed_exe_path: "/usr/bin/fishtank",
        created_at: 1764350000,
      };
      const onPairConsumer = vi.fn().mockResolvedValue(pairResponse);
      const onRevokeConsumer = vi.fn().mockResolvedValue(true);

      render(
        <PairedConsumersPanel
          consumers={existingConsumers}
          vaults={sampleVaults}
          onPairConsumer={onPairConsumer}
          onRevokeConsumer={onRevokeConsumer}
        />,
      );

      fireEvent.click(screen.getByRole("button", { name: "Pair New Consumer" }));
      fireEvent.change(screen.getByLabelText("Vault Master Password"), {
        target: { value: "master-pass-123" },
      });
      fireEvent.change(screen.getByLabelText("Consumer ID"), {
        target: { value: "fishtank-kb" },
      });
      fireEvent.change(screen.getByLabelText("Allowed Executable Path"), {
        target: { value: "/usr/bin/fishtank" },
      });

      // Advance >750ms after opening modal and submit via trusted keyboard event
      act(() => {
        vi.advanceTimersByTime(900);
      });
      const form = screen.getByRole("dialog", { name: "Pair New Consumer" });
      const reactPropsKey = Object.keys(form).find((k) => k.startsWith("__reactProps$"))!;
      const formProps = (
        form as unknown as Record<string, Record<string, (...args: unknown[]) => unknown>>
      )[reactPropsKey];
      await act(async () => {
        await formProps.onSubmit?.({
          preventDefault: () => {},
          nativeEvent: { isTrusted: true },
        });
      });

      expect(onPairConsumer).toHaveBeenCalledWith(
        "vault-1",
        "master-pass-123",
        "fishtank-kb",
        "/usr/bin/fishtank",
        expect.objectContaining({
          interaction_type: "keyboard",
          is_trusted: true,
        }),
      );
      const pairInteraction = onPairConsumer.mock.calls[0][4];
      expect(pairInteraction.settle_elapsed_ms).toBeGreaterThanOrEqual(850);

      fireEvent.click(screen.getByRole("button", { name: "Done" }));

      // Trusted pointer click on Revoke button
      const revokeBtn = screen.getByRole("button", { name: "Revoke" });
      const btnPropsKey = Object.keys(revokeBtn).find((k) => k.startsWith("__reactProps$"))!;
      const btnProps = (
        revokeBtn as unknown as Record<string, Record<string, (...args: unknown[]) => unknown>>
      )[btnPropsKey];
      await act(async () => {
        btnProps.onPointerUp?.({
          nativeEvent: { isTrusted: true, pointerType: "mouse" },
        });
        await btnProps.onClick?.({
          nativeEvent: { isTrusted: true, pointerType: "mouse", detail: 1 },
        });
      });

      expect(onRevokeConsumer).toHaveBeenCalledWith(
        "fishtank",
        expect.objectContaining({
          interaction_type: "pointer",
          is_trusted: true,
          settle_elapsed_ms: expect.any(Number),
        }),
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("renders distinct Autonomous Only and All Vaults scope badges with tooltips and one-click revoke", async () => {
    const scopedConsumers: PairedConsumer[] = [
      {
        consumer_id: "fishtank-auto",
        allowed_exe_path: "/usr/bin/fishtank",
        created_at: 1764400000,
        scope: "autonomous_only",
      },
      {
        consumer_id: "fishtank-owner",
        allowed_exe_path: "C:\\Program Files\\Fishtank\\Fishtank.exe",
        created_at: 1764300000,
        scope: "all_vaults",
      },
      {
        consumer_id: "legacy-consumer",
        allowed_exe_path: "/opt/legacy/app",
        created_at: 1764200000,
      },
    ];
    const onPairConsumer = vi.fn();
    const onRevokeConsumer = vi.fn().mockResolvedValue(true);

    render(
      <PairedConsumersPanel
        consumers={scopedConsumers}
        vaults={sampleVaults}
        onPairConsumer={onPairConsumer}
        onRevokeConsumer={onRevokeConsumer}
      />,
    );

    const autoBadge = screen.getByTestId("consumer-scope-fishtank-auto");
    expect(autoBadge.textContent).toBe("Autonomous Only");
    expect(autoBadge.className).toContain("autonomous");
    expect(autoBadge.getAttribute("title")).toMatch(/auto-paired/i);
    expect(autoBadge.getAttribute("title")).toMatch(/autonomous sandbox vaults/i);
    expect(screen.getByText(/Auto-paired · autonomous sandbox vaults only/i)).toBeTruthy();

    const ownerBadge = screen.getByTestId("consumer-scope-fishtank-owner");
    expect(ownerBadge.textContent).toBe("All Vaults");
    expect(ownerBadge.className).toContain("accent");
    expect(ownerBadge.getAttribute("title")).toMatch(/any unlocked vault/i);

    // Omitted scope defaults to All Vaults for backward compatibility
    const legacyBadge = screen.getByTestId("consumer-scope-legacy-consumer");
    expect(legacyBadge.textContent).toBe("All Vaults");
    expect(legacyBadge.className).toContain("accent");

    // One-click Revoke remains available for Autonomous Only consumers
    const revokeButtons = screen.getAllByRole("button", { name: "Revoke" });
    expect(revokeButtons).toHaveLength(3);
    fireEvent.click(revokeButtons[0], { detail: 1 });
    await waitFor(() =>
      expect(onRevokeConsumer).toHaveBeenCalledWith(
        "fishtank-auto",
        expect.objectContaining({
          interaction_type: "pointer",
        }),
      ),
    );
  });
});
