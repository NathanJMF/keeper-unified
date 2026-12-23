import type {
  AccessSettingsDto,
  ActivityFilter,
  ActivityRow,
  AddPairedRemoteUserInput,
  AgentStatusDto,
  ClientIntegrationInstallResult,
  ClipboardCopyReceipt,
  CreatedRemotePairingDto,
  CreateEntryInput,
  CreateGroupInput,
  DenyOwnerPromptPayload,
  EntryDetail,
  EntryRow,
  GrantRow,
  GrantStatus,
  GroupNode,
  MoveEntryOutcome,
  MoveEntryToVaultInput,
  NextApprovalDecisionInput,
  NextApprovalDecisionOutcome,
  NextPendingApprovalDto,
  OwnerPromptDto,
  OwnerPromptsSnapshotDto,
  PairConsumerResponse,
  PairedConsumer,
  PairedRemoteUserDto,
  PendingReviewItem,
  RemotePromptSourceDto,
  RemoteReceiverStatusDto,
  RemoteUserTestResultDto,
  ReviewDecisionInput,
  ReviewDecisionOutcome,
  SavedRuleDto,
  SettingsUpdateDto,
  SubmitOwnerPromptPayload,
  SubmitRemoteOwnerPromptPayload,
  TrustedUiInteraction,
  UpdateApplyOutcome,
  UpdateCheckOutcome,
  UpdateEntryInput,
  UpdateRemoteReceiverInput,
  VaultSummary,
} from "../types";
import { generateStrongPassword24 } from "../utils/ownerPrompt";

function getDemoQueryParams(): URLSearchParams | null {
  if (typeof window === "undefined" || !window.location?.search) return null;
  return new URLSearchParams(window.location.search);
}

function makeDemoTailscaleSource(): RemotePromptSourceDto {
  return {
    pairing_label: "dev-vm-01",
    peer_ip: "192.168.50.15",
    transport: "tailscale",
    reported_host: "dev-vm-01",
    reported_agent: "Code Agent",
  };
}

function makeDemoVaultPrompt(nowMs: number, remoteTailscale = false): OwnerPromptDto {
  return {
    id: "550e8400-e29b-41d4-a716-446655440000",
    kind: "vault_credential",
    title: "Cloud Hosting Account",
    reason: "Needed to deploy the staging server via API.",
    caller_label: remoteTailscale ? "Code Agent" : "MCP Agent",
    allowed_origins: ["https://app.example.com:443/"],
    created_at_epoch_ms: nowMs - 5_000,
    expires_at_epoch_ms: nowMs + 295_000,
    remaining_sec: 295,
    vault_credential: {
      group_path: "Business/Hosting",
      url: "https://app.example.com",
      fields: ["username", "password", "totp"],
      preferred_vault_id: "vault-main",
    },
    ephemeral: null,
    remote_source: remoteTailscale ? makeDemoTailscaleSource() : null,
    remote_return_mode: remoteTailscale,
  };
}

function makeDemoEphemeralPrompt(nowMs: number, remoteTailscale = false): OwnerPromptDto {
  return {
    id: "660e8400-e29b-41d4-a716-446655440001",
    kind: "ephemeral_secret",
    title: "Logging into Cloud Hosting",
    reason: "Enter the verification code, PIN, sudo password, recovery code, or temporary token needed to finish signing in.",
    caller_label: remoteTailscale ? "Code Agent" : "MCP Agent",
    allowed_origins: ["https://app.example.com:443/"],
    created_at_epoch_ms: nowMs - 5_000,
    expires_at_epoch_ms: nowMs + 178_000,
    remaining_sec: 178,
    vault_credential: null,
    ephemeral: {
      secret_kind: "otp",
      ttl_sec: 120,
      consumer_id: "fish",
    },
    remote_source: remoteTailscale ? makeDemoTailscaleSource() : null,
    remote_return_mode: remoteTailscale,
  };
}

function makeDemoRemoteJitApproval(remoteTailscale = false): NextPendingApprovalDto {
  return {
    request_id: "next-req-ssh-01",
    tier: "tier1_ssh",
    tier_group: "tier1",
    tier_label: "SSH broker (secret hidden)",
    summary: "Connect to Production Web Server on web01.example.com",
    rule_preview:
      "Allow SSH broker (secret hidden) use of 'Production Web Server' to ssh://web01.example.com:22",
    can_always_allow: !remoteTailscale,
    always_allow_blocked_reason: remoteTailscale
      ? "Remote approvals allow once or for this session only."
      : null,
    vault_id: "vault-main",
    entry_id: "ent-prod-server",
    entry_title: "Production Web Server",
    origins: ["ssh://web01.example.com:22"],
    executable_name: null,
    consumer_id: null,
    status: "pending",
    expires_at_unix: Math.floor(Date.now() / 1000) + 180,
    remote_source: remoteTailscale ? makeDemoTailscaleSource() : null,
    remote_return_mode: remoteTailscale,
  };
}

export class BrowserMockBackend {
  private nowSecs = Math.floor(Date.now() / 1000);
  private desktopLocked = false;
  private activeReviewId: string | null = null;
  private decidedIds = new Set<string>();
  private notice: string | null = null;
  private clipboardClearAt: number | null = null;
  private ownerPrompts: OwnerPromptDto[] = [];
  private demoConflictMode = false;

  private remoteReceiver: RemoteReceiverStatusDto = {
    enabled: true,
    running: true,
    paused: false,
    owner_label: "alice",
    bind_addr: "192.168.50.10:49321",
    advertise_host: "192.168.50.10",
    port: 49321,
    allow_loopback: false,
    cert_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    pairings: [
      {
        id: "pair-vm-01",
        label: "dev-vm-01",
        created_at: "2026-12-20T14:30:00Z",
      },
    ],
    last_error: null,
  };

  private remoteUsers: PairedRemoteUserDto[] = [
    {
      alias: "alice",
      display_name: "Alice Desktop",
      endpoint_url: "https://192.168.50.10:49321",
      cert_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      is_default: true,
      allow_loopback: false,
      created_at: "2026-12-20T14:32:00Z",
    },
    {
      alias: "bob",
      display_name: "Bob Workstation",
      endpoint_url: "https://192.168.50.12:49321",
      cert_sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      is_default: false,
      allow_loopback: false,
      created_at: "2026-12-21T09:15:00Z",
    },
  ];

  constructor() {
    this.applyDemoQueryFixtures();
  }

  private applyDemoQueryFixtures(): void {
    const params = getDemoQueryParams();
    if (!params) return;

    const demoView = params.get("view");
    if (demoView === "locked") {
      for (const v of this.vaults) {
        v.locked = true;
      }
    } else if (demoView === "unlocked") {
      for (const v of this.vaults) {
        v.locked = false;
      }
    }

    const demoSidebar = params.get("demoSidebar");
    if (demoSidebar === "wrapper") {
      const existing = this.groupsByVault["vault-main"] ?? [];
      const rewrap = (nodes: GroupNode[], parentId: string, prefix: string[]): GroupNode[] =>
        nodes.map((node) => {
          const nextPath = [...prefix, node.name];
          return {
            ...node,
            parent_id: parentId,
            path: nextPath,
            children: rewrap(node.children, node.id, nextPath),
          };
        });
      this.groupsByVault["vault-main"] = [
        {
          id: "grp-main-root-wrapper",
          vault_id: "vault-main",
          parent_id: null,
          name: "Root",
          path: ["Root"],
          entry_count: 0,
          children: rewrap(existing, "grp-main-root-wrapper", ["Root"]),
        },
      ];
    }

    const demoPrompt = params.get("demoPrompt");
    const demoRemote = params.get("demoRemote") === "tailscale";
    const nowMs = Date.now();
    if (demoPrompt === "vault" || demoPrompt === "validation") {
      this.ownerPrompts = [makeDemoVaultPrompt(nowMs, demoRemote)];
    } else if (demoPrompt === "ephemeral") {
      this.ownerPrompts = [makeDemoEphemeralPrompt(nowMs, demoRemote)];
    } else if (demoPrompt === "approve") {
      this.ownerPrompts = [];
      this.nextPendingApprovals = [makeDemoRemoteJitApproval(demoRemote)];
    } else if (demoPrompt === "conflict") {
      this.demoConflictMode = true;
      this.ownerPrompts = [makeDemoEphemeralPrompt(nowMs, demoRemote)];
    } else if (demoPrompt === "multi") {
      this.ownerPrompts = [
        makeDemoEphemeralPrompt(nowMs, demoRemote),
        makeDemoVaultPrompt(nowMs, demoRemote),
      ];
    } else if (demoPrompt === "locked") {
      for (const v of this.vaults) {
        v.locked = true;
      }
      this.ownerPrompts = [makeDemoVaultPrompt(nowMs, demoRemote)];
    }
  }

  private nextPendingApprovals: NextPendingApprovalDto[] = [
    {
      request_id: "next-req-tier1-01",
      tier: "tier1_proxy",
      tier_group: "tier1",
      tier_label: "Proxy-only (secret hidden)",
      summary: "Run git push via Tier 1 proxy using 'GitHub Release Token' to https://api.github.com",
      rule_preview:
        "Allow Proxy-only (secret hidden) use of 'GitHub Release Token' to https://api.github.com via 'git'",
      can_always_allow: true,
      always_allow_blocked_reason: null,
      vault_id: "vault-main",
      entry_id: "ent-github-pat",
      entry_title: "GitHub Release Token",
      origins: ["https://api.github.com"],
      executable_name: "git",
      status: "pending",
      expires_at_unix: Math.floor(Date.now() / 1000) + 300,
      remote_source: null,
      remote_return_mode: false,
    },
    {
      request_id: "next-req-tier2-02",
      tier: "tier2_run",
      tier_group: "tier2",
      tier_label: "Command Runner (process receives secret, output redacted)",
      summary: "Run psql with PGPASSWORD from 'Staging Postgres Admin'",
      rule_preview:
        "Allow Command Runner (process receives secret, output redacted) use of 'Staging Postgres Admin' via 'psql'",
      can_always_allow: true,
      always_allow_blocked_reason: null,
      vault_id: "vault-sandbox",
      entry_id: "ent-sb-api",
      entry_title: "Staging API Token",
      origins: [],
      executable_name: "psql",
      status: "pending",
      expires_at_unix: Math.floor(Date.now() / 1000) + 300,
      remote_source: null,
      remote_return_mode: false,
    },
  ];

  private savedRules: SavedRuleDto[] = [
    {
      id: "rule-demo-01",
      vault_uuid: "vault-main",
      entry_uuid: "ent-github-pat",
      entry_title: "GitHub Release Token",
      tier: "tier1_http",
      tier_group: "tier1",
      tier_label: "HTTPS-only (secret hidden)",
      origins: ["https://api.github.com"],
      executable_name: null,
      created_at: Math.floor(Date.now() / 1000) - 86400,
      enabled: true,
      summary:
        "Allow HTTPS-only (secret hidden) use of 'GitHub Release Token' to https://api.github.com",
    },
  ];

  private securityAlerts: ActivityRow[] = [
    {
      id: 901,
      group_key: "alert:exfil_blocked:901",
      group_title: "Security Alert · Exfiltration Blocked",
      requested_at: Math.floor(Date.now() / 1000) - 180,
      decided_at: Math.floor(Date.now() / 1000) - 180,
      completed_at: Math.floor(Date.now() / 1000) - 180,
      action: "exfil_blocked",
      outcome: "Alert",
      outcome_tone: "failure",
      identity: "code-agent",
      project: "Keeper",
      model: "assistant",
      chat: "Release Check",
      chat_id: "chat-sec-1",
      vault_id: "vault-main",
      vault_name: "Main Vault",
      group_id: "grp-business",
      group_name: "Business",
      entry_id: "ent-github-pat",
      entry_title: "GitHub Release Token",
      destination: "https://unapproved.example/leak",
      decision: "Security Alert",
      detail: "Blocked placeholder exfiltration attempt to unapproved origin (403 Forbidden).",
      note: null,
      token_id: null,
      scope: "tier1_proxy",
      http_status: 403,
      workflow_step: null,
      edit_request_id: null,
      security_alert: "exfil_blocked",
    },
    {
      id: 902,
      group_key: "alert:redaction_triggered:902",
      group_title: "Security Alert · Output Redacted",
      requested_at: Math.floor(Date.now() / 1000) - 420,
      decided_at: Math.floor(Date.now() / 1000) - 420,
      completed_at: Math.floor(Date.now() / 1000) - 420,
      action: "redaction_triggered",
      outcome: "Alert",
      outcome_tone: "warning",
      identity: "code-agent",
      project: "Keeper",
      model: "assistant",
      chat: "Staging Deploy",
      chat_id: "chat-sec-2",
      vault_id: "vault-sandbox",
      vault_name: "Agent Sandbox",
      group_id: "grp-sb-apis",
      group_name: "Cloud & APIs",
      entry_id: "ent-sb-api",
      entry_title: "Staging API Token",
      destination: "psql",
      decision: "Security Alert",
      detail: "Streaming redactor scrubbed 1 secret match from Tier 2 stdout.",
      note: null,
      token_id: null,
      scope: "tier2_run",
      http_status: null,
      workflow_step: null,
      edit_request_id: null,
      security_alert: "redaction_triggered",
    },
  ];

  private consumers: PairedConsumer[] = [
    {
      consumer_id: "fish",
      allowed_exe_path: "C:\\Program Files\\Fish\\fish.exe",
      created_at: Math.floor(Date.now() / 1000) - 7200,
      scope: "all_vaults",
    },
  ];

  private vaults: VaultSummary[] = [
    {
      id: "vault-main",
      name: "Main Vault",
      database_path: "C:\\Users\\alice\\Documents\\Keeper\\Main.kdbx",
      key_file_path: null,
      locked: false,
      has_saved_password: true,
      entry_count: 6,
      group_count: 5,
      recycle_bin_enabled: true,
      auto_unlock_on_startup: true,
      autonomous_sandbox: false,
      startup_unlock_status: "unlocked",
    },
    {
      id: "vault-sandbox",
      name: "Agent Sandbox",
      database_path: "C:\\Users\\alice\\Documents\\Keeper\\Sandbox.kdbx",
      key_file_path: null,
      locked: false,
      has_saved_password: true,
      entry_count: 2,
      group_count: 2,
      recycle_bin_enabled: true,
      auto_unlock_on_startup: true,
      autonomous_sandbox: true,
      startup_unlock_status: "unlocked",
    },
  ];

  private groupsByVault: Record<string, GroupNode[]> = {
    "vault-main": [
      {
        id: "grp-business",
        vault_id: "vault-main",
        parent_id: null,
        name: "Business",
        path: ["Business"],
        entry_count: 1,
        children: [
          {
            id: "grp-business-clients",
            vault_id: "vault-main",
            parent_id: "grp-business",
            name: "Client Sites",
            path: ["Business", "Client Sites"],
            entry_count: 1,
            children: [],
          },
        ],
      },
      {
        id: "grp-domains",
        vault_id: "vault-main",
        parent_id: null,
        name: "Domains & Hosting",
        path: ["Domains & Hosting"],
        entry_count: 3,
        children: [],
      },
      {
        id: "grp-family",
        vault_id: "vault-main",
        parent_id: null,
        name: "Family",
        path: ["Family"],
        entry_count: 1,
        children: [],
      },
    ],
    "vault-sandbox": [
      {
        id: "grp-sb-apis",
        vault_id: "vault-sandbox",
        parent_id: null,
        name: "Cloud & APIs",
        path: ["Cloud & APIs"],
        entry_count: 1,
        children: [],
      },
      {
        id: "grp-sb-deploy",
        vault_id: "vault-sandbox",
        parent_id: null,
        name: "Deploy Keys",
        path: ["Deploy Keys"],
        entry_count: 1,
        children: [],
      },
    ],
  };

  private entryDetails: Record<string, EntryDetail> = {
    "ent-cloud-host": {
      id: "ent-cloud-host",
      vault_id: "vault-main",
      group_id: "grp-domains",
      group_path: ["Domains & Hosting"],
      title: "Cloud Hosting",
      username: "ops@app.example.com",
      url: "https://app.example.com",
      notes: "Primary production cloud console account.",
      created_at: this.nowSecs - 86400 * 42,
      modified_at: this.nowSecs - 3600 * 2,
      has_password: true,
      has_totp: true,
      totp_remaining_seconds: 24,
      custom_attribute_keys: ["environment"],
      attachments: [],
      actions: [],
      keeper_origins: ["https://app.example.com"],
      keeper_tier: "broker",
    },
    "ent-github-pat": {
      id: "ent-github-pat",
      vault_id: "vault-main",
      group_id: "grp-business",
      group_path: ["Business"],
      title: "GitHub Release Token",
      username: "release-bot",
      url: "https://api.github.com",
      notes: "Scoped release publishing credential for CI builds.",
      created_at: this.nowSecs - 86400 * 42,
      modified_at: this.nowSecs - 3600 * 5,
      has_password: true,
      has_totp: true,
      totp_remaining_seconds: 19,
      custom_attribute_keys: ["org", "scope_tier"],
      attachments: ["release-policy.json"],
      actions: [
        {
          id: "publish-release",
          name: "Publish Release",
          kind_label: "HTTPS Bearer Token",
          destination: "https://api.github.com/repos/example-org/example-app/releases",
          enabled: true,
        },
      ],
      keeper_origins: ["https://api.github.com"],
      keeper_tier: "proxy",
    },
    "ent-client-portal": {
      id: "ent-client-portal",
      vault_id: "vault-main",
      group_id: "grp-business-clients",
      group_path: ["Business", "Client Sites"],
      title: "Acme Client Portal",
      username: "admin@portal.example.com",
      url: "https://portal.example.com",
      notes: "Client staging administration login.",
      created_at: this.nowSecs - 86400 * 20,
      modified_at: this.nowSecs - 86400 * 4,
      has_password: true,
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
    },
    "ent-dns-panel": {
      id: "ent-dns-panel",
      vault_id: "vault-main",
      group_id: "grp-domains",
      group_path: ["Domains & Hosting"],
      title: "Cloudflare DNS",
      username: "domains@example.com",
      url: "https://dash.cloudflare.com",
      notes: "DNS zone administration.",
      created_at: this.nowSecs - 86400 * 60,
      modified_at: this.nowSecs - 86400 * 3,
      has_password: true,
      has_totp: true,
      totp_remaining_seconds: 17,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
      keeper_origins: ["https://dash.cloudflare.com"],
    },
    "ent-prod-server": {
      id: "ent-prod-server",
      vault_id: "vault-main",
      group_id: "grp-domains",
      group_path: ["Domains & Hosting"],
      title: "Production Web Server",
      username: "deploy",
      url: "ssh://web01.example.com:22",
      notes: "Primary production web server SSH login.",
      created_at: this.nowSecs - 86400 * 90,
      modified_at: this.nowSecs - 86400 * 2,
      has_password: true,
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: ["environment"],
      attachments: ["web01_ed25519.pub"],
      actions: [],
    },
    "ent-file-share": {
      id: "ent-file-share",
      vault_id: "vault-main",
      group_id: "grp-family",
      group_path: ["Family"],
      title: "Family File Share",
      username: "family-admin",
      url: "https://files.example.com",
      notes: "Protected personal family document share.",
      created_at: this.nowSecs - 86400 * 120,
      modified_at: this.nowSecs - 86400 * 10,
      has_password: true,
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
      agent_denied: true,
    },
    "ent-sb-api": {
      id: "ent-sb-api",
      vault_id: "vault-sandbox",
      group_id: "grp-sb-apis",
      group_path: ["Cloud & APIs"],
      title: "Staging API Token",
      username: "ci-bot",
      url: "https://api.staging.example.com",
      notes: "Isolated staging token for autonomous agent tests.",
      created_at: this.nowSecs - 86400 * 14,
      modified_at: this.nowSecs - 3600,
      has_password: true,
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: ["environment"],
      attachments: [],
      actions: [],
      keeper_origins: ["https://api.staging.example.com"],
      keeper_tier: "broker",
    },
    "ent-sb-ssh": {
      id: "ent-sb-ssh",
      vault_id: "vault-sandbox",
      group_id: "grp-sb-deploy",
      group_path: ["Deploy Keys"],
      title: "Build Runner SSH Key",
      username: "runner",
      url: "ssh://runner.staging.example.com:22",
      notes: "Isolated staging runner SSH credential.",
      created_at: this.nowSecs - 86400 * 10,
      modified_at: this.nowSecs - 7200,
      has_password: true,
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
    },
  };

  private grants: GrantRow[] = [
    {
      id: "grant-active-01",
      status: "active",
      display_status: "Active",
      identity: "code-agent",
      project: "Keeper",
      model: "assistant",
      chat: "Release Verification",
      requested_at: this.nowSecs - 14400,
      last_used_at: this.nowSecs - 320,
      expires_at: this.nowSecs + 86400 * 2 + 3600 * 18,
      lifespan_label: "2d 18h",
      expiring_soon: false,
      credential_changed: false,
      workflow_name: null,
      can_extend: true,
      pending_review_id: null,
      pending_review_kind: null,
      scopes: [
        {
          id: "scope-a-1",
          vault_id: "vault-main",
          vault_name: "Main Vault",
          vault_locked: false,
          target_kind: "entry",
          target_id: "ent-github-pat",
          resource_path: ["Main Vault", "Business", "GitHub Release Token"],
          permissions: [
            "Entry Metadata",
            "Username",
            "Use Password in HTTPS Requests",
          ],
          uses: ["https"],
          origins: ["https://api.github.com:443/"],
          edits: [],
          credential_changed: false,
        },
      ],
    },
  ];

  private pendingReviews: PendingReviewItem[] = [];

  private activity: ActivityRow[] = [
    {
      id: 105,
      group_key: "use:grant-active-01:github",
      group_title: "Use password · GitHub Release Token",
      requested_at: this.nowSecs - 320,
      decided_at: this.nowSecs - 318,
      completed_at: this.nowSecs - 317,
      action: "Use password · HTTPS Bearer Token",
      outcome: "Succeeded",
      outcome_tone: "success",
      identity: "code-agent",
      project: "Keeper",
      model: "assistant",
      chat: "Release Verification",
      chat_id: "chat-991a",
      vault_id: "vault-main",
      vault_name: "Main Vault",
      group_id: "grp-business",
      group_name: "Business",
      entry_id: "ent-github-pat",
      entry_title: "GitHub Release Token",
      destination: "https://api.github.com/repos/example-org/example-app/releases",
      decision: "Auto-approved by token scope",
      detail: null,
      note: "Checking latest release tag.",
      token_id: "grant-active-01",
      scope: "https",
      http_status: 200,
      workflow_step: null,
      edit_request_id: null,
    },
    {
      id: 104,
      group_key: "auto:sb-api",
      group_title: "Autonomous HTTPS · Staging API Token",
      requested_at: this.nowSecs - 980,
      decided_at: this.nowSecs - 975,
      completed_at: this.nowSecs - 974,
      action: "Use password · HTTPS API",
      outcome: "Succeeded",
      outcome_tone: "success",
      identity: "code-agent",
      project: "Keeper",
      model: "assistant",
      chat: "Staging Smoke Test",
      chat_id: "chat-992b",
      vault_id: "vault-sandbox",
      vault_name: "Agent Sandbox",
      group_id: "grp-sb-apis",
      group_name: "Cloud & APIs",
      entry_id: "ent-sb-api",
      entry_title: "Staging API Token",
      destination: "https://api.staging.example.com/health",
      decision: "Allowed by Autonomous Sandbox Vault",
      detail: null,
      note: "Verifying staging API health.",
      token_id: null,
      scope: "tier1_http",
      http_status: 200,
      workflow_step: null,
      edit_request_id: null,
      autonomous: true,
    },
  ];

  private settings: AccessSettingsDto = this.createInitialSettings();

  private createInitialSettings(): AccessSettingsDto {
    const mcpCmd = "C:\\Program Files\\Keeper\\keeper-connect.exe";
    const s: AccessSettingsDto = {
      request_popups: true,
      agent_paused: false,
      review_usage: false,
      review_actions: ["use_ssh", "use_ssh_sftp"],
      review_results: true,
      auto_approve_guest_actions: [],
      auto_approve_scoped_actions: [],
      token_auto_approval_acknowledged: false,
      auto_approve_tokens: false,
      auto_approve_token_changes: false,
      auto_approve_token_extensions: false,
      auto_approve_extended_lifespans: false,
      auto_approve_token_credential_uses: false,
      auto_approve_token_rotations: false,
      auto_approve_released_entry_restores: false,
      auto_approve_expanded_scoped_actions: false,
      auto_approve_unscoped_edits: false,
      auto_approve_tier2: false,
      auto_lock_idle_minutes: null,
      lock_on_sleep: false,
      allow_owner_prompts: true,
      autofill_totp: true,
      token_lifespan_days: 3,
      retention_days: 30,
      start_on_startup: true,
      start_unlocked: true,
      unlock_on_desktop_unlock: false,
      resume_on_desktop_unlock: true,
      action_options: [],
      guest_options: [],
      scoped_options: [],
      token_danger_options: [],
      skill_path: "C:\\Program Files\\Keeper\\skills\\SKILL.md",
      mcp_command: mcpCmd,
      mcp_json_snippet: JSON.stringify(
        { mcpServers: { keeper: { command: mcpCmd, args: [] } } },
        null,
        2,
      ),
      codex_toml_snippet: `[mcp_servers.keeper]\ncommand = ${JSON.stringify(mcpCmd)}\nargs = []`,
      vscode_mcp_json_snippet: JSON.stringify(
        { servers: { keeper: { type: "stdio", command: mcpCmd, args: [] } } },
        null,
        2,
      ),
      agent_clients: [
        {
          id: "antigravity",
          key: "antigravity",
          label: "Antigravity",
          skill_path: "%USERPROFILE%\\.gemini\\config\\skills\\keeper\\SKILL.md",
          mcp_path: "%USERPROFILE%\\.gemini\\config\\mcp_config.json",
          installed: true,
          configured: true,
          skill_installed: true,
          mcp_configured: true,
        },
        {
          id: "codex",
          key: "codex",
          label: "Codex",
          skill_path: "%USERPROFILE%\\.codex\\skills\\keeper\\SKILL.md",
          mcp_path: "%USERPROFILE%\\.codex\\config.toml",
          installed: true,
          configured: false,
          skill_installed: false,
          mcp_configured: false,
        },
        {
          id: "claude",
          key: "claude",
          label: "Claude Code",
          skill_path: "%USERPROFILE%\\.claude\\skills\\keeper\\SKILL.md",
          mcp_path: "%USERPROFILE%\\.claude.json",
          installed: false,
          configured: false,
          skill_installed: false,
          mcp_configured: false,
        },
        {
          id: "vscode",
          key: "vscode",
          label: "VS Code",
          skill_path: "%USERPROFILE%\\.copilot\\skills\\keeper\\SKILL.md",
          mcp_path: "%APPDATA%\\Code\\User\\mcp.json",
          installed: true,
          configured: false,
          skill_installed: false,
          mcp_configured: false,
        },
      ],
    };
    this.syncOptions(s);
    return s;
  }

  private syncOptions(s: AccessSettingsDto) {
    const master = !s.review_usage;
    const actionDefs: [string, string, string | null][] = [
      ["list_vaults", "Vaults - List", null],
      ["create_group", "Groups - Create", null],
      ["list_entries", "Groups and Entries - Read", null],
      ["rename_group", "Groups - Update Name", null],
      ["move_group", "Groups - Move", null],
      ["recycle_group", "Groups - Delete (Move to Recycle Bin)", null],
      ["create_entry", "Entries - Create", null],
      ["update_entry", "Entries - Update", null],
      ["move_entry", "Entries - Move", null],
      ["recycle_entry", "Entries - Delete (Move to Recycle Bin)", null],
      ["use_https", "Passwords - HTTPS Requests", null],
      ["use_local_command", "Passwords - Local Commands", null],
      ["use_networked_command", "Passwords - Networked Commands", null],
      ["use_browser", "Passwords - Browser Sign-ins", null],
      ["use_ssh", "Passwords - SSH Commands", null],
      ["use_ssh_sftp", "Passwords - SSH File Transfers", null],
      ["replace_password", "Passwords - Replace", null],
    ];
    s.action_options = actionDefs.map(([key, label, description]) => ({
      key,
      label,
      description,
      enabled: !s.review_actions.includes(key),
      available: master,
    }));
    s.action_options.push({
      key: "read_results",
      label: "Results - Read",
      description: "Trust the approved endpoint and requested fields when releasing results.",
      enabled: !s.review_results,
      available: master,
    });
    s.guest_options = [
      {
        key: "console_open",
        label: "Guest Consoles - Open and Reconnect",
        description: "Allow an agent to reuse a connection you approved for a limited time.",
        enabled: s.auto_approve_guest_actions.includes("console_open"),
        available: master,
      },
      {
        key: "guest_run",
        label: "Guest Commands - Run",
        description: "Allow another command at an endpoint you approved for a limited time.",
        enabled: s.auto_approve_guest_actions.includes("guest_run"),
        available: master,
      },
    ];
    const httpsAuto = master && !s.review_actions.includes("use_https");
    const sshAuto =
      master && (!s.review_actions.includes("use_ssh") || !s.review_actions.includes("use_ssh_sftp"));
    const resultsAuto = master && !s.review_results;
    const scopedDefs: [string, string, string, boolean][] = [
      ["tls_first_pin", "TLS Certificates - First Use", "Accept the agent's first fingerprint for an approved destination when the server presents it.", httpsAuto],
      ["tls_cert_repin", "TLS Certificates - Accept Changed Fingerprint", "Replace a previously trusted fingerprint when an approved destination presents a new certificate.", httpsAuto],
      ["ssh_first_pin", "SSH Host Keys - First Use", "Accept the first verified SSH host key fingerprint for an approved destination.", sshAuto],
      ["ssh_key_repin", "SSH Host Keys - Accept Changed Key", "Replace a previously trusted SSH host key when an approved host presents a new key.", sshAuto],
      ["ssh_reuse", "SSH Connections - Reuse Window", "Allow reusing an approved SSH destination within the requested window without prompting on each command.", master],
      ["https_write_once", "HTTPS - One-Time Writes", "Allow writes already covered by the token's HTTPS permission.", httpsAuto && resultsAuto],
      ["workflow", "Workflows - Run", "Allow exact workflows whose steps and pinned destination are already covered.", httpsAuto && resultsAuto],
      ["guest_first_use", "Guest Connections - First Use", "Start a scoped guest command or console at a trusted endpoint when its switch is on.", httpsAuto && resultsAuto],
      ["provision_account", "Accounts - Provision", "Send a scoped account credential in an approved admin write to a trusted HTTPS destination.", httpsAuto && resultsAuto],
    ];
    s.scoped_options = scopedDefs.map(([key, label, description, available]) => ({
      key,
      label,
      description,
      enabled: s.auto_approve_scoped_actions.includes(key),
      available,
    }));
    const tokenReady = master && s.token_auto_approval_acknowledged;
    const dangerDefs: [keyof AccessSettingsDto, string][] = [
      ["auto_approve_tokens", "Access Tokens - Create"],
      ["auto_approve_token_changes", "Access Tokens - Update Permissions"],
      ["auto_approve_token_extensions", "Access Tokens - Extend Life Span"],
      ["auto_approve_extended_lifespans", "Access Tokens - Extensions Beyond Default Life Span"],
      ["auto_approve_token_credential_uses", "Access Tokens - Credential Uses"],
      ["auto_approve_token_rotations", "Access Tokens - Re-Approve Rotated Passwords"],
      ["auto_approve_released_entry_restores", "Access Tokens - Restore Released Entries"],
      ["auto_approve_expanded_scoped_actions", "Access Tokens - Expand Scoped Actions"],
      ["auto_approve_unscoped_edits", "Vault Edits - Outside Token Permissions"],
    ];
    s.token_danger_options = dangerDefs.map(([key, label]) => ({
      key: String(key),
      label,
      description: null,
      enabled: Boolean(s[key]),
      available: tokenReady,
    }));
  }

  async getStatus(): Promise<AgentStatusDto> {
    const now = Math.floor(Date.now() / 1000);
    const clip = this.clipboardClearAt && this.clipboardClearAt > now ? this.clipboardClearAt - now : null;
    if (clip === null) {
      this.clipboardClearAt = null;
    }
    return {
      agent_paused: this.settings.agent_paused,
      broker_enabled: true,
      desktop_locked: this.desktopLocked,
      session_lock_state: this.desktopLocked ? "locked" : "unlocked",
      session_lock_unavailable: false,
      idle_auto_lock_minutes: this.settings.auto_lock_idle_minutes ?? null,
      auto_approve_enabled: !this.settings.review_usage,
      pending_count: this.pendingReviews.length + this.nextPendingApprovals.length,
      next_pending_count: this.nextPendingApprovals.length,
      security_alert_count: this.securityAlerts.length,
      active_token_count: this.grants.filter((g) => g.status === "active").length,
      unlocked_vault_count: this.vaults.filter((v) => !v.locked).length,
      total_vault_count: this.vaults.length,
      clipboard_clear_in_secs: clip,
      notice: this.notice,
      tray_tooltip: `Keeper — ${this.settings.agent_paused ? "Agent access paused" : "Agent access active"}`,
    };
  }

  async listVaults(): Promise<VaultSummary[]> {
    return this.vaults.map((v) => ({ ...v }));
  }

  async listGroups(vaultId: string): Promise<GroupNode[]> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v || v.locked) return [];
    return structuredClone(this.groupsByVault[vaultId] ?? []);
  }

  async listEntries(vaultId: string, groupId?: string, query?: string): Promise<EntryRow[]> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v || v.locked) return [];
    const needle = (query ?? "").trim().toLowerCase();
    const matchGroupIds = new Set<string>();
    if (groupId) {
      const collectIds = (nodes: GroupNode[], inside: boolean) => {
        for (const n of nodes) {
          const hit = inside || n.id === groupId;
          if (hit) matchGroupIds.add(n.id);
          if (n.children.length > 0) collectIds(n.children, hit);
        }
      };
      collectIds(this.groupsByVault[vaultId] ?? [], false);
      if (matchGroupIds.size === 0) matchGroupIds.add(groupId);
    }

    return Object.values(this.entryDetails)
      .filter((e) => e.vault_id === vaultId)
      .filter((e) => (!groupId ? true : matchGroupIds.has(e.group_id)))
      .filter((e) => {
        if (!needle) return true;
        return (
          e.title.toLowerCase().includes(needle) ||
          e.username.toLowerCase().includes(needle) ||
          e.url.toLowerCase().includes(needle) ||
          e.group_path.join(" / ").toLowerCase().includes(needle)
        );
      })
      .map((e) => ({
        id: e.id,
        vault_id: e.vault_id,
        group_id: e.group_id,
        group_path: [...e.group_path],
        title: e.title,
        username: e.username,
        url: e.url,
        created_at: e.created_at,
        modified_at: e.modified_at,
        has_password: e.has_password,
        has_totp: e.has_totp,
      }));
  }

  async getEntryDetail(vaultId: string, entryId: string): Promise<EntryDetail> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v || v.locked) throw new Error("Unlock this vault first.");
    const detail = this.entryDetails[entryId];
    if (!detail || detail.vault_id !== vaultId) throw new Error("Entry not found.");
    return structuredClone(detail);
  }

  async copyEntryPassword(vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> {
    await this.getEntryDetail(vaultId, entryId);
    this.clipboardClearAt = Math.floor(Date.now() / 1000) + 30;
    this.notice = "Password copied to secure clipboard (clears in 30s).";
    return {
      vault_id: vaultId,
      entry_id: entryId,
      kind: "password",
      ttl_seconds: 30,
      message: "Password copied (clears in 30s).",
    };
  }

  async copyEntryTotp(vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> {
    const detail = await this.getEntryDetail(vaultId, entryId);
    if (!detail.has_totp) throw new Error("This entry has no TOTP configured.");
    this.clipboardClearAt = Math.floor(Date.now() / 1000) + 30;
    this.notice = "Verification code copied to secure clipboard.";
    return {
      vault_id: vaultId,
      entry_id: entryId,
      kind: "totp",
      ttl_seconds: 30,
      message: "Verification code copied (clears in 30s).",
    };
  }

  async copyProtectedSecret(secret: string): Promise<ClipboardCopyReceipt> {
    if (this.desktopLocked) {
      throw new Error("Desktop or vault is locked: Desktop session is locked.");
    }
    if (!secret) {
      throw new Error("Secret cannot be empty.");
    }
    this.clipboardClearAt = Math.floor(Date.now() / 1000) + 30;
    this.notice = "Secret copied to secure clipboard (clears in 30s).";
    return {
      vault_id: "",
      entry_id: "",
      kind: "protected_secret",
      ttl_seconds: 30,
      message: "Secret copied (clears in 30s).",
    };
  }

  async unlockVault(vaultId: string, password: string | null, remember: boolean): Promise<VaultSummary> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v) throw new Error("Vault not found.");
    if (!v.has_saved_password && (!password || !password.trim())) {
      throw new Error("Enter the vault password to unlock.");
    }
    if (remember) v.has_saved_password = true;
    v.locked = false;
    for (const g of this.grants) {
      for (const s of g.scopes) {
        if (s.vault_id === vaultId) s.vault_locked = false;
      }
    }
    for (const r of this.pendingReviews) {
      r.locked_vaults = r.locked_vaults.filter((name) => name !== v.name && name !== v.id);
    }
    return { ...v };
  }

  async lockVault(vaultId: string): Promise<VaultSummary> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v) throw new Error("Vault not found.");
    v.locked = true;
    this.clipboardClearAt = null;
    for (const g of this.grants) {
      for (const s of g.scopes) {
        if (s.vault_id === vaultId) s.vault_locked = true;
      }
    }
    return { ...v };
  }

  async forgetSavedPassword(vaultId: string): Promise<VaultSummary> {
    const v = this.vaults.find((item) => item.id === vaultId);
    if (!v) throw new Error("Vault not found.");
    v.has_saved_password = false;
    this.notice = `Cleared saved keyring password for ${v.name}.`;
    return { ...v };
  }

  async lockAllVaults(): Promise<void> {
    for (const v of this.vaults) v.locked = true;
    this.clipboardClearAt = null;
    this.settings.agent_paused = true;
  }

  async unlockAllVaults(): Promise<VaultSummary[]> {
    for (const v of this.vaults) {
      if (v.has_saved_password) v.locked = false;
    }
    return this.listVaults();
  }

  async addVault(
    name: string | null,
    databasePath: string,
    keyFilePath: string | null,
  ): Promise<VaultSummary> {
    const db = databasePath.trim();
    if (!db) throw new Error("Choose a KeePass database file (.kdbx).");
    if (this.vaults.some((v) => v.database_path.toLowerCase() === db.toLowerCase())) {
      throw new Error("This KeePass database is already registered.");
    }
    const base = db.split(/[\\/]/).pop() ?? "Vault";
    const derived = base.replace(/\.kdbx$/i, "") || "Vault";
    const summary: VaultSummary = {
      id: `vault-${Date.now()}`,
      name: name?.trim() || derived,
      database_path: db,
      key_file_path: keyFilePath?.trim() || null,
      locked: true,
      has_saved_password: false,
      entry_count: 0,
      group_count: 0,
      recycle_bin_enabled: false,
    };
    this.vaults.push(summary);
    this.groupsByVault[summary.id] = [];
    return { ...summary };
  }

  async removeVault(vaultId: string): Promise<void> {
    const idx = this.vaults.findIndex((v) => v.id === vaultId);
    if (idx < 0) throw new Error(`Vault ${vaultId} not found.`);
    this.vaults.splice(idx, 1);
    delete this.groupsByVault[vaultId];
  }

  async setAgentPaused(paused: boolean): Promise<AgentStatusDto> {
    this.settings.agent_paused = paused;
    this.remoteReceiver.paused = paused;
    for (const r of this.pendingReviews) r.agent_paused = paused;
    return this.getStatus();
  }

  async listGrants(query?: string): Promise<GrantRow[]> {
    const needle = (query ?? "").trim().toLowerCase();
    if (!needle) return structuredClone(this.grants);
    return structuredClone(
      this.grants.filter((g) =>
        [
          g.identity,
          g.project,
          g.model ?? "",
          g.chat ?? "",
          g.display_status,
          ...g.scopes.flatMap((s) => [...s.resource_path, ...s.permissions]),
        ].some((part) => part.toLowerCase().includes(needle)),
      ),
    );
  }

  async extendGrant(grantId: string, days?: number): Promise<GrantRow> {
    const g = this.grants.find((item) => item.id === grantId);
    if (!g) throw new Error("Grant not found.");
    const d = days ?? this.settings.token_lifespan_days;
    const now = Math.floor(Date.now() / 1000);
    g.expires_at = Math.max(g.expires_at ?? now, now + d * 86400);
    const hours = Math.round((g.expires_at - now) / 3600);
    g.lifespan_label = hours >= 24 ? `${Math.floor(hours / 24)}d ${hours % 24}h` : `${hours}h`;
    g.expiring_soon = g.expires_at - now < 43200;
    return structuredClone(g);
  }

  async setGrantStatus(grantId: string, status: GrantStatus): Promise<GrantRow> {
    const g = this.grants.find((item) => item.id === grantId);
    if (!g) throw new Error("Grant not found.");
    g.status = status;
    g.can_extend = status === "active" || status === "disabled";
    g.display_status =
      status === "active"
        ? g.credential_changed
          ? "Credentials Changed"
          : "Active"
        : status.charAt(0).toUpperCase() + status.slice(1);
    const snapshot = structuredClone(g);
    if (status === "removed") {
      this.grants = this.grants.filter((item) => item.id !== grantId);
    }
    return snapshot;
  }

  async reapproveGrantCredentials(grantId: string): Promise<GrantRow> {
    const g = this.grants.find((item) => item.id === grantId);
    if (!g) throw new Error("Grant not found.");
    g.credential_changed = false;
    for (const s of g.scopes) s.credential_changed = false;
    if (g.status === "active") g.display_status = "Active";
    return structuredClone(g);
  }

  async listActivity(filter: ActivityFilter): Promise<ActivityRow[]> {
    const check = (query: string | undefined, vals: (string | null | undefined)[]) => {
      const q = (query ?? "").trim().toLowerCase();
      if (!q) return true;
      return vals.some((v) => v && v.toLowerCase().includes(q));
    };
    return structuredClone(
      [...this.securityAlerts, ...this.activity].filter(
        (r) =>
          check(filter.vault, [r.vault_name, r.vault_id]) &&
          check(filter.group, [r.group_name, r.group_id]) &&
          check(filter.key, [r.entry_title, r.entry_id]) &&
          check(filter.identity, [r.identity]) &&
          check(filter.model, [r.model]) &&
          check(filter.chat, [r.chat]) &&
          check(filter.action, [r.action, r.destination, r.note]) &&
          check(filter.outcome, [r.outcome, r.detail]),
      ),
    );
  }

  async listPendingReviews(): Promise<PendingReviewItem[]> {
    return structuredClone(this.pendingReviews);
  }

  async openReviewModal(requestId: string): Promise<PendingReviewItem> {
    const item = this.pendingReviews.find((r) => r.request_id === requestId);
    if (!item) throw new Error("Pending review not found.");
    this.activeReviewId = item.request_id;
    return structuredClone(item);
  }

  async submitReviewDecision(input: ReviewDecisionInput): Promise<ReviewDecisionOutcome> {
    if (
      !input.is_trusted ||
      !((input.pointer_origin && input.pointer_type === "mouse") ||
        (!input.pointer_origin && input.pointer_type === "keyboard"))
    ) {
      throw new Error("Trusted mouse click or keyboard confirmation is required for review decisions.");
    }
    if (this.decidedIds.has(input.request_id) || this.activeReviewId !== input.request_id) {
      throw new Error("Stale or duplicate review request.");
    }
    const idx = this.pendingReviews.findIndex((r) => r.request_id === input.request_id);
    if (idx < 0) throw new Error("Review request no longer pending.");
    const [item] = this.pendingReviews.splice(idx, 1);
    this.activeReviewId = null;
    this.decidedIds.add(input.request_id);
    if (input.decision === "resume_and_approve") {
      this.settings.agent_paused = false;
      for (const r of this.pendingReviews) r.agent_paused = false;
    }
    const approved = input.decision === "approve" || input.decision === "resume_and_approve";
    if (item.grant_id) {
      const g = this.grants.find((row) => row.id === item.grant_id);
      if (g && item.kind === "access_request") {
        g.status = approved ? "active" : "denied";
        g.display_status = approved ? "Active" : "Denied";
        g.can_extend = approved;
        g.pending_review_id = null;
        g.pending_review_kind = null;
        if (approved) {
          g.expires_at = Math.floor(Date.now() / 1000) + this.settings.token_lifespan_days * 86400;
          g.lifespan_label = `${this.settings.token_lifespan_days}d`;
        }
      }
    }
    const now = Math.floor(Date.now() / 1000);
    this.activity.unshift({
      id: 200 + this.activity.length,
      group_key: item.grant_id ? `token:${item.grant_id}` : `event:${Date.now()}`,
      group_title: item.kind === "access_request" ? "Access token" : item.title,
      requested_at: item.requested_at,
      decided_at: now,
      completed_at: now,
      action: item.kind === "access_request" ? (approved ? "Approve token" : "Deny token") : item.title,
      outcome: approved ? "Approved" : "Denied",
      outcome_tone: approved ? "success" : "failure",
      identity: item.identity,
      project: item.project,
      model: item.model,
      chat: item.chat,
      chat_id: null,
      vault_id: null,
      vault_name: null,
      group_id: null,
      group_name: null,
      entry_id: null,
      entry_title: null,
      destination: item.usage_summary?.destination ?? null,
      decision: approved ? "Owner mouse approval" : "Owner mouse denial",
      detail: null,
      note: item.note,
      token_id: item.grant_id,
      scope: null,
      http_status: null,
      workflow_step: null,
      edit_request_id: null,
    });
    return {
      validated: {
        request_id: item.request_id,
        kind: item.kind,
        decision: input.decision,
        selected_resource_ids: input.selected_resource_ids,
        validated_at_ms: Date.now(),
      },
      status: await this.getStatus(),
      message: `${approved ? "Approved" : "Denied"} ${item.title} (${item.identity}).`,
    };
  }

  async closeReviewModal(): Promise<void> {
    this.activeReviewId = null;
  }

  async getSettings(): Promise<AccessSettingsDto> {
    return structuredClone(this.settings);
  }

  async installClientIntegration(clientId: string): Promise<ClientIntegrationInstallResult> {
    const client = this.settings.agent_clients.find((c) => (c.id ?? c.key) === clientId);
    if (!client) {
      throw new Error(`Unknown agent client: ${clientId}`);
    }
    client.installed = true;
    client.configured = true;
    client.skill_installed = true;
    client.mcp_configured = true;
    return {
      client_id: clientId,
      configured: true,
      skill_installed: true,
      mcp_configured: true,
      message: `Installed Keeper skill and MCP configuration for ${client.label}.`,
    };
  }

  async updateSettings(patch: SettingsUpdateDto): Promise<AccessSettingsDto> {
    const s = this.settings;
    if (patch.request_popups !== undefined) s.request_popups = patch.request_popups;
    if (patch.review_usage !== undefined) s.review_usage = patch.review_usage;
    if (patch.toggle_review_action) {
      const [key, enabled] = patch.toggle_review_action;
      if (key === "read_results") s.review_results = !enabled;
      else if (enabled) s.review_actions = s.review_actions.filter((k) => k !== key);
      else if (!s.review_actions.includes(key)) s.review_actions.push(key);
    }
    if (patch.toggle_guest_action) {
      const [key, enabled] = patch.toggle_guest_action;
      if (enabled && !s.auto_approve_guest_actions.includes(key)) s.auto_approve_guest_actions.push(key);
      if (!enabled) s.auto_approve_guest_actions = s.auto_approve_guest_actions.filter((k) => k !== key);
    }
    if (patch.toggle_scoped_action) {
      const [key, enabled] = patch.toggle_scoped_action;
      if (enabled && !s.auto_approve_scoped_actions.includes(key)) s.auto_approve_scoped_actions.push(key);
      if (!enabled) s.auto_approve_scoped_actions = s.auto_approve_scoped_actions.filter((k) => k !== key);
    }
    if (patch.token_auto_approval_acknowledged !== undefined) {
      if (s.token_auto_approval_acknowledged !== patch.token_auto_approval_acknowledged) {
        s.token_auto_approval_acknowledged = patch.token_auto_approval_acknowledged;
        s.auto_approve_tokens = false;
        s.auto_approve_token_changes = false;
        s.auto_approve_token_extensions = false;
        s.auto_approve_extended_lifespans = false;
        s.auto_approve_token_credential_uses = false;
        s.auto_approve_token_rotations = false;
        s.auto_approve_released_entry_restores = false;
        s.auto_approve_expanded_scoped_actions = false;
        s.auto_approve_unscoped_edits = false;
      }
    }
    if (patch.auto_approve_tier2 !== undefined) {
      s.auto_approve_tier2 = patch.auto_approve_tier2;
    }
    if ("auto_lock_idle_minutes" in patch) {
      s.auto_lock_idle_minutes = patch.auto_lock_idle_minutes ?? null;
    }
    if (patch.lock_on_sleep !== undefined) {
      s.lock_on_sleep = patch.lock_on_sleep;
    }
    if (patch.allow_owner_prompts !== undefined) {
      s.allow_owner_prompts = patch.allow_owner_prompts;
    }
    if (patch.autofill_totp !== undefined) {
      s.autofill_totp = patch.autofill_totp;
    }
    if (patch.toggle_token_danger) {
      const [key, enabled] = patch.toggle_token_danger;
      if (enabled && !s.token_auto_approval_acknowledged) {
        throw new Error("Accept the I Understand warning before enabling token auto-approval.");
      }
      (s as unknown as Record<string, unknown>)[key] = enabled;
    }
    if (patch.token_lifespan_days !== undefined) s.token_lifespan_days = patch.token_lifespan_days;
    if (patch.retention_days !== undefined) s.retention_days = patch.retention_days;
    if (patch.start_on_startup !== undefined) s.start_on_startup = patch.start_on_startup;
    if (patch.start_unlocked !== undefined) s.start_unlocked = patch.start_unlocked;
    if (patch.unlock_on_desktop_unlock !== undefined) s.unlock_on_desktop_unlock = patch.unlock_on_desktop_unlock;
    if (patch.resume_on_desktop_unlock !== undefined) s.resume_on_desktop_unlock = patch.resume_on_desktop_unlock;
    this.syncOptions(s);
    return structuredClone(s);
  }

  async createEntry(input: CreateEntryInput): Promise<EntryDetail> {
    const title = input.title.trim();
    if (!title) throw new Error("Entry title is required.");
    const groups = this.groupsByVault[input.vault_id] ?? [];
    const findNode = (nodes: GroupNode[]): GroupNode | null => {
      for (const n of nodes) {
        if (n.id === input.group_id) return n;
        const nested = findNode(n.children);
        if (nested) return nested;
      }
      return null;
    };
    const grp = input.group_id ? findNode(groups) : groups[0] ?? null;
    const id = `ent-${Math.random().toString(36).slice(2, 10)}`;
    const now = Math.floor(Date.now() / 1000);
    const detail: EntryDetail = {
      id,
      vault_id: input.vault_id,
      group_id: grp?.id ?? "",
      group_path: grp ? [...grp.path] : [],
      title,
      username: input.username,
      url: input.url,
      notes: input.notes,
      created_at: now,
      modified_at: now,
      has_password: Boolean(input.generate_password || input.password),
      has_totp: false,
      totp_remaining_seconds: null,
      custom_attribute_keys: [],
      attachments: [],
      actions: [],
      agent_denied: Boolean(input.agent_denied),
      keeper_origins: input.keeper_origins ?? [],
      keeper_tier: input.keeper_tier ?? null,
      keeper_env_map: input.keeper_env_map ?? {},
    };
    this.entryDetails[id] = detail;
    if (grp) grp.entry_count += 1;
    const vault = this.vaults.find((v) => v.id === input.vault_id);
    if (vault) vault.entry_count += 1;
    return structuredClone(detail);
  }

  async updateEntry(input: UpdateEntryInput): Promise<EntryDetail> {
    const existing = this.entryDetails[input.entry_id];
    if (!existing || existing.vault_id !== input.vault_id) {
      throw new Error(`Entry ${input.entry_id} not found.`);
    }
    if (input.title !== undefined && input.title !== null) {
      const trimmed = input.title.trim();
      if (!trimmed) throw new Error("Entry title is required.");
      existing.title = trimmed;
    }
    if (input.username !== undefined && input.username !== null) existing.username = input.username;
    if (input.url !== undefined && input.url !== null) existing.url = input.url;
    if (input.notes !== undefined && input.notes !== null) existing.notes = input.notes;
    if (input.group_id) {
      const findNode = (nodes: GroupNode[]): GroupNode | null => {
        for (const n of nodes) {
          if (n.id === input.group_id) return n;
          const nested = findNode(n.children);
          if (nested) return nested;
        }
        return null;
      };
      const grp = findNode(this.groupsByVault[input.vault_id] ?? []);
      if (grp) {
        existing.group_id = grp.id;
        existing.group_path = [...grp.path];
      }
    }
    if (input.generate_password || (input.password && input.password.length > 0)) {
      existing.has_password = true;
    }
    if (input.agent_denied !== undefined && input.agent_denied !== null) {
      existing.agent_denied = input.agent_denied;
    }
    if (input.keeper_origins !== undefined && input.keeper_origins !== null) {
      existing.keeper_origins = [...input.keeper_origins];
    }
    if (input.keeper_tier !== undefined) {
      existing.keeper_tier = input.keeper_tier && input.keeper_tier.trim() ? input.keeper_tier.trim() : null;
    }
    if (input.keeper_env_map !== undefined && input.keeper_env_map !== null) {
      existing.keeper_env_map = { ...input.keeper_env_map };
    }
    existing.modified_at = Math.floor(Date.now() / 1000);
    return structuredClone(existing);
  }

  async deleteEntry(vaultId: string, entryId: string): Promise<void> {
    const existing = this.entryDetails[entryId];
    if (!existing || existing.vault_id !== vaultId) {
      throw new Error(`Entry ${entryId} not found.`);
    }
    delete this.entryDetails[entryId];
    const vault = this.vaults.find((v) => v.id === vaultId);
    if (vault && vault.entry_count > 0) vault.entry_count -= 1;
  }

  async moveEntryToVault(input: MoveEntryToVaultInput): Promise<MoveEntryOutcome> {
    if (this.desktopLocked) {
      throw new Error("Desktop or vault is locked: Desktop session is locked.");
    }
    if (input.source_vault_id === input.target_vault_id) {
      throw new Error("Choose a different destination vault.");
    }
    const sourceVault = this.vaults.find((v) => v.id === input.source_vault_id);
    const targetVault = this.vaults.find((v) => v.id === input.target_vault_id);
    if (!sourceVault) throw new Error(`Vault ${input.source_vault_id} not found.`);
    if (!targetVault) throw new Error(`Vault ${input.target_vault_id} not found.`);
    if (sourceVault.locked) throw new Error(`Desktop or vault is locked: ${sourceVault.name}`);
    if (targetVault.locked) throw new Error(`Desktop or vault is locked: ${targetVault.name}`);
    if (!sourceVault.autonomous_sandbox && targetVault.autonomous_sandbox) {
      this.validateTrustedInteraction(input.interaction);
    }

    const existing = this.entryDetails[input.entry_id];
    if (!existing || existing.vault_id !== input.source_vault_id) {
      throw new Error(`Entry ${input.entry_id} not found.`);
    }

    let targetGroupId = "";
    let targetGroupPath: string[] = [];
    if (input.target_group_id) {
      const findNode = (nodes: GroupNode[]): GroupNode | null => {
        for (const n of nodes) {
          if (n.id === input.target_group_id) return n;
          const nested = findNode(n.children);
          if (nested) return nested;
        }
        return null;
      };
      const found = findNode(this.groupsByVault[input.target_vault_id] ?? []);
      if (!found) throw new Error(`Group ${input.target_group_id} not found.`);
      targetGroupId = found.id;
      targetGroupPath = [...found.path];
    }

    const newId = `ent-moved-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    const movedDetail: EntryDetail = {
      ...existing,
      id: newId,
      vault_id: input.target_vault_id,
      group_id: targetGroupId,
      group_path: targetGroupPath,
      modified_at: Math.floor(Date.now() / 1000),
      actions: [],
    };
    this.entryDetails[newId] = movedDetail;
    targetVault.entry_count += 1;

    const copied = Boolean(input.copy_only);
    let sourceDeleted = false;
    if (!copied) {
      delete this.entryDetails[input.entry_id];
      if (sourceVault.entry_count > 0) sourceVault.entry_count -= 1;
      sourceDeleted = true;
    }

    const titleLabel = movedDetail.title.trim() || "(Untitled entry)";
    const message = copied
      ? `Copied "${titleLabel}" to "${targetVault.name}".`
      : `Moved "${titleLabel}" from "${sourceVault.name}" to "${targetVault.name}".`;

    return {
      entry: movedDetail,
      source_vault_id: input.source_vault_id,
      target_vault_id: input.target_vault_id,
      copied,
      source_deleted: sourceDeleted,
      message,
    };
  }

  async createGroup(input: CreateGroupInput): Promise<GroupNode> {
    const name = input.name.trim();
    if (!name) throw new Error("Folder name is required.");
    const list = this.groupsByVault[input.vault_id] ?? [];
    this.groupsByVault[input.vault_id] = list;
    const findNode = (nodes: GroupNode[]): GroupNode | null => {
      for (const n of nodes) {
        if (n.id === input.parent_id) return n;
        const nested = findNode(n.children);
        if (nested) return nested;
      }
      return null;
    };
    const parent = input.parent_id ? findNode(list) : null;
    const node: GroupNode = {
      id: `grp-${Math.random().toString(36).slice(2, 10)}`,
      vault_id: input.vault_id,
      parent_id: parent ? parent.id : null,
      name,
      path: parent ? [...parent.path, name] : [name],
      entry_count: 0,
      children: [],
    };
    if (parent) parent.children.push(node);
    else list.push(node);
    const vault = this.vaults.find((v) => v.id === input.vault_id);
    if (vault) vault.group_count += 1;
    return structuredClone(node);
  }

  async deleteGroup(vaultId: string, groupId: string): Promise<void> {
    const list = this.groupsByVault[vaultId] ?? [];
    const removeFrom = (nodes: GroupNode[]): boolean => {
      const idx = nodes.findIndex((n) => n.id === groupId);
      if (idx >= 0) {
        nodes.splice(idx, 1);
        return true;
      }
      return nodes.some((n) => removeFrom(n.children));
    };
    if (!removeFrom(list)) throw new Error(`Group ${groupId} not found.`);
  }

  async listPendingNextApprovals(): Promise<NextPendingApprovalDto[]> {
    return structuredClone(this.nextPendingApprovals);
  }

  async decideNextApproval(
    input: NextApprovalDecisionInput,
  ): Promise<NextApprovalDecisionOutcome> {
    if (input.is_trusted !== true) {
      throw new Error("Trusted user interaction is required to confirm approval.");
    }
    const kind = (input.interaction_type ?? "").trim().toLowerCase();
    if (kind !== "mouse" && kind !== "keyboard") {
      throw new Error("Mouse or keyboard confirmation required.");
    }
    if (kind === "keyboard" && (input.settle_elapsed_ms ?? 0) < 750) {
      throw new Error("Wait at least 750ms after opening before keyboard confirmation.");
    }
    const idx = this.nextPendingApprovals.findIndex((p) => p.request_id === input.request_id);
    if (idx < 0) {
      throw new Error(`Pending approval ${input.request_id} not found.`);
    }
    const item = this.nextPendingApprovals[idx];
    if (input.decision === "always_allow_rule" && !item.can_always_allow) {
      throw new Error(item.always_allow_blocked_reason ?? "Always allow rule is blocked.");
    }
    this.nextPendingApprovals.splice(idx, 1);
    if (input.decision === "always_allow_rule" && !item.remote_return_mode) {
      this.savedRules.unshift({
        id: `rule-${Math.random().toString(36).slice(2, 10)}`,
        vault_uuid: item.vault_id,
        entry_uuid: item.entry_id,
        entry_title: item.entry_title,
        tier: item.tier,
        tier_group: item.tier_group,
        tier_label: item.tier_label,
        origins: [...item.origins],
        executable_name: item.executable_name,
        created_at: Math.floor(Date.now() / 1000),
        enabled: true,
        summary: item.rule_preview,
      });
    }
    const status = await this.getStatus();
    return {
      request_id: input.request_id,
      decision: input.decision,
      decided: true,
      status,
      message: `Applied ${input.decision} for '${item.entry_title}'.`,
    };
  }

  async listSavedRules(): Promise<SavedRuleDto[]> {
    return structuredClone(this.savedRules);
  }

  async setSavedRuleEnabled(ruleId: string, enabled: boolean): Promise<SavedRuleDto> {
    const rule = this.savedRules.find((r) => r.id === ruleId);
    if (!rule) throw new Error(`Saved rule ${ruleId} not found.`);
    rule.enabled = enabled;
    return structuredClone(rule);
  }

  async revokeSavedRule(ruleId: string): Promise<boolean> {
    const before = this.savedRules.length;
    this.savedRules = this.savedRules.filter((r) => r.id !== ruleId);
    return this.savedRules.length !== before;
  }

  async listSecurityAlerts(limit?: number): Promise<ActivityRow[]> {
    const list = structuredClone(this.securityAlerts);
    return typeof limit === "number" ? list.slice(0, limit) : list;
  }

  async setAutoApproveTier2(enabled: boolean): Promise<AccessSettingsDto> {
    return this.updateSettings({ auto_approve_tier2: enabled });
  }

  async setVaultAutoUnlock(vaultId: string, enabled: boolean): Promise<VaultSummary> {
    const vault = this.vaults.find((v) => v.id === vaultId);
    if (!vault) throw new Error(`Vault ${vaultId} not found.`);
    vault.auto_unlock_on_startup = enabled;
    return structuredClone(vault);
  }

  private validateTrustedInteraction(interaction?: TrustedUiInteraction | null): void {
    if (!interaction || interaction.is_trusted !== true) {
      throw new Error("Trusted user interaction is required to confirm this action.");
    }
    const kind = (interaction.interaction_type ?? "").trim().toLowerCase();
    if (kind !== "pointer" && kind !== "mouse" && kind !== "keyboard") {
      throw new Error("Pointer or keyboard confirmation required.");
    }
    if (kind === "keyboard" && (interaction.settle_elapsed_ms ?? 0) < 750) {
      throw new Error("Wait at least 750ms after opening before keyboard confirmation.");
    }
  }

  async setVaultAutonomousMode(
    vaultId: string,
    enabled: boolean,
    password: string | null,
    interaction?: TrustedUiInteraction | null,
  ): Promise<VaultSummary> {
    if (this.desktopLocked) {
      throw new Error("Desktop or vault is locked: Desktop session is locked.");
    }
    const vault = this.vaults.find((v) => v.id === vaultId);
    if (!vault) throw new Error(`Vault ${vaultId} not found.`);
    if (enabled) {
      this.validateTrustedInteraction(interaction);
      if (!password || password.length === 0) {
        throw new Error("Master password is required to enable Autonomous Sandbox Mode.");
      }
    }
    vault.autonomous_sandbox = enabled;
    return structuredClone(vault);
  }

  async pairConsumer(
    vaultId: string,
    password: string,
    consumerId: string,
    allowedExePath: string,
    interaction?: TrustedUiInteraction | null,
  ): Promise<PairConsumerResponse> {
    if (this.desktopLocked) {
      throw new Error("Desktop or vault is locked: Desktop session is locked.");
    }
    this.validateTrustedInteraction(interaction);
    const vault = this.vaults.find((v) => v.id === vaultId);
    if (!vault) throw new Error(`Vault ${vaultId} not found.`);
    if (!password) throw new Error("Vault master password is required.");
    const cleanId = consumerId.trim();
    const cleanExe = allowedExePath.trim();
    if (!cleanId) throw new Error("Consumer ID is required.");
    if (!cleanExe) throw new Error("Allowed executable path is required.");
    const now = Math.floor(Date.now() / 1000);
    const entry: PairedConsumer = {
      consumer_id: cleanId,
      allowed_exe_path: cleanExe,
      created_at: now,
      scope: "all_vaults",
    };
    this.consumers = [entry, ...this.consumers.filter((c) => c.consumer_id !== cleanId)];
    const secretBytes = Array.from({ length: 32 }, () =>
      Math.floor(Math.random() * 256)
        .toString(16)
        .padStart(2, "0"),
    ).join("");
    return {
      ...entry,
      consumer_secret: `kpc_${secretBytes}`,
    };
  }

  async listConsumers(): Promise<PairedConsumer[]> {
    if (this.desktopLocked) {
      throw new Error("Desktop or vault is locked: Desktop session is locked.");
    }
    return structuredClone(this.consumers);
  }

  async revokeConsumer(
    consumerId: string,
    interaction?: TrustedUiInteraction | null,
  ): Promise<boolean> {
    if (this.desktopLocked) {
      throw new Error("Desktop or vault is locked: Desktop session is locked.");
    }
    this.validateTrustedInteraction(interaction);
    const before = this.consumers.length;
    this.consumers = this.consumers.filter((c) => c.consumer_id !== consumerId);
    return this.consumers.length !== before;
  }

  async checkForUpdates(): Promise<UpdateCheckOutcome> {
    return {
      current_version: "0.5.0",
      latest_version: "0.5.0",
      status: "up_to_date",
      repository_url: "https://github.com/example-org/keeper.git",
      release_url: "https://github.com/example-org/keeper/releases/latest",
      checked_at: Math.floor(Date.now() / 1000),
      non_destructive: true,
      notes: "Keeper 0.5.0 is up to date (browser preview mode).",
      msi_download_url: null,
      msi_sha256: null,
    };
  }

  async applyUpdate(
    _downloadUrl: string,
    expectedSha256: string | null,
  ): Promise<UpdateApplyOutcome> {
    return {
      started: false,
      downloaded_path: "",
      sha256: expectedSha256 ?? "",
      message: "Update installation is disabled in browser preview mode.",
    };
  }

  async listPendingOwnerPrompts(): Promise<OwnerPromptsSnapshotDto> {
    const nowMs = Date.now();
    const prompts = this.ownerPrompts.map((p) => ({
      ...structuredClone(p),
      remaining_sec: Math.max(0, Math.ceil((p.expires_at_epoch_ms - nowMs) / 1000)),
    }));
    return {
      prompts,
      vaults: this.vaults.map((v) => ({
        id: v.id,
        name: v.name,
        locked: v.locked,
      })),
      paused: this.settings.agent_paused,
    };
  }

  async submitOwnerPrompt(
    promptId: string,
    payload: SubmitOwnerPromptPayload,
  ): Promise<void> {
    const idx = this.ownerPrompts.findIndex((p) => p.id === promptId);
    if (idx < 0) {
      throw new Error("410 expired: This request has expired or was already handled.");
    }
    if (this.demoConflictMode) {
      throw new Error("409 conflict: Already handled on another device.");
    }
    const prompt = this.ownerPrompts[idx];
    if (prompt.remote_return_mode) {
      throw new Error("400 invalid_state: Remote prompts must use submit_remote_owner_prompt.");
    }
    if (this.settings.agent_paused) {
      throw new Error("503 paused: Agent access is currently paused.");
    }

    if (prompt.kind === "vault_credential") {
      if (!("vault_id" in payload) || !payload.vault_id) {
        throw new Error("400 invalid_request: Target vault is required.");
      }
      const vault = this.vaults.find((v) => v.id === payload.vault_id);
      if (!vault) {
        throw new Error("404 not_found: Target vault not found.");
      }
      if (vault.locked) {
        throw new Error("423 vault_locked: The selected vault is locked.");
      }
      const segments = (prompt.vault_credential?.group_path ?? "Imported")
        .split("/")
        .map((s) => s.trim())
        .filter(Boolean);
      const rootGroups = this.groupsByVault[vault.id] ?? [];
      this.groupsByVault[vault.id] = rootGroups;
      let cursor = rootGroups;
      let parentId: string | null = null;
      let targetGroup: GroupNode | null = null;
      const walked: string[] = [];
      for (const seg of segments) {
        walked.push(seg);
        let found = cursor.find((g) => g.name === seg);
        if (!found) {
          found = {
            id: `grp-${Math.random().toString(36).slice(2, 10)}`,
            vault_id: vault.id,
            parent_id: parentId,
            name: seg,
            path: [...walked],
            entry_count: 0,
            children: [],
          };
          cursor.push(found);
          vault.group_count += 1;
        }
        targetGroup = found;
        parentId = found.id;
        cursor = found.children;
      }

      const values = payload.values ?? {};
      const entryId = `ent-owner-${Math.random().toString(36).slice(2, 10)}`;
      const now = Math.floor(Date.now() / 1000);
      this.entryDetails[entryId] = {
        id: entryId,
        vault_id: vault.id,
        group_id: targetGroup?.id ?? "",
        group_path: targetGroup ? [...targetGroup.path] : [],
        title: prompt.title,
        username: values.username ?? "",
        url: values.url ?? prompt.vault_credential?.url ?? "",
        notes: values.notes ?? "",
        created_at: now,
        modified_at: now,
        has_password: Boolean(values.password || values.token),
        has_totp: Boolean(values.totp),
        totp_remaining_seconds: values.totp ? 28 : null,
        custom_attribute_keys: Object.keys(values).filter(
          (k) => !["username", "password", "totp", "url", "notes"].includes(k),
        ),
        attachments: [],
        actions: [],
        keeper_origins: [...prompt.allowed_origins],
        keeper_tier: "proxy",
      };
      if (targetGroup) {
        targetGroup.entry_count += 1;
      }
      vault.entry_count += 1;
    } else {
      if (!("secret" in payload) || !payload.secret.trim()) {
        throw new Error("400 invalid_request: Secret value is required.");
      }
    }

    this.ownerPrompts.splice(idx, 1);
  }

  async submitRemoteOwnerPrompt(
    promptId: string,
    payload: SubmitRemoteOwnerPromptPayload,
  ): Promise<void> {
    const idx = this.ownerPrompts.findIndex((p) => p.id === promptId);
    if (idx < 0) {
      throw new Error("410 expired: This request has expired or was already handled.");
    }
    const prompt = this.ownerPrompts[idx];
    if (!prompt.remote_return_mode) {
      throw new Error("400 invalid_state: Local prompts must use submit_owner_prompt.");
    }
    if (prompt.kind === "vault_credential") {
      if (!("values" in payload) || Object.keys(payload.values).length === 0) {
        throw new Error("400 invalid_request: At least one field value is required.");
      }
    } else if (!("secret" in payload) || !payload.secret.trim()) {
      throw new Error("400 invalid_request: Secret value is required.");
    }
    this.ownerPrompts.splice(idx, 1);
  }

  async denyOwnerPrompt(
    promptId: string,
    _payload: DenyOwnerPromptPayload,
  ): Promise<void> {
    const idx = this.ownerPrompts.findIndex((p) => p.id === promptId);
    if (idx < 0) {
      throw new Error("410 expired: This request has expired or was already declined.");
    }
    this.ownerPrompts.splice(idx, 1);
  }

  async generateOwnerPassword(): Promise<string> {
    return generateStrongPassword24();
  }

  async closeOwnerPromptWindow(): Promise<void> {
    // No-op in browser preview mode.
  }

  async getRemoteReceiverStatus(): Promise<RemoteReceiverStatusDto> {
    return structuredClone(this.remoteReceiver);
  }

  async updateRemoteReceiver(
    input: UpdateRemoteReceiverInput,
  ): Promise<RemoteReceiverStatusDto> {
    const label = input.owner_label.trim().toLowerCase();
    if (!/^[a-z0-9._-]{1,64}$/.test(label)) {
      throw new Error("Owner label must use 1-64 lowercase letters, digits, dots, dashes, or underscores.");
    }
    const bind = input.bind_addr.trim();
    if (!bind) {
      throw new Error("Bind address is required.");
    }
    const portMatch = bind.match(/:(\d+)$/);
    const port = portMatch ? Number(portMatch[1]) : this.remoteReceiver.port;
    const hostPart = bind.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
    this.remoteReceiver = {
      ...this.remoteReceiver,
      enabled: input.enabled,
      running: input.enabled,
      owner_label: label,
      bind_addr: bind,
      advertise_host: (input.advertise_host?.trim() || hostPart || "192.168.50.10"),
      port,
      allow_loopback: Boolean(input.allow_loopback),
      last_error: null,
    };
    return structuredClone(this.remoteReceiver);
  }

  async createRemoteReceiverPairing(label: string): Promise<CreatedRemotePairingDto> {
    const cleanLabel = label.trim().toLowerCase();
    if (!/^[a-z0-9._-]{1,64}$/.test(cleanLabel)) {
      throw new Error("VM label must use 1-64 lowercase letters, digits, dots, dashes, or underscores.");
    }
    const pairing = {
      id: `pair-${Date.now()}`,
      label: cleanLabel,
      created_at: new Date().toISOString(),
    };
    this.remoteReceiver.pairings = [pairing, ...this.remoteReceiver.pairings];
    const token = `kp_rt_${Array.from({ length: 24 }, () => Math.floor(Math.random() * 16).toString(16)).join("")}`;
    const url = `https://${this.remoteReceiver.advertise_host}:${this.remoteReceiver.port}`;
    const pairingUri =
      `keeper-pair://v1?user=${encodeURIComponent(this.remoteReceiver.owner_label)}` +
      `&url=${encodeURIComponent(url)}` +
      `&pin=${this.remoteReceiver.cert_sha256}` +
      `&token=${token}`;
    return { pairing, pairing_uri: pairingUri };
  }

  async copyPairingUriProtected(uri: string): Promise<void> {
    if (!uri.startsWith("keeper-pair://v1?")) {
      throw new Error("Invalid pairing URI.");
    }
    this.clipboardClearAt = Math.floor(Date.now() / 1000) + 60;
    this.notice = "Pairing URI copied to protected clipboard (clears in 60s).";
  }

  async revokeRemoteReceiverPairing(id: string): Promise<RemoteReceiverStatusDto> {
    this.remoteReceiver.pairings = this.remoteReceiver.pairings.filter((p) => p.id !== id);
    return structuredClone(this.remoteReceiver);
  }

  async listRemoteUsers(): Promise<PairedRemoteUserDto[]> {
    return structuredClone(this.remoteUsers);
  }

  async addRemoteUser(input: AddPairedRemoteUserInput): Promise<PairedRemoteUserDto> {
    let alias = (input.alias ?? "").trim().toLowerCase();
    let endpointUrl = (input.endpoint_url ?? "").trim();
    let certSha = (input.cert_sha256 ?? "").trim().toLowerCase();
    let token = (input.token ?? "").trim();

    if (input.pairing_uri && input.pairing_uri.trim()) {
      const raw = input.pairing_uri.trim();
      if (!raw.startsWith("keeper-pair://v1?")) {
        throw new Error("Pairing URI must start with keeper-pair://v1?");
      }
      const query = new URLSearchParams(raw.slice("keeper-pair://v1?".length));
      alias = alias || (query.get("user") ?? "").trim().toLowerCase();
      endpointUrl = endpointUrl || (query.get("url") ?? "").trim();
      certSha = certSha || (query.get("pin") ?? "").trim().toLowerCase();
      token = token || (query.get("token") ?? "").trim();
    }

    if (!/^[a-z0-9._-]{1,64}$/.test(alias)) {
      throw new Error("User alias must use 1-64 lowercase letters, digits, dots, dashes, or underscores.");
    }
    if (!endpointUrl.startsWith("https://")) {
      throw new Error("Endpoint URL must be an https:// origin.");
    }
    if (!/^[0-9a-f]{64}$/.test(certSha)) {
      throw new Error("Certificate SHA-256 pin must be 64 lowercase hex characters.");
    }
    if (!token) {
      throw new Error("Pairing token is required.");
    }

    const isDefault = Boolean(input.set_default) || this.remoteUsers.length === 0;
    if (isDefault) {
      for (const u of this.remoteUsers) u.is_default = false;
    }
    const created: PairedRemoteUserDto = {
      alias,
      display_name: (input.display_name ?? "").trim() || alias,
      endpoint_url: endpointUrl.replace(/\/+$/, ""),
      cert_sha256: certSha,
      is_default: isDefault,
      allow_loopback: Boolean(input.allow_loopback),
      created_at: new Date().toISOString(),
    };
    this.remoteUsers = [created, ...this.remoteUsers.filter((u) => u.alias !== alias)];
    return structuredClone(created);
  }

  async removeRemoteUser(alias: string): Promise<void> {
    this.remoteUsers = this.remoteUsers.filter((u) => u.alias !== alias);
  }

  async setDefaultRemoteUser(alias: string | null): Promise<void> {
    for (const u of this.remoteUsers) {
      u.is_default = alias !== null && u.alias === alias;
    }
  }

  async testRemoteUser(alias: string): Promise<RemoteUserTestResultDto> {
    const user = this.remoteUsers.find((u) => u.alias === alias);
    if (!user) {
      return {
        alias,
        reachable: false,
        latency_ms: null,
        owner_label: null,
        pairing_label: null,
        remote_version: null,
        transport: null,
        error: `Remote user '${alias}' not found.`,
      };
    }
    return {
      alias: user.alias,
      reachable: true,
      latency_ms: 14,
      owner_label: user.alias,
      pairing_label: "dev-vm-01",
      remote_version: "0.5.0",
      transport: user.endpoint_url.includes(".ts.net") ? "tailscale" : "lan",
      error: null,
    };
  }
}
