//! UI-agnostic [`WorkspaceService`] facade, DTOs, live backend service, Windows client setup,
//! installation metadata/updates, and review security validation bridging the Rust backend crates
//! to the Tauri v2 desktop shell (`src-tauri`) and frontend (`ui/`).

pub mod daemon;
pub mod live;
pub mod owner_plane;
pub mod remote_cli;
pub mod remote_receiver;
pub mod security;
pub mod service;
pub mod setup;
pub mod updates;

pub use daemon::{
    parse_headless_daemon_args, run_headless_daemon, run_headless_daemon_until,
    run_headless_daemon_until_with_overrides, HeadlessDaemonEndpoints, HeadlessDaemonOptions,
    HeadlessDaemonOverrides, WorkspaceInstanceLock,
};
pub use keeper_broker::{
    ConsumerScope, OwnerPromptDto, OwnerPromptEphemeralDto, OwnerPromptError, OwnerPromptOutcome,
    OwnerPromptSubmission, OwnerPromptVaultCredentialDto, OwnerPromptVaultDto, OwnerPromptsListDto,
    RemoteOwnerPromptSubmission,
};
pub use keeper_core::remote::RemotePromptSource;
pub use owner_plane::{
    generate_bootstrap_token, hash_owner_passphrase, load_auth_file, run_set_owner_passphrase_cli,
    set_owner_passphrase_with_proof, start_owner_plane_server, verify_owner_passphrase,
    OwnerPlaneAuthFile, OwnerPlaneBootstrapContext, OwnerPlaneConfig, OwnerPlaneMetadata,
    OwnerPlaneStartOutcome, PassphraseRotationProof, RunningOwnerPlaneServer,
    DEFAULT_OWNER_PLANE_BIND, OWNER_PLANE_AUTH_FILENAME, OWNER_PLANE_CERT_FILENAME,
    OWNER_PLANE_KEY_FILENAME, OWNER_PLANE_META_FILENAME,
};
pub use remote_cli::{
    attach_parent_console, is_remote_cli_subcommand, reject_secret_argv_tokens, run_remote_cli,
    run_remote_cli_with_io,
};
pub use remote_receiver::{
    create_pairing, load_or_generate_receiver_tls, load_remote_receiver_config, revoke_pairing,
    save_remote_receiver_config, RemotePairingRecord, RemoteReceiverConfig, RemoteReceiverHandle,
    DEFAULT_REMOTE_RECEIVER_PORT, REMOTE_RECEIVER_CERT_FILENAME, REMOTE_RECEIVER_CONFIG_FILENAME,
    REMOTE_RECEIVER_KEY_FILENAME,
};

pub use live::{
    bind_consumer_transport_server, bind_default_transport_server, spawn_session_lock_watcher,
    start_broker_server, start_broker_server_with_listener, start_consumer_server,
    start_consumer_server_with_listener, start_mcp_connect_bridge,
    start_mcp_connect_bridge_with_paths, LiveVaultMode, LiveWorkspaceConfig, LiveWorkspaceService,
    RunningBrokerServer, RunningMcpRunner, SessionWatcherHandle, STARTUP_AUTO_UNLOCK_MAX_DURATION,
};
pub use security::{
    is_allowed_navigation_url, require_mouse_decisions, validate_accessible_review_decision,
    ActiveReviewRequest, ReviewDecisionInput, ReviewDecisionKind, ReviewKind, ReviewModalGuard,
    ReviewSecurityError, SecretInput, ValidatedReviewDecision, KEYBOARD_CONFIRM_SETTLE_DELAY_MS,
    STRICT_CSP,
};
pub use service::{
    generate_unambiguous_owner_password, validate_next_decision_interaction,
    validate_next_decision_interaction_with_server_elapsed, validate_trusted_ui_interaction,
    AccessSettingsDto, ActivityFilter, ActivityRow, AddPairedRemoteUserInput,
    AgentClientSnippetDto, AgentStatusDto, ClientIntegrationInstallResult, ClipboardCopyReceipt,
    CreateEntryInput, CreateGroupInput, CreatedRemotePairingDto, CredentialActionSummary,
    EditFieldDiffDto, EditSummaryDto, EntryDetail, EntryRow, ExtensionSummaryDto, GrantRow,
    GrantStatus, GroupNode, MockWorkspaceService, MoveEntryOutcome, MoveEntryToVaultInput,
    NextApprovalDecisionChoice, NextApprovalDecisionInput, NextApprovalDecisionOutcome,
    NextPendingApprovalDto, PairConsumerResponseDto, PairedConsumerDto, PairedRemoteUserDto,
    PendingReviewItem, PermissionDiffDto, RemotePairingSummaryDto, RemoteReceiverStatusDto,
    RemoteUserTestResultDto, ReviewCandidateDto, ReviewDecisionOutcome, ReviewPermissionDetailDto,
    ReviewResourceDto, SavedRuleDto, ScopeRow, ServiceError, SettingsUpdateDto, ToggleOptionMeta,
    TrustedUiInteractionDto, UpdateEntryInput, UpdateRemoteReceiverInput, UsageSummaryDto,
    VaultSummary, WorkspaceService, DEFAULT_TOKEN_LIFESPAN_DAYS, MAX_DAYS_SETTING,
    MIN_DAYS_SETTING, OWNER_GENERATED_PASSWORD_LEN, PAIRING_CLIPBOARD_TTL_SECS,
    PASSWORD_CLIPBOARD_TTL_SECS, TOKEN_DANGER_KEYS,
};
pub use setup::{
    build_windows_client_setup, client_integration_snippet, expand_windows_path_vars,
    install_client_integration, install_client_integration_with_overrides,
    render_codex_toml_snippet, render_mcp_json_snippet, render_vscode_mcp_json_snippet,
    resolve_client_setup_paths, resolve_windows_install_dir, ClientIntegrationSnippet,
    ClientSetupBundle, ClientSetupPaths, DEFAULT_LINUX_INSTALL_DIR, DEFAULT_LINUX_SKILL_PATH,
    DEFAULT_WINDOWS_INSTALL_DIR, DEFAULT_WINDOWS_SKILL_PATH, EMBEDDED_KEEPER_SKILL_MD,
};
pub use updates::{
    download_and_launch_msi_update, evaluate_update_non_destructive, fetch_latest_release_advisory,
    load_or_init_installation, parse_github_release_advisory, parse_release_advisory,
    parse_sha256sums_for_asset, resolved_releases_api_url, save_installation,
    validate_trusted_update_url, verify_msi_payload, InstallMethod, InstallationMetadata,
    ReleaseAdvisory, UpdateApplyOutcome, UpdateChannel, UpdateCheckOutcome, UpdateError,
    UpdateStatus, DEFAULT_RELEASES_API_URL, DEFAULT_RELEASE_FEED_URL, DEFAULT_UPSTREAM_REPO,
    INSTALLATION_METADATA_FILENAME, INSTALLATION_SCHEMA_VERSION,
};

/// Crate identifier for the UI workspace service facade.
pub const UI_CRATE_NAME: &str = "keeper-ui";

#[cfg(test)]
mod tests {
    use super::UI_CRATE_NAME;

    #[test]
    fn ui_crate_smoke() {
        assert_eq!(UI_CRATE_NAME, "keeper-ui");
    }
}
