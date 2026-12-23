//! Live backend implementation of [`WorkspaceService`] wiring `keeper-broker`,
//! `keeper-policy`, `keeper-vault`, `keeper-transports`, and `keeper-platform`.
//!
//! Plaintext entry passwords, KDBX master passwords, and TOTP secrets stay inside
//! [`Zeroizing`] memory / isolated vault workers / protected OS clipboard and are NEVER
//! serialized into DTOs, logs, or unscrubbed error messages.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use keeper_broker::consumers::{ConsumerScope, ConsumerStoreError};
use keeper_broker::next::{NextApprovalDecision, NextPendingApproval};
use keeper_broker::prompts::{
    OwnerPromptOutcome, OwnerPromptSubmission, OwnerPromptsListDto, RemoteOwnerPromptSubmission,
};
use keeper_broker::remote_users::{PairedRemoteUserSummary, RemoteUserError, RemoteUserStore};
use keeper_broker::scoped::{
    BrokerState, SandboxCommandRunner, ScopedBroker, DEFAULT_EPHEMERAL_PURGE_INTERVAL,
};
use keeper_broker::server::{BrokerServer, BrokerServerConfig, BrokerService};
use keeper_broker::vault_provider::{
    InProcessKdbxProvider, VaultSecretProvider, VaultWorkerProvider,
};
use keeper_core::remote::{validate_remote_alias, PairingUri};
use keeper_core::scrub::{scrub_error_text, DEFAULT_SCRUB_MAX_LEN};
use keeper_core::totp::{compute_totp, entry_totp, generate_totp, TotpAlgorithm, TotpConfig};
use keeper_core::uri::{
    is_agent_deny_tag, validate_policy_origin, PreferredTier, AGENT_DENY_TAG, POLICY_ATTR_ENV_MAP,
    POLICY_ATTR_ORIGINS, POLICY_ATTR_TIER,
};
use keeper_core::usage::{CredentialUse, PasswordSource};
#[cfg(windows)]
use keeper_platform::autostart::WindowsRegistryStartup;
use keeper_platform::autostart::{
    format_startup_command, MockStartupRegistration, StartupRegistrationBackend,
};
#[cfg(all(not(windows), not(target_os = "linux")))]
use keeper_platform::ipc::mock_pipe::UnixLocalTransportServer;
#[cfg(windows)]
use keeper_platform::ipc::windows_pipe::{ConsumerPipeServer, WindowsNamedPipeServer};
use keeper_platform::ipc::LocalTransportServer;
#[cfg(windows)]
use keeper_platform::ipc::{
    build_broker_pipe_sddl_for_runner, validate_pipe_path, PipeServerConfig,
};
#[cfg(windows)]
use keeper_platform::keyring::windows_keyring::WinCredDpapiKeyring;
use keeper_platform::keyring::{InMemoryKeyring, KeyringBackend};
#[cfg(target_os = "linux")]
use keeper_platform::linux::{
    autostart::LinuxXdgAutostart,
    clipboard::LinuxClipboardBackend,
    ipc::{
        current_effective_uid as linux_effective_uid,
        default_broker_socket_path as linux_default_broker_socket_path,
        default_connect_socket_path as linux_default_connect_socket_path, ConsumerUnixSocketServer,
        LinuxUnixSocketServer,
    },
    keyring::LinuxKeyring,
    session::LinuxSessionLockMonitor,
};
#[cfg(windows)]
use keeper_platform::session::windows_session::{
    Win32ClipboardBackend, WinSessionLockProbe, WtsSessionWatcher,
};
#[cfg(target_os = "linux")]
use keeper_platform::session::DEFAULT_IDLE_AUTO_LOCK_TIMEOUT;
use keeper_platform::session::{
    MockClipboardBackend, MockSessionLockMonitor, PasswordClipboard, SessionLockMonitor,
    SessionLockState,
};
use keeper_policy::{
    group_location, is_blocked_tier2_interpreter, mint_session_token, now_unix_secs,
    ActivityQueryFilter, ActivityStore, Approval, ApprovalQueue, Attribution, BeginActivity,
    ChangeStatus, Choice, EditPolicy, EditPreview, EditRecord, FinishActivity, Grant,
    GrantStatus as PolicyGrantStatus, GrantStore, Item, PolicyError, Registration, RuleTier,
    SavedRule, Scope, StartupUnlockStatus, VaultTarget, Workspace, SECURITY_ALERT_EXFIL_BLOCKED,
    SECURITY_ALERT_REDACTION_TRIGGERED,
};
use keeper_transports::DefaultTransportBackend;
use keeper_vault::{
    GroupTreeNode, KdbxVault, OwnerSnapshot, SecretPayload, SecretPurpose, SecretText,
    TotpSettings, VaultEditSpec, VaultError, VaultWorkerClient, VaultWorkerConfig,
};
use parking_lot::{Mutex, RwLock};
use std::str::FromStr;
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::remote_cli::detect_endpoint_transport;
use crate::remote_receiver::{
    create_pairing, load_remote_receiver_config, revoke_pairing, save_remote_receiver_config,
    status_dto_from_config, validate_advertise_host, validate_receiver_bind_addr,
    RemoteReceiverHandle,
};
use crate::security::{
    require_mouse_decisions, ReviewDecisionInput, ReviewDecisionKind, ReviewKind, ReviewModalGuard,
    SecretInput,
};
use crate::service::{
    current_epoch_ms, current_epoch_secs, format_lifespan, generate_unambiguous_owner_password,
    map_owner_prompt_error, sync_option_metadata,
    validate_next_decision_interaction_with_server_elapsed, validate_trusted_ui_interaction,
    AccessSettingsDto, ActivityFilter, ActivityRow, AddPairedRemoteUserInput, AgentStatusDto,
    ClientIntegrationInstallResult, ClipboardCopyReceipt, CreateEntryInput, CreateGroupInput,
    CreatedRemotePairingDto, CredentialActionSummary, EditFieldDiffDto, EditSummaryDto,
    EntryDetail, EntryRow, ExtensionSummaryDto, GrantRow, GrantStatus, GroupNode, MoveEntryOutcome,
    MoveEntryToVaultInput, NextApprovalDecisionChoice, NextApprovalDecisionInput,
    NextApprovalDecisionOutcome, NextPendingApprovalDto, PairConsumerResponseDto,
    PairedConsumerDto, PairedRemoteUserDto, PendingReviewItem, PermissionDiffDto,
    RemoteReceiverStatusDto, RemoteUserTestResultDto, ReviewCandidateDto, ReviewDecisionOutcome,
    ReviewPermissionDetailDto, ReviewResourceDto, SavedRuleDto, ScopeRow, ServiceError,
    SettingsUpdateDto, TrustedUiInteractionDto, UpdateEntryInput, UpdateRemoteReceiverInput,
    UsageSummaryDto, VaultSummary, WorkspaceService, MAX_DAYS_SETTING, MIN_DAYS_SETTING,
    PAIRING_CLIPBOARD_TTL_SECS, PASSWORD_CLIPBOARD_TTL_SECS,
};
use crate::setup::{build_windows_client_setup, install_client_integration};
use crate::updates::{
    download_and_launch_msi_update, evaluate_update_non_destructive, fetch_latest_release_advisory,
    load_or_init_installation, resolved_releases_api_url, save_installation, InstallationMetadata,
    ReleaseAdvisory, UpdateApplyOutcome, UpdateCheckOutcome, UpdateError, UpdateStatus,
    DEFAULT_RELEASE_FEED_URL, DEFAULT_UPSTREAM_REPO,
};

/// Default Windows Named Pipe IPC endpoint for the Keeper broker.
pub const DEFAULT_WINDOWS_BROKER_ENDPOINT: &str = r"\\.\pipe\keeper-agent";

/// Default approval queue timeout matching `protocol.py:APPROVAL_TIMEOUT`.
const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 60;
/// Default approval queue concurrency limit.
const DEFAULT_APPROVAL_CAPACITY: usize = 4;
/// Default bounded duration constant retained for backwards-compatible callers/tests.
/// Production [`LiveWorkspaceService::start_startup_auto_unlock`] retries retryable offline-share
/// errors indefinitely on a gentle backoff cadence until the vault file becomes reachable.
pub const STARTUP_AUTO_UNLOCK_MAX_DURATION: Duration = Duration::from_secs(120);
/// Default retry backoff sequence before repeating the final 30s interval while a vault file or
/// network share (e.g. SMB `Z:\` or `/mnt/...`) is temporarily offline.
const STARTUP_AUTO_UNLOCK_BACKOFF: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(30),
];
/// Timeout for pre-checking database/key-file existence on `spawn_blocking` so an unresponsive
/// SMB/CIFS share never stalls the Tokio runtime or delays startup.
const FILE_PRESENCE_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
enum PresenceProbeError {
    MissingFile(String),
    NotAFile(String),
    Io(String),
}

type PresenceProbeSlot = watch::Receiver<Option<Result<(), PresenceProbeError>>>;

struct PresenceProbeCleanupGuard {
    map: Arc<Mutex<HashMap<Uuid, PresenceProbeSlot>>>,
    vault_id: Uuid,
}

impl Drop for PresenceProbeCleanupGuard {
    fn drop(&mut self) {
        self.map.lock().remove(&self.vault_id);
    }
}

struct StartupRetryHandle {
    task_id: u64,
    cancel_tx: watch::Sender<bool>,
    abort_handle: tokio::task::AbortHandle,
}

#[allow(clippy::large_enum_variant)]
enum OpenedVaultHandle {
    InProcess {
        provider: Arc<InProcessKdbxProvider>,
        vault: KdbxVault,
    },
    Worker {
        provider: Arc<VaultWorkerProvider>,
        client: VaultWorkerClient,
    },
}

impl OpenedVaultHandle {
    fn insert(self, vault_id: Uuid) {
        match self {
            Self::InProcess { provider, vault } => provider.insert_vault(vault_id, vault),
            Self::Worker { provider, client } => provider.insert_worker(vault_id, client),
        }
    }

    async fn discard(self) {
        match self {
            Self::InProcess { mut vault, .. } => {
                vault.lock();
                drop(vault);
            }
            Self::Worker { client, .. } => {
                client.shutdown().await;
            }
        }
    }
}

enum UnlockAttemptError {
    Retryable(ServiceError),
    Permanent(ServiceError),
}

impl UnlockAttemptError {
    fn is_retryable(&self) -> bool {
        matches!(self, Self::Retryable(_))
    }

    fn into_service_error(self) -> ServiceError {
        match self {
            Self::Retryable(err) | Self::Permanent(err) => err,
        }
    }
}

/// Configuration for opening [`LiveWorkspaceService`].
#[derive(Debug, Clone)]
pub struct LiveWorkspaceConfig {
    /// Persistent workspace directory holding `access.json`, `workspace.json`,
    /// `tokens.json`, `discovery.json`, `activity.sqlite`, and `installation.json`.
    pub data_dir: PathBuf,
    /// Broker local IPC endpoint (`\\.\pipe\keeper-agent` on Windows, `<data_dir>/keeper-agent.sock` otherwise).
    pub broker_endpoint: String,
    /// Optional explicit Tier-3 Consumer IPC endpoint override (for isolated E2E runs).
    pub consumer_endpoint: Option<String>,
    /// Optional explicit MCP `keeper-connect` IPC endpoint override (bypasses Windows `KeeperRunner` service check).
    pub connect_endpoint: Option<String>,
    /// Unique installation identifier persisted in `installation.json`.
    pub install_id: String,
    /// Whether vault master passwords may be saved/retrieved from the configured keyring.
    pub use_keyring: bool,
    /// Optional explicit installation directory for binary resolution & client setup snippets.
    pub install_dir: Option<PathBuf>,
    /// Protected clipboard expiration duration (default: 30 seconds).
    pub clipboard_ttl: Duration,
    /// Timeout for pending one-shot broker usage approvals (default: 60 seconds).
    pub approval_timeout: Duration,
    /// Maximum concurrent pending usage approvals in [`ApprovalQueue`].
    pub approval_capacity: usize,
    /// Whether broker dispatching/resume is enabled.
    pub broker_enabled: bool,
    /// When `true`, only vaults marked `autonomous_sandbox = true` may be unlocked.
    pub autonomous_only: bool,
    /// When `true`, the broker runs without an interactive GUI and fails fast on JIT approval requests.
    pub headless_mode: bool,
}

impl LiveWorkspaceConfig {
    /// Resolves the platform default Keeper data directory:
    /// - Windows: `%LOCALAPPDATA%\Keeper`
    /// - Non-Windows: `$XDG_DATA_HOME/keeper` or `$HOME/.local/share/keeper`
    pub fn default_data_dir() -> PathBuf {
        #[cfg(windows)]
        {
            if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
                return PathBuf::from(local).join("Keeper");
            }
            if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
                return PathBuf::from(profile)
                    .join("AppData")
                    .join("Local")
                    .join("Keeper");
            }
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("keeper-data")
        }
        #[cfg(not(windows))]
        {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                return PathBuf::from(xdg).join("keeper");
            }
            if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                return PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("keeper");
            }
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".keeper-data")
        }
    }

    /// Resolves the platform default broker IPC endpoint for `data_dir`.
    pub fn default_broker_endpoint(data_dir: &Path) -> String {
        #[cfg(windows)]
        {
            let _ = data_dir;
            keeper_platform::current_user_sid()
                .ok()
                .and_then(|sid| keeper_platform::ipc::broker_pipe_path(&sid).ok())
                .unwrap_or_else(|| DEFAULT_WINDOWS_BROKER_ENDPOINT.to_owned())
        }
        #[cfg(target_os = "linux")]
        {
            if data_dir == Self::default_data_dir() {
                linux_default_broker_socket_path()
                    .to_string_lossy()
                    .into_owned()
            } else {
                data_dir.join("broker.sock").to_string_lossy().into_owned()
            }
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            data_dir
                .join("keeper-agent.sock")
                .to_string_lossy()
                .into_owned()
        }
    }

    /// Resolves the platform default `keeper-connect` MCP bridge IPC endpoint.
    pub fn default_connect_endpoint(data_dir: &Path) -> Result<String, ServiceError> {
        #[cfg(windows)]
        {
            let _ = data_dir;
            let sid = keeper_platform::current_user_sid()
                .map_err(|e| ServiceError::Conflict(format!("Failed to resolve user SID: {e}")))?;
            keeper_platform::ipc::connect_pipe_path(&sid).map_err(|e| {
                ServiceError::Conflict(format!("Failed to build connect pipe path: {e}"))
            })
        }
        #[cfg(target_os = "linux")]
        {
            if data_dir == Self::default_data_dir() {
                Ok(linux_default_connect_socket_path()
                    .to_string_lossy()
                    .into_owned())
            } else {
                Ok(data_dir
                    .join(keeper_platform::ipc::CONNECT_SOCKET_NAME)
                    .to_string_lossy()
                    .into_owned())
            }
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            if data_dir == Self::default_data_dir() {
                let uid = current_effective_uid().map_err(|e| {
                    ServiceError::Conflict(format!("Failed to resolve effective UID: {e}"))
                })?;
                Ok(keeper_platform::ipc::default_unix_connect_socket_path(uid)
                    .to_string_lossy()
                    .into_owned())
            } else {
                Ok(data_dir
                    .join(keeper_platform::ipc::CONNECT_SOCKET_NAME)
                    .to_string_lossy()
                    .into_owned())
            }
        }
    }

    /// Builds a configuration anchored at an explicit `data_dir` (ideal for tests & isolated runs).
    pub fn for_data_dir(data_dir: impl AsRef<Path>) -> Self {
        let data_dir = data_dir.as_ref().to_path_buf();
        let broker_endpoint = Self::default_broker_endpoint(&data_dir);
        Self {
            data_dir,
            broker_endpoint,
            consumer_endpoint: None,
            connect_endpoint: None,
            install_id: Uuid::new_v4().to_string(),
            use_keyring: true,
            install_dir: None,
            clipboard_ttl: Duration::from_secs(PASSWORD_CLIPBOARD_TTL_SECS),
            approval_timeout: Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS),
            approval_capacity: DEFAULT_APPROVAL_CAPACITY,
            broker_enabled: true,
            autonomous_only: false,
            headless_mode: false,
        }
    }
}

impl Default for LiveWorkspaceConfig {
    fn default() -> Self {
        Self::for_data_dir(Self::default_data_dir())
    }
}

/// Vault execution backend selected for [`LiveWorkspaceService`].
#[derive(Debug, Clone)]
pub enum LiveVaultMode {
    /// Production isolated `keeper-vault-worker.exe` child processes via [`VaultWorkerProvider`].
    Worker(VaultWorkerConfig),
    /// Deterministic in-process KDBX4 execution via [`InProcessKdbxProvider`].
    InProcess,
}

impl Default for LiveVaultMode {
    fn default() -> Self {
        Self::Worker(VaultWorkerConfig::default())
    }
}

enum VaultDriver {
    Worker {
        provider: Arc<VaultWorkerProvider>,
        config: VaultWorkerConfig,
    },
    InProcess {
        provider: Arc<InProcessKdbxProvider>,
    },
}

impl VaultDriver {
    fn as_provider(&self) -> Arc<dyn VaultSecretProvider> {
        match self {
            Self::Worker { provider, .. } => Arc::clone(provider) as Arc<dyn VaultSecretProvider>,
            Self::InProcess { provider } => Arc::clone(provider) as Arc<dyn VaultSecretProvider>,
        }
    }
}

enum ClipboardDriver {
    #[cfg(windows)]
    Win32 {
        clipboard: PasswordClipboard<Win32ClipboardBackend>,
    },
    #[cfg(target_os = "linux")]
    Linux {
        clipboard: PasswordClipboard<LinuxClipboardBackend>,
    },
    Mock {
        backend: Arc<MockClipboardBackend>,
        clipboard: PasswordClipboard<MockClipboardBackend>,
    },
}

impl ClipboardDriver {
    fn new_platform(ttl: Duration) -> Self {
        #[cfg(windows)]
        {
            Self::Win32 {
                clipboard: PasswordClipboard::with_timeout(
                    Arc::new(Win32ClipboardBackend),
                    ttl,
                    None,
                ),
            }
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux {
                clipboard: PasswordClipboard::with_timeout(
                    Arc::new(LinuxClipboardBackend::new()),
                    ttl,
                    None,
                ),
            }
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            Self::new_mock(ttl)
        }
    }

    fn new_mock(ttl: Duration) -> Self {
        let backend = Arc::new(MockClipboardBackend::new());
        let clipboard = PasswordClipboard::with_timeout(Arc::clone(&backend), ttl, None);
        Self::Mock { backend, clipboard }
    }

    fn new_mock_with_backend(backend: Arc<MockClipboardBackend>, ttl: Duration) -> Self {
        let clipboard = PasswordClipboard::with_timeout(Arc::clone(&backend), ttl, None);
        Self::Mock { backend, clipboard }
    }

    fn copy<F>(&self, secret: &str, is_current: F) -> Result<bool, ServiceError>
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.copy(secret, is_current),
            #[cfg(target_os = "linux")]
            Self::Linux { clipboard } => clipboard.copy(secret, is_current),
            Self::Mock { clipboard, .. } => clipboard.copy(secret, is_current),
        }
        .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[secret])))
    }

    fn check(&self) {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.check(),
            #[cfg(target_os = "linux")]
            Self::Linux { clipboard } => clipboard.check(),
            Self::Mock { clipboard, .. } => clipboard.check(),
        }
    }

    fn clear(&self) {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.clear(),
            #[cfg(target_os = "linux")]
            Self::Linux { clipboard } => clipboard.clear(),
            Self::Mock { clipboard, .. } => clipboard.clear(),
        }
    }

    fn has_active_copy(&self) -> bool {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.has_active_copy(),
            #[cfg(target_os = "linux")]
            Self::Linux { clipboard } => clipboard.has_active_copy(),
            Self::Mock { clipboard, .. } => clipboard.has_active_copy(),
        }
    }

    fn remaining_secs(&self) -> Option<u64> {
        match self {
            #[cfg(windows)]
            Self::Win32 { clipboard } => clipboard.remaining_ttl().map(|d| d.as_secs().max(1)),
            #[cfg(target_os = "linux")]
            Self::Linux { clipboard } => clipboard.remaining_ttl().map(|d| d.as_secs().max(1)),
            Self::Mock { clipboard, .. } => clipboard.remaining_ttl().map(|d| d.as_secs().max(1)),
        }
    }

    fn mock_backend(&self) -> Option<Arc<MockClipboardBackend>> {
        match self {
            #[cfg(windows)]
            Self::Win32 { .. } => None,
            #[cfg(target_os = "linux")]
            Self::Linux { .. } => None,
            Self::Mock { backend, .. } => Some(Arc::clone(backend)),
        }
    }
}

/// Live backend implementation of [`WorkspaceService`] backed by real policy stores,
/// KDBX4 vaults, broker dispatch, DPAPI/in-memory keyring, protected clipboard, and
/// OS session lock monitoring.
pub struct LiveWorkspaceService {
    config: LiveWorkspaceConfig,
    broker: BrokerService,
    vault_driver: VaultDriver,
    keyring: Option<Arc<dyn KeyringBackend>>,
    clipboard: Arc<ClipboardDriver>,
    pairing_clipboard: Arc<ClipboardDriver>,
    startup_backend: Arc<dyn StartupRegistrationBackend>,
    session_monitor: Arc<dyn SessionLockMonitor>,
    #[cfg(target_os = "linux")]
    linux_session_monitor: Option<Arc<LinuxSessionLockMonitor>>,
    desktop_locked: Arc<AtomicBool>,
    last_activity: Mutex<Instant>,
    pending_startup_restore: AtomicBool,
    broker_enabled: AtomicBool,
    modal_guard: Mutex<ReviewModalGuard>,
    next_approval_surfaced_at: Mutex<HashMap<Uuid, Instant>>,
    notice: RwLock<Option<String>>,
    installation: RwLock<InstallationMetadata>,
    last_update_advisory: RwLock<Option<ReleaseAdvisory>>,
    request_popups: AtomicBool,
    startup_retry_tasks: Mutex<HashMap<Uuid, StartupRetryHandle>>,
    paused_desktop_lock_retries: Mutex<HashSet<Uuid>>,
    next_retry_task_id: AtomicU64,
    self_weak: Mutex<Weak<Self>>,
    in_flight_presence_checks: Arc<Mutex<HashMap<Uuid, PresenceProbeSlot>>>,
    vault_op_locks: StdMutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
    in_flight_keyring_items: Arc<Mutex<HashSet<String>>>,
    vault_reload_poller_stop: Mutex<Option<watch::Sender<bool>>>,
    ephemeral_purge_sweeper_stop: Mutex<Option<watch::Sender<bool>>>,
    remote_receiver: Arc<tokio::sync::Mutex<Option<RemoteReceiverHandle>>>,
    remote_receiver_last_error: RwLock<Option<String>>,
}

struct InFlightKeyringGuard {
    set: Arc<Mutex<HashSet<String>>>,
    item_id: String,
}

impl InFlightKeyringGuard {
    fn acquire(set: &Arc<Mutex<HashSet<String>>>, item_id: String) -> Self {
        set.lock().insert(item_id.clone());
        Self {
            set: Arc::clone(set),
            item_id,
        }
    }
}

impl Drop for InFlightKeyringGuard {
    fn drop(&mut self) {
        self.set.lock().remove(&self.item_id);
    }
}

impl Drop for LiveWorkspaceService {
    fn drop(&mut self) {
        self.stop_vault_reload_poller();
        self.stop_ephemeral_purge_sweeper();
        self.cancel_all_startup_retries();
        self.broker.scoped().shutdown_cleanup();
    }
}

impl LiveWorkspaceService {
    /// Opens a live workspace using platform defaults (`VaultWorkerProvider`, Windows DPAPI
    /// keyring + Win32 clipboard + WTS/input-desktop probe on Windows; in-memory/Unix test
    /// backends on non-Windows).
    pub fn open(config: LiveWorkspaceConfig) -> Result<Self, ServiceError> {
        Self::open_with_all_options(
            config,
            LiveVaultMode::default(),
            None,
            None,
            None,
            None,
            false,
        )
    }

    /// Opens a live workspace backed by [`InProcessKdbxProvider`] and mockable sandbox helpers,
    /// designed for fast deterministic integration tests.
    pub fn open_for_testing(
        config: LiveWorkspaceConfig,
        session_monitor: Option<Arc<dyn SessionLockMonitor>>,
    ) -> Result<Self, ServiceError> {
        let monitor = session_monitor
            .unwrap_or_else(|| Arc::new(MockSessionLockMonitor::new(SessionLockState::Unlocked)));
        Self::open_with_all_options(
            config,
            LiveVaultMode::InProcess,
            Some(Arc::new(InMemoryKeyring::new())),
            Some(monitor),
            None,
            Some(Arc::new(MockStartupRegistration::new())),
            true,
        )
    }

    /// Opens a live workspace for tests with explicit keyring, session monitor, and startup
    /// registration backend overrides (ideal for close/reopen lifecycle tests).
    pub fn open_for_testing_with_backends(
        config: LiveWorkspaceConfig,
        keyring_override: Option<Arc<dyn KeyringBackend>>,
        session_monitor: Option<Arc<dyn SessionLockMonitor>>,
        startup_backend: Option<Arc<dyn StartupRegistrationBackend>>,
    ) -> Result<Self, ServiceError> {
        let monitor = session_monitor
            .unwrap_or_else(|| Arc::new(MockSessionLockMonitor::new(SessionLockState::Unlocked)));
        let keyring = keyring_override.unwrap_or_else(|| Arc::new(InMemoryKeyring::new()));
        let startup = startup_backend.unwrap_or_else(|| Arc::new(MockStartupRegistration::new()));
        Self::open_with_all_options(
            config,
            LiveVaultMode::InProcess,
            Some(keyring),
            Some(monitor),
            None,
            Some(startup),
            true,
        )
    }

    /// Advanced constructor allowing explicit injection of vault mode, keyring backend,
    /// session lock monitor, transport backend, and mock vs OS clipboard backend.
    pub fn open_with_options(
        config: LiveWorkspaceConfig,
        vault_mode: LiveVaultMode,
        keyring_override: Option<Arc<dyn KeyringBackend>>,
        session_monitor: Option<Arc<dyn SessionLockMonitor>>,
        transport_override: Option<Arc<DefaultTransportBackend>>,
        use_mock_clipboard: bool,
    ) -> Result<Self, ServiceError> {
        Self::open_with_all_options(
            config,
            vault_mode,
            keyring_override,
            session_monitor,
            transport_override,
            None,
            use_mock_clipboard,
        )
    }

    /// Full constructor allowing explicit injection of all OS boundary backends including
    /// [`StartupRegistrationBackend`].
    pub fn open_with_all_options(
        mut config: LiveWorkspaceConfig,
        vault_mode: LiveVaultMode,
        keyring_override: Option<Arc<dyn KeyringBackend>>,
        session_monitor: Option<Arc<dyn SessionLockMonitor>>,
        transport_override: Option<Arc<DefaultTransportBackend>>,
        startup_backend_override: Option<Arc<dyn StartupRegistrationBackend>>,
        use_mock_clipboard: bool,
    ) -> Result<Self, ServiceError> {
        std::fs::create_dir_all(&config.data_dir)
            .map_err(|e| ServiceError::Conflict(format!("Failed to prepare data dir: {e}")))?;

        let install_dir_str = config
            .install_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let installation = load_or_init_installation(
            &config.data_dir,
            &config.install_id,
            install_dir_str.as_deref(),
        )
        .map_err(|e| ServiceError::Conflict(format!("Installation metadata error: {e}")))?;
        config.install_id = installation.install_id.clone();

        let mut workspace = Workspace::open(&config.data_dir).map_err(map_policy_err)?;
        let retention_days = workspace.settings.retention_days;
        let request_popups = workspace
            .notifications_store
            .read()
            .map_err(map_policy_err)?;

        let activity = ActivityStore::new(config.data_dir.join("activity.sqlite"));
        activity.recover(retention_days).map_err(map_policy_err)?;

        let grants =
            GrantStore::open(&config.data_dir, &workspace, &activity).map_err(map_policy_err)?;

        let keyring: Option<Arc<dyn KeyringBackend>> = if !config.use_keyring {
            None
        } else if let Some(kr) = keyring_override {
            Some(kr)
        } else {
            #[cfg(windows)]
            {
                Some(Arc::new(WinCredDpapiKeyring::new()))
            }
            #[cfg(target_os = "linux")]
            {
                if config.data_dir != LiveWorkspaceConfig::default_data_dir() {
                    Some(Arc::new(LinuxKeyring::with_fallback_dir(&config.data_dir)))
                } else {
                    Some(Arc::new(LinuxKeyring::new()))
                }
            }
            #[cfg(all(not(windows), not(target_os = "linux")))]
            {
                Some(Arc::new(InMemoryKeyring::new()))
            }
        };

        if let Some(ref kr) = keyring {
            let kr_ref = Arc::clone(kr);
            let _ = workspace.registry.cleanup_pending(|item_id| {
                kr_ref
                    .remove(item_id)
                    .map_err(|e| PolicyError::Keyring(e.to_string()))
            });
        }

        let vault_driver = match vault_mode {
            LiveVaultMode::Worker(mut worker_cfg) => {
                if worker_cfg.executable.is_none() {
                    if let Some(ref dir) = config.install_dir {
                        let bin_name = if cfg!(windows) {
                            "keeper-vault-worker.exe"
                        } else {
                            "keeper-vault-worker"
                        };
                        let candidate = dir.join(bin_name);
                        if candidate.is_file() {
                            worker_cfg.executable = Some(candidate);
                        }
                    }
                    if worker_cfg.executable.is_none() {
                        worker_cfg.executable =
                            keeper_platform::paths::discover_helper_binary("keeper-vault-worker");
                    }
                }
                VaultDriver::Worker {
                    provider: Arc::new(VaultWorkerProvider::new()),
                    config: worker_cfg,
                }
            }
            LiveVaultMode::InProcess => VaultDriver::InProcess {
                provider: Arc::new(InProcessKdbxProvider::new()),
            },
        };

        let approvals = Arc::new(ApprovalQueue::new(
            config.approval_timeout,
            config.approval_capacity,
        ));
        let transport =
            transport_override.unwrap_or_else(|| Arc::new(DefaultTransportBackend::default()));
        let command_runner = Arc::new(SandboxCommandRunner);

        let broker = BrokerService::new(
            workspace,
            grants,
            activity,
            approvals,
            vault_driver.as_provider(),
            transport,
            command_runner,
        );
        broker.scoped().set_headless_mode(config.headless_mode);
        if let Some(ref ep) = config.consumer_endpoint {
            broker.scoped().set_consumer_endpoint(ep.clone());
        }
        if let Some(ref kr) = keyring {
            broker
                .scoped()
                .set_remote_user_store(Arc::new(RemoteUserStore::new_with_keyring(
                    &config.data_dir,
                    Arc::clone(kr),
                )));
        }

        let (clipboard, pairing_clipboard) = if use_mock_clipboard {
            let clip = Arc::new(ClipboardDriver::new_mock(config.clipboard_ttl));
            let pair_clip = if let Some(backend) = clip.mock_backend() {
                Arc::new(ClipboardDriver::new_mock_with_backend(
                    backend,
                    Duration::from_secs(PAIRING_CLIPBOARD_TTL_SECS),
                ))
            } else {
                Arc::new(ClipboardDriver::new_mock(Duration::from_secs(
                    PAIRING_CLIPBOARD_TTL_SECS,
                )))
            };
            (clip, pair_clip)
        } else {
            (
                Arc::new(ClipboardDriver::new_platform(config.clipboard_ttl)),
                Arc::new(ClipboardDriver::new_platform(Duration::from_secs(
                    PAIRING_CLIPBOARD_TTL_SECS,
                ))),
            )
        };

        let startup_backend: Arc<dyn StartupRegistrationBackend> = match startup_backend_override {
            Some(backend) => backend,
            None if use_mock_clipboard => Arc::new(MockStartupRegistration::new()),
            None => {
                #[cfg(windows)]
                {
                    Arc::new(WindowsRegistryStartup::new())
                }
                #[cfg(target_os = "linux")]
                {
                    Arc::new(LinuxXdgAutostart::new())
                }
                #[cfg(all(not(windows), not(target_os = "linux")))]
                {
                    Arc::new(MockStartupRegistration::new())
                }
            }
        };

        // Reconcile the registered startup command path if both access.json and the OS registry
        // currently have startup enabled (e.g. after moving/upgrading the install directory).
        let persisted_start_on_startup = broker
            .scoped()
            .lock_state()
            .workspace
            .settings
            .start_on_startup;
        if persisted_start_on_startup {
            if let Ok(Some(existing_cmd)) = startup_backend.read_command() {
                if !existing_cmd.trim().is_empty() {
                    if let Ok(exe) = resolve_startup_executable(&config) {
                        if let Ok(expected_cmd) = format_startup_command(&exe) {
                            if !existing_cmd.eq_ignore_ascii_case(&expected_cmd) {
                                let _ = startup_backend.set_enabled(true, &exe);
                            }
                        }
                    }
                }
            }
        }

        #[cfg(target_os = "linux")]
        let mut linux_session_monitor: Option<Arc<LinuxSessionLockMonitor>> = None;

        let monitor: Arc<dyn SessionLockMonitor> = match session_monitor {
            Some(m) => m,
            None => {
                #[cfg(windows)]
                {
                    Arc::new(WinSessionLockProbe)
                }
                #[cfg(target_os = "linux")]
                {
                    let mon =
                        Arc::new(LinuxSessionLockMonitor::new(DEFAULT_IDLE_AUTO_LOCK_TIMEOUT));
                    linux_session_monitor = Some(Arc::clone(&mon));
                    mon
                }
                #[cfg(all(not(windows), not(target_os = "linux")))]
                {
                    Arc::new(MockSessionLockMonitor::new(SessionLockState::Unlocked))
                }
            }
        };
        let initial_locked = monitor.probe_state().is_locked();
        let mut modal_guard = ReviewModalGuard::new();
        modal_guard.set_desktop_locked(initial_locked);

        let broker_enabled = config.broker_enabled;
        let service = Self {
            config,
            broker,
            vault_driver,
            keyring,
            clipboard,
            pairing_clipboard,
            startup_backend,
            session_monitor: monitor,
            #[cfg(target_os = "linux")]
            linux_session_monitor,
            desktop_locked: Arc::new(AtomicBool::new(initial_locked)),
            last_activity: Mutex::new(Instant::now()),
            pending_startup_restore: AtomicBool::new(initial_locked),
            broker_enabled: AtomicBool::new(broker_enabled),
            modal_guard: Mutex::new(modal_guard),
            next_approval_surfaced_at: Mutex::new(HashMap::new()),
            notice: RwLock::new(None),
            installation: RwLock::new(installation),
            last_update_advisory: RwLock::new(None),
            request_popups: AtomicBool::new(request_popups),
            startup_retry_tasks: Mutex::new(HashMap::new()),
            paused_desktop_lock_retries: Mutex::new(HashSet::new()),
            next_retry_task_id: AtomicU64::new(1),
            self_weak: Mutex::new(Weak::new()),
            in_flight_presence_checks: Arc::new(Mutex::new(HashMap::new())),
            vault_op_locks: StdMutex::new(HashMap::new()),
            in_flight_keyring_items: Arc::new(Mutex::new(HashSet::new())),
            vault_reload_poller_stop: Mutex::new(None),
            ephemeral_purge_sweeper_stop: Mutex::new(None),
            remote_receiver: Arc::new(tokio::sync::Mutex::new(None)),
            remote_receiver_last_error: RwLock::new(None),
        };

        if initial_locked {
            service.broker.scoped().set_desktop_locked(true);
            let mut state = service.broker.scoped().lock_state();
            if state.workspace.settings.lock_on_sleep && !state.workspace.has_any_autonomous_vault()
            {
                state.workspace.lock_all();
            }
        }
        Ok(service)
    }

    /// Returns the workspace configuration.
    pub fn config(&self) -> &LiveWorkspaceConfig {
        &self.config
    }

    /// Returns the underlying [`BrokerService`] for IPC routing or direct broker calls.
    pub fn broker_service(&self) -> &BrokerService {
        &self.broker
    }

    /// Returns the underlying [`ScopedBroker`].
    pub fn scoped_broker(&self) -> &ScopedBroker {
        self.broker.scoped()
    }

    /// Returns a clone of the current `installation.json` metadata.
    pub fn installation_metadata(&self) -> InstallationMetadata {
        self.installation.read().clone()
    }

    /// Persists `owner_plane_initialized = true` into `<data_dir>/installation.json` and updates
    /// the in-memory metadata snapshot.
    pub fn mark_owner_plane_initialized(&self) -> Result<(), ServiceError> {
        let mut updated = self.installation.read().clone();
        if !updated.owner_plane_initialized {
            updated.owner_plane_initialized = true;
            save_installation(&self.config.data_dir, &updated)
                .map_err(|e| ServiceError::Conflict(e.to_string()))?;
            *self.installation.write() = updated;
        }
        Ok(())
    }

    /// Evaluates upstream releases non-destructively and updates `last_checked_at` in
    /// `installation.json`.
    pub fn check_updates_non_destructive(
        &self,
        advisory: Option<&ReleaseAdvisory>,
    ) -> Result<UpdateCheckOutcome, ServiceError> {
        let current = self.installation.read().clone();
        let (updated, outcome) =
            evaluate_update_non_destructive(&current, advisory, current_epoch_secs())
                .map_err(|e| ServiceError::Validation(e.to_string()))?;
        save_installation(&self.config.data_dir, &updated)
            .map_err(|e| ServiceError::Conflict(e.to_string()))?;
        *self.installation.write() = updated;
        Ok(outcome)
    }

    /// Registers a KeePass database in `workspace.json` so it appears in the workspace and
    /// policy registry.
    pub fn register_vault(
        &self,
        id: Option<Uuid>,
        name: impl Into<String>,
        database: PathBuf,
        key_file: Option<PathBuf>,
    ) -> Result<VaultSummary, ServiceError> {
        let vault_id = id.unwrap_or_else(Uuid::new_v4);
        let reg = Registration {
            id: vault_id,
            name: name.into(),
            target: VaultTarget { database, key_file },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: false,
        };
        let mut state = self.broker.scoped().lock_state();
        state
            .workspace
            .registry
            .upsert(reg)
            .map_err(map_policy_err)?;
        let saved = state
            .workspace
            .registry
            .get(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        Ok(build_vault_summary(
            &state.workspace,
            saved,
            self.has_saved_password(saved),
        ))
    }

    /// Returns `true` if Keeper currently owns an unexpired clipboard copy.
    pub fn has_clipboard_secret(&self) -> bool {
        self.clipboard.check();
        self.clipboard.has_active_copy()
    }

    /// Exposes the mock clipboard backend when constructed in mock/test mode.
    pub fn mock_clipboard_backend(&self) -> Option<Arc<MockClipboardBackend>> {
        self.clipboard.mock_backend()
    }

    /// Polls [`SessionLockMonitor`] and reconciles desktop/vault lock state on change,
    /// also enforcing optional idle auto-lock when `auto_lock_idle_minutes` is configured.
    pub async fn sync_session_lock_from_monitor(&self) -> Result<AgentStatusDto, ServiceError> {
        let locked = self.session_monitor.probe_state().is_locked();
        if locked != self.desktop_locked.load(Ordering::SeqCst) {
            return self.set_desktop_locked(locked).await;
        }
        let _ = self.check_idle_auto_lock().await;
        self.get_status().await
    }

    /// Records user/owner activity for the optional idle auto-lock timer.
    pub fn record_activity(&self) {
        *self.last_activity.lock() = Instant::now();
    }

    /// Enforces `auto_lock_idle_minutes` when explicitly configured (`Some(minutes)`).
    /// When `None` (default), performs NO idle auto-locking.
    pub async fn check_idle_auto_lock(&self) -> Result<bool, ServiceError> {
        let idle_mins = {
            let state = self.broker.scoped().lock_state();
            state.workspace.settings.auto_lock_idle_minutes
        };
        let Some(mins) = idle_mins else {
            return Ok(false);
        };
        let threshold = Duration::from_secs(u64::from(mins).saturating_mul(60));
        if self.last_activity.lock().elapsed() < threshold {
            return Ok(false);
        }
        self.lock_non_autonomous_vaults_if_unlocked().await
    }

    async fn lock_non_autonomous_vaults_if_unlocked(&self) -> Result<bool, ServiceError> {
        let unlocked_guarded: Vec<Uuid> = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .registrations()
                .iter()
                .filter(|r| !r.autonomous_sandbox && state.workspace.owner_session(r.id).is_some())
                .map(|r| r.id)
                .collect()
        };
        if unlocked_guarded.is_empty() {
            return Ok(false);
        }
        self.clipboard.clear();
        self.pairing_clipboard.clear();
        for vid in unlocked_guarded {
            let op_lock = self.vault_op_lock(vid);
            let _op_guard = op_lock.lock().await;
            let _ = self.broker.scoped().lock_vault(vid).await;
        }
        self.broker.scoped().notify_state_changed();
        Ok(true)
    }

    /// Starts the Remote User Prompt Receiver if enabled in `<data_dir>/remote-receiver.json`.
    pub async fn start_remote_receiver_if_enabled(&self) {
        let cfg = match load_remote_receiver_config(&self.config.data_dir) {
            Ok(c) => c,
            Err(err) => {
                *self.remote_receiver_last_error.write() = Some(err.clone());
                tracing::error!(error = %err, "Failed loading remote-receiver.json");
                return;
            }
        };
        if !cfg.enabled {
            return;
        }
        let mode = if self.config.headless_mode {
            "headless"
        } else {
            "desktop"
        };
        match RemoteReceiverHandle::start(
            self.config.data_dir.clone(),
            self.broker.scoped().clone(),
            mode,
            cfg,
            false,
        )
        .await
        {
            Ok(handle) => {
                *self.remote_receiver_last_error.write() = None;
                tracing::info!(
                    bind = %handle.bound_addr(),
                    "Keeper Remote User Prompt Receiver started."
                );
                self.install_remote_receiver_handle(handle).await;
            }
            Err(err) => {
                *self.remote_receiver_last_error.write() = Some(err.clone());
                tracing::error!(error = %err, "Failed starting Keeper Remote User Prompt Receiver");
            }
        }
    }

    /// Installs an already-started [`RemoteReceiverHandle`] (shuts down any prior handle first).
    pub async fn install_remote_receiver_handle(&self, handle: RemoteReceiverHandle) {
        let prev = {
            let mut slot = self.remote_receiver.lock().await;
            slot.replace(handle)
        };
        if let Some(old) = prev {
            old.shutdown().await;
        }
    }

    /// Gracefully stops any running [`RemoteReceiverHandle`].
    pub async fn stop_remote_receiver(&self) {
        let existing = {
            let mut slot = self.remote_receiver.lock().await;
            slot.take()
        };
        if let Some(handle) = existing {
            handle.shutdown().await;
        }
    }

    /// Returns `(endpoint_url, bind_addr, cert_sha256)` if a Remote Receiver is currently running.
    pub async fn running_remote_receiver_endpoints(
        &self,
    ) -> (Option<String>, Option<String>, Option<String>) {
        let slot = self.remote_receiver.lock().await;
        match slot.as_ref() {
            Some(h) => (
                Some(h.endpoint_url()),
                Some(h.bound_addr().to_string()),
                Some(h.cert_sha256().to_owned()),
            ),
            None => (None, None, None),
        }
    }

    /// Clears the protected clipboard immediately (used by synchronous OS session-lock hooks).
    pub fn clear_clipboard_now(&self) {
        self.clipboard.clear();
        self.pairing_clipboard.clear();
    }

    fn has_saved_password(&self, reg: &Registration) -> bool {
        self.config.use_keyring && self.keyring.is_some() && reg.item.is_some()
    }

    async fn entry_has_password(&self, vault_id: Uuid, entry_id: Uuid) -> bool {
        match &self.vault_driver {
            VaultDriver::InProcess { provider } => provider
                .with_vault(vault_id, |vault| {
                    Ok(vault
                        .entry_password(entry_id)
                        .map(|pw| !pw.is_empty())
                        .unwrap_or(false))
                })
                .unwrap_or(false),
            VaultDriver::Worker { provider, .. } => match provider
                .get_owner_secret(vault_id, entry_id, SecretPurpose::Password)
                .await
            {
                Ok(SecretPayload::Password { password, .. }) => {
                    !password.into_zeroizing().is_empty()
                }
                _ => false,
            },
        }
    }

    async fn entries_have_password(
        &self,
        vault_id: Uuid,
        entry_ids: &[Uuid],
    ) -> HashMap<Uuid, bool> {
        if entry_ids.is_empty() {
            return HashMap::new();
        }
        match &self.vault_driver {
            VaultDriver::InProcess { provider } => provider
                .with_vault(vault_id, |vault| {
                    let mut map = HashMap::with_capacity(entry_ids.len());
                    for &entry_id in entry_ids {
                        let present = vault
                            .entry_password(entry_id)
                            .map(|pw| !pw.is_empty())
                            .unwrap_or(false);
                        map.insert(entry_id, present);
                    }
                    Ok(map)
                })
                .unwrap_or_default(),
            VaultDriver::Worker { provider, .. } => {
                let mut map = HashMap::with_capacity(entry_ids.len());
                for &entry_id in entry_ids {
                    let present = match provider
                        .get_owner_secret(vault_id, entry_id, SecretPurpose::Password)
                        .await
                    {
                        Ok(SecretPayload::Password { password, .. }) => {
                            !password.into_zeroizing().is_empty()
                        }
                        _ => false,
                    };
                    map.insert(entry_id, present);
                }
                map
            }
        }
    }

    fn copy_is_current_predicate(
        &self,
        vault_id: Uuid,
    ) -> impl Fn() -> bool + Send + Sync + 'static {
        let broker = self.broker.clone();
        let desktop_locked = Arc::clone(&self.desktop_locked);
        move || {
            !desktop_locked.load(Ordering::SeqCst)
                && broker
                    .scoped()
                    .lock_state()
                    .workspace
                    .owner_session(vault_id)
                    .is_some()
        }
    }

    /// Returns the per-vault async serialization mutex so concurrent unlock, lock,
    /// lock-all, and desktop lock transitions on the same vault never double-spawn workers
    /// or race across async boundaries.
    fn vault_op_lock(&self, vault_id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = match self.vault_op_locks.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(
            guard
                .entry(vault_id)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Cancels any active startup auto-unlock retry task for `vault_id`.
    pub fn cancel_startup_retry(&self, vault_id: Uuid) {
        if let Some(handle) = self.startup_retry_tasks.lock().remove(&vault_id) {
            let _ = handle.cancel_tx.send(true);
            handle.abort_handle.abort();
        }
    }

    /// Cancels all active startup auto-unlock retry tasks (called on lock-all, shutdown, and drop).
    pub fn cancel_all_startup_retries(&self) {
        let handles: Vec<StartupRetryHandle> = self
            .startup_retry_tasks
            .lock()
            .drain()
            .map(|(_, h)| h)
            .collect();
        for handle in handles {
            let _ = handle.cancel_tx.send(true);
            handle.abort_handle.abort();
        }
    }

    /// Starts the periodic lightweight metadata `stat` poller (`5s` default) that automatically
    /// reloads already-unlocked `.kdbx` vaults modified externally (including over SMB/CIFS/NFS).
    pub fn start_vault_reload_poller(&self) {
        self.start_vault_reload_poller_with_interval(
            keeper_broker::DEFAULT_VAULT_RELOAD_POLL_INTERVAL,
        );
    }

    /// Starts (or restarts) the periodic unlocked-vault live-reload poller with a custom interval.
    pub fn start_vault_reload_poller_with_interval(&self, interval: Duration) {
        let stop_tx = self.broker.scoped().spawn_vault_reload_poller(interval);
        let mut slot = self.vault_reload_poller_stop.lock();
        if let Some(prev) = slot.replace(stop_tx) {
            let _ = prev.send(true);
        }
        drop(slot);
        if self.ephemeral_purge_sweeper_stop.lock().is_none() {
            self.start_ephemeral_purge_sweeper();
        }
    }

    /// Stops the periodic unlocked-vault live-reload poller if running.
    pub fn stop_vault_reload_poller(&self) {
        if let Some(stop_tx) = self.vault_reload_poller_stop.lock().take() {
            let _ = stop_tx.send(true);
        }
    }

    /// Starts (or restarts) the periodic background sweeper purging expired RAM-only ephemeral
    /// secrets (`kp-eph://`), ephemeral `secretRef`s, and expired owner prompts.
    pub fn start_ephemeral_purge_sweeper(&self) {
        self.start_ephemeral_purge_sweeper_with_interval(DEFAULT_EPHEMERAL_PURGE_INTERVAL);
    }

    /// Starts (or restarts) the ephemeral purge sweeper with an explicit interval.
    pub fn start_ephemeral_purge_sweeper_with_interval(&self, interval: Duration) {
        let stop_tx = self.broker.scoped().start_ephemeral_purge_sweeper(interval);
        let mut slot = self.ephemeral_purge_sweeper_stop.lock();
        if let Some(prev) = slot.replace(stop_tx) {
            let _ = prev.send(true);
        }
    }

    /// Stops the ephemeral purge sweeper if running.
    pub fn stop_ephemeral_purge_sweeper(&self) {
        if let Some(stop_tx) = self.ephemeral_purge_sweeper_stop.lock().take() {
            let _ = stop_tx.send(true);
        }
    }

    /// Performs full workspace/broker shutdown cleanup: stops background pollers/sweepers,
    /// cancels startup retries, purges all RAM-only ephemeral secrets & `secretRef`s, and
    /// expires pending owner prompts.
    pub fn shutdown_cleanup(&self) {
        self.stop_vault_reload_poller();
        self.stop_ephemeral_purge_sweeper();
        self.cancel_all_startup_retries();
        self.broker.scoped().shutdown_cleanup();
    }

    fn set_startup_unlock_status(&self, vault_id: Uuid, status: StartupUnlockStatus) {
        let changed = {
            let mut state = self.broker.scoped().lock_state();
            let prev = state
                .workspace
                .startup_unlock_status
                .insert(vault_id, status);
            prev != Some(status)
        };
        if changed {
            self.broker.scoped().notify_state_changed();
        }
    }

    fn upgrade_self(&self) -> Option<Arc<Self>> {
        self.self_weak.lock().upgrade()
    }

    /// Runs startup auto-unlock for every eligible vault using the production backoff schedule
    /// (`0s, 1s, 2s, 4s, 5s, 10s, 20s, 30s, ...`), retrying retryable offline-file/network-share
    /// errors indefinitely until the vault becomes reachable (while still failing fast on
    /// permanent errors such as wrong master passwords).
    pub async fn start_startup_auto_unlock(self: &Arc<Self>) {
        self.start_startup_auto_unlock_with_limit(STARTUP_AUTO_UNLOCK_BACKOFF, None)
            .await;
    }

    /// Runs startup auto-unlock with an explicit backoff schedule and bounded total retry budget
    /// (allowing deterministic millisecond-scale integration tests).
    pub async fn start_startup_auto_unlock_with_schedule(
        self: &Arc<Self>,
        backoff: &[Duration],
        max_duration: Duration,
    ) {
        self.start_startup_auto_unlock_with_limit(backoff, Some(max_duration))
            .await;
    }

    /// Runs startup auto-unlock with an explicit backoff schedule and optional total retry budget
    /// (`None` retries retryable I/O / missing-share errors indefinitely).
    pub async fn start_startup_auto_unlock_with_limit(
        self: &Arc<Self>,
        backoff: &[Duration],
        max_duration: Option<Duration>,
    ) {
        self.start_startup_auto_unlock_with_filter(None, false, backoff, max_duration)
            .await;
    }

    async fn start_startup_auto_unlock_with_filter(
        self: &Arc<Self>,
        vault_filter: Option<&HashSet<Uuid>>,
        include_all_saved_for_desktop_unlock: bool,
        backoff: &[Duration],
        max_duration: Option<Duration>,
    ) {
        *self.self_weak.lock() = Arc::downgrade(self);
        let desktop_locked = self.desktop_locked.load(Ordering::SeqCst);
        let active_retries: HashSet<Uuid> =
            self.startup_retry_tasks.lock().keys().copied().collect();
        let candidates: Vec<(Uuid, bool, bool)> = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .registrations()
                .iter()
                .filter(|reg| {
                    vault_filter.is_none_or(|set| set.contains(&reg.id))
                        && !active_retries.contains(&reg.id)
                        && (include_all_saved_for_desktop_unlock
                            || state.workspace.effective_auto_unlock(reg.id))
                        && state.workspace.owner_session(reg.id).is_none()
                        && (!desktop_locked || reg.autonomous_sandbox)
                        && (!self.config.autonomous_only || reg.autonomous_sandbox)
                        && (self.has_saved_password(reg) || reg.target.key_file.is_some())
                })
                .map(|reg| {
                    (
                        reg.id,
                        reg.autonomous_sandbox,
                        state.workspace.effective_auto_unlock(reg.id),
                    )
                })
                .collect()
        };

        let backoff_vec = if backoff.is_empty() {
            vec![Duration::from_secs(5)]
        } else {
            backoff.to_vec()
        };

        // Probe candidates concurrently so one hung network share never delays local vaults.
        let mut join_set = tokio::task::JoinSet::new();
        for (vault_id, autonomous_sandbox, auto_unlock_enabled) in candidates {
            let service = Arc::clone(self);
            let backoff_for_vault = backoff_vec.clone();
            join_set.spawn(async move {
                match service
                    .try_unlock_vault_core(
                        vault_id,
                        None,
                        false,
                        autonomous_sandbox,
                        auto_unlock_enabled,
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(err) if err.is_retryable() => {
                        // Re-check eligibility before arming retry so concurrent disable/remove
                        // or unlock in the window after `try_unlock_vault_core` drops `op_lock`
                        // cannot leave a stray retry task behind.
                        let still_eligible = {
                            let state = service.broker.scoped().lock_state();
                            state.workspace.registry.get(vault_id).is_some_and(|reg| {
                                state.workspace.owner_session(vault_id).is_none()
                                    && state.workspace.effective_auto_unlock(vault_id)
                                    && (!service.desktop_locked.load(Ordering::SeqCst)
                                        || reg.autonomous_sandbox)
                                    && (!service.config.autonomous_only || reg.autonomous_sandbox)
                            })
                        };
                        if still_eligible {
                            service
                                .set_startup_unlock_status(vault_id, StartupUnlockStatus::Retrying);
                            service.spawn_startup_retry_task(
                                vault_id,
                                backoff_for_vault,
                                max_duration,
                            );
                        }
                    }
                    Err(UnlockAttemptError::Permanent(ServiceError::Locked(_))) => {
                        service.set_startup_unlock_status(vault_id, StartupUnlockStatus::Idle);
                    }
                    Err(_) => {
                        let still_auto = {
                            let state = service.broker.scoped().lock_state();
                            state.workspace.effective_auto_unlock(vault_id)
                        };
                        let next_status = if still_auto && auto_unlock_enabled {
                            StartupUnlockStatus::Failed
                        } else {
                            StartupUnlockStatus::Idle
                        };
                        service.set_startup_unlock_status(vault_id, next_status);
                    }
                }
            });
        }
        while join_set.join_next().await.is_some() {}
    }

    fn spawn_startup_retry_task(
        self: &Arc<Self>,
        vault_id: Uuid,
        backoff: Vec<Duration>,
        max_duration: Option<Duration>,
    ) {
        self.cancel_startup_retry(vault_id);
        let task_id = self.next_retry_task_id.fetch_add(1, Ordering::SeqCst);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        // Capture a `Weak` reference so indefinite retry tasks never pin `LiveWorkspaceService`
        // alive and `Drop` always runs when callers drop their `Arc`.
        let weak_service = Arc::downgrade(self);

        let join = tokio::spawn(async move {
            let deadline = max_duration.map(|d| Instant::now() + d);
            let mut step = 0usize;

            loop {
                if *cancel_rx.borrow() {
                    return;
                }
                let base_delay = backoff
                    .get(step)
                    .copied()
                    .unwrap_or_else(|| *backoff.last().unwrap_or(&Duration::from_secs(30)));
                let delay = match deadline {
                    Some(dl) => {
                        let remaining = dl.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        base_delay.min(remaining)
                    }
                    None => base_delay,
                };
                step = step.saturating_add(1);

                tokio::select! {
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(delay) => {}
                }

                if *cancel_rx.borrow() {
                    return;
                }

                let Some(service) = weak_service.upgrade() else {
                    return;
                };

                let desktop_locked = service.desktop_locked.load(Ordering::SeqCst);
                let eligibility = {
                    let state = service.broker.scoped().lock_state();
                    match state.workspace.registry.get(vault_id) {
                        None => None,
                        Some(reg) => {
                            let already_open = state.workspace.owner_session(vault_id).is_some();
                            let auto_enabled = state.workspace.effective_auto_unlock(vault_id);
                            let allowed_now = (!desktop_locked || reg.autonomous_sandbox)
                                && (!service.config.autonomous_only || reg.autonomous_sandbox);
                            Some((
                                already_open,
                                auto_enabled,
                                allowed_now,
                                reg.autonomous_sandbox,
                            ))
                        }
                    }
                };

                let Some((already_open, auto_enabled, allowed_now, is_autonomous)) = eligibility
                else {
                    service.finish_retry_task_slot(vault_id, task_id);
                    return;
                };
                if already_open {
                    service.set_startup_unlock_status(vault_id, StartupUnlockStatus::Unlocked);
                    service.finish_retry_task_slot(vault_id, task_id);
                    return;
                }
                if !auto_enabled || !allowed_now {
                    service.set_startup_unlock_status(vault_id, StartupUnlockStatus::Idle);
                    service.finish_retry_task_slot(vault_id, task_id);
                    return;
                }

                match service
                    .try_unlock_vault_core(vault_id, None, false, is_autonomous, true)
                    .await
                {
                    Ok(_) => {
                        service.finish_retry_task_slot(vault_id, task_id);
                        return;
                    }
                    Err(err) if err.is_retryable() => {
                        if deadline.is_some_and(|dl| Instant::now() >= dl) {
                            break;
                        }
                    }
                    Err(UnlockAttemptError::Permanent(ServiceError::Locked(_))) => {
                        service.set_startup_unlock_status(vault_id, StartupUnlockStatus::Idle);
                        service.finish_retry_task_slot(vault_id, task_id);
                        return;
                    }
                    Err(_) => {
                        let still_auto = {
                            let state = service.broker.scoped().lock_state();
                            state.workspace.effective_auto_unlock(vault_id)
                        };
                        let next_status = if still_auto {
                            StartupUnlockStatus::Failed
                        } else {
                            StartupUnlockStatus::Idle
                        };
                        service.set_startup_unlock_status(vault_id, next_status);
                        service.finish_retry_task_slot(vault_id, task_id);
                        return;
                    }
                }
            }

            if let Some(service) = weak_service.upgrade() {
                if !*cancel_rx.borrow() {
                    let still_locked = {
                        let state = service.broker.scoped().lock_state();
                        state.workspace.registry.get(vault_id).is_some()
                            && state.workspace.owner_session(vault_id).is_none()
                    };
                    if still_locked {
                        service.set_startup_unlock_status(vault_id, StartupUnlockStatus::Failed);
                    }
                }
                service.finish_retry_task_slot(vault_id, task_id);
            }
        });

        let abort_handle = join.abort_handle();
        let mut tasks = self.startup_retry_tasks.lock();
        if let Some(prev) = tasks.insert(
            vault_id,
            StartupRetryHandle {
                task_id,
                cancel_tx,
                abort_handle,
            },
        ) {
            let _ = prev.cancel_tx.send(true);
            prev.abort_handle.abort();
        }
    }

    fn finish_retry_task_slot(&self, vault_id: Uuid, task_id: u64) {
        let mut tasks = self.startup_retry_tasks.lock();
        if tasks.get(&vault_id).is_some_and(|h| h.task_id == task_id) {
            tasks.remove(&vault_id);
        }
    }

    async fn verify_vault_master_password(
        &self,
        vault_id: Uuid,
        password: &str,
    ) -> Result<Registration, ServiceError> {
        let pw = Zeroizing::new(password.to_owned());
        if pw.is_empty() {
            return Err(ServiceError::Validation(
                "Enter the vault master password to confirm this action.".into(),
            ));
        }
        let reg = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .get(vault_id)
                .cloned()
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?
        };
        let db_path = reg.target.database.clone();
        let kf_path = reg.target.key_file.clone();
        let pw_for_verify = pw.clone();
        let opened = tokio::task::spawn_blocking(move || {
            let mut vault = KdbxVault::open_with_optional_key(
                &db_path,
                Some(pw_for_verify),
                kf_path.as_deref(),
                true,
            )?;
            vault.lock();
            Ok::<(), VaultError>(())
        })
        .await
        .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[pw.as_str()])))?;

        match opened {
            Ok(()) => Ok(reg),
            Err(VaultError::InvalidCredentials) => Err(ServiceError::Validation(
                "Incorrect vault master password.".into(),
            )),
            Err(err) => Err(map_vault_err(&err, &[pw.as_str()])),
        }
    }

    async fn try_unlock_vault_core(
        &self,
        vault_uuid: Uuid,
        password: Option<Zeroizing<String>>,
        remember: bool,
        allow_while_desktop_locked: bool,
        is_startup_auto: bool,
    ) -> Result<VaultSummary, UnlockAttemptError> {
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;

        let reg = {
            let mut state = self.broker.scoped().lock_state();
            let reg = state
                .workspace
                .registry
                .get(vault_uuid)
                .cloned()
                .ok_or_else(|| {
                    UnlockAttemptError::Permanent(ServiceError::NotFound(format!(
                        "Vault {vault_uuid}"
                    )))
                })?;

            if self.config.autonomous_only && !reg.autonomous_sandbox {
                return Err(UnlockAttemptError::Permanent(ServiceError::Validation(
                    "This Keeper instance is running in --autonomous-only mode; only Autonomous Sandbox vaults may be unlocked.".into(),
                )));
            }

            if self.desktop_locked.load(Ordering::SeqCst)
                && (!allow_while_desktop_locked || !reg.autonomous_sandbox)
            {
                return Err(UnlockAttemptError::Permanent(ServiceError::Locked(
                    "Desktop session is locked.".into(),
                )));
            }

            if is_startup_auto {
                if state.workspace.owner_session(vault_uuid).is_some() {
                    state
                        .workspace
                        .startup_unlock_status
                        .insert(vault_uuid, StartupUnlockStatus::Unlocked);
                    let summary =
                        build_vault_summary(&state.workspace, &reg, self.has_saved_password(&reg));
                    return Ok(summary);
                }
                if !state.workspace.effective_auto_unlock(vault_uuid)
                    || !(self.has_saved_password(&reg) || reg.target.key_file.is_some())
                {
                    return Err(UnlockAttemptError::Permanent(ServiceError::Conflict(
                        "Startup auto-unlock is no longer eligible for this vault.".into(),
                    )));
                }
            }

            reg
        };

        // Resolve unlock password OUTSIDE `lock_state()` so keyring D-Bus / credential manager I/O
        // never blocks concurrent broker state readers.
        let pw = self
            .resolve_unlock_password_async(&reg, password)
            .await
            .map_err(UnlockAttemptError::Permanent)?;

        let forbidden: Vec<Zeroizing<String>> = pw.iter().cloned().collect();
        let forbidden_refs: Vec<&str> = forbidden.iter().map(|z| z.as_str()).collect();

        // Pre-check database & key file presence via a per-vault single-flight blocking probe so
        // persistently hung SMB/CIFS mounts cap at <= 1 blocking thread per vault and never
        // exhaust Tokio's blocking pool across indefinite retries.
        self.probe_vault_files_present(
            vault_uuid,
            reg.target.database.clone(),
            reg.target.key_file.clone(),
            &forbidden_refs,
        )
        .await?;

        let (fp, snapshot, opened_handle) = match &self.vault_driver {
            VaultDriver::InProcess { provider } => {
                let db_path = reg.target.database.clone();
                let kf_path = reg.target.key_file.clone();
                let pw_for_open = pw.clone();
                let vault = tokio::task::spawn_blocking(move || {
                    KdbxVault::open_with_optional_key(
                        &db_path,
                        pw_for_open,
                        kf_path.as_deref(),
                        true,
                    )
                })
                .await
                .map_err(|e| {
                    UnlockAttemptError::Permanent(ServiceError::Conflict(scrub_msg(
                        &e.to_string(),
                        &forbidden_refs,
                    )))
                })?
                .map_err(|e| classify_vault_unlock_err(&e, &forbidden_refs))?;

                let fp = vault.fingerprint().to_owned();
                let snapshot = vault.owner_snapshot();
                (
                    fp,
                    snapshot,
                    OpenedVaultHandle::InProcess {
                        provider: Arc::clone(provider),
                        vault,
                    },
                )
            }
            VaultDriver::Worker { provider, config } => {
                let client = VaultWorkerClient::spawn(config.clone())
                    .await
                    .map_err(|e| classify_vault_unlock_err(&e, &forbidden_refs))?;
                let info = match client
                    .unlock(
                        &reg.target.database,
                        pw.clone(),
                        reg.target.key_file.as_deref(),
                        true,
                    )
                    .await
                {
                    Ok(info) => info,
                    Err(e) => {
                        client.shutdown().await;
                        return Err(classify_vault_unlock_err(&e, &forbidden_refs));
                    }
                };
                let snapshot = match client.snapshot().await {
                    Ok(snap) => snap,
                    Err(e) => {
                        client.shutdown().await;
                        return Err(classify_vault_unlock_err(&e, &forbidden_refs));
                    }
                };
                (
                    info.fingerprint,
                    snapshot,
                    OpenedVaultHandle::Worker {
                        provider: Arc::clone(provider),
                        client,
                    },
                )
            }
        };

        let pw_to_save = if remember { pw } else { None };
        self.commit_opened_vault(
            vault_uuid,
            &fp,
            snapshot,
            pw_to_save,
            opened_handle,
            allow_while_desktop_locked,
            is_startup_auto,
        )
        .await
    }

    async fn probe_vault_files_present(
        &self,
        vault_uuid: Uuid,
        db_path: PathBuf,
        kf_path: Option<PathBuf>,
        forbidden_refs: &[&str],
    ) -> Result<(), UnlockAttemptError> {
        let mut rx = {
            let mut map = self.in_flight_presence_checks.lock();
            if let Some(existing) = map.get(&vault_uuid) {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(vault_uuid, rx.clone());
                let map_ref = Arc::clone(&self.in_flight_presence_checks);
                tokio::task::spawn_blocking(move || {
                    let _cleanup = PresenceProbeCleanupGuard {
                        map: map_ref,
                        vault_id: vault_uuid,
                    };
                    let check_one = |path: &Path, label: &str| -> Result<(), PresenceProbeError> {
                        match std::fs::metadata(path) {
                            Ok(meta) if meta.is_file() => Ok(()),
                            Ok(_) => Err(PresenceProbeError::NotAFile(format!(
                                "{label} path is not a regular file"
                            ))),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                Err(PresenceProbeError::MissingFile(label.to_owned()))
                            }
                            Err(e) => Err(PresenceProbeError::Io(e.to_string())),
                        }
                    };
                    let outcome = check_one(&db_path, "database file").and_then(|()| {
                        if let Some(ref kf) = kf_path {
                            check_one(kf, "key file")
                        } else {
                            Ok(())
                        }
                    });
                    let _ = tx.send(Some(outcome));
                });
                rx
            }
        };

        let waited = tokio::time::timeout(
            FILE_PRESENCE_CHECK_TIMEOUT,
            rx.wait_for(|slot| slot.is_some()),
        )
        .await;
        match waited {
            Ok(Ok(guard)) => match guard.as_ref().expect("slot is_some") {
                Ok(()) => Ok(()),
                Err(PresenceProbeError::MissingFile(label)) => {
                    let err = VaultError::MissingFile(label.clone());
                    Err(UnlockAttemptError::Retryable(map_vault_err(
                        &err,
                        forbidden_refs,
                    )))
                }
                Err(PresenceProbeError::Io(msg)) => {
                    let err = VaultError::Io(std::io::Error::other(msg.clone()));
                    Err(UnlockAttemptError::Retryable(map_vault_err(
                        &err,
                        forbidden_refs,
                    )))
                }
                Err(PresenceProbeError::NotAFile(msg)) => {
                    let err = VaultError::InvalidInput(msg.clone());
                    Err(UnlockAttemptError::Permanent(map_vault_err(
                        &err,
                        forbidden_refs,
                    )))
                }
            },
            Ok(Err(_closed)) => {
                let err = VaultError::Io(std::io::Error::other(
                    "vault file presence probe terminated unexpectedly",
                ));
                Err(UnlockAttemptError::Retryable(map_vault_err(
                    &err,
                    forbidden_refs,
                )))
            }
            Err(_elapsed) => {
                let err = VaultError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for vault file path (network share may be offline)",
                ));
                Err(UnlockAttemptError::Retryable(map_vault_err(
                    &err,
                    forbidden_refs,
                )))
            }
        }
    }

    async fn resolve_unlock_password_async(
        &self,
        reg: &Registration,
        password: Option<Zeroizing<String>>,
    ) -> Result<Option<Zeroizing<String>>, ServiceError> {
        if let Some(z) = password {
            if !z.is_empty() {
                return Ok(Some(z));
            }
        }
        if let (Some(item_id), Some(kr)) = (reg.item.as_deref(), self.keyring.as_ref()) {
            let kr_ref = Arc::clone(kr);
            let item_id_owned = item_id.to_owned();
            if let Ok(Ok(saved)) =
                tokio::task::spawn_blocking(move || kr_ref.retrieve(&item_id_owned)).await
            {
                if !saved.is_empty() {
                    return Ok(Some(saved));
                }
            }
        }
        if reg.target.key_file.is_some() {
            return Ok(None);
        }
        Err(ServiceError::Validation(
            "Enter the vault password to unlock.".to_owned(),
        ))
    }

    /// Attempts to delete pending keyring items outside `lock_state()`, skipping any `item_id`
    /// currently in-flight during another vault's unlock-remember Phase 1 -> Phase 2 window.
    async fn cleanup_pending_keyring_items_async(&self) {
        let Some(ref kr) = self.keyring else {
            return;
        };
        let to_clean: Vec<String> = {
            let state = self.broker.scoped().lock_state();
            let in_flight = self.in_flight_keyring_items.lock();
            state
                .workspace
                .registry
                .pending_items()
                .iter()
                .filter(|item| !in_flight.contains(item.as_str()))
                .cloned()
                .collect()
        };
        if to_clean.is_empty() {
            return;
        }
        let kr_ref = Arc::clone(kr);
        let removed = tokio::task::spawn_blocking(move || {
            let mut ok_items = Vec::new();
            for item_id in to_clean {
                if kr_ref.remove(&item_id).is_ok() {
                    ok_items.push(item_id);
                }
            }
            ok_items
        })
        .await
        .unwrap_or_default();

        if !removed.is_empty() {
            let mut state = self.broker.scoped().lock_state();
            let _ = state.workspace.registry.prune_pending_items(&removed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_opened_vault(
        &self,
        vault_id: Uuid,
        fingerprint: &str,
        snapshot: OwnerSnapshot,
        password_to_remember: Option<Zeroizing<String>>,
        opened: OpenedVaultHandle,
        allow_while_desktop_locked: bool,
        is_startup_auto: bool,
    ) -> Result<VaultSummary, UnlockAttemptError> {
        let mut opened = Some(opened);

        let mut _in_flight_guard: Option<InFlightKeyringGuard> = None;

        // Phase 1: If persisting the password to the OS keyring, journal new `item_id` under
        // `lock_state()`, pin it in `in_flight_keyring_items` so concurrent cross-vault cleanups
        // cannot delete it, release the lock, and execute blocking keyring/D-Bus I/O via
        // `spawn_blocking` so concurrent UI/broker readers never contend on `BrokerState`.
        let remembered_item: Option<(String, bool)> = if let (Some(pw), Some(kr)) =
            (password_to_remember, self.keyring.as_ref())
        {
            let journal_res: Result<(String, bool, InFlightKeyringGuard), ServiceError> = (|| {
                let mut state = self.broker.scoped().lock_state();
                let updated_reg = state
                    .workspace
                    .registry
                    .get(vault_id)
                    .cloned()
                    .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;

                if self.config.autonomous_only && !updated_reg.autonomous_sandbox {
                    return Err(ServiceError::Validation(
                        "This Keeper instance is running in --autonomous-only mode; only Autonomous Sandbox vaults may be unlocked.".into(),
                    ));
                }

                if self.desktop_locked.load(Ordering::SeqCst)
                    && (!allow_while_desktop_locked || !updated_reg.autonomous_sandbox)
                {
                    return Err(ServiceError::Locked("Desktop session is locked.".into()));
                }

                if is_startup_auto {
                    let auto_enabled = state.workspace.effective_auto_unlock(vault_id);
                    let has_cred = self.has_saved_password(&updated_reg)
                        || updated_reg.target.key_file.is_some();
                    if !auto_enabled || !has_cred {
                        return Err(ServiceError::Conflict(
                            "Startup auto-unlock eligibility changed before unlock completed."
                                .into(),
                        ));
                    }
                }

                let is_new_item = updated_reg.item.is_none();
                let item_id = updated_reg
                    .item
                    .clone()
                    .unwrap_or_else(|| format!("vault-{}", vault_id));
                let guard =
                    InFlightKeyringGuard::acquire(&self.in_flight_keyring_items, item_id.clone());
                if is_new_item {
                    state
                        .workspace
                        .registry
                        .journal_keyring_item(&item_id)
                        .map_err(map_policy_err)?;
                }
                Ok((item_id, is_new_item, guard))
            })(
            );

            let (item_id, is_new_item, guard) = match journal_res {
                Ok(triple) => triple,
                Err(err) => {
                    if let Some(handle) = opened.take() {
                        handle.discard().await;
                    }
                    return Err(UnlockAttemptError::Permanent(err));
                }
            };
            _in_flight_guard = Some(guard);

            let kr_ref = Arc::clone(kr);
            let item_id_for_store = item_id.clone();
            let pw_for_store = pw.clone();
            let store_res = tokio::task::spawn_blocking(move || {
                kr_ref.remember(&item_id_for_store, pw_for_store.as_str())
            })
            .await;

            match store_res {
                Ok(Ok(())) => Some((item_id, is_new_item)),
                Ok(Err(err)) => {
                    if is_new_item {
                        let kr_cleanup = Arc::clone(kr);
                        let id_cleanup = item_id.clone();
                        if matches!(
                            tokio::task::spawn_blocking(move || kr_cleanup.remove(&id_cleanup))
                                .await,
                            Ok(Ok(()))
                        ) {
                            let mut state = self.broker.scoped().lock_state();
                            let _ = state.workspace.registry.prune_pending_items(&[item_id]);
                        }
                    }
                    if let Some(handle) = opened.take() {
                        handle.discard().await;
                    }
                    return Err(UnlockAttemptError::Permanent(ServiceError::Conflict(
                        scrub_msg(
                            &format!("Could not store vault credential in keyring: {err}"),
                            &[pw.as_str()],
                        ),
                    )));
                }
                Err(join_err) => {
                    if let Some(handle) = opened.take() {
                        handle.discard().await;
                    }
                    return Err(UnlockAttemptError::Permanent(ServiceError::Conflict(
                        scrub_msg(&format!("Keyring task failed: {join_err}"), &[pw.as_str()]),
                    )));
                }
            }
        } else {
            None
        };

        // Phase 2: Post-await TOCTOU re-check under BrokerState lock BEFORE inserting the opened
        // vault/worker into `provider` or publishing `workspace.sessions` (zero blocking I/O).
        let pre_insert_result: Result<(), ServiceError> = (|| {
            let mut state = self.broker.scoped().lock_state();
            let mut updated_reg = state
                .workspace
                .registry
                .get(vault_id)
                .cloned()
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;

            if self.config.autonomous_only && !updated_reg.autonomous_sandbox {
                return Err(ServiceError::Validation(
                    "This Keeper instance is running in --autonomous-only mode; only Autonomous Sandbox vaults may be unlocked.".into(),
                ));
            }

            if self.desktop_locked.load(Ordering::SeqCst)
                && (!allow_while_desktop_locked || !updated_reg.autonomous_sandbox)
            {
                return Err(ServiceError::Locked("Desktop session is locked.".into()));
            }

            if is_startup_auto {
                let auto_enabled = state.workspace.effective_auto_unlock(vault_id);
                let has_cred =
                    self.has_saved_password(&updated_reg) || updated_reg.target.key_file.is_some();
                if !auto_enabled || !has_cred {
                    return Err(ServiceError::Conflict(
                        "Startup auto-unlock eligibility changed before unlock completed.".into(),
                    ));
                }
            }

            if let Some((ref item_id, _)) = remembered_item {
                let retire_old = updated_reg.item.clone();
                updated_reg.item = Some(item_id.clone());
                state
                    .workspace
                    .registry
                    .commit_registration_with_keyring(
                        updated_reg,
                        Some(item_id),
                        retire_old.as_deref(),
                    )
                    .map_err(map_policy_err)?;
            }

            if !fingerprint.is_empty() {
                state
                    .workspace
                    .registry
                    .on_unlock_fingerprint_changed(vault_id, fingerprint)
                    .map_err(map_policy_err)?;
            }

            state
                .workspace
                .startup_unlock_status
                .insert(vault_id, StartupUnlockStatus::Unlocked);

            if let Some(handle) = opened.take() {
                handle.insert(vault_id);
            }
            Ok(())
        })();

        if let Err(err) = pre_insert_result {
            if let (Some((item_id, true)), Some(kr)) = (remembered_item, self.keyring.as_ref()) {
                let kr_ref = Arc::clone(kr);
                let id_cleanup = item_id.clone();
                if matches!(
                    tokio::task::spawn_blocking(move || kr_ref.remove(&id_cleanup)).await,
                    Ok(Ok(()))
                ) {
                    let mut state = self.broker.scoped().lock_state();
                    let _ = state.workspace.registry.prune_pending_items(&[item_id]);
                }
            }
            if let Some(handle) = opened.take() {
                handle.discard().await;
            }
            return Err(UnlockAttemptError::Permanent(err));
        }
        drop(_in_flight_guard);

        self.cancel_startup_retry(vault_id);
        self.broker.scoped().sync_unlocked_vault(vault_id, snapshot);

        let state = self.broker.scoped().lock_state();
        let reg = state.workspace.registry.get(vault_id).ok_or_else(|| {
            UnlockAttemptError::Permanent(ServiceError::NotFound(format!("Vault {vault_id}")))
        })?;
        let summary = build_vault_summary(&state.workspace, reg, self.has_saved_password(reg));
        *self.notice.write() = None;
        Ok(summary)
    }

    /// Synchronizes an unlocked vault snapshot after an owner-initiated edit WITHOUT treating
    /// the fingerprint change as an external vault rewrite (which would rotate the vault-wide
    /// `credential_epoch` and invalidate unrelated agent grants).
    fn sync_owner_edit_snapshot(
        &self,
        vault_id: Uuid,
        fingerprint: &str,
        snapshot: OwnerSnapshot,
    ) -> Result<(), ServiceError> {
        {
            let mut state = self.broker.scoped().lock_state();
            if let Some(existing) = state.workspace.registry.get(vault_id).cloned() {
                if !fingerprint.is_empty() && existing.fingerprint.as_deref() != Some(fingerprint) {
                    let mut updated = existing;
                    updated.fingerprint = Some(fingerprint.to_owned());
                    state
                        .workspace
                        .registry
                        .upsert(updated)
                        .map_err(map_policy_err)?;
                }
            }
        }
        self.broker.scoped().sync_unlocked_vault(vault_id, snapshot);
        // Immediately purge and zeroize any live Tier 3 secretRefs invalidated by this owner edit
        // (e.g., owner added `agent:deny`, narrowed `keeper.origins`, or deleted/recycled an entry).
        {
            let state = self.broker.scoped().lock_state();
            self.broker
                .scoped()
                .secret_refs()
                .purge_vault_where(vault_id, |eid, origin| {
                    ScopedBroker::check_entry_origin_policy(
                        &state.workspace,
                        vault_id,
                        eid,
                        Some(origin),
                    )
                    .is_err()
                });
        }
        Ok(())
    }

    fn collect_pending_reviews_locked(
        &self,
        state: &mut BrokerState,
    ) -> Result<Vec<PendingReviewItem>, ServiceError> {
        let now_secs = current_epoch_secs();
        let now_ms = current_epoch_ms();
        let now_f64 = now_unix_secs();
        let grants_snapshot = state
            .grants
            .rows(&state.workspace, &state.activity, now_f64)
            .map_err(map_policy_err)?;
        self.collect_pending_reviews_from_grants(state, &grants_snapshot, now_secs, now_ms, now_f64)
    }

    fn collect_pending_reviews_from_grants(
        &self,
        state: &BrokerState,
        grants_snapshot: &[Grant],
        now_secs: i64,
        now_ms: i64,
        now_f64: f64,
    ) -> Result<Vec<PendingReviewItem>, ServiceError> {
        let paused = state.workspace.paused;
        let can_resume = self.broker_enabled.load(Ordering::SeqCst);
        let all_locked_vaults = locked_vault_names(&state.workspace);

        let mut items = Vec::new();
        for grant in grants_snapshot {
            if grant.status == PolicyGrantStatus::Pending {
                items.push(build_access_review_item(
                    grant,
                    None,
                    &state.workspace,
                    &state.grants,
                    paused,
                    can_resume,
                    &all_locked_vaults,
                ));
            } else if grant.status == PolicyGrantStatus::Active {
                if let Some(ch) = grant.pending_change() {
                    items.push(build_access_review_item(
                        grant,
                        Some(ch),
                        &state.workspace,
                        &state.grants,
                        paused,
                        can_resume,
                        &all_locked_vaults,
                    ));
                }
            }

            if matches!(
                grant.status,
                PolicyGrantStatus::Active | PolicyGrantStatus::Disabled
            ) {
                if let Some(ext) = grant.pending_extension() {
                    items.push(build_extension_review_item(
                        grant, ext, paused, can_resume, now_secs, now_f64,
                    ));
                }
            }
        }

        let edit_records =
            EditPolicy::rows(&state.workspace, &state.grants, &state.activity, now_f64)
                .map_err(map_policy_err)?;
        for rec in edit_records {
            if rec.status == "pending" {
                items.push(build_edit_review_item(
                    &rec,
                    &state.workspace,
                    &state.activity,
                    paused,
                    can_resume,
                ));
            }
        }

        for ticket in self.broker.scoped().approvals().pending() {
            items.push(build_usage_review_item(
                &ticket, paused, can_resume, now_secs, now_ms,
            ));
        }

        items.sort_by(|a, b| {
            b.requested_at
                .cmp(&a.requested_at)
                .then_with(|| a.request_id.cmp(&b.request_id))
        });
        Ok(items)
    }

    fn compute_status_from_state(
        &self,
        state: &mut BrokerState,
        clipboard_clear_in_secs: Option<u64>,
    ) -> Result<AgentStatusDto, ServiceError> {
        let now_secs = current_epoch_secs();
        let now_ms = current_epoch_ms();
        let now_f64 = now_unix_secs();
        let grants = state
            .grants
            .rows(&state.workspace, &state.activity, now_f64)
            .map_err(map_policy_err)?;
        let active_token_count = grants
            .iter()
            .filter(|g| GrantStore::is_active(Some(g), now_f64))
            .count();
        let total_vault_count = state.workspace.registry.registrations().len();
        let unlocked_vault_count = state
            .workspace
            .registry
            .registrations()
            .iter()
            .filter(|reg| state.workspace.owner_session(reg.id).is_some())
            .count();
        let legacy_pending_count = self
            .collect_pending_reviews_from_grants(state, &grants, now_secs, now_ms, now_f64)?
            .len();
        let next_pending_count = self.broker.scoped().pending_next_approvals().len();
        let pending_count = legacy_pending_count + next_pending_count;
        let security_alert_count = state
            .activity
            .security_alerts(None)
            .map(|rows| rows.len())
            .unwrap_or(0);
        let lock_state = self.session_monitor.probe_state();
        let session_lock_state = match lock_state {
            SessionLockState::Unlocked => "unlocked",
            SessionLockState::Locked => "locked",
            SessionLockState::Unknown => "unknown",
            SessionLockState::Unavailable => "unavailable",
        }
        .to_owned();
        let session_lock_unavailable = lock_state.is_unavailable();
        let idle_auto_lock_minutes = state.workspace.settings.auto_lock_idle_minutes;
        let paused = state.workspace.paused;
        let base_desc = if paused {
            "Agent access paused"
        } else {
            "Agent access active"
        };
        let tray_tooltip = if pending_count > 0 {
            format!("Keeper — {base_desc} · {pending_count} pending")
        } else {
            format!("Keeper — {base_desc}")
        };

        Ok(AgentStatusDto {
            agent_paused: paused,
            broker_enabled: self.broker_enabled.load(Ordering::SeqCst),
            desktop_locked: self.desktop_locked.load(Ordering::SeqCst),
            session_lock_state,
            session_lock_unavailable,
            idle_auto_lock_minutes,
            auto_approve_enabled: !state.workspace.settings.review_usage,
            pending_count,
            next_pending_count,
            security_alert_count,
            active_token_count,
            unlocked_vault_count,
            total_vault_count,
            clipboard_clear_in_secs,
            notice: self.notice.read().clone(),
            tray_tooltip,
        })
    }

    fn current_settings_dto(&self, state: &BrokerState) -> AccessSettingsDto {
        let s = &state.workspace.settings;
        let start_on_startup = self.startup_backend.is_enabled().unwrap_or(false);
        let setup_bundle =
            build_windows_client_setup(self.config.install_dir.as_deref(), None, None);
        let mut dto = AccessSettingsDto {
            request_popups: self.request_popups.load(Ordering::SeqCst),
            agent_paused: state.workspace.paused,
            review_usage: s.review_usage,
            review_actions: s.review_actions.iter().cloned().collect(),
            review_results: s.review_results,
            auto_approve_guest_actions: s.auto_approve_guest_actions.iter().cloned().collect(),
            auto_approve_scoped_actions: s.auto_approve_scoped_actions.iter().cloned().collect(),
            token_auto_approval_acknowledged: s.token_auto_approval_acknowledged,
            auto_approve_tokens: s.auto_approve_tokens,
            auto_approve_token_changes: s.auto_approve_token_changes,
            auto_approve_token_extensions: s.auto_approve_token_extensions,
            auto_approve_extended_lifespans: s.auto_approve_extended_lifespans,
            auto_approve_token_credential_uses: s.auto_approve_token_credential_uses,
            auto_approve_token_rotations: s.auto_approve_token_rotations,
            auto_approve_released_entry_restores: s.auto_approve_released_entry_restores,
            auto_approve_expanded_scoped_actions: s.auto_approve_expanded_scoped_actions,
            auto_approve_unscoped_edits: s.auto_approve_unscoped_edits,
            auto_approve_tier2: s.auto_approve_tier2,
            auto_lock_idle_minutes: s.auto_lock_idle_minutes,
            lock_on_sleep: s.lock_on_sleep,
            allow_owner_prompts: s.allow_owner_prompts,
            autofill_totp: s.autofill_totp,
            token_lifespan_days: clamp_u32_to_u16(s.token_lifespan_days),
            retention_days: clamp_u32_to_u16(s.retention_days),
            start_on_startup,
            start_unlocked: s.start_unlocked,
            unlock_on_desktop_unlock: s.unlock_on_desktop_unlock,
            resume_on_desktop_unlock: s.resume_on_desktop_unlock,
            action_options: Vec::new(),
            guest_options: Vec::new(),
            scoped_options: Vec::new(),
            token_danger_options: Vec::new(),
            skill_path: setup_bundle.paths.skill_path,
            mcp_command: setup_bundle.paths.keeper_connect_exe,
            mcp_json_snippet: setup_bundle.mcp_json_snippet,
            codex_toml_snippet: setup_bundle.codex_toml_snippet,
            vscode_mcp_json_snippet: setup_bundle.vscode_mcp_json_snippet,
            agent_clients: setup_bundle.clients,
        };
        sync_option_metadata(&mut dto);
        dto
    }

    async fn ensure_unlocked_snapshot(
        &self,
        vault_id: &str,
    ) -> Result<(Uuid, OwnerSnapshot), ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let is_locked = {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state.workspace.owner_session(uuid).is_none()
        };
        if is_locked {
            return Err(ServiceError::Locked(vault_id.to_owned()));
        }
        let snap = self
            .broker
            .scoped()
            .vault_provider()
            .owner_snapshot(uuid)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        Ok((uuid, snap))
    }

    fn build_grant_row_from_state(
        &self,
        state: &BrokerState,
        grant: &Grant,
        now_secs: i64,
        now_f64: f64,
    ) -> GrantRow {
        let mut any_cred_changed = false;
        let scopes: Vec<ScopeRow> = grant
            .scope
            .iter()
            .enumerate()
            .map(|(idx, scope)| {
                let cred_changed = scope_credential_changed(&state.workspace, grant, scope);
                if cred_changed {
                    any_cred_changed = true;
                }
                ScopeRow {
                    id: format!(
                        "{}:{}:{}",
                        grant.id,
                        idx,
                        scope.entry.or(scope.group).unwrap_or(scope.vault)
                    ),
                    vault_id: scope.vault.to_string(),
                    vault_name: vault_display_name(&state.workspace, scope.vault),
                    vault_locked: state.workspace.owner_session(scope.vault).is_none(),
                    target_kind: if scope.group.is_some() {
                        "group".to_owned()
                    } else {
                        "entry".to_owned()
                    },
                    target_id: scope
                        .entry
                        .or(scope.group)
                        .unwrap_or(scope.vault)
                        .to_string(),
                    resource_path: resolve_scope_path(&state.workspace, scope),
                    permissions: format_scope_permissions(scope),
                    uses: scope.uses.iter().map(|u| u.as_str().to_owned()).collect(),
                    origins: scope.origins.clone(),
                    edits: scope.edits.iter().map(|e| e.as_str().to_owned()).collect(),
                    credential_changed: cred_changed,
                }
            })
            .collect();

        if !any_cred_changed && state.grants.is_stale(&state.workspace, grant, now_f64) {
            any_cred_changed = true;
        }

        let status = map_policy_grant_status(grant.status);
        let (pending_review_id, pending_review_kind) = if grant.status == PolicyGrantStatus::Pending
        {
            (
                Some(format!("grant:{}", grant.id)),
                Some(ReviewKind::AccessRequest),
            )
        } else if let Some(ch) = grant.pending_change() {
            (
                Some(format!("change:{}:{}", grant.id, ch.id)),
                Some(ReviewKind::PermissionChange),
            )
        } else if let Some(ext) = grant.pending_extension() {
            (
                Some(format!("extension:{}:{}", grant.id, ext.id)),
                Some(ReviewKind::ExtensionRequest),
            )
        } else {
            (None, None)
        };

        let display_status = match status {
            GrantStatus::Pending => "Pending".to_owned(),
            GrantStatus::Active => {
                if grant.pending_change().is_some() {
                    "Permission Change Pending".to_owned()
                } else if grant.pending_extension().is_some() {
                    "Extension Pending".to_owned()
                } else if any_cred_changed {
                    "Credential Changed".to_owned()
                } else if grant.workflow.is_some() {
                    "Workflow Only".to_owned()
                } else {
                    "Active".to_owned()
                }
            }
            GrantStatus::Disabled => {
                if grant.pending_extension().is_some() {
                    "Extension Pending".to_owned()
                } else {
                    "Disabled".to_owned()
                }
            }
            GrantStatus::Expired => "Expired".to_owned(),
            GrantStatus::Removed => "Removed".to_owned(),
            GrantStatus::Denied => "Denied".to_owned(),
        };

        let expires_at = grant.expires_at.map(|ts| ts.round() as i64);
        let (lifespan_label, expiring_soon) = format_lifespan(expires_at, now_secs);

        GrantRow {
            id: grant.id.to_string(),
            status,
            display_status,
            identity: grant.identity.clone(),
            project: grant.project.clone(),
            model: grant.context.model.clone(),
            chat: grant.context.chat.clone(),
            requested_at: grant.requested.round() as i64,
            last_used_at: grant.last_used.map(|ts| ts.round() as i64),
            expires_at,
            lifespan_label,
            expiring_soon,
            credential_changed: any_cred_changed,
            workflow_name: grant.workflow.as_ref().map(|(_, name)| name.clone()),
            can_extend: matches!(status, GrantStatus::Active | GrantStatus::Disabled),
            pending_review_id,
            pending_review_kind,
            scopes,
        }
    }
}

#[async_trait]
impl WorkspaceService for LiveWorkspaceService {
    async fn get_status(&self) -> Result<AgentStatusDto, ServiceError> {
        self.clipboard.check();
        let clipboard_clear_in_secs = self.clipboard.remaining_secs();
        let mut state = self.broker.scoped().lock_state();
        self.compute_status_from_state(&mut state, clipboard_clear_in_secs)
    }

    async fn list_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError> {
        let state = self.broker.scoped().lock_state();
        let summaries = state
            .workspace
            .registry
            .registrations()
            .iter()
            .map(|reg| build_vault_summary(&state.workspace, reg, self.has_saved_password(reg)))
            .collect();
        Ok(summaries)
    }

    async fn list_groups(&self, vault_id: &str) -> Result<Vec<GroupNode>, ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let is_locked = {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state.workspace.owner_session(uuid).is_none()
        };
        if is_locked {
            return Ok(Vec::new());
        }
        let (_, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let Some(root) = snap.group_tree() else {
            return Ok(Vec::new());
        };
        // Expose top-level folders directly beneath the vault instead of wrapping them inside
        // a redundant "Root" folder node.
        let mut top_level = Vec::with_capacity(root.groups.len());
        for child in &root.groups {
            let mut path = Vec::new();
            let mut node = convert_group_tree_node(vault_id, child, &mut path);
            node.parent_id = None;
            top_level.push(node);
        }
        Ok(top_level)
    }

    async fn list_entries(
        &self,
        vault_id: &str,
        group_id: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<EntryRow>, ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let is_locked = {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state.workspace.owner_session(uuid).is_none()
        };
        if is_locked {
            return Ok(Vec::new());
        }
        let (vault_uuid, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let needle = query.unwrap_or("").trim().to_ascii_lowercase();
        let filtered: Vec<_> = snap
            .entries
            .into_iter()
            .filter(|e| match group_id {
                Some(gid) if !gid.is_empty() => e.group_id.to_string() == gid,
                _ => true,
            })
            .filter(|e| {
                if needle.is_empty() {
                    return true;
                }
                let folder = e.group_path.join(" / ");
                e.title.to_ascii_lowercase().contains(&needle)
                    || e.username.to_ascii_lowercase().contains(&needle)
                    || e.url.to_ascii_lowercase().contains(&needle)
                    || folder.to_ascii_lowercase().contains(&needle)
            })
            .collect();
        let entry_ids: Vec<Uuid> = filtered.iter().map(|e| e.id).collect();
        let pw_presence = self.entries_have_password(vault_uuid, &entry_ids).await;
        let rows = filtered
            .into_iter()
            .map(|e| {
                let has_password = pw_presence.get(&e.id).copied().unwrap_or(false);
                EntryRow {
                    id: e.id.to_string(),
                    vault_id: vault_id.to_owned(),
                    group_id: e.group_id.to_string(),
                    group_path: e.group_path,
                    title: e.title,
                    username: e.username,
                    url: e.url,
                    created_at: e.created,
                    modified_at: e.modified,
                    has_password,
                    has_totp: e.has_totp,
                }
            })
            .collect();
        Ok(rows)
    }

    async fn get_entry_detail(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<EntryDetail, ServiceError> {
        let (vault_uuid, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        let entry = snap
            .entries
            .into_iter()
            .find(|e| e.id == entry_uuid)
            .ok_or_else(|| ServiceError::NotFound(format!("Entry {entry_id}")))?;

        let totp_remaining_seconds = if entry.has_totp {
            let period = entry
                .totp_settings
                .as_ref()
                .map(|s| s.period.max(1))
                .unwrap_or(30);
            let now = current_epoch_secs().max(0) as u32;
            Some(period - (now % period))
        } else {
            None
        };

        let has_password = self.entry_has_password(vault_uuid, entry_uuid).await;
        let actions = {
            let state = self.broker.scoped().lock_state();
            collect_entry_actions(&state.workspace, vault_uuid, entry_uuid)
        };

        Ok(EntryDetail {
            id: entry.id.to_string(),
            vault_id: vault_id.to_owned(),
            group_id: entry.group_id.to_string(),
            group_path: entry.group_path,
            title: entry.title,
            username: entry.username,
            url: entry.url,
            notes: entry.notes,
            created_at: entry.created,
            modified_at: entry.modified,
            has_password,
            has_totp: entry.has_totp,
            totp_remaining_seconds,
            custom_attribute_keys: entry.custom_attribute_keys,
            attachments: entry.attachments.into_iter().map(|a| a.name).collect(),
            actions,
            agent_denied: entry.policy_hints.agent_denied,
            keeper_origins: entry.policy_hints.origins,
            keeper_tier: entry.policy_hints.tier.map(|t| t.as_str().to_owned()),
            keeper_env_map: entry.policy_hints.env_map,
        })
    }

    async fn copy_entry_password(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        {
            let state = self.broker.scoped().lock_state();
            let Some(reg) = state.workspace.registry.get(vault_uuid) else {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            };
            if state.workspace.owner_session(vault_uuid).is_none() {
                return Err(ServiceError::Locked(reg.name.clone()));
            }
        }

        let payload = self
            .broker
            .scoped()
            .vault_provider()
            .get_owner_secret(vault_uuid, entry_uuid, SecretPurpose::Password)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;

        let secret = match payload {
            SecretPayload::Password { password, .. } => password.into_zeroizing(),
            _ => {
                return Err(ServiceError::Conflict(
                    "Unexpected secret payload returned for password copy.".into(),
                ));
            }
        };
        if secret.is_empty() {
            return Err(ServiceError::Validation(
                "This entry has no password.".into(),
            ));
        }

        let predicate = self.copy_is_current_predicate(vault_uuid);
        let copied = self.clipboard.copy(secret.as_str(), predicate)?;
        drop(secret);
        if !copied {
            return Err(ServiceError::Conflict(
                "Failed to place password on protected clipboard.".into(),
            ));
        }
        *self.notice.write() = Some(
            "Password copied to secure clipboard (excluded from Windows Clipboard History)."
                .to_owned(),
        );
        let ttl = self.config.clipboard_ttl.as_secs();
        Ok(ClipboardCopyReceipt {
            vault_id: vault_id.to_owned(),
            entry_id: entry_id.to_owned(),
            kind: "password".to_owned(),
            ttl_seconds: ttl,
            message: format!("Password copied. Auto-clears in {ttl}s."),
        })
    }

    async fn copy_entry_totp(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        {
            let state = self.broker.scoped().lock_state();
            let Some(reg) = state.workspace.registry.get(vault_uuid) else {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            };
            if state.workspace.owner_session(vault_uuid).is_none() {
                return Err(ServiceError::Locked(reg.name.clone()));
            }
        }

        let payload = self
            .broker
            .scoped()
            .vault_provider()
            .get_owner_secret(vault_uuid, entry_uuid, SecretPurpose::Totp)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;

        let (totp_secret, settings) = match payload {
            SecretPayload::Totp {
                totp_secret,
                settings,
            } => (totp_secret.into_zeroizing(), settings),
            _ => {
                return Err(ServiceError::Conflict(
                    "Unexpected secret payload returned for TOTP copy.".into(),
                ));
            }
        };

        let code = compute_totp_code(&totp_secret, settings.as_ref())?;
        drop(totp_secret);

        let predicate = self.copy_is_current_predicate(vault_uuid);
        let copied = self.clipboard.copy(code.as_str(), predicate)?;
        drop(code);
        if !copied {
            return Err(ServiceError::Conflict(
                "Failed to place TOTP code on protected clipboard.".into(),
            ));
        }

        *self.notice.write() = Some("TOTP code copied to secure clipboard.".to_owned());
        let ttl = self.config.clipboard_ttl.as_secs();
        Ok(ClipboardCopyReceipt {
            vault_id: vault_id.to_owned(),
            entry_id: entry_id.to_owned(),
            kind: "totp".to_owned(),
            ttl_seconds: ttl,
            message: format!("TOTP code copied. Auto-clears in {ttl}s."),
        })
    }

    async fn copy_protected_secret(
        &self,
        secret: SecretInput,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        if secret.as_str().is_empty() {
            return Err(ServiceError::Validation("Secret cannot be empty.".into()));
        }

        let desktop_locked = Arc::clone(&self.desktop_locked);
        let predicate = move || !desktop_locked.load(Ordering::SeqCst);
        let copied = self.clipboard.copy(secret.as_str(), predicate)?;
        drop(secret);
        if !copied {
            return Err(ServiceError::Conflict(
                "Failed to place secret on protected clipboard.".into(),
            ));
        }

        *self.notice.write() = Some(
            "Secret copied to secure clipboard (excluded from Windows Clipboard History)."
                .to_owned(),
        );
        let ttl = self.config.clipboard_ttl.as_secs();
        Ok(ClipboardCopyReceipt {
            vault_id: String::new(),
            entry_id: String::new(),
            kind: "protected_secret".to_owned(),
            ttl_seconds: ttl,
            message: format!("Secret copied. Auto-clears in {ttl}s."),
        })
    }

    async fn unlock_vault(
        &self,
        vault_id: &str,
        password: Option<String>,
        remember: bool,
    ) -> Result<VaultSummary, ServiceError> {
        // Wrap plaintext password in Zeroizing immediately so early error returns never drop
        // an unzeroized String.
        let password = password.map(Zeroizing::new);
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let was_retrying = {
            let state = self.broker.scoped().lock_state();
            state.workspace.startup_unlock_status.get(&vault_uuid)
                == Some(&StartupUnlockStatus::Retrying)
        };
        self.cancel_startup_retry(vault_uuid);
        match self
            .try_unlock_vault_core(vault_uuid, password, remember, false, false)
            .await
        {
            Ok(summary) => {
                self.paused_desktop_lock_retries.lock().remove(&vault_uuid);
                Ok(summary)
            }
            Err(err) => {
                if err.is_retryable() && was_retrying {
                    let still_eligible = {
                        let state = self.broker.scoped().lock_state();
                        state.workspace.registry.get(vault_uuid).is_some_and(|reg| {
                            state.workspace.owner_session(vault_uuid).is_none()
                                && state.workspace.effective_auto_unlock(vault_uuid)
                                && (!self.desktop_locked.load(Ordering::SeqCst)
                                    || reg.autonomous_sandbox)
                                && (!self.config.autonomous_only || reg.autonomous_sandbox)
                                && (self.has_saved_password(reg) || reg.target.key_file.is_some())
                        })
                    };
                    if still_eligible {
                        if let Some(arc) = self.upgrade_self() {
                            arc.set_startup_unlock_status(
                                vault_uuid,
                                StartupUnlockStatus::Retrying,
                            );
                            arc.spawn_startup_retry_task(
                                vault_uuid,
                                STARTUP_AUTO_UNLOCK_BACKOFF.to_vec(),
                                None,
                            );
                            return Err(err.into_service_error());
                        }
                    }
                }
                let next_status = if err.is_retryable() {
                    StartupUnlockStatus::Idle
                } else {
                    StartupUnlockStatus::Failed
                };
                let changed = {
                    let mut state = self.broker.scoped().lock_state();
                    if state.workspace.startup_unlock_status.get(&vault_uuid)
                        == Some(&StartupUnlockStatus::Retrying)
                    {
                        state
                            .workspace
                            .startup_unlock_status
                            .insert(vault_uuid, next_status);
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    self.broker.scoped().notify_state_changed();
                }
                Err(err.into_service_error())
            }
        }
    }

    async fn lock_vault(&self, vault_id: &str) -> Result<VaultSummary, ServiceError> {
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        // Cancel any background retry task BEFORE awaiting `op_lock` so lock never stalls on an
        // in-flight offline-share probe.
        self.paused_desktop_lock_retries.lock().remove(&vault_uuid);
        self.cancel_startup_retry(vault_uuid);
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;
        {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(vault_uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
        }
        self.cancel_startup_retry(vault_uuid);
        self.broker
            .scoped()
            .lock_vault(vault_uuid)
            .await
            .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[])))?;
        self.clipboard.clear();

        let mut state = self.broker.scoped().lock_state();
        state
            .workspace
            .startup_unlock_status
            .insert(vault_uuid, StartupUnlockStatus::Idle);
        let reg = state
            .workspace
            .registry
            .get(vault_uuid)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        Ok(build_vault_summary(
            &state.workspace,
            reg,
            self.has_saved_password(reg),
        ))
    }

    async fn forget_saved_password(&self, vault_id: &str) -> Result<VaultSummary, ServiceError> {
        let uuid = parse_uuid(vault_id, "Vault")?;
        let will_cancel_retry = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .get(uuid)
                .is_some_and(|r| r.target.key_file.is_none())
        };
        if will_cancel_retry {
            self.paused_desktop_lock_retries.lock().remove(&uuid);
            self.cancel_startup_retry(uuid);
        }
        let op_lock = self.vault_op_lock(uuid);
        let _op_guard = op_lock.lock().await;
        let summary = {
            let mut state = self.broker.scoped().lock_state();
            let has_key_file = state
                .workspace
                .registry
                .get(uuid)
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?
                .target
                .key_file
                .is_some();
            if self.keyring.is_some() {
                // Journal the retired keyring item atomically under `lock_state()`, then run the
                // actual blocking OS keyring deletion outside the lock.
                state
                    .workspace
                    .registry
                    .forget_keyring_item(uuid, |_| Err(PolicyError::Keyring("deferred".into())))
                    .map_err(map_policy_err)?;
            } else {
                state
                    .workspace
                    .registry
                    .forget_keyring_item(uuid, |_| Ok(()))
                    .map_err(map_policy_err)?;
            }
            if !has_key_file {
                self.cancel_startup_retry(uuid);
                if state.workspace.effective_auto_unlock(uuid)
                    || state
                        .workspace
                        .registry
                        .get(uuid)
                        .and_then(|r| r.auto_unlock_on_startup)
                        == Some(true)
                {
                    state
                        .workspace
                        .set_vault_auto_unlock(uuid, Some(false))
                        .map_err(map_policy_err)?;
                }
                if state.workspace.startup_unlock_status.get(&uuid)
                    == Some(&StartupUnlockStatus::Retrying)
                {
                    state
                        .workspace
                        .startup_unlock_status
                        .insert(uuid, StartupUnlockStatus::Idle);
                }
            }
            let reg = state
                .workspace
                .registry
                .get(uuid)
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
            build_vault_summary(&state.workspace, reg, self.has_saved_password(reg))
        };
        self.cleanup_pending_keyring_items_async().await;
        self.broker.scoped().notify_state_changed();
        Ok(summary)
    }

    async fn set_vault_auto_unlock(
        &self,
        vault_id: &str,
        enabled: bool,
    ) -> Result<VaultSummary, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let uuid = parse_uuid(vault_id, "Vault")?;
        if !enabled {
            self.paused_desktop_lock_retries.lock().remove(&uuid);
            self.cancel_startup_retry(uuid);
        }
        let summary = {
            let mut state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state
                .workspace
                .set_vault_auto_unlock(uuid, Some(enabled))
                .map_err(map_policy_err)?;
            if !enabled
                && state.workspace.startup_unlock_status.get(&uuid)
                    == Some(&StartupUnlockStatus::Retrying)
            {
                let next = if state.workspace.owner_session(uuid).is_some() {
                    StartupUnlockStatus::Unlocked
                } else {
                    StartupUnlockStatus::Idle
                };
                state.workspace.startup_unlock_status.insert(uuid, next);
            }
            let reg = state
                .workspace
                .registry
                .get(uuid)
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
            build_vault_summary(&state.workspace, reg, self.has_saved_password(reg))
        };
        self.broker.scoped().notify_state_changed();
        Ok(summary)
    }

    async fn set_vault_autonomous_mode(
        &self,
        vault_id: &str,
        enabled: bool,
        password: Option<String>,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<VaultSummary, ServiceError> {
        let password = password.map(Zeroizing::new);
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let uuid = parse_uuid(vault_id, "Vault")?;
        let op_lock = self.vault_op_lock(uuid);
        let op_guard = op_lock.lock().await;
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }

        if enabled {
            validate_trusted_ui_interaction(interaction.as_ref())?;
            let pw = password.as_deref().map(String::as_str).unwrap_or("");
            let reg = self.verify_vault_master_password(uuid, pw).await?;
            self.broker
                .scoped()
                .set_vault_autonomous_mode(uuid, true)
                .map_err(map_broker_err)?;
            let summary = {
                let state = self.broker.scoped().lock_state();
                record_owner_audit_event(
                    &state.activity,
                    "Enable autonomous sandbox",
                    Some(uuid),
                    Some(&reg.name),
                    None,
                    "Owner enabled Autonomous Sandbox Mode after master password verification.",
                );
                let saved = state
                    .workspace
                    .registry
                    .get(uuid)
                    .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
                build_vault_summary(&state.workspace, saved, self.has_saved_password(saved))
            };
            self.broker.scoped().notify_state_changed();
            return Ok(summary);
        }

        let vault_name = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .get(uuid)
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?
                .name
                .clone()
        };
        // Atomically flips `autonomous_sandbox = false` under `lock_state()` and immediately
        // purges & zeroizes all live Tier 3 secretRefs for this vault.
        self.broker
            .scoped()
            .set_vault_autonomous_mode(uuid, false)
            .map_err(map_broker_err)?;

        let summary = {
            let mut state = self.broker.scoped().lock_state();
            let now_f64 = now_unix_secs();
            let BrokerState {
                workspace,
                grants,
                activity,
            } = &mut *state;
            let disabled_grants = grants
                .disable_autonomous_grants_for_vault(workspace, activity, uuid, now_f64)
                .map_err(map_policy_err)?;
            let detail = if disabled_grants > 0 {
                format!(
                    "Owner disabled Autonomous Sandbox Mode and disabled {disabled_grants} autonomous grant(s)."
                )
            } else {
                "Owner disabled Autonomous Sandbox Mode.".to_owned()
            };
            record_owner_audit_event(
                activity,
                "Disable autonomous sandbox",
                Some(uuid),
                Some(&vault_name),
                None,
                &detail,
            );
            let saved = workspace
                .registry
                .get(uuid)
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
            build_vault_summary(workspace, saved, self.has_saved_password(saved))
        };
        if self.config.autonomous_only {
            drop(op_guard);
            return self.lock_vault(vault_id).await;
        }
        self.broker.scoped().notify_state_changed();
        Ok(summary)
    }

    async fn pair_consumer(
        &self,
        vault_id: &str,
        password: String,
        consumer_id: &str,
        allowed_exe_path: &str,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<PairConsumerResponseDto, ServiceError> {
        let pw = Zeroizing::new(password);
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        validate_trusted_ui_interaction(interaction.as_ref())?;
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let reg = self
            .verify_vault_master_password(vault_uuid, pw.as_str())
            .await?;

        let (summary, secret, rollback) = self
            .broker
            .scoped()
            .consumer_store()
            .pair_consumer_with_scope_and_rollback(
                consumer_id,
                Path::new(allowed_exe_path),
                ConsumerScope::AllVaults,
            )
            .map_err(map_consumer_store_err)?;

        // Always purge any live unredeemed secretRefs for this consumer on pair/rotation.
        self.broker
            .scoped()
            .secret_refs()
            .purge_consumer(&summary.consumer_id);
        if rollback.exe_path_changed(&summary.allowed_exe_path) {
            if let Err(err) = self
                .broker
                .scoped()
                .lock_rules()
                .revoke_consumer_rules(&summary.consumer_id)
            {
                tracing::warn!(
                    consumer_id = %summary.consumer_id,
                    error = %err,
                    "Failed persisting revoked Tier3Ref rules after consumer executable rotation"
                );
            }
        }

        let allowed_exe_str = summary.allowed_exe_path.to_string_lossy().into_owned();
        {
            let state = self.broker.scoped().lock_state();
            let detail = format!(
                "Paired consumer '{}' pinned to '{}'.",
                summary.consumer_id, allowed_exe_str
            );
            record_owner_audit_event(
                &state.activity,
                "Pair consumer",
                Some(vault_uuid),
                Some(&reg.name),
                Some(&summary.consumer_id),
                &detail,
            );
        }
        self.broker.scoped().notify_state_changed();

        Ok(PairConsumerResponseDto {
            consumer_id: summary.consumer_id,
            consumer_secret: secret.as_str().to_owned(),
            allowed_exe_path: allowed_exe_str,
            created_at: summary.created_at,
            scope: summary.scope,
        })
    }

    async fn list_consumers(&self) -> Result<Vec<PairedConsumerDto>, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let items = self
            .broker
            .scoped()
            .consumer_store()
            .list_consumers()
            .into_iter()
            .map(|c| PairedConsumerDto {
                consumer_id: c.consumer_id,
                allowed_exe_path: c.allowed_exe_path.to_string_lossy().into_owned(),
                created_at: c.created_at,
                scope: c.scope,
            })
            .collect();
        Ok(items)
    }

    async fn revoke_consumer(
        &self,
        consumer_id: &str,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<bool, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        validate_trusted_ui_interaction(interaction.as_ref())?;
        let trimmed = consumer_id.trim();
        let removed = self
            .broker
            .scoped()
            .revoke_consumer(trimmed)
            .map_err(map_consumer_store_err)?;
        if removed {
            {
                let state = self.broker.scoped().lock_state();
                let detail = format!("Revoked paired consumer '{trimmed}'.");
                record_owner_audit_event(
                    &state.activity,
                    "Revoke consumer",
                    None,
                    None,
                    Some(trimmed),
                    &detail,
                );
            }
            self.broker.scoped().notify_state_changed();
        }
        Ok(removed)
    }

    async fn lock_all_vaults(&self) -> Result<(), ServiceError> {
        self.paused_desktop_lock_retries.lock().clear();
        self.cancel_all_startup_retries();
        self.broker.scoped().purge_ephemeral_secrets();
        self.broker.scoped().secret_refs().clear();
        let mut vault_ids: Vec<Uuid> = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .registrations()
                .iter()
                .map(|r| r.id)
                .collect()
        };
        vault_ids.sort();
        for vid in &vault_ids {
            let op_lock = self.vault_op_lock(*vid);
            let _op_guard = op_lock.lock().await;
            let _ = self.broker.scoped().lock_vault(*vid).await;
            let mut state = self.broker.scoped().lock_state();
            if matches!(
                state.workspace.startup_unlock_status.get(vid),
                Some(StartupUnlockStatus::Retrying | StartupUnlockStatus::Unlocked)
            ) {
                state
                    .workspace
                    .startup_unlock_status
                    .insert(*vid, StartupUnlockStatus::Idle);
            }
        }
        {
            let mut state = self.broker.scoped().lock_state();
            state.workspace.lock_all();
        }
        self.broker.scoped().notify_state_changed();
        self.clipboard.clear();
        Ok(())
    }

    async fn unlock_all_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let candidates: Vec<(String, bool)> = {
            let state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .registrations()
                .iter()
                .filter(|r| {
                    state.workspace.owner_session(r.id).is_none()
                        && (!self.config.autonomous_only || r.autonomous_sandbox)
                })
                .map(|r| {
                    (
                        r.id.to_string(),
                        self.has_saved_password(r) || r.target.key_file.is_some(),
                    )
                })
                .collect()
        };
        for (vid, has_saved) in candidates {
            if has_saved {
                let _ = self.unlock_vault(&vid, None, false).await;
            }
        }
        self.list_vaults().await
    }

    async fn add_vault(
        &self,
        name: Option<String>,
        database_path: String,
        key_file_path: Option<String>,
    ) -> Result<VaultSummary, ServiceError> {
        let trimmed_db = database_path.trim();
        if trimmed_db.is_empty() {
            return Err(ServiceError::Validation(
                "Choose a KeePass database file (.kdbx).".into(),
            ));
        }
        let db_path = PathBuf::from(trimmed_db);
        if !db_path.is_file() {
            return Err(ServiceError::Validation(format!(
                "Database file not found: {}",
                db_path.display()
            )));
        }

        let kf_path = key_file_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Some(ref kf) = kf_path {
            if !kf.is_file() {
                return Err(ServiceError::Validation(format!(
                    "Key file not found: {}",
                    kf.display()
                )));
            }
        }

        let candidate_canon = std::fs::canonicalize(&db_path).ok();
        {
            let state = self.broker.scoped().lock_state();
            for existing in state.workspace.registry.registrations() {
                let is_dup = match (
                    &candidate_canon,
                    std::fs::canonicalize(&existing.target.database).ok(),
                ) {
                    (Some(a), Some(b)) => a == &b,
                    _ => {
                        #[cfg(windows)]
                        {
                            existing
                                .target
                                .database
                                .to_string_lossy()
                                .eq_ignore_ascii_case(&db_path.to_string_lossy())
                        }
                        #[cfg(not(windows))]
                        {
                            existing.target.database == db_path
                        }
                    }
                };
                if is_dup {
                    return Err(ServiceError::Conflict(
                        "This KeePass database is already registered.".into(),
                    ));
                }
            }
        }

        let display_name = name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                db_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Vault")
                    .to_owned()
            });

        self.register_vault(None, display_name, db_path, kf_path)
    }

    async fn remove_vault(&self, vault_id: &str) -> Result<(), ServiceError> {
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        self.paused_desktop_lock_retries.lock().remove(&vault_uuid);
        self.cancel_startup_retry(vault_uuid);
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;
        {
            let state = self.broker.scoped().lock_state();
            if state.workspace.registry.get(vault_uuid).is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
        }

        self.cancel_startup_retry(vault_uuid);
        self.broker
            .scoped()
            .lock_vault(vault_uuid)
            .await
            .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[])))?;
        self.clipboard.clear();

        {
            let mut state = self.broker.scoped().lock_state();
            let removed = if self.keyring.is_some() {
                state
                    .workspace
                    .registry
                    .remove(vault_uuid, |_| Err(PolicyError::Keyring("deferred".into())))
                    .map_err(map_policy_err)?
            } else {
                state
                    .workspace
                    .registry
                    .remove(vault_uuid, |_| Ok(()))
                    .map_err(map_policy_err)?
            };
            if removed.is_none() {
                return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
            }
            state.workspace.lock(vault_uuid);
            state.workspace.startup_unlock_status.remove(&vault_uuid);
        }
        self.cleanup_pending_keyring_items_async().await;
        Ok(())
    }

    async fn create_entry(&self, input: CreateEntryInput) -> Result<EntryDetail, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let title = input.title.trim().to_owned();
        if title.is_empty() {
            return Err(ServiceError::Validation("Entry title is required.".into()));
        }
        let vault_uuid = parse_uuid(&input.vault_id, "Vault")?;
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let (_, snap) = self.ensure_unlocked_snapshot(&input.vault_id).await?;
        let group_uuid = if input.group_id.trim().is_empty() {
            snap.root_group_id
        } else {
            parse_uuid(&input.group_id, "Group")?
        };

        let password = input
            .password
            .as_ref()
            .filter(|p| !p.as_str().is_empty())
            .map(|p| SecretText::new(p.as_str().to_owned()));
        let forbidden: Vec<String> = input
            .password
            .as_ref()
            .map(|p| vec![p.as_str().to_owned()])
            .unwrap_or_default();
        let forbidden_refs: Vec<&str> = forbidden.iter().map(String::as_str).collect();

        let (tags, custom_attributes) = build_owner_policy_edit_fields(
            None,
            input.agent_denied,
            input.keeper_origins.as_deref(),
            input.keeper_tier.as_deref(),
            input.keeper_env_map.as_ref(),
        )?;

        let spec = VaultEditSpec::CreateEntry {
            parent_id: group_uuid,
            title,
            username: input.username,
            url: input.url,
            notes: if input.notes.is_empty() {
                None
            } else {
                Some(input.notes)
            },
            password,
            generate_password: input.generate_password,
            tags,
            custom_attributes,
        };
        let _ = self
            .broker
            .scoped()
            .check_and_reload_vault(vault_uuid, false, false)
            .await;
        let _sync_guard = self.broker.scoped().lock_vault_sync(vault_uuid).await;
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &forbidden_refs))?;

        let new_entry_id = outcome.id.to_string();
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        drop(_sync_guard);
        self.get_entry_detail(&input.vault_id, &new_entry_id).await
    }

    async fn update_entry(&self, input: UpdateEntryInput) -> Result<EntryDetail, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(&input.vault_id, "Vault")?;
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let _ = self
            .broker
            .scoped()
            .check_and_reload_vault(vault_uuid, false, false)
            .await;
        let _sync_guard = self.broker.scoped().lock_vault_sync(vault_uuid).await;
        let (_, snap) = self.ensure_unlocked_snapshot(&input.vault_id).await?;
        let entry_uuid = parse_uuid(&input.entry_id, "Entry")?;
        let existing = snap
            .entries
            .iter()
            .find(|e| e.id == entry_uuid)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Entry {}", input.entry_id)))?;

        if let Some(ref title) = input.title {
            if title.trim().is_empty() {
                return Err(ServiceError::Validation("Entry title is required.".into()));
            }
        }

        // Validate destination group BEFORE committing field edits so an invalid group cannot
        // leave a partial commit.
        let validated_target_group = if let Some(ref target_gid) = input.group_id {
            let target_group_uuid = parse_uuid(target_gid, "Group")?;
            if !snap.groups.iter().any(|g| g.id == target_group_uuid) {
                return Err(ServiceError::NotFound(format!("Group {target_gid}")));
            }
            Some(target_group_uuid)
        } else {
            None
        };

        let password = input
            .password
            .as_ref()
            .filter(|p| !p.as_str().is_empty())
            .map(|p| SecretText::new(p.as_str().to_owned()));
        let forbidden: Vec<String> = input
            .password
            .as_ref()
            .map(|p| vec![p.as_str().to_owned()])
            .unwrap_or_default();
        let forbidden_refs: Vec<&str> = forbidden.iter().map(String::as_str).collect();

        let password_changed = input.generate_password || password.is_some();
        let username_changed = input
            .username
            .as_deref()
            .is_some_and(|u| u != existing.username);

        // Invalidate saved bindings and `credential_revision` BEFORE publishing the KDBX edit
        // (matching Linux `workspace.py:344-411`) so a concurrent workflow/broker dispatch can
        // never read newly written credentials under a previously approved revision.
        if password_changed || username_changed {
            let new_username = input.username.as_deref().unwrap_or(&existing.username);
            let mut state = self.broker.scoped().lock_state();
            state
                .workspace
                .registry
                .invalidate_entry_credentials(
                    vault_uuid,
                    entry_uuid,
                    &existing.username,
                    new_username,
                    password_changed,
                    input.generate_password,
                )
                .map_err(|e| {
                    ServiceError::Conflict(format!("Failed to invalidate entry credentials: {e}"))
                })?;
            self.broker
                .scoped()
                .secret_refs()
                .purge_entry(vault_uuid, entry_uuid);
        }

        let (tags, custom_attributes) = build_owner_policy_edit_fields(
            Some(&existing.tags),
            input.agent_denied,
            input.keeper_origins.as_deref(),
            input.keeper_tier.as_deref(),
            input.keeper_env_map.as_ref(),
        )?;

        let update_spec = VaultEditSpec::UpdateEntry {
            entry_id: entry_uuid,
            title: input.title.map(|t| t.trim().to_owned()),
            username: input.username.clone(),
            url: input.url,
            notes: input.notes,
            password,
            generate_password: input.generate_password,
            tags,
            custom_attributes,
        };
        let mut outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &update_spec)
            .await
            .map_err(|e| map_vault_err(&e, &forbidden_refs))?;

        if let Some(target_group_uuid) = validated_target_group {
            if target_group_uuid != existing.group_id {
                let move_spec = VaultEditSpec::MoveEntry {
                    entry_id: entry_uuid,
                    parent_id: target_group_uuid,
                };
                outcome = self
                    .vault_driver
                    .as_provider()
                    .apply_owner_edit(vault_uuid, &move_spec)
                    .await
                    .map_err(|e| map_vault_err(&e, &forbidden_refs))?;
            }
        }

        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        drop(_sync_guard);
        self.get_entry_detail(&input.vault_id, &input.entry_id)
            .await
    }

    async fn delete_entry(&self, vault_id: &str, entry_id: &str) -> Result<(), ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let _ = self
            .broker
            .scoped()
            .check_and_reload_vault(vault_uuid, false, false)
            .await;
        let _sync_guard = self.broker.scoped().lock_vault_sync(vault_uuid).await;
        let (_, snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let entry_uuid = parse_uuid(entry_id, "Entry")?;
        if let Some(existing) = snap.entries.iter().find(|e| e.id == entry_uuid) {
            let mut state = self.broker.scoped().lock_state();
            let _ = state.workspace.registry.invalidate_entry_credentials(
                vault_uuid,
                entry_uuid,
                &existing.username,
                "",
                true,
                false,
            );
            self.broker
                .scoped()
                .secret_refs()
                .purge_entry(vault_uuid, entry_uuid);
        }
        let spec = VaultEditSpec::DeleteEntry {
            entry_id: entry_uuid,
        };
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        Ok(())
    }

    async fn move_entry_to_vault(
        &self,
        input: MoveEntryToVaultInput,
    ) -> Result<MoveEntryOutcome, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let source_vault_uuid = parse_uuid(&input.source_vault_id, "Source vault")?;
        let target_vault_uuid = parse_uuid(&input.target_vault_id, "Destination vault")?;
        let entry_uuid = parse_uuid(&input.entry_id, "Entry")?;
        if source_vault_uuid == target_vault_uuid {
            return Err(ServiceError::Validation(
                "Choose a different destination vault. Use Edit Entry to move within the same vault."
                    .into(),
            ));
        }

        // Acquire per-vault operation locks in deterministic UUID order to prevent AB-BA deadlocks
        // when concurrent cross-vault moves run in opposite directions.
        let (first_id, second_id) = if source_vault_uuid < target_vault_uuid {
            (source_vault_uuid, target_vault_uuid)
        } else {
            (target_vault_uuid, source_vault_uuid)
        };
        let first_lock = self.vault_op_lock(first_id);
        let second_lock = self.vault_op_lock(second_id);
        let _first_guard = first_lock.lock().await;
        let _second_guard = second_lock.lock().await;
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let _ = self
            .broker
            .scoped()
            .check_and_reload_vault(first_id, false, false)
            .await;
        let _ = self
            .broker
            .scoped()
            .check_and_reload_vault(second_id, false, false)
            .await;
        let _first_sync_guard = self.broker.scoped().lock_vault_sync(first_id).await;
        let _second_sync_guard = self.broker.scoped().lock_vault_sync(second_id).await;

        let (source_name, source_autonomous, target_name, target_autonomous) = {
            let state = self.broker.scoped().lock_state();
            let src = state
                .workspace
                .registry
                .get(source_vault_uuid)
                .ok_or_else(|| {
                    ServiceError::NotFound(format!("Vault {}", input.source_vault_id))
                })?;
            let dst = state
                .workspace
                .registry
                .get(target_vault_uuid)
                .ok_or_else(|| {
                    ServiceError::NotFound(format!("Vault {}", input.target_vault_id))
                })?;
            (
                src.name.clone(),
                src.autonomous_sandbox,
                dst.name.clone(),
                dst.autonomous_sandbox,
            )
        };

        // Guarded -> Autonomous promotion requires verified human UI interaction provenance.
        if !source_autonomous && target_autonomous {
            validate_trusted_ui_interaction(input.interaction.as_ref())?;
        }

        let (_, source_snap) = self
            .ensure_unlocked_snapshot(&input.source_vault_id)
            .await?;
        let (_, target_snap) = self
            .ensure_unlocked_snapshot(&input.target_vault_id)
            .await?;

        let source_entry = source_snap
            .entries
            .iter()
            .find(|e| e.id == entry_uuid)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Entry {}", input.entry_id)))?;

        let target_group_uuid = match input.target_group_id.as_deref().map(str::trim) {
            Some(gid) if !gid.is_empty() => {
                let parsed = parse_uuid(gid, "Destination group")?;
                if !target_snap.groups.iter().any(|g| g.id == parsed) {
                    return Err(ServiceError::NotFound(format!("Group {gid}")));
                }
                parsed
            }
            _ => target_snap.root_group_id,
        };

        // Export full entry payload strictly inside Rust backend/worker memory.
        let payload = match self
            .vault_driver
            .as_provider()
            .get_owner_secret(
                source_vault_uuid,
                entry_uuid,
                SecretPurpose::OwnerEntryExport,
            )
            .await
            .map_err(|e| map_vault_err(&e, &[]))?
        {
            SecretPayload::OwnerEntryExport(exported) => exported,
            _ => {
                return Err(ServiceError::Conflict(
                    "Unexpected secret payload returned while exporting entry.".into(),
                ));
            }
        };

        let mut forbidden: Vec<Zeroizing<String>> = Vec::new();
        let has_password_exported = !payload.password.as_str().is_empty();
        if has_password_exported {
            forbidden.push(Zeroizing::new(payload.password.as_str().to_owned()));
        }
        for field in &payload.extra_fields {
            if !field.value.as_str().is_empty()
                && !matches!(
                    field.key.to_ascii_lowercase().as_str(),
                    "keeper.origins" | "keeper.tier" | "keeper.env_map" | "agent:deny"
                )
            {
                forbidden.push(Zeroizing::new(field.value.as_str().to_owned()));
            }
        }
        for item in &payload.custom_data {
            if !item.value.as_str().is_empty()
                && !matches!(
                    item.key.to_ascii_lowercase().as_str(),
                    "keeper.origins" | "keeper.tier" | "keeper.env_map" | "agent:deny"
                )
            {
                forbidden.push(Zeroizing::new(item.value.as_str().to_owned()));
            }
        }
        for att in &payload.attachments {
            if !att.data_base64.as_str().is_empty() {
                forbidden.push(Zeroizing::new(att.data_base64.as_str().to_owned()));
            }
        }
        let forbidden_refs: Vec<&str> = forbidden.iter().map(|s| s.as_str()).collect();
        let entry_title = if payload.title.trim().is_empty() {
            "(Untitled entry)".to_owned()
        } else {
            payload.title.clone()
        };

        // Step 1: Import and durably commit into destination vault FIRST so credentials are never lost.
        let import_spec = VaultEditSpec::ImportEntry {
            parent_id: target_group_uuid,
            payload,
        };
        let import_outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(target_vault_uuid, &import_spec)
            .await
            .map_err(|e| map_vault_err(&e, &forbidden_refs))?;
        let new_entry_id = import_outcome.id.to_string();
        let fallback_entry_snap = import_outcome
            .snapshot
            .entries
            .iter()
            .find(|e| e.id == import_outcome.id)
            .cloned();
        let _ = self.sync_owner_edit_snapshot(
            target_vault_uuid,
            &import_outcome.fingerprint,
            import_outcome.snapshot,
        );

        // Step 2: If moving (not copying), remove original from source vault after destination commit.
        let (source_deleted, delete_warning) = if !input.copy_only {
            let delete_spec = VaultEditSpec::DeleteEntry {
                entry_id: entry_uuid,
            };
            match self
                .vault_driver
                .as_provider()
                .apply_owner_edit(source_vault_uuid, &delete_spec)
                .await
            {
                Ok(del_outcome) => {
                    {
                        let mut state = self.broker.scoped().lock_state();
                        let _ = state.workspace.registry.invalidate_entry_credentials(
                            source_vault_uuid,
                            entry_uuid,
                            &source_entry.username,
                            "",
                            true,
                            false,
                        );
                        self.broker
                            .scoped()
                            .secret_refs()
                            .purge_entry(source_vault_uuid, entry_uuid);
                    }
                    let _ = self.sync_owner_edit_snapshot(
                        source_vault_uuid,
                        &del_outcome.fingerprint,
                        del_outcome.snapshot,
                    );
                    (true, None)
                }
                Err(err) => {
                    if matches!(err, VaultError::VaultChanged) {
                        let _ = self.broker.scoped().lock_vault(source_vault_uuid).await;
                        let mut state = self.broker.scoped().lock_state();
                        state.workspace.lock(source_vault_uuid);
                    }
                    let mapped = map_vault_err(&err, &forbidden_refs);
                    (false, Some(mapped.to_string()))
                }
            }
        } else {
            (false, None)
        };

        // Record non-secret owner audit trail entry before building final detail DTO so a
        // post-commit read hiccup can never drop the audit record or mask a committed move.
        {
            let state = self.broker.scoped().lock_state();
            let action = if input.copy_only {
                "Copy entry to vault"
            } else {
                "Move entry to vault"
            };
            let autonomy_note = if !source_autonomous && target_autonomous {
                " (Guarded -> Autonomous Sandbox)"
            } else {
                ""
            };
            let detail = match &delete_warning {
                Some(warn) => format!(
                    "Owner copied \"{entry_title}\" from \"{source_name}\" to \"{target_name}\"{autonomy_note}, but removing original from \"{source_name}\" failed: {warn}"
                ),
                None if input.copy_only => format!(
                    "Owner copied \"{entry_title}\" from \"{source_name}\" to \"{target_name}\"{autonomy_note}."
                ),
                None => format!(
                    "Owner moved \"{entry_title}\" from \"{source_name}\" to \"{target_name}\"{autonomy_note}."
                ),
            };
            let transfer_dest = format!("{source_name} -> {target_name}");
            record_owner_audit_event(
                &state.activity,
                action,
                Some(target_vault_uuid),
                Some(&target_name),
                Some(&transfer_dest),
                &detail,
            );
        }
        self.broker.scoped().notify_state_changed();

        let entry = match self
            .get_entry_detail(&input.target_vault_id, &new_entry_id)
            .await
        {
            Ok(detail) => detail,
            Err(_) => match fallback_entry_snap {
                Some(snap_entry) => EntryDetail {
                    id: snap_entry.id.to_string(),
                    vault_id: input.target_vault_id.clone(),
                    group_id: snap_entry.group_id.to_string(),
                    group_path: snap_entry.group_path,
                    title: snap_entry.title,
                    username: snap_entry.username,
                    url: snap_entry.url,
                    notes: snap_entry.notes,
                    created_at: snap_entry.created,
                    modified_at: snap_entry.modified,
                    has_password: has_password_exported,
                    has_totp: snap_entry.has_totp,
                    totp_remaining_seconds: None,
                    custom_attribute_keys: snap_entry.custom_attribute_keys,
                    attachments: snap_entry.attachments.into_iter().map(|a| a.name).collect(),
                    actions: Vec::new(),
                    agent_denied: snap_entry.policy_hints.agent_denied,
                    keeper_origins: snap_entry.policy_hints.origins,
                    keeper_tier: snap_entry.policy_hints.tier.map(|t| t.as_str().to_owned()),
                    keeper_env_map: snap_entry.policy_hints.env_map,
                },
                None => {
                    return Err(ServiceError::Conflict(format!(
                        "Entry was created in \"{target_name}\" ({new_entry_id}), but refreshing its details failed."
                    )));
                }
            },
        };

        let message = match delete_warning {
            Some(warn) => format!(
                "Copied \"{entry_title}\" to \"{target_name}\", but could not remove the original from \"{source_name}\": {warn}"
            ),
            None if input.copy_only => {
                format!("Copied \"{entry_title}\" to \"{target_name}\".")
            }
            None => {
                format!("Moved \"{entry_title}\" from \"{source_name}\" to \"{target_name}\".")
            }
        };

        Ok(MoveEntryOutcome {
            entry,
            source_vault_id: input.source_vault_id,
            target_vault_id: input.target_vault_id,
            copied: input.copy_only,
            source_deleted,
            message,
        })
    }

    async fn create_group(&self, input: CreateGroupInput) -> Result<GroupNode, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let name = input.name.trim().to_owned();
        if name.is_empty() {
            return Err(ServiceError::Validation("Folder name is required.".into()));
        }
        let vault_uuid = parse_uuid(&input.vault_id, "Vault")?;
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let _ = self
            .broker
            .scoped()
            .check_and_reload_vault(vault_uuid, false, false)
            .await;
        let _sync_guard = self.broker.scoped().lock_vault_sync(vault_uuid).await;
        let (_, _snap) = self.ensure_unlocked_snapshot(&input.vault_id).await?;
        let parent_uuid = match input.parent_id.as_deref() {
            Some(pid) if !pid.trim().is_empty() => Some(parse_uuid(pid, "Group")?),
            _ => None,
        };
        let spec = VaultEditSpec::CreateGroup {
            parent_id: parent_uuid,
            name,
        };
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        let created_id = outcome.id.to_string();
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        drop(_sync_guard);

        let groups = self.list_groups(&input.vault_id).await?;
        find_group_node_by_id(&groups, &created_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Group {created_id}")))
    }

    async fn delete_group(&self, vault_id: &str, group_id: &str) -> Result<(), ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault_uuid = parse_uuid(vault_id, "Vault")?;
        let op_lock = self.vault_op_lock(vault_uuid);
        let _op_guard = op_lock.lock().await;
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let _ = self
            .broker
            .scoped()
            .check_and_reload_vault(vault_uuid, false, false)
            .await;
        let _sync_guard = self.broker.scoped().lock_vault_sync(vault_uuid).await;
        let (_, _snap) = self.ensure_unlocked_snapshot(vault_id).await?;
        let group_uuid = parse_uuid(group_id, "Group")?;
        let spec = VaultEditSpec::DeleteGroup {
            group_id: group_uuid,
        };
        let outcome = self
            .vault_driver
            .as_provider()
            .apply_owner_edit(vault_uuid, &spec)
            .await
            .map_err(|e| map_vault_err(&e, &[]))?;
        self.sync_owner_edit_snapshot(vault_uuid, &outcome.fingerprint, outcome.snapshot)?;
        Ok(())
    }

    async fn check_for_updates(&self) -> Result<UpdateCheckOutcome, ServiceError> {
        let api_url = resolved_releases_api_url();
        match fetch_latest_release_advisory(&api_url).await {
            Ok(advisory) => {
                let outcome = self.check_updates_non_destructive(Some(&advisory))?;
                *self.last_update_advisory.write() = Some(advisory);
                Ok(outcome)
            }
            Err(UpdateError::NoReleasesYet) => {
                *self.last_update_advisory.write() = None;
                let current_version = env!("CARGO_PKG_VERSION").to_owned();
                Ok(UpdateCheckOutcome {
                    current_version: current_version.clone(),
                    latest_version: None,
                    status: UpdateStatus::UpToDate,
                    repository_url: DEFAULT_UPSTREAM_REPO.to_owned(),
                    release_url: DEFAULT_RELEASE_FEED_URL.to_owned(),
                    checked_at: current_epoch_secs(),
                    non_destructive: true,
                    notes: format!(
                        "No published release exists yet for Keeper. You are running v{current_version}."
                    ),
                    msi_download_url: None,
                    msi_sha256: None,
                })
            }
            Err(e) => Err(ServiceError::Conflict(e.to_string())),
        }
    }

    async fn apply_update(
        &self,
        download_url: String,
        expected_sha256: Option<String>,
    ) -> Result<UpdateApplyOutcome, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        // Always source the authoritative download URL and mandatory SHA-256 digest from the
        // backend-cached GitHub release advisory rather than trusting parameters from the UI.
        let cached = self.last_update_advisory.read().clone().ok_or_else(|| {
            ServiceError::Validation(
                "Check for updates first before applying an update.".to_owned(),
            )
        })?;
        let cached_url = cached.msi_download_url.ok_or_else(|| {
            ServiceError::Validation(
                "The latest release does not include a downloadable Windows MSI asset.".to_owned(),
            )
        })?;
        let cached_sha = cached.sha256.ok_or_else(|| {
            ServiceError::Validation(
                "Refusing to install update without a verified SHA-256 checksum from the release."
                    .to_owned(),
            )
        })?;
        if !download_url.is_empty() && download_url != cached_url {
            return Err(ServiceError::Validation(
                "Requested update URL does not match the checked release advisory.".to_owned(),
            ));
        }
        if let Some(ref ui_sha) = expected_sha256 {
            if !ui_sha.eq_ignore_ascii_case(&cached_sha) {
                return Err(ServiceError::Validation(
                    "Requested update SHA-256 does not match the checked release advisory."
                        .to_owned(),
                ));
            }
        }
        download_and_launch_msi_update(&self.config.data_dir, &cached_url, &cached_sha)
            .await
            .map_err(|e| match e {
                crate::updates::UpdateError::Validation(msg) => ServiceError::Validation(msg),
                other => ServiceError::Conflict(other.to_string()),
            })
    }

    async fn set_agent_paused(&self, paused: bool) -> Result<AgentStatusDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) && !paused {
            return Err(ServiceError::Locked(
                "Cannot resume agent access while desktop is locked.".into(),
            ));
        }
        self.broker
            .scoped()
            .set_paused(paused, true)
            .map_err(|e| ServiceError::Conflict(e.to_string()))?;
        {
            let receiver_guard = self.remote_receiver.lock().await;
            if let Some(ref handle) = *receiver_guard {
                handle.set_paused(paused);
            }
        }
        *self.notice.write() = None;
        self.get_status().await
    }

    async fn list_grants(&self, query: Option<&str>) -> Result<Vec<GrantRow>, ServiceError> {
        let needle = query.unwrap_or("").trim().to_ascii_lowercase();
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let records = grants
            .rows(workspace, activity, now_f64)
            .map_err(map_policy_err)?;

        let rows: Vec<GrantRow> = records
            .iter()
            .map(|g| self.build_grant_row_from_state(&state, g, now_secs, now_f64))
            .filter(|g| {
                if needle.is_empty() {
                    return true;
                }
                let scope_text = g
                    .scopes
                    .iter()
                    .map(|s| format!("{} {}", s.resource_path.join(" "), s.permissions.join(" ")))
                    .collect::<Vec<_>>()
                    .join(" ");
                [
                    g.identity.as_str(),
                    g.project.as_str(),
                    g.model.as_deref().unwrap_or(""),
                    g.chat.as_deref().unwrap_or(""),
                    g.display_status.as_str(),
                    scope_text.as_str(),
                ]
                .iter()
                .any(|part| part.to_ascii_lowercase().contains(&needle))
            })
            .collect();
        Ok(rows)
    }

    async fn extend_grant(
        &self,
        grant_id: &str,
        days: Option<u16>,
    ) -> Result<GrantRow, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let grant_uuid = parse_uuid(grant_id, "Grant")?;
        if let Some(d) = days {
            if !(MIN_DAYS_SETTING..=MAX_DAYS_SETTING).contains(&d) {
                return Err(ServiceError::Validation(format!(
                    "Choose a token lifespan between {MIN_DAYS_SETTING} and {MAX_DAYS_SETTING} days."
                )));
            }
        }
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let updated = grants
            .extend(
                workspace,
                activity,
                grant_uuid,
                days.map(u32::from),
                "Extended in Access",
                now_f64,
            )
            .map_err(map_policy_err)?;
        Ok(self.build_grant_row_from_state(&state, &updated, now_secs, now_f64))
    }

    async fn set_grant_status(
        &self,
        grant_id: &str,
        status: GrantStatus,
    ) -> Result<GrantRow, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let grant_uuid = parse_uuid(grant_id, "Grant")?;
        let target = map_dto_grant_status(status)?;
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let previous = state
            .grants
            .get(grant_uuid)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Grant {grant_id}")))?;
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        grants
            .transition(workspace, activity, grant_uuid, target, now_f64)
            .map_err(map_policy_err)?;
        let updated = grants.get(grant_uuid).cloned().unwrap_or(Grant {
            status: target,
            ..previous
        });
        Ok(self.build_grant_row_from_state(&state, &updated, now_secs, now_f64))
    }

    async fn reapprove_grant_credentials(&self, grant_id: &str) -> Result<GrantRow, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let grant_uuid = parse_uuid(grant_id, "Grant")?;
        let now_secs = current_epoch_secs();
        let now_f64 = now_unix_secs();
        let mut state = self.broker.scoped().lock_state();
        let BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *state;
        let updated = grants
            .reapprove_credentials(workspace, activity, grant_uuid, now_f64)
            .map_err(map_policy_err)?;
        Ok(self.build_grant_row_from_state(&state, &updated, now_secs, now_f64))
    }

    async fn list_activity(
        &self,
        filter: &ActivityFilter,
    ) -> Result<Vec<ActivityRow>, ServiceError> {
        const DEFAULT_ACTIVITY_LIMIT: usize = 1_000;
        let has_filter = [
            filter.vault.as_deref(),
            filter.group.as_deref(),
            filter.key.as_deref(),
            filter.identity.as_deref(),
            filter.model.as_deref(),
            filter.chat.as_deref(),
            filter.action.as_deref(),
            filter.outcome.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| !s.trim().is_empty());

        let state = self.broker.scoped().lock_state();
        let q = ActivityQueryFilter {
            model: filter.model.as_deref().unwrap_or("").trim(),
            chat: filter.chat.as_deref().unwrap_or("").trim(),
            action: "",
            outcome: "",
            vault: "",
            agent: filter.identity.as_deref().unwrap_or("").trim(),
            limit: if has_filter {
                None
            } else {
                Some(DEFAULT_ACTIVITY_LIMIT)
            },
        };
        let rows = state.activity.rows(&q).map_err(map_policy_err)?;
        let mapped: Vec<ActivityRow> = rows
            .into_iter()
            .map(|r| map_policy_activity_row(r, &state.workspace))
            .filter(|row| {
                matches_opt(
                    &filter.vault,
                    &[row.vault_name.as_deref(), row.vault_id.as_deref()],
                ) && matches_opt(
                    &filter.group,
                    &[row.group_name.as_deref(), row.group_id.as_deref()],
                ) && matches_opt(
                    &filter.key,
                    &[row.entry_title.as_deref(), row.entry_id.as_deref()],
                ) && matches_opt(
                    &filter.action,
                    &[
                        Some(row.action.as_str()),
                        row.destination.as_deref(),
                        row.note.as_deref(),
                    ],
                ) && matches_opt(
                    &filter.outcome,
                    &[Some(row.outcome.as_str()), row.detail.as_deref()],
                )
            })
            .collect();
        Ok(mapped)
    }

    async fn list_pending_reviews(&self) -> Result<Vec<PendingReviewItem>, ServiceError> {
        let mut state = self.broker.scoped().lock_state();
        self.collect_pending_reviews_locked(&mut state)
    }

    async fn list_pending_next_approvals(
        &self,
    ) -> Result<Vec<NextPendingApprovalDto>, ServiceError> {
        let pending = self.broker.scoped().pending_next_approvals();
        {
            let now = Instant::now();
            let mut surfaced = self.next_approval_surfaced_at.lock();
            let active_ids: BTreeSet<Uuid> = pending.iter().map(|p| p.request_id).collect();
            surfaced.retain(|id, _| active_ids.contains(id));
            for item in &pending {
                surfaced.entry(item.request_id).or_insert(now);
            }
        }
        let mut list: Vec<NextPendingApprovalDto> =
            pending.into_iter().map(map_next_pending_approval).collect();
        list.sort_by(|a, b| {
            a.expires_at_unix
                .cmp(&b.expires_at_unix)
                .then_with(|| a.request_id.cmp(&b.request_id))
        });
        Ok(list)
    }

    async fn decide_next_approval(
        &self,
        input: NextApprovalDecisionInput,
    ) -> Result<NextApprovalDecisionOutcome, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let server_elapsed_ms = Uuid::parse_str(input.request_id.trim())
            .ok()
            .and_then(|req_uuid| {
                self.next_approval_surfaced_at
                    .lock()
                    .get(&req_uuid)
                    .map(|first_surfaced_at| {
                        first_surfaced_at
                            .elapsed()
                            .as_millis()
                            .min(i64::MAX as u128) as i64
                    })
            })
            .unwrap_or(0);
        validate_next_decision_interaction_with_server_elapsed(&input, Some(server_elapsed_ms))?;
        let req_uuid = parse_uuid(&input.request_id, "Pending approval")?;
        let broker_decision = match input.decision {
            NextApprovalDecisionChoice::AllowOnce => NextApprovalDecision::AllowOnce,
            NextApprovalDecisionChoice::AllowSession => {
                let token = input
                    .session_token
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| mint_session_token().to_string());
                let ttl_secs = input.session_ttl_secs.unwrap_or(3600).max(60);
                NextApprovalDecision::AllowSession {
                    session_token: token,
                    ttl_secs,
                }
            }
            NextApprovalDecisionChoice::AlwaysAllowRule => NextApprovalDecision::AlwaysAllow,
            NextApprovalDecisionChoice::Deny => NextApprovalDecision::Deny,
        };

        let decided = self
            .broker
            .scoped()
            .decide_next_approval(req_uuid, broker_decision)
            .map_err(|e| ServiceError::Validation(scrub_msg(&e.to_string(), &[])))?;

        if !decided {
            return Err(ServiceError::NotFound(format!(
                "Pending approval {}",
                input.request_id
            )));
        }
        self.next_approval_surfaced_at.lock().remove(&req_uuid);

        let status = self.get_status().await?;
        let message = match input.decision {
            NextApprovalDecisionChoice::AllowOnce => "Approved request once.".to_owned(),
            NextApprovalDecisionChoice::AllowSession => {
                "Approved request and granted ephemeral session access.".to_owned()
            }
            NextApprovalDecisionChoice::AlwaysAllowRule => {
                "Approved request and saved persistent rule.".to_owned()
            }
            NextApprovalDecisionChoice::Deny => "Denied pending agent request.".to_owned(),
        };
        Ok(NextApprovalDecisionOutcome {
            request_id: input.request_id,
            decision: input.decision,
            decided,
            status,
            message,
        })
    }

    async fn list_saved_rules(&self) -> Result<Vec<SavedRuleDto>, ServiceError> {
        let rules = self.broker.scoped().lock_rules();
        let mut out: Vec<SavedRuleDto> = rules.saved_rules().iter().map(map_saved_rule).collect();
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    async fn set_saved_rule_enabled(
        &self,
        rule_id: &str,
        enabled: bool,
    ) -> Result<SavedRuleDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let uuid = parse_uuid(rule_id, "Saved rule")?;
        let updated = {
            let mut rules = self.broker.scoped().lock_rules();
            let found = rules
                .set_rule_enabled(uuid, enabled)
                .map_err(map_policy_err)?;
            if !found {
                return Err(ServiceError::NotFound(format!("Saved rule {rule_id}")));
            }
            rules
                .saved_rules()
                .iter()
                .find(|r| r.id == uuid)
                .map(map_saved_rule)
                .ok_or_else(|| ServiceError::NotFound(format!("Saved rule {rule_id}")))?
        };
        self.broker.scoped().notify_state_changed();
        Ok(updated)
    }

    async fn revoke_saved_rule(&self, rule_id: &str) -> Result<bool, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let uuid = parse_uuid(rule_id, "Saved rule")?;
        let removed = {
            let mut rules = self.broker.scoped().lock_rules();
            rules.remove_saved_rule(uuid).map_err(map_policy_err)?
        };
        if removed {
            self.broker.scoped().notify_state_changed();
        }
        Ok(removed)
    }

    async fn list_security_alerts(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<ActivityRow>, ServiceError> {
        let state = self.broker.scoped().lock_state();
        let rows = state
            .activity
            .security_alerts(limit)
            .map_err(map_policy_err)?;
        Ok(rows
            .into_iter()
            .map(|row| map_policy_activity_row(row, &state.workspace))
            .collect())
    }

    async fn set_auto_approve_tier2(
        &self,
        enabled: bool,
    ) -> Result<AccessSettingsDto, ServiceError> {
        self.update_settings(SettingsUpdateDto {
            auto_approve_tier2: Some(enabled),
            ..SettingsUpdateDto::default()
        })
        .await
    }

    async fn open_review_modal(&self, request_id: &str) -> Result<PendingReviewItem, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let item = {
            let mut state = self.broker.scoped().lock_state();
            let pending = self.collect_pending_reviews_locked(&mut state)?;
            pending
                .into_iter()
                .find(|r| r.request_id == request_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Pending review {request_id}")))?
        };
        let now_ms = current_epoch_ms();
        self.modal_guard.lock().open_modal(
            request_id.to_owned(),
            item.kind,
            now_ms,
            item.expires_at_ms,
        )?;
        Ok(item)
    }

    async fn submit_review_decision(
        &self,
        input: ReviewDecisionInput,
    ) -> Result<ReviewDecisionOutcome, ServiceError> {
        let now_ms = current_epoch_ms();
        let validated = {
            let mut guard = self.modal_guard.lock();
            require_mouse_decisions(&mut guard, &input, now_ms)?
        };

        let pending_item = {
            let mut state = self.broker.scoped().lock_state();
            self.collect_pending_reviews_locked(&mut state)?
                .into_iter()
                .find(|r| r.request_id == validated.request_id)
                .ok_or_else(|| {
                    ServiceError::NotFound(format!("Pending review {}", validated.request_id))
                })?
        };

        if validated.decision == ReviewDecisionKind::ResumeAndApprove {
            if !self.broker_enabled.load(Ordering::SeqCst) || !pending_item.can_resume {
                return Err(ServiceError::Paused(
                    "Broker is unavailable to resume agent access.".into(),
                ));
            }
            if self.desktop_locked.load(Ordering::SeqCst) {
                return Err(ServiceError::Locked(
                    "Cannot resume agent access while desktop is locked.".into(),
                ));
            }
            self.broker
                .scoped()
                .set_paused(false, true)
                .map_err(|e| ServiceError::Conflict(e.to_string()))?;
        }

        let approved = matches!(
            validated.decision,
            ReviewDecisionKind::Approve | ReviewDecisionKind::ResumeAndApprove
        );

        let parsed = parse_review_request_id(&validated.request_id)?;
        match parsed {
            ParsedReviewId::Grant { token_id } => {
                if approved {
                    let choices = {
                        let state = self.broker.scoped().lock_state();
                        resolve_grant_choices(
                            &state.workspace,
                            &state.grants,
                            token_id,
                            None,
                            &input.selected_resource_ids,
                        )?
                    };
                    self.broker
                        .scoped()
                        .approve_grant(token_id, Some(choices), None)
                        .map_err(map_broker_err)?;
                } else {
                    self.broker
                        .scoped()
                        .deny_grant(token_id, None)
                        .map_err(map_broker_err)?;
                }
            }
            ParsedReviewId::Change {
                token_id,
                change_id,
            } => {
                if approved {
                    let choices = {
                        let state = self.broker.scoped().lock_state();
                        resolve_grant_choices(
                            &state.workspace,
                            &state.grants,
                            token_id,
                            Some(change_id),
                            &input.selected_resource_ids,
                        )?
                    };
                    self.broker
                        .scoped()
                        .approve_grant(token_id, Some(choices), Some(change_id))
                        .map_err(map_broker_err)?;
                } else {
                    self.broker
                        .scoped()
                        .deny_grant(token_id, Some(change_id))
                        .map_err(map_broker_err)?;
                }
            }
            ParsedReviewId::Extension {
                token_id,
                extension_id,
            } => {
                let now_f64 = now_unix_secs();
                let mut state = self.broker.scoped().lock_state();
                let BrokerState {
                    workspace,
                    grants,
                    activity,
                } = &mut *state;
                grants
                    .decide_extension(
                        workspace,
                        activity,
                        token_id,
                        extension_id,
                        approved,
                        now_f64,
                    )
                    .map_err(map_policy_err)?;
            }
            ParsedReviewId::Edit {
                token_id,
                request_id,
            } => {
                if approved {
                    let owner_pw = input.owner_password.as_ref().map(|s| s.as_str().to_owned());
                    let forbidden: Vec<&str> = owner_pw.iter().map(String::as_str).collect();
                    self.broker
                        .scoped()
                        .approve_edit(token_id, request_id, owner_pw.clone())
                        .await
                        .map_err(|e| {
                            ServiceError::Validation(scrub_msg(&e.to_string(), &forbidden))
                        })?;
                } else {
                    self.broker
                        .scoped()
                        .deny_edit(token_id, request_id)
                        .map_err(map_broker_err)?;
                }
            }
            ParsedReviewId::Usage { ticket_id } => {
                let resolved = self
                    .broker
                    .scoped()
                    .approvals()
                    .resolve(ticket_id, approved);
                if !resolved {
                    return Err(ServiceError::NotFound(format!(
                        "Approval ticket {ticket_id}"
                    )));
                }
            }
        }

        let status = self.get_status().await?;
        let message = if approved {
            format!(
                "Approved {} ({}).",
                pending_item.title, pending_item.identity
            )
        } else {
            format!("Denied {} ({}).", pending_item.title, pending_item.identity)
        };
        Ok(ReviewDecisionOutcome {
            validated,
            status,
            message,
        })
    }

    async fn close_review_modal(&self) -> Result<(), ServiceError> {
        self.modal_guard.lock().close_modal();
        Ok(())
    }

    async fn get_settings(&self) -> Result<AccessSettingsDto, ServiceError> {
        let state = self.broker.scoped().lock_state();
        Ok(self.current_settings_dto(&state))
    }

    async fn update_settings(
        &self,
        patch: SettingsUpdateDto,
    ) -> Result<AccessSettingsDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        // Apply OS startup registration fail-closed BEFORE locking BrokerState or updating access.json.
        if let Some(enabled) = patch.start_on_startup {
            let exe = resolve_startup_executable(&self.config)?;
            self.startup_backend
                .set_enabled(enabled, &exe)
                .map_err(|e| ServiceError::Conflict(scrub_msg(&e.to_string(), &[])))?;
        }

        let mut state = self.broker.scoped().lock_state();
        let ws = &mut state.workspace;

        if let Some(enabled) = patch.start_on_startup {
            ws.set_start_on_startup(enabled).map_err(map_policy_err)?;
        }

        if let Some(popups) = patch.request_popups {
            ws.notifications_store
                .write(popups)
                .map_err(map_policy_err)?;
            self.request_popups.store(popups, Ordering::SeqCst);
        }
        if let Some(val) = patch.review_usage {
            ws.set_review_usage(val).map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_review_action {
            ws.set_review_action(&key, !enabled)
                .map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_guest_action {
            ws.set_guest_auto_approval(&key, enabled)
                .map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_scoped_action {
            ws.set_scoped_auto_approval(&key, enabled)
                .map_err(map_policy_err)?;
        }
        if let Some(ack) = patch.token_auto_approval_acknowledged {
            ws.acknowledge_token_auto_approval(ack)
                .map_err(map_policy_err)?;
        }
        if let Some((key, enabled)) = patch.toggle_token_danger {
            if enabled && !ws.settings.token_auto_approval_acknowledged {
                return Err(ServiceError::Validation(
                    "Accept the I Understand warning before enabling token auto-approval."
                        .to_owned(),
                ));
            }
            ws.set_token_auto_approval(&key, enabled)
                .map_err(map_policy_err)?;
        }
        if let Some(val) = patch.auto_approve_tier2 {
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.auto_approve_tier2 = val;
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.auto_approve_tier2 = val;
        }
        if let Some(val) = patch.auto_lock_idle_minutes {
            if val == Some(0) {
                return Err(ServiceError::Validation(
                    "Idle auto-lock timeout must be at least 1 minute when enabled.".to_owned(),
                ));
            }
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.auto_lock_idle_minutes = val;
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.auto_lock_idle_minutes = val;
            self.record_activity();
        }
        if let Some(val) = patch.lock_on_sleep {
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.lock_on_sleep = val;
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.lock_on_sleep = val;
        }
        if let Some(val) = patch.allow_owner_prompts {
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.allow_owner_prompts = val;
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.allow_owner_prompts = val;
        }
        if let Some(val) = patch.autofill_totp {
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.autofill_totp = val;
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.autofill_totp = val;
        }
        if let Some(days) = patch.token_lifespan_days {
            ws.set_token_lifespan_days(u32::from(days))
                .map_err(map_policy_err)?;
        }
        if let Some(days) = patch.retention_days {
            if !(MIN_DAYS_SETTING..=MAX_DAYS_SETTING).contains(&days) {
                return Err(ServiceError::Validation(format!(
                    "Choose a history retention period between {MIN_DAYS_SETTING} and {MAX_DAYS_SETTING} days."
                )));
            }
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.retention_days = u32::from(days);
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.retention_days = u32::from(days);
        }
        if let Some(val) = patch.start_unlocked {
            let mut persisted = ws.access_store.read().map_err(map_policy_err)?;
            persisted.start_unlocked = val;
            ws.access_store.write(&persisted).map_err(map_policy_err)?;
            ws.settings.start_unlocked = val;
        }
        if let Some(val) = patch.unlock_on_desktop_unlock {
            ws.set_desktop_unlock_policy("unlock_on_desktop_unlock", val)
                .map_err(map_policy_err)?;
        }
        if let Some(val) = patch.resume_on_desktop_unlock {
            ws.set_desktop_unlock_policy("resume_on_desktop_unlock", val)
                .map_err(map_policy_err)?;
        }

        Ok(self.current_settings_dto(&state))
    }

    async fn install_client_integration(
        &self,
        client_id: &str,
    ) -> Result<ClientIntegrationInstallResult, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        install_client_integration(
            client_id,
            self.config.install_dir.as_deref(),
            Some(&self.config.data_dir),
        )
    }

    async fn set_desktop_locked(&self, locked: bool) -> Result<AgentStatusDto, ServiceError> {
        self.desktop_locked.store(locked, Ordering::SeqCst);
        self.modal_guard.lock().set_desktop_locked(locked);
        self.broker.scoped().set_desktop_locked(locked);
        if locked {
            self.clipboard.clear();
            self.pairing_clipboard.clear();
            // Receiver desktop-lock fail-closed ALWAYS expires pending remote prompts/approvals
            // and purges staged remote payloads regardless of `lock_on_sleep`.
            self.broker
                .scoped()
                .expire_all_remote_prompts_and_approvals();
            let active_retry_ids: HashSet<Uuid> =
                self.startup_retry_tasks.lock().keys().copied().collect();
            let (lock_on_sleep, has_autonomous, guarded_vault_ids, retrying_guarded_ids) = {
                let state = self.broker.scoped().lock_state();
                let lock_on_sleep = state.workspace.settings.lock_on_sleep;
                let has_auto = state.workspace.has_any_autonomous_vault();
                let guarded: Vec<Uuid> = state
                    .workspace
                    .registry
                    .registrations()
                    .iter()
                    .filter(|r| !r.autonomous_sandbox)
                    .map(|r| r.id)
                    .collect();
                let retrying_guarded: Vec<Uuid> = guarded
                    .iter()
                    .copied()
                    .filter(|id| {
                        active_retry_ids.contains(id)
                            || state.workspace.startup_unlock_status.get(id)
                                == Some(&StartupUnlockStatus::Retrying)
                    })
                    .collect();
                (lock_on_sleep, has_auto, guarded, retrying_guarded)
            };
            if lock_on_sleep {
                if !has_autonomous {
                    let _ = self.broker.scoped().set_paused(true, false);
                    self.lock_all_vaults().await?;
                    if !retrying_guarded_ids.is_empty() {
                        self.paused_desktop_lock_retries
                            .lock()
                            .extend(retrying_guarded_ids);
                    }
                } else {
                    let mut sorted_guarded = guarded_vault_ids;
                    sorted_guarded.sort();
                    for vid in sorted_guarded {
                        self.cancel_startup_retry(vid);
                        let op_lock = self.vault_op_lock(vid);
                        let _op_guard = op_lock.lock().await;
                        self.cancel_startup_retry(vid);
                        let _ = self.broker.scoped().lock_vault(vid).await;
                        let mut state = self.broker.scoped().lock_state();
                        if matches!(
                            state.workspace.startup_unlock_status.get(&vid),
                            Some(StartupUnlockStatus::Retrying | StartupUnlockStatus::Unlocked)
                        ) {
                            state
                                .workspace
                                .startup_unlock_status
                                .insert(vid, StartupUnlockStatus::Idle);
                        }
                    }
                    if !retrying_guarded_ids.is_empty() {
                        self.paused_desktop_lock_retries
                            .lock()
                            .extend(retrying_guarded_ids);
                    }
                    self.broker.scoped().notify_state_changed();
                }
            } else {
                self.broker.scoped().notify_state_changed();
            }
        } else {
            self.record_activity();
            let completing_startup = self.pending_startup_restore.swap(false, Ordering::SeqCst);
            let paused_retry_ids: HashSet<Uuid> =
                std::mem::take(&mut *self.paused_desktop_lock_retries.lock());
            let (should_unlock_all, startup_unlock_ids, should_resume) = {
                let state = self.broker.scoped().lock_state();
                let persisted_paused = state
                    .workspace
                    .access_store
                    .read()
                    .map(|s| s.agent_paused)
                    .unwrap_or(state.workspace.settings.agent_paused);
                let unlock_all = state.workspace.settings.unlock_on_desktop_unlock;
                let startup_ids: Vec<String> = if completing_startup && !unlock_all {
                    state
                        .workspace
                        .registry
                        .registrations()
                        .iter()
                        .filter(|r| {
                            state.workspace.owner_session(r.id).is_none()
                                && state.workspace.effective_auto_unlock(r.id)
                                && (!self.config.autonomous_only || r.autonomous_sandbox)
                                && (self.has_saved_password(r) || r.target.key_file.is_some())
                        })
                        .map(|r| r.id.to_string())
                        .collect()
                } else {
                    Vec::new()
                };
                let should_resume = !persisted_paused
                    && self.broker_enabled.load(Ordering::SeqCst)
                    && (state.workspace.settings.resume_on_desktop_unlock || completing_startup);
                (unlock_all, startup_ids, should_resume)
            };
            let self_arc = self.upgrade_self();
            if should_unlock_all {
                if let Some(arc) = self_arc {
                    arc.start_startup_auto_unlock_with_filter(
                        None,
                        true,
                        STARTUP_AUTO_UNLOCK_BACKOFF,
                        None,
                    )
                    .await;
                } else {
                    let _ = self.unlock_all_vaults().await;
                }
            } else if completing_startup {
                if let Some(arc) = self_arc {
                    arc.start_startup_auto_unlock().await;
                } else {
                    for vid in startup_unlock_ids {
                        let _ = self.unlock_vault(&vid, None, false).await;
                    }
                }
            } else if !paused_retry_ids.is_empty() {
                // Only resume guarded vaults that were actively retrying an offline share when
                // the desktop locked — never auto-unlock normal guarded vaults when
                // `unlock_on_desktop_unlock == false`.
                if let Some(arc) = self_arc {
                    arc.start_startup_auto_unlock_with_filter(
                        Some(&paused_retry_ids),
                        false,
                        STARTUP_AUTO_UNLOCK_BACKOFF,
                        None,
                    )
                    .await;
                }
            }
            if should_resume {
                let _ = self.broker.scoped().set_paused(false, false);
            }
        }
        self.get_status().await
    }

    fn has_active_review_modal(&self) -> bool {
        self.modal_guard.lock().active().is_some()
    }

    fn request_popups_enabled(&self) -> bool {
        self.request_popups.load(Ordering::SeqCst)
    }

    fn state_revision(&self) -> u64 {
        self.broker.scoped().state_revision()
    }

    fn subscribe_state_changes(&self) -> Option<watch::Receiver<u64>> {
        Some(self.broker.scoped().subscribe_changes())
    }

    async fn list_pending_owner_prompts(&self) -> Result<OwnerPromptsListDto, ServiceError> {
        Ok(self.broker.scoped().list_pending_owner_prompts())
    }

    async fn submit_owner_prompt(
        &self,
        prompt_id: Uuid,
        submission: OwnerPromptSubmission,
    ) -> Result<OwnerPromptOutcome, ServiceError> {
        self.record_activity();
        self.broker
            .scoped()
            .submit_owner_prompt(prompt_id, submission)
            .await
            .map_err(map_owner_prompt_error)
    }

    async fn submit_remote_owner_prompt(
        &self,
        prompt_id: Uuid,
        submission: RemoteOwnerPromptSubmission,
    ) -> Result<(), ServiceError> {
        self.record_activity();
        self.broker
            .scoped()
            .submit_remote_owner_prompt(prompt_id, submission)
            .map_err(map_owner_prompt_error)
    }

    async fn deny_owner_prompt(
        &self,
        prompt_id: Uuid,
        reason: Option<String>,
    ) -> Result<(), ServiceError> {
        self.record_activity();
        self.broker
            .scoped()
            .deny_owner_prompt(prompt_id, reason)
            .map_err(map_owner_prompt_error)
    }

    async fn generate_owner_password(&self) -> Result<Zeroizing<String>, ServiceError> {
        Ok(generate_unambiguous_owner_password())
    }

    async fn get_remote_receiver_status(&self) -> Result<RemoteReceiverStatusDto, ServiceError> {
        let slot = self.remote_receiver.lock().await;
        if let Some(ref handle) = *slot {
            return Ok(handle.status_dto());
        }
        let cfg =
            load_remote_receiver_config(&self.config.data_dir).map_err(ServiceError::Conflict)?;
        let last_error = self.remote_receiver_last_error.read().clone();
        Ok(status_dto_from_config(
            &self.config.data_dir,
            &cfg,
            false,
            false,
            None,
            None,
            last_error,
        ))
    }

    async fn update_remote_receiver(
        &self,
        input: UpdateRemoteReceiverInput,
    ) -> Result<RemoteReceiverStatusDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        self.record_activity();
        let owner_label = validate_remote_alias(&input.owner_label)
            .map_err(|e| ServiceError::Validation(e.to_string()))?;
        validate_receiver_bind_addr(&input.bind_addr).map_err(ServiceError::Validation)?;
        let advertise_host = match input.advertise_host {
            Some(ref adv) if !adv.trim().is_empty() => {
                Some(validate_advertise_host(adv).map_err(ServiceError::Validation)?)
            }
            _ => None,
        };

        let mut cfg =
            load_remote_receiver_config(&self.config.data_dir).map_err(ServiceError::Conflict)?;
        cfg.enabled = input.enabled;
        cfg.owner_label = owner_label;
        cfg.bind_addr = input.bind_addr.trim().to_owned();
        cfg.advertise_host = advertise_host;
        if let Some(allow_lb) = input.allow_loopback {
            cfg.allow_loopback = allow_lb;
        }
        save_remote_receiver_config(&self.config.data_dir, &cfg).map_err(ServiceError::Conflict)?;

        self.stop_remote_receiver().await;
        if cfg.enabled {
            let mode = if self.config.headless_mode {
                "headless"
            } else {
                "desktop"
            };
            match RemoteReceiverHandle::start(
                self.config.data_dir.clone(),
                self.broker.scoped().clone(),
                mode,
                cfg.clone(),
                false,
            )
            .await
            {
                Ok(handle) => {
                    *self.remote_receiver_last_error.write() = None;
                    let dto = handle.status_dto();
                    self.install_remote_receiver_handle(handle).await;
                    return Ok(dto);
                }
                Err(err) => {
                    *self.remote_receiver_last_error.write() = Some(err.clone());
                    return Err(ServiceError::Conflict(err));
                }
            }
        }
        *self.remote_receiver_last_error.write() = None;
        Ok(status_dto_from_config(
            &self.config.data_dir,
            &cfg,
            false,
            false,
            None,
            None,
            None,
        ))
    }

    async fn create_remote_receiver_pairing(
        &self,
        label: &str,
    ) -> Result<CreatedRemotePairingDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        self.record_activity();
        let actual_bound = {
            let slot = self.remote_receiver.lock().await;
            slot.as_ref().map(|h| h.bound_addr())
        };
        let (pairing, pairing_uri, updated_cfg) =
            create_pairing(&self.config.data_dir, label, actual_bound)
                .map_err(ServiceError::Validation)?;
        {
            let slot = self.remote_receiver.lock().await;
            if let Some(ref handle) = *slot {
                handle.reload_config(updated_cfg);
            }
        }
        Ok(CreatedRemotePairingDto {
            pairing,
            pairing_uri: (*pairing_uri).clone(),
        })
    }

    async fn copy_pairing_uri_protected(&self, uri: SecretInput) -> Result<(), ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        if uri.as_str().trim().is_empty() {
            return Err(ServiceError::Validation(
                "Pairing URI cannot be empty.".into(),
            ));
        }
        self.record_activity();
        let desktop_locked = Arc::clone(&self.desktop_locked);
        let predicate = move || !desktop_locked.load(Ordering::SeqCst);
        let copied = self.pairing_clipboard.copy(uri.as_str(), predicate)?;
        drop(uri);
        if !copied {
            return Err(ServiceError::Conflict(
                "Failed to place pairing URI on protected clipboard.".into(),
            ));
        }
        *self.notice.write() = Some(format!(
            "Pairing URI copied to protected clipboard. Auto-clears in {PAIRING_CLIPBOARD_TTL_SECS}s."
        ));
        Ok(())
    }

    async fn revoke_remote_receiver_pairing(
        &self,
        id: &str,
    ) -> Result<RemoteReceiverStatusDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        self.record_activity();
        let (removed, updated_cfg) =
            revoke_pairing(&self.config.data_dir, id).map_err(ServiceError::Validation)?;
        if !removed {
            return Err(ServiceError::NotFound(format!("Remote pairing {id}")));
        }
        {
            let slot = self.remote_receiver.lock().await;
            if let Some(ref handle) = *slot {
                handle.reload_config(updated_cfg);
                return Ok(handle.status_dto());
            }
        }
        let last_error = self.remote_receiver_last_error.read().clone();
        Ok(status_dto_from_config(
            &self.config.data_dir,
            &updated_cfg,
            false,
            false,
            None,
            None,
            last_error,
        ))
    }

    async fn list_remote_users(&self) -> Result<Vec<PairedRemoteUserDto>, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        Ok(self
            .broker
            .scoped()
            .remote_users()
            .list_users()
            .into_iter()
            .map(map_paired_remote_user)
            .collect())
    }

    async fn add_remote_user(
        &self,
        input: AddPairedRemoteUserInput,
    ) -> Result<PairedRemoteUserDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        self.record_activity();
        let store = self.broker.scoped().remote_users();
        let set_default = input.set_default.unwrap_or(false);
        let allow_loopback = input.allow_loopback.unwrap_or(false);
        let summary = if let Some(raw_uri) = input
            .pairing_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let parsed =
                PairingUri::parse(raw_uri).map_err(|e| ServiceError::Validation(e.to_string()))?;
            store
                .add_user_from_pairing_uri(
                    &parsed,
                    input
                        .alias
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    input
                        .display_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    set_default,
                    allow_loopback,
                )
                .map_err(map_remote_user_err)?
        } else {
            let alias = input
                .alias
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServiceError::Validation("Alias is required when pairing manually.".into())
                })?;
            let endpoint_url = input
                .endpoint_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServiceError::Validation(
                        "Endpoint URL is required when pairing manually.".into(),
                    )
                })?;
            let cert_sha256 = input
                .cert_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServiceError::Validation(
                        "Certificate SHA-256 pin is required when pairing manually.".into(),
                    )
                })?;
            let token = input
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServiceError::Validation(
                        "Pairing token is required when pairing manually.".into(),
                    )
                })?;
            store
                .add_user(
                    alias,
                    input
                        .display_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                    endpoint_url,
                    cert_sha256,
                    token,
                    set_default,
                    allow_loopback,
                )
                .map_err(map_remote_user_err)?
        };
        Ok(map_paired_remote_user(summary))
    }

    async fn remove_remote_user(&self, alias: &str) -> Result<(), ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        self.record_activity();
        let removed = self
            .broker
            .scoped()
            .remote_users()
            .remove_user(alias)
            .map_err(map_remote_user_err)?;
        if !removed {
            return Err(ServiceError::NotFound(format!("Remote user '{alias}'")));
        }
        Ok(())
    }

    async fn set_default_remote_user(&self, alias: Option<&str>) -> Result<(), ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        self.record_activity();
        self.broker
            .scoped()
            .remote_users()
            .set_default_user(alias)
            .map_err(map_remote_user_err)
    }

    async fn test_remote_user(&self, alias: &str) -> Result<RemoteUserTestResultDto, ServiceError> {
        if self.desktop_locked.load(Ordering::SeqCst) {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        self.record_activity();
        let cfg = self
            .broker
            .scoped()
            .remote_users()
            .resolve_client_config(alias)
            .map_err(map_remote_user_err)?;
        let transport = detect_endpoint_transport(&cfg.endpoint_url).await;
        match keeper_transports::remote_client::ping_remote_user(&cfg).await {
            Ok((pong, latency_ms)) => Ok(RemoteUserTestResultDto {
                alias: alias.to_owned(),
                reachable: true,
                latency_ms: Some(latency_ms),
                owner_label: Some(pong.owner_label),
                pairing_label: Some(pong.pairing_label),
                remote_version: Some(pong.keeper_version),
                transport,
                error: None,
            }),
            Err(err) => Ok(RemoteUserTestResultDto {
                alias: alias.to_owned(),
                reachable: false,
                latency_ms: None,
                owner_label: None,
                pairing_label: None,
                remote_version: None,
                transport,
                error: Some(err.to_string()),
            }),
        }
    }
}

/// Handle managing a running [`BrokerServer`] background task.
pub struct RunningBrokerServer {
    endpoint: String,
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RunningBrokerServer {
    /// Returns the IPC endpoint this broker server is listening on.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Signals shutdown and awaits the background accept loop.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for RunningBrokerServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Binds the platform-native [`LocalTransportServer`] for `endpoint`.
///
/// - Windows: `WindowsNamedPipeServer` with owner-only SDDL DACL and pre-read SID check.
/// - Non-Windows: `UnixLocalTransportServer` with `SO_PEERCRED` verification.
pub fn bind_default_transport_server(
    endpoint: &str,
) -> Result<Arc<dyn LocalTransportServer>, ServiceError> {
    #[cfg(windows)]
    {
        validate_pipe_path(endpoint)
            .map_err(|e| ServiceError::Validation(format!("Invalid Windows pipe path: {e}")))?;
        let owner_sid = keeper_platform::current_user_sid()
            .map_err(|e| ServiceError::Conflict(format!("Failed to resolve user SID: {e}")))?;
        let runner_sid = keeper_platform::paths::KEEPER_RUNNER_SERVICE_SID;
        let sddl = build_broker_pipe_sddl_for_runner(&owner_sid, runner_sid)
            .map_err(|e| ServiceError::Conflict(format!("Failed to build pipe SDDL: {e}")))?;
        let cfg = PipeServerConfig::new(
            endpoint.to_owned(),
            sddl,
            vec![owner_sid, runner_sid.to_owned()],
        )
        .map_err(|e| ServiceError::Conflict(format!("Invalid pipe server config: {e}")))?;
        let server = WindowsNamedPipeServer::bind(cfg)
            .map_err(|e| ServiceError::Conflict(format!("Failed to bind Named Pipe: {e}")))?;
        Ok(Arc::new(server))
    }
    #[cfg(target_os = "linux")]
    {
        let sock_path = Path::new(endpoint);
        let uid = linux_effective_uid();
        let server = LinuxUnixSocketServer::bind(sock_path, uid).map_err(|e| {
            ServiceError::Conflict(format!("Failed to bind Linux Unix broker socket: {e}"))
        })?;
        Ok(Arc::new(server))
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let sock_path = Path::new(endpoint);
        if let Some(parent) = sock_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ServiceError::Conflict(format!("Failed to create socket parent directory: {e}"))
            })?;
        }
        let uid = current_effective_uid()
            .map_err(|e| ServiceError::Conflict(format!("Failed to determine process uid: {e}")))?;
        let dummy_sid = format!("S-1-5-21-1000-1000-1000-{uid}");
        let server = UnixLocalTransportServer::bind(sock_path, uid, dummy_sid).map_err(|e| {
            ServiceError::Conflict(format!("Failed to bind Unix broker socket: {e}"))
        })?;
        Ok(Arc::new(server))
    }
}

/// Spawns [`BrokerServer`] over the default platform [`LocalTransportServer`] configured in
/// `service.config().broker_endpoint`.
pub fn start_broker_server(
    service: &LiveWorkspaceService,
) -> Result<RunningBrokerServer, ServiceError> {
    let endpoint = service.config().broker_endpoint.clone();
    let listener = bind_default_transport_server(&endpoint)?;
    Ok(start_broker_server_with_listener(
        service, listener, None, endpoint,
    ))
}

/// Spawns [`BrokerServer`] over an explicit [`LocalTransportServer`] listener (ideal for tests and
/// custom IPC bindings).
pub fn start_broker_server_with_listener(
    service: &LiveWorkspaceService,
    listener: Arc<dyn LocalTransportServer>,
    config: Option<BrokerServerConfig>,
    endpoint: impl Into<String>,
) -> RunningBrokerServer {
    let endpoint = endpoint.into();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = match config {
        Some(cfg) => BrokerServer::with_config(service.broker_service().clone(), cfg),
        None => BrokerServer::new(service.broker_service().clone()),
    };
    let ep_log = endpoint.clone();
    let join_handle = tokio::spawn(async move {
        if let Err(err) = server.serve(listener, shutdown_rx).await {
            tracing::warn!("Keeper broker server exited on {}: {}", ep_log, err);
        }
    });
    RunningBrokerServer {
        endpoint,
        shutdown_tx,
        join_handle: Some(join_handle),
    }
}

/// Binds the platform-native owner-only Tier 3 Consumer [`LocalTransportServer`] for `endpoint`.
///
/// - Windows: [`ConsumerPipeServer`] with owner-only SDDL DACL (`O:<SID>D:P(A;;GA;;;<SID>)`),
///   explicitly excluding `KeeperRunner` and AppContainers.
/// - Linux: [`ConsumerUnixSocketServer`] with `0600` socket permissions, `SO_PEERCRED` UID check,
///   and canonical `/proc/<pid>/exe` verification.
pub fn bind_consumer_transport_server(
    endpoint: &str,
) -> Result<Arc<dyn LocalTransportServer>, ServiceError> {
    #[cfg(windows)]
    {
        validate_pipe_path(endpoint).map_err(|e| {
            ServiceError::Validation(format!("Invalid Windows consumer pipe path: {e}"))
        })?;
        let owner_sid = keeper_platform::current_user_sid()
            .map_err(|e| ServiceError::Conflict(format!("Failed to resolve user SID: {e}")))?;
        let server = ConsumerPipeServer::bind(endpoint.to_owned(), &owner_sid).map_err(|e| {
            ServiceError::Conflict(format!("Failed to bind Consumer Named Pipe: {e}"))
        })?;
        Ok(Arc::new(server))
    }
    #[cfg(target_os = "linux")]
    {
        let sock_path = Path::new(endpoint);
        let uid = linux_effective_uid();
        let server = ConsumerUnixSocketServer::bind(sock_path, uid).map_err(|e| {
            ServiceError::Conflict(format!("Failed to bind Linux Consumer Unix socket: {e}"))
        })?;
        Ok(Arc::new(server))
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let sock_path = Path::new(endpoint);
        if let Some(parent) = sock_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ServiceError::Conflict(format!(
                    "Failed to create consumer socket parent directory: {e}"
                ))
            })?;
        }
        let uid = current_effective_uid()
            .map_err(|e| ServiceError::Conflict(format!("Failed to determine process uid: {e}")))?;
        let dummy_sid = format!("S-1-5-21-1000-1000-1000-{uid}");
        let server = UnixLocalTransportServer::bind(sock_path, uid, dummy_sid).map_err(|e| {
            ServiceError::Conflict(format!("Failed to bind Unix consumer socket: {e}"))
        })?;
        Ok(Arc::new(server))
    }
}

/// Spawns [`BrokerServer::serve_consumer`] on the platform default owner-only Consumer IPC
/// endpoint (`keeper_platform::ipc::default_consumer_endpoint(&data_dir)`).
pub fn start_consumer_server(
    service: &LiveWorkspaceService,
) -> Result<RunningBrokerServer, ServiceError> {
    let endpoint = keeper_platform::ipc::default_consumer_endpoint(&service.config().data_dir)
        .map_err(|e| {
            ServiceError::Conflict(format!("Failed to resolve default consumer endpoint: {e}"))
        })?;
    let listener = bind_consumer_transport_server(&endpoint)?;
    Ok(start_consumer_server_with_listener(
        service, listener, None, endpoint,
    ))
}

/// Spawns [`BrokerServer::serve_consumer`] over an explicit [`LocalTransportServer`] listener
/// (ideal for integration tests with isolated pipe/socket paths).
pub fn start_consumer_server_with_listener(
    service: &LiveWorkspaceService,
    listener: Arc<dyn LocalTransportServer>,
    config: Option<BrokerServerConfig>,
    endpoint: impl Into<String>,
) -> RunningBrokerServer {
    let endpoint = endpoint.into();
    service.scoped_broker().set_consumer_endpoint(&endpoint);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = match config {
        Some(cfg) => BrokerServer::with_config(service.broker_service().clone(), cfg),
        None => BrokerServer::new(service.broker_service().clone()),
    };
    let ep_log = endpoint.clone();
    let join_handle = tokio::spawn(async move {
        if let Err(err) = server.serve_consumer(listener, shutdown_rx).await {
            tracing::warn!("Keeper consumer server exited on {}: {}", ep_log, err);
        }
    });
    RunningBrokerServer {
        endpoint,
        shutdown_tx,
        join_handle: Some(join_handle),
    }
}

fn spawn_mcp_runner_child(
    runner_exe: &Path,
    broker_endpoint: &str,
    project_profiles_dir: &Path,
    connect_endpoint: &str,
) -> std::io::Result<Child> {
    let mut cmd = Command::new(runner_exe);
    cmd.env_remove("NOTIFY_SOCKET")
        .arg("--socket")
        .arg(broker_endpoint)
        .arg("--project-profiles")
        .arg(project_profiles_dir)
        .arg("--connection-profiles")
        .arg("--listen")
        .arg(connect_endpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
}

/// Handle managing the supervised `keeper-runner` MCP local-IPC bridge process.
pub struct RunningMcpRunner {
    connect_endpoint: String,
    shutdown_signal: Arc<(StdMutex<bool>, Condvar)>,
    child: Arc<StdMutex<Option<Child>>>,
    supervisor: Option<std::thread::JoinHandle<()>>,
}

impl RunningMcpRunner {
    /// Returns the `keeper-connect` IPC endpoint exposed by the bridge.
    pub fn connect_endpoint(&self) -> &str {
        &self.connect_endpoint
    }

    /// Returns `true` when the supervised `keeper-runner` child process has already exited.
    pub fn has_child_exited(&self) -> bool {
        if self.supervisor.is_none() {
            return false;
        }
        if let Ok(mut guard) = self.child.lock() {
            match guard.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(_)) => {
                        *guard = None;
                        true
                    }
                    _ => false,
                },
                None => true,
            }
        } else {
            false
        }
    }

    /// Gracefully stops the `keeper-runner` bridge child process and supervisor thread,
    /// removing the Unix domain socket file on Unix if it is still a socket.
    pub fn shutdown(&mut self) {
        let (lock, cvar) = &*self.shutdown_signal;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(handle) = self.supervisor.take() {
            let _ = handle.join();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let path = Path::new(&self.connect_endpoint);
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.file_type().is_socket() {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

impl Drop for RunningMcpRunner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Resolves and launches `keeper-runner` in `--listen` mode alongside the desktop broker so
/// installed `keeper-connect.exe` MCP clients work out of the box.
pub fn start_mcp_connect_bridge(
    service: &LiveWorkspaceService,
) -> Result<RunningMcpRunner, ServiceError> {
    let bin_name = format!("keeper-runner{}", std::env::consts::EXE_SUFFIX);
    let runner_exe = service
        .config()
        .install_dir
        .as_ref()
        .map(|d| d.join(&bin_name))
        .filter(|p| p.is_file())
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(|d| d.join(&bin_name)))
                .filter(|p| p.is_file())
        })
        .or_else(|| keeper_platform::paths::discover_helper_binary("keeper-runner"))
        .ok_or_else(|| {
            ServiceError::NotFound(format!("MCP bridge executable not found: {bin_name}"))
        })?;

    let broker_endpoint = service.config().broker_endpoint.clone();
    let project_profiles_dir = service.config().data_dir.join("project-profiles");
    let connect_endpoint_override = service
        .config()
        .connect_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    #[cfg(windows)]
    let is_explicit_override = connect_endpoint_override.is_some();
    let connect_endpoint = match connect_endpoint_override {
        Some(explicit) => explicit,
        None => LiveWorkspaceConfig::default_connect_endpoint(&service.config().data_dir)?,
    };

    // When installed via MSI, the OS-isolated `NT SERVICE\KeeperRunner` Windows service owns
    // `\\.\pipe\keeper-connect-<OwnerSID>` and stores per-profile bearer tokens inside a directory
    // inaccessible to standard user-session agents. If the service is installed, wait briefly for
    // its pipe to finish binding and NEVER silently downgrade to a user-session runner that would
    // hijack the pipe name. When an explicit `connect_endpoint` override is configured (isolated
    // E2E mode), bypass this check so tests never attach to the live Windows service.
    #[cfg(windows)]
    if !is_explicit_override {
        let service_installed = keeper_platform::service::is_windows_service_installed(
            keeper_platform::paths::KEEPER_RUNNER_SERVICE_NAME,
        )
        .map_err(|e| {
            ServiceError::Conflict(format!(
                "Failed to verify KeeperRunner Windows service state; refusing to downgrade to user-session runner: {e}"
            ))
        })?;
        if service_installed {
            let mut pipe_ready =
                keeper_platform::ipc::windows_pipe::named_pipe_exists(&connect_endpoint);
            if !pipe_ready {
                for _ in 0..50 {
                    std::thread::sleep(Duration::from_millis(100));
                    if keeper_platform::ipc::windows_pipe::named_pipe_exists(&connect_endpoint) {
                        pipe_ready = true;
                        break;
                    }
                }
            }
            if !pipe_ready {
                return Err(ServiceError::Conflict(format!(
                    "KeeperRunner Windows service is installed but connect pipe '{connect_endpoint}' did not become ready within 5s; refusing to downgrade to user-session runner."
                )));
            }
            tracing::info!(
                endpoint = %connect_endpoint,
                "Using OS-isolated KeeperRunner Windows service for MCP connect pipe"
            );
            return Ok(RunningMcpRunner {
                connect_endpoint,
                shutdown_signal: Arc::new((StdMutex::new(false), Condvar::new())),
                child: Arc::new(StdMutex::new(None)),
                supervisor: None,
            });
        }
    }

    start_mcp_connect_bridge_with_paths(
        runner_exe,
        broker_endpoint,
        project_profiles_dir,
        connect_endpoint,
    )
}

/// Launches `keeper-runner` in `--listen` mode with explicit executable, profile, and IPC paths.
pub fn start_mcp_connect_bridge_with_paths(
    runner_exe: PathBuf,
    broker_endpoint: String,
    project_profiles_dir: PathBuf,
    connect_endpoint: String,
) -> Result<RunningMcpRunner, ServiceError> {
    let initial_child = spawn_mcp_runner_child(
        &runner_exe,
        &broker_endpoint,
        &project_profiles_dir,
        &connect_endpoint,
    )
    .map_err(|e| {
        ServiceError::Conflict(format!(
            "Failed to launch MCP bridge {}: {e}",
            runner_exe.display()
        ))
    })?;

    let shutdown_signal = Arc::new((StdMutex::new(false), Condvar::new()));
    let child_slot = Arc::new(StdMutex::new(Some(initial_child)));
    let sig_bg = Arc::clone(&shutdown_signal);
    let child_bg = Arc::clone(&child_slot);
    let ep_bg = connect_endpoint.clone();

    let supervisor = std::thread::Builder::new()
        .name("keeper-mcp-bridge".into())
        .spawn(move || {
            let (lock, cvar) = &*sig_bg;
            loop {
                {
                    let Ok(guard) = lock.lock() else { break };
                    if *guard {
                        break;
                    }
                    let (guard, _) = match cvar.wait_timeout(guard, Duration::from_millis(500)) {
                        Ok(res) => res,
                        Err(e) => e.into_inner(),
                    };
                    if *guard {
                        break;
                    }
                }

                let needs_respawn = if let Ok(mut child_guard) = child_bg.lock() {
                    match child_guard.as_mut() {
                        Some(child) => match child.try_wait() {
                            Ok(Some(status)) => {
                                tracing::warn!(
                                    "keeper-runner exited unexpectedly on {} with status {}; respawning",
                                    ep_bg,
                                    status
                                );
                                *child_guard = None;
                                true
                            }
                            Ok(None) => false,
                            Err(err) => {
                                tracing::warn!("keeper-runner poll error: {err}");
                                false
                            }
                        },
                        None => true,
                    }
                } else {
                    break;
                };

                if needs_respawn {
                    match spawn_mcp_runner_child(
                        &runner_exe,
                        &broker_endpoint,
                        &project_profiles_dir,
                        &ep_bg,
                    ) {
                        Ok(new_child) => {
                            if let Ok(mut child_guard) = child_bg.lock() {
                                *child_guard = Some(new_child);
                            }
                        }
                        Err(err) => {
                            tracing::warn!("keeper-runner respawn failed on {}: {err}", ep_bg);
                        }
                    }
                }
            }
        })
        .map_err(|e| ServiceError::Conflict(format!("Failed to start MCP bridge supervisor: {e}")))?;

    Ok(RunningMcpRunner {
        connect_endpoint,
        shutdown_signal,
        child: child_slot,
        supervisor: Some(supervisor),
    })
}

/// Guard keeping OS session-lock monitoring alive until dropped.
pub struct SessionWatcherHandle {
    shutdown_tx: watch::Sender<bool>,
    #[cfg(windows)]
    _wts_watcher: Option<WtsSessionWatcher>,
    #[cfg(not(windows))]
    _poll_task: tokio::task::JoinHandle<()>,
}

impl SessionWatcherHandle {
    /// Signals background session monitoring tasks to exit.
    pub fn stop(self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for SessionWatcherHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Starts OS session-lock monitoring wired to [`LiveWorkspaceService::set_desktop_locked`].
///
/// On Windows, registers `WtsSessionWatcher` (`WM_WTSSESSION_CHANGE` `WTS_SESSION_LOCK` /
/// `WTS_SESSION_UNLOCK`) and performs immediate clipboard clearing on lock transitions. On
/// non-Windows platforms, polls `service.session_monitor` periodically until dropped.
pub fn spawn_session_lock_watcher(service: Arc<LiveWorkspaceService>) -> SessionWatcherHandle {
    #[cfg(windows)]
    {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let rt_handle = tokio::runtime::Handle::try_current().ok();
        let svc_lock = Arc::clone(&service);
        let rt_lock = rt_handle.clone();
        let svc_unlock = Arc::clone(&service);
        let rt_unlock = rt_handle;

        let wts = WtsSessionWatcher::start(
            move || {
                svc_lock.clear_clipboard_now();
                let s = Arc::clone(&svc_lock);
                if let Some(ref handle) = rt_lock {
                    handle.spawn(async move {
                        let _ = s.set_desktop_locked(true).await;
                    });
                }
            },
            move || {
                let s = Arc::clone(&svc_unlock);
                if let Some(ref handle) = rt_unlock {
                    handle.spawn(async move {
                        let _ = s.set_desktop_locked(false).await;
                    });
                }
            },
        )
        .map_err(|err| {
            tracing::warn!("Failed to start WTS session lock watcher: {err}");
            err
        })
        .ok();

        SessionWatcherHandle {
            shutdown_tx,
            _wts_watcher: wts,
        }
    }

    #[cfg(not(windows))]
    {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            #[cfg(target_os = "linux")]
            if let Some(ref linux_mon) = service.linux_session_monitor {
                let initial = linux_mon.start_watchers().await;
                tracing::info!(?initial, "Linux session lock monitor initialized");
                let _ = service.sync_session_lock_from_monitor().await;
            }
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let _ = service.sync_session_lock_from_monitor().await;
                    }
                }
            }
        });
        SessionWatcherHandle {
            shutdown_tx,
            _poll_task: task,
        }
    }
}

fn resolve_startup_executable(config: &LiveWorkspaceConfig) -> Result<PathBuf, ServiceError> {
    let bin_name = format!("keeper{}", std::env::consts::EXE_SUFFIX);
    if let Some(candidate) = config
        .install_dir
        .as_ref()
        .map(|dir| dir.join(&bin_name))
        .filter(|path| path.is_file())
    {
        return Ok(candidate);
    }
    std::env::current_exe().map_err(|e| {
        ServiceError::Conflict(format!("Failed to resolve Keeper executable path: {e}"))
    })
}

fn parse_uuid(raw: &str, kind: &str) -> Result<Uuid, ServiceError> {
    Uuid::parse_str(raw.trim()).map_err(|_| ServiceError::NotFound(format!("{kind} {raw}")))
}

fn find_group_node_by_id(nodes: &[GroupNode], id: &str) -> Option<GroupNode> {
    for node in nodes {
        if node.id == id {
            return Some(node.clone());
        }
        if let Some(child) = find_group_node_by_id(&node.children, id) {
            return Some(child);
        }
    }
    None
}

fn clamp_u32_to_u16(val: u32) -> u16 {
    u16::try_from(val).unwrap_or(u16::MAX)
}

fn scrub_msg(text: &str, secrets: &[&str]) -> String {
    let scrubbed = scrub_error_text(text, secrets.iter().copied(), DEFAULT_SCRUB_MAX_LEN);
    if scrubbed.is_empty() {
        "Operation failed.".to_owned()
    } else {
        scrubbed
    }
}

fn map_policy_err(err: PolicyError) -> ServiceError {
    match err {
        PolicyError::Validation(msg) | PolicyError::Settings(msg) => {
            ServiceError::Validation(scrub_msg(&msg, &[]))
        }
        PolicyError::Vault(msg) => {
            if msg.to_ascii_lowercase().contains("unlock") {
                ServiceError::Locked(scrub_msg(&msg, &[]))
            } else {
                ServiceError::Conflict(scrub_msg(&msg, &[]))
            }
        }
        PolicyError::VaultChanged => {
            ServiceError::Conflict("The vault changed while staging the operation.".into())
        }
        PolicyError::Protocol(p) => {
            let msg = scrub_msg(&p.to_string(), &[]);
            match p.error {
                keeper_core::protocol::ErrorCode::Paused => ServiceError::Paused(msg),
                keeper_core::protocol::ErrorCode::InvalidRequest => ServiceError::Validation(msg),
                _ => ServiceError::Conflict(msg),
            }
        }
        PolicyError::Activity(msg) | PolicyError::Keyring(msg) => {
            ServiceError::Conflict(scrub_msg(&msg, &[]))
        }
    }
}

fn map_vault_err(err: &VaultError, secrets: &[&str]) -> ServiceError {
    let cleaned = scrub_msg(&err.to_string(), secrets);
    match err {
        VaultError::NotFound(_) | VaultError::MissingFile(_) => ServiceError::NotFound(cleaned),
        VaultError::InvalidCredentials | VaultError::InvalidInput(_) => {
            ServiceError::Validation(cleaned)
        }
        _ => ServiceError::Conflict(cleaned),
    }
}

fn is_retryable_vault_error(err: &VaultError) -> bool {
    matches!(
        err,
        VaultError::MissingFile(_) | VaultError::Io(_) | VaultError::NotFound(_) | VaultError::Busy
    )
}

fn classify_vault_unlock_err(err: &VaultError, secrets: &[&str]) -> UnlockAttemptError {
    let service_err = map_vault_err(err, secrets);
    if is_retryable_vault_error(err) {
        UnlockAttemptError::Retryable(service_err)
    } else {
        UnlockAttemptError::Permanent(service_err)
    }
}

fn map_consumer_store_err(err: ConsumerStoreError) -> ServiceError {
    let cleaned = scrub_msg(&err.to_string(), &[]);
    match err {
        ConsumerStoreError::InvalidConsumerId(_)
        | ConsumerStoreError::InvalidConsumerSecret(_)
        | ConsumerStoreError::InvalidExePath(_)
        | ConsumerStoreError::BlockedExecutable(_) => ServiceError::Validation(cleaned),
        ConsumerStoreError::Storage(_) => ServiceError::Conflict(cleaned),
    }
}

fn record_owner_audit_event(
    activity: &ActivityStore,
    action: &str,
    vault_id: Option<Uuid>,
    vault_name: Option<&str>,
    destination: Option<&str>,
    detail: &str,
) {
    let vault_id_str = vault_id.map(|u| u.to_string());
    #[cfg(windows)]
    let (uid, os_sid) = (0i64, keeper_platform::current_user_sid().ok());
    #[cfg(target_os = "linux")]
    let (uid, os_sid): (i64, Option<String>) = (linux_effective_uid() as i64, None);
    #[cfg(all(not(windows), not(target_os = "linux")))]
    let (uid, os_sid): (i64, Option<String>) = (0i64, None);

    let attribution = Attribution::default();
    if let Ok(event_id) = activity.begin(BeginActivity {
        uid,
        os_sid: os_sid.as_deref(),
        context: &attribution,
        action,
        destination,
        vault: vault_name,
        vault_id: vault_id_str.as_deref(),
        agent: Some("owner-ui"),
        ..Default::default()
    }) {
        let _ = activity.authorize(event_id, "Owner UI");
        let _ = activity.finish(
            event_id,
            FinishActivity {
                outcome: "Succeeded",
                detail: Some(detail),
                ..Default::default()
            },
        );
    }
}

fn startup_unlock_status_str(workspace: &Workspace, vault_id: Uuid, unlocked: bool) -> String {
    let status = workspace
        .startup_unlock_status
        .get(&vault_id)
        .copied()
        .unwrap_or(if unlocked {
            StartupUnlockStatus::Unlocked
        } else {
            StartupUnlockStatus::Idle
        });
    match status {
        StartupUnlockStatus::Idle => "idle",
        StartupUnlockStatus::Retrying => "retrying",
        StartupUnlockStatus::Unlocked => "unlocked",
        StartupUnlockStatus::Failed => "failed",
    }
    .to_owned()
}

fn map_broker_err(err: keeper_broker::error::BrokerError) -> ServiceError {
    let cleaned = scrub_msg(&err.to_string(), &[]);
    ServiceError::Conflict(cleaned)
}

fn compute_totp_code(
    totp_secret: &str,
    settings: Option<&TotpSettings>,
) -> Result<Zeroizing<String>, ServiceError> {
    if let Some(cfg) = settings {
        if !totp_secret
            .trim()
            .to_ascii_lowercase()
            .starts_with("otpauth://")
        {
            let algo = cfg
                .algorithm
                .parse::<TotpAlgorithm>()
                .unwrap_or(TotpAlgorithm::Sha1);
            let now = current_epoch_secs().max(0) as u64;
            let parsed = TotpConfig {
                secret: Zeroizing::new(totp_secret.to_owned()),
                digits: cfg.digits,
                period: cfg.period,
                algorithm: algo,
            };
            if let Ok(code) = generate_totp(&parsed, now) {
                return Ok(code);
            }
            if let Some(raw) = cfg.raw_settings.as_deref() {
                return entry_totp(None, None, Some(totp_secret), Some(raw), None)
                    .map(|(code, _)| code)
                    .map_err(|_| ServiceError::Validation("Invalid TOTP configuration.".into()));
            }
        }
    }
    compute_totp(totp_secret, None)
        .map_err(|_| ServiceError::Validation("Invalid TOTP configuration.".into()))
}

fn build_vault_summary(
    workspace: &Workspace,
    reg: &Registration,
    has_saved_password: bool,
) -> VaultSummary {
    let session = workspace.owner_session(reg.id);
    let locked = session.is_none();
    let (entry_count, group_count, recycle_bin_enabled) = match session {
        Some(snap) => (
            snap.entries.len(),
            snap.groups.len(),
            snap.recycle_bin
                .as_ref()
                .map(|r| r.enabled)
                .unwrap_or(false),
        ),
        None => (0, 0, false),
    };
    VaultSummary {
        id: reg.id.to_string(),
        name: reg.name.clone(),
        database_path: reg.target.database.to_string_lossy().into_owned(),
        key_file_path: reg
            .target
            .key_file
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        locked,
        has_saved_password,
        entry_count,
        group_count,
        recycle_bin_enabled,
        auto_unlock_on_startup: workspace.effective_auto_unlock(reg.id),
        autonomous_sandbox: reg.autonomous_sandbox,
        startup_unlock_status: startup_unlock_status_str(workspace, reg.id, !locked),
    }
}

fn convert_group_tree_node(
    vault_id: &str,
    node: &GroupTreeNode,
    path: &mut Vec<String>,
) -> GroupNode {
    path.push(node.name.clone());
    let current_path = path.clone();
    let children = node
        .groups
        .iter()
        .map(|child| convert_group_tree_node(vault_id, child, path))
        .collect();
    path.pop();
    GroupNode {
        id: node.id.to_string(),
        vault_id: vault_id.to_owned(),
        parent_id: node.parent.map(|p| p.to_string()),
        name: node.name.clone(),
        path: current_path,
        entry_count: node.entry_ids.len(),
        children,
    }
}

fn collect_entry_actions(
    workspace: &Workspace,
    vault_id: Uuid,
    entry_id: Uuid,
) -> Vec<CredentialActionSummary> {
    let Some(reg) = workspace.registry.get(vault_id) else {
        return Vec::new();
    };
    reg.bindings
        .iter()
        .filter(|b| b.action.entry == entry_id)
        .map(|b| CredentialActionSummary {
            id: b.action.id.clone(),
            name: b.action.name.clone(),
            kind_label: b.action.kind.label().to_owned(),
            destination: b.action.destination_summary(),
            enabled: b.action.enabled,
        })
        .collect()
}

fn map_policy_grant_status(status: PolicyGrantStatus) -> GrantStatus {
    match status {
        PolicyGrantStatus::Pending => GrantStatus::Pending,
        PolicyGrantStatus::Active => GrantStatus::Active,
        PolicyGrantStatus::Disabled => GrantStatus::Disabled,
        PolicyGrantStatus::Expired => GrantStatus::Expired,
        PolicyGrantStatus::Removed => GrantStatus::Removed,
        PolicyGrantStatus::Denied => GrantStatus::Denied,
    }
}

fn map_dto_grant_status(status: GrantStatus) -> Result<PolicyGrantStatus, ServiceError> {
    match status {
        GrantStatus::Active => Ok(PolicyGrantStatus::Active),
        GrantStatus::Disabled => Ok(PolicyGrantStatus::Disabled),
        GrantStatus::Removed => Ok(PolicyGrantStatus::Removed),
        GrantStatus::Pending | GrantStatus::Expired | GrantStatus::Denied => Err(
            ServiceError::Validation(format!("Cannot transition grant directly to {status:?}.")),
        ),
    }
}

fn scope_credential_changed(workspace: &Workspace, grant: &Grant, scope: &Scope) -> bool {
    if scope.uses.is_empty() {
        return false;
    }
    let Some(entry_id) = scope.entry else {
        return false;
    };
    if grant.released_entries.contains(&(scope.vault, entry_id)) {
        return false;
    }
    let Some(current_rev) = workspace.credential_revision(scope.vault, entry_id) else {
        return false;
    };
    scope.use_revision.as_deref() != Some(current_rev.as_str())
}

fn vault_display_name(workspace: &Workspace, vault_id: Uuid) -> String {
    workspace
        .registry
        .get(vault_id)
        .map(|r| r.name.clone())
        .unwrap_or_else(|| vault_id.to_string())
}

fn resolve_scope_path(workspace: &Workspace, scope: &Scope) -> Vec<String> {
    if let Some(session) = workspace.owner_session(scope.vault) {
        if let Some(entry_id) = scope.entry {
            if let Some(entry) = session.entries.iter().find(|e| e.id == entry_id) {
                let mut path = entry.group_path.clone();
                path.push(entry.title.clone());
                return path;
            }
        }
        if let Some(group_id) = scope.group {
            let path = group_location(&session.groups, group_id);
            if !path.is_empty() {
                return path;
            }
        }
    }
    let fallback = scope
        .entry
        .or(scope.group)
        .map(|u| u.to_string())
        .unwrap_or_else(|| scope.vault.to_string());
    vec![fallback]
}

fn format_scope_permissions(scope: &Scope) -> Vec<String> {
    let mut perms = Vec::new();
    if scope.metadata {
        let mut fields = vec!["title".to_owned()];
        if scope.username {
            fields.push("username".to_owned());
        }
        if scope.url {
            fields.push("url".to_owned());
        }
        if scope.notes {
            fields.push("notes".to_owned());
        }
        perms.push(format!("Entry Metadata ({})", fields.join(", ")));
    }
    if let Some(ref action) = scope.action {
        perms.push(format!("Bound Action: {action}"));
    }
    for edit in &scope.edits {
        perms.push(edit.owner_label().to_owned());
    }
    for cred_use in &scope.uses {
        perms.push(cred_use.owner_label().to_owned());
    }
    perms
}

fn format_item_permissions(item: &Item) -> Vec<ReviewPermissionDetailDto> {
    let mut out = Vec::new();
    if item.metadata {
        let mut fields = vec!["title".to_owned()];
        if item.username {
            fields.push("username".to_owned());
        }
        if item.url {
            fields.push("url".to_owned());
        }
        if item.notes {
            fields.push("notes".to_owned());
        }
        out.push(ReviewPermissionDetailDto {
            title: "Entry Metadata".to_owned(),
            detail: Some(fields.join(", ")),
        });
    }
    if let Some(ref action) = item.action {
        out.push(ReviewPermissionDetailDto {
            title: format!("Bound Action ({action})"),
            detail: None,
        });
    }
    for edit in &item.edits {
        out.push(ReviewPermissionDetailDto {
            title: edit.owner_label().to_owned(),
            detail: Some(edit.as_str().to_owned()),
        });
    }
    for cred_use in &item.uses {
        let origin_detail = if cred_use.is_network_use() && !item.origins.is_empty() {
            Some(item.origins.join(", "))
        } else {
            None
        };
        out.push(ReviewPermissionDetailDto {
            title: cred_use.owner_label().to_owned(),
            detail: origin_detail,
        });
    }
    out
}

fn candidate_id_for_choice(resource_idx: usize, choice: &Choice) -> String {
    format!(
        "res:{}:vault:{}:target:{}",
        resource_idx,
        choice.scope.vault,
        choice
            .scope
            .entry
            .or(choice.scope.group)
            .unwrap_or(Uuid::nil())
    )
}

fn locked_vault_names(workspace: &Workspace) -> Vec<String> {
    workspace
        .registry
        .registrations()
        .iter()
        .filter(|r| workspace.owner_session(r.id).is_none())
        .map(|r| r.name.clone())
        .collect()
}

fn build_access_review_item(
    grant: &Grant,
    change: Option<&keeper_policy::PermissionChange>,
    workspace: &Workspace,
    grants: &GrantStore,
    paused: bool,
    can_resume: bool,
    locked_vaults: &[String],
) -> PendingReviewItem {
    let (request_id, kind, title, requested_items, ctx) = match change {
        Some(ch) => (
            format!("change:{}:{}", grant.id, ch.id),
            ReviewKind::PermissionChange,
            "Permission Change Request".to_owned(),
            &ch.items,
            &ch.context,
        ),
        None => (
            format!("grant:{}", grant.id),
            ReviewKind::AccessRequest,
            "Access Request".to_owned(),
            &grant.items,
            &grant.context,
        ),
    };

    let mut resources = Vec::with_capacity(requested_items.len());
    for (idx, item) in requested_items.iter().enumerate() {
        let choices = grants.choices(workspace, item);
        let candidates: Vec<ReviewCandidateDto> = choices
            .iter()
            .map(|ch| ReviewCandidateDto {
                id: candidate_id_for_choice(idx, ch),
                vault_id: ch.scope.vault.to_string(),
                vault_name: ch.vault_name.clone(),
                path: ch.path.clone(),
                username: ch.username.clone(),
                url: ch.url.clone(),
            })
            .collect();
        let selected_candidate_id = if candidates.len() == 1 {
            candidates.first().map(|c| c.id.clone())
        } else {
            None
        };
        let label = item
            .label
            .clone()
            .or_else(|| candidates.first().and_then(|c| c.path.last().cloned()))
            .or_else(|| item.entry.map(|u| u.to_string()))
            .or_else(|| item.group.map(|u| u.to_string()))
            .unwrap_or_else(|| format!("Resource {}", idx + 1));
        let requires_notice = item
            .uses
            .iter()
            .any(|u| matches!(u, CredentialUse::HttpsBody | CredentialUse::SshSudo));
        resources.push(ReviewResourceDto {
            id: format!("resource:{idx}"),
            label,
            target_kind: if item.group.is_some() {
                "group".to_owned()
            } else {
                "entry".to_owned()
            },
            selected_candidate_id,
            candidates,
            permissions: format_item_permissions(item),
            requires_owner_review_notice: requires_notice,
        });
    }

    let diff = change.map(|ch| {
        let old_set: BTreeSet<String> = grant.scope.iter().map(Scope::audit_summary).collect();
        let new_set: BTreeSet<String> = ch
            .items
            .iter()
            .map(|i| {
                format_item_permissions(i)
                    .into_iter()
                    .map(|p| p.title)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .collect();
        PermissionDiffDto {
            added: new_set.difference(&old_set).cloned().collect(),
            removed: old_set.difference(&new_set).cloned().collect(),
            changed: Vec::new(),
            unchanged: old_set.intersection(&new_set).cloned().collect(),
        }
    });

    PendingReviewItem {
        request_id,
        grant_id: Some(grant.id.to_string()),
        kind,
        title,
        subtitle: Some(format!("{} · {}", grant.identity, grant.project)),
        identity: grant.identity.clone(),
        project: grant.project.clone(),
        model: ctx.model.clone(),
        chat: ctx.chat.clone(),
        note: ctx.note.clone(),
        requested_at: grant.requested.round() as i64,
        expires_at_ms: None,
        approve_label: "Approve".to_owned(),
        agent_paused: paused,
        can_resume,
        locked_vaults: locked_vaults.to_vec(),
        resources,
        diff,
        extension_summary: None,
        edit_summary: None,
        usage_summary: None,
        technical_details: vec![
            ("Token ID".to_owned(), grant.id.to_string()),
            ("Project".to_owned(), grant.project.clone()),
        ],
    }
}

fn build_extension_review_item(
    grant: &Grant,
    ext: &keeper_policy::ExtensionRequest,
    paused: bool,
    can_resume: bool,
    now_secs: i64,
    now_f64: f64,
) -> PendingReviewItem {
    let curr_exp = grant.expires_at.map(|ts| ts.round() as i64);
    let (current_lifespan, _) = format_lifespan(curr_exp, now_secs);
    let target_exp = GrantStore::extension_target(grant, ext.days, now_f64).round() as i64;
    let (new_expiration, _) = format_lifespan(Some(target_exp), now_secs);

    PendingReviewItem {
        request_id: format!("extension:{}:{}", grant.id, ext.id),
        grant_id: Some(grant.id.to_string()),
        kind: ReviewKind::ExtensionRequest,
        title: "Token Extension Request".to_owned(),
        subtitle: Some(format!("{} · +{}d", grant.identity, ext.days)),
        identity: grant.identity.clone(),
        project: grant.project.clone(),
        model: ext.context.model.clone(),
        chat: ext.context.chat.clone(),
        note: ext.context.note.clone(),
        requested_at: ext.requested.round() as i64,
        expires_at_ms: None,
        approve_label: "Extend Token".to_owned(),
        agent_paused: paused,
        can_resume,
        locked_vaults: Vec::new(),
        resources: Vec::new(),
        diff: None,
        extension_summary: Some(ExtensionSummaryDto {
            current_lifespan,
            requested_days: clamp_u32_to_u16(ext.days),
            new_expiration,
        }),
        edit_summary: None,
        usage_summary: None,
        technical_details: vec![
            ("Token ID".to_owned(), grant.id.to_string()),
            ("Extension ID".to_owned(), ext.id.to_string()),
        ],
    }
}

fn build_edit_review_item(
    rec: &EditRecord,
    workspace: &Workspace,
    activity: &ActivityStore,
    paused: bool,
    can_resume: bool,
) -> PendingReviewItem {
    let op_label = rec.request.operation.owner_label().to_owned();
    let preview_res: Result<EditPreview, _> =
        EditPolicy::preview(workspace, activity, rec.token_id, rec.request.id);
    let vault_name = vault_display_name(workspace, rec.request.vault);
    let mut locked_vaults = Vec::new();
    let edit_summary = match preview_res {
        Ok(prev) => {
            let fields = pair_edit_preview_fields(&prev);
            EditSummaryDto {
                operation_label: op_label.clone(),
                vault_name: prev.vault_name,
                target_path: prev.target_path,
                destination_path: prev.destination_path,
                requires_owner_password: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Owner)
                ),
                password_generated: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Generate)
                ),
                fields,
            }
        }
        Err(_) => {
            if workspace.owner_session(rec.request.vault).is_none() {
                locked_vaults.push(vault_name.clone());
            }
            EditSummaryDto {
                operation_label: op_label.clone(),
                vault_name,
                target_path: Vec::new(),
                destination_path: None,
                requires_owner_password: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Owner)
                ),
                password_generated: matches!(
                    rec.request.password_source,
                    Some(PasswordSource::Generate)
                ),
                fields: rec
                    .request
                    .fields
                    .iter()
                    .map(|(k, v)| EditFieldDiffDto {
                        field_label: k.clone(),
                        current_value: None,
                        proposed_value: v.clone(),
                    })
                    .collect(),
            }
        }
    };

    let ctx = rec.context.as_ref();
    PendingReviewItem {
        request_id: format!("edit:{}:{}", rec.token_id, rec.request.id),
        grant_id: Some(rec.token_id.to_string()),
        kind: ReviewKind::EditRequest,
        title: format!("Edit Request · {op_label}"),
        subtitle: Some(format!("{} · {}", rec.identity, rec.project)),
        identity: rec.identity.clone(),
        project: rec.project.clone(),
        model: ctx.and_then(|c| c.model.clone()),
        chat: ctx.and_then(|c| c.chat.clone()),
        note: ctx.and_then(|c| c.note.clone()),
        requested_at: rec.requested.round() as i64,
        expires_at_ms: None,
        approve_label: "Apply Edit".to_owned(),
        agent_paused: paused,
        can_resume,
        locked_vaults,
        resources: Vec::new(),
        diff: None,
        extension_summary: None,
        edit_summary: Some(edit_summary),
        usage_summary: None,
        technical_details: vec![
            ("Token ID".to_owned(), rec.token_id.to_string()),
            ("Edit Request ID".to_owned(), rec.request.id.to_string()),
        ],
    }
}

fn pair_edit_preview_fields(prev: &EditPreview) -> Vec<EditFieldDiffDto> {
    let mut old_map: HashMap<&str, &str> = HashMap::new();
    for (k, v) in &prev.old {
        old_map.insert(k.as_str(), v.as_str());
    }
    prev.new
        .iter()
        .map(|(k, v)| EditFieldDiffDto {
            field_label: k.clone(),
            current_value: old_map.get(k.as_str()).map(|s| (*s).to_owned()),
            proposed_value: v.clone(),
        })
        .collect()
}

fn build_usage_review_item(
    ticket: &Approval,
    paused: bool,
    can_resume: bool,
    now_secs: i64,
    now_ms: i64,
) -> PendingReviewItem {
    let remaining_ms = ticket
        .expires_at
        .saturating_duration_since(Instant::now())
        .as_millis() as i64;
    let remaining_secs = (remaining_ms.max(0) as u64) / 1000;
    let expires_at_ms = Some(now_ms + remaining_ms);
    let approve_label = if ticket.write_once {
        "Approve Write Once"
    } else if ticket.trusts_certificate {
        "Trust & Approve"
    } else {
        "Approve"
    }
    .to_owned();

    let requested_at = if ticket.requested > 0.0 {
        ticket.requested.round() as i64
    } else {
        now_secs
    };

    PendingReviewItem {
        request_id: format!("usage:{}", ticket.id),
        grant_id: None,
        kind: ReviewKind::UsageApproval,
        title: ticket.action.clone(),
        subtitle: ticket.destination.clone(),
        identity: ticket.identity.clone(),
        project: ticket.project.clone(),
        model: ticket.context.model.clone(),
        chat: ticket.context.chat.clone(),
        note: ticket.context.note.clone(),
        requested_at,
        expires_at_ms,
        approve_label,
        agent_paused: paused,
        can_resume,
        locked_vaults: Vec::new(),
        resources: Vec::new(),
        diff: None,
        extension_summary: None,
        edit_summary: None,
        usage_summary: Some(UsageSummaryDto {
            action: ticket.action.clone(),
            destination: ticket.destination.clone().unwrap_or_default(),
            scope: ticket.scope.clone(),
            caption: if ticket.write_once {
                "Approval applies to this one-time write operation only.".to_owned()
            } else {
                "Approval applies to this operation only.".to_owned()
            },
            trusts_certificate: ticket.trusts_certificate,
            write_once: ticket.write_once,
            ssh_operation: ticket.ssh_operation,
            reuse_minutes: if ticket.reuse_minutes > 0 {
                Some(clamp_u32_to_u16(ticket.reuse_minutes))
            } else {
                None
            },
            expires_in_seconds: remaining_secs,
        }),
        technical_details: vec![("Ticket ID".to_owned(), ticket.id.to_string())],
    }
}

enum ParsedReviewId {
    Grant { token_id: Uuid },
    Change { token_id: Uuid, change_id: Uuid },
    Extension { token_id: Uuid, extension_id: Uuid },
    Edit { token_id: Uuid, request_id: Uuid },
    Usage { ticket_id: i64 },
}

fn parse_review_request_id(request_id: &str) -> Result<ParsedReviewId, ServiceError> {
    let parts: Vec<&str> = request_id.split(':').collect();
    match parts.as_slice() {
        ["grant", tid] => Ok(ParsedReviewId::Grant {
            token_id: parse_uuid(tid, "Grant")?,
        }),
        ["change", tid, cid] => Ok(ParsedReviewId::Change {
            token_id: parse_uuid(tid, "Grant")?,
            change_id: parse_uuid(cid, "Permission change")?,
        }),
        ["extension", tid, eid] => Ok(ParsedReviewId::Extension {
            token_id: parse_uuid(tid, "Grant")?,
            extension_id: parse_uuid(eid, "Extension")?,
        }),
        ["edit", tid, rid] => Ok(ParsedReviewId::Edit {
            token_id: parse_uuid(tid, "Grant")?,
            request_id: parse_uuid(rid, "Edit request")?,
        }),
        ["usage", id_str] => {
            let ticket_id = id_str
                .parse::<i64>()
                .map_err(|_| ServiceError::NotFound(format!("Approval ticket {request_id}")))?;
            Ok(ParsedReviewId::Usage { ticket_id })
        }
        _ => Err(ServiceError::NotFound(format!(
            "Pending review {request_id}"
        ))),
    }
}

fn resolve_grant_choices(
    workspace: &Workspace,
    grants: &GrantStore,
    token_id: Uuid,
    change_id: Option<Uuid>,
    selected_resource_ids: &[String],
) -> Result<Vec<Choice>, ServiceError> {
    let record = grants
        .get(token_id)
        .ok_or_else(|| ServiceError::NotFound(format!("Grant {token_id}")))?;
    let items = match change_id {
        Some(cid) => {
            &record
                .change
                .as_ref()
                .filter(|ch| ch.id == cid && ch.status == ChangeStatus::Pending)
                .ok_or_else(|| ServiceError::NotFound(format!("Permission change {cid}")))?
                .items
        }
        None => &record.items,
    };

    let all_candidates: Vec<Vec<(String, Choice)>> = items
        .iter()
        .enumerate()
        .map(|(idx, item)| {
            grants
                .choices(workspace, item)
                .into_iter()
                .map(|ch| (candidate_id_for_choice(idx, &ch), ch))
                .collect()
        })
        .collect();

    for selected_id in selected_resource_ids {
        let valid = all_candidates
            .iter()
            .any(|group| group.iter().any(|(id, _)| id == selected_id));
        if !valid {
            return Err(ServiceError::Validation(format!(
                "Selected resource candidate `{selected_id}` does not match any pending candidate."
            )));
        }
    }

    let mut chosen = Vec::with_capacity(items.len());
    for (idx, group) in all_candidates.into_iter().enumerate() {
        if group.is_empty() {
            return Err(ServiceError::Conflict(
                "Unlock the target vault so requested resources can be resolved before approving."
                    .into(),
            ));
        }
        let prefix = format!("res:{idx}:");
        let requested_for_idx = selected_resource_ids
            .iter()
            .find(|id| id.starts_with(&prefix));
        let picked = if let Some(sel) = requested_for_idx {
            group
                .into_iter()
                .find(|(id, _)| id == sel)
                .map(|(_, ch)| ch)
                .ok_or_else(|| {
                    ServiceError::Validation(format!(
                        "Selected resource candidate `{sel}` is invalid."
                    ))
                })?
        } else if group.len() == 1 {
            group.into_iter().next().expect("checked non-empty").1
        } else {
            return Err(ServiceError::Validation(
                "Choose a matching entry or group for each ambiguous resource before approving."
                    .into(),
            ));
        };
        chosen.push(picked);
    }
    Ok(chosen)
}

fn matches_opt(needle: &Option<String>, candidates: &[Option<&str>]) -> bool {
    let Some(q) = needle.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let q = q.to_ascii_lowercase();
    candidates
        .iter()
        .flatten()
        .any(|val| val.to_ascii_lowercase().contains(&q))
}

const EDIT_ACTIVITY_STAGES: [&str; 4] = ["Request edit", "Apply edit", "Deny edit", "Cancel edit"];

const TOKEN_LIFECYCLE_EVENTS: [&str; 12] = [
    "Request token",
    "Approve token",
    "Deny token",
    "Disable token",
    "Re-enable token",
    "Remove token",
    "Request token permissions",
    "Approve token permissions",
    "Deny token permissions",
    "Request token extension",
    "Extend token",
    "Deny token extension",
];

fn edit_reference_from_scope<'a>(scope: Option<&'a str>, prefix: &str) -> Option<&'a str> {
    for part in scope?.split(" · ") {
        if let Some(rest) = part.strip_prefix(prefix) {
            let trimmed = rest.trim();
            if Uuid::parse_str(trimmed).is_ok() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn classify_activity_group(row: &keeper_policy::ActivityRow) -> (String, String) {
    let (stage, operation) = match row.action.split_once(" · ") {
        Some((s, op)) => (s, op),
        None => (row.action.as_str(), ""),
    };

    if let Some(tok) = row.token.as_deref().filter(|s| !s.is_empty()) {
        if let Some(wf) = row.workflow_id.as_deref().filter(|s| !s.is_empty()) {
            return (format!("workflow:{tok}:{wf}"), "Workflow".to_owned());
        }
        if EDIT_ACTIVITY_STAGES.contains(&stage) || row.edit_request_id.is_some() {
            if let Some(edit_id) = row
                .edit_request_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| edit_reference_from_scope(row.scope.as_deref(), "Edit request "))
            {
                let title = if !operation.is_empty() {
                    operation.to_owned()
                } else {
                    "Edit request".to_owned()
                };
                return (format!("edit:{tok}:{edit_id}"), title);
            }
        }
        if TOKEN_LIFECYCLE_EVENTS.contains(&row.action.as_str()) {
            return (format!("token:{tok}"), "Access token".to_owned());
        }
    }

    let comparable = row.action == "Discover resources"
        || (row.token.as_deref().is_some_and(|s| !s.is_empty())
            && (row.action == "List vaults"
                || (row.action == "List entries" && row.vault_id.is_some())
                || (stage == "Use password"
                    && row.vault_id.is_some()
                    && row.entry.is_some()
                    && row.destination.is_some())));
    if comparable {
        let key = format!(
            "operation:{}:{}:{}:{}:{}",
            row.token.as_deref().unwrap_or(""),
            row.action,
            row.vault_id.as_deref().unwrap_or(""),
            row.entry.as_deref().unwrap_or(""),
            row.destination.as_deref().unwrap_or(""),
        );
        return (key, row.action.clone());
    }

    (format!("event:{}", row.id), row.action.clone())
}

fn map_policy_activity_row(row: keeper_policy::ActivityRow, workspace: &Workspace) -> ActivityRow {
    let vault_id_str = row.vault_id.clone();
    let vault_name = row.vault.clone().or_else(|| {
        vault_id_str
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .and_then(|u| workspace.registry.get(u))
            .map(|r| r.name.clone())
    });

    let security_alert = if row
        .action
        .eq_ignore_ascii_case(SECURITY_ALERT_EXFIL_BLOCKED)
        || row
            .action
            .to_ascii_lowercase()
            .contains(SECURITY_ALERT_EXFIL_BLOCKED)
    {
        Some(SECURITY_ALERT_EXFIL_BLOCKED.to_owned())
    } else if row
        .action
        .eq_ignore_ascii_case(SECURITY_ALERT_REDACTION_TRIGGERED)
        || row
            .action
            .to_ascii_lowercase()
            .contains(SECURITY_ALERT_REDACTION_TRIGGERED)
    {
        Some(SECURITY_ALERT_REDACTION_TRIGGERED.to_owned())
    } else {
        None
    };

    let outcome_lower = row.outcome.to_ascii_lowercase();
    let outcome_tone = if security_alert.as_deref() == Some(SECURITY_ALERT_EXFIL_BLOCKED) {
        "failure"
    } else if security_alert.as_deref() == Some(SECURITY_ALERT_REDACTION_TRIGGERED) {
        "warning"
    } else if matches!(
        outcome_lower.as_str(),
        "approved" | "succeeded" | "active" | "completed"
    ) {
        "success"
    } else if matches!(
        outcome_lower.as_str(),
        "denied" | "failed" | "error" | "blocked" | "revoked"
    ) {
        "failure"
    } else if matches!(outcome_lower.as_str(), "pending" | "dispatched") {
        "warning"
    } else {
        "muted"
    }
    .to_owned();

    let (group_key, group_title) = classify_activity_group(&row);

    ActivityRow {
        id: row.id,
        group_key,
        group_title,
        requested_at: row.requested.round() as i64,
        decided_at: row.decided.map(|ts| ts.round() as i64),
        completed_at: row.completed.map(|ts| ts.round() as i64),
        action: row.action,
        outcome: row.outcome,
        outcome_tone,
        identity: row.agent,
        project: row.project,
        model: row.model,
        chat: row.chat,
        chat_id: Some(row.chat_id),
        vault_id: vault_id_str,
        vault_name,
        group_id: row.group_id,
        group_name: row.folder,
        entry_id: row.entry,
        entry_title: row.entry_title,
        destination: row.destination,
        decision: row.decision,
        detail: row.detail,
        note: row.note,
        token_id: row.token,
        scope: row.scope,
        http_status: row.status.and_then(|s| u16::try_from(s).ok()),
        workflow_step: row.workflow_step,
        edit_request_id: row.edit_request_id,
        security_alert,
        autonomous: row.autonomous,
    }
}

fn rule_tier_code(tier: RuleTier) -> &'static str {
    match tier {
        RuleTier::Tier1Proxy => "tier1_proxy",
        RuleTier::Tier1Http => "tier1_http",
        RuleTier::Tier1Ssh => "tier1_ssh",
        RuleTier::Tier2Run => "tier2_run",
        RuleTier::Tier3Ref => "tier3_ref",
        RuleTier::Tier4Edit => "tier4_edit",
    }
}

fn rule_tier_group(tier: RuleTier) -> &'static str {
    match tier {
        RuleTier::Tier1Proxy | RuleTier::Tier1Http | RuleTier::Tier1Ssh => "tier1",
        RuleTier::Tier2Run => "tier2",
        RuleTier::Tier3Ref => "tier3",
        RuleTier::Tier4Edit => "tier4",
    }
}

fn map_saved_rule(rule: &SavedRule) -> SavedRuleDto {
    SavedRuleDto {
        id: rule.id.to_string(),
        vault_uuid: rule.vault_uuid.to_string(),
        entry_uuid: rule.entry_uuid.to_string(),
        entry_title: rule.entry_title.clone(),
        tier: rule_tier_code(rule.tier).to_owned(),
        tier_group: rule_tier_group(rule.tier).to_owned(),
        tier_label: rule.tier.plain_english_label().to_owned(),
        origins: rule.origins.clone(),
        executable_name: rule.executable_name.clone(),
        consumer_id: rule.consumer_id.clone(),
        created_at: rule.created_at,
        enabled: rule.enabled,
        summary: rule.summary(),
    }
}

fn map_next_pending_approval(pending: NextPendingApproval) -> NextPendingApprovalDto {
    let preview_rule = SavedRule {
        id: Uuid::nil(),
        vault_uuid: pending.vault_id,
        entry_uuid: pending.entry_id,
        entry_title: pending.entry_title.clone(),
        tier: pending.tier,
        origins: pending.origins.clone(),
        executable_name: pending.executable_name.clone(),
        consumer_id: pending.consumer_id.clone(),
        created_at: 0,
        enabled: true,
    };
    let rule_preview = preview_rule.summary();
    let (can_always_allow, always_allow_blocked_reason) = if pending.remote_return_mode {
        (
            false,
            Some(
                "Remote JIT approvals cannot create permanent 'Always allow' rules on this device."
                    .to_owned(),
            ),
        )
    } else {
        match pending.tier {
            RuleTier::Tier4Edit => (
                false,
                Some(
                    "Tier 4 vault edits always require explicit one-time approval and cannot be saved as an 'Always allow' rule."
                        .to_owned(),
                ),
            ),
            RuleTier::Tier2Run => match pending.executable_name.as_deref() {
                None => (
                    false,
                    Some(
                        "Tier 2 'Always allow' rules require pinning a specific non-interpreter executable."
                            .to_owned(),
                    ),
                ),
                Some(exe) if is_blocked_tier2_interpreter(exe) => (
                    false,
                    Some(format!(
                        "'Always allow' rules are blocked for generic shell/interpreter '{exe}'. Use Allow Session instead."
                    )),
                ),
                Some(_) => (true, None),
            },
            _ => (true, None),
        }
    };

    NextPendingApprovalDto {
        request_id: pending.request_id.to_string(),
        tier: rule_tier_code(pending.tier).to_owned(),
        tier_group: rule_tier_group(pending.tier).to_owned(),
        tier_label: pending.tier.plain_english_label().to_owned(),
        summary: pending.summary,
        rule_preview,
        can_always_allow,
        always_allow_blocked_reason,
        vault_id: pending.vault_id.to_string(),
        entry_id: pending.entry_id.to_string(),
        entry_title: pending.entry_title,
        origins: pending.origins,
        executable_name: pending.executable_name,
        consumer_id: pending.consumer_id,
        status: pending.status.as_str().to_owned(),
        expires_at_unix: pending.expires_at_unix,
        remote_source: pending.remote_source,
        remote_return_mode: pending.remote_return_mode,
    }
}

fn map_paired_remote_user(summary: PairedRemoteUserSummary) -> PairedRemoteUserDto {
    PairedRemoteUserDto {
        alias: summary.alias,
        display_name: summary.display_name,
        endpoint_url: summary.endpoint_url,
        cert_sha256: summary.cert_sha256,
        is_default: summary.is_default,
        allow_loopback: summary.allow_loopback,
        created_at: summary.created_at,
    }
}

fn map_remote_user_err(err: RemoteUserError) -> ServiceError {
    match err {
        RemoteUserError::Config(e) => ServiceError::Validation(e.to_string()),
        RemoteUserError::NotFound(alias) => {
            ServiceError::NotFound(format!("Remote user '{alias}'"))
        }
        RemoteUserError::IntegrityMismatch(alias) => ServiceError::Conflict(format!(
            "Remote user '{alias}' failed metadata integrity verification."
        )),
        RemoteUserError::Keyring(msg) | RemoteUserError::Storage(msg) => {
            ServiceError::Conflict(msg)
        }
    }
}

type OwnerPolicyEditFields = (
    Option<Vec<String>>,
    Option<BTreeMap<String, Option<String>>>,
);

fn build_owner_policy_edit_fields(
    existing_tags: Option<&[String]>,
    agent_denied: Option<bool>,
    keeper_origins: Option<&[String]>,
    keeper_tier: Option<&str>,
    keeper_env_map: Option<&BTreeMap<String, String>>,
) -> Result<OwnerPolicyEditFields, ServiceError> {
    let tags = agent_denied.map(|deny| {
        let mut next: Vec<String> = existing_tags
            .unwrap_or(&[])
            .iter()
            .filter(|t| !is_agent_deny_tag(t))
            .cloned()
            .collect();
        if deny {
            next.push(AGENT_DENY_TAG.to_owned());
        }
        next
    });

    let mut attrs: BTreeMap<String, Option<String>> = BTreeMap::new();
    if let Some(origins) = keeper_origins {
        let mut normalized = Vec::new();
        for raw in origins {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let valid = validate_policy_origin(trimmed).map_err(|e| {
                ServiceError::Validation(format!("Invalid keeper.origins value '{trimmed}': {e}"))
            })?;
            if !normalized.contains(&valid) {
                normalized.push(valid);
            }
        }
        if normalized.is_empty() {
            attrs.insert(POLICY_ATTR_ORIGINS.to_owned(), None);
        } else {
            attrs.insert(POLICY_ATTR_ORIGINS.to_owned(), Some(normalized.join(", ")));
        }
    }
    if let Some(tier_raw) = keeper_tier {
        let trimmed = tier_raw.trim();
        if trimmed.is_empty() {
            attrs.insert(POLICY_ATTR_TIER.to_owned(), None);
        } else {
            let parsed = PreferredTier::from_str(trimmed).map_err(|e| {
                ServiceError::Validation(format!("Invalid keeper.tier value '{trimmed}': {e}"))
            })?;
            attrs.insert(
                POLICY_ATTR_TIER.to_owned(),
                Some(parsed.as_str().to_owned()),
            );
        }
    }
    if let Some(env_map) = keeper_env_map {
        let mut lines = Vec::new();
        for (k, v) in env_map {
            let key = k.trim();
            let val = v.trim();
            if key.is_empty() || val.is_empty() {
                continue;
            }
            if !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || key.as_bytes()[0].is_ascii_digit()
            {
                return Err(ServiceError::Validation(format!(
                    "Invalid environment variable name '{key}' in keeper.env_map."
                )));
            }
            lines.push(format!("{key}={val}"));
        }
        if lines.is_empty() {
            attrs.insert(POLICY_ATTR_ENV_MAP.to_owned(), None);
        } else {
            attrs.insert(POLICY_ATTR_ENV_MAP.to_owned(), Some(lines.join("\n")));
        }
    }

    let custom_attributes = if attrs.is_empty() { None } else { Some(attrs) };
    Ok((tags, custom_attributes))
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn current_effective_uid() -> std::io::Result<u32> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn live_config_defaults_and_error_scrubbing_hold() {
        let cfg = LiveWorkspaceConfig::default();
        #[cfg(windows)]
        assert!(cfg.broker_endpoint.starts_with(r"\\.\pipe\keeper-broker-"));
        #[cfg(target_os = "linux")]
        assert!(cfg.broker_endpoint.ends_with("broker.sock"));
        #[cfg(all(not(windows), not(target_os = "linux")))]
        assert!(cfg.broker_endpoint.ends_with("keeper-agent.sock"));

        let dir = tempdir().expect("tempdir");
        let custom = LiveWorkspaceConfig::for_data_dir(dir.path());
        assert_eq!(custom.data_dir, dir.path());
        #[cfg(windows)]
        assert_eq!(
            custom.broker_endpoint,
            LiveWorkspaceConfig::default_broker_endpoint(dir.path())
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            custom.broker_endpoint,
            dir.path().join("broker.sock").to_string_lossy()
        );
        #[cfg(all(not(windows), not(target_os = "linux")))]
        assert_eq!(
            custom.broker_endpoint,
            dir.path().join("keeper-agent.sock").to_string_lossy()
        );

        let cleaned = scrub_msg(
            "unlock failed for secret S3cr3t!Pass#123",
            &["S3cr3t!Pass#123"],
        );
        assert!(!cleaned.contains("S3cr3t!Pass#123"));
        assert!(cleaned.contains("[REDACTED]"));
    }
}
