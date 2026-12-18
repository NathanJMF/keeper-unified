//! Headless Keeper daemon runtime (`keeper-daemon` / `keeper --headless`) and cross-platform
//! single-instance [`WorkspaceInstanceLock`] shared with the desktop GUI host.
//!
//! Security & lifecycle invariants:
//! - [`WorkspaceInstanceLock`] acquires non-blocking exclusive OS file locks (`flock(LOCK_EX | LOCK_NB)`
//!   on Unix, `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)` on Windows) BEFORE
//!   opening workspace stores or binding any IPC sockets, preventing `keeper` GUI and `keeper-daemon`
//!   from ever clobbering each other's sockets or racing on `activity.sqlite`.
//! - Lock files are NEVER unlinked on drop/exit so concurrent contenders always lock the same inode.
//! - `NOTIFY_SOCKET` is captured and stripped from the process environment BEFORE spawning any child
//!   processes (`keeper-runner`, `keeper-vault-worker`), and `sd_notify` supports both pathname and
//!   `@`-prefixed Linux abstract sockets.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use keeper_platform::keyring::KeyringBackend;
use keeper_platform::session::{MockSessionLockMonitor, SessionLockState};
use tokio::sync::oneshot;

use crate::live::{
    bind_consumer_transport_server, start_broker_server, start_consumer_server,
    start_consumer_server_with_listener, start_mcp_connect_bridge, LiveVaultMode,
    LiveWorkspaceConfig, LiveWorkspaceService, RunningBrokerServer, RunningMcpRunner,
};
use crate::service::{ServiceError, WorkspaceService};

/// Maximum duration to wait for `keeper-runner`'s connect IPC endpoint before emitting `READY=1`.
const CONNECT_READY_TIMEOUT: Duration = Duration::from_secs(2);
/// Poll interval while waiting for `connect_endpoint` readiness.
const CONNECT_READY_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Cross-platform single-instance workspace lock held for the lifetime of a Keeper daemon or GUI
/// process.
///
/// Acquires a non-blocking exclusive OS lock on `<data_dir>/keeper.lock`, and on Linux
/// additionally locks `$XDG_RUNTIME_DIR/keeper/daemon.lock` when `data_dir` is the default
/// user data directory. Lock files are intentionally NEVER unlinked on drop so concurrent
/// processes always contend on the exact same inode.
pub struct WorkspaceInstanceLock {
    _handles: Vec<File>,
    paths: Vec<PathBuf>,
}

impl WorkspaceInstanceLock {
    /// Acquires exclusive non-blocking workspace instance lock(s) for `data_dir`.
    pub fn acquire(data_dir: &Path) -> Result<Self, String> {
        let data_dir = std::path::absolute(data_dir).map_err(|err| {
            format!(
                "Failed to resolve Keeper data directory '{}': {err}",
                data_dir.display()
            )
        })?;
        let data_dir = data_dir.as_path();
        std::fs::create_dir_all(data_dir).map_err(|err| {
            format!(
                "Failed to prepare Keeper data directory '{}': {err}",
                data_dir.display()
            )
        })?;

        let mut handles = Vec::with_capacity(2);
        let mut paths = Vec::with_capacity(2);

        let primary_lock_path = data_dir.join("keeper.lock");
        let primary_handle = acquire_single_file_lock(data_dir, &primary_lock_path)?;
        handles.push(primary_handle);
        paths.push(primary_lock_path);

        #[cfg(target_os = "linux")]
        if data_dir == LiveWorkspaceConfig::default_data_dir() {
            if let Some(runtime_dir) =
                keeper_platform::linux::ipc::default_broker_socket_path().parent()
            {
                keeper_platform::linux::acl::ensure_private_dir(runtime_dir).map_err(|err| {
                    format!(
                        "Failed to prepare Keeper runtime directory '{}': {err}",
                        runtime_dir.display()
                    )
                })?;
                let runtime_lock_path = runtime_dir.join("daemon.lock");
                let runtime_handle = acquire_single_file_lock(data_dir, &runtime_lock_path)?;
                handles.push(runtime_handle);
                paths.push(runtime_lock_path);
            }
        }

        Ok(Self {
            _handles: handles,
            paths,
        })
    }

    /// Returns the filesystem path(s) currently held by this lock guard.
    pub fn lock_paths(&self) -> &[PathBuf] {
        &self.paths
    }
}

fn acquire_single_file_lock(data_dir: &Path, lock_path: &Path) -> Result<File, String> {
    if let Ok(meta) = std::fs::symlink_metadata(lock_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to open symlinked Keeper lock file '{}'.",
                lock_path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "Keeper lock path '{}' is a directory.",
                lock_path.display()
            ));
        }
    }

    let mut open_opts = OpenOptions::new();
    open_opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let file = open_opts.open(lock_path).map_err(|err| {
        format!(
            "Failed to open Keeper lock file '{}': {err}",
            lock_path.display()
        )
    })?;

    lock_file_nonblocking(&file, data_dir, lock_path)?;
    Ok(file)
}

#[cfg(unix)]
fn lock_file_nonblocking(file: &File, data_dir: &Path, lock_path: &Path) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return Err(format!(
            "Another Keeper instance (desktop app or keeper-daemon) is already running for '{}' (lock held on '{}').",
            data_dir.display(),
            lock_path.display()
        ));
    }
    Err(format!(
        "Failed to lock Keeper instance file '{}': {err}",
        lock_path.display()
    ))
}

#[cfg(windows)]
fn lock_file_nonblocking(file: &File, data_dir: &Path, lock_path: &Path) -> Result<(), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows::Win32::System::IO::OVERLAPPED;

    let handle = HANDLE(file.as_raw_handle());
    let mut overlapped = OVERLAPPED::default();
    let res = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if let Err(err) = res {
        return Err(format!(
            "Another Keeper instance (desktop app or keeper-daemon) is already running for '{}' (lock held on '{}'): {err}",
            data_dir.display(),
            lock_path.display()
        ));
    }
    Ok(())
}

/// Configuration options for launching the headless Keeper daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeadlessDaemonOptions {
    /// Custom workspace data directory (`--data-dir`). Defaults to [`LiveWorkspaceConfig::default_data_dir()`].
    pub data_dir: Option<PathBuf>,
    /// When `true`, only vaults marked `autonomous_sandbox = true` may be unlocked (`--autonomous-only`).
    pub autonomous_only: bool,
}

/// Active IPC endpoints reported when a headless daemon finishes startup initialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessDaemonEndpoints {
    pub data_dir: PathBuf,
    pub broker_endpoint: String,
    pub consumer_endpoint: String,
    pub connect_endpoint: Option<String>,
}

/// Optional runtime overrides used by integration tests to inject isolated endpoints,
/// in-process vaults, in-memory keyrings, or a readiness notification channel.
#[derive(Default)]
pub struct HeadlessDaemonOverrides {
    pub broker_endpoint: Option<String>,
    pub consumer_endpoint: Option<String>,
    pub skip_mcp_runner: bool,
    pub vault_mode: Option<LiveVaultMode>,
    pub keyring: Option<Arc<dyn KeyringBackend>>,
    pub ready_tx: Option<oneshot::Sender<HeadlessDaemonEndpoints>>,
}

/// Runs the headless Keeper daemon until `SIGTERM` / `SIGINT` (Unix) or `Ctrl+C` (Windows).
pub async fn run_headless_daemon(options: HeadlessDaemonOptions) -> Result<(), String> {
    run_headless_daemon_inner(options, HeadlessDaemonOverrides::default(), None).await
}

/// Runs the headless Keeper daemon until either `shutdown_rx` fires or an OS termination signal arrives.
pub async fn run_headless_daemon_until(
    options: HeadlessDaemonOptions,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    run_headless_daemon_inner(options, HeadlessDaemonOverrides::default(), Some(shutdown_rx)).await
}

/// Runs the headless Keeper daemon with explicit test/harness overrides until `shutdown_rx` fires.
pub async fn run_headless_daemon_until_with_overrides(
    options: HeadlessDaemonOptions,
    overrides: HeadlessDaemonOverrides,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    run_headless_daemon_inner(options, overrides, Some(shutdown_rx)).await
}

async fn run_headless_daemon_inner(
    options: HeadlessDaemonOptions,
    overrides: HeadlessDaemonOverrides,
    shutdown_rx: Option<oneshot::Receiver<()>>,
) -> Result<(), String> {
    // Capture and immediately strip NOTIFY_SOCKET before launching any child processes
    // (`keeper-runner`, `keeper-vault-worker`) so systemd only accepts notifications from us.
    let notify_socket = take_notify_socket();

    let raw_data_dir = options
        .data_dir
        .unwrap_or_else(LiveWorkspaceConfig::default_data_dir);
    let data_dir = std::path::absolute(&raw_data_dir).map_err(|err| {
        format!(
            "Failed to resolve Keeper data directory '{}': {err}",
            raw_data_dir.display()
        )
    })?;

    // Acquire single-instance workspace lock BEFORE opening workspace state or binding IPC sockets.
    let instance_lock = WorkspaceInstanceLock::acquire(&data_dir)?;

    let mut config = LiveWorkspaceConfig::for_data_dir(&data_dir);
    config.headless_mode = true;
    config.autonomous_only = options.autonomous_only;
    config.install_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    if let Some(ep) = overrides.broker_endpoint {
        config.broker_endpoint = ep;
    }

    let live = Arc::new(
        LiveWorkspaceService::open_with_all_options(
            config,
            overrides.vault_mode.unwrap_or_default(),
            overrides.keyring,
            Some(Arc::new(MockSessionLockMonitor::new(
                SessionLockState::Unlocked,
            ))),
            None,
            None,
            true,
        )
        .map_err(|err| format!("Failed to open Keeper workspace: {err}"))?,
    );

    let broker_server = start_broker_server(&live)
        .map_err(|err| format!("Failed to bind Keeper broker IPC server: {err}"))?;
    let broker_endpoint = broker_server.endpoint().to_owned();
    tracing::info!(
        endpoint = %broker_endpoint,
        autonomous_only = options.autonomous_only,
        "Keeper headless broker IPC server started."
    );

    let consumer_server = match overrides.consumer_endpoint {
        Some(endpoint) => match bind_consumer_transport_server(&endpoint) {
            Ok(listener) => start_consumer_server_with_listener(&live, listener, None, endpoint),
            Err(err) => {
                broker_server.shutdown().await;
                return Err(format!("Failed to bind Keeper consumer IPC server: {err}"));
            }
        },
        None => match start_consumer_server(&live) {
            Ok(srv) => srv,
            Err(err) => {
                broker_server.shutdown().await;
                return Err(format!("Failed to bind Keeper consumer IPC server: {err}"));
            }
        },
    };
    let consumer_endpoint = consumer_server.endpoint().to_owned();
    tracing::info!(
        endpoint = %consumer_endpoint,
        "Keeper headless consumer IPC server started."
    );

    let mcp_runner: Option<RunningMcpRunner> = if overrides.skip_mcp_runner {
        None
    } else {
        let live_for_mcp = Arc::clone(&live);
        match tokio::task::spawn_blocking(move || start_mcp_connect_bridge(&live_for_mcp)).await {
            Ok(Ok(runner)) => {
                tracing::info!(
                    endpoint = runner.connect_endpoint(),
                    "Keeper headless MCP connect bridge started."
                );
                Some(runner)
            }
            Ok(Err(ServiceError::NotFound(msg))) => {
                tracing::warn!(
                    "Keeper MCP connect bridge executable not found; continuing without connect bridge: {msg}"
                );
                None
            }
            Ok(Err(err)) => {
                shutdown_headless_stack(
                    None,
                    &live,
                    consumer_server,
                    broker_server,
                    instance_lock,
                )
                .await;
                return Err(format!("Failed to start Keeper MCP connect bridge: {err}"));
            }
            Err(err) => {
                shutdown_headless_stack(
                    None,
                    &live,
                    consumer_server,
                    broker_server,
                    instance_lock,
                )
                .await;
                return Err(format!("Keeper MCP connect bridge startup panicked: {err}"));
            }
        }
    };

    live.start_startup_auto_unlock().await;

    let connect_endpoint = if let Some(ref runner) = mcp_runner {
        let ep = runner.connect_endpoint().to_owned();
        if let Err(err) = wait_for_connect_ready(runner, CONNECT_READY_TIMEOUT).await {
            shutdown_headless_stack(
                mcp_runner,
                &live,
                consumer_server,
                broker_server,
                instance_lock,
            )
            .await;
            return Err(err);
        }
        Some(ep)
    } else {
        None
    };

    sd_notify(notify_socket.as_deref(), "READY=1");
    tracing::info!(
        data_dir = %data_dir.display(),
        broker_endpoint = %broker_endpoint,
        consumer_endpoint = %consumer_endpoint,
        connect_endpoint = connect_endpoint.as_deref().unwrap_or("<disabled>"),
        "Keeper headless daemon ready."
    );

    if let Some(ready_tx) = overrides.ready_tx {
        let _ = ready_tx.send(HeadlessDaemonEndpoints {
            data_dir,
            broker_endpoint,
            consumer_endpoint,
            connect_endpoint,
        });
    }

    match shutdown_rx {
        Some(mut rx) => {
            tokio::select! {
                _ = &mut rx => {}
                _ = wait_for_os_shutdown_signal() => {}
            }
        }
        None => {
            wait_for_os_shutdown_signal().await;
        }
    }

    tracing::info!("Shutdown signal received; stopping Keeper headless daemon.");
    sd_notify(notify_socket.as_deref(), "STOPPING=1");

    shutdown_headless_stack(
        mcp_runner,
        &live,
        consumer_server,
        broker_server,
        instance_lock,
    )
    .await;

    Ok(())
}

async fn shutdown_headless_stack(
    mcp_runner: Option<RunningMcpRunner>,
    live: &LiveWorkspaceService,
    consumer_server: RunningBrokerServer,
    broker_server: RunningBrokerServer,
    instance_lock: WorkspaceInstanceLock,
) {
    if let Some(mut runner) = mcp_runner {
        let _ = tokio::task::spawn_blocking(move || runner.shutdown()).await;
    }
    live.cancel_all_startup_retries();
    let _ = live.lock_all_vaults().await;
    consumer_server.shutdown().await;
    broker_server.shutdown().await;
    drop(instance_lock);
}

async fn wait_for_connect_ready(
    runner: &RunningMcpRunner,
    timeout: Duration,
) -> Result<(), String> {
    let endpoint = runner.connect_endpoint();
    let deadline = Instant::now() + timeout;
    loop {
        if runner.has_child_exited() {
            return Err(format!(
                "keeper-runner exited before connect endpoint '{endpoint}' became ready."
            ));
        }
        if is_connect_endpoint_ready(endpoint) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            tracing::warn!(
                endpoint = %endpoint,
                timeout_ms = timeout.as_millis() as u64,
                "MCP connect endpoint did not report ready within timeout; proceeding."
            );
            return Ok(());
        }
        tokio::time::sleep(CONNECT_READY_POLL_INTERVAL).await;
    }
}

fn is_connect_endpoint_ready(endpoint: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(endpoint)
            .map(|meta| meta.file_type().is_socket())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        keeper_platform::ipc::windows_pipe::named_pipe_exists(endpoint)
    }
}

fn take_notify_socket() -> Option<OsString> {
    let value = std::env::var_os("NOTIFY_SOCKET").filter(|v| !v.is_empty());
    if value.is_some() {
        std::env::remove_var("NOTIFY_SOCKET");
    }
    value
}

#[cfg(target_os = "linux")]
fn sd_notify(notify_socket: Option<&OsStr>, state: &str) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    let Some(raw) = notify_socket else {
        return;
    };
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return;
    }
    let addr = if let Some(abstract_name) = bytes.strip_prefix(b"@") {
        if abstract_name.is_empty() {
            return;
        }
        match SocketAddr::from_abstract_name(abstract_name) {
            Ok(a) => a,
            Err(err) => {
                tracing::warn!("Invalid Linux abstract NOTIFY_SOCKET: {err}");
                return;
            }
        }
    } else {
        match SocketAddr::from_pathname(Path::new(raw)) {
            Ok(a) => a,
            Err(err) => {
                tracing::warn!("Invalid Linux pathname NOTIFY_SOCKET: {err}");
                return;
            }
        }
    };
    match UnixDatagram::unbound() {
        Ok(sock) => {
            if let Err(err) = sock.send_to_addr(state.as_bytes(), &addr) {
                tracing::warn!(%state, "sd_notify failed: {err}");
            }
        }
        Err(err) => {
            tracing::warn!(%state, "Failed creating unbound UnixDatagram for sd_notify: {err}");
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn sd_notify(_notify_socket: Option<&OsStr>, _state: &str) {}

#[cfg(unix)]
async fn wait_for_os_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};

    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sigint = signal(SignalKind::interrupt()).ok();
    match (sigterm.as_mut(), sigint.as_mut()) {
        (Some(term), Some(int)) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        (Some(term), None) => {
            let _ = term.recv().await;
        }
        (None, Some(int)) => {
            let _ = int.recv().await;
        }
        (None, None) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_os_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
