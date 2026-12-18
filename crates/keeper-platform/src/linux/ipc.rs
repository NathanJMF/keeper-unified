//! Linux Unix Domain Socket IPC (`$XDG_RUNTIME_DIR/keeper/broker.sock`) with
//! strict `0700` directory / `0600` socket permissions and kernel `SO_PEERCRED` UID verification.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tokio::net::{UnixListener, UnixStream};

use crate::ipc::{
    validate_consumer_peer, AsyncTransportStream, LocalConnection, LocalTransportClient,
    LocalTransportServer, OsPrincipal, PeerIdentity,
};
use crate::linux::acl::ensure_private_dir;
use crate::{Result, SandboxError};

/// Default socket filename inside `$XDG_RUNTIME_DIR/keeper/`.
pub const BROKER_SOCKET_NAME: &str = "broker.sock";

/// Default MCP connect socket filename inside `$XDG_RUNTIME_DIR/keeper/`.
pub use crate::ipc::CONNECT_SOCKET_NAME;

/// Default owner-only Consumer socket filename inside `$XDG_RUNTIME_DIR/keeper/`.
pub use crate::ipc::CONSUMER_SOCKET_NAME;

/// Returns the effective UID of the current process (`geteuid(2)`).
pub fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Returns the default per-user Keeper broker socket path:
/// `$XDG_RUNTIME_DIR/keeper/broker.sock` (falling back to `/run/user/<uid>/keeper/broker.sock`).
pub fn default_broker_socket_path() -> PathBuf {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", current_effective_uid())));
    runtime_dir.join("keeper").join(BROKER_SOCKET_NAME)
}

/// Returns the default per-user Keeper MCP connect socket path:
/// `$XDG_RUNTIME_DIR/keeper/connect.sock` (falling back to `/run/user/<uid>/keeper/connect.sock`).
pub fn default_connect_socket_path() -> PathBuf {
    crate::ipc::default_unix_connect_socket_path(current_effective_uid())
}

/// Returns the default per-user Keeper owner-only Consumer socket path:
/// `$XDG_RUNTIME_DIR/keeper/consumer.sock` (falling back to `/run/user/<uid>/keeper/consumer.sock`).
pub fn default_consumer_socket_path() -> PathBuf {
    crate::ipc::default_unix_consumer_socket_path(current_effective_uid())
}

/// Linux Unix Domain Socket server enforcing `0700` parent directory, `0600` socket mode,
/// and `SO_PEERCRED` peer UID authorization.
pub struct LinuxUnixSocketServer {
    path: PathBuf,
    expected_uid: u32,
    listener: UnixListener,
}

impl LinuxUnixSocketServer {
    /// Binds a private Unix domain socket at `path` accepting only connections from `expected_uid`.
    pub fn bind(path: impl Into<PathBuf>, expected_uid: u32) -> Result<Self> {
        let path = path.into();
        let parent = path.parent().ok_or_else(|| {
            SandboxError::InvalidPath("Unix socket path must have a parent directory".into())
        })?;
        ensure_private_dir(parent)?;

        // Refuse to follow symlinks at the target socket path before unlinking stale sockets.
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(SandboxError::InvalidPath(
                    "refusing to bind Unix socket over a symlink".into(),
                ));
            }
            if meta.uid() != current_effective_uid() {
                return Err(SandboxError::InvalidPath(
                    "refusing to unlink socket owned by another UID".into(),
                ));
            }
            std::fs::remove_file(&path)?;
        }

        let listener = UnixListener::bind(&path)
            .map_err(|err| SandboxError::Ipc(format!("UnixListener::bind failed: {err}")))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;

        Ok(Self {
            path,
            expected_uid,
            listener,
        })
    }

    /// Binds at the default `$XDG_RUNTIME_DIR/keeper/broker.sock` for the current effective UID.
    pub fn bind_default() -> Result<Self> {
        Self::bind(default_broker_socket_path(), current_effective_uid())
    }

    /// Returns the bound socket path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the authorized [`OsPrincipal::UnixUid`].
    pub fn expected_principal(&self) -> OsPrincipal {
        OsPrincipal::UnixUid(self.expected_uid)
    }
}

impl Drop for LinuxUnixSocketServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[async_trait]
impl LocalTransportServer for LinuxUnixSocketServer {
    fn endpoint(&self) -> &str {
        self.path.to_str().unwrap_or("")
    }

    async fn accept(&self) -> Result<LocalConnection> {
        let (stream, _addr) = self
            .listener
            .accept()
            .await
            .map_err(|err| SandboxError::Ipc(format!("UnixListener::accept failed: {err}")))?;
        let cred = stream
            .peer_cred()
            .map_err(|err| SandboxError::Ipc(format!("SO_PEERCRED failed: {err}")))?;
        let peer_uid = cred.uid();
        let peer_pid = cred.pid().and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
        if peer_uid != self.expected_uid {
            return Err(SandboxError::UnauthorizedClient {
                pid: peer_pid,
                sid: OsPrincipal::UnixUid(peer_uid).as_key(),
            });
        }
        let exe_path = if peer_pid > 0 {
            std::fs::read_link(format!("/proc/{peer_pid}/exe"))
                .ok()
                .and_then(|p| std::fs::canonicalize(p).ok())
        } else {
            None
        };
        Ok(LocalConnection {
            peer: PeerIdentity::from_unix_uid_with_exe(peer_pid, peer_uid, exe_path),
            stream: Box::new(stream),
        })
    }
}

/// Owner-only Linux Unix Domain Socket server (`$XDG_RUNTIME_DIR/keeper/consumer.sock`)
/// enforcing `0600` socket permissions, `SO_PEERCRED` UID authorization, and a verified
/// canonical `/proc/<pid>/exe` path inside `accept()`.
pub struct ConsumerUnixSocketServer {
    inner: LinuxUnixSocketServer,
}

impl ConsumerUnixSocketServer {
    /// Binds an owner-only Consumer socket at `path` for `expected_uid`.
    pub fn bind(path: impl Into<PathBuf>, expected_uid: u32) -> Result<Self> {
        Ok(Self {
            inner: LinuxUnixSocketServer::bind(path, expected_uid)?,
        })
    }

    /// Binds at the default `$XDG_RUNTIME_DIR/keeper/consumer.sock` for the current effective UID.
    pub fn bind_default() -> Result<Self> {
        Self::bind(default_consumer_socket_path(), current_effective_uid())
    }

    /// Returns the bound socket path.
    pub fn path(&self) -> &Path {
        self.inner.path()
    }
}

#[async_trait]
impl LocalTransportServer for ConsumerUnixSocketServer {
    fn endpoint(&self) -> &str {
        self.inner.endpoint()
    }

    async fn accept(&self) -> Result<LocalConnection> {
        let conn = self.inner.accept().await?;
        let expected_owner = self.inner.expected_principal().as_key();
        validate_consumer_peer(&conn.peer, &expected_owner)?;
        Ok(conn)
    }
}

/// Linux Unix Domain Socket client that verifies the broker's UID via `SO_PEERCRED` on connect.
#[derive(Debug, Clone, Copy)]
pub struct LinuxUnixSocketClient {
    expected_uid: u32,
}

impl Default for LinuxUnixSocketClient {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxUnixSocketClient {
    /// Creates a client expecting the broker peer to run as the current effective UID.
    pub fn new() -> Self {
        Self {
            expected_uid: current_effective_uid(),
        }
    }

    /// Creates a client expecting the broker peer to run as `expected_uid`.
    pub fn with_expected_uid(expected_uid: u32) -> Self {
        Self { expected_uid }
    }
}

#[async_trait]
impl LocalTransportClient for LinuxUnixSocketClient {
    async fn connect(&self, endpoint: &str) -> Result<Box<dyn AsyncTransportStream>> {
        let stream = UnixStream::connect(endpoint).await.map_err(|err| {
            SandboxError::Ipc(format!("UnixStream::connect({endpoint}) failed: {err}"))
        })?;
        let cred = stream
            .peer_cred()
            .map_err(|err| SandboxError::Ipc(format!("client SO_PEERCRED failed: {err}")))?;
        let peer_uid = cred.uid();
        let peer_pid = cred.pid().and_then(|p| u32::try_from(p).ok()).unwrap_or(0);
        if peer_uid != self.expected_uid {
            return Err(SandboxError::UnauthorizedClient {
                pid: peer_pid,
                sid: OsPrincipal::UnixUid(peer_uid).as_key(),
            });
        }
        Ok(Box::new(stream))
    }
}
