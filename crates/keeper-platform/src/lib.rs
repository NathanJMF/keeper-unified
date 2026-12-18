//! Cross-platform OS security-boundary primitives for Keeper:
//! - Local IPC (`win::ipc` Named Pipes + SDDL; `linux::ipc` Unix sockets + `SO_PEERCRED`)
//! - Keyring (`win::keyring` DPAPI + Credential Manager; `linux::keyring` `oo7` Secret Service + encrypted file fallback)
//! - Session lock monitoring & protected clipboard (`win::session` WTS/OpenInputDesktop/Win32 clipboard; `linux::session` 3-state `zbus` + `linux::clipboard` `arboard`)
//! - User-logon autostart (`win::autostart` `HKCU\...\Run`; `linux::autostart` XDG `.desktop`)
//! - File/directory ACLs & ephemeral secret directories (`acl`, `win::acl`, `linux::acl`)
//! - Child process-tree cleanup (`process`, `win::process` Job Objects, `linux::process` `setpgid`/`killpg`)
//! - Trusted paths, CA bundle, helper binary, and `PATH` discovery (`paths`, `linux::paths`)
//! - Unified cross-platform test mocks (`mock`)

pub mod acl;
pub mod appcontainer;
pub mod autostart;
pub mod ipc;
pub mod keyring;
pub mod mock;
pub mod paths;
pub mod process;
pub mod prompt;
pub mod service;
pub mod session;
pub mod socks5;
pub mod wfp;
mod wire_json;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod win;

pub use acl::{
    ensure_private_dir, file_acl_policy, write_private_file_atomic, EphemeralSecretDir,
    FileAclPolicy,
};
pub use appcontainer::AppContainerLoopbackExemption;
pub use ipc::OsPrincipal;
pub use keeper_core::WIRE_PROTOCOL_VERSION;
pub use paths::{
    current_user_sid, discover_ca_bundle, discover_helper_binary, resolve_executable_on_path,
    restrict_path_to_owner, CommandPathPolicy,
};
pub use process::ProcessGuard;

/// Crate identifier used by platform helper binaries.
pub const PLATFORM_CRATE_NAME: &str = "keeper-platform";

/// Backwards-compatible alias for [`PLATFORM_CRATE_NAME`].
pub const SANDBOX_CRATE_NAME: &str = PLATFORM_CRATE_NAME;

/// Errors returned by `keeper-platform` security boundary primitives.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// An OS principal / Windows SID failed strict validation.
    #[error("invalid OS principal or Windows SID: {0}")]
    InvalidSid(String),

    /// A pipe, socket, or executable path failed validation.
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// An executable or parent directory failed canonicalization, ownership, or ACL checks.
    #[error("untrusted executable: {0}")]
    UntrustedExecutable(String),

    /// A Named Pipe / Unix socket peer did not match an authorized principal.
    #[error("unauthorized peer client (pid={pid}, sid={sid})")]
    UnauthorizedClient {
        /// OS process ID of the rejected peer.
        pid: u32,
        /// Security identifier / `uid:<id>` of the rejected peer.
        sid: String,
    },

    /// Named Pipe, Unix socket, or local IPC transport failure.
    #[error("IPC error: {0}")]
    Ipc(String),

    /// Keyring storage or retrieval failure (never includes secret material).
    #[error("keyring error: {0}")]
    Keyring(String),

    /// Session lock monitor failure.
    #[error("session lock error: {0}")]
    Session(String),

    /// Secure clipboard operation failure.
    #[error("clipboard error: {0}")]
    Clipboard(String),

    /// AppContainer profile, Job Object, or root CA export failure.
    #[error("AppContainer sandbox error: {0}")]
    AppContainer(String),

    /// Dynamic Windows Filtering Platform policy or filter installation failure.
    #[error("WFP error: {0}")]
    Wfp(String),

    /// Loopback SOCKS5 relay or `--proxy-stdio` error.
    #[error("SOCKS5 relay error: {0}")]
    Proxy(String),

    /// `_ASKPASS` prompt verification or one-shot prompt delivery failure.
    #[error("prompt verification error: {0}")]
    Prompt(String),

    /// Windows Service Control Manager or helper service error.
    #[error("service error: {0}")]
    Service(String),

    /// User-logon auto-start registration error.
    #[error("auto-start registration error: {0}")]
    Autostart(String),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result alias for `keeper-platform`.
pub type Result<T> = std::result::Result<T, SandboxError>;

#[cfg(test)]
mod tests {
    use super::{PLATFORM_CRATE_NAME, SANDBOX_CRATE_NAME, WIRE_PROTOCOL_VERSION};

    #[test]
    fn platform_crate_smoke() {
        assert_eq!(PLATFORM_CRATE_NAME, "keeper-platform");
        assert_eq!(SANDBOX_CRATE_NAME, "keeper-platform");
        assert_eq!(WIRE_PROTOCOL_VERSION, 1);
    }
}
