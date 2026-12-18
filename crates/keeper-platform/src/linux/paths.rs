//! Distro-agnostic Linux CA bundle discovery, helper binary lookup, and `PATH` resolution.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Well-known Linux system CA bundle locations (Ubuntu/Debian, Arch Linux, Fedora/RHEL, Alpine).
pub const LINUX_CA_BUNDLE_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

/// Standard Linux helper binary install directories searched after the current executable's directory.
pub const LINUX_HELPER_DIRS: &[&str] = &["/usr/libexec/keeper", "/usr/lib/keeper"];

/// Discovers the host system CA bundle path across Ubuntu, Arch, Fedora, and custom `SSL_CERT_FILE`.
pub fn discover_ca_bundle() -> Option<PathBuf> {
    if let Some(env_path) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }
    for candidate in LINUX_CA_BUNDLE_CANDIDATES {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Discovers a Keeper helper binary (`keeper-vault-worker`, `keeper-prompt`, `keeper-html-worker`)
/// by searching:
/// 1. Current executable's sibling directory
/// 2. `/usr/libexec/keeper/`
/// 3. `/usr/lib/keeper/`
/// 4. `PATH`
pub fn discover_helper_binary(name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(name);
            if is_executable_file(&sibling) {
                return Some(sibling);
            }
        }
    }
    for dir in LINUX_HELPER_DIRS {
        let candidate = Path::new(dir).join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    resolve_executable_on_path(name)
}

/// Resolves an executable name or path using `PATH`, verifying regular executable permissions.
pub fn resolve_executable_on_path(program: &str) -> Option<PathBuf> {
    if program.is_empty() || program.contains('\0') {
        return None;
    }
    let path = Path::new(program);
    if program.contains('/') {
        return is_executable_file(path).then(|| path.to_path_buf());
    }
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}
