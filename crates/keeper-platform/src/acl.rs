//! Cross-platform file/directory ACL enforcement and RAM-backed ephemeral secret
//! directories with overwrite-and-unlink cleanup on drop.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use uuid::Uuid;

use crate::{Result, SandboxError};

/// Architecture-accurate POSIX `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags`.
///
/// Exported directly from `libc::O_NOFOLLOW` so non-x86_64 Unix targets (such as `aarch64` Linux,
/// where `0x20000` is `O_LARGEFILE` rather than `O_NOFOLLOW`) never pass the wrong flag.
#[cfg(unix)]
pub const UNIX_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Local filesystem ACL policy classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAclPolicy {
    /// Enforce strict owner-only permissions (`0o600`/`0o700` on Unix, protected owner-only DACL on Windows NTFS).
    EnforceLocalOwnerOnly,
    /// Skip local NTFS SID DACL rewrite (e.g., remote SMB/UNC share or FAT32/exFAT volume on Windows).
    SkipNonNtfsOrRemote,
}

/// Evaluates the [`FileAclPolicy`] for `path` on the current operating system.
pub fn file_acl_policy(path: &Path) -> FileAclPolicy {
    #[cfg(windows)]
    {
        crate::win::acl::windows_file_acl_policy(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        FileAclPolicy::EnforceLocalOwnerOnly
    }
}

/// Ensures `dir` exists as a private owner-only directory (`0o700` on Unix, protected owner-only DACL on Windows).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::linux::acl::ensure_private_dir(dir)
    }
    #[cfg(windows)]
    {
        crate::win::acl::ensure_private_dir(dir)
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        fs::create_dir_all(dir)?;
        crate::restrict_path_to_owner(dir)
    }
}

/// Atomically writes `bytes` to `path` with strict owner-only permissions (`0o600` on Unix,
/// protected owner-only DACL on local Windows NTFS, skipping remote SMB/FAT32 ACL rewrites).
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::linux::acl::write_private_file_atomic(path, bytes)
    }
    #[cfg(windows)]
    {
        crate::win::acl::write_private_file_atomic(path, bytes)
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;
        let tmp = parent.join(format!(".keeper-{}.tmp", Uuid::new_v4()));
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        crate::restrict_path_to_owner(&tmp)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Overwrites `path` with zeros, syncs, and unlinks it (best-effort fail-safe cleanup).
pub fn shred_and_remove_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_file() && !meta.file_type().is_symlink() {
            let len = meta.len().min(64 * 1024 * 1024) as usize;
            if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; len.min(65_536)];
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len());
                    if file.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = file.flush();
                let _ = file.sync_all();
            }
        }
    }
    let _ = fs::remove_file(path);
}

/// Validates a relative ephemeral secret filename (single path component, no separators or `..`).
pub fn validate_ephemeral_filename(name: &str) -> Result<&str> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
    {
        return Err(SandboxError::InvalidPath(format!(
            "invalid ephemeral secret filename: {name}"
        )));
    }
    Ok(name)
}

/// Per-run private directory for ephemeral `--file` secrets.
///
/// - On Linux: backed by RAM-only `tmpfs` (`$XDG_RUNTIME_DIR/keeper/run-<uuid>/` with
///   `/dev/shm/keeper-<uid>/run-<uuid>/` fallback), `0o700` dir, `O_NOFOLLOW`, `0o600` files.
/// - On Windows: created in a private per-run directory with owner-only protected NTFS DACL.
/// - On Drop: overwrites all written files with zeros, unlinks them, and removes the directory.
pub struct EphemeralSecretDir {
    path: PathBuf,
    files: Mutex<Vec<PathBuf>>,
}

impl EphemeralSecretDir {
    /// Creates a new ephemeral secret directory for a single command invocation.
    pub fn create() -> Result<Self> {
        #[cfg(target_os = "linux")]
        let path = crate::linux::acl::create_ephemeral_secret_dir()?;
        #[cfg(windows)]
        let path = crate::win::acl::create_ephemeral_secret_dir()?;
        #[cfg(all(not(windows), not(target_os = "linux")))]
        let path = {
            let base = std::env::temp_dir().join(format!("keeper-run-{}", Uuid::new_v4()));
            ensure_private_dir(&base)?;
            base
        };

        Ok(Self {
            path,
            files: Mutex::new(Vec::new()),
        })
    }

    /// Creates an ephemeral secret directory inside an explicit base directory (useful for tests).
    pub fn create_in(base: &Path) -> Result<Self> {
        ensure_private_dir(base)?;
        let path = base.join(format!("run-{}", Uuid::new_v4()));
        ensure_private_dir(&path)?;
        Ok(Self {
            path,
            files: Mutex::new(Vec::new()),
        })
    }

    /// Returns the directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes a secret payload to `name` inside this ephemeral directory with strict owner-only permissions.
    pub fn write_secret(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let safe_name = validate_ephemeral_filename(name)?;
        let file_path = self.path.join(safe_name);

        #[cfg(target_os = "linux")]
        crate::linux::acl::write_ephemeral_secret_file(&file_path, bytes)?;
        #[cfg(windows)]
        crate::win::acl::write_ephemeral_secret_file(&file_path, bytes)?;
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&file_path)?;
            file.write_all(bytes)?;
            file.flush()?;
            crate::restrict_path_to_owner(&file_path)?;
        }

        self.files.lock().push(file_path.clone());
        Ok(file_path)
    }

    /// Immediately overwrites and removes all files and the ephemeral directory.
    pub fn cleanup(&self) {
        let files: Vec<PathBuf> = self.files.lock().drain(..).collect();
        for file in files {
            shred_and_remove_file(&file);
        }
        if let Ok(entries) = fs::read_dir(&self.path) {
            for entry in entries.flatten() {
                shred_and_remove_file(&entry.path());
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

impl Drop for EphemeralSecretDir {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_secret_dir_writes_and_shreds_on_drop() {
        let dir_path;
        let file_path;
        {
            let secret_dir = EphemeralSecretDir::create().expect("create ephemeral dir");
            dir_path = secret_dir.path().to_path_buf();
            file_path = secret_dir
                .write_secret("api.token", b"super-secret-payload")
                .expect("write secret file");
            assert!(file_path.exists());
            assert_eq!(std::fs::read(&file_path).unwrap(), b"super-secret-payload");
        }
        assert!(!file_path.exists(), "secret file must be removed on Drop");
        assert!(!dir_path.exists(), "ephemeral dir must be removed on Drop");
    }

    #[test]
    fn ephemeral_filename_rejects_traversal_and_separators() {
        for bad in ["", ".", "..", "a/b", r"a\b", "foo:bar", "bad\0name"] {
            assert!(validate_ephemeral_filename(bad).is_err(), "expected err for {bad:?}");
        }
        assert!(validate_ephemeral_filename("secret.key").is_ok());
    }
}
