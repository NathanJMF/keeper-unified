//! Windows NTFS owner-only DACL enforcement with SMB/UNC/FAT32 skip and atomic private file helpers.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW,
};

use crate::acl::FileAclPolicy;
use crate::{Result, SandboxError};

const DRIVE_REMOTE: u32 = 4;
const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn is_unc_path(path: &Path) -> bool {
    let raw = path.as_os_str().to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\")
        || lower.starts_with(r"\\.\unc\")
        || lower.starts_with("//?/unc/")
        || lower.starts_with("//./unc/")
        || raw.starts_with(r"\\") && !raw.starts_with(r"\\?\") && !raw.starts_with(r"\\.\")
        || raw.starts_with("//") && !raw.starts_with("//?/") && !raw.starts_with("//./")
    {
        return true;
    }
    matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(p))
            if matches!(
                p.kind(),
                std::path::Prefix::UNC(_, _) | std::path::Prefix::VerbatimUNC(_, _)
            )
    )
}

/// Returns `true` when `path` resides on a local Windows volume supporting persistent NTFS ACLs.
/// Returns `false` for UNC paths, mapped network drives (`DRIVE_REMOTE`), and FAT32/exFAT volumes.
pub fn windows_path_supports_local_ntfs_acl(path: &Path) -> bool {
    if is_unc_path(path) {
        return false;
    }
    let path_str = path.to_string_lossy();
    let path_w = to_wide_null(&path_str);
    let mut vol_buf = vec![0u16; path_w.len().saturating_add(4).max(520)];
    let root = if unsafe { GetVolumePathNameW(PCWSTR(path_w.as_ptr()), &mut vol_buf) }.is_ok() {
        let end = vol_buf.iter().position(|&c| c == 0).unwrap_or(vol_buf.len());
        String::from_utf16(&vol_buf[..end]).ok().filter(|s| !s.is_empty())
    } else {
        None
    };

    let root = match root {
        Some(r) => {
            if is_unc_path(Path::new(&r)) {
                return false;
            }
            r
        }
        None => match path.components().next() {
            Some(std::path::Component::Prefix(p)) => match p.kind() {
                std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d) => {
                    format!("{}:\\", (d as char).to_ascii_uppercase())
                }
                std::path::Prefix::UNC(_, _) | std::path::Prefix::VerbatimUNC(_, _) => {
                    return false
                }
                _ => return true,
            },
            _ => return true,
        },
    };

    let root_w = to_wide_null(&root);
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) };
    if drive_type == DRIVE_REMOTE {
        return false;
    }

    let mut fs_flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(root_w.as_ptr()),
            None,
            None,
            None,
            Some(&mut fs_flags),
            None,
        )
    };
    match ok {
        Ok(()) => (fs_flags & FILE_PERSISTENT_ACLS) != 0,
        // Fail closed on unexpected query failure for a non-UNC, non-remote volume.
        Err(_) => true,
    }
}

/// Evaluates Windows [`FileAclPolicy`] for `path`.
pub fn windows_file_acl_policy(path: &Path) -> FileAclPolicy {
    if windows_path_supports_local_ntfs_acl(path) {
        FileAclPolicy::EnforceLocalOwnerOnly
    } else {
        FileAclPolicy::SkipNonNtfsOrRemote
    }
}

/// Ensures `dir` exists and carries a protected owner-only NTFS DACL (when on local NTFS).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    if windows_file_acl_policy(dir) == FileAclPolicy::EnforceLocalOwnerOnly {
        crate::restrict_path_to_owner(dir)?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` with protected owner-only NTFS DACL on local NTFS.
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let enforce_acl = windows_file_acl_policy(path) == FileAclPolicy::EnforceLocalOwnerOnly;
    let tmp = parent.join(format!(".keeper-{}.tmp", Uuid::new_v4()));
    {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
    }
    if enforce_acl {
        crate::restrict_path_to_owner(&tmp)?;
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        SandboxError::Io(err)
    })?;
    if enforce_acl {
        crate::restrict_path_to_owner(path)?;
    }
    Ok(())
}

/// Creates a private per-run directory under `%LOCALAPPDATA%\Keeper\run` (or `%TEMP%`) with
/// an owner-only protected NTFS DACL.
pub fn create_ephemeral_secret_dir() -> Result<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Keeper")
        .join("ephemeral");
    ensure_private_dir(&base)?;
    let run_dir = base.join(format!("run-{}", Uuid::new_v4()));
    fs::create_dir(&run_dir)?;
    if windows_file_acl_policy(&run_dir) == FileAclPolicy::EnforceLocalOwnerOnly {
        crate::restrict_path_to_owner(&run_dir)?;
    }
    Ok(run_dir)
}

/// Writes an ephemeral secret file inside an owner-only directory and enforces owner-only DACL.
pub fn write_ephemeral_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    if windows_file_acl_policy(path) == FileAclPolicy::EnforceLocalOwnerOnly {
        crate::restrict_path_to_owner(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_acl_policy_skips_unc_and_enforces_local_ntfs() {
        assert_eq!(
            windows_file_acl_policy(Path::new(r"\\192.0.2.1\Share\vault.kdbx")),
            FileAclPolicy::SkipNonNtfsOrRemote
        );
        assert_eq!(
            windows_file_acl_policy(Path::new(r"\\?\UNC\192.0.2.1\Share\vault.kdbx")),
            FileAclPolicy::SkipNonNtfsOrRemote
        );
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            windows_file_acl_policy(&dir.path().join("vault.kdbx")),
            FileAclPolicy::EnforceLocalOwnerOnly
        );
    }
}
