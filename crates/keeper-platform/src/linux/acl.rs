//! Linux POSIX file/directory permission enforcement (`0o600` atomic writes, `0o700` dir
//! verification) and RAM-backed `tmpfs` ephemeral secret directories (`$XDG_RUNTIME_DIR/keeper/run-<uuid>/`
//! with `/dev/shm/keeper-<uid>/run-<uuid>/` fallback, `O_NOFOLLOW`, `0o600`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::linux::ipc::current_effective_uid;
use crate::{Result, SandboxError};

/// Ensures `dir` exists as a non-symlink directory owned by the current effective UID with mode `0o700`.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SandboxError::InvalidPath(format!(
            "private directory {} is a symlink or not a directory",
            dir.display()
        )));
    }
    let my_uid = current_effective_uid();
    if meta.uid() != my_uid {
        return Err(SandboxError::InvalidPath(format!(
            "private directory {} is owned by uid {}, expected {}",
            dir.display(),
            meta.uid(),
            my_uid
        )));
    }
    if (meta.mode() & 0o777) != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` with mode `0o600` (no symlink following).
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SandboxError::InvalidPath(format!(
                "refusing to overwrite symlink at {}",
                path.display()
            )));
        }
    }

    let tmp = parent.join(format!(".keeper-{}.tmp", Uuid::new_v4()));
    {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        SandboxError::Io(err)
    })?;
    Ok(())
}

fn is_tmpfs(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stat) } != 0 {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    let matched = (stat.f_type as i64) == (libc::TMPFS_MAGIC as i64);
    matched
}

fn validate_xdg_runtime_dir(dir: &Path, uid: u32) -> bool {
    if !dir.is_absolute() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    if meta.uid() != uid || (meta.mode() & 0o077) != 0 {
        return false;
    }
    is_tmpfs(dir)
}

/// Creates a RAM-backed ephemeral secret directory (`0o700`) under
/// `$XDG_RUNTIME_DIR/keeper/run-<uuid>/` with `/dev/shm/keeper-<uid>/run-<uuid>/` fallback.
/// Never falls back to disk-backed `/tmp`.
pub fn create_ephemeral_secret_dir() -> Result<PathBuf> {
    let uid = current_effective_uid();

    let xdg_base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| validate_xdg_runtime_dir(p, uid))
        .map(|p| p.join("keeper"))
        .filter(|base| ensure_private_dir(base).is_ok() && is_tmpfs(base));

    let base = if let Some(base) = xdg_base {
        base
    } else {
        let shm = Path::new("/dev/shm");
        let shm_meta = fs::symlink_metadata(shm).map_err(|err| {
            SandboxError::InvalidPath(format!("RAM-backed fallback /dev/shm unavailable: {err}"))
        })?;
        if shm_meta.file_type().is_symlink() || !shm_meta.is_dir() || !is_tmpfs(shm) {
            return Err(SandboxError::InvalidPath(
                "neither $XDG_RUNTIME_DIR nor /dev/shm is a valid RAM-backed tmpfs".into(),
            ));
        }
        let shm_base = shm.join(format!("keeper-{uid}"));
        ensure_private_dir(&shm_base)?;
        if !is_tmpfs(&shm_base) {
            return Err(SandboxError::InvalidPath(format!(
                "ephemeral secret base {} is not on tmpfs",
                shm_base.display()
            )));
        }
        shm_base
    };

    let run_dir = base.join(format!("run-{}", Uuid::new_v4()));
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&run_dir)?;
    ensure_private_dir(&run_dir)?;
    Ok(run_dir)
}

/// Writes an ephemeral secret file using `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0o600`.
pub fn write_ephemeral_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    Ok(())
}
