//! Linux process-group isolation (`setpgid(0, 0)`) and teardown (`killpg(-pid, SIGKILL)`).
//!
//! Deliberately avoids `PR_SET_PDEATHSIG`, which triggers spurious kills when spawned from
//! multi-threaded Tokio worker threads that park/exit!

use std::os::unix::process::CommandExt;

use crate::{Result, SandboxError};

/// Configures a [`std::process::Command`] to place the child into its own process group (`setpgid(0, 0)`).
pub fn configure_std_command(cmd: &mut std::process::Command) {
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Configures a [`tokio::process::Command`] to place the child into its own process group (`setpgid(0, 0)`).
pub fn configure_tokio_command(cmd: &mut tokio::process::Command) {
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// RAII Linux process-group guard sending `SIGKILL` to the entire child process group on
/// explicit [`Self::terminate`] or [`Drop`].
#[derive(Debug, Default)]
pub struct LinuxProcessGroupGuard {
    pgid: Option<libc::pid_t>,
}

impl LinuxProcessGroupGuard {
    /// Creates an empty process-group guard.
    pub fn new() -> Self {
        Self { pgid: None }
    }

    /// Records the child's PID/PGID (must have been spawned with `setpgid(0, 0)`).
    pub fn attach_pid(&mut self, pid: u32) -> Result<()> {
        let pgid = libc::pid_t::try_from(pid).map_err(|_| {
            SandboxError::InvalidPath(format!("PID {pid} exceeds Linux pid_t range"))
        })?;
        if pgid <= 0 {
            return Err(SandboxError::InvalidPath(
                "refusing to guard non-positive PID".into(),
            ));
        }
        // Best-effort parent-side setpgid in case child has not exec'd yet.
        unsafe {
            let _ = libc::setpgid(pgid, pgid);
        }
        self.pgid = Some(pgid);
        Ok(())
    }

    /// Kills the entire child process group via `killpg(pgid, SIGKILL)` (and `kill(-pgid, SIGKILL)`).
    pub fn terminate(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            unsafe {
                // `kill(-pgid, SIGKILL)` signals every process in process group `pgid`.
                let _ = libc::kill(-pgid, libc::SIGKILL);
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
}

impl Drop for LinuxProcessGroupGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}
