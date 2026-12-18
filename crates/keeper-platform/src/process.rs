//! Cross-platform child process-tree lifecycle guard.
//!
//! - On Windows: attaches spawned children to a Win32 Job Object configured with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so closing/dropping the guard (or crashing the
//!   parent broker) immediately terminates the entire child process tree.
//! - On Linux: spawns children in their own process group (`setpgid(0, 0)`) and sends
//!   `killpg(-pid, SIGKILL)` on terminate/drop (avoiding multi-thread `PR_SET_PDEATHSIG`
//!   traps under Tokio worker threads).

use crate::Result;

/// Configures a [`std::process::Command`] for isolated process-group / job tracking prior to spawn.
pub fn configure_std_command(cmd: &mut std::process::Command) {
    #[cfg(target_os = "linux")]
    crate::linux::process::configure_std_command(cmd);
    #[cfg(not(target_os = "linux"))]
    let _ = cmd;
}

/// Configures a [`tokio::process::Command`] for isolated process-group / job tracking prior to spawn.
pub fn configure_tokio_command(cmd: &mut tokio::process::Command) {
    #[cfg(target_os = "linux")]
    crate::linux::process::configure_tokio_command(cmd);
    #[cfg(not(target_os = "linux"))]
    let _ = cmd;
}

/// Cross-platform RAII guard ensuring a spawned child process (and all its descendants)
/// are terminated on timeout, explicit cancellation, or drop.
pub struct ProcessGuard {
    #[cfg(windows)]
    inner: crate::win::process::WinJobProcessGuard,
    #[cfg(target_os = "linux")]
    inner: crate::linux::process::LinuxProcessGroupGuard,
    #[cfg(all(not(windows), not(target_os = "linux")))]
    pid: Option<u32>,
}

impl ProcessGuard {
    /// Creates a new [`ProcessGuard`] ready to track a child process.
    pub fn new() -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                inner: crate::win::process::WinJobProcessGuard::new()?,
            })
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                inner: crate::linux::process::LinuxProcessGroupGuard::new(),
            })
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            Ok(Self { pid: None })
        }
    }

    /// Attaches a spawned child process by OS PID to this guard.
    pub fn attach_pid(&mut self, pid: u32) -> Result<()> {
        #[cfg(windows)]
        {
            self.inner.attach_pid(pid)
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.attach_pid(pid)
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            self.pid = Some(pid);
            Ok(())
        }
    }

    /// Immediately terminates the tracked process tree.
    pub fn terminate(&mut self) {
        #[cfg(windows)]
        {
            self.inner.terminate(1);
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.terminate();
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            self.pid = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_guard_terminates_spawned_child_on_drop() {
        let mut guard = ProcessGuard::new().expect("create ProcessGuard");
        #[cfg(windows)]
        let mut cmd = {
            let mut c = std::process::Command::new(r"C:\Windows\System32\ping.exe");
            c.args(["127.0.0.1", "-n", "15"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = std::process::Command::new("sleep");
            c.arg("15");
            c
        };
        cmd.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        configure_std_command(&mut cmd);

        let mut child = cmd.spawn().expect("spawn test child");
        guard.attach_pid(child.id()).expect("attach child pid");

        // Dropping the guard must kill the child immediately without waiting 15 seconds.
        drop(guard);
        let status = child.wait().expect("wait for killed child");
        assert!(
            !status.success(),
            "child should have been terminated by ProcessGuard drop"
        );
    }
}
