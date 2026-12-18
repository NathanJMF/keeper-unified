//! Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) helper ensuring child process
//! trees cannot outlive the parent handle or timeout.

use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

use crate::{Result, SandboxError};

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
///
/// Any process assigned to this guard (and every descendant it spawns) is guaranteed
/// to be terminated when `terminate()` is called, when `WinJobProcessGuard` is dropped,
/// or if the parent Keeper process exits or crashes.
pub struct WinJobProcessGuard {
    job: OwnedHandle,
}

// Win32 Job Object HANDLEs are process-wide kernel handles safe to send across threads.
unsafe impl Send for WinJobProcessGuard {}
unsafe impl Sync for WinJobProcessGuard {}

impl WinJobProcessGuard {
    /// Creates an unnamed Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn new() -> Result<Self> {
        let job_handle = unsafe { CreateJobObjectW(None, None) }.map_err(|err| {
            SandboxError::AppContainer(format!("CreateJobObjectW failed: {err}"))
        })?;
        let guard = OwnedHandle(job_handle);

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|err| {
            SandboxError::AppContainer(format!("SetInformationJobObject failed: {err}"))
        })?;

        Ok(Self { job: guard })
    }

    /// Assigns an existing Win32 process by `pid` into this Job Object.
    pub fn attach_pid(&self, pid: u32) -> Result<()> {
        let proc_handle =
            unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid) }.map_err(
                |err| SandboxError::AppContainer(format!("OpenProcess(pid={pid}) failed: {err}")),
            )?;
        let proc_guard = OwnedHandle(proc_handle);
        unsafe { AssignProcessToJobObject(self.job.0, proc_guard.0) }.map_err(|err| {
            SandboxError::AppContainer(format!("AssignProcessToJobObject(pid={pid}) failed: {err}"))
        })?;
        Ok(())
    }

    /// Immediately terminates all processes inside this Job Object with `exit_code`.
    pub fn terminate(&self, exit_code: u32) {
        if !self.job.0.is_invalid() {
            unsafe {
                let _ = TerminateJobObject(self.job.0, exit_code);
            }
        }
    }
}

impl Drop for WinJobProcessGuard {
    fn drop(&mut self) {
        // Explicit TerminateJobObject before CloseHandle ensures immediate teardown even if
        // another handle duplicate existed briefly.
        self.terminate(1);
    }
}
