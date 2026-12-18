//! Linux XDG autostart desktop entry manager:
//! `~/.config/autostart/io.github.keepassxcagentaccess.Keeper.desktop` (atomic write, `0644`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::autostart::{format_startup_command, StartupRegistrationBackend};
use crate::{Result, SandboxError};

/// Standard XDG autostart desktop file name preserving legacy Keeper app ID.
pub const LINUX_AUTOSTART_DESKTOP_FILE: &str = "io.github.keepassxcagentaccess.Keeper.desktop";

fn default_autostart_dir() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("autostart")
}

/// XDG autostart backend writing `~/.config/autostart/io.github.keepassxcagentaccess.Keeper.desktop`.
#[derive(Debug, Clone)]
pub struct LinuxXdgAutostart {
    desktop_path: PathBuf,
}

impl Default for LinuxXdgAutostart {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxXdgAutostart {
    /// Creates an XDG autostart manager targeting the default user autostart directory.
    pub fn new() -> Self {
        Self {
            desktop_path: default_autostart_dir().join(LINUX_AUTOSTART_DESKTOP_FILE),
        }
    }

    /// Creates an XDG autostart manager targeting an explicit `.desktop` file path (for tests).
    pub fn with_path(desktop_path: impl Into<PathBuf>) -> Self {
        Self {
            desktop_path: desktop_path.into(),
        }
    }

    /// Returns the managed `.desktop` file path.
    pub fn path(&self) -> &Path {
        &self.desktop_path
    }

    fn render_desktop_entry(exec_cmd: &str) -> String {
        format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Version=1.0\n\
             Name=Keeper\n\
             Comment=KeePass secret broker for AI agents\n\
             Exec={exec_cmd}\n\
             Terminal=false\n\
             X-GNOME-Autostart-enabled=true\n"
        )
    }
}

impl StartupRegistrationBackend for LinuxXdgAutostart {
    fn is_enabled(&self) -> Result<bool> {
        Ok(self
            .read_command()?
            .is_some_and(|cmd| !cmd.trim().is_empty()))
    }

    fn read_command(&self) -> Result<Option<String>> {
        if !self.desktop_path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(&self.desktop_path).map_err(|err| {
            SandboxError::Autostart(format!("failed to read autostart desktop file: {err}"))
        })?;
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(exec) = trimmed.strip_prefix("Exec=") {
                let exec = exec.trim();
                if !exec.is_empty() {
                    return Ok(Some(exec.to_owned()));
                }
            }
        }
        Ok(None)
    }

    fn set_enabled(&self, enabled: bool, executable: &Path) -> Result<()> {
        if !enabled {
            match fs::remove_file(&self.desktop_path) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => {
                    return Err(SandboxError::Autostart(format!(
                        "failed to remove autostart desktop file: {err}"
                    )));
                }
            }
        }

        let exec_cmd = format_startup_command(executable)?;
        let content = Self::render_desktop_entry(&exec_cmd);
        let parent = self
            .desktop_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| SandboxError::Autostart("missing autostart parent directory".into()))?;
        fs::create_dir_all(parent)?;

        let tmp = parent.join(format!(".keeper-autostart-{}.tmp", Uuid::new_v4()));
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)?;
            file.write_all(content.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
        }
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
        fs::rename(&tmp, &self.desktop_path).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            SandboxError::Autostart(format!("failed to publish autostart desktop file: {err}"))
        })?;
        Ok(())
    }
}
