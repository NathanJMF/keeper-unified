//! Windows user-logon auto-start registration (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
//! with strict command-line quoting/validation and a cross-platform mock backend for tests.

use std::path::Path;

use parking_lot::Mutex;

use crate::{Result, SandboxError};

/// Standard per-user Windows logon auto-start registry subkey under `HKEY_CURRENT_USER`.
pub const WINDOWS_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// Registry value name registered by Keeper under [`WINDOWS_RUN_SUBKEY`].
pub const KEEPER_STARTUP_VALUE_NAME: &str = "Keeper";

/// Formats and validates an executable path into a safely quoted Windows `Run` command string.
///
/// Strips any Windows verbatim prefix (`\\?\` / `\\?\UNC\`), rejects empty paths and
/// NUL/CR/LF/embedded quote characters, requires `.exe` on Windows, and returns `"<path>"`.
pub fn format_startup_command(executable: &Path) -> Result<String> {
    let raw = executable.to_str().ok_or_else(|| {
        SandboxError::InvalidPath("startup executable path must be valid UTF-8".into())
    })?;
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(raw).to_owned()
    };
    let trimmed = stripped.trim();
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidPath(
            "startup executable path must not be empty".into(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '\0' | '\r' | '\n' | '"'))
    {
        return Err(SandboxError::InvalidPath(
            "startup executable path contains disallowed control or quote characters".into(),
        ));
    }
    #[cfg(windows)]
    {
        let is_exe = Path::new(trimmed)
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
        if !is_exe {
            return Err(SandboxError::InvalidPath(format!(
                "startup executable must have a .exe extension: {trimmed}"
            )));
        }
    }
    Ok(format!("\"{trimmed}\""))
}

/// Cross-platform abstraction over per-user OS startup registration.
pub trait StartupRegistrationBackend: Send + Sync {
    /// Returns `true` when Keeper is currently registered to start on user logon.
    fn is_enabled(&self) -> Result<bool>;

    /// Reads the currently registered startup command string, if present.
    fn read_command(&self) -> Result<Option<String>>;

    /// Enables (writing the validated quoted command) or disables (deleting the value) startup.
    fn set_enabled(&self, enabled: bool, executable: &Path) -> Result<()>;
}

#[derive(Debug, Default)]
struct MockStartupState {
    command: Option<String>,
    write_failure: Option<String>,
    read_failure: Option<String>,
}

/// Deterministic in-memory [`StartupRegistrationBackend`] for unit and integration tests.
#[derive(Debug, Default)]
pub struct MockStartupRegistration {
    state: Mutex<MockStartupState>,
}

impl MockStartupRegistration {
    /// Creates a mock startup registration starting in the disabled state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a mock startup registration pre-populated with `command`.
    pub fn with_command(command: Option<String>) -> Self {
        Self {
            state: Mutex::new(MockStartupState {
                command,
                write_failure: None,
                read_failure: None,
            }),
        }
    }

    /// Configures an optional error returned by `set_enabled` (simulating registry write denial).
    pub fn set_write_failure(&self, message: Option<String>) {
        self.state.lock().write_failure = message;
    }

    /// Configures an optional error returned by `read_command` / `is_enabled`.
    pub fn set_read_failure(&self, message: Option<String>) {
        self.state.lock().read_failure = message;
    }

    /// Directly sets the stored command string (simulating external Task Manager / Registry edits).
    pub fn set_raw_command(&self, command: Option<String>) {
        self.state.lock().command = command;
    }
}

impl StartupRegistrationBackend for MockStartupRegistration {
    fn is_enabled(&self) -> Result<bool> {
        Ok(self
            .read_command()?
            .is_some_and(|cmd| !cmd.trim().is_empty()))
    }

    fn read_command(&self) -> Result<Option<String>> {
        let guard = self.state.lock();
        if let Some(ref msg) = guard.read_failure {
            return Err(SandboxError::Autostart(msg.clone()));
        }
        Ok(guard.command.clone())
    }

    fn set_enabled(&self, enabled: bool, executable: &Path) -> Result<()> {
        let formatted = if enabled {
            Some(format_startup_command(executable)?)
        } else {
            None
        };
        let mut guard = self.state.lock();
        if let Some(ref msg) = guard.write_failure {
            return Err(SandboxError::Autostart(msg.clone()));
        }
        guard.command = formatted;
        Ok(())
    }
}

#[cfg(windows)]
pub mod windows_autostart {
    //! Native Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` registry backend.

    use std::path::Path;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
    };

    use super::{
        format_startup_command, StartupRegistrationBackend, KEEPER_STARTUP_VALUE_NAME,
        WINDOWS_RUN_SUBKEY,
    };
    use crate::{Result, SandboxError};

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn win32_err(op: &str, code: WIN32_ERROR) -> SandboxError {
        let err = windows::core::Error::from(code);
        SandboxError::Autostart(format!("{op} failed: {err}"))
    }

    /// Windows Registry backend managing `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Keeper`.
    #[derive(Debug, Clone)]
    pub struct WindowsRegistryStartup {
        subkey: String,
        value_name: String,
    }

    impl Default for WindowsRegistryStartup {
        fn default() -> Self {
            Self::new()
        }
    }

    impl WindowsRegistryStartup {
        /// Creates a backend targeting the standard `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
        /// subkey and `"Keeper"` value.
        pub fn new() -> Self {
            Self {
                subkey: WINDOWS_RUN_SUBKEY.to_owned(),
                value_name: KEEPER_STARTUP_VALUE_NAME.to_owned(),
            }
        }

        /// Creates a backend targeting a custom `HKCU` subkey and value name (intended for isolated
        /// unit tests so the real user `Run` key is never modified during test runs).
        pub fn with_subkey(subkey: impl Into<String>, value_name: impl Into<String>) -> Self {
            Self {
                subkey: subkey.into(),
                value_name: value_name.into(),
            }
        }
    }

    impl StartupRegistrationBackend for WindowsRegistryStartup {
        fn is_enabled(&self) -> Result<bool> {
            Ok(self
                .read_command()?
                .is_some_and(|cmd| !cmd.trim().is_empty()))
        }

        fn read_command(&self) -> Result<Option<String>> {
            let subkey_w = to_wide_null(&self.subkey);
            let value_w = to_wide_null(&self.value_name);

            let mut hkey = HKEY::default();
            let open_res = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey_w.as_ptr()),
                    0,
                    KEY_QUERY_VALUE,
                    &mut hkey,
                )
            };
            if open_res == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if open_res != ERROR_SUCCESS {
                return Err(win32_err("RegOpenKeyExW", open_res));
            }
            let _guard = RegKeyGuard(hkey);

            let mut value_type = REG_VALUE_TYPE(0);
            let mut byte_len: u32 = 0;
            let size_res = unsafe {
                RegQueryValueExW(
                    hkey,
                    PCWSTR(value_w.as_ptr()),
                    None,
                    Some(&mut value_type),
                    None,
                    Some(&mut byte_len),
                )
            };
            if size_res == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if size_res != ERROR_SUCCESS {
                return Err(win32_err("RegQueryValueExW(size)", size_res));
            }
            if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
                return Err(SandboxError::Autostart(format!(
                    "unexpected startup registry value type: {}",
                    value_type.0
                )));
            }
            if byte_len == 0 {
                return Ok(Some(String::new()));
            }

            let word_len = (byte_len as usize).div_ceil(std::mem::size_of::<u16>());
            let mut wide_buf = vec![0u16; word_len];
            let mut read_len = (wide_buf.len() * std::mem::size_of::<u16>()) as u32;
            let read_res = unsafe {
                RegQueryValueExW(
                    hkey,
                    PCWSTR(value_w.as_ptr()),
                    None,
                    Some(&mut value_type),
                    Some(wide_buf.as_mut_ptr().cast::<u8>()),
                    Some(&mut read_len),
                )
            };
            if read_res == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if read_res != ERROR_SUCCESS {
                return Err(win32_err("RegQueryValueExW(data)", read_res));
            }

            let valid_words = (read_len as usize / std::mem::size_of::<u16>()).min(wide_buf.len());
            let trimmed_end = wide_buf[..valid_words]
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(valid_words);
            let cmd = String::from_utf16(&wide_buf[..trimmed_end]).map_err(|_| {
                SandboxError::Autostart("startup registry value is not valid UTF-16".into())
            })?;
            Ok(Some(cmd))
        }

        fn set_enabled(&self, enabled: bool, executable: &Path) -> Result<()> {
            let subkey_w = to_wide_null(&self.subkey);
            let value_w = to_wide_null(&self.value_name);

            if enabled {
                let command = format_startup_command(executable)?;
                let cmd_w = to_wide_null(&command);
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        cmd_w.as_ptr().cast::<u8>(),
                        cmd_w.len() * std::mem::size_of::<u16>(),
                    )
                };

                let mut hkey = HKEY::default();
                let create_res = unsafe {
                    RegCreateKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(subkey_w.as_ptr()),
                        0,
                        PCWSTR::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE,
                        None,
                        &mut hkey,
                        None,
                    )
                };
                if create_res != ERROR_SUCCESS {
                    return Err(win32_err("RegCreateKeyExW", create_res));
                }
                let _guard = RegKeyGuard(hkey);

                let set_res = unsafe {
                    RegSetValueExW(hkey, PCWSTR(value_w.as_ptr()), 0, REG_SZ, Some(bytes))
                };
                if set_res != ERROR_SUCCESS {
                    return Err(win32_err("RegSetValueExW", set_res));
                }
                Ok(())
            } else {
                let mut hkey = HKEY::default();
                let open_res = unsafe {
                    RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        PCWSTR(subkey_w.as_ptr()),
                        0,
                        KEY_SET_VALUE,
                        &mut hkey,
                    )
                };
                if open_res == ERROR_FILE_NOT_FOUND {
                    return Ok(());
                }
                if open_res != ERROR_SUCCESS {
                    return Err(win32_err("RegOpenKeyExW", open_res));
                }
                let _guard = RegKeyGuard(hkey);

                let del_res = unsafe { RegDeleteValueW(hkey, PCWSTR(value_w.as_ptr())) };
                if del_res == ERROR_FILE_NOT_FOUND || del_res == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(win32_err("RegDeleteValueW", del_res))
                }
            }
        }
    }
}

#[cfg(windows)]
pub use windows_autostart::WindowsRegistryStartup;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn format_startup_command_strips_verbatim_prefix_and_rejects_invalid_paths() {
        let exe = PathBuf::from(r"\\?\C:\Program Files\Keeper\keeper.exe");
        assert_eq!(
            format_startup_command(&exe).expect("valid verbatim exe"),
            r#""C:\Program Files\Keeper\keeper.exe""#
        );

        let unc = PathBuf::from(r"\\?\UNC\server\share\keeper.exe");
        assert_eq!(
            format_startup_command(&unc).expect("valid verbatim unc exe"),
            r#""\\server\share\keeper.exe""#
        );

        assert!(format_startup_command(Path::new("")).is_err());
        assert!(format_startup_command(Path::new("   ")).is_err());
        assert!(format_startup_command(Path::new("C:\\Keeper\\keeper.exe\0bad")).is_err());
        assert!(format_startup_command(Path::new("C:\\Keeper\\keeper.exe\r\n--evil")).is_err());
        assert!(format_startup_command(Path::new("C:\\Keeper\\\"quoted\".exe")).is_err());

        #[cfg(windows)]
        {
            assert!(
                format_startup_command(Path::new(r"C:\Program Files\Keeper\keeper.bat")).is_err()
            );
            assert!(format_startup_command(Path::new(r"C:\Program Files\Keeper\keeper")).is_err());
        }
    }

    #[test]
    fn mock_startup_registration_roundtrip_and_failure_injection() {
        let mock = MockStartupRegistration::new();
        assert!(!mock.is_enabled().unwrap());
        assert_eq!(mock.read_command().unwrap(), None);

        let exe = Path::new(r"C:\Program Files\Keeper\keeper.exe");
        mock.set_enabled(true, exe).unwrap();
        assert!(mock.is_enabled().unwrap());
        assert_eq!(
            mock.read_command().unwrap().as_deref(),
            Some(r#""C:\Program Files\Keeper\keeper.exe""#)
        );

        mock.set_write_failure(Some("Access denied".into()));
        assert!(mock.set_enabled(false, exe).is_err());
        // Still enabled because write failed cleanly
        assert!(mock.is_enabled().unwrap());

        mock.set_write_failure(None);
        mock.set_enabled(false, exe).unwrap();
        assert!(!mock.is_enabled().unwrap());
        assert_eq!(mock.read_command().unwrap(), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_registry_startup_roundtrip_uses_isolated_temp_subkey() {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{RegDeleteKeyW, HKEY_CURRENT_USER};

        let unique = uuid::Uuid::new_v4().simple().to_string();
        let test_subkey = format!(r"Software\KeeperTest\Autostart-{unique}");
        let subkey_w: Vec<u16> = test_subkey
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let parent_w: Vec<u16> = r"Software\KeeperTest"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        struct Cleanup {
            subkey_w: Vec<u16>,
            parent_w: Vec<u16>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                unsafe {
                    let _ = RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(self.subkey_w.as_ptr()));
                    let _ = RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(self.parent_w.as_ptr()));
                }
            }
        }
        let _cleanup = Cleanup { subkey_w, parent_w };

        let backend = WindowsRegistryStartup::with_subkey(&test_subkey, KEEPER_STARTUP_VALUE_NAME);
        assert!(!backend.is_enabled().unwrap());
        assert_eq!(backend.read_command().unwrap(), None);

        // Idempotent disable when key does not exist
        let exe1 = Path::new(r"C:\Program Files\Keeper\keeper.exe");
        backend.set_enabled(false, exe1).unwrap();
        assert!(!backend.is_enabled().unwrap());

        // Enable -> writes quoted REG_SZ
        backend.set_enabled(true, exe1).unwrap();
        assert!(backend.is_enabled().unwrap());
        assert_eq!(
            backend.read_command().unwrap().as_deref(),
            Some(r#""C:\Program Files\Keeper\keeper.exe""#)
        );

        // Update executable path -> overwrites cleanly
        let exe2 = Path::new(r"\\?\D:\Apps\Keeper\keeper.exe");
        backend.set_enabled(true, exe2).unwrap();
        assert_eq!(
            backend.read_command().unwrap().as_deref(),
            Some(r#""D:\Apps\Keeper\keeper.exe""#)
        );

        // Disable -> deletes value cleanly and is idempotent
        backend.set_enabled(false, exe2).unwrap();
        assert!(!backend.is_enabled().unwrap());
        assert_eq!(backend.read_command().unwrap(), None);
        backend.set_enabled(false, exe2).unwrap();
    }
}
