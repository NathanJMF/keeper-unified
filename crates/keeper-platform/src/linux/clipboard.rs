//! Linux clipboard backend using `arboard` (`wayland-data-control` + `exclude_from_history()`),
//! with graceful degradation on headless SSH / display-less sessions (never panicking).

use std::sync::atomic::{AtomicU32, Ordering};

use arboard::{Clipboard, SetExtLinux};
use parking_lot::Mutex;
use zeroize::Zeroizing;

use crate::session::ClipboardBackend;
use crate::{Result, SandboxError};

struct ClipboardInner {
    clipboard: Option<Clipboard>,
    last_written: Option<Zeroizing<String>>,
}

/// Protected Linux clipboard backend supporting Wayland (`wayland-data-control`) and X11,
/// marking copied passwords with `exclude_from_history()` (`x-kde-passwordManagerHint`) and
/// degrading gracefully without panicking on headless sessions.
pub struct LinuxClipboardBackend {
    inner: Mutex<ClipboardInner>,
    seq: AtomicU32,
}

impl Default for LinuxClipboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxClipboardBackend {
    /// Creates a new lazily-initialized Linux clipboard backend (safe on headless SSH).
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ClipboardInner {
                clipboard: None,
                last_written: None,
            }),
            seq: AtomicU32::new(1),
        }
    }

    fn has_display_env() -> bool {
        std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    }

    fn with_clipboard<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Clipboard, &mut Option<Zeroizing<String>>) -> Result<T>,
    {
        if !Self::has_display_env() {
            return Err(SandboxError::Clipboard(
                "Clipboard unavailable in headless session (no DISPLAY or WAYLAND_DISPLAY).".into(),
            ));
        }
        let mut guard = self.inner.lock();
        if guard.clipboard.is_none() {
            let cb = Clipboard::new().map_err(|err| {
                SandboxError::Clipboard(format!("Failed to connect to Linux clipboard: {err}"))
            })?;
            guard.clipboard = Some(cb);
        }
        let ClipboardInner {
            clipboard,
            last_written,
        } = &mut *guard;
        let cb = clipboard
            .as_mut()
            .ok_or_else(|| SandboxError::Clipboard("Clipboard unavailable".into()))?;
        f(cb, last_written)
    }
}

impl ClipboardBackend for LinuxClipboardBackend {
    fn set_protected_text(&self, text: &str) -> Result<u32> {
        self.with_clipboard(|cb, last_written| {
            cb.set()
                .exclude_from_history()
                .text(text.to_owned())
                .map_err(|err| {
                    SandboxError::Clipboard(format!("Failed to write clipboard text: {err}"))
                })?;
            *last_written = Some(Zeroizing::new(text.to_owned()));
            let next = self.seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            Ok(next)
        })
    }

    fn sequence_number(&self) -> u32 {
        // Best-effort external-overwrite detection: if clipboard content diverged from our
        // last written secret, advance sequence number so PasswordClipboard drops ownership
        // without wiping the user's new clipboard data.
        let diverged = {
            let mut guard = self.inner.lock();
            let state = &mut *guard;
            if let (Some(cb), Some(expected)) =
                (state.clipboard.as_mut(), state.last_written.as_ref())
            {
                match cb.get_text() {
                    Ok(current) => current != expected.as_str(),
                    Err(_) => false,
                }
            } else {
                false
            }
        };
        if diverged {
            self.inner.lock().last_written = None;
            return self.seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        }
        self.seq.load(Ordering::SeqCst)
    }

    fn clear_if_sequence(&self, expected_seq: u32) -> Result<bool> {
        if self.sequence_number() != expected_seq {
            return Ok(false);
        }
        self.clear()?;
        Ok(true)
    }

    fn clear(&self) -> Result<()> {
        if !Self::has_display_env() {
            self.inner.lock().last_written = None;
            return Ok(());
        }
        let mut guard = self.inner.lock();
        guard.last_written = None;
        if let Some(cb) = guard.clipboard.as_mut() {
            let _ = cb.clear();
        }
        self.seq.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
