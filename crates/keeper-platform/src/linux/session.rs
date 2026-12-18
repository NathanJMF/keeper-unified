//! Linux 3-state `zbus` session lock monitor (`Locked | Unlocked | Unavailable`).
//!
//! Watches:
//! - System bus `org.freedesktop.login1` (`LockedHint`, `Lock`/`Unlock`, `PrepareForSleep` —
//!   only for local graphical sessions where `Remote == false`, `Type` is `x11|wayland|mir`,
//!   and `LockedHint` is readable; `PrepareForSleep` is only attached once a real lock watcher
//!   succeeds)
//! - Session bus `org.gnome.ScreenSaver`, `org.freedesktop.ScreenSaver`, `org.xfce.ScreenSaver`
//!
//! Security invariants:
//! - Each attached watcher owns an isolated `locked: bool` slot and `MonitorState` maintains a
//!   sticky `failed_closed: bool` latch, deriving `Locked` whenever `failed_closed || any_slot_locked`.
//!   This prevents `zbus`'s initial cached `LockedHint = false` or another watcher's unlock event
//!   from clobbering `ScreenSaver` `Locked` or a fail-closed disconnect latch.
//! - If any active monitor disconnects after startup, latches `failed_closed = true` (`Locked`).
//! - If no lock monitor is available at startup (headless SSH / minimal WM), enters explicit
//!   `Unavailable` state and enforces an idle auto-lock timeout (default 15 minutes).

use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use parking_lot::Mutex;

use crate::session::{SessionLockMonitor, SessionLockState, DEFAULT_IDLE_AUTO_LOCK_TIMEOUT};

#[derive(Debug)]
struct MonitorState {
    has_lock_watcher: bool,
    watcher_locked: Vec<bool>,
    failed_closed: bool,
    last_activity: Instant,
    idle_timeout: Duration,
}

impl MonitorState {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            has_lock_watcher: false,
            watcher_locked: Vec::new(),
            failed_closed: false,
            last_activity: Instant::now(),
            idle_timeout,
        }
    }

    fn alloc_slot(&mut self, initial_locked: bool) -> usize {
        let idx = self.watcher_locked.len();
        self.watcher_locked.push(initial_locked);
        idx
    }

    fn set_slot(&mut self, slot: usize, locked: bool) {
        if let Some(entry) = self.watcher_locked.get_mut(slot) {
            *entry = locked;
        }
    }

    fn mark_failed_closed(&mut self) {
        self.failed_closed = true;
    }

    fn derive_state(&self) -> SessionLockState {
        if self.failed_closed {
            return SessionLockState::Locked;
        }
        if !self.has_lock_watcher {
            return SessionLockState::Unavailable;
        }
        if self.watcher_locked.iter().any(|&locked| locked) {
            SessionLockState::Locked
        } else {
            SessionLockState::Unlocked
        }
    }
}

/// Thread-safe Linux session lock monitor backed by `zbus` D-Bus watchers with
/// fail-closed disconnect handling and idle auto-lock enforcement when `Unavailable`.
#[derive(Debug, Clone)]
pub struct LinuxSessionLockMonitor {
    state: Arc<Mutex<MonitorState>>,
}

impl Default for LinuxSessionLockMonitor {
    fn default() -> Self {
        Self::new(DEFAULT_IDLE_AUTO_LOCK_TIMEOUT)
    }
}

impl LinuxSessionLockMonitor {
    /// Creates a new monitor starting in `Unavailable` until [`Self::start_watchers`] connects
    /// to at least one local graphical D-Bus session or screensaver lock interface.
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(MonitorState::new(idle_timeout))),
        }
    }

    /// Records interactive user/agent activity to reset the `Unavailable` idle auto-lock timer.
    pub fn record_activity(&self) {
        self.state.lock().last_activity = Instant::now();
    }

    /// Returns the configured idle auto-lock timeout used when `Unavailable`.
    pub fn idle_timeout(&self) -> Duration {
        self.state.lock().idle_timeout
    }

    /// Spawns background D-Bus watchers on the current Tokio runtime for `logind` (local
    /// graphical sessions only) and desktop ScreenSaver interfaces (`org.gnome.ScreenSaver`,
    /// `org.freedesktop.ScreenSaver`, `org.xfce.ScreenSaver`).
    ///
    /// `PrepareForSleep` is only spawned when at least one session or screensaver lock watcher
    /// attached, so headless hosts never falsely report `Unlocked`.
    ///
    /// Returns the initial observed [`SessionLockState`] (`Unlocked`, `Locked`, or `Unavailable`).
    pub async fn start_watchers(&self) -> SessionLockState {
        let mut connected_any = false;

        let (logind_conn, logind_session_attached) = self.try_attach_logind_session().await;
        if logind_session_attached {
            connected_any = true;
        }
        for (bus_name, object_path) in [
            ("org.gnome.ScreenSaver", "/org/gnome/ScreenSaver"),
            (
                "org.freedesktop.ScreenSaver",
                "/org/freedesktop/ScreenSaver",
            ),
            ("org.xfce.ScreenSaver", "/org/xfce/ScreenSaver"),
        ] {
            if self.try_attach_screensaver(bus_name, object_path).await {
                connected_any = true;
            }
        }

        // Only attach PrepareForSleep if at least one real session/screensaver lock watcher
        // attached — never count PrepareForSleep alone as `connected_any`.
        if connected_any {
            if let Some(conn) = logind_conn {
                self.try_attach_prepare_for_sleep(&conn).await;
            }
        }

        let mut guard = self.state.lock();
        guard.has_lock_watcher = connected_any;
        if !connected_any {
            guard.last_activity = Instant::now();
        }
        guard.derive_state()
    }

    async fn try_attach_logind_session(&self) -> (Option<zbus::Connection>, bool) {
        let Ok(conn) = zbus::Connection::system().await else {
            return (None, false);
        };
        let Ok(manager) = zbus::Proxy::new(
            &conn,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await
        else {
            return (None, false);
        };

        // Resolve the active session object path (XDG_SESSION_ID or PID lookup).
        let session_path: Option<zbus::zvariant::OwnedObjectPath> =
            if let Ok(sid) = std::env::var("XDG_SESSION_ID") {
                if !sid.is_empty() {
                    manager.call("GetSession", &(sid.as_str(),)).await.ok()
                } else {
                    None
                }
            } else {
                None
            };

        let session_path = match session_path {
            Some(p) => Some(p),
            None => manager
                .call("GetSessionByPID", &(std::process::id(),))
                .await
                .ok(),
        };

        let Some(path) = session_path else {
            return (Some(conn), false);
        };

        let Ok(session_proxy) = zbus::Proxy::new(
            &conn,
            "org.freedesktop.login1",
            path,
            "org.freedesktop.login1.Session",
        )
        .await
        else {
            return (Some(conn), false);
        };

        // Only trust logind as a lock source for local graphical sessions with a readable LockedHint.
        if !matches!(
            session_proxy.get_property::<bool>("Remote").await,
            Ok(false)
        ) {
            return (Some(conn), false);
        }
        let Ok(session_type) = session_proxy.get_property::<String>("Type").await else {
            return (Some(conn), false);
        };
        if !matches!(session_type.as_str(), "x11" | "wayland" | "mir") {
            return (Some(conn), false);
        }
        let Ok(initial_locked) = session_proxy.get_property::<bool>("LockedHint").await else {
            return (Some(conn), false);
        };

        let lock_sig = session_proxy.receive_signal("Lock").await.ok();
        let unlock_sig = session_proxy.receive_signal("Unlock").await.ok();
        let mut hint_stream = session_proxy
            .receive_property_changed::<bool>("LockedHint")
            .await;

        let state = Arc::clone(&self.state);
        let slot = state.lock().alloc_slot(initial_locked);

        tokio::spawn(async move {
            let mut lock_sig = lock_sig;
            let mut unlock_sig = unlock_sig;
            loop {
                tokio::select! {
                    prop = hint_stream.next() => {
                        match prop {
                            Some(changed) => {
                                if let Ok(locked) = changed.get().await {
                                    state.lock().set_slot(slot, locked);
                                }
                            }
                            None => break,
                        }
                    }
                    sig = async {
                        match lock_sig.as_mut() {
                            Some(s) => s.next().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match sig {
                            Some(_) => state.lock().set_slot(slot, true),
                            None => break,
                        }
                    }
                    sig = async {
                        match unlock_sig.as_mut() {
                            Some(s) => s.next().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match sig {
                            Some(_) => state.lock().set_slot(slot, false),
                            None => break,
                        }
                    }
                }
            }
            // Active logind session stream disconnected -> latch fail closed!
            state.lock().mark_failed_closed();
        });

        (Some(conn), true)
    }

    async fn try_attach_prepare_for_sleep(&self, conn: &zbus::Connection) {
        let Ok(manager) = zbus::Proxy::new(
            conn,
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        .await
        else {
            return;
        };
        let Ok(mut stream) = manager.receive_signal("PrepareForSleep").await else {
            return;
        };

        let state = Arc::clone(&self.state);
        let slot = state.lock().alloc_slot(false);
        tokio::spawn(async move {
            while let Some(msg) = stream.next().await {
                if let Ok(going_to_sleep) = msg.body().deserialize::<bool>() {
                    state.lock().set_slot(slot, going_to_sleep);
                }
            }
            // Active PrepareForSleep watcher disconnected -> latch fail closed!
            state.lock().mark_failed_closed();
        });
    }

    async fn try_attach_screensaver(
        &self,
        bus_name: &'static str,
        object_path: &'static str,
    ) -> bool {
        let Ok(conn) = zbus::Connection::session().await else {
            return false;
        };
        let Ok(proxy) = zbus::Proxy::new(&conn, bus_name, object_path, bus_name).await else {
            return false;
        };

        // Probe GetActive first to verify the screensaver service actually owns the bus name.
        let Ok(active) = proxy.call::<_, _, bool>("GetActive", &()).await else {
            return false;
        };
        let Ok(mut stream) = proxy.receive_signal("ActiveChanged").await else {
            return false;
        };

        let state = Arc::clone(&self.state);
        let slot = state.lock().alloc_slot(active);
        tokio::spawn(async move {
            while let Some(msg) = stream.next().await {
                if let Ok(is_active) = msg.body().deserialize::<bool>() {
                    state.lock().set_slot(slot, is_active);
                }
            }
            // Active screensaver watcher disconnected -> latch fail closed!
            state.lock().mark_failed_closed();
        });
        true
    }
}

impl SessionLockMonitor for LinuxSessionLockMonitor {
    fn probe_state(&self) -> SessionLockState {
        let mut guard = self.state.lock();
        let state = guard.derive_state();
        if state == SessionLockState::Unavailable {
            let idle = Instant::now().saturating_duration_since(guard.last_activity);
            if idle >= guard.idle_timeout {
                guard.mark_failed_closed();
                return SessionLockState::Locked;
            }
        }
        state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_false_on_one_slot_cannot_clobber_another_locked_slot() {
        let mut st = MonitorState::new(DEFAULT_IDLE_AUTO_LOCK_TIMEOUT);
        st.has_lock_watcher = true;
        let logind_slot = st.alloc_slot(false);
        let screensaver_slot = st.alloc_slot(true);

        assert_eq!(st.derive_state(), SessionLockState::Locked);

        // Simulate zbus emitting an initial cached LockedHint = false on logind_slot.
        st.set_slot(logind_slot, false);
        assert_eq!(
            st.derive_state(),
            SessionLockState::Locked,
            "logind false must not clobber ScreenSaver Locked"
        );

        // Once ScreenSaver also unlocks, state transitions to Unlocked.
        st.set_slot(screensaver_slot, false);
        assert_eq!(st.derive_state(), SessionLockState::Unlocked);
    }

    #[test]
    fn failed_closed_latch_is_sticky_against_subsequent_unlock_events() {
        let mut st = MonitorState::new(DEFAULT_IDLE_AUTO_LOCK_TIMEOUT);
        st.has_lock_watcher = true;
        let logind_slot = st.alloc_slot(false);
        let _screensaver_slot = st.alloc_slot(false);

        assert_eq!(st.derive_state(), SessionLockState::Unlocked);

        // One watcher disconnects -> sticky fail-closed latch.
        st.mark_failed_closed();
        assert_eq!(st.derive_state(), SessionLockState::Locked);

        // Another watcher emitting Unlock/false cannot clear the fail-closed latch.
        st.set_slot(logind_slot, false);
        assert_eq!(st.derive_state(), SessionLockState::Locked);
    }

    #[test]
    fn unavailable_state_without_lock_watcher_auto_locks_on_idle() {
        let monitor = LinuxSessionLockMonitor::new(Duration::ZERO);
        assert_eq!(monitor.probe_state(), SessionLockState::Locked);
    }
}
