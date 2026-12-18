//! Linux platform security-boundary implementations:
//! - `ipc`: Unix domain sockets with `SO_PEERCRED` (`$XDG_RUNTIME_DIR/keeper/broker.sock`, `0700`/`0600`)
//! - `keyring`: Pure-Rust `oo7` Secret Service (`org.freedesktop.secrets`) + encrypted file fallback
//! - `session`: 3-state `zbus` monitor (`logind` + GNOME/freedesktop/XFCE ScreenSaver) with fail-closed disconnect & 15m idle fallback
//! - `clipboard`: `arboard` (`wayland-data-control`, `exclude_from_history`) with graceful headless degradation
//! - `autostart`: XDG `~/.config/autostart/io.github.keepassxcagentaccess.Keeper.desktop`
//! - `acl`: Atomic `0o600` writes, `0o700` dir verification, and RAM-backed `tmpfs` ephemeral secret dirs
//! - `process`: `setpgid(0, 0)` + `killpg(-pid, SIGKILL)` process-group cleanup guard
//! - `paths`: Distro-agnostic CA bundle, helper binary, and `PATH` executable discovery

pub mod acl;
pub mod autostart;
pub mod clipboard;
pub mod ipc;
pub mod keyring;
pub mod paths;
pub mod process;
pub mod session;
