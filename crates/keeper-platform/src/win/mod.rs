//! Windows platform security-boundary implementations (Named Pipes/SDDL, DPAPI+CredMan,
//! AppContainer/Job Objects/WFP, WTS/OpenInputDesktop session lock, protected clipboard,
//! `HKCU\...\Run` autostart, NTFS DACL + SMB/FAT32 skip, and `WinJobProcessGuard`).

pub mod acl;
pub mod process;

pub use crate::appcontainer::windows_appcontainer as appcontainer;
pub use crate::autostart::windows_autostart as autostart;
pub use crate::ipc::windows_pipe as ipc;
pub use crate::keyring::windows_keyring as keyring;
pub use crate::paths::windows_paths as paths;
pub use crate::service::windows_scm as service;
pub use crate::session::windows_session as session;
pub use crate::wfp::windows_wfp as wfp;
