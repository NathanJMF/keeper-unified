//! Unified cross-platform mock backends for deterministic unit and integration tests.

pub use crate::autostart::MockStartupRegistration;
pub use crate::ipc::mock_pipe::{MockPipeClient, MockPipeServer};
#[cfg(unix)]
pub use crate::ipc::mock_pipe::{UnixLocalTransportClient, UnixLocalTransportServer};
pub use crate::keyring::InMemoryKeyring;
pub use crate::session::{MockClipboardBackend, MockSessionLockMonitor};
pub use crate::wfp::MockWfpBackend;
