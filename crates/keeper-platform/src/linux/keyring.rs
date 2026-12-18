//! Linux keyring backed by pure-Rust `oo7` Secret Service (`org.freedesktop.secrets`),
//! preserving legacy Ubuntu Keeper migration schema (`xdg:schema = io.github.keepassxcagentaccess.Vault`,
//! `item-id`), with an explicit encrypted file fallback (`oo7::file::Keyring`) for headless
//! or minimal Arch/Ubuntu environments where D-Bus Secret Service is absent.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::keyring::{validate_item_id, KeyringBackend};
use crate::linux::acl::ensure_private_dir;
use crate::{Result, SandboxError};

/// Upper bound for D-Bus Secret Service round-trips so a locked/prompting or unresponsive
/// keyring daemon cannot hang interactive unlock flows; falls back to encrypted file keyring.
const DBUS_OPERATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Legacy Ubuntu Keeper Secret Service schema attribute preserved for seamless migration.
pub const LINUX_KEYRING_SCHEMA: &str = "io.github.keepassxcagentaccess.Vault";

/// Legacy Ubuntu Keeper Secret Service item identifier attribute.
pub const LINUX_KEYRING_ITEM_ATTR: &str = "item-id";

/// Active Linux keyring backend mode (surfaced by `keeper doctor` and the desktop UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxKeyringBackendKind {
    /// Connected to `org.freedesktop.secrets` over D-Bus via `oo7`.
    SecretService,
    /// Using local encrypted `oo7::file::Keyring` fallback in `$XDG_DATA_HOME/keeper/`.
    EncryptedFileFallback,
}

fn default_fallback_dir() -> PathBuf {
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    data_home.join("keeper")
}

fn read_existing_local_key(key_path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta = std::fs::symlink_metadata(key_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(SandboxError::Keyring(
            "local fallback keyring keyfile is not a regular file".into(),
        ));
    }
    let bytes = Zeroizing::new(std::fs::read(key_path)?);
    if bytes.len() < 32 {
        return Err(SandboxError::Keyring(
            "local fallback keyring keyfile is corrupted".into(),
        ));
    }
    let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
    Ok(bytes)
}

fn load_or_create_local_key(dir: &Path) -> Result<Zeroizing<Vec<u8>>> {
    ensure_private_dir(dir)?;
    let key_path = dir.join("keyring.key");
    if key_path.exists() {
        return read_existing_local_key(&key_path);
    }

    let mut key = Zeroizing::new(vec![0u8; 64]);
    rand::rngs::OsRng.fill_bytes(&mut key);
    // Atomically create the keyfile with `O_CREAT | O_EXCL` (`create_new(true)`) so concurrent
    // callers can never overwrite an existing keyfile and corrupt `keyring.oo7`.
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_path)
    {
        Ok(mut file) => {
            if let Err(err) = file.write_all(&key).and_then(|()| file.sync_all()) {
                let _ = std::fs::remove_file(&key_path);
                return Err(err.into());
            }
            Ok(key)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            read_existing_local_key(&key_path)
        }
        Err(err) => Err(err.into()),
    }
}

fn item_attributes(item_id: &str) -> HashMap<&'static str, String> {
    HashMap::from([
        (oo7::XDG_SCHEMA_ATTRIBUTE, LINUX_KEYRING_SCHEMA.to_owned()),
        (LINUX_KEYRING_ITEM_ATTR, item_id.to_owned()),
    ])
}

fn schema_only_attributes() -> HashMap<&'static str, String> {
    HashMap::from([(oo7::XDG_SCHEMA_ATTRIBUTE, LINUX_KEYRING_SCHEMA.to_owned())])
}

enum DbusCollectionAttempt {
    Available(oo7::dbus::Collection<'static>),
    LockedOrTimedOut(&'static str),
    Unavailable,
}

/// Pure-Rust Linux keyring using `oo7` Secret Service with automatic encrypted file fallback.
#[derive(Debug, Clone)]
pub struct LinuxKeyring {
    fallback_dir: PathBuf,
    last_kind: Arc<Mutex<Option<LinuxKeyringBackendKind>>>,
    file_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Default for LinuxKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxKeyring {
    /// Creates a new Linux keyring using standard XDG directories for encrypted file fallback.
    pub fn new() -> Self {
        Self {
            fallback_dir: default_fallback_dir(),
            last_kind: Arc::new(Mutex::new(None)),
            file_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Creates a Linux keyring with an explicit fallback directory (useful for tests).
    pub fn with_fallback_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            fallback_dir: dir.into(),
            last_kind: Arc::new(Mutex::new(None)),
            file_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Returns the most recently used backend kind (`SecretService` vs `EncryptedFileFallback`).
    pub fn active_backend_kind(&self) -> Option<LinuxKeyringBackendKind> {
        *self.last_kind.lock()
    }

    fn fallback_store_path(&self) -> PathBuf {
        self.fallback_dir.join("keyring.oo7")
    }

    async fn open_file_fallback(&self, record_kind: bool) -> Result<oo7::file::Keyring> {
        let key = load_or_create_local_key(&self.fallback_dir)?;
        let store_path = self.fallback_store_path();
        let keyring = oo7::file::Keyring::load(&store_path, oo7::Secret::from(key.as_slice()))
            .await
            .map_err(|err| {
                SandboxError::Keyring(format!("failed to open encrypted fallback keyring: {err}"))
            })?;
        if record_kind {
            *self.last_kind.lock() = Some(LinuxKeyringBackendKind::EncryptedFileFallback);
        }
        Ok(keyring)
    }

    async fn try_dbus_collection(&self) -> DbusCollectionAttempt {
        let service = match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, oo7::dbus::Service::new())
            .await
        {
            Ok(Ok(svc)) => svc,
            Ok(Err(_)) => return DbusCollectionAttempt::Unavailable,
            Err(_) => {
                return DbusCollectionAttempt::LockedOrTimedOut(
                    "timed out connecting to Secret Service over D-Bus",
                )
            }
        };
        let collection =
            match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, service.default_collection()).await {
                Ok(Ok(coll)) => coll,
                Ok(Err(_)) => return DbusCollectionAttempt::Unavailable,
                Err(_) => {
                    return DbusCollectionAttempt::LockedOrTimedOut(
                        "timed out opening default Secret Service collection",
                    )
                }
            };
        let locked = match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, collection.is_locked())
            .await
        {
            Ok(Ok(locked)) => locked,
            Ok(Err(_)) => return DbusCollectionAttempt::Unavailable,
            Err(_) => {
                return DbusCollectionAttempt::LockedOrTimedOut(
                    "timed out checking Secret Service lock state",
                )
            }
        };
        if locked {
            // Rely directly on `collection.unlock(None)`'s result instead of immediately
            // re-querying `collection.is_locked()`: `zbus` caches the D-Bus `Locked` property
            // on the proxy and may return stale `true` immediately after a successful cold-boot
            // unlock before `PropertiesChanged` arrives.
            match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, collection.unlock(None)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    return DbusCollectionAttempt::LockedOrTimedOut(
                        "Secret Service collection unlock failed or was dismissed",
                    );
                }
                Err(_) => {
                    return DbusCollectionAttempt::LockedOrTimedOut(
                        "timed out unlocking Secret Service collection",
                    );
                }
            }
        }
        *self.last_kind.lock() = Some(LinuxKeyringBackendKind::SecretService);
        DbusCollectionAttempt::Available(collection)
    }

    /// Stores `password` for `item_id` asynchronously.
    pub async fn remember_async(&self, item_id: &str, password: &str) -> Result<()> {
        let id = validate_item_id(item_id)?;
        let attrs = item_attributes(id);
        let label = format!("Keeper vault ({id})");

        if let DbusCollectionAttempt::Available(collection) = self.try_dbus_collection().await {
            if matches!(
                tokio::time::timeout(
                    DBUS_OPERATION_TIMEOUT,
                    collection.create_item(&label, &attrs, oo7::Secret::text(password), true, None),
                )
                .await,
                Ok(Ok(_))
            ) {
                return Ok(());
            }
        }

        let _file_guard = self.file_lock.lock().await;
        let file_kr = self.open_file_fallback(true).await?;
        file_kr
            .create_item(&label, &attrs, oo7::Secret::text(password), true)
            .await
            .map_err(|err| SandboxError::Keyring(format!("failed to save secret: {err}")))?;
        Ok(())
    }

    /// Retrieves the stored password for `item_id` inside a [`Zeroizing<String>`].
    pub async fn retrieve_async(&self, item_id: &str) -> Result<Zeroizing<String>> {
        let id = validate_item_id(item_id)?;
        let attrs = item_attributes(id);

        if let DbusCollectionAttempt::Available(collection) = self.try_dbus_collection().await {
            if let Ok(Ok(items)) =
                tokio::time::timeout(DBUS_OPERATION_TIMEOUT, collection.search_items(&attrs)).await
            {
                if let Some(item) = items.into_iter().next() {
                    let locked = tokio::time::timeout(DBUS_OPERATION_TIMEOUT, item.is_locked())
                        .await
                        .ok()
                        .and_then(std::result::Result::ok)
                        .unwrap_or(false);
                    if locked {
                        let _ =
                            tokio::time::timeout(DBUS_OPERATION_TIMEOUT, item.unlock(None)).await;
                    }
                    if let Ok(Ok(secret)) =
                        tokio::time::timeout(DBUS_OPERATION_TIMEOUT, item.secret()).await
                    {
                        let text = std::str::from_utf8(secret.as_bytes()).map_err(|_| {
                            SandboxError::Keyring(
                                "stored keyring secret is not valid UTF-8".into(),
                            )
                        })?;
                        return Ok(Zeroizing::new(text.to_owned()));
                    }
                }
            }
        }

        let _file_guard = self.file_lock.lock().await;
        let file_kr = self.open_file_fallback(true).await?;
        let items = file_kr
            .search_items(&attrs)
            .await
            .map_err(|err| SandboxError::Keyring(format!("fallback keyring search failed: {err}")))?;
        let item = items.into_iter().next().ok_or_else(|| {
            SandboxError::Keyring(
                "The saved password is unavailable. Retry or enter it manually.".into(),
            )
        })?;
        let secret = item.secret();
        let text = std::str::from_utf8(secret.as_bytes()).map_err(|_| {
            SandboxError::Keyring("stored fallback secret is not valid UTF-8".into())
        })?;
        Ok(Zeroizing::new(text.to_owned()))
    }

    /// Removes any stored credential for `item_id` (idempotent).
    ///
    /// Returns an error if Secret Service is locked, timed out, or failed to delete an existing
    /// item so `WorkspaceRegistry::cleanup_pending` retains the journal entry for retry.
    pub async fn remove_async(&self, item_id: &str) -> Result<()> {
        let id = validate_item_id(item_id)?;
        let attrs = item_attributes(id);
        let mut dbus_err: Option<String> = None;

        match self.try_dbus_collection().await {
            DbusCollectionAttempt::Available(collection) => {
                match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, collection.search_items(&attrs))
                    .await
                {
                    Ok(Ok(items)) => {
                        for item in items {
                            match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, item.delete(None))
                                .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => {
                                    dbus_err = Some(format!(
                                        "failed to delete Secret Service item: {err}"
                                    ));
                                }
                                Err(_) => {
                                    dbus_err = Some(
                                        "timed out deleting Secret Service item".to_owned(),
                                    );
                                }
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        dbus_err = Some(format!("failed to search Secret Service items: {err}"));
                    }
                    Err(_) => {
                        dbus_err = Some("timed out searching Secret Service items".to_owned());
                    }
                }
            }
            DbusCollectionAttempt::LockedOrTimedOut(reason) => {
                dbus_err = Some(reason.to_owned());
            }
            DbusCollectionAttempt::Unavailable => {
                if self.active_backend_kind() == Some(LinuxKeyringBackendKind::SecretService) {
                    dbus_err = Some("Secret Service became unavailable during remove".to_owned());
                }
            }
        }

        if self.fallback_store_path().exists() {
            let _file_guard = self.file_lock.lock().await;
            if self.fallback_store_path().exists() {
                let record_kind = self.active_backend_kind().is_none();
                let file_kr = self.open_file_fallback(record_kind).await?;
                file_kr.delete(&attrs).await.map_err(|err| {
                    SandboxError::Keyring(format!("failed to delete fallback secret: {err}"))
                })?;
            }
        }

        if let Some(err) = dbus_err {
            return Err(SandboxError::Keyring(err));
        }
        Ok(())
    }

    /// Removes all Keeper credentials across both Secret Service and encrypted file fallback.
    pub async fn remove_all_async(&self) -> Result<usize> {
        let attrs = schema_only_attributes();
        let mut removed = 0usize;
        let mut dbus_err: Option<String> = None;

        match self.try_dbus_collection().await {
            DbusCollectionAttempt::Available(collection) => {
                match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, collection.search_items(&attrs))
                    .await
                {
                    Ok(Ok(items)) => {
                        for item in items {
                            match tokio::time::timeout(DBUS_OPERATION_TIMEOUT, item.delete(None))
                                .await
                            {
                                Ok(Ok(())) => removed += 1,
                                Ok(Err(err)) => {
                                    dbus_err = Some(format!(
                                        "failed to delete Secret Service item: {err}"
                                    ));
                                }
                                Err(_) => {
                                    dbus_err = Some(
                                        "timed out deleting Secret Service item".to_owned(),
                                    );
                                }
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        dbus_err = Some(format!("failed to search Secret Service items: {err}"));
                    }
                    Err(_) => {
                        dbus_err = Some("timed out searching Secret Service items".to_owned());
                    }
                }
            }
            DbusCollectionAttempt::LockedOrTimedOut(reason) => {
                dbus_err = Some(reason.to_owned());
            }
            DbusCollectionAttempt::Unavailable => {
                if self.active_backend_kind() == Some(LinuxKeyringBackendKind::SecretService) {
                    dbus_err =
                        Some("Secret Service became unavailable during remove_all".to_owned());
                }
            }
        }

        if self.fallback_store_path().exists() {
            let _file_guard = self.file_lock.lock().await;
            if self.fallback_store_path().exists() {
                let record_kind = self.active_backend_kind().is_none();
                let file_kr = self.open_file_fallback(record_kind).await?;
                if let Ok(items) = file_kr.search_items(&attrs).await {
                    let count = items.len();
                    if count > 0 && file_kr.delete(&attrs).await.is_ok() {
                        removed += count;
                    }
                }
            }
        }

        if let Some(err) = dbus_err {
            return Err(SandboxError::Keyring(err));
        }
        Ok(removed)
    }

    fn run_sync<F, T>(&self, fut: F) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>> + Send,
        T: Send,
    {
        // Always isolate `oo7` / `zbus` async tasks on a dedicated current-thread Tokio runtime
        // when called from inside an active Tokio runtime. Using `block_in_place` + `handle.block_on`
        // can deadlock if the caller's Tokio worker pool is saturated by other tasks waiting on a
        // synchronous mutex.
        if tokio::runtime::Handle::try_current().is_ok() {
            return std::thread::scope(|scope| {
                match scope
                    .spawn(move || -> Result<T> {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        rt.block_on(fut)
                    })
                    .join()
                {
                    Ok(result) => result,
                    Err(_) => Err(SandboxError::Keyring(
                        "keyring worker thread panicked".into(),
                    )),
                }
            });
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(fut)
    }
}

impl KeyringBackend for LinuxKeyring {
    fn remember(&self, item_id: &str, password: &str) -> Result<()> {
        self.run_sync(self.remember_async(item_id, password))
    }

    fn retrieve(&self, item_id: &str) -> Result<Zeroizing<String>> {
        self.run_sync(self.retrieve_async(item_id))
    }

    fn remove(&self, item_id: &str) -> Result<()> {
        self.run_sync(self.remove_async(item_id))
    }

    fn remove_all(&self) -> Result<usize> {
        self.run_sync(self.remove_all_async())
    }
}
