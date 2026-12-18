//! Fail-closed `kp://` secret URI discovery and resolution across unlocked/locked vaults.
//!
//! Enforces:
//! - Duplicate titles in the same group return `VaultError::AmbiguousUri` listing deterministic `kp://id/...` candidates.
//! - Locked vaults return `VaultError::VaultLocked { vault_name }`.
//! - Entries and groups tagged `agent:deny` are strictly excluded from discovery AND resolution (`VaultError::NotFound`).

use std::fmt;

use keeper_core::uri::{EntryPolicyHints, SecretField, SecretUri};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{VaultError, VaultResult};
use crate::kdbx::KdbxVault;

/// View of a registered vault (unlocked `Some(&KdbxVault)` or locked `None`).
#[derive(Clone, Copy)]
pub struct VaultSlot<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub vault: Option<&'a KdbxVault>,
}

/// Secret-free discovery row returned for an agent-visible vault entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSecretItem {
    pub vault_id: Uuid,
    pub vault_name: String,
    pub entry_id: Uuid,
    pub title: String,
    pub group_path: Vec<String>,
    /// Canonical human-readable `kp://<vault>/<group-path>/<entry>` URI.
    pub uri: String,
    /// Deterministic UUID URI `kp://id/<vault_uuid>/<entry_uuid>`.
    pub id_uri: String,
    /// Non-secret list of available field selectors (`password`, `username`, `url`, `totp`, `attr.*`, `file.*`).
    pub fields: Vec<String>,
    /// Parsed `.kdbx` policy hints (`keeper.origins`, `keeper.tier`, `keeper.env_map`).
    pub policy_hints: EntryPolicyHints,
}

/// Resolved non-secret metadata for a [`SecretUri`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSecretEntry {
    pub vault_id: Uuid,
    pub vault_name: String,
    pub entry_id: Uuid,
    pub title: String,
    pub group_path: Vec<String>,
    pub uri: String,
    pub id_uri: String,
    pub field: SecretField,
    pub policy_hints: EntryPolicyHints,
}

/// Resolved secret field payload with redacted `Debug` output.
pub enum ResolvedFieldValue {
    Text(Zeroizing<String>),
    Bytes(Zeroizing<Vec<u8>>),
}

impl fmt::Debug for ResolvedFieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => f
                .debug_struct("ResolvedFieldValue::Text")
                .field("len", &s.len())
                .finish(),
            Self::Bytes(b) => f
                .debug_struct("ResolvedFieldValue::Bytes")
                .field("len", &b.len())
                .finish(),
        }
    }
}

impl ResolvedFieldValue {
    /// Returns the raw byte slice of this resolved secret.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(s) => s.as_bytes(),
            Self::Bytes(b) => b.as_slice(),
        }
    }

    /// Returns the UTF-8 text if this is a text field (or valid UTF-8 attachment).
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            Self::Bytes(b) => std::str::from_utf8(b.as_slice()).ok(),
        }
    }
}

/// Discovers all agent-visible entries across `vaults` matching optional case-insensitive `query`,
/// strictly excluding any entry or group subtree tagged `agent:deny`.
pub fn discover_agent_secrets(
    vaults: &[VaultSlot<'_>],
    query: Option<&str>,
) -> Vec<DiscoveredSecretItem> {
    let needle = query
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(|q| q.to_lowercase());
    let mut out = Vec::new();

    for slot in vaults {
        let Some(vault) = slot.vault else {
            continue;
        };
        let snap = vault.owner_snapshot();
        for entry in snap.entries {
            if entry.policy_hints.agent_denied {
                continue;
            }
            let human_uri = SecretUri::path(
                slot.name,
                entry.group_path.clone(),
                entry.title.clone(),
                SecretField::Password,
            )
            .to_uri_string();
            let id_uri = SecretUri::id(slot.id, entry.id, SecretField::Password).to_uri_string();

            if let Some(ref q) = needle {
                let hay_title = entry.title.to_lowercase();
                let hay_path = entry.group_path.join("/").to_lowercase();
                let hay_vault = slot.name.to_lowercase();
                let hay_url = entry.url.to_lowercase();
                let hay_uri = human_uri.to_lowercase();
                if !hay_title.contains(q)
                    && !hay_path.contains(q)
                    && !hay_vault.contains(q)
                    && !hay_url.contains(q)
                    && !hay_uri.contains(q)
                {
                    continue;
                }
            }

            let mut fields = vec!["password".to_owned()];
            if !entry.username.is_empty() {
                fields.push("username".to_owned());
            }
            if !entry.url.is_empty() {
                fields.push("url".to_owned());
            }
            if entry.has_totp {
                fields.push("totp".to_owned());
            }
            for key in &entry.custom_attribute_keys {
                if !keeper_core::is_immutable_policy_attribute(key)
                    && !key.eq_ignore_ascii_case(keeper_core::POLICY_ATTR_ENV_MAP)
                {
                    fields.push(format!("attr.{key}"));
                }
            }
            for att in &entry.attachments {
                fields.push(format!("file.{}", att.name));
            }

            out.push(DiscoveredSecretItem {
                vault_id: slot.id,
                vault_name: slot.name.to_owned(),
                entry_id: entry.id,
                title: entry.title,
                group_path: entry.group_path,
                uri: human_uri,
                id_uri,
                fields,
                policy_hints: entry.policy_hints,
            });
        }
    }

    out
}

/// Fail-closed resolution of a [`SecretUri`] against `vaults`.
///
/// - Locked vaults return `VaultError::VaultLocked { vault_name }`.
/// - Duplicate titles in the same group return `VaultError::AmbiguousUri { uri, candidates }`.
/// - `agent:deny` entries and groups return `VaultError::NotFound`.
pub fn resolve_secret_uri(
    uri: &SecretUri,
    vaults: &[VaultSlot<'_>],
) -> VaultResult<ResolvedSecretEntry> {
    let uri_str = uri.to_uri_string();
    match uri {
        SecretUri::Id {
            vault_id,
            entry_id,
            field,
        } => {
            let slot = vaults
                .iter()
                .find(|v| v.id == *vault_id)
                .ok_or_else(|| VaultError::NotFound(format!("Vault {vault_id} not found.")))?;
            let Some(vault) = slot.vault else {
                return Err(VaultError::VaultLocked {
                    vault_name: slot.name.to_owned(),
                });
            };
            if vault.is_entry_agent_denied(*entry_id) {
                return Err(VaultError::NotFound(format!(
                    "Entry not found for URI '{uri_str}'."
                )));
            }
            let snap = vault.owner_snapshot();
            let entry = snap
                .entries
                .into_iter()
                .find(|e| e.id == *entry_id && !e.policy_hints.agent_denied)
                .ok_or_else(|| {
                    VaultError::NotFound(format!("Entry not found for URI '{uri_str}'."))
                })?;

            let human_uri = SecretUri::path(
                slot.name,
                entry.group_path.clone(),
                entry.title.clone(),
                field.clone(),
            )
            .to_uri_string();
            let id_uri = SecretUri::id(slot.id, entry.id, field.clone()).to_uri_string();

            Ok(ResolvedSecretEntry {
                vault_id: slot.id,
                vault_name: slot.name.to_owned(),
                entry_id: entry.id,
                title: entry.title,
                group_path: entry.group_path,
                uri: human_uri,
                id_uri,
                field: field.clone(),
                policy_hints: entry.policy_hints,
            })
        }
        SecretUri::Path {
            vault: vault_name,
            group_path,
            entry: entry_title,
            field,
        } => {
            // Exact vault name match first, then case-insensitive fallback.
            let mut matching_vaults: Vec<&VaultSlot<'_>> =
                vaults.iter().filter(|v| v.name == vault_name).collect();
            if matching_vaults.is_empty() {
                matching_vaults = vaults
                    .iter()
                    .filter(|v| v.name.eq_ignore_ascii_case(vault_name))
                    .collect();
            }
            if matching_vaults.is_empty() {
                return Err(VaultError::NotFound(format!(
                    "Vault '{vault_name}' not found."
                )));
            }
            if matching_vaults.len() > 1 {
                let mut candidates: Vec<String> = matching_vaults
                    .iter()
                    .map(|v| format!("vault '{}' ({})", v.name, v.id))
                    .collect();
                candidates.sort();
                return Err(VaultError::AmbiguousUri {
                    uri: uri_str,
                    candidates,
                });
            }

            let slot = matching_vaults[0];
            let Some(vault) = slot.vault else {
                return Err(VaultError::VaultLocked {
                    vault_name: slot.name.to_owned(),
                });
            };

            let snap = vault.owner_snapshot();
            let matches: Vec<_> = snap
                .entries
                .into_iter()
                .filter(|e| {
                    !e.policy_hints.agent_denied
                        && e.group_path == *group_path
                        && e.title == *entry_title
                })
                .collect();

            match matches.len() {
                0 => Err(VaultError::NotFound(format!(
                    "Entry not found for URI '{uri_str}'."
                ))),
                1 => {
                    let entry = matches.into_iter().next().unwrap();
                    let human_uri = SecretUri::path(
                        slot.name,
                        entry.group_path.clone(),
                        entry.title.clone(),
                        field.clone(),
                    )
                    .to_uri_string();
                    let id_uri = SecretUri::id(slot.id, entry.id, field.clone()).to_uri_string();

                    Ok(ResolvedSecretEntry {
                        vault_id: slot.id,
                        vault_name: slot.name.to_owned(),
                        entry_id: entry.id,
                        title: entry.title,
                        group_path: entry.group_path,
                        uri: human_uri,
                        id_uri,
                        field: field.clone(),
                        policy_hints: entry.policy_hints,
                    })
                }
                _ => {
                    let mut candidates: Vec<String> = matches
                        .into_iter()
                        .map(|e| SecretUri::id(slot.id, e.id, field.clone()).to_uri_string())
                        .collect();
                    candidates.sort();
                    Err(VaultError::AmbiguousUri {
                        uri: uri_str,
                        candidates,
                    })
                }
            }
        }
    }
}

/// Fail-closed resolution of both entry metadata and secret field value for a [`SecretUri`].
pub fn resolve_secret_value(
    uri: &SecretUri,
    vaults: &[VaultSlot<'_>],
) -> VaultResult<(ResolvedSecretEntry, ResolvedFieldValue)> {
    let resolved = resolve_secret_uri(uri, vaults)?;
    let slot = vaults
        .iter()
        .find(|v| v.id == resolved.vault_id)
        .ok_or_else(|| VaultError::NotFound("Vault unavailable.".to_owned()))?;
    let vault = slot.vault.ok_or_else(|| VaultError::VaultLocked {
        vault_name: slot.name.to_owned(),
    })?;

    let value = match &resolved.field {
        SecretField::Password => {
            ResolvedFieldValue::Text(vault.entry_password(resolved.entry_id)?)
        }
        SecretField::Username => {
            let snap = vault.owner_snapshot();
            let entry = snap
                .entries
                .into_iter()
                .find(|e| e.id == resolved.entry_id)
                .ok_or_else(|| VaultError::NotFound("Entry unavailable.".to_owned()))?;
            ResolvedFieldValue::Text(Zeroizing::new(entry.username))
        }
        SecretField::Url => {
            let snap = vault.owner_snapshot();
            let entry = snap
                .entries
                .into_iter()
                .find(|e| e.id == resolved.entry_id)
                .ok_or_else(|| VaultError::NotFound("Entry unavailable.".to_owned()))?;
            ResolvedFieldValue::Text(Zeroizing::new(entry.url))
        }
        SecretField::Totp => {
            let (raw, _) = vault.entry_totp_secret(resolved.entry_id)?;
            ResolvedFieldValue::Text(raw)
        }
        SecretField::Attr(name) => {
            ResolvedFieldValue::Text(vault.entry_custom_attribute(resolved.entry_id, name)?)
        }
        SecretField::File(name) => {
            ResolvedFieldValue::Bytes(vault.entry_attachment(resolved.entry_id, name)?)
        }
    };

    Ok((resolved, value))
}
