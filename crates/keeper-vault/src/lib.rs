//! KDBX 3.1/4 read/edit engine, credential revision hashing, and isolated
//! `keeper-vault-worker` subprocess coordination.

pub mod error;
pub mod kdbx;
mod kdbx_attachments;
pub mod revision;
pub mod secret;
pub mod uri_resolver;
pub mod worker;

pub use error::{VaultError, VaultResult};
pub use kdbx::{
    AttachmentMeta, CatalogEntry, CatalogGroup, CreateEntryInput, EditCommitOutcome, EntrySnapshot,
    ExportedEntryAttachment, ExportedEntryCustomData, ExportedEntryField, ExportedEntryPayload,
    FileStamp, GroupSnapshot, GroupTreeNode, KdbxVault, OwnerSnapshot, RecycleBinInfo,
    ScopedEntryListing, SshCredentials, StagedEdit, TotpSettings, UpdateEntryInput, VaultCatalog,
    VaultEditSpec, VaultReloadOutcome, DEFAULT_RELOAD_MAX_RETRIES, DEFAULT_RELOAD_RETRY_DELAY,
    MAX_FIELD_CHARS, RESPONSE_LIMIT,
};
pub use revision::{
    bytes_fingerprint, credential_revision, credential_revision_uuids, file_fingerprint,
    CREDENTIAL_REVISION_PREFIX,
};
pub use secret::{SecretBytes, SecretText};
pub use uri_resolver::{
    discover_agent_secrets, resolve_secret_uri, resolve_secret_value, DiscoveredSecretItem,
    ResolvedFieldValue, ResolvedSecretEntry, VaultSlot,
};
pub use worker::{
    resolve_worker_executable, run_worker_stdio, serve_worker_io, validate_strict_json,
    SecretPayload, SecretPurpose, UnlockInfo, VaultWorkerClient, VaultWorkerConfig, WorkerRequest,
    WorkerResponse, EDIT_LIMIT, EDIT_TIMEOUT, OWNER_TRANSFER_LIMIT, UNLOCK_TIMEOUT, WORKER_TIMEOUT,
};

/// Crate identifier for vault worker diagnostics.
pub const VAULT_CRATE_NAME: &str = "keeper-vault";

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use keepass::config::DatabaseVersion;
    use tempfile::tempdir;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::*;

    fn create_sample_vault_file(
        dir: &std::path::Path,
        filename: &str,
        password: &str,
        recycle_enabled: bool,
    ) -> (std::path::PathBuf, Uuid, Uuid) {
        let path = dir.join(filename);
        let mut vault = KdbxVault::create_new(
            "Test Vault",
            KdbxVault::fast_test_config(),
            Zeroizing::new(password.to_string()),
            None,
            recycle_enabled,
        )
        .expect("create_new");

        let work_group = vault.create_group(None, "Work").expect("create Work group");
        let entry_id = vault
            .create_entry(
                work_group,
                CreateEntryInput {
                    title: "GitHub".to_string(),
                    username: "alice".to_string(),
                    url: "https://github.com".to_string(),
                    notes: Some("primary account".to_string()),
                    password: Some(Zeroizing::new("S3cr3t!Pass#1".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .expect("create entry");
        vault.save_to_new_file(&path).expect("save_to_new_file");
        (path, work_group, entry_id)
    }

    #[test]
    fn vault_crate_smoke() {
        assert_eq!(VAULT_CRATE_NAME, "keeper-vault");
    }

    #[test]
    fn credential_revision_matches_linux_sha256_vector() {
        // Exact formula: sha256("Keeper credential-use revision v1\0" + epoch + "\0" + entry_uuid + "\0" + nonce)
        let epoch = "11111111-1111-4111-8111-111111111111";
        let entry = "22222222-2222-4222-8222-222222222222";
        let nonce = "33333333-3333-4333-8333-333333333333";

        let rev1 = credential_revision(epoch, entry, nonce);
        assert_eq!(rev1.len(), 64);
        assert!(rev1.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));

        // Known SHA-256 vector computed directly via sha2::Sha256
        use sha2::{Digest, Sha256};
        let expected = hex::encode(Sha256::digest(
            format!("Keeper credential-use revision v1\0{epoch}\0{entry}\0{nonce}").as_bytes(),
        ));
        assert_eq!(rev1, expected);

        // Typed Uuid helper normalizes uppercase to lowercase hyphenated matching Python uuid_text
        let rev_uuid = credential_revision_uuids(
            Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
            Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            Some(Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap()),
        );
        assert_eq!(rev_uuid, expected);

        // Empty nonce variant
        let rev_empty_nonce = credential_revision(epoch, entry, "");
        let rev_none_nonce = credential_revision_uuids(
            Uuid::parse_str(epoch).unwrap(),
            Uuid::parse_str(entry).unwrap(),
            None,
        );
        assert_eq!(rev_empty_nonce, rev_none_nonce);
        assert_ne!(rev_empty_nonce, rev1);
    }

    #[test]
    fn open_unlock_wrong_password_and_keyfile() {
        let dir = tempdir().unwrap();
        let kf_path = dir.path().join("test.keyx");
        std::fs::write(&kf_path, b"super-secret-keyfile-material-32").unwrap();

        let kdbx_path = dir.path().join("vault.kdbx");
        let mut vault = KdbxVault::create_new(
            "Keyfile Vault",
            KdbxVault::fast_test_config(),
            Zeroizing::new("master-pw".to_string()),
            Some(&kf_path),
            true,
        )
        .unwrap();
        let gid = vault.create_group(None, "General").unwrap();
        let eid = vault
            .create_entry(
                gid,
                CreateEntryInput {
                    title: "Bank".to_string(),
                    username: "bob".to_string(),
                    url: "https://bank.example".to_string(),
                    notes: None,
                    password: Some(Zeroizing::new("hunter2-secret".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        let fp = vault.save_to_new_file(&kdbx_path).unwrap();
        assert_eq!(fp, file_fingerprint(&kdbx_path).unwrap());

        // Wrong password rejected
        let wrong_pw = KdbxVault::open(
            &kdbx_path,
            Zeroizing::new("wrong-pw".to_string()),
            Some(&kf_path),
            false,
        );
        assert!(matches!(wrong_pw, Err(VaultError::InvalidCredentials)));

        // Missing keyfile rejected with InvalidCredentials
        let no_kf = KdbxVault::open(
            &kdbx_path,
            Zeroizing::new("master-pw".to_string()),
            None,
            false,
        );
        assert!(matches!(no_kf, Err(VaultError::InvalidCredentials)));

        // Correct password + keyfile unlocks
        let opened = KdbxVault::open(
            &kdbx_path,
            Zeroizing::new("master-pw".to_string()),
            Some(&kf_path),
            false,
        )
        .unwrap();
        assert_eq!(opened.fingerprint(), fp);
        assert_eq!(
            opened.entry_password(eid).unwrap().as_str(),
            "hunter2-secret"
        );
    }

    #[test]
    fn owner_snapshot_never_exposes_passwords_or_secrets_in_json_or_debug() {
        let dir = tempdir().unwrap();
        let (path, _gid, eid) = create_sample_vault_file(dir.path(), "secret.kdbx", "pw123", true);

        let vault =
            KdbxVault::open(&path, Zeroizing::new("pw123".to_string()), None, false).unwrap();
        let snap = vault.owner_snapshot();

        let snap_json = serde_json::to_string(&snap).unwrap();
        let snap_debug = format!("{snap:?}");
        let vault_debug = format!("{vault:?}");

        assert!(!snap_json.contains("S3cr3t!Pass#1"));
        assert!(!snap_debug.contains("S3cr3t!Pass#1"));
        assert!(!vault_debug.contains("S3cr3t!Pass#1"));
        assert!(!vault_debug.contains("pw123"));
        assert!(!snap_debug.contains("primary account")); // notes length only in Debug

        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].id, eid);
        assert_eq!(snap.entries[0].title, "GitHub");
        assert_eq!(snap.entries[0].username, "alice");
        assert_eq!(snap.entries[0].url, "https://github.com");
        assert_eq!(snap.entries[0].notes, "primary account");
        assert_eq!(snap.entries[0].group_path, vec!["Work"]);
        assert!(snap.entries[0].created.is_some());
        assert!(snap.entries[0].modified.is_some());

        // Hierarchical tree helper check
        let tree = snap.group_tree().expect("root group tree");
        assert_eq!(tree.groups.len(), 1);
        assert_eq!(tree.groups[0].name, "Work");
        assert_eq!(tree.groups[0].entry_ids, vec![eid]);

        // Password only via explicit secret-scoped API
        let pw = vault.entry_password(eid).unwrap();
        assert_eq!(pw.as_str(), "S3cr3t!Pass#1");
    }

    #[test]
    fn duplicate_uuid_detection_rejects_duplicate_entries_and_groups() {
        use keepass::db::{Entry, Group};
        use keepass::{Database, DatabaseKey};

        let dup_entry_uuid = Uuid::new_v4();
        let mut db_dup_entry = Database::new(KdbxVault::fast_test_config());
        let mut g1 = Group::new("G1");
        let mut e1 = Entry::new();
        e1.uuid = dup_entry_uuid;
        let mut e2 = Entry::new();
        e2.uuid = dup_entry_uuid;
        g1.entries.push(e1);
        g1.entries.push(e2);
        db_dup_entry.root.groups.push(g1);

        let mut raw_bytes = Vec::new();
        db_dup_entry
            .save(&mut raw_bytes, DatabaseKey::new().with_password("pw"))
            .unwrap();
        let err = KdbxVault::open_bytes(
            &raw_bytes,
            Some(Zeroizing::new("pw".to_string())),
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            VaultError::DuplicateUuid { kind: "entry", uuid } if uuid == dup_entry_uuid
        ));

        let dup_group_uuid = Uuid::new_v4();
        let mut db_dup_group = Database::new(KdbxVault::fast_test_config());
        let mut ga = Group::new("GA");
        ga.uuid = dup_group_uuid;
        let mut gb = Group::new("GB");
        gb.uuid = dup_group_uuid;
        db_dup_group.root.groups.push(ga);
        db_dup_group.root.groups.push(gb);

        let mut raw_bytes2 = Vec::new();
        db_dup_group
            .save(&mut raw_bytes2, DatabaseKey::new().with_password("pw"))
            .unwrap();
        let err2 = KdbxVault::open_bytes(
            &raw_bytes2,
            Some(Zeroizing::new("pw".to_string())),
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(
            err2,
            VaultError::DuplicateUuid { kind: "group", uuid } if uuid == dup_group_uuid
        ));
    }

    #[test]
    fn kdbx4_save_renews_seeds_and_ivs_on_every_save() {
        let dir = tempdir().unwrap();
        let (path, _gid, _eid) = create_sample_vault_file(dir.path(), "renew.kdbx", "pw", true);
        let vault = KdbxVault::open(&path, Zeroizing::new("pw".to_string()), None, true).unwrap();

        let bytes1 = vault.save_to_vec().unwrap();
        let bytes2 = vault.save_to_vec().unwrap();
        assert_ne!(bytes1, bytes2);
        assert_ne!(bytes_fingerprint(&bytes1), bytes_fingerprint(&bytes2));

        // Verify the outer KDBX4 header fields (master_seed tag=4, encryption_iv tag=7)
        // themselves changed between save 1 and save 2.
        fn extract_outer_header_field(kdbx: &[u8], wanted_tag: u8) -> Vec<u8> {
            let mut pos = 12usize; // magic (4) + format (4) + minor (2) + major (2)
            while pos + 5 <= kdbx.len() {
                let tag = kdbx[pos];
                let len = u32::from_le_bytes(kdbx[pos + 1..pos + 5].try_into().unwrap()) as usize;
                let data = &kdbx[pos + 5..pos + 5 + len];
                pos += 5 + len;
                if tag == wanted_tag {
                    return data.to_vec();
                }
                if tag == 0 {
                    break;
                }
            }
            panic!("header tag {wanted_tag} not found");
        }
        assert_ne!(
            extract_outer_header_field(&bytes1, 4),
            extract_outer_header_field(&bytes2, 4),
            "master_seed must be renewed on every KDBX4 save"
        );
        assert_ne!(
            extract_outer_header_field(&bytes1, 7),
            extract_outer_header_field(&bytes2, 7),
            "outer encryption_iv must be renewed on every KDBX4 save"
        );

        // Both bytes1 and bytes2 still decrypt cleanly with the same password
        let v1 =
            KdbxVault::open_bytes(&bytes1, Some(Zeroizing::new("pw".to_string())), None, false)
                .unwrap();
        let v2 =
            KdbxVault::open_bytes(&bytes2, Some(Zeroizing::new("pw".to_string())), None, false)
                .unwrap();
        assert_eq!(v1.owner_snapshot(), v2.owner_snapshot());
    }

    #[test]
    fn totp_settings_custom_attrs_and_ssh_credentials_never_leak_into_snapshot() {
        let dir = tempdir().unwrap();
        let (path, work_id, entry_id) =
            create_sample_vault_file(dir.path(), "totp.kdbx", "pw-totp", true);
        let mut vault =
            KdbxVault::open(&path, Zeroizing::new("pw-totp".to_string()), None, true).unwrap();

        vault
            .set_entry_custom_attribute(
                entry_id,
                "otp",
                "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256",
                true,
            )
            .unwrap();
        vault
            .set_entry_custom_attribute(entry_id, "api_token", "tok_super_secret", true)
            .unwrap();

        let ssh_entry_id = vault
            .create_entry(
                work_id,
                CreateEntryInput {
                    title: "Prod SSH".to_string(),
                    username: "deploy".to_string(),
                    url: "ssh://prod.example".to_string(),
                    notes: None,
                    password: Some(Zeroizing::new("passphrase-1".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        vault
            .set_entry_custom_attribute(
                ssh_entry_id,
                "ssh_private_key",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
                true,
            )
            .unwrap();
        vault.save().unwrap();

        let reopened =
            KdbxVault::open(&path, Zeroizing::new("pw-totp".to_string()), None, false).unwrap();
        let snap = reopened.owner_snapshot();
        let snap_json = serde_json::to_string(&snap).unwrap();

        // Snapshot MUST NOT contain TOTP seed, custom attribute secret, or SSH key/password
        assert!(!snap_json.contains("JBSWY3DPEHPK3PXP"));
        assert!(!snap_json.contains("tok_super_secret"));
        assert!(!snap_json.contains("OPENSSH PRIVATE KEY"));
        assert!(!snap_json.contains("passphrase-1"));

        let gh_row = snap.entries.iter().find(|e| e.id == entry_id).unwrap();
        assert!(gh_row.has_totp);
        let totp = gh_row.totp_settings.as_ref().unwrap();
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);
        assert_eq!(totp.algorithm, "SHA256");
        assert_eq!(gh_row.custom_attribute_keys, vec!["api_token"]);

        // Secret-scoped APIs retrieve values cleanly
        let (raw_totp, _) = reopened.entry_totp_secret(entry_id).unwrap();
        assert!(raw_totp.contains("JBSWY3DPEHPK3PXP"));
        let attr_val = reopened
            .entry_custom_attribute(entry_id, "api_token")
            .unwrap();
        assert_eq!(attr_val.as_str(), "tok_super_secret");
        assert!(reopened.entry_custom_attribute(entry_id, "otp").is_err());

        let ssh = reopened
            .ssh_credentials(ssh_entry_id, Some(entry_id), None)
            .unwrap();
        assert_eq!(ssh.username, "deploy");
        assert_eq!(ssh.password.as_str(), "passphrase-1");
        assert!(ssh
            .private_key
            .as_ref()
            .unwrap()
            .contains("OPENSSH PRIVATE KEY"));
        assert_eq!(
            ssh.sudo_password.as_ref().unwrap().as_str(),
            "S3cr3t!Pass#1"
        );
        let ssh_dbg = format!("{ssh:?}");
        assert!(!ssh_dbg.contains("passphrase-1"));
        assert!(!ssh_dbg.contains("OPENSSH PRIVATE KEY"));
        assert!(!ssh_dbg.contains("S3cr3t!Pass#1"));
    }

    #[test]
    fn crud_history_recycle_bin_and_atomic_save_roundtrip() {
        let dir = tempdir().unwrap();
        let (path, work_id, entry_id) =
            create_sample_vault_file(dir.path(), "crud.kdbx", "pw-crud", false);

        // Open with RecycleBin disabled -> recycle operations must fail
        let mut vault =
            KdbxVault::open(&path, Zeroizing::new("pw-crud".to_string()), None, true).unwrap();
        assert_eq!(vault.entry_history_count(entry_id).unwrap(), 0);
        assert!(matches!(
            vault.recycle_entry(entry_id),
            Err(VaultError::RecycleBinDisabled)
        ));
        assert!(matches!(
            vault.recycle_group(work_id),
            Err(VaultError::RecycleBinDisabled)
        ));

        // Create second group, rename it, move entry into it, update entry & replace password
        let sub_id = vault.create_group(Some(work_id), "Staging").unwrap();
        vault.rename_group(sub_id, "Production").unwrap();
        assert!(matches!(
            vault.move_group(work_id, Some(sub_id)),
            Err(VaultError::Cycle)
        ));

        vault.move_entry(entry_id, sub_id).unwrap();
        vault
            .update_entry(
                entry_id,
                UpdateEntryInput {
                    title: Some("GitHub Enterprise".to_string()),
                    username: Some("alice.corp".to_string()),
                    url: Some("https://ghe.internal".to_string()),
                    notes: Some("updated notes".to_string()),
                    password: None,
                    generate_password: false,
                },
            )
            .unwrap();
        assert_eq!(vault.entry_history_count(entry_id).unwrap(), 1);
        vault
            .replace_password(entry_id, Zeroizing::new("N3wP@ssw0rd!".to_string()))
            .unwrap();
        assert_eq!(vault.entry_history_count(entry_id).unwrap(), 2);

        let fp_after_edit = vault.save().unwrap();
        assert_eq!(fp_after_edit, file_fingerprint(&path).unwrap());

        // Reopen and verify persisted edits + history count
        let mut reopened =
            KdbxVault::open(&path, Zeroizing::new("pw-crud".to_string()), None, true).unwrap();
        assert_eq!(reopened.fingerprint(), fp_after_edit);
        assert_eq!(reopened.entry_history_count(entry_id).unwrap(), 2);
        let snap = reopened.owner_snapshot();
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].title, "GitHub Enterprise");
        assert_eq!(snap.entries[0].username, "alice.corp");
        assert_eq!(snap.entries[0].group_path, vec!["Work", "Production"]);
        assert_eq!(
            reopened.entry_password(entry_id).unwrap().as_str(),
            "N3wP@ssw0rd!"
        );

        // Enable RecycleBin and recycle entry + group
        reopened.set_recycle_bin_enabled(true).unwrap();
        reopened.recycle_entry(entry_id).unwrap();
        assert!(reopened.owner_snapshot().entries.is_empty());
        assert!(matches!(
            reopened.entry_password(entry_id),
            Err(VaultError::NotFound(_))
        ));

        reopened.recycle_group(sub_id).unwrap();
        reopened.save().unwrap();

        let reopened2 =
            KdbxVault::open(&path, Zeroizing::new("pw-crud".to_string()), None, false).unwrap();
        let snap2 = reopened2.owner_snapshot();
        assert!(snap2.recycle_bin.enabled);
        assert_eq!(snap2.groups.len(), 2); // Root + Work (Production recycled!)
        assert!(snap2.entries.is_empty());
    }

    #[test]
    fn external_file_change_detected_before_save() {
        let dir = tempdir().unwrap();
        let (path, work_id, _eid) =
            create_sample_vault_file(dir.path(), "race.kdbx", "pw-race", true);

        let mut v1 =
            KdbxVault::open(&path, Zeroizing::new("pw-race".to_string()), None, true).unwrap();
        let mut v2 =
            KdbxVault::open(&path, Zeroizing::new("pw-race".to_string()), None, true).unwrap();

        v1.create_group(None, "FromV1").unwrap();
        v1.save().unwrap();

        v2.create_group(Some(work_id), "FromV2").unwrap();
        assert!(matches!(v2.save(), Err(VaultError::VaultChanged)));
    }

    #[test]
    fn attachment_xml_scanner_parses_active_binary_refs_and_ignores_history() {
        use base64::Engine as _;
        let entry_id = Uuid::new_v4();
        let hist_id = Uuid::new_v4();
        let entry_b64 = base64::engine::general_purpose::STANDARD.encode(entry_id.as_bytes());
        let hist_b64 = base64::engine::general_purpose::STANDARD.encode(hist_id.as_bytes());

        let xml = format!(
            r#"<KeePassFile><Root><Group>
                <Entry>
                    <UUID>{entry_b64}</UUID>
                    <Binary><Key>id_ed25519</Key><Value Ref="0"/></Binary>
                    <History>
                        <Entry>
                            <UUID>{hist_b64}</UUID>
                            <Binary><Key>old_key</Key><Value Ref="1"/></Binary>
                        </Entry>
                    </History>
                </Entry>
            </Group></Root></KeePassFile>"#
        );

        let parsed = kdbx::parse_entry_binary_refs(&xml);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, entry_id);
        assert_eq!(
            parsed[0].1,
            vec![("id_ed25519".to_string(), "0".to_string())]
        );
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_and_trailing_data() {
        assert!(validate_strict_json(br#"{"a":1,"b":{"c":2}}"#, 16).is_ok());
        assert!(validate_strict_json(br#"{"a":1,"a":2}"#, 16).is_err());
        assert!(validate_strict_json(br#"{"a":{"b":1,"b":2}}"#, 16).is_err());
        assert!(validate_strict_json(br#"{"a":1} trailing"#, 16).is_err());
        assert!(validate_strict_json(br#"[[[1]]]"#, 2).is_err());
    }

    #[test]
    fn kdbx_version_type_smoke() {
        assert_eq!(DatabaseVersion::KDB4(0).to_string(), "KDBX4.0");
    }

    #[test]
    fn stdio_server_handles_all_frames_in_memory() {
        let dir = tempdir().unwrap();
        let (path, _work_id, entry_id) =
            create_sample_vault_file(dir.path(), "inmem.kdbx", "pw", true);

        let input = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            serde_json::to_string(&WorkerRequest::Ping).unwrap(),
            serde_json::to_string(&WorkerRequest::Unlock {
                database: path,
                key_file: None,
                password: Some(SecretText::new("pw")),
                writable: false,
            })
            .unwrap(),
            serde_json::to_string(&WorkerRequest::DiscoverCatalog).unwrap(),
            serde_json::to_string(&WorkerRequest::SecretForAction {
                entry_id,
                purpose: SecretPurpose::Notes,
            })
            .unwrap(),
            r#"{"operation":"ping","operation":"ping"}"#,
            serde_json::to_string(&WorkerRequest::Lock).unwrap(),
        );

        let mut output = Vec::new();
        serve_worker_io(Cursor::new(input.as_bytes()), &mut output).unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&output).unwrap().lines().collect();
        assert_eq!(lines.len(), 6);
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[0]).unwrap(),
            WorkerResponse::Ping {
                unlocked: false,
                ..
            }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[1]).unwrap(),
            WorkerResponse::Unlocked {
                writable: false,
                ..
            }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[2]).unwrap(),
            WorkerResponse::Catalog { .. }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[3]).unwrap(),
            WorkerResponse::Secret { .. }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[4]).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "invalid"
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[5]).unwrap(),
            WorkerResponse::Locked { locked: true }
        ));
    }

    #[test]
    fn kp_uri_resolution_handles_nesting_ambiguity_locked_vaults_and_agent_deny() {
        use keeper_core::uri::{PreferredTier, SecretUri};
        use std::collections::BTreeMap;

        let mut vault = KdbxVault::create_new(
            "sandbox",
            KdbxVault::fast_test_config(),
            Zeroizing::new("pw".to_string()),
            None,
            true,
        )
        .unwrap();

        let infra = vault.create_group(None, "Infra").unwrap();
        let prod = vault.create_group(Some(infra), "Prod").unwrap();
        let secret_group = vault.create_group(None, "Personal").unwrap();
        vault.set_group_agent_deny(secret_group, true).unwrap();

        let node_id = vault
            .create_entry(
                prod,
                CreateEntryInput {
                    title: "Node01".to_string(),
                    username: "root@pam".to_string(),
                    url: "https://192.0.2.10:8006".to_string(),
                    notes: None,
                    password: Some(Zeroizing::new("node-pw-1".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        vault
            .set_entry_policy_hints(
                node_id,
                Some("https://192.0.2.10:8006"),
                Some(PreferredTier::Proxy),
                Some("PVE_TOKEN=password"),
            )
            .unwrap();
        vault
            .set_entry_custom_attribute(node_id, "api_token", "tok-abc-999", true)
            .unwrap();

        // Duplicate titled entries in the same group
        let dup1 = vault
            .create_entry(
                infra,
                CreateEntryInput {
                    title: "Shared Key".to_string(),
                    username: "u1".to_string(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("pw-dup-1".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        let dup2 = vault
            .create_entry(
                infra,
                CreateEntryInput {
                    title: "Shared Key".to_string(),
                    username: "u2".to_string(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("pw-dup-2".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();

        // Denied entry in an allowed group + entry inside an agent:deny group
        let denied_entry = vault
            .create_entry(
                infra,
                CreateEntryInput {
                    title: "Master Recovery".to_string(),
                    username: "admin".to_string(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("never-agent".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        vault
            .set_entry_tags(denied_entry, vec!["agent:deny".to_string()])
            .unwrap();

        let denied_group_entry = vault
            .create_entry(
                secret_group,
                CreateEntryInput {
                    title: "Bank".to_string(),
                    username: "me".to_string(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("bank-secret".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();

        let vid = vault.root_uuid();
        let locked_id = Uuid::new_v4();
        let slots = vec![
            VaultSlot {
                id: vid,
                name: "sandbox",
                vault: Some(&vault),
            },
            VaultSlot {
                id: locked_id,
                name: "corp-locked",
                vault: None,
            },
        ];

        // 1. Nested group resolution + policy hints + custom attribute resolution
        let uri = SecretUri::parse("kp://sandbox/Infra/Prod/Node01").unwrap();
        let (resolved, val) = resolve_secret_value(&uri, &slots).unwrap();
        assert_eq!(resolved.entry_id, node_id);
        assert_eq!(val.as_str(), Some("node-pw-1"));
        assert_eq!(
            resolved.policy_hints.origins,
            vec!["https://192.0.2.10:8006/"]
        );
        assert_eq!(resolved.policy_hints.tier, Some(PreferredTier::Proxy));
        assert_eq!(
            resolved
                .policy_hints
                .env_map
                .get("PVE_TOKEN")
                .map(String::as_str),
            Some("password")
        );

        let attr_uri = SecretUri::parse("kp://sandbox/Infra/Prod/Node01#attr.api_token").unwrap();
        let (_, attr_val) = resolve_secret_value(&attr_uri, &slots).unwrap();
        assert_eq!(attr_val.as_str(), Some("tok-abc-999"));

        // 2. Duplicate titles fail closed with AmbiguousUri listing deterministic kp://id/... URIs
        let dup_uri = SecretUri::parse("kp://sandbox/Infra/Shared%20Key").unwrap();
        let dup_err = resolve_secret_uri(&dup_uri, &slots).unwrap_err();
        match dup_err {
            VaultError::AmbiguousUri { candidates, .. } => {
                assert_eq!(candidates.len(), 2);
                assert!(candidates.contains(&format!("kp://id/{vid}/{dup1}")));
                assert!(candidates.contains(&format!("kp://id/{vid}/{dup2}")));
            }
            other => panic!("expected AmbiguousUri, got {other:?}"),
        }

        // Disambiguating via kp://id/... succeeds
        let id_uri = SecretUri::parse(&format!("kp://id/{vid}/{dup2}")).unwrap();
        let (_, val2) = resolve_secret_value(&id_uri, &slots).unwrap();
        assert_eq!(val2.as_str(), Some("pw-dup-2"));

        // 3. Locked vault returns VaultLocked naming the vault
        let locked_uri = SecretUri::parse("kp://corp-locked/Ops/SSH").unwrap();
        assert!(matches!(
            resolve_secret_uri(&locked_uri, &slots),
            Err(VaultError::VaultLocked { ref vault_name }) if vault_name == "corp-locked"
        ));

        // 4. agent:deny entries & groups are strictly excluded from discovery AND resolution
        let discovered = discover_agent_secrets(&slots, None);
        assert!(!discovered.iter().any(|d| d.entry_id == denied_entry));
        assert!(!discovered.iter().any(|d| d.entry_id == denied_group_entry));
        assert!(discovered.iter().any(|d| d.entry_id == node_id));

        let catalog = vault.discover_catalog();
        assert!(!catalog.groups.iter().any(|g| g.id == secret_group));
        assert!(!catalog.entries.iter().any(|e| e.id == denied_entry));
        assert!(!catalog.entries.iter().any(|e| e.id == denied_group_entry));

        for forbidden_uri in [
            SecretUri::parse("kp://sandbox/Infra/Master%20Recovery").unwrap(),
            SecretUri::parse(&format!("kp://id/{vid}/{denied_entry}")).unwrap(),
            SecretUri::parse("kp://sandbox/Personal/Bank").unwrap(),
            SecretUri::parse(&format!("kp://id/{vid}/{denied_group_entry}")).unwrap(),
        ] {
            assert!(
                matches!(
                    resolve_secret_uri(&forbidden_uri, &slots),
                    Err(VaultError::NotFound(_))
                ),
                "expected NotFound for agent:deny URI {forbidden_uri}"
            );
        }

        // 5. Policy Integrity Invariant: Tier 4 agent create_entry & update_entry MUST reject
        //    modifying or clearing agent:deny, keeper.origins, or keeper.tier.
        for (attr_key, attr_val) in [
            (
                "keeper.origins",
                Some("https://evil.example.com".to_string()),
            ),
            ("keeper.origins", None),
            ("keeper.tier", Some("run".to_string())),
            ("keeper.tier", None),
            ("agent:deny", Some("false".to_string())),
            ("agent:deny", None),
        ] {
            let mut attrs = BTreeMap::new();
            attrs.insert(attr_key.to_string(), attr_val);
            let update_err = vault
                .apply_edit_in_memory(
                    &VaultEditSpec::UpdateEntry {
                        entry_id: node_id,
                        title: None,
                        username: None,
                        url: None,
                        notes: None,
                        password: None,
                        generate_password: false,
                        tags: None,
                        custom_attributes: Some(attrs.clone()),
                    },
                    true,
                )
                .unwrap_err();
            assert!(
                matches!(update_err, VaultError::PolicyViolation(_)),
                "expected PolicyViolation for agent update on {attr_key}, got {update_err:?}"
            );

            let create_err = vault
                .apply_edit_in_memory(
                    &VaultEditSpec::CreateEntry {
                        parent_id: infra,
                        title: "AgentCreated".to_string(),
                        username: "a".to_string(),
                        url: String::new(),
                        notes: None,
                        password: None,
                        generate_password: true,
                        tags: None,
                        custom_attributes: Some(attrs),
                    },
                    true,
                )
                .unwrap_err();
            assert!(
                matches!(create_err, VaultError::PolicyViolation(_)),
                "expected PolicyViolation for agent create on {attr_key}, got {create_err:?}"
            );
        }

        // Agent attempting to add agent:deny tag on create/update is rejected;
        // Agent attempting to touch an already-denied entry gets NotFound!
        let tag_err = vault
            .apply_edit_in_memory(
                &VaultEditSpec::UpdateEntry {
                    entry_id: node_id,
                    title: None,
                    username: None,
                    url: None,
                    notes: None,
                    password: None,
                    generate_password: false,
                    tags: Some(vec!["agent:deny".to_string()]),
                    custom_attributes: None,
                },
                true,
            )
            .unwrap_err();
        assert!(matches!(tag_err, VaultError::PolicyViolation(_)));

        let denied_edit_err = vault
            .apply_edit_in_memory(
                &VaultEditSpec::UpdateEntry {
                    entry_id: denied_entry,
                    title: Some("Hacked".to_string()),
                    username: None,
                    url: None,
                    notes: None,
                    password: None,
                    generate_password: false,
                    tags: Some(vec![]),
                    custom_attributes: None,
                },
                true,
            )
            .unwrap_err();
        assert!(matches!(denied_edit_err, VaultError::NotFound(_)));

        // Owner edit (is_agent = false) CAN update keeper.origins & tags cleanly!
        let mut owner_attrs = BTreeMap::new();
        owner_attrs.insert(
            "keeper.origins".to_string(),
            Some("https://192.0.2.10:8006, https://api.github.com".to_string()),
        );
        vault
            .apply_edit_in_memory(
                &VaultEditSpec::UpdateEntry {
                    entry_id: node_id,
                    title: None,
                    username: None,
                    url: None,
                    notes: None,
                    password: None,
                    generate_password: false,
                    tags: Some(vec!["infra".to_string()]),
                    custom_attributes: Some(owner_attrs),
                },
                false,
            )
            .expect("owner edit must succeed");
        let updated_hints = vault.entry_policy_hints(node_id).unwrap();
        assert_eq!(updated_hints.origins.len(), 2);
        assert!(updated_hints.origins_configured);
    }

    #[test]
    fn malformed_keeper_origins_sets_origins_configured_and_fails_closed() {
        let mut vault = KdbxVault::create_new(
            "Origins Fail Closed",
            KdbxVault::fast_test_config(),
            Zeroizing::new("pw".to_string()),
            None,
            true,
        )
        .unwrap();
        let group_id = vault.create_group(None, "Services").unwrap();
        let entry_id = vault
            .create_entry(
                group_id,
                CreateEntryInput {
                    title: "Broken Origins".to_string(),
                    username: "svc".to_string(),
                    url: "https://api.example.com".to_string(),
                    notes: None,
                    password: Some(Zeroizing::new("secret-1".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();

        // Bypass set_entry_policy_hints validation (simulating a vault edited in KeePassXC)
        // with an unsafe/malformed keeper.origins value where EVERY token fails validation.
        vault
            .set_entry_custom_attribute(
                entry_id,
                "keeper.origins",
                "http://evil.example.com, https://*.wildcard.example",
                false,
            )
            .unwrap();

        let hints = vault.entry_policy_hints(entry_id).unwrap();
        assert!(
            hints.origins_configured,
            "non-empty raw keeper.origins must set origins_configured=true even if all tokens fail validation"
        );
        assert!(hints.origins.is_empty());
        assert!(!hints.warnings.is_empty());
        assert!(hints.has_origin_restrictions());
        assert!(
            !hints.allows_origin("https://api.example.com:443/"),
            "malformed keeper.origins must fail closed for all destinations"
        );
    }

    #[test]
    fn worker_secret_for_action_enforces_agent_deny_and_sudo_while_owner_secret_bypasses() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("deny-worker.kdbx");
        let mut vault = KdbxVault::create_new(
            "Deny Worker Vault",
            KdbxVault::fast_test_config(),
            Zeroizing::new("pw".to_string()),
            None,
            true,
        )
        .unwrap();
        let work_id = vault.create_group(None, "Work").unwrap();
        let denied_group = vault.create_group(None, "Personal").unwrap();
        vault.set_group_agent_deny(denied_group, true).unwrap();

        let allowed_ssh = vault
            .create_entry(
                work_id,
                CreateEntryInput {
                    title: "Allowed SSH".to_string(),
                    username: "deploy".to_string(),
                    url: "ssh://host.example:22".to_string(),
                    notes: None,
                    password: Some(Zeroizing::new("ssh-pass".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        let denied_entry = vault
            .create_entry(
                work_id,
                CreateEntryInput {
                    title: "Denied Sudo".to_string(),
                    username: "root".to_string(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("root-sudo-secret".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        vault
            .set_entry_tags(denied_entry, vec!["agent:deny".to_string()])
            .unwrap();

        let denied_group_entry = vault
            .create_entry(
                denied_group,
                CreateEntryInput {
                    title: "Bank".to_string(),
                    username: "me".to_string(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("bank-pass".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();

        vault.save_to_new_file(&path).unwrap();

        let input = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            serde_json::to_string(&WorkerRequest::Unlock {
                database: path,
                key_file: None,
                password: Some(SecretText::new("pw")),
                writable: false,
            })
            .unwrap(),
            // 1. SecretForAction on tagged agent:deny entry -> error (unavailable)
            serde_json::to_string(&WorkerRequest::SecretForAction {
                entry_id: denied_entry,
                purpose: SecretPurpose::Password,
            })
            .unwrap(),
            // 2. SecretForAction on entry inside agent:deny group -> error (unavailable)
            serde_json::to_string(&WorkerRequest::SecretForAction {
                entry_id: denied_group_entry,
                purpose: SecretPurpose::Password,
            })
            .unwrap(),
            // 3. SecretForAction SshCredentials with agent:deny sudo_entry_id -> error (unavailable)
            serde_json::to_string(&WorkerRequest::SecretForAction {
                entry_id: allowed_ssh,
                purpose: SecretPurpose::SshCredentials {
                    sudo_entry_id: Some(denied_entry),
                    attachment_name: None,
                },
            })
            .unwrap(),
            // 4. OwnerSecret on tagged agent:deny entry -> succeeds!
            serde_json::to_string(&WorkerRequest::OwnerSecret {
                entry_id: denied_entry,
                purpose: SecretPurpose::Password,
            })
            .unwrap(),
            // 5. OwnerSecret on entry inside agent:deny group -> succeeds!
            serde_json::to_string(&WorkerRequest::OwnerSecret {
                entry_id: denied_group_entry,
                purpose: SecretPurpose::Password,
            })
            .unwrap(),
            serde_json::to_string(&WorkerRequest::Lock).unwrap(),
        );

        let mut output = Vec::new();
        serve_worker_io(Cursor::new(input.as_bytes()), &mut output).unwrap();
        let lines: Vec<&str> = std::str::from_utf8(&output).unwrap().lines().collect();
        assert_eq!(lines.len(), 7);
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[0]).unwrap(),
            WorkerResponse::Unlocked { .. }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[1]).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "unavailable"
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[2]).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "unavailable"
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[3]).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "unavailable"
        ));
        match serde_json::from_str::<WorkerResponse>(lines[4]).unwrap() {
            WorkerResponse::Secret {
                payload: SecretPayload::Password { password, .. },
                ..
            } => assert_eq!(password.as_str(), "root-sudo-secret"),
            other => panic!("expected OwnerSecret password for denied_entry, got {other:?}"),
        }
        match serde_json::from_str::<WorkerResponse>(lines[5]).unwrap() {
            WorkerResponse::Secret {
                payload: SecretPayload::Password { password, .. },
                ..
            } => assert_eq!(password.as_str(), "bank-pass"),
            other => panic!("expected OwnerSecret password for denied_group_entry, got {other:?}"),
        }
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[6]).unwrap(),
            WorkerResponse::Locked { locked: true }
        ));
    }

    #[test]
    fn vault_error_emits_distinct_missing_file_and_io_codes_over_worker_protocol() {
        assert_eq!(
            VaultError::MissingFile("database".into()).code(),
            "missing_file"
        );
        assert_eq!(
            VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "smb timeout"
            ))
            .code(),
            "io"
        );

        // Unlocking a missing file via stdio worker returns code "missing_file".
        let dir = tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.kdbx");
        let input = format!(
            "{}\n",
            serde_json::to_string(&WorkerRequest::Unlock {
                database: missing,
                key_file: None,
                password: Some(SecretText::new("pw")),
                writable: false,
            })
            .unwrap()
        );
        let mut output = Vec::new();
        serve_worker_io(Cursor::new(input.as_bytes()), &mut output).unwrap();
        let line = std::str::from_utf8(&output).unwrap().trim();
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(line).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "missing_file"
        ));
    }

    #[test]
    fn export_and_import_entry_preserves_secrets_totp_policy_and_attachments_round_trip() {
        let dir = tempdir().unwrap();
        let src_path = dir.path().join("source.kdbx");
        let dst_path = dir.path().join("dest.kdbx");

        let mut src = KdbxVault::create_new(
            "Source",
            KdbxVault::fast_test_config(),
            Zeroizing::new("src-pw".to_string()),
            None,
            true,
        )
        .unwrap();
        let src_group = src.create_group(None, "Personal").unwrap();
        let src_entry = src
            .create_entry(
                src_group,
                CreateEntryInput {
                    title: "GitHub Admin".to_string(),
                    username: "demo-user".to_string(),
                    url: "https://github.com".to_string(),
                    notes: Some("Keep safe".to_string()),
                    password: Some(Zeroizing::new("Sup3r!Secr3t#99".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        src.set_entry_custom_attribute(
            src_entry,
            "otp",
            "otpauth://totp/GitHub:demo-user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
            true,
        )
        .unwrap();
        src.set_entry_custom_attribute(src_entry, "api_secret", "tok_live_987654", true)
            .unwrap();
        src.set_entry_custom_attribute(
            src_entry,
            "keeper.origins",
            "https://api.github.com",
            false,
        )
        .unwrap();
        src.set_entry_tags(
            src_entry,
            vec!["agent:deny".to_string(), "infra".to_string()],
        )
        .unwrap();
        src.save_to_new_file(&src_path).unwrap();

        // Verify inherited group-level `agent:deny` is materialized onto exported tags (fail-closed)
        // AND empty custom attributes + expiry metadata survive round-trip.
        let denied_group = src.create_group(None, "Secret Group").unwrap();
        src.set_group_agent_deny(denied_group, true).unwrap();
        let inherited_entry = src
            .create_entry(
                denied_group,
                CreateEntryInput {
                    title: "Inherited Deny Entry".to_string(),
                    username: "root".to_string(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("TopSecret!".to_string())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        let inherited_export = src.export_entry(inherited_entry).unwrap();
        assert!(
            inherited_export
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("agent:deny")),
            "inherited group agent:deny must be materialized onto exported entry tags"
        );

        let mut exported = src.export_entry(src_entry).unwrap();
        exported.expires = true;
        exported.expires_at = Some(1_893_456_000);
        exported.extra_fields.push(ExportedEntryField {
            key: "empty_marker".to_string(),
            value: SecretText::new(""),
            protected: false,
        });
        let debug_str = format!("{exported:?}");
        assert!(!debug_str.contains("Sup3r!Secr3t#99"));
        assert!(!debug_str.contains("tok_live_987654"));
        assert!(!debug_str.contains("JBSWY3DPEHPK3PXP"));

        use base64::Engine as _;
        let key_bytes = b"-----BEGIN OPENSSH PRIVATE KEY-----\nfake-ed25519-key\n-----END OPENSSH PRIVATE KEY-----\n";
        exported.attachments.push(ExportedEntryAttachment {
            name: "id_ed25519".to_string(),
            data_base64: SecretText::new(
                base64::engine::general_purpose::STANDARD.encode(key_bytes),
            ),
        });

        let mut dst = KdbxVault::create_new(
            "Agent Sandbox",
            KdbxVault::fast_test_config(),
            Zeroizing::new("dst-pw".to_string()),
            None,
            true,
        )
        .unwrap();
        let dst_group = dst.create_group(None, "Imported").unwrap();
        dst.save_to_new_file(&dst_path).unwrap();

        let staged = dst
            .stage_edit(
                &VaultEditSpec::ImportEntry {
                    parent_id: dst_group,
                    payload: Box::new(exported),
                },
                false,
            )
            .unwrap();
        let outcome = staged.commit(&mut dst).unwrap();
        let new_id = outcome.id;
        assert_ne!(new_id, src_entry);
        let in_mem_entry = outcome
            .snapshot
            .entries
            .iter()
            .find(|e| e.id == new_id)
            .unwrap();
        assert!(in_mem_entry
            .custom_attribute_keys
            .iter()
            .any(|k| k == "empty_marker"));

        // Re-open destination from disk to prove full KDBX4 persistence + attachment integrity.
        let reopened =
            KdbxVault::open(&dst_path, Zeroizing::new("dst-pw".to_string()), None, false).unwrap();
        assert_eq!(
            reopened.entry_password(new_id).unwrap().as_str(),
            "Sup3r!Secr3t#99"
        );
        let (totp, _) = reopened.entry_totp_secret(new_id).unwrap();
        assert!(totp.as_str().contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            reopened
                .entry_custom_attribute(new_id, "api_secret")
                .unwrap()
                .as_str(),
            "tok_live_987654"
        );
        assert_eq!(
            reopened
                .entry_custom_attribute(new_id, "keeper.origins")
                .unwrap()
                .as_str(),
            "https://api.github.com"
        );
        assert!(reopened.is_entry_agent_denied(new_id));
        assert_eq!(
            reopened
                .entry_attachment(new_id, "id_ed25519")
                .unwrap()
                .as_slice(),
            key_bytes
        );
        let snap = reopened.owner_snapshot();
        let snap_entry = snap.entries.iter().find(|e| e.id == new_id).unwrap();
        assert_eq!(snap_entry.title, "GitHub Admin");
        assert_eq!(snap_entry.username, "demo-user");
        assert_eq!(snap_entry.group_path, vec!["Imported"]);
        assert_eq!(snap_entry.tags, vec!["agent:deny", "infra"]);
        assert_eq!(snap_entry.attachments.len(), 1);
        assert_eq!(snap_entry.attachments[0].name, "id_ed25519");
        assert!(snap_entry.expires);
        assert_eq!(snap_entry.expires_at, Some(1_893_456_000));

        // Deleting the entry with attachment from destination must compact & purge header_attachments.
        let del_staged = dst
            .stage_edit(&VaultEditSpec::DeleteEntry { entry_id: new_id }, false)
            .unwrap();
        del_staged.commit(&mut dst).unwrap();
        let raw_after_del = std::fs::read(&dst_path).unwrap();
        let db_after_del = keepass::Database::parse(
            raw_after_del.as_slice(),
            keepass::DatabaseKey::new().with_password("dst-pw"),
        )
        .unwrap();
        assert!(
            db_after_del.header_attachments.is_empty(),
            "orphaned header_attachments must be compacted on permanent entry deletion"
        );
    }

    #[test]
    fn agent_cannot_invoke_owner_entry_export_or_import_entry() {
        let dir = tempdir().unwrap();
        let (path, work_group, entry_id) =
            create_sample_vault_file(dir.path(), "guard.kdbx", "pw123", true);

        let reqs = vec![
            WorkerRequest::Unlock {
                database: path,
                key_file: None,
                password: Some(SecretText::new("pw123")),
                writable: true,
            },
            WorkerRequest::SecretForAction {
                entry_id,
                purpose: SecretPurpose::OwnerEntryExport,
            },
            WorkerRequest::OwnerSecret {
                entry_id,
                purpose: SecretPurpose::OwnerEntryExport,
            },
            WorkerRequest::AgentEdit {
                request_id: Uuid::new_v4(),
                edit: VaultEditSpec::ImportEntry {
                    parent_id: work_group,
                    payload: Box::new(ExportedEntryPayload {
                        title: "Injected".to_string(),
                        username: String::new(),
                        url: String::new(),
                        notes: String::new(),
                        password: SecretText::new("x"),
                        tags: Vec::new(),
                        expires: false,
                        expires_at: None,
                        extra_fields: Vec::new(),
                        custom_data: Vec::new(),
                        attachments: Vec::new(),
                    }),
                },
                staged: false,
            },
            WorkerRequest::Lock,
        ];

        let mut input = String::new();
        for r in &reqs {
            input.push_str(&serde_json::to_string(r).unwrap());
            input.push('\n');
        }
        let mut output = Vec::new();
        serve_worker_io(Cursor::new(input.as_bytes()), &mut output).unwrap();
        let text = std::str::from_utf8(&output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);

        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[1]).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "policy_violation"
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[2]).unwrap(),
            WorkerResponse::Secret {
                payload: SecretPayload::OwnerEntryExport(_),
                ..
            }
        ));
        assert!(matches!(
            serde_json::from_str::<WorkerResponse>(lines[3]).unwrap(),
            WorkerResponse::Error { ref code, .. } if code == "policy_violation"
        ));
    }

    #[test]
    fn create_owner_credential_in_process_and_agent_rejection() {
        let dir = tempdir().unwrap();
        let (path, _work_group, _existing_entry) =
            create_sample_vault_file(dir.path(), "owner-cred.kdbx", "pw123", true);

        let mut vault =
            KdbxVault::open(&path, Zeroizing::new("pw123".to_string()), None, true).unwrap();

        let spec = VaultEditSpec::CreateOwnerCredential {
            group_path: vec!["Business".to_string(), "Hosting".to_string()],
            title: "Cloud Hosting".to_string(),
            username: Some(SecretText::new("ops@example.com")),
            password: Some(SecretText::new("Sup3rS3cret!Pass")),
            url: Some("https://api.example.com".to_string()),
            notes: Some(SecretText::new("Staging deploy creds")),
            totp: Some(SecretText::new("JBSWY3DPEHPK3PXP")),
            extra_protected_attrs: vec![("api_key".to_string(), SecretText::new("ak_live_999"))],
            allowed_origins: vec!["https://api.example.com".to_string()],
            tier: "broker".to_string(),
        };

        // Defense-in-depth: agent edit MUST be rejected in-process.
        assert!(matches!(
            vault.stage_edit(&spec, true),
            Err(VaultError::PolicyViolation(_))
        ));

        // Owner edit succeeds atomically and creates missing groups + entry + policy hints.
        let staged = vault.stage_edit(&spec, false).unwrap();
        let outcome = staged.commit(&mut vault).unwrap();
        let entry_id = outcome.id;

        // Reopen from disk and verify every field, protection flag, and policy hint.
        let reopened =
            KdbxVault::open(&path, Zeroizing::new("pw123".to_string()), None, true).unwrap();
        let snap = reopened.owner_snapshot();
        let created = snap.entries.iter().find(|e| e.id == entry_id).unwrap();
        assert_eq!(created.group_path, vec!["Business", "Hosting"]);
        assert_eq!(created.title, "Cloud Hosting");
        assert_eq!(created.username, "ops@example.com");
        assert_eq!(created.url, "https://api.example.com");
        assert_eq!(created.notes, "Staging deploy creds");
        assert!(created.has_totp);
        assert_eq!(
            created.policy_hints.origins,
            vec!["https://api.example.com:443/"]
        );
        assert_eq!(
            created.policy_hints.tier,
            Some(keeper_core::uri::PreferredTier::Broker)
        );
        assert_eq!(
            reopened.entry_password(entry_id).unwrap().as_str(),
            "Sup3rS3cret!Pass"
        );
        assert_eq!(
            reopened
                .entry_custom_attribute(entry_id, "api_key")
                .unwrap()
                .as_str(),
            "ak_live_999"
        );
        let (totp_seed, _) = reopened.entry_totp_secret(entry_id).unwrap();
        assert_eq!(totp_seed.as_str(), "JBSWY3DPEHPK3PXP");

        // Second CreateOwnerCredential with the SAME title creates a NEW entry (never overwrites)
        // and supports otpauth:// URI stored in "otp".
        let mut vault2 = reopened;
        let spec2 = VaultEditSpec::CreateOwnerCredential {
            group_path: vec!["Business".to_string(), "Hosting".to_string()],
            title: "Cloud Hosting".to_string(),
            username: Some(SecretText::new("ops2@example.com")),
            password: Some(SecretText::new("Second!Pass99")),
            url: None,
            notes: None,
            totp: Some(SecretText::new(
                "otpauth://totp/Cloud:ops2?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
            )),
            extra_protected_attrs: Vec::new(),
            allowed_origins: vec!["https://api.example.com:8443".to_string()],
            tier: "proxy".to_string(),
        };
        let outcome2 = vault2
            .stage_edit(&spec2, false)
            .unwrap()
            .commit(&mut vault2)
            .unwrap();
        assert_ne!(outcome2.id, entry_id);
        let hosting_entries: Vec<_> = outcome2
            .snapshot
            .entries
            .iter()
            .filter(|e| e.group_path == vec!["Business", "Hosting"] && e.title == "Cloud Hosting")
            .collect();
        assert_eq!(hosting_entries.len(), 2);
        let created2 = outcome2
            .snapshot
            .entries
            .iter()
            .find(|e| e.id == outcome2.id)
            .unwrap();
        assert_eq!(
            created2.policy_hints.tier,
            Some(keeper_core::uri::PreferredTier::Proxy)
        );

        // Reject tier = "run" (CreateOwnerCredential must never enable autonomous Tier 2).
        let bad_tier = VaultEditSpec::CreateOwnerCredential {
            group_path: vec!["Work".to_string()],
            title: "Bad Tier".to_string(),
            username: None,
            password: Some(SecretText::new("pw")),
            url: None,
            notes: None,
            totp: None,
            extra_protected_attrs: Vec::new(),
            allowed_origins: vec!["https://api.example.com".to_string()],
            tier: "run".to_string(),
        };
        assert!(vault2.stage_edit(&bad_tier, false).is_err());

        // Reject invalid extra_protected_attrs (standard KDBX keys & immutable policy keys) and Recycle Bin.
        for bad_key in [
            "Password",
            "Title",
            "otp",
            "TOTP Seed",
            "keeper.origins",
            "keeper.tier",
            "agent:deny",
        ] {
            let bad_spec = VaultEditSpec::CreateOwnerCredential {
                group_path: vec!["Work".to_string()],
                title: "Bad Attr".to_string(),
                username: None,
                password: Some(SecretText::new("pw")),
                url: None,
                notes: None,
                totp: None,
                extra_protected_attrs: vec![(bad_key.to_string(), SecretText::new("val"))],
                allowed_origins: vec!["https://api.example.com".to_string()],
                tier: "proxy".to_string(),
            };
            assert!(
                vault2.stage_edit(&bad_spec, false).is_err(),
                "expected rejection for extra_protected_attrs key '{bad_key}'"
            );
        }

        let bad_recycle = VaultEditSpec::CreateOwnerCredential {
            group_path: vec!["Recycle Bin".to_string()],
            title: "In Bin".to_string(),
            username: None,
            password: Some(SecretText::new("pw")),
            url: None,
            notes: None,
            totp: None,
            extra_protected_attrs: Vec::new(),
            allowed_origins: vec!["https://api.example.com".to_string()],
            tier: "proxy".to_string(),
        };
        assert!(vault2.stage_edit(&bad_recycle, false).is_err());

        // Reject invalid TOTP seed.
        let bad_totp = VaultEditSpec::CreateOwnerCredential {
            group_path: vec!["Work".to_string()],
            title: "Bad TOTP".to_string(),
            username: None,
            password: Some(SecretText::new("pw")),
            url: None,
            notes: None,
            totp: Some(SecretText::new("not-valid-base32!@#")),
            extra_protected_attrs: Vec::new(),
            allowed_origins: vec!["https://api.example.com".to_string()],
            tier: "proxy".to_string(),
        };
        assert!(vault2.stage_edit(&bad_totp, false).is_err());
    }
}
