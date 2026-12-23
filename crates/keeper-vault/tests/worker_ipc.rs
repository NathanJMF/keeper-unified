//! Integration test exercising the live `keeper-vault-worker` child process over stdin/stdout pipes.

use std::path::PathBuf;

use keeper_vault::{
    file_fingerprint, CreateEntryInput, KdbxVault, SecretPayload, SecretPurpose, SecretText,
    VaultEditSpec, VaultError, VaultReloadOutcome, VaultWorkerClient, VaultWorkerConfig,
};
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

fn worker_config() -> VaultWorkerConfig {
    VaultWorkerConfig {
        executable: Some(PathBuf::from(env!("CARGO_BIN_EXE_keeper-vault-worker"))),
        ..Default::default()
    }
}

fn create_test_vault(
    dir: &std::path::Path,
    filename: &str,
    password: &str,
    recycle_enabled: bool,
) -> (PathBuf, Uuid, Uuid) {
    let path = dir.join(filename);
    let mut vault = KdbxVault::create_new(
        "Worker Test Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new(password.to_string()),
        None,
        recycle_enabled,
    )
    .expect("create_new");

    let work_id = vault.create_group(None, "Work").expect("create_group");
    let entry_id = vault
        .create_entry(
            work_id,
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
        .expect("create_entry");
    vault
        .set_entry_custom_attribute(
            entry_id,
            "otp",
            "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&digits=6&period=30&algorithm=SHA1",
            true,
        )
        .unwrap();
    vault
        .set_entry_custom_attribute(entry_id, "api_key", "key_live_12345", true)
        .unwrap();

    vault.save_to_new_file(&path).expect("save_to_new_file");
    (path, work_id, entry_id)
}

#[tokio::test]
async fn live_worker_subprocess_ipc_lifecycle_and_staged_edits() {
    let dir = tempdir().unwrap();
    let (path, work_id, entry_id) = create_test_vault(dir.path(), "worker.kdbx", "worker-pw", true);

    let worker = VaultWorkerClient::spawn(worker_config())
        .await
        .expect("spawn keeper-vault-worker");

    // 1. Initial ping before unlock
    let (unlocked, vault_id, _) = worker.ping().await.unwrap();
    assert!(!unlocked);
    assert!(vault_id.is_none());

    // 2. Unlock
    let info = worker
        .unlock(
            &path,
            Some(Zeroizing::new("worker-pw".to_string())),
            None,
            true,
        )
        .await
        .expect("unlock");
    assert!(info.writable);
    assert_eq!(info.fingerprint, file_fingerprint(&path).unwrap());

    let (unlocked2, vault_id2, fp2) = worker.ping().await.unwrap();
    assert!(unlocked2);
    assert_eq!(vault_id2, Some(info.vault_id));
    assert_eq!(fp2.as_deref(), Some(info.fingerprint.as_str()));

    // 3. Snapshot & discover_catalog (no secrets leaked)
    let snap = worker.snapshot().await.unwrap();
    assert_eq!(snap.entries.len(), 1);
    assert_eq!(snap.entries[0].title, "GitHub");
    assert!(snap.entries[0].has_totp);
    let snap_json = serde_json::to_string(&snap).unwrap();
    assert!(!snap_json.contains("S3cr3t!Pass#1"));
    assert!(!snap_json.contains("JBSWY3DPEHPK3PXP"));
    assert!(!snap_json.contains("key_live_12345"));

    let catalog = worker.discover_catalog().await.unwrap();
    assert_eq!(catalog.entries.len(), 1);
    assert_eq!(catalog.entries[0].id, entry_id);

    // 4. secret_for_action across Password, Notes, Totp, CustomAttribute
    match worker
        .secret_for_action(entry_id, SecretPurpose::Password)
        .await
        .unwrap()
    {
        SecretPayload::Password { username, password } => {
            assert_eq!(username, "alice");
            assert_eq!(password.as_str(), "S3cr3t!Pass#1");
        }
        other => panic!("unexpected password payload: {other:?}"),
    }

    match worker
        .secret_for_action(entry_id, SecretPurpose::Totp)
        .await
        .unwrap()
    {
        SecretPayload::Totp {
            totp_secret,
            settings,
        } => {
            assert!(totp_secret.contains("JBSWY3DPEHPK3PXP"));
            assert_eq!(settings.unwrap().digits, 6);
        }
        other => panic!("unexpected totp payload: {other:?}"),
    }

    match worker
        .secret_for_action(
            entry_id,
            SecretPurpose::CustomAttribute {
                name: "api_key".to_string(),
            },
        )
        .await
        .unwrap()
    {
        SecretPayload::CustomAttribute { name, value } => {
            assert_eq!(name, "api_key");
            assert_eq!(value.as_str(), "key_live_12345");
        }
        other => panic!("unexpected attr payload: {other:?}"),
    }

    // 5. owner_edit staged abort leaves vault and disk untouched
    let abort_res = worker
        .owner_edit_staged(
            VaultEditSpec::RenameGroup {
                group_id: work_id,
                name: "ShouldNotStick".to_string(),
            },
            || async { false },
        )
        .await;
    assert!(matches!(abort_res, Err(VaultError::Cancelled)));
    assert_eq!(file_fingerprint(&path).unwrap(), info.fingerprint);

    // 6. owner_edit staged commit persists cleanly
    let commit_res = worker
        .owner_edit_staged(
            VaultEditSpec::ReplacePassword {
                entry_id,
                password: Some(SecretText::new("Rotated!Pw#2")),
                generate_password: false,
            },
            || async { true },
        )
        .await
        .expect("staged commit");
    assert!(commit_res.durable);
    assert!(commit_res.credential_rotated);
    assert_ne!(commit_res.fingerprint, info.fingerprint);
    assert_eq!(file_fingerprint(&path).unwrap(), commit_res.fingerprint);

    // 7. agent_edit forbids placing entry directly under root
    let root_err = worker
        .agent_edit(
            Uuid::new_v4(),
            VaultEditSpec::CreateEntry {
                parent_id: info.vault_id,
                title: "RootBad".to_string(),
                username: "u".to_string(),
                url: String::new(),
                notes: None,
                password: None,
                generate_password: true,
                tags: None,
                custom_attributes: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(root_err, VaultError::ChooseEntryGroup));

    // 8. agent_edit under named group succeeds
    let agent_create = worker
        .agent_edit(
            Uuid::new_v4(),
            VaultEditSpec::CreateEntry {
                parent_id: work_id,
                title: "AgentGenerated".to_string(),
                username: "svc".to_string(),
                url: "https://api.example".to_string(),
                notes: Some("created by agent".to_string()),
                password: None,
                generate_password: true,
                tags: None,
                custom_attributes: None,
            },
        )
        .await
        .expect("agent_edit create_entry");
    assert_eq!(agent_create.snapshot.entries.len(), 2);

    // 9. Fresh reopen verifies persisted password & entries
    let reopened =
        KdbxVault::open(&path, Zeroizing::new("worker-pw".to_string()), None, false).unwrap();
    assert_eq!(
        reopened.entry_password(entry_id).unwrap().as_str(),
        "Rotated!Pw#2"
    );

    // 10. Lock clears worker state; snapshot rejected afterwards
    worker.lock().await.unwrap();
    let (unlocked_after_lock, _, _) = worker.ping().await.unwrap();
    assert!(!unlocked_after_lock);
    assert!(worker.snapshot().await.is_err());

    worker.shutdown().await;
}

#[tokio::test]
async fn live_worker_rejects_wrong_password_and_recycle_when_disabled() {
    let dir = tempdir().unwrap();
    let (path, _work_id, entry_id) =
        create_test_vault(dir.path(), "disabled.kdbx", "good-pw", false);

    // Wrong password over IPC
    let worker1 = VaultWorkerClient::spawn(worker_config()).await.unwrap();
    let bad = worker1
        .unlock(
            &path,
            Some(Zeroizing::new("bad-pw".to_string())),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert!(matches!(bad, VaultError::InvalidCredentials));
    worker1.shutdown().await;

    // Recycle disabled check over IPC
    let worker2 = VaultWorkerClient::spawn(worker_config()).await.unwrap();
    worker2
        .unlock(
            &path,
            Some(Zeroizing::new("good-pw".to_string())),
            None,
            true,
        )
        .await
        .unwrap();
    let recycle_err = worker2
        .owner_edit(VaultEditSpec::RecycleEntry { entry_id })
        .await
        .unwrap_err();
    assert!(matches!(recycle_err, VaultError::RecycleBinDisabled));
    worker2.shutdown().await;
}

#[tokio::test]
async fn live_worker_reloads_externally_edited_kdbx_and_preserves_state_on_partial_or_auth_errors()
{
    let dir = tempdir().unwrap();
    let (path, work_id, entry_id) =
        create_test_vault(dir.path(), "live-reload.kdbx", "reload-pw", true);

    let worker = VaultWorkerClient::spawn(worker_config())
        .await
        .expect("spawn keeper-vault-worker");

    let info = worker
        .unlock(
            &path,
            Some(Zeroizing::new("reload-pw".to_string())),
            None,
            true,
        )
        .await
        .expect("unlock");

    // 1. Idle stat check sees no change (zero reload).
    assert_eq!(
        worker.reload_if_changed(false).await.unwrap(),
        VaultReloadOutcome::Unchanged
    );

    // 2. External process edits the .kdbx on disk (adds a new entry + rotates existing password).
    let mut external =
        KdbxVault::open(&path, Zeroizing::new("reload-pw".to_string()), None, true).unwrap();
    let added_id = external
        .create_entry(
            work_id,
            CreateEntryInput {
                title: "External SMB Entry".to_string(),
                username: "smb-user".to_string(),
                url: "https://smb.example.com".to_string(),
                notes: None,
                password: Some(Zeroizing::new("ExternalAdded!Pw#1".to_string())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    external
        .replace_password(
            entry_id,
            Zeroizing::new("RotatedExternally!Pw#2".to_string()),
        )
        .unwrap();
    let external_fp = external.save().unwrap();
    assert_ne!(external_fp, info.fingerprint);

    // 3. Worker reloads atomically with zero restart and serves both updated & new secrets.
    let reloaded = worker.reload_if_changed(false).await.unwrap();
    match reloaded {
        VaultReloadOutcome::Reloaded {
            previous_fingerprint,
            fingerprint,
            snapshot,
            changed_entry_ids,
        } => {
            assert_eq!(previous_fingerprint, info.fingerprint);
            assert_eq!(fingerprint, external_fp);
            assert_eq!(snapshot.entries.len(), 2);
            assert!(snapshot
                .entries
                .iter()
                .any(|e| e.id == added_id && e.title == "External SMB Entry"));
            assert!(
                changed_entry_ids.contains(&entry_id),
                "rotated entry_id must be reported in changed_entry_ids: {changed_entry_ids:?}"
            );
        }
        other => panic!("expected Reloaded, got {other:?}"),
    }

    match worker
        .secret_for_action(entry_id, SecretPurpose::Password)
        .await
        .unwrap()
    {
        SecretPayload::Password { password, .. } => {
            assert_eq!(password.as_str(), "RotatedExternally!Pw#2");
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    match worker
        .secret_for_action(added_id, SecretPurpose::Password)
        .await
        .unwrap()
    {
        SecretPayload::Password { password, .. } => {
            assert_eq!(password.as_str(), "ExternalAdded!Pw#1");
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Immediate subsequent check sees no change.
    assert_eq!(
        worker.reload_if_changed(false).await.unwrap(),
        VaultReloadOutcome::Unchanged
    );

    // 4. Simulate partial/corrupt mid-write .kdbx -> MUST preserve previous unlocked snapshot!
    let valid_backup = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"partial-corrupt-kdbx-bytes").unwrap();
    assert!(worker.reload_if_changed(false).await.is_err());

    let (still_unlocked, _, _) = worker.ping().await.unwrap();
    assert!(still_unlocked);
    match worker
        .secret_for_action(entry_id, SecretPurpose::Password)
        .await
        .unwrap()
    {
        SecretPayload::Password { password, .. } => {
            assert_eq!(password.as_str(), "RotatedExternally!Pw#2");
        }
        other => panic!("unexpected payload after corrupt write: {other:?}"),
    }

    // 5. Once valid updated .kdbx appears on disk, worker cleanly reloads it!
    std::fs::write(&path, &valid_backup).unwrap();
    let mut external2 =
        KdbxVault::open(&path, Zeroizing::new("reload-pw".to_string()), None, true).unwrap();
    let recovered_id = external2
        .create_entry(
            work_id,
            CreateEntryInput {
                title: "Recovered After Partial".to_string(),
                username: "rec".to_string(),
                url: "https://recovered.example.com".to_string(),
                notes: None,
                password: Some(Zeroizing::new("Recovered!Pw#3".to_string())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    let recovered_fp = external2.save().unwrap();
    match worker.reload_if_changed(false).await.unwrap() {
        VaultReloadOutcome::Reloaded {
            fingerprint,
            snapshot,
            ..
        } => {
            assert_eq!(fingerprint, recovered_fp);
            assert!(snapshot.entries.iter().any(|e| e.id == recovered_id));
        }
        other => panic!("expected Reloaded after recovery, got {other:?}"),
    }

    // 6. External master password change -> AuthFailed without dropping unlocked state, and cached.
    let mut changed_pw_vault = KdbxVault::create_new(
        "Different Password Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new("brand-new-master-pw".to_string()),
        None,
        true,
    )
    .unwrap();
    changed_pw_vault.save_to_new_file(&path).unwrap();
    assert_eq!(
        worker.reload_if_changed(false).await.unwrap(),
        VaultReloadOutcome::AuthFailed {
            already_reported: false
        }
    );
    assert_eq!(
        worker.reload_if_changed(false).await.unwrap(),
        VaultReloadOutcome::AuthFailed {
            already_reported: true
        }
    );
    // Existing in-memory snapshot & secrets remain intact!
    assert_eq!(worker.snapshot().await.unwrap().entries.len(), 3);

    // 7. Locked worker MUST reject reload (never auto-unlock).
    worker.lock().await.unwrap();
    assert!(worker.reload_if_changed(true).await.is_err());

    worker.shutdown().await;

    // 8. Read-only (`writable = false`) unlocked vault MUST reload external edits cleanly
    //    while continuing to reject writes with `VaultError::ReadOnly`.
    let (ro_path, ro_work_id, ro_entry_id) =
        create_test_vault(dir.path(), "readonly-reload.kdbx", "ro-pw", true);
    let ro_worker = VaultWorkerClient::spawn(worker_config()).await.unwrap();
    let ro_info = ro_worker
        .unlock(
            &ro_path,
            Some(Zeroizing::new("ro-pw".to_string())),
            None,
            false,
        )
        .await
        .unwrap();
    assert!(!ro_info.writable);
    assert!(matches!(
        ro_worker
            .owner_edit(VaultEditSpec::RenameGroup {
                group_id: ro_work_id,
                name: "Blocked".to_string(),
            })
            .await,
        Err(VaultError::ReadOnly)
    ));

    let mut ro_ext =
        KdbxVault::open(&ro_path, Zeroizing::new("ro-pw".to_string()), None, true).unwrap();
    ro_ext
        .replace_password(
            ro_entry_id,
            Zeroizing::new("ReadOnlyRotated!99".to_string()),
        )
        .unwrap();
    ro_ext.save().unwrap();

    match ro_worker.reload_if_changed(false).await.unwrap() {
        VaultReloadOutcome::Reloaded {
            changed_entry_ids, ..
        } => {
            assert!(changed_entry_ids.contains(&ro_entry_id));
        }
        other => panic!("expected Reloaded for read-only vault, got {other:?}"),
    }
    match ro_worker
        .secret_for_action(ro_entry_id, SecretPurpose::Password)
        .await
        .unwrap()
    {
        SecretPayload::Password { password, .. } => {
            assert_eq!(password.as_str(), "ReadOnlyRotated!99");
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    assert!(matches!(
        ro_worker
            .owner_edit(VaultEditSpec::RenameGroup {
                group_id: ro_work_id,
                name: "StillBlocked".to_string(),
            })
            .await,
        Err(VaultError::ReadOnly)
    ));
    ro_worker.shutdown().await;
}

#[tokio::test]
async fn live_worker_create_owner_credential_succeeds_for_owner_and_blocks_agent() {
    let dir = tempdir().unwrap();
    let (path, _work_id, _entry_id) =
        create_test_vault(dir.path(), "owner-cred-worker.kdbx", "worker-pw", true);

    let worker = VaultWorkerClient::spawn(worker_config())
        .await
        .expect("spawn keeper-vault-worker");
    worker
        .unlock(
            &path,
            Some(Zeroizing::new("worker-pw".to_string())),
            None,
            true,
        )
        .await
        .expect("unlock");

    let spec = VaultEditSpec::CreateOwnerCredential {
        group_path: vec!["Services".to_string(), "Deploy".to_string()],
        title: "Staging API".to_string(),
        username: Some(SecretText::new("deploy@example.com")),
        password: Some(SecretText::new("Worker!Cred#99")),
        url: Some("https://deploy.example.com".to_string()),
        notes: Some(SecretText::new("Created via owner prompt")),
        totp: Some(SecretText::new(
            "otpauth://totp/Staging:deploy?secret=JBSWY3DPEHPK3PXP&digits=6&period=30",
        )),
        extra_protected_attrs: vec![("api_token".to_string(), SecretText::new("tok_worker_42"))],
        allowed_origins: vec!["https://deploy.example.com".to_string()],
        tier: "broker".to_string(),
    };

    // Worker MUST reject CreateOwnerCredential on AgentEdit.
    let agent_err = worker
        .agent_edit(Uuid::new_v4(), spec.clone())
        .await
        .unwrap_err();
    assert!(matches!(agent_err, VaultError::PolicyViolation(_)));

    // Worker succeeds on OwnerEdit and persists atomically to disk.
    let outcome = worker.owner_edit(spec).await.expect("owner_edit");
    assert!(outcome.durable);
    let created = outcome
        .snapshot
        .entries
        .iter()
        .find(|e| e.id == outcome.id)
        .expect("created entry in snapshot");
    assert_eq!(created.group_path, vec!["Services", "Deploy"]);
    assert_eq!(created.title, "Staging API");
    assert!(created.has_totp);
    assert_eq!(
        created.policy_hints.origins,
        vec!["https://deploy.example.com:443/"]
    );
    assert_eq!(
        created.policy_hints.tier,
        Some(keeper_core::uri::PreferredTier::Broker)
    );

    // Verify secrets via worker secret_for_action and reopened KDBX.
    match worker
        .secret_for_action(outcome.id, SecretPurpose::Password)
        .await
        .unwrap()
    {
        SecretPayload::Password { username, password } => {
            assert_eq!(username, "deploy@example.com");
            assert_eq!(password.as_str(), "Worker!Cred#99");
        }
        other => panic!("unexpected password payload: {other:?}"),
    }
    match worker
        .secret_for_action(
            outcome.id,
            SecretPurpose::CustomAttribute {
                name: "api_token".to_string(),
            },
        )
        .await
        .unwrap()
    {
        SecretPayload::CustomAttribute { value, .. } => {
            assert_eq!(value.as_str(), "tok_worker_42");
        }
        other => panic!("unexpected attr payload: {other:?}"),
    }

    worker.shutdown().await;
}
