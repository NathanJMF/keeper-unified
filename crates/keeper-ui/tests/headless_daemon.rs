#[cfg(not(windows))]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use keeper_broker::ConsumerScope;
use keeper_core::protocol::{encode_ndjson_frame, REQUEST_LIMIT};
use keeper_platform::ipc::LocalTransportClient;
use keeper_platform::keyring::{InMemoryKeyring, KeyringBackend};
use keeper_platform::session::{MockSessionLockMonitor, SessionLockState};
use keeper_policy::{RuleTier, SavedRule};
use keeper_ui::{
    run_headless_daemon_until_with_overrides, HeadlessDaemonOptions, HeadlessDaemonOverrides,
    LiveVaultMode, LiveWorkspaceConfig, LiveWorkspaceService, ServiceError,
    TrustedUiInteractionDto, WorkspaceInstanceLock, WorkspaceService,
};
use keeper_vault::{CreateEntryInput, KdbxVault};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;
use uuid::Uuid;
use zeroize::Zeroizing;

const MASTER_PW: &str = "HeadlessDaemon!Pass#2026";
const ENTRY_PW: &str = "s3cr3t_Autonomous_Value!99";

fn trusted_pointer_interaction() -> TrustedUiInteractionDto {
    TrustedUiInteractionDto {
        interaction_type: Some("pointer".to_owned()),
        settle_elapsed_ms: Some(1_000),
        is_trusted: Some(true),
    }
}

fn create_kdbx4_file(path: &std::path::Path, name: &str) -> Uuid {
    let mut vault = KdbxVault::create_new(
        name,
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create test KDBX4 vault");
    let group_id = vault.create_group(None, "Ops").expect("create Ops group");
    vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "Service API Key".to_owned(),
                username: "svc-bot".to_owned(),
                url: "https://api.example.test".to_owned(),
                notes: None,
                password: Some(Zeroizing::new(ENTRY_PW.to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create test entry");
    vault.save_to_new_file(path).expect("save KDBX4 file");
    vault.root_uuid()
}

async fn send_ipc_json(endpoint: &str, payload: &Value) -> Value {
    #[cfg(windows)]
    let client: Arc<dyn LocalTransportClient> = {
        let owner_sid = keeper_platform::current_user_sid().expect("current user SID");
        Arc::new(keeper_platform::ipc::windows_pipe::WindowsNamedPipeClient {
            expected_server_sids: vec![owner_sid],
        })
    };
    #[cfg(not(windows))]
    let client: Arc<dyn LocalTransportClient> =
        Arc::new(keeper_platform::ipc::mock_pipe::UnixLocalTransportClient);

    let stream = client
        .connect(endpoint)
        .await
        .expect("connect to local IPC endpoint");
    let (read_half, mut write_half) = tokio::io::split(stream);
    let frame = encode_ndjson_frame(payload, REQUEST_LIMIT).expect("encode NDJSON frame");
    write_half.write_all(&frame).await.expect("write frame");
    write_half.flush().await.expect("flush frame");

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("IPC response timeout")
        .expect("read IPC response");
    assert!(n > 0, "expected non-empty JSON response from {endpoint}");
    serde_json::from_str(&line).expect("parse JSON response")
}

#[test]
fn workspace_instance_lock_enforces_single_instance_and_preserves_lockfile() {
    let dir = tempdir().expect("create tempdir");
    let data_dir = dir.path().join("keeper-data");
    let expected_lock = data_dir.join("keeper.lock");

    let first = WorkspaceInstanceLock::acquire(&data_dir).expect("first lock acquire succeeds");
    assert!(expected_lock.is_file(), "keeper.lock must exist while held");
    assert!(first.lock_paths().contains(&expected_lock));

    let err = match WorkspaceInstanceLock::acquire(&data_dir) {
        Ok(_) => panic!("second lock acquire must fail immediately while first lock is held"),
        Err(err) => err,
    };
    assert!(
        err.contains("already running") || err.contains("keeper.lock"),
        "unexpected contention error: {err}"
    );

    drop(first);
    assert!(
        expected_lock.is_file(),
        "keeper.lock must NEVER be unlinked on drop"
    );

    let second = WorkspaceInstanceLock::acquire(&data_dir)
        .expect("lock acquire must succeed immediately after prior guard drops");
    drop(second);
    assert!(expected_lock.is_file());
}

#[tokio::test]
async fn headless_daemon_isolated_data_dir_lifecycle_broker_consumer_and_shutdown() {
    let dir = tempdir().expect("create tempdir");
    let data_dir = dir.path().join("isolated-daemon");
    let vault_path = dir.path().join("sandbox.kdbx");
    let vault_id = create_kdbx4_file(&vault_path, "Autonomous Sandbox");

    // Verify default_connect_endpoint isolates custom data dirs on non-Windows.
    let connect_ep =
        LiveWorkspaceConfig::default_connect_endpoint(&data_dir).expect("connect endpoint");
    #[cfg(not(windows))]
    assert_eq!(
        PathBuf::from(&connect_ep),
        data_dir.join(keeper_platform::ipc::CONNECT_SOCKET_NAME),
        "non-default data_dir must isolate connect.sock inside data_dir"
    );
    #[cfg(windows)]
    assert!(
        connect_ep.starts_with(r"\\.\pipe\keeper-connect-"),
        "unexpected Windows connect endpoint: {connect_ep}"
    );

    // Pre-register the autonomous vault with auto-unlock + saved password in shared InMemoryKeyring.
    let keyring: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());
    {
        let setup_cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
        let setup_svc = LiveWorkspaceService::open_for_testing_with_backends(
            setup_cfg,
            Some(Arc::clone(&keyring)),
            Some(Arc::new(MockSessionLockMonitor::new(
                SessionLockState::Unlocked,
            ))),
            None,
        )
        .expect("open setup workspace");
        setup_svc
            .register_vault(
                Some(vault_id),
                "Autonomous Sandbox",
                vault_path.clone(),
                None,
            )
            .expect("register vault");
        setup_svc
            .unlock_vault(&vault_id.to_string(), Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock & remember password");
        setup_svc
            .set_vault_auto_unlock(&vault_id.to_string(), true)
            .await
            .expect("enable auto-unlock");
        setup_svc
            .set_vault_autonomous_mode(
                &vault_id.to_string(),
                true,
                Some(MASTER_PW.to_owned()),
                Some(trusted_pointer_interaction()),
            )
            .await
            .expect("enable autonomous sandbox");
        setup_svc
            .set_agent_paused(false)
            .await
            .expect("unpause agent access");
        setup_svc.lock_all_vaults().await.expect("lock before boot");
    }

    let (ready_tx, ready_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    #[cfg(windows)]
    let (broker_override, consumer_override) = {
        let suffix = Uuid::new_v4().simple().to_string();
        (
            Some(format!(r"\\.\pipe\keeper-test-daemon-broker-{suffix}")),
            Some(format!(r"\\.\pipe\keeper-test-daemon-consumer-{suffix}")),
        )
    };
    #[cfg(not(windows))]
    let (broker_override, consumer_override) = (None, None);

    let daemon_data_dir = data_dir.clone();
    let daemon_task = tokio::spawn(async move {
        run_headless_daemon_until_with_overrides(
            HeadlessDaemonOptions {
                data_dir: Some(daemon_data_dir),
                autonomous_only: true,
                owner_plane_disable: true,
                ..Default::default()
            },
            HeadlessDaemonOverrides {
                broker_endpoint: broker_override,
                consumer_endpoint: consumer_override,
                skip_mcp_runner: true,
                vault_mode: Some(LiveVaultMode::InProcess),
                keyring: Some(keyring),
                ready_tx: Some(ready_tx),
                ..Default::default()
            },
            shutdown_rx,
        )
        .await
    });

    let endpoints = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("daemon readiness timeout")
        .expect("daemon exited before becoming ready");

    // Lock must be actively held while the headless daemon is running.
    assert!(
        WorkspaceInstanceLock::acquire(&data_dir).is_err(),
        "WorkspaceInstanceLock must reject concurrent instance while daemon runs"
    );

    // 1) Broker IPC must respond to `next_doctor_status` with `headless_mode: true` and unlocked vault.
    let doctor = send_ipc_json(
        &endpoints.broker_endpoint,
        &json!({
            "version": 1,
            "operation": "next_doctor_status"
        }),
    )
    .await;
    assert_eq!(doctor["headless_mode"], json!(true));
    assert_eq!(doctor["agent_paused"], json!(false));
    assert_eq!(doctor["total_vault_count"], json!(1));
    assert_eq!(doctor["unlocked_vault_count"], json!(1));

    // 2) Consumer IPC must respond to `consumer_ping` with `ok: true` and `keeper_version`.
    let ping = send_ipc_json(
        &endpoints.consumer_endpoint,
        &json!({
            "version": 1,
            "op": "consumer_ping"
        }),
    )
    .await;
    assert_eq!(ping["ok"], json!(true));
    assert_eq!(ping["keeper_version"], json!(env!("CARGO_PKG_VERSION")));

    // 3) Clean shutdown must complete promptly with `Ok(())` and release the instance lock.
    shutdown_tx.send(()).expect("send shutdown signal");
    let daemon_res = tokio::time::timeout(Duration::from_secs(10), daemon_task)
        .await
        .expect("daemon shutdown timeout")
        .expect("daemon task join");
    assert_eq!(daemon_res, Ok(()));

    let reacquired = WorkspaceInstanceLock::acquire(&data_dir)
        .expect("lock must be released after clean daemon shutdown");
    drop(reacquired);
}

#[tokio::test]
async fn autonomous_only_mode_blocks_non_autonomous_vaults_and_allows_autonomous_vaults() {
    let dir = tempdir().expect("create tempdir");
    let data_dir = dir.path().join("autonomous-only-data");
    let guarded_path = dir.path().join("guarded.kdbx");
    let sandbox_path = dir.path().join("sandbox.kdbx");

    let guarded_id = create_kdbx4_file(&guarded_path, "Guarded Personal Vault");
    let sandbox_id = create_kdbx4_file(&sandbox_path, "Autonomous Agent Vault");
    let keyring: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());

    // Register & save passwords for BOTH vaults in normal mode, enabling autonomous_sandbox ONLY on sandbox.
    {
        let setup_svc = LiveWorkspaceService::open_for_testing_with_backends(
            LiveWorkspaceConfig::for_data_dir(&data_dir),
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("open setup workspace");

        setup_svc
            .register_vault(Some(guarded_id), "Guarded", guarded_path.clone(), None)
            .expect("register guarded");
        setup_svc
            .register_vault(Some(sandbox_id), "Sandbox", sandbox_path.clone(), None)
            .expect("register sandbox");

        for vid in [guarded_id, sandbox_id] {
            setup_svc
                .unlock_vault(&vid.to_string(), Some(MASTER_PW.to_owned()), true)
                .await
                .expect("unlock & save password");
            setup_svc
                .set_vault_auto_unlock(&vid.to_string(), true)
                .await
                .expect("enable auto-unlock");
        }
        setup_svc
            .set_vault_autonomous_mode(
                &sandbox_id.to_string(),
                true,
                Some(MASTER_PW.to_owned()),
                Some(trusted_pointer_interaction()),
            )
            .await
            .expect("mark sandbox autonomous");
        setup_svc.lock_all_vaults().await.expect("lock all");
    }

    // Re-open in --autonomous-only + headless_mode.
    let mut cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    cfg.autonomous_only = true;
    cfg.headless_mode = true;
    let svc = Arc::new(
        LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            Some(Arc::new(MockSessionLockMonitor::new(
                SessionLockState::Unlocked,
            ))),
            None,
        )
        .expect("open autonomous-only service"),
    );
    assert!(svc.scoped_broker().is_headless_mode());

    // Startup auto-unlock must unlock ONLY the autonomous vault and skip the guarded vault.
    svc.start_startup_auto_unlock().await;
    let vaults = svc.list_vaults().await.expect("list vaults");
    let guarded = vaults
        .iter()
        .find(|v| v.id == guarded_id.to_string())
        .expect("guarded vault present");
    let sandbox = vaults
        .iter()
        .find(|v| v.id == sandbox_id.to_string())
        .expect("sandbox vault present");
    assert!(
        guarded.locked,
        "non-autonomous vault must NOT be auto-unlocked in --autonomous-only mode"
    );
    assert!(
        !sandbox.locked,
        "autonomous vault MUST be auto-unlocked in --autonomous-only mode"
    );

    // Explicit manual unlock of a non-autonomous vault must also be refused cleanly.
    let err = svc
        .unlock_vault(&guarded_id.to_string(), Some(MASTER_PW.to_owned()), false)
        .await
        .expect_err("unlocking non-autonomous vault must fail in --autonomous-only mode");
    assert!(
        matches!(err, ServiceError::Validation(_)),
        "expected ServiceError::Validation, got: {err:?}"
    );

    // Disabling autonomous mode on an unlocked vault in --autonomous-only mode must immediately lock it.
    let updated = svc
        .set_vault_autonomous_mode(&sandbox_id.to_string(), false, None, None)
        .await
        .expect("disable autonomous mode");
    assert!(!updated.autonomous_sandbox);
    assert!(
        updated.locked,
        "disabling autonomous mode under --autonomous-only must immediately lock the vault"
    );
}

#[tokio::test]
async fn pair_consumer_propagates_scope_purges_refs_and_revokes_rules_on_exe_rotation() {
    let dir = tempdir().expect("create tempdir");
    let data_dir = dir.path().join("consumer-rotation-data");
    let vault_path = dir.path().join("vault.kdbx");
    let vault_id = create_kdbx4_file(&vault_path, "Main Vault");

    let svc = LiveWorkspaceService::open_for_testing(
        LiveWorkspaceConfig::for_data_dir(&data_dir),
        Some(Arc::new(MockSessionLockMonitor::new(
            SessionLockState::Unlocked,
        ))),
    )
    .expect("open service");
    svc.register_vault(Some(vault_id), "Main Vault", vault_path.clone(), None)
        .expect("register vault");
    svc.unlock_vault(&vault_id.to_string(), Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock vault");

    let exe_a = dir.path().join(if cfg!(windows) {
        "fishtank-a.exe"
    } else {
        "fishtank-a"
    });
    let exe_b = dir.path().join(if cfg!(windows) {
        "fishtank-b.exe"
    } else {
        "fishtank-b"
    });
    std::fs::write(&exe_a, b"stub-a").expect("write exe_a");
    std::fs::write(&exe_b, b"stub-b").expect("write exe_b");

    let first = svc
        .pair_consumer(
            &vault_id.to_string(),
            MASTER_PW.to_owned(),
            "fishtank",
            &exe_a.to_string_lossy(),
            Some(trusted_pointer_interaction()),
        )
        .await
        .expect("initial pair_consumer");
    assert_eq!(first.scope, ConsumerScope::AllVaults);

    let listed = svc.list_consumers().await.expect("list_consumers");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].consumer_id, "fishtank");
    assert_eq!(listed[0].scope, ConsumerScope::AllVaults);

    // Mint an unredeemed Tier 3 secretRef and add a saved Tier3Ref rule for `fishtank`.
    let minted = svc
        .scoped_broker()
        .secret_refs()
        .mint(
            "fishtank",
            "https://example.test",
            vault_id,
            Uuid::new_v4(),
            keeper_core::uri::SecretField::Password,
            Zeroizing::new(ENTRY_PW.as_bytes().to_vec()),
            60,
        )
        .expect("mint secretRef");
    let rule = SavedRule {
        id: Uuid::new_v4(),
        vault_uuid: vault_id,
        entry_uuid: Uuid::new_v4(),
        entry_title: "Service API Key".to_owned(),
        tier: RuleTier::Tier3Ref,
        origins: vec!["https://example.test".to_owned()],
        executable_name: None,
        consumer_id: Some("fishtank".to_owned()),
        created_at: 1_700_000_000,
        enabled: true,
    };
    let rule_id = rule.id;
    svc.scoped_broker()
        .lock_rules()
        .add_saved_rule(rule)
        .expect("add saved rule");

    // Re-pair `fishtank` with a DIFFERENT executable path -> must purge secretRef AND disable Tier3Ref rule!
    let rotated = svc
        .pair_consumer(
            &vault_id.to_string(),
            MASTER_PW.to_owned(),
            "fishtank",
            &exe_b.to_string_lossy(),
            Some(trusted_pointer_interaction()),
        )
        .await
        .expect("re-pair consumer with new exe");
    assert_eq!(rotated.scope, ConsumerScope::AllVaults);
    assert_ne!(rotated.consumer_secret, first.consumer_secret);

    assert_eq!(
        svc.scoped_broker().secret_refs().live_count(),
        0,
        "re-pairing a consumer must immediately purge live secretRefs (ref={})",
        minted.secret_ref
    );

    let saved_rules = svc.list_saved_rules().await.expect("list saved rules");
    let matching_rule = saved_rules
        .iter()
        .find(|r| r.id == rule_id.to_string())
        .expect("saved rule still present");
    assert!(
        !matching_rule.enabled,
        "rotating consumer allowed_exe_path must disable its Tier3Ref saved rules"
    );
}
