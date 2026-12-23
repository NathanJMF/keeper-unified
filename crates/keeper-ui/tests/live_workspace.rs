use std::sync::Arc;
use std::time::Duration;

use keeper_broker::scoped::{BrokerRequestContext, CallerIdentity};
use keeper_core::totp::compute_totp;
use keeper_platform::session::{MockSessionLockMonitor, SessionLockState};
use keeper_policy::{ActivityStore, Approval, ApprovalOutcome, Attribution};
use keeper_ui::{
    is_allowed_navigation_url, AccessSettingsDto, ActivityFilter, AgentStatusDto, GrantStatus,
    LiveWorkspaceConfig, LiveWorkspaceService, ReviewDecisionInput, ReviewKind,
    ReviewSecurityError, SecretInput, ServiceError, SettingsUpdateDto, TrustedUiInteractionDto,
    WorkspaceService, DEFAULT_UPSTREAM_REPO, KEYBOARD_CONFIRM_SETTLE_DELAY_MS,
};
use keeper_vault::{CreateEntryInput, KdbxVault};
use serde_json::json;
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(not(windows))]
use keeper_core::protocol::{encode_ndjson_frame, REQUEST_LIMIT};
#[cfg(not(windows))]
use keeper_platform::ipc::mock_pipe::UnixLocalTransportClient;
#[cfg(not(windows))]
use keeper_platform::ipc::LocalTransportClient;
#[cfg(not(windows))]
use keeper_ui::start_broker_server;
#[cfg(not(windows))]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const MASTER_PW: &str = "MasterVault!Pass#2026";
const WRONG_PW: &str = "WrongAttempt!Pw#999";
const ENTRY_PW: &str = "ghp_RealVaultPass987!#";
const TOTP_SEED: &str = "JBSWY3DPEHPK3PXP";
const AGENT_TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn trusted_pointer_interaction() -> TrustedUiInteractionDto {
    TrustedUiInteractionDto {
        interaction_type: Some("pointer".to_owned()),
        settle_elapsed_ms: Some(1_000),
        is_trusted: Some(true),
    }
}

struct TempVaultFixture {
    _dir: tempfile::TempDir,
    data_dir: std::path::PathBuf,
    vault_path: std::path::PathBuf,
    vault_id: Uuid,
    group_id: Uuid,
    entry_id: Uuid,
}

fn create_temp_kdbx4_fixture() -> TempVaultFixture {
    let dir = tempdir().expect("create tempdir");
    let data_dir = dir.path().join("keeper-data");
    let vault_path = dir.path().join("work-vault.kdbx");

    let mut vault = KdbxVault::create_new(
        "Work Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create temporary KDBX4 vault");

    let group_id = vault
        .create_group(None, "Cloud")
        .expect("create Cloud group");
    let entry_id = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "GitHub Release Token".to_owned(),
                username: "release-bot".to_owned(),
                url: "https://github.com/example-org/example-app".to_owned(),
                notes: Some("Release automation credential".to_owned()),
                password: Some(Zeroizing::new(ENTRY_PW.to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create entry");
    vault
        .set_entry_custom_attribute(entry_id, "TOTP Seed", TOTP_SEED, true)
        .expect("set TOTP Seed");
    vault
        .set_entry_custom_attribute(entry_id, "TOTP Settings", "30;6", false)
        .expect("set TOTP Settings");
    vault
        .set_entry_custom_attribute(entry_id, "Environment", "production", false)
        .expect("set custom attr");
    vault
        .save_to_new_file(&vault_path)
        .expect("save KDBX4 file");

    let vault_id = vault.root_uuid();
    TempVaultFixture {
        _dir: dir,
        data_dir,
        vault_path,
        vault_id,
        group_id,
        entry_id,
    }
}

fn mouse_decision(request_id: &str, decision: &str) -> ReviewDecisionInput {
    ReviewDecisionInput {
        request_id: request_id.to_owned(),
        decision: decision.to_owned(),
        pointer_origin: true,
        is_trusted: true,
        pointer_type: "mouse".to_owned(),
        button: Some(0),
        selected_resource_ids: Vec::new(),
        owner_password: None,
    }
}

fn test_caller() -> CallerIdentity {
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata("/proc/self")
            .map(|m| m.uid() as i64)
            .unwrap_or(0);
        CallerIdentity { uid, os_sid: None }
    }
    #[cfg(windows)]
    {
        CallerIdentity::default()
    }
}

#[tokio::test]
async fn live_vault_unlock_discovery_keyring_and_zero_secret_leak_in_dtos() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");

    let summary = svc
        .register_vault(
            Some(fixture.vault_id),
            "Work Vault",
            fixture.vault_path.clone(),
            None,
        )
        .expect("register vault");
    assert!(summary.locked);
    assert!(!summary.has_saved_password);

    let vault_id_str = fixture.vault_id.to_string();
    assert!(svc
        .list_groups(&vault_id_str)
        .await
        .expect("locked list_groups")
        .is_empty());
    assert!(svc
        .list_entries(&vault_id_str, None, None)
        .await
        .expect("locked list_entries")
        .is_empty());

    // Wrong password must fail cleanly and scrub attempted secret from error text.
    let err = svc
        .unlock_vault(&vault_id_str, Some(WRONG_PW.to_owned()), false)
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, ServiceError::Validation(_)));
    assert!(!err.to_string().contains(WRONG_PW));

    // Unlock and save password in keyring.
    let unlocked = svc
        .unlock_vault(&vault_id_str, Some(MASTER_PW.to_owned()), true)
        .await
        .expect("unlock vault");
    assert!(!unlocked.locked);
    assert!(unlocked.has_saved_password);
    assert_eq!(unlocked.entry_count, 1);

    let groups = svc.list_groups(&vault_id_str).await.expect("list groups");
    assert_eq!(groups.len(), 1);
    let entries = svc
        .list_entries(
            &vault_id_str,
            Some(&fixture.group_id.to_string()),
            Some("github"),
        )
        .await
        .expect("list entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].title, "GitHub Release Token");
    assert!(entries[0].has_password);
    assert!(entries[0].has_totp);

    let detail = svc
        .get_entry_detail(&vault_id_str, &fixture.entry_id.to_string())
        .await
        .expect("get entry detail");
    assert!(detail.totp_remaining_seconds.is_some());
    assert!(detail
        .custom_attribute_keys
        .contains(&"Environment".to_owned()));

    // Ensure zero plaintext secrets ever serialize across vault/group/entry DTOs.
    let dto_dump = format!(
        "{}\n{}\n{}\n{}",
        serde_json::to_string(&unlocked).unwrap(),
        serde_json::to_string(&groups).unwrap(),
        serde_json::to_string(&entries).unwrap(),
        serde_json::to_string(&detail).unwrap(),
    );
    assert!(!dto_dump.contains(MASTER_PW));
    assert!(!dto_dump.contains(ENTRY_PW));
    assert!(!dto_dump.contains(TOTP_SEED));

    // Lock and re-unlock via saved keyring credential (no plaintext password passed).
    let locked = svc.lock_vault(&vault_id_str).await.expect("lock vault");
    assert!(locked.locked);
    let relocked_open = svc
        .unlock_vault(&vault_id_str, None, false)
        .await
        .expect("unlock from keyring");
    assert!(!relocked_open.locked);

    // Forget saved credential -> unlock(None) now requires password again.
    let forgotten = svc
        .forget_saved_password(&vault_id_str)
        .await
        .expect("forget keyring credential");
    assert!(!forgotten.has_saved_password);
    let _ = svc.lock_vault(&vault_id_str).await.expect("lock vault");
    let missing_pw_err = svc
        .unlock_vault(&vault_id_str, None, false)
        .await
        .expect_err("keyring entry removed");
    assert!(matches!(missing_pw_err, ServiceError::Validation(_)));
}

#[tokio::test]
async fn live_clipboard_privacy_flags_ttl_autoclear_and_zero_plaintext_in_receipts() {
    let fixture = create_temp_kdbx4_fixture();
    let mut cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    cfg.clipboard_ttl = Duration::from_millis(250);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");

    let vid = fixture.vault_id.to_string();
    let eid = fixture.entry_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");

    let pw_receipt = svc
        .copy_entry_password(&vid, &eid)
        .await
        .expect("copy password");
    let receipt_json = serde_json::to_string(&pw_receipt).expect("serialize receipt");
    assert!(!receipt_json.contains(ENTRY_PW));
    assert!(!receipt_json.contains(TOTP_SEED));
    assert!(svc.has_clipboard_secret());

    let clip_backend = svc
        .mock_clipboard_backend()
        .expect("mock clipboard backend");
    assert_eq!(clip_backend.current_text().as_deref(), Some(ENTRY_PW));
    // Verify Windows exclusion privacy flags: CanIncludeInClipboardHistory = 0 & Cloud = 0.
    assert_eq!(clip_backend.privacy_flags(), (true, Some(0), Some(0)));

    // Wait past short test TTL -> background timer auto-clears clipboard.
    tokio::time::sleep(Duration::from_millis(380)).await;
    assert!(!svc.has_clipboard_secret());
    assert_eq!(clip_backend.current_text(), None);

    // Copy TOTP code and assert clipboard matches computed RFC 6238 code while receipt stays clean.
    let totp_receipt = svc.copy_entry_totp(&vid, &eid).await.expect("copy totp");
    let totp_json = serde_json::to_string(&totp_receipt).expect("serialize totp receipt");
    assert!(!totp_json.contains(TOTP_SEED));
    let expected_code = compute_totp(TOTP_SEED, None).expect("compute totp");
    assert!(!totp_json.contains(expected_code.as_str()));
    assert_eq!(
        clip_backend.current_text().as_deref(),
        Some(expected_code.as_str())
    );
}

#[tokio::test]
async fn live_desktop_lock_and_session_monitor_lock_vaults_and_clear_clipboard() {
    let fixture = create_temp_kdbx4_fixture();
    let monitor = Arc::new(MockSessionLockMonitor::new(SessionLockState::Unlocked));
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(
        cfg,
        Some(Arc::clone(&monitor) as Arc<dyn keeper_platform::session::SessionLockMonitor>),
    )
    .expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");

    let vid = fixture.vault_id.to_string();
    let eid = fixture.entry_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.update_settings(SettingsUpdateDto {
        lock_on_sleep: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable lock_on_sleep");
    svc.set_agent_paused(false).await.expect("unpause agent");
    svc.copy_entry_password(&vid, &eid)
        .await
        .expect("copy password");
    assert!(svc.has_clipboard_secret());

    let locked_status: AgentStatusDto = svc.set_desktop_locked(true).await.expect("lock desktop");
    assert!(locked_status.desktop_locked);
    assert!(locked_status.agent_paused);
    assert_eq!(locked_status.unlocked_vault_count, 0);
    assert!(!svc.has_clipboard_secret());

    let copy_while_locked = svc
        .copy_entry_password(&vid, &eid)
        .await
        .expect_err("copy must fail when locked");
    assert!(matches!(copy_while_locked, ServiceError::Locked(_)));

    // Unlock desktop, re-unlock vault, then verify SessionLockMonitor transition locks everything.
    svc.set_desktop_locked(false).await.expect("unlock desktop");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("re-unlock");
    svc.copy_entry_password(&vid, &eid)
        .await
        .expect("copy password again");

    monitor.set_state(SessionLockState::Locked);
    let monitor_status = svc
        .sync_session_lock_from_monitor()
        .await
        .expect("sync session monitor");
    assert!(monitor_status.desktop_locked);
    assert_eq!(monitor_status.unlocked_vault_count, 0);
    assert!(!svc.has_clipboard_secret());
}

#[tokio::test]
async fn live_approval_queue_mouse_verification_denial_and_replay_rejection() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = Arc::new(LiveWorkspaceService::open_for_testing(cfg, None).expect("open live"));
    let approvals = svc.scoped_broker().approvals();

    // Ticket 1: test non-mouse rejection, mouse approval, and anti-replay rejection.
    let mut ticket1 = Approval::new(
        101,
        0,
        Attribution::default(),
        "Use password · HTTPS Bearer Token",
        vec!["GitHub Release Token".to_owned()],
        Some("https://api.github.com/repos/example-org/example-app/releases".to_owned()),
        Duration::from_secs(30),
    );
    ticket1.identity = "codex-runner".to_owned();
    ticket1.project = "KeeperWindows".to_owned();
    ticket1.write_once = true;

    let approvals_wait = Arc::clone(&approvals);
    let waiter1 = tokio::spawn(async move { approvals_wait.wait_async(ticket1, || true).await });
    tokio::time::sleep(Duration::from_millis(25)).await;

    let pending = svc.list_pending_reviews().await.expect("list pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, "usage:101");
    assert_eq!(pending[0].kind, ReviewKind::UsageApproval);

    svc.open_review_modal("usage:101")
        .await
        .expect("open usage modal");

    // Synthetic/untrusted and keyboard/non-mouse decisions MUST be rejected by require_mouse_decisions!
    let mut untrusted = mouse_decision("usage:101", "approve");
    untrusted.is_trusted = false;
    let untrusted_err = svc
        .submit_review_decision(untrusted)
        .await
        .expect_err("untrusted event must be rejected");
    assert!(matches!(
        untrusted_err,
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    ));

    // Premature keyboard confirmation (<750ms focus-settle delay) MUST be rejected!
    let mut premature_kb = mouse_decision("usage:101", "approve");
    premature_kb.pointer_origin = false;
    premature_kb.pointer_type = "keyboard".to_owned();
    let kb_err = svc
        .submit_review_decision(premature_kb)
        .await
        .expect_err("premature keyboard decision must be rejected");
    assert!(matches!(
        kb_err,
        ServiceError::Security(ReviewSecurityError::SettleDelayNotElapsed { .. })
    ));

    // Unsupported touch/pen pointer origins MUST also be rejected!
    let mut touch_spoof = mouse_decision("usage:101", "approve");
    touch_spoof.pointer_type = "touch".to_owned();
    let spoof_err = svc
        .submit_review_decision(touch_spoof)
        .await
        .expect_err("touch decision must be rejected");
    assert!(matches!(
        spoof_err,
        ServiceError::Security(ReviewSecurityError::NonPointerOrigin(_))
    ));

    // Authentic mouse click succeeds and resolves ApprovalQueue waiter.
    let valid_approve = mouse_decision("usage:101", "approve");
    let outcome = svc
        .submit_review_decision(valid_approve.clone())
        .await
        .expect("mouse approval succeeds");
    assert_eq!(outcome.validated.request_id, "usage:101");
    assert_eq!(
        waiter1.await.expect("join waiter1").expect("approval wait"),
        ApprovalOutcome::Approved
    );

    // Replaying the consumed decision MUST fail cleanly!
    let replay_err = svc
        .submit_review_decision(valid_approve)
        .await
        .expect_err("replay must be rejected");
    assert!(matches!(
        replay_err,
        ServiceError::Security(ReviewSecurityError::DuplicateRequestId(_))
    ));

    // Ticket 2: test mouse Denial resolves waiter to Declined.
    let mut ticket2 = Approval::new(
        102,
        0,
        Attribution::default(),
        "Run SSH Command",
        vec!["Bastion Host".to_owned()],
        Some("ssh://bastion.internal:22".to_owned()),
        Duration::from_secs(30),
    );
    ticket2.identity = "claude-code".to_owned();
    ticket2.project = "Infra".to_owned();
    let approvals_wait2 = Arc::clone(&approvals);
    let waiter2 = tokio::spawn(async move { approvals_wait2.wait_async(ticket2, || true).await });
    tokio::time::sleep(Duration::from_millis(25)).await;

    svc.open_review_modal("usage:102")
        .await
        .expect("open usage 102 modal");
    let deny_outcome = svc
        .submit_review_decision(mouse_decision("usage:102", "deny"))
        .await
        .expect("mouse deny succeeds");
    assert_eq!(deny_outcome.validated.request_id, "usage:102");
    assert_eq!(
        waiter2.await.expect("join waiter2").expect("denial wait"),
        ApprovalOutcome::Declined
    );
}

#[tokio::test]
async fn live_scoped_broker_request_routing_grant_edit_and_sqlite_activity_e2e() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = Arc::new(LiveWorkspaceService::open_for_testing(cfg, None).expect("open live"));
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock vault");
    svc.set_agent_paused(false).await.expect("unpause agent");

    // Verify Windows client setup & upstream KeeperWindows.git metadata defaults, and toggle
    // `update_entry` switch OFF (`false`) so owner review is required for agent edit requests.
    let updated_settings: AccessSettingsDto = svc
        .update_settings(SettingsUpdateDto {
            retention_days: Some(45),
            toggle_review_action: Some(("update_entry".to_owned(), false)),
            ..Default::default()
        })
        .await
        .expect("update settings");
    assert_eq!(updated_settings.retention_days, 45);
    assert!(
        updated_settings
            .review_actions
            .contains(&"update_entry".to_owned()),
        "UI switch OFF must require review (`update_entry` in review_actions)"
    );
    let update_entry_opt = updated_settings
        .action_options
        .iter()
        .find(|o| o.key == "update_entry")
        .expect("update_entry option");
    assert!(!update_entry_opt.enabled);

    // Verify `read_results` switch ON (`true`) enables auto-approve (`review_results == false`),
    // and switching it back OFF (`false`) restores owner review (`review_results == true`).
    let results_on = svc
        .update_settings(SettingsUpdateDto {
            toggle_review_action: Some(("read_results".to_owned(), true)),
            ..Default::default()
        })
        .await
        .expect("enable read_results auto-approve");
    assert!(!results_on.review_results);
    let results_off = svc
        .update_settings(SettingsUpdateDto {
            toggle_review_action: Some(("read_results".to_owned(), false)),
            ..Default::default()
        })
        .await
        .expect("disable read_results auto-approve");
    assert!(results_off.review_results);

    assert!(updated_settings.mcp_command.ends_with(if cfg!(windows) {
        "keeper-connect.exe"
    } else {
        "keeper-connect"
    }));
    assert!(updated_settings
        .vscode_mcp_json_snippet
        .contains("\"servers\""));
    assert_eq!(updated_settings.agent_clients.len(), 6);
    assert!(updated_settings
        .agent_clients
        .iter()
        .any(|c| c.key == "antigravity" && c.id == "antigravity"));
    assert_eq!(
        svc.installation_metadata().repository_url,
        DEFAULT_UPSTREAM_REPO
    );
    assert!(is_allowed_navigation_url(
        "https://tauri.localhost/index.html",
        false
    ));

    // 1. Agent submits request_access through BrokerService (same path as Named Pipe / socket).
    let caller = test_caller();
    let req_access = json!({
        "version": 1,
        "operation": "request_access",
        "token": AGENT_TOKEN,
        "request": {
            "identity": "claude-code",
            "project": "KeeperWindows",
            "items": [{
                "vault": fixture.vault_id,
                "entry": fixture.entry_id,
                "metadata": true,
                "username": true,
                "url": true,
                "notes": true,
                "edits": ["update_entry"]
            }]
        }
    });
    let enroll_resp = svc
        .broker_service()
        .dispatch(
            req_access,
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll_resp["status"], "pending");

    // 2. Owner reviews & mouse-approves the access request in LiveWorkspaceService.
    let reviews = svc.list_pending_reviews().await.expect("list pending");
    assert_eq!(reviews.len(), 1);
    let access_req = &reviews[0];
    assert_eq!(access_req.kind, ReviewKind::AccessRequest);
    assert_eq!(access_req.resources.len(), 1);
    let selected_cand = access_req.resources[0]
        .selected_candidate_id
        .clone()
        .expect("resolved candidate");

    svc.open_review_modal(&access_req.request_id)
        .await
        .expect("open access review");
    let mut approve_access = mouse_decision(&access_req.request_id, "approve");
    approve_access.selected_resource_ids = vec![selected_cand];
    svc.submit_review_decision(approve_access)
        .await
        .expect("approve access request");

    let grants = svc
        .list_grants(Some("claude-code"))
        .await
        .expect("list grants");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].status, GrantStatus::Active);

    // 3. On non-Windows, also verify real UnixLocalTransportServer IPC roundtrip via start_broker_server!
    #[cfg(not(windows))]
    {
        let running = start_broker_server(&svc).expect("start broker server");
        let client = UnixLocalTransportClient;
        let mut conn = client
            .connect(running.endpoint())
            .await
            .expect("connect to live broker server");
        let frame = encode_ndjson_frame(
            &json!({
                "version": 1,
                "operation": "access_status",
                "token": AGENT_TOKEN
            }),
            REQUEST_LIMIT,
        )
        .expect("encode request");
        conn.write_all(&frame).await.expect("write request");
        conn.flush().await.expect("flush request");

        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("read response");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("json response");
        assert_eq!(parsed["status"], "active");
        running.shutdown().await;
    }

    // 4. Agent submits a scoped update_entry edit request -> owner mouse-approves -> KDBX4 updates!
    let edit_req_id = Uuid::new_v4();
    let req_edit = json!({
        "version": 1,
        "operation": "request_edit",
        "token": AGENT_TOKEN,
        "request": {
            "id": edit_req_id,
            "operation": "update_entry",
            "vault": fixture.vault_id,
            "entry": fixture.entry_id,
            "fields": {
                "notes": "Updated via reviewed live broker flow"
            }
        }
    });
    let edit_resp = svc
        .broker_service()
        .dispatch(
            req_edit,
            BrokerRequestContext {
                caller,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(edit_resp["status"], "pending");

    let edit_reviews = svc.list_pending_reviews().await.expect("list edit review");
    let edit_item = edit_reviews
        .iter()
        .find(|r| r.kind == ReviewKind::EditRequest)
        .expect("pending edit review");
    svc.open_review_modal(&edit_item.request_id)
        .await
        .expect("open edit modal");
    svc.submit_review_decision(mouse_decision(&edit_item.request_id, "approve"))
        .await
        .expect("approve edit");

    // Verify entry notes updated inside unlocked snapshot AND persisted to the KDBX4 file on disk!
    let detail_after = svc
        .get_entry_detail(&vid, &fixture.entry_id.to_string())
        .await
        .expect("detail after edit");
    assert_eq!(detail_after.notes, "Updated via reviewed live broker flow");
    let reopened = KdbxVault::open_with_optional_key(
        &fixture.vault_path,
        Some(Zeroizing::new(MASTER_PW.to_owned())),
        None,
        false,
    )
    .expect("reopen KDBX4 file from disk");
    let disk_entry = reopened
        .owner_snapshot()
        .entries
        .into_iter()
        .find(|e| e.id == fixture.entry_id)
        .expect("entry on disk");
    assert_eq!(disk_entry.notes, "Updated via reviewed live broker flow");

    // 5. Real SQLite ActivityStore reflects enrollment, approval, and edit without secret leaks!
    let activity = svc
        .list_activity(&ActivityFilter::default())
        .await
        .expect("query SQLite activity");
    assert!(!activity.is_empty());
    let sqlite_store = ActivityStore::new(fixture.data_dir.join("activity.sqlite"));
    assert!(sqlite_store.count().expect("sqlite count") >= activity.len());
    let activity_json = serde_json::to_string(&activity).expect("serialize activity");
    assert!(!activity_json.contains(MASTER_PW));
    assert!(!activity_json.contains(ENTRY_PW));
    assert!(!activity_json.contains(TOTP_SEED));
}

#[tokio::test]
async fn live_add_and_remove_vault_persists_across_reopen() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let second_vault_path = dir.path().join("ExtraVault.kdbx");

    let mut extra_vault = KdbxVault::create_new(
        "Extra Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new("ExtraMaster!".to_owned()),
        None,
        true,
    )
    .expect("create extra KDBX4");
    extra_vault
        .save_to_new_file(&second_vault_path)
        .expect("save extra KDBX4");

    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = LiveWorkspaceService::open_with_options(
        cfg.clone(),
        keeper_ui::LiveVaultMode::InProcess,
        None,
        None,
        None,
        true,
    )
    .expect("open service");

    // Adding a missing file is rejected with Validation.
    let missing_err = svc
        .add_vault(
            None,
            dir.path()
                .join("Missing.kdbx")
                .to_string_lossy()
                .into_owned(),
            None,
        )
        .await
        .expect_err("missing db fails");
    assert!(matches!(missing_err, ServiceError::Validation(_)));

    // Adding the real .kdbx derives name when omitted.
    let added = svc
        .add_vault(None, second_vault_path.to_string_lossy().into_owned(), None)
        .await
        .expect("add vault");
    assert_eq!(added.name, "ExtraVault");
    assert!(added.locked);

    // Duplicate registration of the same file is rejected cleanly.
    let dup_err = svc
        .add_vault(
            Some("Duplicate".into()),
            second_vault_path.to_string_lossy().into_owned(),
            None,
        )
        .await
        .expect_err("duplicate fails");
    assert!(matches!(dup_err, ServiceError::Conflict(_)));

    // Unlock works on the newly added vault.
    let unlocked = svc
        .unlock_vault(&added.id, Some("ExtraMaster!".into()), false)
        .await
        .expect("unlock added vault");
    assert!(!unlocked.locked);
    assert_eq!(svc.list_vaults().await.expect("list").len(), 1);

    // Removing shuts down the unlocked session and deletes registration across reopen.
    svc.remove_vault(&added.id).await.expect("remove vault");
    assert!(svc.list_vaults().await.expect("list empty").is_empty());

    let reopened = LiveWorkspaceService::open_with_options(
        cfg,
        keeper_ui::LiveVaultMode::InProcess,
        None,
        None,
        None,
        true,
    )
    .expect("reopen service");
    assert!(reopened
        .list_vaults()
        .await
        .expect("list reopened")
        .is_empty());
}

#[tokio::test]
async fn live_desktop_unlock_preserves_manual_pause_and_resumes_when_previously_active() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");

    // Enable resume_on_desktop_unlock + lock_on_sleep.
    svc.update_settings(SettingsUpdateDto {
        resume_on_desktop_unlock: Some(true),
        lock_on_sleep: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable resume_on_desktop_unlock");

    // 1. Owner manually pauses Agent Access, locks desktop, then unlocks desktop -> MUST stay paused!
    let paused = svc.set_agent_paused(true).await.expect("manual pause");
    assert!(paused.agent_paused);

    let locked = svc.set_desktop_locked(true).await.expect("lock desktop");
    assert!(locked.desktop_locked);
    assert!(locked.agent_paused);

    let unlocked_still_paused = svc.set_desktop_locked(false).await.expect("unlock desktop");
    assert!(!unlocked_still_paused.desktop_locked);
    assert!(
        unlocked_still_paused.agent_paused,
        "desktop unlock MUST NEVER unpause Agent Access when owner manually paused it"
    );

    // 2. Owner resumes Agent Access, locks desktop (pauses immediately), then unlocks -> auto-resumes!
    let active = svc.set_agent_paused(false).await.expect("resume agent");
    assert!(!active.agent_paused);

    let locked2 = svc.set_desktop_locked(true).await.expect("lock desktop 2");
    assert!(locked2.desktop_locked);
    assert!(locked2.agent_paused);

    let unlocked_resumed = svc
        .set_desktop_locked(false)
        .await
        .expect("unlock desktop 2");
    assert!(!unlocked_resumed.desktop_locked);
    assert!(
        !unlocked_resumed.agent_paused,
        "desktop unlock should resume when resume_on_desktop_unlock is on and owner had not manually paused"
    );
}

#[tokio::test]
async fn live_ambiguous_candidates_require_explicit_selection_and_has_password_is_accurate() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("keeper-data");
    let vault_path = dir.path().join("ambig.kdbx");

    let mut vault = KdbxVault::create_new(
        "Ambiguous Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create KDBX4");
    let group_id = vault.create_group(None, "Services").expect("create group");
    let entry_with_pw = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "Shared API Key".to_owned(),
                username: "prod-user".to_owned(),
                url: "https://prod.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("ProdSecret!123".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create entry 1");
    let entry_without_pw = vault
        .create_entry(
            group_id,
            CreateEntryInput {
                title: "Shared API Key".to_owned(),
                username: "note-only-user".to_owned(),
                url: "https://staging.example.com".to_owned(),
                notes: Some("No password set on this entry".to_owned()),
                password: None,
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create entry 2");
    vault.save_to_new_file(&vault_path).expect("save vault");
    let vault_id = vault.root_uuid();

    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    svc.register_vault(Some(vault_id), "Ambiguous Vault", vault_path, None)
        .expect("register");
    let vid = vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // Verify `has_password` is true for entry_with_pw and false for entry_without_pw!
    let rows = svc
        .list_entries(&vid, None, None)
        .await
        .expect("list entries");
    let row_pw = rows
        .iter()
        .find(|r| r.id == entry_with_pw.to_string())
        .expect("row with pw");
    let row_no_pw = rows
        .iter()
        .find(|r| r.id == entry_without_pw.to_string())
        .expect("row without pw");
    assert!(row_pw.has_password);
    assert!(!row_no_pw.has_password);

    let detail_pw = svc
        .get_entry_detail(&vid, &entry_with_pw.to_string())
        .await
        .expect("detail pw");
    let detail_no_pw = svc
        .get_entry_detail(&vid, &entry_without_pw.to_string())
        .await
        .expect("detail no pw");
    assert!(detail_pw.has_password);
    assert!(!detail_no_pw.has_password);

    // Submit a label-based request matching BOTH "Shared API Key" entries.
    let resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": AGENT_TOKEN,
                "request": {
                    "identity": "antigravity",
                    "project": "KeeperWindows",
                    "items": [{
                        "label": "Shared API Key",
                        "metadata": true,
                        "username": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller: test_caller(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(resp["status"], "pending");

    let reviews = svc.list_pending_reviews().await.expect("list pending");
    assert_eq!(reviews.len(), 1);
    assert_eq!(reviews[0].resources.len(), 1);
    assert_eq!(reviews[0].resources[0].candidates.len(), 2);
    assert_eq!(
        reviews[0].resources[0].selected_candidate_id, None,
        "ambiguous candidates must NOT auto-select first candidate"
    );

    // Approving without choosing a candidate must fail validation!
    svc.open_review_modal(&reviews[0].request_id)
        .await
        .expect("open modal");
    let missing_choice = svc
        .submit_review_decision(mouse_decision(&reviews[0].request_id, "approve"))
        .await
        .expect_err("ambiguous approval without explicit choice must fail");
    assert!(matches!(missing_choice, ServiceError::Validation(_)));

    // Re-open with a fresh request or choose explicitly on a second grant to verify explicit choice works.
    let chosen_id = reviews[0].resources[0].candidates[0].id.clone();
    let token2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let resp2 = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": token2,
                "request": {
                    "identity": "codex",
                    "project": "KeeperWindows",
                    "items": [{
                        "label": "Shared API Key",
                        "metadata": true,
                        "username": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller: test_caller(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(resp2["status"], "pending");
    let reviews2 = svc.list_pending_reviews().await.expect("list pending 2");
    let second_review = reviews2
        .iter()
        .find(|r| r.identity == "codex")
        .expect("codex review");
    assert_eq!(second_review.resources[0].selected_candidate_id, None);
    svc.open_review_modal(&second_review.request_id)
        .await
        .expect("open modal 2");
    let mut approve2 = mouse_decision(&second_review.request_id, "approve");
    approve2.selected_resource_ids = vec![chosen_id];
    svc.submit_review_decision(approve2)
        .await
        .expect("explicit candidate selection approves cleanly");
}

#[tokio::test]
async fn live_access_display_statuses_and_activity_grouping_cap_and_search() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // 1. Enroll and approve an active grant, then submit a permission change -> "Permission Change Pending".
    let caller = test_caller();
    let enroll = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": AGENT_TOKEN,
                "request": {
                    "identity": "claude-code",
                    "project": "KeeperWindows",
                    "items": [{
                        "vault": fixture.vault_id,
                        "entry": fixture.entry_id,
                        "metadata": true,
                        "uses": ["https"],
                        "origins": ["https://api.github.com/"]
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll["status"], "pending");

    let reviews = svc.list_pending_reviews().await.expect("pending");
    let grant_review = &reviews[0];
    svc.open_review_modal(&grant_review.request_id)
        .await
        .expect("open");
    svc.submit_review_decision(mouse_decision(&grant_review.request_id, "approve"))
        .await
        .expect("approve");

    // Rotate credential nonce -> grant displays singular "Credential Changed".
    {
        let mut st = svc.scoped_broker().lock_state();
        st.workspace
            .registry
            .invalidate_entry_credentials(
                fixture.vault_id,
                fixture.entry_id,
                "old",
                "new",
                true,
                false,
            )
            .expect("invalidate credentials");
    }
    let stale_grants = svc.list_grants(None).await.expect("list stale grants");
    assert_eq!(stale_grants[0].display_status, "Credential Changed");

    // Re-approve credentials -> back to "Active".
    let reapproved = svc
        .reapprove_grant_credentials(&stale_grants[0].id)
        .await
        .expect("reapprove");
    assert_eq!(reapproved.display_status, "Active");

    // Submit an extension request -> "Extension Pending".
    let ext_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "extend_access",
                "token": AGENT_TOKEN,
                "days": 14
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(ext_resp["status"], "pending");
    let ext_grants = svc.list_grants(None).await.expect("list ext grants");
    assert_eq!(ext_grants[0].display_status, "Extension Pending");

    // Submit a permission change request -> "Permission Change Pending".
    let ch_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": AGENT_TOKEN,
                "request": {
                    "change_id": Uuid::new_v4(),
                    "mode": "add",
                    "items": [{
                        "vault": fixture.vault_id,
                        "entry": fixture.entry_id,
                        "metadata": true,
                        "username": true,
                        "url": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(ch_resp["status"], "pending");
    let ch_grants = svc.list_grants(None).await.expect("list ch grants");
    assert_eq!(ch_grants[0].display_status, "Permission Change Pending");

    // 2. Seed SQLite ActivityStore with workflow, edit, token, and operation events + >1000 rows
    //    to verify grouping keys, 1,000-row unfiltered cap, and destination/note/detail search!
    let store = ActivityStore::new(fixture.data_dir.join("activity.sqlite"));
    let tok_id = stale_grants[0].id.clone();
    let wf_id = Uuid::new_v4().to_string();
    let edit_id = Uuid::new_v4().to_string();
    let entry_id_str = fixture.entry_id.to_string();

    let op_ctx = Attribution {
        model: Some("claude-opus".to_owned()),
        chat: Some("Deploy".to_owned()),
        chat_id: Some("chat-1".to_owned()),
        note: Some("unique-release-note-xyz".to_owned()),
    };
    let op_event = store
        .begin(keeper_policy::BeginActivity {
            context: &op_ctx,
            action: "Use password · HTTPS Bearer Token",
            destination: Some("https://api.github.com/releases"),
            entry: Some(&entry_id_str),
            vault: Some("Work Vault"),
            vault_id: Some(&vid),
            token: Some(&tok_id),
            agent: Some("claude-code"),
            project: Some("KeeperWindows"),
            entry_title: Some("GitHub Release Token"),
            ..Default::default()
        })
        .expect("begin op");
    store
        .finish(
            op_event,
            keeper_policy::FinishActivity {
                outcome: "Succeeded",
                detail: Some("unique-detail-ok-777"),
                ..Default::default()
            },
        )
        .expect("finish op");

    let wf_event = store
        .begin(keeper_policy::BeginActivity {
            action: "Run workflow",
            agent: Some("claude-code"),
            token: Some(&tok_id),
            workflow_id: Some(&wf_id),
            workflow_step: Some("step-1"),
            ..Default::default()
        })
        .expect("begin workflow");
    store
        .finish(
            wf_event,
            keeper_policy::FinishActivity {
                outcome: "Succeeded",
                ..Default::default()
            },
        )
        .expect("finish workflow");

    store
        .begin(keeper_policy::BeginActivity {
            action: "Request edit · Update Entry",
            agent: Some("claude-code"),
            token: Some(&tok_id),
            edit_request_id: Some(&edit_id),
            ..Default::default()
        })
        .expect("begin edit");

    // Verify grouping keys!
    let dest_match = svc
        .list_activity(&ActivityFilter {
            action: Some("api.github.com/releases".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filter by destination");
    assert_eq!(dest_match.len(), 1);
    assert_eq!(
        dest_match[0].group_key,
        format!(
            "operation:{tok_id}:Use password · HTTPS Bearer Token:{vid}:{}:https://api.github.com/releases",
            fixture.entry_id
        )
    );

    let note_match = svc
        .list_activity(&ActivityFilter {
            action: Some("unique-release-note-xyz".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filter by note");
    assert_eq!(note_match.len(), 1);

    let detail_match = svc
        .list_activity(&ActivityFilter {
            outcome: Some("unique-detail-ok-777".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filter by detail");
    assert_eq!(detail_match.len(), 1);

    let all_rows = svc
        .list_activity(&ActivityFilter::default())
        .await
        .expect("list all");
    let wf_row = all_rows
        .iter()
        .find(|r| r.action == "Run workflow")
        .expect("workflow row");
    assert_eq!(wf_row.group_key, format!("workflow:{tok_id}:{wf_id}"));
    assert_eq!(wf_row.group_title, "Workflow");

    let edit_row = all_rows
        .iter()
        .find(|r| r.edit_request_id.as_deref() == Some(edit_id.as_str()))
        .expect("edit row");
    assert_eq!(edit_row.group_key, format!("edit:{tok_id}:{edit_id}"));
    assert_eq!(edit_row.group_title, "Update Entry");

    let token_row = all_rows
        .iter()
        .find(|r| r.action == "Request token")
        .expect("token row");
    assert_eq!(token_row.group_key, format!("token:{tok_id}"));
    assert_eq!(token_row.group_title, "Access token");

    // Insert 1,010 additional rows -> unfiltered query caps at 1,000, filtered query finds older row!
    for i in 0..1_010 {
        let bulk_ctx = Attribution {
            chat_id: Some("chat-bulk".to_owned()),
            note: Some(format!("bulk-row-{i}")),
            ..Default::default()
        };
        let id = store
            .begin(keeper_policy::BeginActivity {
                context: &bulk_ctx,
                action: "Discover resources",
                ..Default::default()
            })
            .expect("begin bulk");
        store
            .finish(
                id,
                keeper_policy::FinishActivity {
                    outcome: "Succeeded",
                    ..Default::default()
                },
            )
            .expect("finish bulk");
    }
    let capped = svc
        .list_activity(&ActivityFilter::default())
        .await
        .expect("capped unfiltered");
    assert_eq!(capped.len(), 1_000);

    // Older row beyond the 1,000 cap is STILL found when a filter is supplied!
    let found_older = svc
        .list_activity(&ActivityFilter {
            action: Some("unique-release-note-xyz".to_owned()),
            ..Default::default()
        })
        .await
        .expect("filtered beyond cap");
    assert_eq!(found_older.len(), 1);
}

#[tokio::test]
async fn owner_vault_entry_and_group_crud_persists_to_kdbx() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    let vid = fixture.vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");

    // 1. Create group
    let created_group = svc
        .create_group(keeper_ui::CreateGroupInput {
            vault_id: vid.clone(),
            parent_id: None,
            name: "Owner Created Folder".to_owned(),
        })
        .await
        .expect("create group");
    assert_eq!(created_group.name, "Owner Created Folder");

    // 2. Create entry with generated password inside new folder
    let created = svc
        .create_entry(keeper_ui::CreateEntryInput {
            vault_id: vid.clone(),
            group_id: created_group.id.clone(),
            title: "Owner Service Credential".to_owned(),
            username: "owner-svc".to_owned(),
            url: "https://svc.internal.example".to_owned(),
            notes: "Created via desktop UI".to_owned(),
            password: None,
            generate_password: true,
            agent_denied: None,
            keeper_origins: None,
            keeper_tier: None,
            keeper_env_map: None,
        })
        .await
        .expect("create entry");
    assert_eq!(created.title, "Owner Service Credential");
    assert_eq!(created.username, "owner-svc");
    assert!(created.has_password);

    // 3. Update entry title + rotate password
    let updated = svc
        .update_entry(keeper_ui::UpdateEntryInput {
            vault_id: vid.clone(),
            entry_id: created.id.clone(),
            group_id: Some(created_group.id.clone()),
            title: Some("Owner Service Credential v2".to_owned()),
            username: Some("owner-svc-v2".to_owned()),
            url: Some("https://svc2.internal.example".to_owned()),
            notes: Some("Updated notes".to_owned()),
            password: Some(keeper_ui::SecretInput::new("Manual!Pass#987")),
            generate_password: false,
            agent_denied: None,
            keeper_origins: None,
            keeper_tier: None,
            keeper_env_map: None,
        })
        .await
        .expect("update entry");
    assert_eq!(updated.title, "Owner Service Credential v2");
    assert_eq!(updated.username, "owner-svc-v2");
    assert!(updated.has_password);

    // 4. Verify persisted on disk by reopening the KDBX file directly!
    let reopened_kdbx = KdbxVault::open_with_optional_key(
        &fixture.vault_path,
        Some(Zeroizing::new(MASTER_PW.to_owned())),
        None,
        true,
    )
    .expect("reopen persisted kdbx");
    let entry_uuid = Uuid::parse_str(&updated.id).expect("uuid");
    let secret = reopened_kdbx
        .entry_password(entry_uuid)
        .expect("read persisted password");
    assert_eq!(secret.as_str(), "Manual!Pass#987");

    // 5. Delete entry and group
    svc.delete_entry(&vid, &updated.id)
        .await
        .expect("delete entry");
    let remaining = svc.list_entries(&vid, None, None).await.expect("list");
    assert!(!remaining.iter().any(|e| e.id == updated.id));

    svc.delete_group(&vid, &created_group.id)
        .await
        .expect("delete group");
}

#[tokio::test]
async fn all_auto_approve_settings_enabled_produces_zero_popups() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    let vid = fixture.vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // Turn ON every auto-approve toggle via the exact same `update_settings` path as SettingsModal.
    let current = svc.get_settings().await.expect("get settings");
    svc.update_settings(SettingsUpdateDto {
        request_popups: Some(true),
        review_usage: Some(false),
        token_auto_approval_acknowledged: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable master + acknowledge");
    for opt in &current.action_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_review_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable action auto-approve");
    }
    for opt in &current.guest_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_guest_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable guest auto-approve");
    }
    for opt in &current.scoped_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_scoped_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable scoped auto-approve");
    }
    for key in keeper_ui::TOKEN_DANGER_KEYS {
        svc.update_settings(SettingsUpdateDto {
            toggle_token_danger: Some((key.to_owned(), true)),
            ..Default::default()
        })
        .await
        .expect("enable token danger auto-approve");
    }

    let updated_settings = svc.get_settings().await.expect("reload settings");
    assert!(!updated_settings.review_usage);
    assert!(updated_settings.action_options.iter().all(|o| o.enabled));
    assert!(updated_settings.guest_options.iter().all(|o| o.enabled));
    assert!(updated_settings
        .scoped_options
        .iter()
        .all(|o| o.enabled && o.available));
    assert!(updated_settings.token_auto_approval_acknowledged);
    assert!(updated_settings
        .token_danger_options
        .iter()
        .all(|o| o.enabled));

    let caller = CallerIdentity {
        uid: 1000,
        os_sid: Some("S-1-5-21-1000-2000-3000-1001".to_owned()),
    };
    let bearer = "a".repeat(64);
    let entry_id = fixture.entry_id.to_string();

    // 1. Request new token with credential uses -> auto-approved, zero pending reviews!
    let enroll_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "request_access",
                "token": bearer,
                "request": {
                    "identity": "auto-agent",
                    "project": "KeeperWindows",
                    "items": [{
                        "vault": vid,
                        "entry": entry_id,
                        "metadata": true,
                        "username": true,
                        "uses": ["https", "https_results", "ssh_exec"],
                        "origins": ["https://api.github.com", "ssh://bastion.internal:22"]
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll_resp["status"], "active");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());

    // 2. Permission change (add mode) -> auto-approved, zero pending reviews!
    let change_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "request_access",
                "token": bearer,
                "request": {
                    "mode": "add",
                    "change_id": Uuid::new_v4().to_string(),
                    "items": [{
                        "vault": vid,
                        "entry": entry_id,
                        "metadata": true,
                        "url": true,
                        "notes": true
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(change_resp["status"], "active", "change_resp={change_resp}");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());

    // 3. Extend access beyond default lifespan (30 days > default 3 days) -> auto-approved!
    let extend_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "extend_access",
                "token": bearer,
                "days": 30,
                "extension_id": Uuid::new_v4().to_string()
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(extend_resp["status"], "active", "extend_resp={extend_resp}");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());

    // 4. List vaults & list entries -> auto-approved, zero pending reviews!
    let vaults_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "list_vaults",
                "token": bearer
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(vaults_resp["vaults"].as_array().map(Vec::len), Some(1));

    let entries_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "list_entries",
                "token": bearer,
                "vault": vid,
                "fields": ["username", "url"]
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(entries_resp["entries"].as_array().map(Vec::len), Some(1));

    // 5. Unscoped vault edit (create_entry with generate_password) -> auto-applied, zero pending reviews!
    let edit_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "create_entry",
                    "vault": vid,
                    "parent": fixture.group_id.to_string(),
                    "fields": {
                        "title": "Auto-Approved Agent Entry",
                        "username": "bot"
                    },
                    "password_source": "generate"
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(edit_resp["status"], "applied", "edit_resp={edit_resp}");
    assert!(svc
        .list_pending_reviews()
        .await
        .expect("pending")
        .is_empty());
}

#[tokio::test]
async fn live_agent_vault_edits_notify_ui_subscribers_and_update_views_immediately() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Passwords",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // Enable auto-approve for tokens and unscoped/scoped edits (matching the reported workflow
    // where approved agent edits apply immediately without queueing a review modal).
    svc.update_settings(SettingsUpdateDto {
        review_usage: Some(false),
        token_auto_approval_acknowledged: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable auto-approve");
    for key in ["auto_approve_tokens", "auto_approve_unscoped_edits"] {
        svc.update_settings(SettingsUpdateDto {
            toggle_token_danger: Some((key.to_owned(), true)),
            ..Default::default()
        })
        .await
        .expect("enable token danger auto-approve");
    }
    let current_settings = svc.get_settings().await.expect("get settings");
    for opt in &current_settings.scoped_options {
        svc.update_settings(SettingsUpdateDto {
            toggle_scoped_action: Some((opt.key.clone(), true)),
            ..Default::default()
        })
        .await
        .expect("enable scoped auto-approve");
    }

    let caller = test_caller();
    let bearer = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let enroll = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": bearer,
                "request": {
                    "identity": "builder-agent",
                    "project": "BuilderHubDojo",
                    "items": [{
                        "vault": vid,
                        "entry": fixture.entry_id.to_string(),
                        "metadata": true,
                        "edits": ["update_entry", "move_entry", "recycle_entry", "replace_password"]
                    }]
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(enroll["status"], "active", "enroll={enroll}");

    let mut change_rx = svc
        .subscribe_state_changes()
        .expect("LiveWorkspaceService exposes change receiver");
    let _ = *change_rx.borrow_and_update();

    let status_before = svc.get_status().await.expect("status before");
    let rev_before = svc.state_revision();

    // Read-only discover must NOT spuriously bump state_revision.
    let discover_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "discover",
                "token": bearer
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert!(
        discover_resp.get("error").is_none(),
        "discover={discover_resp}"
    );
    assert_eq!(svc.state_revision(), rev_before);
    assert!(!change_rx.has_changed().expect("watch open"));

    // 1. Agent creates group "Ronin Games" under Root.
    let create_group_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "create_group",
                    "vault": vid,
                    "parent": fixture.vault_id.to_string(),
                    "fields": {
                        "name": "Ronin Games"
                    }
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        create_group_resp["status"], "applied",
        "create_group_resp={create_group_resp}"
    );
    let ronin_group_id = create_group_resp["result"]
        .as_str()
        .expect("new group id")
        .to_owned();

    // Status counters did NOT change (still 0 pending, same active token count), yet
    // state_revision MUST advance and wake subscribe_state_changes() immediately!
    let status_after_group = svc.get_status().await.expect("status after group");
    assert_eq!(
        status_after_group.pending_count,
        status_before.pending_count
    );
    assert_eq!(
        status_after_group.active_token_count,
        status_before.active_token_count
    );
    assert!(change_rx
        .has_changed()
        .expect("watch changed after create_group"));
    let rev_after_group = *change_rx.borrow_and_update();
    assert!(rev_after_group > rev_before);

    let groups = svc.list_groups(&vid).await.expect("list groups");
    assert!(
        groups
            .iter()
            .any(|g| g.id == ronin_group_id && g.name == "Ronin Games"),
        "list_groups should immediately show Ronin Games: {groups:?}"
    );

    // 2. Agent moves entry into "Ronin Games".
    let move_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "move_entry",
                    "vault": vid,
                    "entry": fixture.entry_id.to_string(),
                    "parent": ronin_group_id
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(move_resp["status"], "applied", "move_resp={move_resp}");
    assert!(change_rx
        .has_changed()
        .expect("watch changed after move_entry"));
    let rev_after_move = *change_rx.borrow_and_update();
    assert!(rev_after_move > rev_after_group);

    let moved_entries = svc
        .list_entries(&vid, Some(&ronin_group_id), None)
        .await
        .expect("list entries in Ronin Games");
    assert_eq!(moved_entries.len(), 1);
    assert_eq!(moved_entries[0].id, fixture.entry_id.to_string());
    assert_eq!(moved_entries[0].group_path, vec!["Ronin Games".to_owned()]);

    // 3. Agent renames entry title via update_entry.
    let update_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "update_entry",
                    "vault": vid,
                    "entry": fixture.entry_id.to_string(),
                    "fields": {
                        "title": "Ronin Studio Cloud Key"
                    }
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        update_resp["status"], "applied",
        "update_resp={update_resp}"
    );
    assert!(change_rx
        .has_changed()
        .expect("watch changed after update_entry"));
    let rev_after_update = *change_rx.borrow_and_update();
    assert!(rev_after_update > rev_after_move);

    let detail = svc
        .get_entry_detail(&vid, &fixture.entry_id.to_string())
        .await
        .expect("get updated detail");
    assert_eq!(detail.title, "Ronin Studio Cloud Key");
    assert_eq!(detail.group_path, vec!["Ronin Games".to_owned()]);

    // 4. Agent renames group via rename_group.
    let rename_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_edit",
                "token": bearer,
                "request": {
                    "id": Uuid::new_v4().to_string(),
                    "operation": "rename_group",
                    "vault": vid,
                    "group": ronin_group_id,
                    "fields": {
                        "name": "Ronin Studios"
                    }
                }
            }),
            BrokerRequestContext {
                caller: caller.clone(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        rename_resp["status"], "applied",
        "rename_resp={rename_resp}"
    );
    assert!(change_rx
        .has_changed()
        .expect("watch changed after rename_group"));
    let rev_after_rename = *change_rx.borrow_and_update();
    assert!(rev_after_rename > rev_after_update);

    let renamed_groups = svc.list_groups(&vid).await.expect("list renamed groups");
    assert!(
        renamed_groups
            .iter()
            .any(|g| g.id == ronin_group_id && g.name == "Ronin Studios"),
        "list_groups should reflect renamed folder: {renamed_groups:?}"
    );
}

#[tokio::test]
async fn live_copy_password_and_totp_do_not_deadlock_status_or_broker() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = Arc::new(LiveWorkspaceService::open_for_testing(cfg, None).expect("open live"));
    let vid = fixture.vault_id.to_string();
    let eid = fixture.entry_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock vault");
    svc.set_agent_paused(false).await.expect("unpause");

    // Copy password -> immediately query status, vaults, entries, detail, and broker discover.
    let pw_receipt = svc
        .copy_entry_password(&vid, &eid)
        .await
        .expect("copy password");
    assert_eq!(pw_receipt.kind, "password");

    let after_pw = tokio::time::timeout(Duration::from_secs(2), async {
        let status = svc.get_status().await.expect("get_status after copy pw");
        assert!(status.clipboard_clear_in_secs.is_some());
        let vaults = svc.list_vaults().await.expect("list_vaults");
        assert_eq!(vaults.len(), 1);
        let entries = svc
            .list_entries(&vid, None, None)
            .await
            .expect("list_entries");
        assert_eq!(entries.len(), 1);
        let detail = svc
            .get_entry_detail(&vid, &eid)
            .await
            .expect("get_entry_detail");
        assert_eq!(detail.id, eid);
        let discover = svc
            .broker_service()
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "discover",
                    "token": AGENT_TOKEN
                }),
                BrokerRequestContext {
                    caller: test_caller(),
                    ..Default::default()
                },
            )
            .await;
        assert!(discover.is_object());
    })
    .await;
    assert!(
        after_pw.is_ok(),
        "status/broker calls deadlocked after copy_entry_password"
    );

    // Copy TOTP -> immediately query status and broker discover under timeout.
    let totp_receipt = svc.copy_entry_totp(&vid, &eid).await.expect("copy totp");
    assert_eq!(totp_receipt.kind, "totp");

    let after_totp = tokio::time::timeout(Duration::from_secs(2), async {
        let status = svc.get_status().await.expect("get_status after copy totp");
        assert!(status.clipboard_clear_in_secs.is_some());
        let discover = svc
            .broker_service()
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "discover",
                    "token": AGENT_TOKEN
                }),
                BrokerRequestContext {
                    caller: test_caller(),
                    ..Default::default()
                },
            )
            .await;
        assert!(discover.is_object());
    })
    .await;
    assert!(
        after_totp.is_ok(),
        "status/broker calls deadlocked after copy_entry_totp"
    );

    // Concurrent stress test across clipboard, status, copy, and vault lock/unlock to catch AB-BA inversions.
    let stress = tokio::time::timeout(Duration::from_secs(5), async {
        let s1 = Arc::clone(&svc);
        let t_status = tokio::spawn(async move {
            for _ in 0..40 {
                let _ = s1.get_status().await;
            }
        });

        let s2 = Arc::clone(&svc);
        let t_has = tokio::spawn(async move {
            for _ in 0..40 {
                let _ = s2.has_clipboard_secret();
                tokio::task::yield_now().await;
            }
        });

        let s3 = Arc::clone(&svc);
        let vid3 = vid.clone();
        let eid3 = eid.clone();
        let t_copy = tokio::spawn(async move {
            for _ in 0..20 {
                let _ = s3.copy_entry_password(&vid3, &eid3).await;
            }
        });

        let s4 = Arc::clone(&svc);
        let vid4 = vid.clone();
        let t_lock = tokio::spawn(async move {
            for _ in 0..5 {
                let _ = s4.lock_vault(&vid4).await;
                let _ = s4
                    .unlock_vault(&vid4, Some(MASTER_PW.to_owned()), false)
                    .await;
            }
        });

        let (r1, r2, r3, r4) = tokio::join!(t_status, t_has, t_copy, t_lock);
        r1.unwrap();
        r2.unwrap();
        r3.unwrap();
        r4.unwrap();
    })
    .await;
    assert!(
        stress.is_ok(),
        "concurrent clipboard/status/lock stress test deadlocked (AB-BA lock inversion)"
    );
}

#[tokio::test]
async fn live_startup_settings_and_agent_access_restore_across_close_and_reopen() {
    use keeper_platform::autostart::{MockStartupRegistration, StartupRegistrationBackend};
    use keeper_platform::keyring::InMemoryKeyring;

    let fixture = create_temp_kdbx4_fixture();
    let shared_keyring = Arc::new(InMemoryKeyring::new());
    let shared_startup = Arc::new(MockStartupRegistration::new());
    let vid = fixture.vault_id.to_string();

    // Create a fake install dir containing a keeper.exe file so executable resolution is deterministic.
    let install_dir_v1 = fixture.data_dir.join("install-v1");
    let install_dir_v2 = fixture.data_dir.join("install-v2");
    std::fs::create_dir_all(&install_dir_v1).unwrap();
    std::fs::create_dir_all(&install_dir_v2).unwrap();
    let exe_name = format!("keeper{}", std::env::consts::EXE_SUFFIX);
    std::fs::write(install_dir_v1.join(&exe_name), b"stub").unwrap();
    std::fs::write(install_dir_v2.join(&exe_name), b"stub").unwrap();

    // Session 1: configure Auto-Approve ON, Agent Paused OFF, Start Unlocked ON, Start on Startup ON,
    // unlock vault with remembered password, then simulate clean shutdown (lock_all_vaults + drop).
    {
        let mut cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        cfg.install_dir = Some(install_dir_v1.clone());
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(shared_keyring.clone()),
            None,
            Some(shared_startup.clone()),
        )
        .expect("open session 1");

        svc.register_vault(
            Some(fixture.vault_id),
            "Work Vault",
            fixture.vault_path.clone(),
            None,
        )
        .expect("register vault");
        svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock with saved password");
        svc.set_agent_paused(false).await.expect("unpause agent");

        let updated = svc
            .update_settings(SettingsUpdateDto {
                start_on_startup: Some(true),
                start_unlocked: Some(true),
                review_usage: Some(false),
                toggle_review_action: Some(("read_results".to_owned(), true)),
                toggle_guest_action: Some(("guest_run".to_owned(), true)),
                toggle_scoped_action: Some(("tls_first_pin".to_owned(), true)),
                token_auto_approval_acknowledged: Some(true),
                toggle_token_danger: Some(("auto_approve_tokens".to_owned(), true)),
                ..Default::default()
            })
            .await
            .expect("update settings");
        assert!(updated.start_on_startup);
        assert!(shared_startup.is_enabled().unwrap());
        assert!(shared_startup
            .read_command()
            .unwrap()
            .unwrap()
            .contains("install-v1"));

        // Fail-closed test: if registry write fails, access.json must NOT be modified.
        shared_startup.set_write_failure(Some("Simulated registry write failure".into()));
        let err = svc
            .update_settings(SettingsUpdateDto {
                start_on_startup: Some(false),
                ..Default::default()
            })
            .await
            .expect_err("failed registry write must return error");
        assert!(matches!(err, ServiceError::Conflict(_)));
        shared_startup.set_write_failure(None);
        assert!(svc.get_settings().await.unwrap().start_on_startup);
        assert!(shared_startup.is_enabled().unwrap());

        // Simulate app shutdown (same as main.rs shutdown_backend).
        svc.lock_all_vaults().await.expect("lock_all on shutdown");
    }

    // Session 2: reopen from a moved install dir -> path reconciles, agent_paused is OFF,
    // auto-approve switches are intact, and unlock_all_vaults unlocks normally.
    {
        let mut cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        cfg.install_dir = Some(install_dir_v2.clone());
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(shared_keyring.clone()),
            None,
            Some(shared_startup.clone()),
        )
        .expect("open session 2");

        // Startup command reconciled to install-v2 because both access.json and registry were enabled.
        assert!(shared_startup
            .read_command()
            .unwrap()
            .unwrap()
            .contains("install-v2"));

        let settings = svc.get_settings().await.expect("get settings session 2");
        assert!(settings.start_on_startup);
        assert!(settings.start_unlocked);
        assert!(!settings.agent_paused);
        assert!(!settings.review_usage);
        assert!(!settings.review_results);
        assert!(settings
            .auto_approve_guest_actions
            .contains(&"guest_run".to_owned()));
        assert!(settings
            .auto_approve_scoped_actions
            .contains(&"tls_first_pin".to_owned()));
        assert!(settings.token_auto_approval_acknowledged);
        assert!(settings.auto_approve_tokens);

        let vaults = svc.unlock_all_vaults().await.expect("startup unlock_all");
        assert_eq!(vaults.len(), 1);
        assert!(!vaults[0].locked);

        let status = svc.get_status().await.expect("status session 2");
        assert!(!status.agent_paused);
        assert!(status.auto_approve_enabled);
        assert_eq!(status.unlocked_vault_count, 1);

        // External registry disable (e.g. Task Manager) -> truthful DTO reporting, NOT silently re-enabled.
        shared_startup.set_raw_command(None);
        assert!(!svc.get_settings().await.unwrap().start_on_startup);

        // Flip to inverse: Auto-Approve OFF (review_usage = true) and Agent Paused ON.
        svc.set_agent_paused(true).await.expect("pause agent");
        svc.update_settings(SettingsUpdateDto {
            review_usage: Some(true),
            ..Default::default()
        })
        .await
        .expect("disable auto-approve");
        svc.lock_all_vaults().await.expect("shutdown session 2");
    }

    // Session 3: reopen -> inverse settings preserved (agent paused ON, auto-approve OFF, startup still off).
    {
        let mut cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        cfg.install_dir = Some(install_dir_v2);
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(shared_keyring),
            None,
            Some(shared_startup),
        )
        .expect("open session 3");

        let status = svc.get_status().await.expect("status session 3");
        assert!(status.agent_paused);
        assert!(!status.auto_approve_enabled);
        let settings = svc.get_settings().await.expect("settings session 3");
        assert!(!settings.start_on_startup);
        assert!(settings.review_usage);
        assert!(settings.agent_paused);
    }
}

#[tokio::test]
async fn live_deferred_arso_initial_locked_startup_restores_once_then_obeys_desktop_unlock_policy()
{
    use keeper_platform::autostart::MockStartupRegistration;
    use keeper_platform::keyring::InMemoryKeyring;

    let fixture = create_temp_kdbx4_fixture();
    let shared_keyring = Arc::new(InMemoryKeyring::new());
    let shared_startup = Arc::new(MockStartupRegistration::new());
    let vid = fixture.vault_id.to_string();

    // Prepare persisted state: start_unlocked = true, agent_paused = false, auto-approve ON,
    // while unlock_on_desktop_unlock = false and resume_on_desktop_unlock = false.
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(shared_keyring.clone()),
            None,
            Some(shared_startup.clone()),
        )
        .expect("open setup session");
        svc.register_vault(
            Some(fixture.vault_id),
            "Work Vault",
            fixture.vault_path.clone(),
            None,
        )
        .expect("register vault");
        svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock + save pw");
        svc.set_agent_paused(false).await.expect("unpause");
        svc.update_settings(SettingsUpdateDto {
            start_unlocked: Some(true),
            unlock_on_desktop_unlock: Some(false),
            resume_on_desktop_unlock: Some(false),
            lock_on_sleep: Some(true),
            review_usage: Some(false),
            ..Default::default()
        })
        .await
        .expect("configure settings");
        svc.lock_all_vaults().await.expect("shutdown");
    }

    // Reopen while session monitor reports Locked (simulating Windows ARSO / early-logon boot).
    let monitor = Arc::new(MockSessionLockMonitor::new(SessionLockState::Locked));
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing_with_backends(
        cfg,
        Some(shared_keyring),
        Some(monitor.clone()),
        Some(shared_startup),
    )
    .expect("open during locked boot");

    // Must fail closed while locked!
    let locked_status = svc.get_status().await.expect("locked status");
    assert!(locked_status.desktop_locked);
    assert!(locked_status.agent_paused);
    assert_eq!(locked_status.unlocked_vault_count, 0);

    // First unlock completes deferred startup: unlocks vaults and restores agent_paused = false
    // EVEN THOUGH unlock_on_desktop_unlock and resume_on_desktop_unlock are false.
    monitor.set_state(SessionLockState::Unlocked);
    let after_first_unlock = svc
        .sync_session_lock_from_monitor()
        .await
        .expect("sync first unlock");
    assert!(!after_first_unlock.desktop_locked);
    assert!(!after_first_unlock.agent_paused);
    assert!(after_first_unlock.auto_approve_enabled);
    assert_eq!(after_first_unlock.unlocked_vault_count, 1);

    // Subsequent lock/unlock cycle must obey ONLY unlock_on_desktop_unlock / resume_on_desktop_unlock (both false).
    monitor.set_state(SessionLockState::Locked);
    let after_second_lock = svc
        .sync_session_lock_from_monitor()
        .await
        .expect("sync second lock");
    assert!(after_second_lock.desktop_locked);
    assert!(after_second_lock.agent_paused);
    assert_eq!(after_second_lock.unlocked_vault_count, 0);

    monitor.set_state(SessionLockState::Unlocked);
    let after_second_unlock = svc
        .sync_session_lock_from_monitor()
        .await
        .expect("sync second unlock");
    assert!(!after_second_unlock.desktop_locked);
    assert!(
        after_second_unlock.agent_paused,
        "second unlock must NOT auto-resume when resume_on_desktop_unlock is false"
    );
    assert_eq!(
        after_second_unlock.unlocked_vault_count, 0,
        "second unlock must NOT auto-unlock when unlock_on_desktop_unlock is false"
    );
}

#[tokio::test]
async fn live_next_jit_approvals_saved_rules_security_alerts_and_tier2_setting() {
    use keeper_policy::{
        Attribution, RuleTier, SavedRule, SECURITY_ALERT_EXFIL_BLOCKED,
        SECURITY_ALERT_REDACTION_TRIGGERED,
    };
    use keeper_ui::{
        NextApprovalDecisionChoice, NextApprovalDecisionInput, ServiceError,
        KEYBOARD_CONFIRM_SETTLE_DELAY_MS,
    };

    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    let vid = fixture.vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // 1. Default auto_approve_tier2 is false; toggle persists cleanly.
    let initial_settings = svc.get_settings().await.expect("settings");
    assert!(!initial_settings.auto_approve_tier2);
    let updated_settings = svc
        .set_auto_approve_tier2(true)
        .await
        .expect("enable auto_approve_tier2");
    assert!(updated_settings.auto_approve_tier2);
    let reloaded_settings = svc.get_settings().await.expect("reloaded settings");
    assert!(reloaded_settings.auto_approve_tier2);
    svc.set_auto_approve_tier2(false)
        .await
        .expect("disable auto_approve_tier2");

    // 2. Saved Rules CRUD (add via broker rule store -> list -> pause -> resume -> revoke).
    let rule_id = {
        let mut rules = svc.scoped_broker().lock_rules();
        let inserted = rules
            .add_saved_rule(SavedRule {
                id: Uuid::new_v4(),
                vault_uuid: fixture.vault_id,
                entry_uuid: fixture.entry_id,
                entry_title: "GitHub Release Token".to_owned(),
                tier: RuleTier::Tier1Proxy,
                origins: vec!["https://api.github.com".to_owned()],
                executable_name: Some("git".to_owned()),
                consumer_id: None,
                created_at: 1_764_346_000,
                enabled: true,
            })
            .expect("add saved rule");
        inserted.id.to_string()
    };

    let listed_rules = svc.list_saved_rules().await.expect("list saved rules");
    assert_eq!(listed_rules.len(), 1);
    assert_eq!(listed_rules[0].id, rule_id);
    assert_eq!(listed_rules[0].tier_group, "tier1");
    assert!(listed_rules[0].enabled);
    assert!(listed_rules[0].summary.contains("GitHub Release Token"));

    let paused_rule = svc
        .set_saved_rule_enabled(&rule_id, false)
        .await
        .expect("pause rule");
    assert!(!paused_rule.enabled);

    let resumed_rule = svc
        .set_saved_rule_enabled(&rule_id, true)
        .await
        .expect("resume rule");
    assert!(resumed_rule.enabled);

    assert!(svc.revoke_saved_rule(&rule_id).await.expect("revoke rule"));
    assert!(svc
        .list_saved_rules()
        .await
        .expect("empty rules")
        .is_empty());

    // 3. Record Security Alerts (`exfil_blocked` & `redaction_triggered`) and verify listing + status count.
    {
        let state = svc.scoped_broker().lock_state();
        let attr = Attribution {
            model: Some("gpt-5".to_owned()),
            chat: Some("Security Test".to_owned()),
            chat_id: Some("chat-sec-1".to_owned()),
            note: None,
        };
        let vid_str = fixture.vault_id.to_string();
        let eid_str = fixture.entry_id.to_string();
        state
            .activity
            .record_security_alert(
                1000,
                Some("S-1-5-21-1000-2000-3000-1001"),
                &attr,
                SECURITY_ALERT_EXFIL_BLOCKED,
                Some("https://evil.example/leak"),
                Some(&eid_str),
                Some("Work Vault"),
                Some(&vid_str),
                Some("GitHub Release Token"),
                "Blocked placeholder exfiltration to unapproved origin",
            )
            .expect("record exfil alert");
        state
            .activity
            .record_security_alert(
                1000,
                Some("S-1-5-21-1000-2000-3000-1001"),
                &attr,
                SECURITY_ALERT_REDACTION_TRIGGERED,
                Some("psql"),
                Some(&eid_str),
                Some("Work Vault"),
                Some(&vid_str),
                Some("GitHub Release Token"),
                "Scrubbed 2 secret matches from Tier 2 stdout",
            )
            .expect("record redaction alert");
    }

    let alerts = svc
        .list_security_alerts(Some(10))
        .await
        .expect("list security alerts");
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().any(|a| a.security_alert.as_deref()
        == Some(SECURITY_ALERT_EXFIL_BLOCKED)
        && a.outcome_tone == "failure"));
    assert!(alerts.iter().any(|a| {
        a.security_alert.as_deref() == Some(SECURITY_ALERT_REDACTION_TRIGGERED)
            && a.outcome_tone == "warning"
    }));
    let st = svc.get_status().await.expect("status");
    assert_eq!(st.security_alert_count, 2);

    // 4. Live Next JIT Approval queue via broker `next_run_command` (wait_timeout_sec = 0 -> pending_approval)
    //    followed by 750ms keyboard settle guard rejection and keyboard approval after settle!
    let caller = CallerIdentity {
        uid: 1000,
        os_sid: Some("S-1-5-21-1000-2000-3000-1001".to_owned()),
    };
    let uri = format!("kp://id/{}/{}#password", fixture.vault_id, fixture.entry_id);
    let pending_resp = svc
        .broker_service()
        .dispatch(
            serde_json::json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["psql", "--version"],
                "env": { "PGPASSWORD": uri },
                "wait_timeout_sec": 0
            }),
            BrokerRequestContext {
                caller,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        pending_resp["status"], "pending_approval",
        "expected pending_approval, got {pending_resp}"
    );
    let req_id = pending_resp["request_id"]
        .as_str()
        .expect("request_id")
        .to_owned();

    let pending_list = svc
        .list_pending_next_approvals()
        .await
        .expect("list pending next approvals");
    assert_eq!(pending_list.len(), 1);
    assert_eq!(pending_list[0].request_id, req_id);
    assert_eq!(pending_list[0].tier_group, "tier2");
    assert!(pending_list[0].can_always_allow);
    assert!(pending_list[0].rule_preview.contains("psql"));

    // Keyboard confirmation before 750ms settle delay MUST be rejected (both client & Rust clock)!
    let early_kb_err = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AlwaysAllowRule,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("keyboard".to_owned()),
            settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS - 50),
            is_trusted: Some(true),
        })
        .await
        .expect_err("premature keyboard approval must be rejected");
    assert!(matches!(
        early_kb_err,
        ServiceError::Security(ReviewSecurityError::SettleDelayNotElapsed { .. })
    ));

    // Spoofing settle_elapsed_ms >= 750ms immediately after surfacing MUST STILL be rejected by Rust-side timestamp!
    let spoofed_kb_err = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AlwaysAllowRule,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("keyboard".to_owned()),
            settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS + 1_000),
            is_trusted: Some(true),
        })
        .await
        .expect_err("spoofed keyboard settle_elapsed_ms must be rejected by Rust clock");
    assert!(matches!(
        spoofed_kb_err,
        ServiceError::Security(ReviewSecurityError::SettleDelayNotElapsed { .. })
    ));

    // Trusted mouse confirmation succeeds immediately and persists a SavedRule!
    let decided = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AlwaysAllowRule,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("mouse".to_owned()),
            settle_elapsed_ms: None,
            is_trusted: Some(true),
        })
        .await
        .expect("trusted mouse approval succeeds");
    assert!(decided.decided);
    assert!(svc
        .list_pending_next_approvals()
        .await
        .expect("empty pending")
        .is_empty());
    let saved_after = svc.list_saved_rules().await.expect("saved rules after");
    assert_eq!(saved_after.len(), 1);
    assert_eq!(saved_after[0].executable_name.as_deref(), Some("psql"));
}

#[tokio::test]
async fn live_entry_agent_policy_fields_and_session_lock_unavailable_status() {
    use std::collections::BTreeMap;

    let fixture = create_temp_kdbx4_fixture();
    let monitor = Arc::new(MockSessionLockMonitor::new(SessionLockState::Unavailable));
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, Some(monitor.clone()))
        .expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");

    // SessionLockState::Unavailable surfaces cleanly; Optional Locking defaults to None until enabled.
    let status = svc.get_status().await.expect("status");
    assert!(!status.desktop_locked);
    assert_eq!(status.session_lock_state, "unavailable");
    assert!(status.session_lock_unavailable);
    assert_eq!(status.idle_auto_lock_minutes, None);

    svc.update_settings(SettingsUpdateDto {
        auto_lock_idle_minutes: Some(Some(15)),
        ..Default::default()
    })
    .await
    .expect("enable 15m idle auto-lock");
    let status_with_idle = svc.get_status().await.expect("status with idle");
    assert_eq!(status_with_idle.idle_auto_lock_minutes, Some(15));

    let vid = fixture.vault_id.to_string();
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    let groups = svc.list_groups(&vid).await.expect("groups");
    let group_id = groups[0].id.clone();

    let created = svc
        .create_entry(keeper_ui::CreateEntryInput {
            vault_id: vid.clone(),
            group_id: group_id.clone(),
            title: "Agent Policy Entry".to_owned(),
            username: "bot".to_owned(),
            url: "https://api.github.com".to_owned(),
            notes: String::new(),
            password: None,
            generate_password: true,
            agent_denied: Some(false),
            keeper_origins: Some(vec!["https://api.github.com".to_owned()]),
            keeper_tier: Some("proxy".to_owned()),
            keeper_env_map: Some(BTreeMap::from([(
                "GITHUB_TOKEN".to_owned(),
                "password".to_owned(),
            )])),
        })
        .await
        .expect("create entry with agent policy");
    assert!(!created.agent_denied);
    assert_eq!(created.keeper_origins, vec!["https://api.github.com:443/"]);
    assert_eq!(created.keeper_tier.as_deref(), Some("proxy"));
    assert_eq!(
        created
            .keeper_env_map
            .get("GITHUB_TOKEN")
            .map(String::as_str),
        Some("password")
    );

    // Owner updates entry to mark `agent:deny` and clear origins/tier.
    let updated = svc
        .update_entry(keeper_ui::UpdateEntryInput {
            vault_id: vid.clone(),
            entry_id: created.id.clone(),
            group_id: None,
            title: None,
            username: None,
            url: None,
            notes: None,
            password: None,
            generate_password: false,
            agent_denied: Some(true),
            keeper_origins: Some(vec![]),
            keeper_tier: Some(String::new()),
            keeper_env_map: Some(BTreeMap::new()),
        })
        .await
        .expect("update entry policy");
    assert!(updated.agent_denied);
    assert!(updated.keeper_origins.is_empty());
    assert!(updated.keeper_tier.is_none());
    assert!(updated.keeper_env_map.is_empty());
}

#[tokio::test]
async fn live_next_approval_fails_closed_on_untrusted_non_pointer_and_premature_keyboard() {
    use keeper_ui::{
        NextApprovalDecisionChoice, NextApprovalDecisionInput, KEYBOARD_CONFIRM_SETTLE_DELAY_MS,
    };

    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live service");
    svc.register_vault(
        Some(fixture.vault_id),
        "Work Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register vault");
    svc.unlock_vault(&fixture.vault_id.to_string(), Some(MASTER_PW.into()), false)
        .await
        .expect("unlock vault");
    svc.set_agent_paused(false).await.expect("unpause");

    let caller = CallerIdentity {
        uid: 1000,
        os_sid: Some("S-1-5-21-1000-2000-3000-1001".to_owned()),
    };
    let uri = format!("kp://id/{}/{}#password", fixture.vault_id, fixture.entry_id);
    let pending_resp = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["psql", "--version"],
                "env": { "PGPASSWORD": uri },
                "wait_timeout_sec": 0
            }),
            BrokerRequestContext {
                caller,
                ..Default::default()
            },
        )
        .await;
    assert_eq!(pending_resp["status"], "pending_approval");
    let req_id = pending_resp["request_id"]
        .as_str()
        .expect("request_id")
        .to_owned();

    // Before list_pending_next_approvals ever surfaces the card, keyboard must fail closed!
    let unsurfaced_kb_err = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AllowOnce,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("keyboard".to_owned()),
            settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS + 5_000),
            is_trusted: Some(true),
        })
        .await
        .expect_err("unsurfaced keyboard approval must be rejected");
    assert!(matches!(
        unsurfaced_kb_err,
        ServiceError::Security(ReviewSecurityError::SettleDelayNotElapsed { .. })
    ));

    // Surface the card via list_pending_next_approvals -> starts Rust-side first_surfaced_at clock.
    let pending = svc
        .list_pending_next_approvals()
        .await
        .expect("list pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, req_id);

    // 1. Omitted is_trusted (`None`) MUST be rejected.
    let omitted_trusted = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AllowOnce,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("mouse".to_owned()),
            settle_elapsed_ms: None,
            is_trusted: None,
        })
        .await
        .expect_err("omitted is_trusted must be rejected");
    assert_eq!(
        omitted_trusted,
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );

    // 2. Explicit is_trusted = Some(false) MUST be rejected.
    let false_trusted = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AllowOnce,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("mouse".to_owned()),
            settle_elapsed_ms: None,
            is_trusted: Some(false),
        })
        .await
        .expect_err("untrusted event must be rejected");
    assert_eq!(
        false_trusted,
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );

    // 3. Omitted, empty, touch, and pen interaction types MUST be rejected.
    for bad_kind in [
        None,
        Some(String::new()),
        Some("touch".to_owned()),
        Some("pen".to_owned()),
    ] {
        let err = svc
            .decide_next_approval(NextApprovalDecisionInput {
                request_id: req_id.clone(),
                decision: NextApprovalDecisionChoice::AllowOnce,
                session_token: None,
                session_ttl_secs: None,
                interaction_type: bad_kind.clone(),
                settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS + 1_000),
                is_trusted: Some(true),
            })
            .await
            .expect_err(&format!("interaction_type {bad_kind:?} must be rejected"));
        assert!(
            matches!(
                err,
                ServiceError::Security(ReviewSecurityError::NonPointerOrigin(_))
            ),
            "expected NonPointerOrigin for {bad_kind:?}, got {err:?}"
        );
    }

    // 4. Premature keyboard (<750ms on Rust clock) MUST be rejected even with spoofed settle_elapsed_ms.
    let premature_kb = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AllowOnce,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("keyboard".to_owned()),
            settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS + 1_000),
            is_trusted: Some(true),
        })
        .await
        .expect_err("premature keyboard must be rejected by server settle timestamp");
    assert!(matches!(
        premature_kb,
        ServiceError::Security(ReviewSecurityError::SettleDelayNotElapsed { .. })
    ));

    // 5. After real >=750ms settle delay elapses since surfacing, keyboard confirmation succeeds!
    tokio::time::sleep(Duration::from_millis(
        (KEYBOARD_CONFIRM_SETTLE_DELAY_MS as u64) + 30,
    ))
    .await;
    let settled_kb = svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: req_id.clone(),
            decision: NextApprovalDecisionChoice::AllowOnce,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("keyboard".to_owned()),
            settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS),
            is_trusted: Some(true),
        })
        .await
        .expect("settled keyboard confirmation must succeed after 750ms");
    assert!(settled_kb.decided);
}

#[tokio::test]
async fn live_owner_secret_isolation_allows_owner_copy_on_agent_deny_while_agent_blocked() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let vid = fixture.vault_id.to_string();
    let eid = fixture.entry_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Owner Isolated Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    // Mark entry as agent:deny via owner UI edit.
    let updated = svc
        .update_entry(keeper_ui::UpdateEntryInput {
            vault_id: vid.clone(),
            entry_id: eid.clone(),
            group_id: None,
            title: None,
            username: None,
            url: None,
            notes: None,
            password: None,
            generate_password: false,
            agent_denied: Some(true),
            keeper_origins: None,
            keeper_tier: None,
            keeper_env_map: None,
        })
        .await
        .expect("set agent:deny");
    assert!(updated.agent_denied);
    assert!(updated.has_password);

    // Owner UI copy_entry_password and copy_entry_totp MUST still succeed for agent:deny entries!
    let pw_receipt = svc
        .copy_entry_password(&vid, &eid)
        .await
        .expect("owner must be able to copy password of agent:deny entry");
    assert_eq!(pw_receipt.kind, "password");
    let clip_backend = svc.mock_clipboard_backend().expect("mock clipboard");
    assert_eq!(clip_backend.current_text().as_deref(), Some(ENTRY_PW));

    let totp_receipt = svc
        .copy_entry_totp(&vid, &eid)
        .await
        .expect("owner must be able to copy TOTP of agent:deny entry");
    assert_eq!(totp_receipt.kind, "totp");

    // Agent secret read MUST remain strictly blocked!
    let agent_secret = svc
        .scoped_broker()
        .vault_provider()
        .get_secret(
            fixture.vault_id,
            fixture.entry_id,
            keeper_vault::SecretPurpose::Password,
        )
        .await;
    assert!(
        agent_secret.is_err(),
        "agent get_secret must strictly reject agent:deny entries"
    );

    let search = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_search",
                "query": "GitHub"
            }),
            BrokerRequestContext {
                caller: test_caller(),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        search["results"].as_array().map(Vec::len),
        Some(0),
        "next_search must hide agent:deny entries from agents: {search}"
    );
}

#[tokio::test]
async fn live_per_vault_auto_unlock_autonomous_mode_password_verification_and_audit() {
    let fixture = create_temp_kdbx4_fixture();
    let keyring: Arc<dyn keeper_platform::keyring::KeyringBackend> =
        Arc::new(keeper_platform::keyring::InMemoryKeyring::new());
    let vid = fixture.vault_id.to_string();

    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("open live");
        let reg = svc
            .register_vault(
                Some(fixture.vault_id),
                "Sandbox Vault",
                fixture.vault_path.clone(),
                None,
            )
            .expect("register");
        // Default registration inherits global settings.start_unlocked (true by default).
        let default_start_unlocked = svc.get_settings().await.expect("settings").start_unlocked;
        assert_eq!(reg.auto_unlock_on_startup, default_start_unlocked);
        assert!(!reg.autonomous_sandbox);
        assert_eq!(reg.startup_unlock_status, "idle");

        // Unlock with remember=true so saved password exists.
        let unlocked = svc
            .unlock_vault(&vid, Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock remember");
        assert!(unlocked.has_saved_password);
        assert_eq!(unlocked.startup_unlock_status, "unlocked");

        // Per-vault auto-unlock overrides global start_unlocked in both directions.
        let auto_off = svc
            .set_vault_auto_unlock(&vid, false)
            .await
            .expect("disable per-vault auto-unlock");
        assert!(!auto_off.auto_unlock_on_startup);
        let auto_on = svc
            .set_vault_auto_unlock(&vid, true)
            .await
            .expect("enable per-vault auto-unlock");
        assert!(auto_on.auto_unlock_on_startup);

        // Enabling Autonomous Sandbox Mode MUST reject empty, None, or wrong master password!
        assert!(matches!(
            svc.set_vault_autonomous_mode(&vid, true, None, Some(trusted_pointer_interaction()))
                .await,
            Err(ServiceError::Validation(_))
        ));
        assert!(matches!(
            svc.set_vault_autonomous_mode(
                &vid,
                true,
                Some(String::new()),
                Some(trusted_pointer_interaction()),
            )
            .await,
            Err(ServiceError::Validation(_))
        ));
        assert!(matches!(
            svc.set_vault_autonomous_mode(
                &vid,
                true,
                Some(WRONG_PW.to_owned()),
                Some(trusted_pointer_interaction()),
            )
            .await,
            Err(ServiceError::Validation(_))
        ));

        // Verify autonomous_sandbox is still false after rejected attempts.
        let before_ok = svc.list_vaults().await.expect("list vaults");
        assert!(!before_ok[0].autonomous_sandbox);

        // Valid master password enables Autonomous Sandbox Mode and records audit event.
        let enabled = svc
            .set_vault_autonomous_mode(
                &vid,
                true,
                Some(MASTER_PW.to_owned()),
                Some(trusted_pointer_interaction()),
            )
            .await
            .expect("enable autonomous mode with verified password");
        assert!(enabled.autonomous_sandbox);
    }

    // Reopen workspace -> auto_unlock_on_startup and autonomous_sandbox MUST persist.
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("reopen live");
        let vaults = svc.list_vaults().await.expect("list reopened vaults");
        assert_eq!(vaults.len(), 1);
        assert!(vaults[0].auto_unlock_on_startup);
        assert!(vaults[0].autonomous_sandbox);

        svc.unlock_vault(&vid, None, false)
            .await
            .expect("unlock from keyring");
        svc.set_agent_paused(false).await.expect("unpause");

        // Enroll an autonomous grant on the autonomous vault.
        let enroll = svc
            .broker_service()
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "request_access",
                    "token": AGENT_TOKEN,
                    "request": {
                        "identity": "sandbox-agent",
                        "project": "KeeperTest",
                        "items": [{
                            "vault": fixture.vault_id,
                            "entry": fixture.entry_id,
                            "metadata": true,
                            "uses": ["https"],
                            "origins": ["https://api.github.com/"]
                        }]
                    }
                }),
                BrokerRequestContext {
                    caller: test_caller(),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(
            enroll["status"], "active",
            "autonomous sandbox vault auto-approves grant"
        );

        // Disabling Autonomous Sandbox Mode requires NO password and disables autonomous grants!
        let disabled = svc
            .set_vault_autonomous_mode(&vid, false, None, None)
            .await
            .expect("disable autonomous mode without password");
        assert!(!disabled.autonomous_sandbox);

        let grants = svc.list_grants(None).await.expect("list grants");
        assert_eq!(grants.len(), 1);
        assert_eq!(
            grants[0].status,
            GrantStatus::Disabled,
            "disabling autonomous sandbox mode must disable autonomous grants for that vault"
        );

        // Forgetting saved password clears auto_unlock_on_startup when key_file is None.
        let forgotten = svc
            .forget_saved_password(&vid)
            .await
            .expect("forget saved password");
        assert!(!forgotten.has_saved_password);
        assert!(!forgotten.auto_unlock_on_startup);

        // Audit trail includes enable/disable autonomous sandbox events.
        let activity = svc
            .list_activity(&ActivityFilter::default())
            .await
            .expect("list activity");
        assert!(activity
            .iter()
            .any(|row| row.action == "Enable autonomous sandbox"));
        assert!(activity
            .iter()
            .any(|row| row.action == "Disable autonomous sandbox"));
    }
}

#[tokio::test]
async fn live_ui_consumer_pairing_list_revoke_and_consumer_pipe_redeem_e2e() {
    use keeper_core::protocol::{encode_ndjson_frame, REQUEST_LIMIT};
    use keeper_platform::ipc::LocalTransportClient;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Consumer Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");
    svc.set_agent_paused(false).await.expect("unpause");

    let current_exe = std::env::current_exe()
        .expect("current test exe")
        .to_string_lossy()
        .into_owned();

    // 1. Wrong password MUST fail without mutating ConsumerStore.
    let bad_pw = svc
        .pair_consumer(
            &vid,
            WRONG_PW.to_owned(),
            "fishtank",
            &current_exe,
            Some(trusted_pointer_interaction()),
        )
        .await;
    assert!(matches!(bad_pw, Err(ServiceError::Validation(_))));
    assert!(svc.list_consumers().await.expect("list").is_empty());

    // 2. Blocked shells/interpreters MUST be rejected even with valid master password!
    let blocked_paths: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\curl.exe",
            r"C:\Program Files\Keeper\keeper-agent.exe",
        ]
    } else {
        &[
            "/bin/bash",
            "/usr/bin/python3",
            "/usr/bin/curl",
            "/usr/local/bin/keeper-agent",
        ]
    };
    for blocked in blocked_paths {
        let res = svc
            .pair_consumer(
                &vid,
                MASTER_PW.to_owned(),
                "bad-consumer",
                blocked,
                Some(trusted_pointer_interaction()),
            )
            .await;
        assert!(
            matches!(res, Err(ServiceError::Validation(_))),
            "blocked executable {blocked} must be rejected, got {res:?}"
        );
    }

    // 3. Valid master password + non-interpreter exe path succeeds and returns secret ONCE.
    let paired = svc
        .pair_consumer(
            &vid,
            MASTER_PW.to_owned(),
            "fishtank-app",
            &current_exe,
            Some(trusted_pointer_interaction()),
        )
        .await
        .expect("pair valid consumer");
    assert_eq!(paired.consumer_id, "fishtank-app");
    assert_eq!(paired.consumer_secret.len(), 64);
    assert!(fixture.data_dir.join("consumers.json").is_file());

    // Debug format must NEVER leak consumer_secret.
    let dbg_str = format!("{paired:?}");
    assert!(!dbg_str.contains(&paired.consumer_secret));

    // list_consumers returns metadata ONLY (no secret/hash).
    let list = svc.list_consumers().await.expect("list consumers");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].consumer_id, "fishtank-app");
    let list_json = serde_json::to_string(&list).expect("serialize consumers");
    assert!(!list_json.contains(&paired.consumer_secret));

    // 4. Start Tier 3 ConsumerListener on an isolated pipe/socket and test real redemption!
    let consumer_endpoint = {
        #[cfg(windows)]
        {
            format!(r"\\.\pipe\keeper-consumer-test-{}", Uuid::new_v4().simple())
        }
        #[cfg(not(windows))]
        {
            fixture
                .data_dir
                .join("consumer-test.sock")
                .to_string_lossy()
                .into_owned()
        }
    };
    let listener = keeper_ui::bind_consumer_transport_server(&consumer_endpoint)
        .expect("bind consumer transport server");
    let running_consumer =
        keeper_ui::start_consumer_server_with_listener(&svc, listener, None, &consumer_endpoint);

    // Mint a Tier 3 secretRef directly in the broker store for our paired consumer.
    let minted = svc
        .scoped_broker()
        .secret_refs()
        .mint(
            "fishtank-app",
            "https://api.github.com",
            fixture.vault_id,
            fixture.entry_id,
            keeper_core::uri::SecretField::Password,
            Zeroizing::new(ENTRY_PW.as_bytes().to_vec()),
            60,
        )
        .expect("mint secretRef");

    // Connect as the verified current_exe peer and redeem over the real ConsumerListener!
    let stream = {
        #[cfg(windows)]
        {
            keeper_platform::ipc::windows_pipe::WindowsNamedPipeClient::default()
                .connect(&consumer_endpoint)
                .await
                .expect("connect consumer pipe")
        }
        #[cfg(target_os = "linux")]
        {
            keeper_platform::linux::ipc::LinuxUnixSocketClient::new()
                .connect(&consumer_endpoint)
                .await
                .expect("connect consumer unix socket")
        }
        #[cfg(all(not(windows), not(target_os = "linux")))]
        {
            UnixLocalTransportClient
                .connect(&consumer_endpoint)
                .await
                .expect("connect consumer unix socket")
        }
    };
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);

    let redeem_frame = encode_ndjson_frame(
        &json!({
            "version": 1,
            "operation": "consumer_redeem_secret_ref",
            "consumer_id": "fishtank-app",
            "consumer_secret": paired.consumer_secret.clone(),
            "origin": "https://api.github.com",
            "secret_ref": minted.secret_ref.clone(),
        }),
        REQUEST_LIMIT,
    )
    .expect("encode redeem frame");
    w.write_all(&redeem_frame).await.expect("write redeem");
    w.flush().await.expect("flush redeem");

    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .expect("read redeem reply");
    let reply: serde_json::Value = serde_json::from_str(&line).expect("parse redeem reply");
    assert_eq!(reply["consumer_id"], "fishtank-app");
    assert!(
        reply["value_base64"]
            .as_str()
            .is_some_and(|b64| !b64.is_empty()),
        "consumer redeem must return base64 secret: {reply}"
    );

    // Second redeem attempt MUST fail (single-use)!
    w.write_all(&redeem_frame).await.expect("write replay");
    w.flush().await.expect("flush replay");
    line.clear();
    reader
        .read_line(&mut line)
        .await
        .expect("read replay reply");
    let replay: serde_json::Value = serde_json::from_str(&line).expect("parse replay reply");
    assert!(
        replay.get("error").is_some(),
        "second redeem attempt must fail closed: {replay}"
    );

    // 5. Revoke consumer and verify removal + audit + clean server shutdown!
    let revoked = svc
        .revoke_consumer("fishtank-app", Some(trusted_pointer_interaction()))
        .await
        .expect("revoke consumer");
    assert!(revoked);
    assert!(svc
        .list_consumers()
        .await
        .expect("list after revoke")
        .is_empty());

    let activity = svc
        .list_activity(&ActivityFilter::default())
        .await
        .expect("list activity");
    assert!(activity.iter().any(|row| row.action == "Pair consumer"));
    assert!(activity.iter().any(|row| row.action == "Revoke consumer"));

    drop(w);
    drop(reader);
    running_consumer.shutdown().await;
}

#[tokio::test]
async fn live_rdp_desktop_lock_partitions_autonomous_vs_guarded_vaults_and_purges_secret_refs() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("keeper-data");
    let auto_path = dir.path().join("autonomous.kdbx");
    let guarded_path = dir.path().join("guarded.kdbx");

    let mut auto_v = KdbxVault::create_new(
        "Autonomous Sandbox",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create auto vault");
    let auto_group = auto_v.create_group(None, "Ops").expect("group");
    let auto_entry = auto_v
        .create_entry(
            auto_group,
            CreateEntryInput {
                title: "Auto Token".into(),
                username: "bot".into(),
                password: Some(Zeroizing::new("AutoSecret!1".into())),
                url: "https://api.github.com".into(),
                notes: None,
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("entry");
    auto_v.save_to_new_file(&auto_path).expect("save auto");

    let mut guarded_v = KdbxVault::create_new(
        "Personal Guarded",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create guarded vault");
    let guarded_group = guarded_v.create_group(None, "Bank").expect("group");
    let guarded_entry = guarded_v
        .create_entry(
            guarded_group,
            CreateEntryInput {
                title: "Bank Login".into(),
                username: "owner".into(),
                password: Some(Zeroizing::new("GuardedSecret!2".into())),
                url: "https://bank.example".into(),
                notes: None,
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("entry");
    guarded_v
        .save_to_new_file(&guarded_path)
        .expect("save guarded");

    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let auto_id = Uuid::new_v4();
    let guarded_id = Uuid::new_v4();
    let auto_id_str = auto_id.to_string();
    let guarded_id_str = guarded_id.to_string();

    svc.register_vault(Some(auto_id), "Autonomous Sandbox", auto_path, None)
        .expect("register auto");
    svc.register_vault(Some(guarded_id), "Personal Guarded", guarded_path, None)
        .expect("register guarded");

    svc.unlock_vault(&auto_id_str, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock auto");
    svc.unlock_vault(&guarded_id_str, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock guarded");
    svc.set_agent_paused(false).await.expect("unpause");

    // Enable Autonomous Sandbox Mode ONLY on auto_id.
    svc.set_vault_autonomous_mode(
        &auto_id_str,
        true,
        Some(MASTER_PW.to_owned()),
        Some(trusted_pointer_interaction()),
    )
    .await
    .expect("enable autonomous");

    // Copy a secret to clipboard and mint secretRefs for both vaults.
    svc.copy_entry_password(&guarded_id_str, &guarded_entry.to_string())
        .await
        .expect("copy guarded password");
    assert!(svc.has_clipboard_secret());

    svc.scoped_broker()
        .secret_refs()
        .mint(
            "consumer-1",
            "https://api.github.com",
            auto_id,
            auto_entry,
            keeper_core::uri::SecretField::Password,
            Zeroizing::new(b"auto-secret".to_vec()),
            60,
        )
        .expect("mint auto ref");
    svc.scoped_broker()
        .secret_refs()
        .mint(
            "consumer-1",
            "https://bank.example",
            guarded_id,
            guarded_entry,
            keeper_core::uri::SecretField::Password,
            Zeroizing::new(b"guarded-secret".to_vec()),
            60,
        )
        .expect("mint guarded ref");
    assert_eq!(svc.scoped_broker().secret_refs().live_count(), 2);

    // Enable lock_on_sleep so guarded vaults lock on RDP disconnect while autonomous survives.
    svc.update_settings(SettingsUpdateDto {
        lock_on_sleep: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable lock_on_sleep");

    // Simulate WTS_REMOTE_DISCONNECT / WTS_SESSION_LOCK!
    let status_locked = svc
        .set_desktop_locked(true)
        .await
        .expect("lock desktop / RDP disconnect");
    assert!(status_locked.desktop_locked);
    assert!(
        !status_locked.agent_paused,
        "autonomous vault workspace must preserve unpaused state on RDP disconnect"
    );
    assert!(
        !svc.has_clipboard_secret(),
        "clipboard secret MUST always be cleared on desktop lock / RDP disconnect"
    );

    let vaults = svc.list_vaults().await.expect("list vaults while locked");
    let auto_summary = vaults.iter().find(|v| v.id == auto_id_str).unwrap();
    let guarded_summary = vaults.iter().find(|v| v.id == guarded_id_str).unwrap();
    assert!(
        !auto_summary.locked,
        "autonomous sandbox vault MUST stay unlocked across RDP disconnect"
    );
    assert!(
        guarded_summary.locked,
        "non-autonomous guarded vault MUST lock on desktop lock / RDP disconnect"
    );
    assert_eq!(
        svc.scoped_broker().secret_refs().live_count(),
        1,
        "guarded vault secretRefs must be purged on lock while autonomous vault survives"
    );

    // Explicit Lock All Vaults MUST lock ALL vaults (including autonomous) and purge ALL secretRefs!
    svc.lock_all_vaults().await.expect("explicit lock all");
    let vaults_all_locked = svc.list_vaults().await.expect("list after lock all");
    assert!(vaults_all_locked.iter().all(|v| v.locked));
    assert_eq!(
        svc.scoped_broker().secret_refs().live_count(),
        0,
        "explicit lock_all_vaults must purge all secretRefs"
    );
}

#[tokio::test]
async fn live_startup_auto_unlock_bounded_retry_recovers_missing_file_cancels_and_fails_fast_on_wrong_pw(
) {
    let fixture = create_temp_kdbx4_fixture();
    let keyring: Arc<dyn keeper_platform::keyring::KeyringBackend> =
        Arc::new(keeper_platform::keyring::InMemoryKeyring::new());
    let vid = fixture.vault_id.to_string();

    // 1. Register vault, save password in keyring, enable per-vault auto-unlock.
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("open init");
        svc.register_vault(
            Some(fixture.vault_id),
            "SMB Vault",
            fixture.vault_path.clone(),
            None,
        )
        .expect("register");
        svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock remember");
        svc.set_vault_auto_unlock(&vid, true)
            .await
            .expect("enable auto-unlock");
        svc.set_agent_paused(false).await.expect("unpause");
    }

    // Move the .kdbx file aside to simulate unmounted SMB Z:\ share on boot!
    let displaced = fixture.vault_path.with_extension("kdbx.offline");
    std::fs::rename(&fixture.vault_path, &displaced).expect("simulate offline SMB share");

    // 2. Startup auto-unlock sees MissingFile -> status = "retrying" in BOTH list_vaults & next_doctor_status!
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg,
                Some(Arc::clone(&keyring)),
                None,
                None,
            )
            .expect("reopen while offline"),
        );

        svc.start_startup_auto_unlock_with_schedule(
            &[Duration::from_millis(30)],
            Duration::from_secs(3),
        )
        .await;

        let vaults_retrying = svc.list_vaults().await.expect("list retrying");
        assert!(vaults_retrying[0].locked);
        assert_eq!(vaults_retrying[0].startup_unlock_status, "retrying");

        let doctor_retrying = svc
            .broker_service()
            .dispatch(
                json!({ "version": 1, "operation": "next_doctor_status" }),
                BrokerRequestContext {
                    caller: test_caller(),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(doctor_retrying["startup_retrying_count"], 1);
        assert_eq!(
            doctor_retrying["vaults"][0]["startup_unlock_status"],
            "retrying"
        );

        // Bring the SMB share online -> retry task unlocks automatically!
        std::fs::rename(&displaced, &fixture.vault_path).expect("bring SMB share online");

        let mut unlocked_ok = false;
        for _ in 0..40 {
            let v = svc.list_vaults().await.expect("poll vaults");
            if !v[0].locked && v[0].startup_unlock_status == "unlocked" {
                unlocked_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            unlocked_ok,
            "retry task must unlock vault once file appears"
        );

        let doctor_unlocked = svc
            .broker_service()
            .dispatch(
                json!({ "version": 1, "operation": "next_doctor_status" }),
                BrokerRequestContext {
                    caller: test_caller(),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(doctor_unlocked["startup_retrying_count"], 0);
        assert_eq!(
            doctor_unlocked["vaults"][0]["startup_unlock_status"],
            "unlocked"
        );
    }

    // 3. Cancellation test: disable auto-unlock cancels active retry task & sets status to "idle".
    std::fs::rename(&fixture.vault_path, &displaced).expect("take offline again");
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg,
                Some(Arc::clone(&keyring)),
                None,
                None,
            )
            .expect("reopen for cancel test"),
        );
        svc.start_startup_auto_unlock_with_schedule(
            &[Duration::from_millis(50)],
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(
            svc.list_vaults().await.unwrap()[0].startup_unlock_status,
            "retrying"
        );

        let disabled = svc
            .set_vault_auto_unlock(&vid, false)
            .await
            .expect("disable auto unlock cancels retry");
        assert!(!disabled.auto_unlock_on_startup);
        assert_eq!(disabled.startup_unlock_status, "idle");

        // Re-enable for timeout test below.
        svc.set_vault_auto_unlock(&vid, true)
            .await
            .expect("re-enable");
    }

    // 4. Timeout exhaustion test: missing file past max_duration -> "failed".
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg,
                Some(Arc::clone(&keyring)),
                None,
                None,
            )
            .expect("reopen for timeout test"),
        );
        svc.start_startup_auto_unlock_with_schedule(
            &[Duration::from_millis(25)],
            Duration::from_millis(90),
        )
        .await;
        assert_eq!(
            svc.list_vaults().await.unwrap()[0].startup_unlock_status,
            "retrying"
        );

        let mut failed_ok = false;
        for _ in 0..30 {
            if svc.list_vaults().await.unwrap()[0].startup_unlock_status == "failed" {
                failed_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            failed_ok,
            "exhausted retry budget must transition to failed"
        );
    }

    // 5. Wrong password fail-fast test: NEVER retries, immediately transitions to "failed"!
    std::fs::rename(&displaced, &fixture.vault_path).expect("restore file");
    let item_id = format!("vault-{}", fixture.vault_id);
    keyring
        .remember(&item_id, WRONG_PW)
        .expect("overwrite keyring with wrong password");
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg,
                Some(Arc::clone(&keyring)),
                None,
                None,
            )
            .expect("reopen with wrong saved pw"),
        );
        svc.start_startup_auto_unlock_with_schedule(
            &[Duration::from_millis(25)],
            Duration::from_secs(5),
        )
        .await;
        let vaults = svc.list_vaults().await.expect("list after wrong pw");
        assert!(vaults[0].locked);
        assert_eq!(
            vaults[0].startup_unlock_status, "failed",
            "wrong password must fail fast without retrying"
        );
    }

    // 6. Headless locked startup test: autonomous vault unlocks EVEN WHILE desktop_locked == true!
    keyring
        .remember(&item_id, MASTER_PW)
        .expect("restore valid password in keyring");
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("reopen to enable autonomous");
        svc.set_vault_autonomous_mode(
            &vid,
            true,
            Some(MASTER_PW.to_owned()),
            Some(trusted_pointer_interaction()),
        )
        .await
        .expect("enable autonomous");
    }
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let locked_monitor = Arc::new(MockSessionLockMonitor::new(SessionLockState::Locked));
        let svc = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg,
                Some(Arc::clone(&keyring)),
                Some(locked_monitor),
                None,
            )
            .expect("reopen on locked headless boot"),
        );
        let status = svc.get_status().await.expect("status");
        assert!(status.desktop_locked);
        assert!(
            !status.agent_paused,
            "headless boot with autonomous vault preserves unpaused state"
        );

        svc.start_startup_auto_unlock_with_schedule(
            &[Duration::from_millis(25)],
            Duration::from_secs(3),
        )
        .await;
        let vaults = svc.list_vaults().await.expect("list headless unlocked");
        assert!(
            !vaults[0].locked,
            "autonomous vault with auto_unlock_on_startup MUST unlock on headless locked boot"
        );
        assert_eq!(vaults[0].startup_unlock_status, "unlocked");
    }

    // 7. Indefinite offline-share retry (`max_duration = None`): keeps retrying across many
    //    intervals without giving up, then unlocks automatically once the share appears later.
    std::fs::rename(&fixture.vault_path, &displaced).expect("take offline for indefinite retry");
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg,
                Some(Arc::clone(&keyring)),
                None,
                None,
            )
            .expect("reopen for indefinite retry test"),
        );

        svc.start_startup_auto_unlock_with_limit(&[Duration::from_millis(15)], None)
            .await;

        // Wait across multiple retry intervals (>120ms) and assert it stays "retrying" (never "failed").
        tokio::time::sleep(Duration::from_millis(140)).await;
        let still_retrying = svc.list_vaults().await.expect("list still retrying");
        assert!(still_retrying[0].locked);
        assert_eq!(
            still_retrying[0].startup_unlock_status, "retrying",
            "indefinite startup retry must stay retrying while share is offline"
        );

        // Manual unlock attempt while share is still offline must fail with retryable error
        // AND keep "retrying" alive instead of killing auto-unlock for the session.
        assert!(svc.unlock_vault(&vid, None, false).await.is_err());
        assert_eq!(
            svc.list_vaults().await.unwrap()[0].startup_unlock_status,
            "retrying",
            "manual unlock against offline share must re-arm startup retry"
        );

        // Dropping Arc<LiveWorkspaceService> while an indefinite retry is active must not leak
        // (Weak reference inside spawn_startup_retry_task breaks Arc cycle so Drop runs).
        let weak_svc = Arc::downgrade(&svc);
        drop(svc);
        assert!(
            weak_svc.upgrade().is_none(),
            "indefinite startup retry task must not hold a strong Arc cycle"
        );
    }

    // Reopen with indefinite retry and bring file back online -> unlocks automatically!
    {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg,
                Some(Arc::clone(&keyring)),
                None,
                None,
            )
            .expect("reopen for indefinite recovery test"),
        );

        svc.start_startup_auto_unlock_with_limit(&[Duration::from_millis(15)], None)
            .await;

        // Bring the file back online -> unlocks automatically!
        std::fs::rename(&displaced, &fixture.vault_path).expect("bring share back online");
        let mut unlocked_ok = false;
        for _ in 0..40 {
            let v = svc.list_vaults().await.expect("poll indefinite unlock");
            if !v[0].locked && v[0].startup_unlock_status == "unlocked" {
                unlocked_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            unlocked_ok,
            "indefinite retry task must unlock vault once delayed share returns"
        );
    }
}

#[tokio::test]
async fn desktop_lock_unlock_respects_unlock_on_desktop_unlock_false_while_resuming_paused_retries()
{
    let fixture = create_temp_kdbx4_fixture();
    let keyring: Arc<dyn keeper_platform::keyring::KeyringBackend> =
        Arc::new(keeper_platform::keyring::InMemoryKeyring::new());
    let vid_online = fixture.vault_id.to_string();

    // Create a second guarded vault whose file will be taken offline during startup.
    let offline_path = fixture.vault_path.with_file_name("offline-guarded.kdbx");
    let offline_displaced = fixture
        .vault_path
        .with_file_name("offline-guarded.kdbx.offline");
    let mut offline_vault = KdbxVault::create_new(
        "Offline Guarded",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create offline vault");
    offline_vault
        .save_to_new_file(&offline_path)
        .expect("save offline vault");

    // 1. Register both vaults with saved passwords, auto_unlock_on_startup=true, and
    //    unlock_on_desktop_unlock=false (default).
    let vid_offline = {
        let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
        let svc = LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("open setup");
        svc.register_vault(
            Some(fixture.vault_id),
            "Online Guarded",
            fixture.vault_path.clone(),
            None,
        )
        .expect("register online vault");
        svc.unlock_vault(&vid_online, Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock online & remember");
        svc.set_vault_auto_unlock(&vid_online, true)
            .await
            .expect("enable auto unlock online");
        let added = svc
            .add_vault(
                Some("Offline Guarded".to_owned()),
                offline_path.to_string_lossy().into_owned(),
                None,
            )
            .await
            .expect("add offline vault");
        svc.unlock_vault(&added.id, Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock offline & remember");
        svc.set_vault_auto_unlock(&added.id, true)
            .await
            .expect("enable auto unlock offline");
        let settings = svc.get_settings().await.expect("get settings");
        assert!(
            !settings.unlock_on_desktop_unlock,
            "default unlock_on_desktop_unlock must be false"
        );
        added.id
    };

    // Take the second vault offline before reopening.
    std::fs::rename(&offline_path, &offline_displaced).expect("displace offline vault");

    // 2. Boot via Arc<LiveWorkspaceService> + start_startup_auto_unlock_with_limit (populates self_weak).
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = Arc::new(
        LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("reopen production Arc service"),
    );
    svc.start_startup_auto_unlock_with_limit(&[Duration::from_millis(25)], None)
        .await;

    let vaults = svc.list_vaults().await.expect("list after startup");
    let v_online = vaults.iter().find(|v| v.id == vid_online).unwrap();
    let v_offline = vaults.iter().find(|v| v.id == vid_offline).unwrap();
    assert!(!v_online.locked, "online guarded vault unlocks at startup");
    assert!(v_offline.locked);
    assert_eq!(v_offline.startup_unlock_status, "retrying");

    // Enable lock_on_sleep before testing workstation lock on guarded vaults.
    svc.update_settings(SettingsUpdateDto {
        lock_on_sleep: Some(true),
        ..Default::default()
    })
    .await
    .expect("enable lock_on_sleep");

    // 3. Workstation lock: online vault locks; offline vault retry pauses ("idle").
    svc.set_desktop_locked(true).await.expect("lock desktop");
    let locked_vaults = svc.list_vaults().await.expect("list while desktop locked");
    let v_online = locked_vaults.iter().find(|v| v.id == vid_online).unwrap();
    let v_offline = locked_vaults.iter().find(|v| v.id == vid_offline).unwrap();
    assert!(v_online.locked);
    assert!(v_offline.locked);
    assert_eq!(v_offline.startup_unlock_status, "idle");

    // 4. Workstation unlock with unlock_on_desktop_unlock == false:
    //    - online guarded vault MUST STAY LOCKED (no security bypass!)
    //    - offline vault whose retry was paused by desktop lock MUST RESUME "retrying"
    svc.set_desktop_locked(false).await.expect("unlock desktop");
    let unlocked_vaults = svc.list_vaults().await.expect("list after desktop unlock");
    let v_online = unlocked_vaults.iter().find(|v| v.id == vid_online).unwrap();
    let v_offline = unlocked_vaults
        .iter()
        .find(|v| v.id == vid_offline)
        .unwrap();
    assert!(
        v_online.locked,
        "online guarded vault MUST stay locked across desktop lock/unlock when unlock_on_desktop_unlock=false"
    );
    assert!(v_offline.locked);
    assert_eq!(
        v_offline.startup_unlock_status, "retrying",
        "paused offline guarded vault retry must resume on desktop unlock"
    );

    // Cleanup displaced file before drop.
    let _ = std::fs::rename(&offline_displaced, &offline_path);
}

#[tokio::test]
async fn live_desktop_lock_during_in_flight_unlock_and_locked_list_consumers_and_retry_status_reset(
) {
    // 1. Create a production-strength Argon2id KDBX4 vault so `unlock_vault` spends real time
    //    inside `spawn_blocking` while a concurrent `set_desktop_locked(true)` fires.
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("keeper-data");
    let guarded_path = dir.path().join("slow-guarded.kdbx");

    let mut vault = KdbxVault::create_new(
        "Slow Guarded Vault",
        KdbxVault::default_kdbx4_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create default Argon2id guarded vault");
    let gid = vault.create_group(None, "Ops").expect("group");
    vault
        .create_entry(
            gid,
            CreateEntryInput {
                title: "Guarded Key".into(),
                username: "owner".into(),
                password: Some(Zeroizing::new("TopSecret!99".into())),
                url: "https://vault.example".into(),
                notes: None,
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("entry");
    vault
        .save_to_new_file(&guarded_path)
        .expect("save slow guarded vault");

    let keyring: Arc<dyn keeper_platform::keyring::KeyringBackend> =
        Arc::new(keeper_platform::keyring::InMemoryKeyring::new());
    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = Arc::new(
        LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(Arc::clone(&keyring)),
            None,
            None,
        )
        .expect("open live"),
    );
    let vault_id = Uuid::new_v4();
    let vid = vault_id.to_string();
    svc.register_vault(
        Some(vault_id),
        "Slow Guarded Vault",
        guarded_path.clone(),
        None,
    )
    .expect("register");

    // Race in-flight unlock against `set_desktop_locked(true)`!
    let svc_unlock = Arc::clone(&svc);
    let vid_unlock = vid.clone();
    let unlock_handle = tokio::spawn(async move {
        svc_unlock
            .unlock_vault(&vid_unlock, Some(MASTER_PW.to_owned()), false)
            .await
    });

    // Give `unlock_vault` a brief head start to pass its pre-check and enter Argon2id KDF.
    tokio::time::sleep(Duration::from_millis(15)).await;
    let locked_status = svc
        .set_desktop_locked(true)
        .await
        .expect("lock desktop during in-flight unlock");
    assert!(locked_status.desktop_locked);

    let _unlock_outcome = unlock_handle.await.expect("join unlock task");

    // Post-await TOCTOU re-check + per-vault serialization MUST guarantee the Guarded vault is
    // locked in BOTH workspace sessions AND the underlying vault provider!
    let vaults = svc.list_vaults().await.expect("list vaults");
    assert!(
        vaults[0].locked,
        "guarded vault must NEVER remain unlocked after concurrent desktop lock"
    );
    assert!(
        svc.scoped_broker()
            .vault_provider()
            .owner_snapshot(vault_id)
            .await
            .is_err(),
        "vault provider must NOT retain an opened handle for a guarded vault after desktop lock"
    );

    // `list_consumers` MUST return `ServiceError::Locked` while desktop is locked!
    let locked_consumers = svc.list_consumers().await;
    assert!(
        matches!(locked_consumers, Err(ServiceError::Locked(_))),
        "list_consumers must return Locked when desktop is locked, got {locked_consumers:?}"
    );

    // Unlock desktop -> `list_consumers` succeeds again.
    svc.set_desktop_locked(false).await.expect("unlock desktop");
    assert!(svc
        .list_consumers()
        .await
        .expect("list_consumers while unlocked")
        .is_empty());

    // 2. [Hydrogen Low-1] Manual `unlock_vault` cancelling a Retrying startup task must clear
    //    `startup_unlock_status` from `"retrying"` to `"idle"` (retryable) or `"failed"` (permanent)!
    let fast_fixture = create_temp_kdbx4_fixture();
    let fast_vid = fast_fixture.vault_id.to_string();
    let fast_kr: Arc<dyn keeper_platform::keyring::KeyringBackend> =
        Arc::new(keeper_platform::keyring::InMemoryKeyring::new());
    {
        let cfg2 = LiveWorkspaceConfig::for_data_dir(&fast_fixture.data_dir);
        let svc2 = LiveWorkspaceService::open_for_testing_with_backends(
            cfg2,
            Some(Arc::clone(&fast_kr)),
            None,
            None,
        )
        .expect("open init");
        svc2.register_vault(
            Some(fast_fixture.vault_id),
            "SMB Retry Reset Vault",
            fast_fixture.vault_path.clone(),
            None,
        )
        .expect("register");
        svc2.unlock_vault(&fast_vid, Some(MASTER_PW.to_owned()), true)
            .await
            .expect("unlock remember");
        svc2.set_vault_auto_unlock(&fast_vid, true)
            .await
            .expect("enable auto unlock");
    }

    let offline_path = fast_fixture.vault_path.with_extension("kdbx.offline");
    std::fs::rename(&fast_fixture.vault_path, &offline_path).expect("move offline");

    // Case A: manual unlock fails with retryable MissingFile -> status transitions Retrying -> Idle!
    {
        let cfg2 = LiveWorkspaceConfig::for_data_dir(&fast_fixture.data_dir);
        let svc2 = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg2,
                Some(Arc::clone(&fast_kr)),
                None,
                None,
            )
            .expect("reopen offline"),
        );
        svc2.start_startup_auto_unlock_with_schedule(
            &[Duration::from_secs(10)],
            Duration::from_secs(30),
        )
        .await;
        assert_eq!(
            svc2.list_vaults().await.unwrap()[0].startup_unlock_status,
            "retrying"
        );

        let err = svc2
            .unlock_vault(&fast_vid, Some(MASTER_PW.to_owned()), false)
            .await
            .expect_err("offline manual unlock fails");
        assert!(matches!(err, ServiceError::NotFound(_)));
        assert_eq!(
            svc2.list_vaults().await.unwrap()[0].startup_unlock_status,
            "retrying",
            "manual unlock against offline share must re-arm startup retry while vault remains eligible"
        );
    }

    // Case B: manual unlock fails with permanent wrong password -> status transitions Retrying -> Failed!
    {
        let cfg2 = LiveWorkspaceConfig::for_data_dir(&fast_fixture.data_dir);
        let svc2 = Arc::new(
            LiveWorkspaceService::open_for_testing_with_backends(
                cfg2,
                Some(Arc::clone(&fast_kr)),
                None,
                None,
            )
            .expect("reopen offline 2"),
        );
        svc2.start_startup_auto_unlock_with_schedule(
            &[Duration::from_secs(10)],
            Duration::from_secs(30),
        )
        .await;
        assert_eq!(
            svc2.list_vaults().await.unwrap()[0].startup_unlock_status,
            "retrying"
        );

        // Bring file back online, then attempt manual unlock with WRONG password!
        std::fs::rename(&offline_path, &fast_fixture.vault_path).expect("restore file");
        let err = svc2
            .unlock_vault(&fast_vid, Some(WRONG_PW.to_owned()), false)
            .await
            .expect_err("wrong password manual unlock fails");
        assert!(matches!(err, ServiceError::Validation(_)));
        assert_eq!(
            svc2.list_vaults().await.unwrap()[0].startup_unlock_status,
            "failed",
            "manual unlock cancelling Retrying with permanent error must transition to failed"
        );
    }
}

#[tokio::test]
async fn live_trusted_ui_interaction_enforced_for_autonomous_enable_pair_and_revoke_consumer() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");
    let vid = fixture.vault_id.to_string();

    svc.register_vault(
        Some(fixture.vault_id),
        "Guarded Vault",
        fixture.vault_path.clone(),
        None,
    )
    .expect("register");
    svc.unlock_vault(&vid, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock");

    let current_exe = std::env::current_exe()
        .expect("current test exe")
        .to_string_lossy()
        .into_owned();

    let untrusted = TrustedUiInteractionDto {
        interaction_type: Some("pointer".to_owned()),
        settle_elapsed_ms: Some(2_000),
        is_trusted: Some(false),
    };
    let fast_keyboard = TrustedUiInteractionDto {
        interaction_type: Some("keyboard".to_owned()),
        settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS - 10),
        is_trusted: Some(true),
    };
    let settled_keyboard = TrustedUiInteractionDto {
        interaction_type: Some("keyboard".to_owned()),
        settle_elapsed_ms: Some(KEYBOARD_CONFIRM_SETTLE_DELAY_MS),
        is_trusted: Some(true),
    };

    // 1. set_vault_autonomous_mode(enabled=true) rejects None, untrusted, and sub-750ms keyboard!
    assert_eq!(
        svc.set_vault_autonomous_mode(&vid, true, Some(MASTER_PW.to_owned()), None)
            .await
            .expect_err("missing interaction rejected"),
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );
    assert_eq!(
        svc.set_vault_autonomous_mode(
            &vid,
            true,
            Some(MASTER_PW.to_owned()),
            Some(untrusted.clone()),
        )
        .await
        .expect_err("untrusted interaction rejected"),
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );
    assert!(matches!(
        svc.set_vault_autonomous_mode(
            &vid,
            true,
            Some(MASTER_PW.to_owned()),
            Some(fast_keyboard.clone()),
        )
        .await,
        Err(ServiceError::Security(
            ReviewSecurityError::SettleDelayNotElapsed { .. }
        ))
    ));

    // Settled keyboard (>= 750ms) succeeds!
    let enabled = svc
        .set_vault_autonomous_mode(
            &vid,
            true,
            Some(MASTER_PW.to_owned()),
            Some(settled_keyboard.clone()),
        )
        .await
        .expect("settled keyboard enables autonomous mode");
    assert!(enabled.autonomous_sandbox);

    // Disabling Autonomous Sandbox Mode succeeds immediately with NO interaction and NO password!
    let disabled = svc
        .set_vault_autonomous_mode(&vid, false, None, None)
        .await
        .expect("disable autonomous mode stays instant without interaction");
    assert!(!disabled.autonomous_sandbox);

    // 2. pair_consumer rejects None, untrusted, and sub-750ms keyboard!
    assert_eq!(
        svc.pair_consumer(&vid, MASTER_PW.to_owned(), "fishtank", &current_exe, None)
            .await
            .expect_err("missing interaction rejected"),
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );
    assert_eq!(
        svc.pair_consumer(
            &vid,
            MASTER_PW.to_owned(),
            "fishtank",
            &current_exe,
            Some(untrusted.clone()),
        )
        .await
        .expect_err("untrusted pair rejected"),
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );
    assert!(matches!(
        svc.pair_consumer(
            &vid,
            MASTER_PW.to_owned(),
            "fishtank",
            &current_exe,
            Some(fast_keyboard.clone()),
        )
        .await,
        Err(ServiceError::Security(
            ReviewSecurityError::SettleDelayNotElapsed { .. }
        ))
    ));

    // Trusted pointer succeeds!
    let paired = svc
        .pair_consumer(
            &vid,
            MASTER_PW.to_owned(),
            "fishtank",
            &current_exe,
            Some(trusted_pointer_interaction()),
        )
        .await
        .expect("trusted pointer pairs consumer");
    assert_eq!(paired.consumer_id, "fishtank");

    // 3. revoke_consumer rejects None, untrusted, and sub-750ms keyboard!
    assert_eq!(
        svc.revoke_consumer("fishtank", None)
            .await
            .expect_err("missing interaction rejected"),
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );
    assert_eq!(
        svc.revoke_consumer("fishtank", Some(untrusted))
            .await
            .expect_err("untrusted revoke rejected"),
        ServiceError::Security(ReviewSecurityError::UntrustedEvent)
    );
    assert!(matches!(
        svc.revoke_consumer("fishtank", Some(fast_keyboard)).await,
        Err(ServiceError::Security(
            ReviewSecurityError::SettleDelayNotElapsed { .. }
        ))
    ));

    // Settled keyboard succeeds!
    let revoked = svc
        .revoke_consumer("fishtank", Some(settled_keyboard))
        .await
        .expect("settled keyboard revokes consumer");
    assert!(revoked);
}

#[tokio::test]
async fn live_copy_protected_secret_uses_clipboard_driver_and_rejects_when_locked() {
    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let svc = LiveWorkspaceService::open_for_testing(cfg, None).expect("open live");

    // Empty secret rejected.
    assert!(matches!(
        svc.copy_protected_secret(SecretInput::new("")).await,
        Err(ServiceError::Validation(_))
    ));

    // Unlocked desktop: copies via ClipboardDriver with TTL and clears on desktop lock!
    let secret_val = "kpc_one_time_consumer_secret_abcdef0123456789";
    let receipt = svc
        .copy_protected_secret(SecretInput::new(secret_val))
        .await
        .expect("copy protected secret");
    assert_eq!(receipt.kind, "protected_secret");
    assert!(receipt.ttl_seconds > 0);
    assert!(svc.has_clipboard_secret());

    let clip_backend = svc.mock_clipboard_backend().expect("mock clipboard");
    assert_eq!(clip_backend.current_text().as_deref(), Some(secret_val));

    // Locking desktop immediately clears clipboard and rejects new copies!
    svc.set_desktop_locked(true).await.expect("lock desktop");
    assert!(!svc.has_clipboard_secret());
    assert!(clip_backend.current_text().is_none());

    let locked_copy = svc
        .copy_protected_secret(SecretInput::new(secret_val))
        .await;
    assert!(
        matches!(locked_copy, Err(ServiceError::Locked(_))),
        "copy_protected_secret must reject when desktop is locked, got {locked_copy:?}"
    );
}

#[tokio::test]
async fn live_unlock_vault_with_slow_keyring_does_not_block_broker_state() {
    use std::sync::mpsc;

    struct BlockingKeyring {
        entered_tx: std::sync::Mutex<Option<mpsc::Sender<()>>>,
        release_rx: std::sync::Mutex<Option<mpsc::Receiver<()>>>,
        inner: keeper_platform::keyring::InMemoryKeyring,
    }

    impl keeper_platform::keyring::KeyringBackend for BlockingKeyring {
        fn remember(&self, item_id: &str, password: &str) -> keeper_platform::Result<()> {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
            }
            self.inner.remember(item_id, password)
        }

        fn retrieve(&self, item_id: &str) -> keeper_platform::Result<zeroize::Zeroizing<String>> {
            self.inner.retrieve(item_id)
        }

        fn remove(&self, item_id: &str) -> keeper_platform::Result<()> {
            self.inner.remove(item_id)
        }

        fn remove_all(&self) -> keeper_platform::Result<usize> {
            self.inner.remove_all()
        }
    }

    let fixture = create_temp_kdbx4_fixture();
    let cfg = LiveWorkspaceConfig::for_data_dir(&fixture.data_dir);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let kr = Arc::new(BlockingKeyring {
        entered_tx: std::sync::Mutex::new(Some(entered_tx)),
        release_rx: std::sync::Mutex::new(Some(release_rx)),
        inner: keeper_platform::keyring::InMemoryKeyring::new(),
    });
    let svc = Arc::new(
        LiveWorkspaceService::open_for_testing_with_backends(cfg, Some(kr), None, None)
            .expect("open live with slow keyring"),
    );

    let added = svc
        .add_vault(
            Some("SlowKeyring".to_owned()),
            fixture.vault_path.to_string_lossy().into_owned(),
            None,
        )
        .await
        .expect("add vault");

    let svc_unlock = Arc::clone(&svc);
    let vid = added.id.clone();
    let unlock_task = tokio::spawn(async move {
        svc_unlock
            .unlock_vault(&vid, Some(MASTER_PW.to_owned()), true)
            .await
    });

    // Wait until `kr.remember()` is actively blocked.
    tokio::task::spawn_blocking(move || {
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("kr.remember must be reached")
    })
    .await
    .expect("wait entered");

    // While `kr.remember()` is blocked, concurrent broker state reads MUST NOT block!
    let status_res =
        tokio::time::timeout(std::time::Duration::from_secs(2), svc.get_status()).await;
    assert!(
        status_res.is_ok(),
        "get_status must not deadlock while keyring remember is blocked"
    );
    let vaults_res =
        tokio::time::timeout(std::time::Duration::from_secs(2), svc.list_vaults()).await;
    assert!(
        vaults_res.is_ok(),
        "list_vaults must not deadlock while keyring remember is blocked"
    );

    // Release keyring and verify unlock completes cleanly with saved password.
    release_tx.send(()).expect("release keyring");
    let unlocked = unlock_task
        .await
        .expect("join unlock")
        .expect("unlock succeeded");
    assert!(!unlocked.locked);
    assert!(unlocked.has_saved_password);
}

#[tokio::test]
async fn cross_vault_move_and_copy_preserve_secrets_enforce_autonomous_gate_and_redact_audit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let src_path = dir.path().join("personal.kdbx");
    let dst_path = dir.path().join("sandbox.kdbx");

    let mut src_vault = KdbxVault::create_new(
        "Personal",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create src");
    let src_grp = src_vault.create_group(None, "Work").expect("src group");
    let entry_id = src_vault
        .create_entry(
            src_grp,
            keeper_vault::CreateEntryInput {
                title: "Forgejo Deploy Token".to_owned(),
                username: "deploy-bot".to_owned(),
                url: "https://git.internal.example".to_owned(),
                notes: Some("CI deploy credential".to_owned()),
                password: Some(Zeroizing::new("CrossVault!Secret#42".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create entry");
    src_vault
        .set_entry_custom_attribute(
            entry_id,
            "otp",
            "otpauth://totp/Forgejo:deploy-bot?secret=JBSWY3DPEHPK3PXP",
            true,
        )
        .expect("set otp");
    src_vault
        .set_entry_custom_attribute(
            entry_id,
            "keeper.origins",
            "https://git.internal.example",
            false,
        )
        .expect("set origins");
    src_vault
        .set_entry_tags(entry_id, vec!["agent:deny".to_owned()])
        .expect("set tags");
    src_vault.save_to_new_file(&src_path).expect("save src");

    let mut dst_vault = KdbxVault::create_new(
        "Agent Sandbox",
        KdbxVault::fast_test_config(),
        Zeroizing::new(MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create dst");
    let dst_grp = dst_vault.create_group(None, "Services").expect("dst group");
    let dst_entry_id = dst_vault
        .create_entry(
            dst_grp,
            keeper_vault::CreateEntryInput {
                title: "Reverse Move Target".to_owned(),
                username: "rev-user".to_owned(),
                url: "https://rev.internal.example".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("Rev!Secret#99".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("create dst entry");
    dst_vault.save_to_new_file(&dst_path).expect("save dst");

    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc =
        Arc::new(LiveWorkspaceService::open_for_testing(cfg, None).expect("open live workspace"));
    let personal = svc
        .add_vault(
            Some("Personal".to_owned()),
            src_path.to_string_lossy().into_owned(),
            None,
        )
        .await
        .expect("add personal");
    let sandbox = svc
        .add_vault(
            Some("Agent Sandbox".to_owned()),
            dst_path.to_string_lossy().into_owned(),
            None,
        )
        .await
        .expect("add sandbox");

    svc.unlock_vault(&personal.id, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock personal");

    // Moving into a locked destination vault must fail cleanly.
    let locked_err = svc
        .move_entry_to_vault(keeper_ui::MoveEntryToVaultInput {
            source_vault_id: personal.id.clone(),
            entry_id: entry_id.to_string(),
            target_vault_id: sandbox.id.clone(),
            target_group_id: None,
            copy_only: false,
            interaction: None,
        })
        .await
        .expect_err("locked destination rejected");
    assert!(matches!(locked_err, ServiceError::Locked(_)));

    // Same-vault transfer must be rejected with Validation.
    let same_err = svc
        .move_entry_to_vault(keeper_ui::MoveEntryToVaultInput {
            source_vault_id: personal.id.clone(),
            entry_id: entry_id.to_string(),
            target_vault_id: personal.id.clone(),
            target_group_id: None,
            copy_only: false,
            interaction: None,
        })
        .await
        .expect_err("same vault rejected");
    assert!(matches!(same_err, ServiceError::Validation(_)));

    // Unlock sandbox and enable Autonomous Sandbox Mode on it.
    svc.unlock_vault(&sandbox.id, Some(MASTER_PW.to_owned()), false)
        .await
        .expect("unlock sandbox");
    let trusted_click = keeper_ui::TrustedUiInteractionDto {
        interaction_type: Some("pointer".to_owned()),
        settle_elapsed_ms: Some(500),
        is_trusted: Some(true),
    };
    svc.set_vault_autonomous_mode(
        &sandbox.id,
        true,
        Some(MASTER_PW.to_owned()),
        Some(trusted_click.clone()),
    )
    .await
    .expect("enable autonomous sandbox");

    // Guarded -> Autonomous promotion MUST reject missing/untrusted interaction!
    let gate_err = svc
        .move_entry_to_vault(keeper_ui::MoveEntryToVaultInput {
            source_vault_id: personal.id.clone(),
            entry_id: entry_id.to_string(),
            target_vault_id: sandbox.id.clone(),
            target_group_id: Some(dst_grp.to_string()),
            copy_only: true,
            interaction: None,
        })
        .await
        .expect_err("guarded->autonomous without trusted interaction must fail");
    assert!(matches!(gate_err, ServiceError::Security(_)));

    // Copy with trusted interaction into Services folder preserves original AND copies all metadata.
    let copy_outcome = svc
        .move_entry_to_vault(keeper_ui::MoveEntryToVaultInput {
            source_vault_id: personal.id.clone(),
            entry_id: entry_id.to_string(),
            target_vault_id: sandbox.id.clone(),
            target_group_id: Some(dst_grp.to_string()),
            copy_only: true,
            interaction: Some(trusted_click.clone()),
        })
        .await
        .expect("copy entry");
    assert!(copy_outcome.copied);
    assert!(!copy_outcome.source_deleted);
    assert_eq!(copy_outcome.entry.vault_id, sandbox.id);
    assert_eq!(copy_outcome.entry.group_id, dst_grp.to_string());
    assert_eq!(copy_outcome.entry.title, "Forgejo Deploy Token");
    assert!(copy_outcome.entry.has_password);
    assert!(copy_outcome.entry.has_totp);
    assert!(copy_outcome.entry.agent_denied);
    assert_eq!(
        copy_outcome.entry.keeper_origins,
        vec!["https://git.internal.example:443/".to_owned()]
    );
    // Original still exists in Personal after copy.
    assert!(svc
        .get_entry_detail(&personal.id, &entry_id.to_string())
        .await
        .is_ok());

    // Delete the copied entry, then test concurrent opposite-direction moves (Personal <-> Sandbox)
    // to prove zero AB-BA deadlock + full source deletion + immediate SecretRefStore purge + disk persistence.
    svc.delete_entry(&sandbox.id, &copy_outcome.entry.id)
        .await
        .expect("cleanup copy");

    // Mint a live Tier 3 secretRef on `dst_entry_id` inside Autonomous Sandbox BEFORE moving it out
    // to Personal (Guarded) to verify the move immediately purges cached plaintext tokens from RAM.
    let minted_ref = svc
        .broker_service()
        .scoped()
        .secret_refs()
        .mint(
            "fishtank-test",
            "https://rev.internal.example",
            uuid::Uuid::parse_str(&sandbox.id).unwrap(),
            dst_entry_id,
            keeper_core::SecretField::Password,
            Zeroizing::new(b"Rev!Secret#99".to_vec()),
            300,
        )
        .expect("mint secret_ref");

    let svc_a = Arc::clone(&svc);
    let svc_b = Arc::clone(&svc);
    let personal_id = personal.id.clone();
    let sandbox_id = sandbox.id.clone();
    let click_a = trusted_click.clone();
    let (res_a, res_b) = tokio::join!(
        svc_a.move_entry_to_vault(keeper_ui::MoveEntryToVaultInput {
            source_vault_id: personal_id.clone(),
            entry_id: entry_id.to_string(),
            target_vault_id: sandbox_id.clone(),
            target_group_id: Some(dst_grp.to_string()),
            copy_only: false,
            interaction: Some(click_a),
        }),
        svc_b.move_entry_to_vault(keeper_ui::MoveEntryToVaultInput {
            source_vault_id: sandbox_id.clone(),
            entry_id: dst_entry_id.to_string(),
            target_vault_id: personal_id.clone(),
            target_group_id: Some(src_grp.to_string()),
            copy_only: false,
            interaction: None,
        }),
    );

    let moved_to_sandbox = res_a.expect("move personal -> sandbox");
    let moved_to_personal = res_b.expect("move sandbox -> personal");
    assert!(moved_to_sandbox.source_deleted);
    assert!(moved_to_personal.source_deleted);

    // Moving `dst_entry_id` out of Autonomous Sandbox MUST have purged its live secretRef immediately!
    let redeem_after_move = svc.broker_service().scoped().secret_refs().redeem_verified(
        "fishtank-test",
        "https://rev.internal.example",
        &minted_ref.secret_ref,
        |_| true,
    );
    assert!(
        redeem_after_move.is_err(),
        "live secretRef for entry moved out of Autonomous vault must be purged immediately"
    );

    // Originals are gone from their source vaults.
    assert!(svc
        .get_entry_detail(&personal.id, &entry_id.to_string())
        .await
        .is_err());
    assert!(svc
        .get_entry_detail(&sandbox.id, &dst_entry_id.to_string())
        .await
        .is_err());

    // Re-open both .kdbx files directly from disk to verify secrets persisted with zero loss.
    let disk_sandbox =
        KdbxVault::open(&dst_path, Zeroizing::new(MASTER_PW.to_owned()), None, false)
            .expect("reopen sandbox");
    let moved_sandbox_uuid = uuid::Uuid::parse_str(&moved_to_sandbox.entry.id).unwrap();
    assert_eq!(
        disk_sandbox
            .entry_password(moved_sandbox_uuid)
            .unwrap()
            .as_str(),
        "CrossVault!Secret#42"
    );
    let (disk_totp, _) = disk_sandbox.entry_totp_secret(moved_sandbox_uuid).unwrap();
    assert!(disk_totp.as_str().contains("JBSWY3DPEHPK3PXP"));

    let disk_personal =
        KdbxVault::open(&src_path, Zeroizing::new(MASTER_PW.to_owned()), None, false)
            .expect("reopen personal");
    let moved_personal_uuid = uuid::Uuid::parse_str(&moved_to_personal.entry.id).unwrap();
    assert_eq!(
        disk_personal
            .entry_password(moved_personal_uuid)
            .unwrap()
            .as_str(),
        "Rev!Secret#99"
    );

    // Verify DTOs and audit log contain zero plaintext secrets.
    let outcome_json = serde_json::to_string(&moved_to_sandbox).unwrap();
    assert!(!outcome_json.contains("CrossVault!Secret#42"));
    assert!(!outcome_json.contains("JBSWY3DPEHPK3PXP"));

    let activity = svc
        .list_activity(&keeper_ui::ActivityFilter::default())
        .await
        .expect("list activity");
    let activity_json = serde_json::to_string(&activity).unwrap();
    assert!(activity_json.contains("Move entry to vault"));
    assert!(!activity_json.contains("CrossVault!Secret#42"));
    assert!(!activity_json.contains("Rev!Secret#99"));
}
