//! Two-instance loopback HTTPS E2E integration test suite for Keeper v0.5.0 Remote User Prompts.
//!
//! Spins up:
//! - **Instance A (Agent VM):** `LiveWorkspaceService` + local `.kdbx` vault (in-process KDBX4 +
//!   `InMemoryKeyring`) + `RemoteUserStore`.
//! - **Instance B (User Desktop Receiver):** `LiveWorkspaceService` with **ZERO local vaults** +
//!   `RemoteReceiverHandle` on real loopback TLS 1.3 (`allow_loopback = true`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use keeper_broker::{BrokerRequestContext, NextApprovalDecision, RemoteOwnerPromptSubmission};
use keeper_core::remote::{
    PairingUri, RemotePromptCreateRequest, RemotePromptKindSpec, REMOTE_PROTOCOL_VERSION,
};
use keeper_platform::keyring::{InMemoryKeyring, KeyringBackend};
use keeper_platform::session::{MockSessionLockMonitor, SessionLockState};
use keeper_transports::remote_client::{
    cancel_remote_prompt, create_remote_prompt, ping_remote_user, poll_remote_prompt,
    RemoteClientConfig, RemoteClientError,
};
use keeper_ui::{
    create_pairing, reject_secret_argv_tokens, save_remote_receiver_config,
    AddPairedRemoteUserInput, LiveWorkspaceConfig, LiveWorkspaceService,
    NextApprovalDecisionChoice, NextApprovalDecisionInput, RemoteReceiverConfig,
    RemoteReceiverHandle, SettingsUpdateDto, TrustedUiInteractionDto, UpdateRemoteReceiverInput,
    WorkspaceService,
};
use keeper_vault::{CreateEntryInput, KdbxVault, SecretText};
use serde_json::json;
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

const TEST_MASTER_PW: &str = "RemoteE2eVaultPass!2026";

async fn setup_agent_vm_instance() -> (
    tempfile::TempDir,
    Arc<LiveWorkspaceService>,
    Uuid,
    Arc<InMemoryKeyring>,
) {
    let dir = tempdir().expect("agent vm tempdir");
    let data_dir = dir.path().join("agent-vm-data");
    let vault_path = dir.path().join("agent-vault.kdbx");

    let mut vault = KdbxVault::create_new(
        "Agent VM Vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new(TEST_MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create agent vault");
    let gid = vault.create_group(None, "Apps").expect("group");
    vault
        .create_entry(
            gid,
            CreateEntryInput {
                title: "Seed API Key".to_owned(),
                username: "service".to_owned(),
                password: Some(Zeroizing::new("SeedSecretToken!99".to_owned())),
                url: "https://api.example.test".to_owned(),
                notes: None,
                generate_password: false,
                allow_root: false,
            },
        )
        .expect("seed entry");
    vault.save_to_new_file(&vault_path).expect("save vault");

    let kr = Arc::new(InMemoryKeyring::new());
    let kr_dyn: Arc<dyn KeyringBackend> = kr.clone();
    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = Arc::new(
        LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(kr_dyn),
            Some(Arc::new(MockSessionLockMonitor::new(
                SessionLockState::Unlocked,
            ))),
            None,
        )
        .expect("open agent vm live service"),
    );

    let vault_id = Uuid::new_v4();
    svc.register_vault(Some(vault_id), "Agent VM Vault", vault_path, None)
        .expect("register vault");
    svc.unlock_vault(
        &vault_id.to_string(),
        Some(TEST_MASTER_PW.to_owned()),
        false,
    )
    .await
    .expect("unlock agent vault");
    svc.set_agent_paused(false).await.expect("unpause agent vm");

    (dir, svc, vault_id, kr)
}

async fn setup_zero_vault_receiver_instance() -> (
    tempfile::TempDir,
    Arc<LiveWorkspaceService>,
    RemoteReceiverHandle,
    String,
) {
    let dir = tempdir().expect("receiver tempdir");
    let data_dir = dir.path().join("desktop-receiver-data");
    let kr: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());
    let cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    let svc = Arc::new(
        LiveWorkspaceService::open_for_testing_with_backends(
            cfg,
            Some(kr),
            Some(Arc::new(MockSessionLockMonitor::new(
                SessionLockState::Unlocked,
            ))),
            None,
        )
        .expect("open receiver live service"),
    );

    // Instance B has ZERO local vaults!
    assert!(svc.list_vaults().await.unwrap().is_empty());

    let rcfg = RemoteReceiverConfig {
        enabled: true,
        owner_label: "alice".to_owned(),
        bind_addr: "127.0.0.1:0".to_owned(),
        advertise_host: Some("127.0.0.1".to_owned()),
        allow_loopback: true,
        ..RemoteReceiverConfig::default()
    };
    save_remote_receiver_config(&data_dir, &rcfg).expect("save receiver config");

    let handle = RemoteReceiverHandle::start(
        data_dir.clone(),
        svc.scoped_broker().clone(),
        "desktop",
        rcfg,
        false,
    )
    .await
    .expect("start loopback remote receiver");

    let (_summary, pairing_uri, updated_cfg) =
        create_pairing(&data_dir, "agent-vm-01", Some(handle.bound_addr()))
            .expect("create pairing");
    handle.reload_config(updated_cfg);

    (dir, svc, handle, (*pairing_uri).clone())
}

async fn wait_for_receiver_owner_prompt(
    receiver: &LiveWorkspaceService,
) -> keeper_ui::OwnerPromptDto {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = receiver.list_pending_owner_prompts().await.unwrap();
        if let Some(first) = snap.prompts.into_iter().next() {
            return first;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for remote owner prompt on receiver"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn wait_for_receiver_next_approval(
    receiver: &LiveWorkspaceService,
) -> keeper_ui::NextPendingApprovalDto {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let items = receiver.list_pending_next_approvals().await.unwrap();
        if let Some(first) = items.into_iter().next() {
            return first;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for remote JIT approval on receiver"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[tokio::test]
async fn two_instance_remote_prompts_path1_path2_and_zero_secret_receiver() {
    let (_agent_dir, agent_svc, agent_vault_id, _kr) = setup_agent_vm_instance().await;
    let (recv_dir, recv_svc, recv_handle, pairing_uri_str) =
        setup_zero_vault_receiver_instance().await;

    // 1. Pair Instance A with Instance B via pairing URI and test ping_remote_user.
    let parsed_uri = PairingUri::parse(&pairing_uri_str).expect("valid pairing uri");
    let paired = agent_svc
        .add_remote_user(AddPairedRemoteUserInput {
            pairing_uri: Some(pairing_uri_str.clone()),
            alias: None,
            display_name: None,
            endpoint_url: None,
            cert_sha256: None,
            token: None,
            set_default: Some(true),
            allow_loopback: Some(true),
        })
        .await
        .expect("pair remote user");
    assert_eq!(paired.alias, "alice");
    assert!(paired.is_default);

    // Verify ZERO plaintext token on disk on BOTH Receiver and Sender!
    let recv_disk = std::fs::read_to_string(
        recv_dir
            .path()
            .join("desktop-receiver-data")
            .join("remote-receiver.json"),
    )
    .unwrap();
    assert!(!recv_disk.contains(parsed_uri.token.as_str()));

    let sender_disk =
        std::fs::read_to_string(agent_svc.config().data_dir.join("remote-users.json")).unwrap();
    assert!(!sender_disk.contains(parsed_uri.token.as_str()));

    let ping_res = agent_svc
        .test_remote_user("alice")
        .await
        .expect("test ping");
    assert!(ping_res.reachable, "ping failed: {:?}", ping_res.error);
    assert_eq!(ping_res.owner_label.as_deref(), Some("alice"));
    assert_eq!(ping_res.pairing_label.as_deref(), Some("agent-vm-01"));
    assert_eq!(ping_res.transport.as_deref(), Some("loopback"));

    // 2. Path 1: `next_request_vault_credential` with `target_user: "alice"`.
    let agent_broker = agent_svc.broker_service().clone();
    let path1_task = tokio::spawn(async move {
        let ctx = BrokerRequestContext {
            client_key: "agent-vm-session-1".to_owned(),
            ..Default::default()
        };
        agent_broker
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_request_vault_credential",
                    "title": "Cloud Staging Login",
                    "reason": "Need staging portal credentials.",
                    "group_path": "Business/Hosting",
                    "url": "https://staging.example.test",
                    "allowed_origins": ["https://staging.example.test"],
                    "fields": ["username", "password"],
                    "target_user": "alice",
                    "wait_timeout_sec": 30
                }),
                ctx,
            )
            .await
    });

    let prompt1 = wait_for_receiver_owner_prompt(&recv_svc).await;
    assert!(prompt1.remote_return_mode);
    let src1 = prompt1
        .remote_source
        .as_ref()
        .expect("verified remote_source must be present");
    assert_eq!(src1.pairing_label, "agent-vm-01");
    assert_eq!(src1.peer_ip, "127.0.0.1");
    assert_eq!(src1.transport, "loopback");

    // Local submit_owner_prompt MUST reject remote tickets!
    let mut bad_vals = BTreeMap::new();
    bad_vals.insert("username".to_owned(), SecretText::new("ops-user"));
    bad_vals.insert("password".to_owned(), SecretText::new("RemoteSavedPass!42"));
    assert!(
        recv_svc
            .submit_owner_prompt(
                prompt1.id,
                keeper_ui::OwnerPromptSubmission::VaultCredential {
                    vault_id: Uuid::new_v4(),
                    values: bad_vals.clone(),
                },
            )
            .await
            .is_err(),
        "local submit_owner_prompt must reject remote_return_mode tickets"
    );

    // Receiver submits via submit_remote_owner_prompt (ZERO local vaults on Instance B!).
    recv_svc
        .submit_remote_owner_prompt(
            prompt1.id,
            RemoteOwnerPromptSubmission::VaultCredential { values: bad_vals },
        )
        .await
        .expect("submit remote vault credential");

    let path1_resp = path1_task.await.expect("join path1");
    assert_eq!(
        path1_resp["status"],
        json!("approved"),
        "path1 resp: {path1_resp}"
    );
    assert_eq!(path1_resp["routed_to"], json!("alice"));
    let saved_uri = path1_resp["uri"].as_str().expect("saved uri");
    assert!(saved_uri.starts_with("kp://id/"), "uri={saved_uri}");
    assert!(path1_resp["field_uris"]["username"]
        .as_str()
        .unwrap()
        .ends_with("#username"));
    assert!(path1_resp["field_uris"]["password"]
        .as_str()
        .unwrap()
        .ends_with("#password"));

    // Verify saved entry exists in Instance A's vault with `keeper.tier=broker`.
    let entries = agent_svc
        .list_entries(
            &agent_vault_id.to_string(),
            None,
            Some("Cloud Staging Login"),
        )
        .await
        .expect("list agent entries");
    assert_eq!(entries.len(), 1);
    let detail = agent_svc
        .get_entry_detail(&agent_vault_id.to_string(), &entries[0].id)
        .await
        .expect("entry detail");
    assert_eq!(detail.username, "ops-user");
    assert_eq!(detail.keeper_tier.as_deref(), Some("broker"));

    // Verify Receiver STILL has ZERO local vaults and ZERO staged RemoteReturnSlots!
    assert!(recv_svc.list_vaults().await.unwrap().is_empty());
    assert!(recv_svc.scoped_broker().remote_return_slots().is_empty());

    // 3. Path 2: `next_prompt_ephemeral_secret` -> fast wakeup -> `kp-eph://` ->
    //    `mint_secret_ref --consumer fish` succeeds -> Tier-2 `run_command` HARD-BLOCKS `kp-eph://`!
    // Pair a `fish` consumer on Instance A first.
    let exe_path = std::env::current_exe()
        .expect("current exe")
        .to_string_lossy()
        .into_owned();
    agent_svc
        .pair_consumer(
            &agent_vault_id.to_string(),
            TEST_MASTER_PW.to_owned(),
            "fish",
            &exe_path,
            Some(TrustedUiInteractionDto {
                interaction_type: Some("mouse".to_owned()),
                settle_elapsed_ms: None,
                is_trusted: Some(true),
            }),
        )
        .await
        .expect("pair fish consumer");

    let agent_broker2 = agent_svc.broker_service().clone();
    let path2_task = tokio::spawn(async move {
        let ctx = BrokerRequestContext {
            client_key: "agent-vm-session-1".to_owned(),
            ..Default::default()
        };
        agent_broker2
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_prompt_ephemeral_secret",
                    "title": "Portal 2FA Code",
                    "reason": "Complete login MFA challenge.",
                    "kind": "otp",
                    "allowed_origins": ["https://portal.example.test"],
                    "consumer_id": "fish",
                    "target_user": "alice",
                    "wait_timeout_sec": 30
                }),
                ctx,
            )
            .await
    });

    let prompt2 = wait_for_receiver_owner_prompt(&recv_svc).await;
    assert!(prompt2.remote_return_mode);
    let submit_started = Instant::now();
    recv_svc
        .submit_remote_owner_prompt(
            prompt2.id,
            RemoteOwnerPromptSubmission::EphemeralSecret {
                secret: SecretText::new("842917"),
            },
        )
        .await
        .expect("submit remote ephemeral code");

    let path2_resp = path2_task.await.expect("join path2");
    let wakeup_elapsed = submit_started.elapsed();
    assert_eq!(
        path2_resp["status"],
        json!("approved"),
        "path2 resp: {path2_resp}"
    );
    assert_eq!(path2_resp["routed_to"], json!("alice"));
    assert!(
        wakeup_elapsed < Duration::from_secs(2),
        "remote long-poll wakeup was unexpectedly slow: {wakeup_elapsed:?}"
    );

    let eph_ref = path2_resp["ephemeral_ref"]
        .as_str()
        .expect("ephemeral_ref")
        .to_owned();
    assert!(eph_ref.starts_with("kp-eph://"));

    // Tier-2 `next_run_command` MUST HARD-BLOCK `kp-eph://`!
    let run_blocked = agent_svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["echo", "hello"],
                "env": { "OTP_CODE": eph_ref }
            }),
            BrokerRequestContext {
                client_key: "agent-vm-session-1".to_owned(),
                ..Default::default()
            },
        )
        .await;
    assert!(
        run_blocked.get("error").is_some(),
        "Tier-2 run_command MUST hard-block kp-eph://, got {run_blocked}"
    );

    // Tier-1/3 `next_mint_secret_ref` for consumer `fish` MUST SUCCEED with the `kp-eph://`!
    let mint_resp = agent_svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": eph_ref,
                "consumer_id": "fish",
                "origin": "https://portal.example.test"
            }),
            BrokerRequestContext {
                client_key: "agent-vm-session-1".to_owned(),
                ..Default::default()
            },
        )
        .await;
    assert!(
        mint_resp.get("error").is_none(),
        "mint_secret_ref with remote kp-eph:// must succeed: {mint_resp}"
    );
    assert!(mint_resp["secret_ref"]
        .as_str()
        .expect("secret_ref string")
        .starts_with(keeper_broker::SECRET_REF_PREFIX));

    recv_handle.shutdown().await;
}

#[tokio::test]
async fn remote_receiver_security_negative_cases_lock_pause_fallback_and_jit() {
    let (_agent_dir, agent_svc, _agent_vault_id, _kr) = setup_agent_vm_instance().await;
    let (_recv_dir, recv_svc, recv_handle, pairing_uri_str) =
        setup_zero_vault_receiver_instance().await;
    let parsed_uri = PairingUri::parse(&pairing_uri_str).expect("valid uri");

    agent_svc
        .add_remote_user(AddPairedRemoteUserInput {
            pairing_uri: Some(pairing_uri_str.clone()),
            alias: None,
            display_name: None,
            endpoint_url: None,
            cert_sha256: None,
            token: None,
            set_default: Some(true),
            allow_loopback: Some(true),
        })
        .await
        .expect("pair alice");

    let valid_cfg = RemoteClientConfig::new(
        &parsed_uri.endpoint_url,
        &parsed_uri.cert_sha256,
        parsed_uri.token.clone(),
        true,
    );

    // 1. Wrong Bearer token -> 401 Unauthorized (fail closed, NO fallback!).
    let bad_token_cfg = RemoteClientConfig::new(
        &parsed_uri.endpoint_url,
        &parsed_uri.cert_sha256,
        Zeroizing::new("kp_rt_wrong_token_0123456789abcdefghijklmnopqrstuvwxyz".to_owned()),
        true,
    );
    assert_eq!(
        ping_remote_user(&bad_token_cfg).await.unwrap_err(),
        RemoteClientError::Unauthorized
    );
    // Also verify broker fails closed with NO fallback when stored token is wrong.
    agent_svc
        .add_remote_user(AddPairedRemoteUserInput {
            pairing_uri: None,
            alias: Some("bad_auth".to_owned()),
            display_name: None,
            endpoint_url: Some(parsed_uri.endpoint_url.clone()),
            cert_sha256: Some(parsed_uri.cert_sha256.clone()),
            token: Some("kp_rt_wrong_token_0123456789abcdefghijklmnopqrstuvwxyz".to_owned()),
            set_default: None,
            allow_loopback: Some(true),
        })
        .await
        .expect("pair bad_auth");
    let bad_auth_resp = agent_svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Bad Auth Check",
                "reason": "Must fail closed.",
                "kind": "otp",
                "allowed_origins": ["https://auth.example.test"],
                "target_user": "bad_auth",
                "wait_timeout_sec": 5
            }),
            BrokerRequestContext::default(),
        )
        .await;
    assert!(
        bad_auth_resp.get("error").is_some(),
        "401 must return error: {bad_auth_resp}"
    );
    assert!(
        bad_auth_resp.get("fallback_notice").is_none(),
        "401 MUST fail closed with NO fallback: {bad_auth_resp}"
    );
    assert!(agent_svc
        .list_pending_owner_prompts()
        .await
        .unwrap()
        .prompts
        .is_empty());

    // 2. Direct protocol tests: wrong retrieval_nonce -> 403, replay GET -> 410!
    let created = create_remote_prompt(
        &valid_cfg,
        &RemotePromptCreateRequest {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            client_request_id: Some(Uuid::new_v4()),
            reported_host: "dev-vm-01".to_owned(),
            reported_agent: "agent-test".to_owned(),
            spec: RemotePromptKindSpec::EphemeralSecret {
                title: "Replay Check".to_owned(),
                reason: "Verify 403 and 410.".to_owned(),
                secret_kind: "otp".to_owned(),
                allowed_origins: vec!["https://replay.example.test".to_owned()],
                consumer_id: None,
            },
        },
    )
    .await
    .expect("create remote prompt");

    // Wrong nonce -> 403 Forbidden.
    assert_eq!(
        poll_remote_prompt(&valid_cfg, created.remote_prompt_id, "wrong-nonce-value", 0)
            .await
            .unwrap_err(),
        RemoteClientError::Forbidden
    );

    // Approve on Receiver, consume once (200 OK), then replay -> 410 Gone!
    recv_svc
        .submit_remote_owner_prompt(
            created.remote_prompt_id,
            RemoteOwnerPromptSubmission::EphemeralSecret {
                secret: SecretText::new("555111"),
            },
        )
        .await
        .expect("approve replay test");
    let first_poll = poll_remote_prompt(
        &valid_cfg,
        created.remote_prompt_id,
        created.retrieval_nonce.as_str(),
        0,
    )
    .await
    .expect("first consume");
    assert!(matches!(
        first_poll,
        keeper_core::remote::RemotePromptPollResponse::Approved { .. }
    ));
    assert_eq!(
        poll_remote_prompt(
            &valid_cfg,
            created.remote_prompt_id,
            created.retrieval_nonce.as_str(),
            0
        )
        .await
        .unwrap_err(),
        RemoteClientError::Gone
    );

    // 3. Explicit Deny on Receiver -> Declined on Instance A (NO fallback!).
    let agent_broker_deny = agent_svc.broker_service().clone();
    let deny_task = tokio::spawn(async move {
        agent_broker_deny
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_prompt_ephemeral_secret",
                    "title": "Decline Me",
                    "reason": "Testing remote deny.",
                    "kind": "otp",
                    "allowed_origins": ["https://deny.example.test"],
                    "target_user": "alice",
                    "wait_timeout_sec": 30
                }),
                BrokerRequestContext::default(),
            )
            .await
    });
    let deny_prompt = wait_for_receiver_owner_prompt(&recv_svc).await;
    recv_svc
        .deny_owner_prompt(deny_prompt.id, Some("Not expected".to_owned()))
        .await
        .expect("deny on receiver");
    let deny_resp = deny_task.await.expect("join deny");
    assert_eq!(
        deny_resp["error"],
        json!("declined"),
        "deny_resp={deny_resp}"
    );
    assert!(
        deny_resp.get("fallback_notice").is_none(),
        "explicit Deny MUST NOT fall back"
    );

    // 4. Remote JIT approval (`jit_approval`): `can_always_allow == false`, `AlwaysAllow`
    //    rejected, `AllowOnce` succeeds, Receiver `RuleStore` stays empty!
    let jit_created = create_remote_prompt(
        &valid_cfg,
        &RemotePromptCreateRequest {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            client_request_id: Some(Uuid::new_v4()),
            reported_host: "dev-vm-01".to_owned(),
            reported_agent: "agent-test".to_owned(),
            spec: RemotePromptKindSpec::JitApproval {
                tier: "tier1_http".to_owned(),
                tier_group: "tier1".to_owned(),
                tier_label: "HTTPS-only".to_owned(),
                summary: "Send GET to https://api.example.test".to_owned(),
                rule_preview: "Allow HTTPS GET to https://api.example.test".to_owned(),
                origins: vec!["https://api.example.test".to_owned()],
                executable_name: None,
                consumer_id: None,
            },
        },
    )
    .await
    .expect("create remote jit");

    let jit_card = wait_for_receiver_next_approval(&recv_svc).await;
    assert!(jit_card.remote_return_mode);
    assert!(!jit_card.can_always_allow);
    assert_eq!(
        jit_card
            .remote_source
            .as_ref()
            .map(|s| s.pairing_label.as_str()),
        Some("agent-vm-01")
    );

    // AlwaysAllow MUST be rejected!
    assert!(recv_svc
        .scoped_broker()
        .decide_next_approval(
            jit_created.remote_prompt_id,
            NextApprovalDecision::AlwaysAllow
        )
        .is_err());

    // AllowOnce via WorkspaceService succeeds and delivers to poll!
    recv_svc
        .decide_next_approval(NextApprovalDecisionInput {
            request_id: jit_card.request_id.clone(),
            decision: NextApprovalDecisionChoice::AllowOnce,
            session_token: None,
            session_ttl_secs: None,
            interaction_type: Some("mouse".to_owned()),
            settle_elapsed_ms: None,
            is_trusted: Some(true),
        })
        .await
        .expect("allow_once remote jit");
    assert!(recv_svc.list_saved_rules().await.unwrap().is_empty());

    let jit_poll = poll_remote_prompt(
        &valid_cfg,
        jit_created.remote_prompt_id,
        jit_created.retrieval_nonce.as_str(),
        0,
    )
    .await
    .expect("poll remote jit");
    assert!(matches!(
        jit_poll,
        keeper_core::remote::RemotePromptPollResponse::Approved {
            result: keeper_core::remote::RemotePromptApprovedPayload::JitApproval {
                decision: keeper_core::remote::RemoteJitDecision::AllowOnce,
                ..
            }
        }
    ));

    // 5. Receiver paused (`503`) -> graceful fallback with `fallback_notice`!
    recv_handle.set_paused(true);
    assert_eq!(
        ping_remote_user(&valid_cfg).await.unwrap_err(),
        RemoteClientError::ReceiverPaused
    );
    let paused_fallback = agent_svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Paused Fallback Test",
                "reason": "Receiver is paused.",
                "kind": "otp",
                "allowed_origins": ["https://fallback.example.test"],
                "target_user": "alice",
                "wait_timeout_sec": 0
            }),
            BrokerRequestContext::default(),
        )
        .await;
    assert_eq!(
        paused_fallback["status"],
        json!("pending_approval"),
        "paused_fallback={paused_fallback}"
    );
    assert!(
        paused_fallback["fallback_notice"]
            .as_str()
            .unwrap_or("")
            .contains("alice"),
        "expected fallback_notice on paused receiver: {paused_fallback}"
    );
    recv_handle.set_paused(false);

    // 6. Receiver desktop lock -> immediately expires pending remote prompts and returns 423!
    let pending_before_lock = create_remote_prompt(
        &valid_cfg,
        &RemotePromptCreateRequest {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            client_request_id: None,
            reported_host: "dev-vm-01".to_owned(),
            reported_agent: "agent-test".to_owned(),
            spec: RemotePromptKindSpec::EphemeralSecret {
                title: "Lock Expiry Check".to_owned(),
                reason: "Verify 423 and expiry on lock.".to_owned(),
                secret_kind: "otp".to_owned(),
                allowed_origins: vec!["https://lock.example.test".to_owned()],
                consumer_id: None,
            },
        },
    )
    .await
    .expect("enqueue before lock");
    assert_eq!(
        recv_svc
            .list_pending_owner_prompts()
            .await
            .unwrap()
            .prompts
            .len(),
        1
    );

    recv_svc
        .set_desktop_locked(true)
        .await
        .expect("lock receiver desktop");
    recv_handle.on_locked();
    assert!(
        recv_svc
            .list_pending_owner_prompts()
            .await
            .unwrap()
            .prompts
            .is_empty(),
        "locking receiver desktop must immediately expire pending remote prompts"
    );
    assert_eq!(
        ping_remote_user(&valid_cfg).await.unwrap_err(),
        RemoteClientError::ReceiverLocked
    );
    // Unlock receiver desktop -> pending prompt is already expired & cancel is idempotent (204).
    recv_svc
        .set_desktop_locked(false)
        .await
        .expect("unlock receiver desktop");
    let post_lock_poll = poll_remote_prompt(
        &valid_cfg,
        pending_before_lock.remote_prompt_id,
        pending_before_lock.retrieval_nonce.as_str(),
        0,
    )
    .await;
    assert!(matches!(
        post_lock_poll,
        Ok(keeper_core::remote::RemotePromptPollResponse::Expired) | Err(RemoteClientError::Gone)
    ));
    cancel_remote_prompt(
        &valid_cfg,
        pending_before_lock.remote_prompt_id,
        pending_before_lock.retrieval_nonce.as_str(),
    )
    .await
    .expect("idempotent cancel");

    // 7. Offline Receiver (closed port) -> graceful fallback with `fallback_notice`!
    recv_handle.shutdown().await;
    let offline_fallback = agent_svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Offline Fallback Test",
                "reason": "Receiver is offline.",
                "kind": "otp",
                "allowed_origins": ["https://offline.example.test"],
                "target_user": "alice",
                "wait_timeout_sec": 0
            }),
            BrokerRequestContext::default(),
        )
        .await;
    assert_eq!(
        offline_fallback["status"],
        json!("pending_approval"),
        "offline_fallback={offline_fallback}"
    );
    assert!(offline_fallback["fallback_notice"].as_str().is_some());

    // 8. Non-private IPs (8.8.8.8 / 169.254.169.254) rejected by both client & Receiver config!
    for bad_ip in ["8.8.8.8", "169.254.169.254"] {
        let bad_cfg = RemoteClientConfig::new(
            format!("https://{bad_ip}:17435"),
            &parsed_uri.cert_sha256,
            parsed_uri.token.clone(),
            true,
        );
        assert!(matches!(
            ping_remote_user(&bad_cfg).await,
            Err(RemoteClientError::DisallowedIp(_))
        ));
        assert!(recv_svc
            .update_remote_receiver(UpdateRemoteReceiverInput {
                enabled: true,
                owner_label: "alice".to_owned(),
                bind_addr: format!("{bad_ip}:17435"),
                advertise_host: None,
                allow_loopback: Some(false),
            })
            .await
            .is_err());
    }

    // 9. CLI argv secret token refusal.
    assert!(reject_secret_argv_tokens(&[
        "remote-user".to_owned(),
        "add".to_owned(),
        "alice".to_owned(),
        "--token".to_owned(),
        "kp_rt_secret_0123456789abcdefghijklmnopqrstuvwxyz".to_owned(),
    ])
    .is_err());
}

#[tokio::test]
async fn optional_locking_defaults_are_off_and_honored_at_runtime() {
    let (_dir, svc, _vault_id, _kr) = setup_agent_vm_instance().await;

    // Defaults: auto_lock_idle_minutes == None, lock_on_sleep == false.
    let settings = svc.get_settings().await.expect("get_settings");
    assert_eq!(settings.auto_lock_idle_minutes, None);
    assert!(!settings.lock_on_sleep);
    assert!(settings.allow_owner_prompts);
    assert!(settings.autofill_totp);

    let status = svc.get_status().await.expect("get_status");
    assert_eq!(status.idle_auto_lock_minutes, None);
    assert_eq!(status.unlocked_vault_count, 1);

    // With lock_on_sleep == false (default), locking desktop MUST NOT auto-lock vaults,
    // while still tracking desktop_locked == true for Receiver fail-closed!
    let locked_default = svc.set_desktop_locked(true).await.expect("lock desktop");
    assert!(locked_default.desktop_locked);
    assert_eq!(
        locked_default.unlocked_vault_count, 1,
        "vault must remain unlocked when lock_on_sleep == false"
    );
    svc.set_desktop_locked(false).await.expect("unlock desktop");

    // Enabling lock_on_sleep == true + auto_lock_idle_minutes == Some(15) persists & enforces!
    let updated = svc
        .update_settings(SettingsUpdateDto {
            auto_lock_idle_minutes: Some(Some(15)),
            lock_on_sleep: Some(true),
            ..Default::default()
        })
        .await
        .expect("enable optional locking");
    assert_eq!(updated.auto_lock_idle_minutes, Some(15));
    assert!(updated.lock_on_sleep);

    let status2 = svc.get_status().await.expect("status after enable");
    assert_eq!(status2.idle_auto_lock_minutes, Some(15));

    let locked_enforced = svc
        .set_desktop_locked(true)
        .await
        .expect("lock desktop with lock_on_sleep=true");
    assert_eq!(
        locked_enforced.unlocked_vault_count, 0,
        "vault must lock on sleep when lock_on_sleep == true"
    );
    svc.set_desktop_locked(false).await.expect("unlock desktop");

    // Clearing auto_lock_idle_minutes via JSON `null` turns it back OFF!
    let clear_patch: SettingsUpdateDto =
        serde_json::from_str(r#"{"auto_lock_idle_minutes": null, "lock_on_sleep": false}"#)
            .expect("deserialize explicit null patch");
    let cleared = svc.update_settings(clear_patch).await.expect("clear lock");
    assert_eq!(cleared.auto_lock_idle_minutes, None);
    assert!(!cleared.lock_on_sleep);
}
