//! Integration tests for Keeper Next Sub-Milestone K2 broker wiring:
//! - Consumer-isolated `secretRef` (agent RPC cannot redeem; out-of-band consumer redeems once;
//!   second redeem fails; wrong origin/secret/consumer fails)
//! - `next_search` (zero-approval, excludes `agent:deny`) & `next_resolve_check` (valid, locked, ambiguous)
//! - Bounded JIT approval wait (`wait_timeout_sec`, `request_id` deduplication, owner decision)
//! - `next_rules_list` / `next_rules_revoke`
//! - High-visibility security alerts (`exfil_blocked`, `redaction_triggered`) in `activity.sqlite`

use std::collections::BTreeMap;
use std::sync::Arc;

use keeper_broker::{
    BrokerRequestContext, BrokerService, InProcessKdbxProvider, NextApprovalDecision,
    SandboxCommandRunner, ScopedBroker, SecretRefError,
};
use keeper_policy::{
    ActivityStore, ApprovalQueue, GrantStore, Registration, RuleTier, SavedRule, VaultTarget,
    Workspace, SECURITY_ALERT_REDACTION_TRIGGERED,
};
use keeper_transports::DefaultTransportBackend;
use keeper_vault::{KdbxVault, SecretText, VaultEditSpec};
use serde_json::{json, Value};
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

struct TestNextBroker {
    _dir: tempfile::TempDir,
    service: BrokerService,
    vault_id: Uuid,
    locked_vault_id: Uuid,
    api_entry_id: Uuid,
    denied_entry_id: Uuid,
}

async fn setup_next_broker() -> TestNextBroker {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let vault_id = Uuid::new_v4();
    let locked_vault_id = Uuid::new_v4();
    let kdbx_path = dir.path().join("sandbox.kdbx");
    let locked_path = dir.path().join("locked.kdbx");

    workspace
        .registry
        .upsert(Registration {
            id: vault_id,
            name: "sandbox".to_owned(),
            target: VaultTarget {
                database: kdbx_path.clone(),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: false,
        })
        .unwrap();
    workspace
        .registry
        .upsert(Registration {
            id: locked_vault_id,
            name: "prod-locked".to_owned(),
            target: VaultTarget {
                database: locked_path,
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: false,
        })
        .unwrap();

    let mut vault = KdbxVault::create_new(
        "Sandbox",
        KdbxVault::fast_test_config(),
        Zeroizing::new("master-pass-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    let root_id = vault.owner_snapshot().groups[0].id;
    let (group_id, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(root_id),
                name: "Services".to_owned(),
            },
            false,
        )
        .unwrap();

    let mut api_attrs = BTreeMap::new();
    api_attrs.insert(
        "keeper.origins".to_owned(),
        Some("https://api.example.com".to_owned()),
    );
    let (api_entry_id, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: group_id,
                title: "GitHub API".to_owned(),
                username: "octocat".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new("SuperSecretToken!2026".to_owned())),
                generate_password: false,
                custom_attributes: Some(api_attrs),
                tags: None,
            },
            false,
        )
        .unwrap();

    // Create two duplicate-titled entries to test AmbiguousUri fail-closed resolution!
    for idx in 1..=2 {
        vault
            .apply_edit_in_memory(
                &VaultEditSpec::CreateEntry {
                    parent_id: group_id,
                    title: "DupService".to_owned(),
                    username: format!("u{idx}"),
                    url: String::new(),
                    notes: None,
                    password: Some(SecretText::new(format!("DupSecret{idx}!"))),
                    generate_password: false,
                    custom_attributes: None,
                    tags: None,
                },
                false,
            )
            .unwrap();
    }

    // Create an entry tagged `agent:deny` — MUST be completely invisible to agents!
    let (denied_entry_id, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: group_id,
                title: "Bank Root Key".to_owned(),
                username: "owner".to_owned(),
                url: "https://bank.example".to_owned(),
                notes: None,
                password: Some(SecretText::new("NeverRevealBankKey!".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: Some(vec!["agent:deny".to_owned()]),
            },
            false,
        )
        .unwrap();

    let snap = vault.owner_snapshot();
    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(vault_id, vault);

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(vault_id, snap);
    scoped.set_paused(false, false).unwrap();
    scoped
        .consumers()
        .register_consumer("consumer-A", "test-consumer-a-secret-1234")
        .unwrap();
    scoped
        .consumers()
        .register_consumer("race-consumer", "test-race-consumer-secret-5678")
        .unwrap();

    let service = BrokerService::from_scoped(scoped);
    TestNextBroker {
        _dir: dir,
        service,
        vault_id,
        locked_vault_id,
        api_entry_id,
        denied_entry_id,
    }
}

#[tokio::test]
async fn consumer_isolated_secret_ref_cannot_be_redeemed_by_agent_and_is_single_use() {
    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();

    // Register out-of-band local consumer credential on broker.
    let consumer_id = "ci-deployer-daemon";
    let consumer_secret = "out-of-band-paired-consumer-secret-999";
    env.service
        .scoped()
        .consumers()
        .register_consumer(consumer_id, consumer_secret)
        .unwrap();

    // Add a saved Tier 3 rule so mint_secret_ref succeeds cleanly in 1 round-trip.
    {
        let mut rules = env.service.scoped().lock_rules();
        rules
            .add_saved_rule(SavedRule {
                id: Uuid::new_v4(),
                vault_uuid: env.vault_id,
                entry_uuid: env.api_entry_id,
                entry_title: "GitHub API".to_owned(),
                tier: RuleTier::Tier3Ref,
                origins: vec!["https://api.example.com".to_owned()],
                executable_name: None,
                consumer_id: Some(consumer_id.to_owned()),
                created_at: 1_700_000_000,
                enabled: true,
            })
            .unwrap();
    }

    // 1. Agent mints an opaque secretRef.
    let mint_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": consumer_id,
                "origin": "https://api.example.com",
                "ttl_secs": 300
            }),
            ctx.clone(),
        )
        .await;
    let secret_ref = mint_resp["secret_ref"]
        .as_str()
        .expect("expected secret_ref token")
        .to_owned();
    assert!(secret_ref.starts_with("kpref_"));
    assert!(!mint_resp.to_string().contains("SuperSecretToken!2026"));

    // 2. Agent CANNOT redeem secretRef via broker RPC (neither `redeem_secret_ref` nor `next_redeem_secret_ref`)!
    for forbidden_op in ["redeem_secret_ref", "next_redeem_secret_ref"] {
        let attempt = env
            .service
            .dispatch(
                json!({
                    "version": 1,
                    "operation": forbidden_op,
                    "consumer_id": consumer_id,
                    "origin": "https://api.example.com",
                    "secret_ref": secret_ref
                }),
                ctx.clone(),
            )
            .await;
        assert_eq!(
            attempt["error"], "invalid_request",
            "agent wire RPC must NEVER expose {forbidden_op}"
        );
    }

    // 3. Wrong consumer secret fails with Unauthorized (and does NOT consume the ref).
    assert_eq!(
        env.service
            .scoped()
            .redeem_secret_ref_for_consumer(
                consumer_id,
                "wrong-secret-value",
                "https://api.example.com",
                &secret_ref
            )
            .unwrap_err(),
        SecretRefError::Unauthorized
    );

    // 4. Wrong origin fails with ScopeMismatch (and does NOT consume the ref).
    assert_eq!(
        env.service
            .scoped()
            .redeem_secret_ref_for_consumer(
                consumer_id,
                consumer_secret,
                "https://evil.example.com",
                &secret_ref
            )
            .unwrap_err(),
        SecretRefError::ScopeMismatch
    );

    // 5. Valid consumer + valid secret + valid origin redeems ONCE and receives exact bytes!
    let redeemed = env
        .service
        .scoped()
        .redeem_secret_ref_for_consumer(
            consumer_id,
            consumer_secret,
            "https://api.example.com",
            &secret_ref,
        )
        .unwrap();
    assert_eq!(redeemed.value.as_slice(), b"SuperSecretToken!2026");

    // 6. Second redeem attempt fails cleanly (single-use!).
    assert_eq!(
        env.service
            .scoped()
            .redeem_secret_ref_for_consumer(
                consumer_id,
                consumer_secret,
                "https://api.example.com",
                &secret_ref
            )
            .unwrap_err(),
        SecretRefError::NotFound
    );
}

#[tokio::test]
async fn next_search_resolve_check_bounded_jit_dedup_rules_and_redaction_alert() {
    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();

    // 1. next_search returns kp:// + kp://id/... and strictly hides `agent:deny` entry.
    let search_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_search"
            }),
            ctx.clone(),
        )
        .await;
    let results = search_resp["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["title"] == "GitHub API"));
    assert!(
        !results.iter().any(|r| r["title"] == "Bank Root Key"),
        "agent:deny entries MUST never appear in next_search"
    );
    assert_eq!(search_resp["vaults"].as_array().unwrap().len(), 2);

    // 2. next_resolve_check handles valid, locked vault, ambiguous title, and agent:deny!
    let ok_res = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_resolve_check",
                "uri": "kp://sandbox/Services/GitHub API#password"
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(ok_res["ok"], true);
    assert!(!ok_res.to_string().contains("SuperSecretToken!2026"));

    let locked_res = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_resolve_check",
                "uri": format!("kp://id/{}/{}", env.locked_vault_id, Uuid::new_v4())
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(locked_res["ok"], false);
    assert_eq!(locked_res["error"], "vault_locked");
    assert_eq!(locked_res["vault_name"], "prod-locked");

    let ambig_res = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_resolve_check",
                "uri": "kp://sandbox/Services/DupService"
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(ambig_res["ok"], false);
    assert_eq!(ambig_res["error"], "ambiguous_uri");
    assert_eq!(ambig_res["candidates"].as_array().unwrap().len(), 2);

    let denied_res = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_resolve_check",
                "uri": format!("kp://id/{}/{}", env.vault_id, env.denied_entry_id)
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(denied_res["ok"], false);
    assert_eq!(denied_res["error"], "not_found");

    // 3. Bounded JIT approval wait (`wait_timeout_sec = 0`) -> returns pending_approval + request_id;
    //    retrying reuses the SAME pending Decision Card without duplication!
    #[cfg(windows)]
    let echo_cmd = json!([
        "powershell.exe",
        "-NoProfile",
        "-Command",
        "Write-Output ('LEAK=' + $env:GH_TOK)"
    ]);
    #[cfg(not(windows))]
    let echo_cmd = json!(["sh", "-c", "echo LEAK=$GH_TOK"]);

    let pending1 = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": echo_cmd,
                "env": {"GH_TOK": "kp://sandbox/Services/GitHub API"},
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(pending1["status"], "pending_approval");
    let req_id_str = pending1["request_id"].as_str().unwrap().to_owned();
    let req_id = Uuid::parse_str(&req_id_str).unwrap();

    // Retry without request_id -> deduplicates to the exact same pending request_id!
    let pending2 = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": echo_cmd,
                "env": {"GH_TOK": "kp://sandbox/Services/GitHub API"},
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(pending2["request_id"], req_id_str);
    assert_eq!(env.service.scoped().pending_next_approvals().len(), 1);

    // Check next_approval_status while pending.
    let st = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_approval_status",
                "request_id": req_id_str
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(st["status"], "pending");

    // Owner approves AllowOnce -> agent retries with request_id and command executes with redaction!
    assert!(env
        .service
        .scoped()
        .decide_next_approval(req_id, NextApprovalDecision::AllowOnce)
        .unwrap());

    let run_res = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": echo_cmd,
                "env": {"GH_TOK": "kp://sandbox/Services/GitHub API"},
                "request_id": req_id_str,
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(run_res["exit_code"], 0);
    assert!(!run_res["stdout"]
        .as_str()
        .unwrap()
        .contains("SuperSecretToken!2026"));
    assert!(run_res["redacted_matches"].as_u64().unwrap() >= 1);

    // Verify high-visibility `redaction_triggered` security alert was recorded in activity.sqlite!
    let alerts = {
        let state = env.service.scoped().lock_state();
        state.activity.security_alerts(Some(10)).unwrap()
    };
    assert!(
        alerts
            .iter()
            .any(|a| a.action == SECURITY_ALERT_REDACTION_TRIGGERED && a.outcome == "Alert"),
        "expected redaction_triggered alert in activity.sqlite, got: {alerts:?}"
    );

    // 4. Test next_rules_list and next_rules_revoke.
    let saved_id = {
        let mut rules = env.service.scoped().lock_rules();
        rules
            .add_saved_rule(SavedRule {
                id: Uuid::new_v4(),
                vault_uuid: env.vault_id,
                entry_uuid: env.api_entry_id,
                entry_title: "GitHub API".to_owned(),
                tier: RuleTier::Tier1Proxy,
                origins: vec!["https://api.example.com".to_owned()],
                executable_name: None,
                consumer_id: None,
                created_at: 1_700_000_000,
                enabled: true,
            })
            .unwrap()
            .id
    };

    let list_resp = env
        .service
        .dispatch(
            json!({"version": 1, "operation": "next_rules_list"}),
            ctx.clone(),
        )
        .await;
    let saved_arr = list_resp["saved_rules"].as_array().unwrap();
    assert_eq!(saved_arr.len(), 1);
    assert!(saved_arr[0]["summary"]
        .as_str()
        .unwrap()
        .contains("Proxy-only"));

    let revoke_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_rules_revoke",
                "rule_id": saved_id.hyphenated().to_string()
            }),
            ctx,
        )
        .await;
    assert_eq!(revoke_resp["revoked"], true);
    let list_after: Value = env
        .service
        .dispatch(
            json!({"version": 1, "operation": "next_rules_list"}),
            BrokerRequestContext::default(),
        )
        .await;
    assert!(list_after["saved_rules"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn jit_request_id_enforces_scope_fingerprint_and_broker_minted_uuid() {
    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();

    // 1. Unknown client-supplied request_id MUST NOT be inserted; broker mints a fresh UUID!
    let client_forged_id = Uuid::new_v4();
    let pending = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "consumer-A",
                "origin": "https://api.example.com",
                "request_id": client_forged_id.hyphenated().to_string(),
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(pending["status"], "pending_approval");
    let broker_req_id = Uuid::parse_str(pending["request_id"].as_str().unwrap()).unwrap();
    assert_ne!(
        broker_req_id, client_forged_id,
        "broker must never insert an unknown client-supplied request_id UUID"
    );

    // Owner approves AllowOnce for (Tier3Ref, GitHub API, https://api.example.com, consumer-A).
    assert!(env
        .service
        .scoped()
        .decide_next_approval(broker_req_id, NextApprovalDecision::AllowOnce)
        .unwrap());

    // 2. Replaying that approved request_id for a DIFFERENT consumer_id MUST fail with invalid_request!
    let wrong_consumer = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "consumer-EVIL",
                "origin": "https://api.example.com",
                "request_id": broker_req_id.hyphenated().to_string(),
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(wrong_consumer["error"], "invalid_request");

    // 3. Replaying that approved request_id on a DIFFERENT tier (`next_run_command`) MUST fail with invalid_request!
    let wrong_tier = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["echo", "hi"],
                "env": {"TOK": "kp://sandbox/Services/GitHub API"},
                "request_id": broker_req_id.hyphenated().to_string(),
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(wrong_tier["error"], "invalid_request");

    // 4. Original exact scope (consumer-A) still succeeds ONCE!
    let ok = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "consumer-A",
                "origin": "https://api.example.com",
                "request_id": broker_req_id.hyphenated().to_string(),
                "wait_timeout_sec": 0
            }),
            ctx,
        )
        .await;
    assert!(ok["secret_ref"].as_str().unwrap().starts_with("kpref_"));
}

#[tokio::test]
async fn allow_once_concurrent_waiters_allow_at_most_one_and_never_lose_wakeup() {
    let env = setup_next_broker().await;

    // Submit initial pending request so both waiters attach to the same request_id.
    let pending = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "race-consumer",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            BrokerRequestContext::default(),
        )
        .await;
    let req_id_str = pending["request_id"].as_str().unwrap().to_owned();
    let req_id = Uuid::parse_str(&req_id_str).unwrap();

    // Launch TWO concurrent waiters on the exact same pending request_id!
    let svc1 = env.service.clone();
    let rid1 = req_id_str.clone();
    let w1 = tokio::spawn(async move {
        svc1.dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "race-consumer",
                "origin": "https://api.example.com",
                "request_id": rid1,
                "wait_timeout_sec": 5
            }),
            BrokerRequestContext::default(),
        )
        .await
    });

    let svc2 = env.service.clone();
    let rid2 = req_id_str.clone();
    let w2 = tokio::spawn(async move {
        svc2.dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "race-consumer",
                "origin": "https://api.example.com",
                "request_id": rid2,
                "wait_timeout_sec": 5
            }),
            BrokerRequestContext::default(),
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(env
        .service
        .scoped()
        .decide_next_approval(req_id, NextApprovalDecision::AllowOnce)
        .unwrap());

    let (r1, r2) = tokio::join!(w1, w2);
    let v1 = r1.unwrap();
    let v2 = r2.unwrap();
    let successes = [&v1, &v2]
        .iter()
        .filter(|v| v.get("secret_ref").is_some())
        .count();
    let expired = [&v1, &v2]
        .iter()
        .filter(|v| v.get("error").and_then(Value::as_str) == Some("expired"))
        .count();
    assert_eq!(
        successes, 1,
        "AllowOnce must succeed for AT MOST ONE concurrent waiter! v1={v1}, v2={v2}"
    );
    assert_eq!(
        expired, 1,
        "Second concurrent waiter on AllowOnce must fail cleanly with expired! v1={v1}, v2={v2}"
    );
}

#[tokio::test]
async fn multi_binding_allow_once_succeeds_in_single_approval_and_records_audit_and_pause_checks() {
    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();

    #[cfg(windows)]
    let cmd = vec![
        "powershell.exe".to_owned(),
        "-NoProfile".to_owned(),
        "-Command".to_owned(),
        "Write-Output ('U=' + $env:DB_USER + ';P=' + $env:DB_PASS)".to_owned(),
    ];
    #[cfg(not(windows))]
    let cmd = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "echo \"U=$DB_USER;P=$DB_PASS\"".to_owned(),
    ];

    // Bind BOTH username AND password of the same entry!
    let pending = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": cmd.clone(),
                "env": {
                    "DB_USER": "kp://sandbox/Services/GitHub API#username",
                    "DB_PASS": "kp://sandbox/Services/GitHub API#password"
                },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(pending["status"], "pending_approval");
    let req_id_str = pending["request_id"].as_str().unwrap().to_owned();
    let req_id = Uuid::parse_str(&req_id_str).unwrap();

    assert!(env
        .service
        .scoped()
        .decide_next_approval(req_id, NextApprovalDecision::AllowOnce)
        .unwrap());

    // Must succeed on ONE single AllowOnce approval (no infinite loop!).
    let res = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": cmd,
                "env": {
                    "DB_USER": "kp://sandbox/Services/GitHub API#username",
                    "DB_PASS": "kp://sandbox/Services/GitHub API#password"
                },
                "request_id": req_id_str,
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(res["exit_code"], 0, "multi-binding run failed: {res}");
    let out = res["stdout"].as_str().unwrap();
    assert!(
        out.contains("U=[REDACTED:") && out.contains(";P=[REDACTED:"),
        "expected both injected bindings to be present and redacted, got stdout={out:?}"
    );
    assert!(!out.contains("SuperSecretToken!2026"));
    assert!(res["redacted_matches"].as_u64().unwrap() >= 2);

    // Verify normal ActivityStore audit row was recorded for next_run_command!
    let events = {
        let state = env.service.scoped().lock_state();
        state
            .activity
            .rows(&keeper_policy::ActivityQueryFilter::default())
            .unwrap()
    };
    assert!(
        events
            .iter()
            .any(|e| e.action == "next_run_command" && e.outcome == "Succeeded"),
        "expected normal ActivityStore audit row for next_run_command, got: {events:?}"
    );

    // Pause workspace and verify next_approval_status / next_rules_list / next_rules_revoke fail closed!
    {
        let mut state = env.service.scoped().lock_state();
        state.workspace.paused = true;
    }
    for op_req in [
        json!({"version": 1, "operation": "next_approval_status", "request_id": req_id.hyphenated().to_string()}),
        json!({"version": 1, "operation": "next_rules_list"}),
        json!({"version": 1, "operation": "next_rules_revoke", "rule_id": Uuid::new_v4().hyphenated().to_string()}),
    ] {
        let paused_resp = env.service.dispatch(op_req.clone(), ctx.clone()).await;
        assert_eq!(
            paused_resp["error"], "paused",
            "expected paused error for {op_req}, got: {paused_resp}"
        );
    }
}

// ============================================================================
// Keeper v0.3.1 Wave 1B Tests — Autonomous Sandbox Mode, ConsumerStore,
// handle_consumer_request, SecretRefStore::purge_vault, next_doctor_status,
// agent:deny VaultSecretProvider split, RecycleGroup subtree & keeper.origins
// ============================================================================

#[cfg(windows)]
fn trusted_non_interpreter_command() -> Vec<String> {
    vec![r"C:\Windows\System32\whoami.exe".to_owned()]
}

#[cfg(not(windows))]
fn trusted_non_interpreter_command() -> Vec<String> {
    if std::path::Path::new("/usr/bin/true").is_file() {
        vec!["/usr/bin/true".to_owned()]
    } else {
        vec!["/bin/true".to_owned()]
    }
}

#[cfg(windows)]
fn valid_consumer_exe_path() -> std::path::PathBuf {
    std::path::PathBuf::from(r"C:\Program Files\Fishtank\fishtank-daemon.exe")
}

#[cfg(not(windows))]
fn valid_consumer_exe_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/usr/local/bin/fishtank-daemon")
}

#[cfg(windows)]
fn other_consumer_exe_path() -> std::path::PathBuf {
    std::path::PathBuf::from(r"C:\Program Files\OtherApp\impostor.exe")
}

#[cfg(not(windows))]
fn other_consumer_exe_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/usr/local/bin/impostor")
}

#[tokio::test]
async fn autonomous_vault_zero_popups_across_tiers_and_tags_activity_autonomous() {
    use keeper_policy::{ActivityQueryFilter, StartupUnlockStatus};

    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();

    // Enable autonomous_sandbox on `sandbox` vault AND enable strict global review flags
    // to prove Autonomous Mode overrides review_usage/review_results cleanly.
    {
        let mut st = env.service.scoped().lock_state();
        st.workspace.settings.review_usage = true;
        st.workspace.settings.review_results = true;
        st.workspace
            .set_vault_autonomous(env.vault_id, true)
            .unwrap();
        st.workspace
            .startup_unlock_status
            .insert(env.vault_id, StartupUnlockStatus::Unlocked);
    }

    // 1. Tier 3: next_mint_secret_ref succeeds with ZERO popups!
    let mint_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "consumer-A",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert!(
        mint_resp["secret_ref"]
            .as_str()
            .is_some_and(|s| s.starts_with("kpref_")),
        "expected autonomous Tier 3 mint without popup, got: {mint_resp}"
    );
    assert!(env.service.scoped().pending_next_approvals().is_empty());

    // 2. Tier 2: next_run_command with non-interpreter trusted-root binary succeeds with ZERO popups!
    let trusted_cmd = trusted_non_interpreter_command();
    let run_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": trusted_cmd,
                "env": { "GH_TOK": "kp://sandbox/Services/GitHub API" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        run_resp["exit_code"], 0,
        "expected autonomous Tier 2 trusted binary without popup, got: {run_resp}"
    );
    assert!(env.service.scoped().pending_next_approvals().is_empty());

    // 3. Tier 4: next_vault_edit (`password_source: "generate"`) succeeds with ZERO popups!
    let services_group_id = {
        let st = env.service.scoped().lock_state();
        st.workspace
            .sessions
            .get(&env.vault_id)
            .unwrap()
            .groups
            .iter()
            .find(|g| g.name == "Services")
            .unwrap()
            .id
    };
    let edit_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_vault_edit",
                "request": {
                    "id": Uuid::new_v4().hyphenated().to_string(),
                    "vault": env.vault_id.hyphenated().to_string(),
                    "operation": "create_entry",
                    "parent": services_group_id.hyphenated().to_string(),
                    "fields": { "title": "AutoCreatedEntry", "username": "bot" },
                    "password_source": "generate"
                },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        edit_resp["status"], "applied",
        "expected autonomous Tier 4 edit without popup, got: {edit_resp}"
    );
    assert!(env.service.scoped().pending_next_approvals().is_empty());

    // 4. Tier 4: next_vault_edit MUST still reject `password_source: "owner"` upfront!
    let owner_pw_err = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_vault_edit",
                "request": {
                    "id": Uuid::new_v4().hyphenated().to_string(),
                    "vault": env.vault_id.hyphenated().to_string(),
                    "operation": "create_entry",
                    "parent": services_group_id.hyphenated().to_string(),
                    "fields": { "title": "OwnerPwEntry" },
                    "password_source": "owner"
                },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(owner_pw_err["error"], "invalid_request");
    assert!(owner_pw_err["detail"]
        .as_str()
        .unwrap_or("")
        .contains("password_source 'generate'"));

    // 5. Verify all autonomous actions recorded `autonomous == true` in activity.sqlite!
    let rows = {
        let st = env.service.scoped().lock_state();
        st.activity.rows(&ActivityQueryFilter::default()).unwrap()
    };
    for expected_action in [
        "next_mint_secret_ref",
        "next_run_command",
        "next_vault_edit",
    ] {
        assert!(
            rows.iter()
                .any(|r| r.action == expected_action && r.outcome == "Succeeded" && r.autonomous),
            "expected autonomous=1 activity row for {expected_action}, got: {rows:?}"
        );
    }

    // 6. Verify VaultSecretProvider::get_secret blocks agent:deny while get_owner_secret succeeds!
    let vp = env.service.scoped().vault_provider();
    assert!(vp
        .get_secret(
            env.vault_id,
            env.denied_entry_id,
            keeper_vault::SecretPurpose::Password
        )
        .await
        .is_err());
    assert!(vp
        .read_entry_view(env.vault_id, env.denied_entry_id)
        .await
        .is_err());
    let views = vp
        .list_entry_views(env.vault_id, &[env.api_entry_id, env.denied_entry_id])
        .await
        .unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].id, env.api_entry_id);
    let owner_secret = vp
        .get_owner_secret(
            env.vault_id,
            env.denied_entry_id,
            keeper_vault::SecretPurpose::Password,
        )
        .await
        .expect("get_owner_secret must bypass agent:deny for owner UI");
    match owner_secret {
        keeper_vault::SecretPayload::Password { password, .. } => {
            assert_eq!(password.as_str(), "NeverRevealBankKey!");
        }
        other => panic!("unexpected owner secret payload: {other:?}"),
    }
}

#[tokio::test]
async fn mixed_autonomous_and_guarded_vaults_fail_closed_into_full_composite_card() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let auto_vid = Uuid::new_v4();
    let guarded_vid = Uuid::new_v4();

    for (vid, name, auto) in [
        (auto_vid, "auto-sandbox", true),
        (guarded_vid, "prod-guarded", false),
    ] {
        workspace
            .registry
            .upsert(Registration {
                id: vid,
                name: name.to_owned(),
                target: VaultTarget {
                    database: dir.path().join(format!("{name}.kdbx")),
                    key_file: None,
                },
                identity: None,
                item: None,
                bindings: Vec::new(),
                fingerprint: None,
                credential_epoch: None,
                credential_nonces: BTreeMap::new(),
                auto_unlock_on_startup: None,
                autonomous_sandbox: auto,
            })
            .unwrap();
    }

    let make_vault = |title: &str, entry_title: &str, pw: &str| {
        let mut v = KdbxVault::create_new(
            title,
            KdbxVault::fast_test_config(),
            Zeroizing::new("pass-123".to_owned()),
            None,
            true,
        )
        .unwrap();
        let root_id = v.owner_snapshot().groups[0].id;
        let (gid, _) = v
            .apply_edit_in_memory(
                &VaultEditSpec::CreateGroup {
                    parent_id: Some(root_id),
                    name: "Apps".to_owned(),
                },
                false,
            )
            .unwrap();
        v.apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: gid,
                title: entry_title.to_owned(),
                username: "u".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new(pw.to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();
        v
    };

    let v_auto = make_vault("Auto", "AutoSecret", "AutoVal!1");
    let v_guarded = make_vault("Guarded", "ProdSecret", "ProdVal!2");
    let snap_auto = v_auto.owner_snapshot();
    let snap_guarded = v_guarded.owner_snapshot();

    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(auto_vid, v_auto);
    provider.insert_vault(guarded_vid, v_guarded);

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(auto_vid, snap_auto);
    scoped.sync_unlocked_vault(guarded_vid, snap_guarded);
    scoped.set_paused(false, false).unwrap();
    let svc = BrokerService::from_scoped(scoped);

    // Bind BOTH the autonomous vault secret AND the guarded vault secret in ONE Tier 2 request
    // using a trusted non-interpreter executable!
    let resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": trusted_non_interpreter_command(),
                "env": {
                    "AUTO_S": "kp://auto-sandbox/Apps/AutoSecret",
                    "PROD_S": "kp://prod-guarded/Apps/ProdSecret"
                },
                "wait_timeout_sec": 0
            }),
            BrokerRequestContext::default(),
        )
        .await;
    assert_eq!(
        resp["status"], "pending_approval",
        "mixed autonomous + guarded request MUST fail closed into JIT Decision Card: {resp}"
    );
    let summary = resp["summary"].as_str().unwrap();
    assert!(
        summary.contains("AutoSecret") && summary.contains("ProdSecret"),
        "composite Decision Card must include BOTH autonomous and guarded targets, got: {summary}"
    );
    let pending = svc.scoped().pending_next_approvals();
    assert_eq!(pending.len(), 1);
}

#[tokio::test]
async fn autonomous_mode_still_blocks_interpreters_tier_hints_malformed_origins_and_agent_deny_subtrees(
) {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let vid = Uuid::new_v4();
    workspace
        .registry
        .upsert(Registration {
            id: vid,
            name: "auto".to_owned(),
            target: VaultTarget {
                database: dir.path().join("auto.kdbx"),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: true,
        })
        .unwrap();

    let mut vault = KdbxVault::create_new(
        "Auto",
        KdbxVault::fast_test_config(),
        Zeroizing::new("pass-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    let root_id = vault.owner_snapshot().groups[0].id;
    let (parent_gid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(root_id),
                name: "Parent".to_owned(),
            },
            false,
        )
        .unwrap();
    let (child_gid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(parent_gid),
                name: "Child".to_owned(),
            },
            false,
        )
        .unwrap();

    // Entry with agent:deny inside Child (descendant of Parent).
    let (denied_eid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: child_gid,
                title: "DeniedChild".to_owned(),
                username: "u".to_owned(),
                url: String::new(),
                notes: None,
                password: Some(SecretText::new("SecretDenied!".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: Some(vec!["agent:deny".to_owned()]),
            },
            false,
        )
        .unwrap();

    // Entry that will simulate an externally-edited KeePassXC `.kdbx` with malformed
    // `keeper.origins` (`origins_configured = true`, `origins = []`).
    let (bad_origin_eid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: parent_gid,
                title: "MalformedOriginEntry".to_owned(),
                username: "u".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new("BadOriginSecret!".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();

    // Entry with `keeper.tier = proxy` (disallows Tier 2 autonomous auto-approval).
    let mut proxy_tier_attrs = BTreeMap::new();
    proxy_tier_attrs.insert("keeper.tier".to_owned(), Some("proxy".to_owned()));
    let (_proxy_only_eid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: parent_gid,
                title: "ProxyOnlyEntry".to_owned(),
                username: "u".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new("ProxyOnlySecret!".to_owned())),
                generate_password: false,
                custom_attributes: Some(proxy_tier_attrs),
                tags: None,
            },
            false,
        )
        .unwrap();

    // Normal entry for interpreter tests.
    let (_normal_eid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: parent_gid,
                title: "NormalEntry".to_owned(),
                username: "u".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new("NormalSecret!".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();

    let mut snap = vault.owner_snapshot();
    // Simulate externally edited KDBX where `keeper.origins` had only invalid tokens
    // (`origins_configured = true`, `origins = []` -> MUST fail closed!).
    snap.entries
        .iter_mut()
        .find(|e| e.id == bad_origin_eid)
        .unwrap()
        .policy_hints
        .origins_configured = true;
    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(vid, vault);

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(vid, snap);
    scoped.set_paused(false, false).unwrap();
    scoped
        .consumers()
        .register_consumer("c1", "secret-consumer-1234")
        .unwrap();
    let svc = BrokerService::from_scoped(scoped);
    let ctx = BrokerRequestContext::default();

    // 1. Tier 2 interpreter (`powershell.exe` / `sh`) MUST NOT auto-approve even in autonomous mode!
    #[cfg(windows)]
    let interp_cmd = vec![
        "powershell.exe".to_owned(),
        "-Command".to_owned(),
        "echo ok".to_owned(),
    ];
    #[cfg(not(windows))]
    let interp_cmd = vec!["sh".to_owned(), "-c".to_owned(), "echo ok".to_owned()];
    let interp_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": interp_cmd,
                "env": { "S": "kp://auto/Parent/NormalEntry" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        interp_resp["status"], "pending_approval",
        "Tier 2 interpreter must require owner approval even in autonomous mode: {interp_resp}"
    );

    // 2. Entry with `keeper.tier = proxy` MUST NOT auto-approve Tier 2 even with a trusted binary!
    let tier_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": trusted_non_interpreter_command(),
                "env": { "S": "kp://auto/Parent/ProxyOnlyEntry" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        tier_resp["status"], "pending_approval",
        "keeper.tier=proxy must prevent Tier 2 autonomous auto-approval: {tier_resp}"
    );

    // 3. Malformed `keeper.origins` MUST fail closed (`declined`) even in autonomous mode!
    let bad_origin_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://auto/Parent/MalformedOriginEntry",
                "consumer_id": "c1",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        bad_origin_resp["error"], "declined",
        "malformed keeper.origins must fail closed in autonomous mode: {bad_origin_resp}"
    );

    // 4. `agent:deny` entry is hidden & blocked in autonomous mode!
    let denied_lookup = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_resolve_check",
                "uri": format!("kp://id/{}/{}", vid.hyphenated(), denied_eid.hyphenated())
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(denied_lookup["ok"], false);
    assert_eq!(denied_lookup["error"], "not_found");

    // 5. `next_vault_edit` RecycleGroup on `Parent` (which contains `Child` with `DeniedChild`)
    //    MUST be rejected even in autonomous mode!
    let recycle_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_vault_edit",
                "request": {
                    "id": Uuid::new_v4().hyphenated().to_string(),
                    "vault": vid.hyphenated().to_string(),
                    "operation": "recycle_group",
                    "group": parent_gid.hyphenated().to_string()
                },
                "wait_timeout_sec": 0
            }),
            ctx,
        )
        .await;
    assert_eq!(
        recycle_resp["error"], "declined",
        "RecycleGroup containing agent:deny descendant must be blocked: {recycle_resp}"
    );
}

#[tokio::test]
async fn next_doctor_status_returns_empty_vaults_when_paused_and_sanitized_enums_when_unpaused() {
    use keeper_policy::StartupUnlockStatus;

    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();

    // Configure per-vault metadata and startup unlock statuses.
    {
        let mut st = env.service.scoped().lock_state();
        st.workspace
            .set_vault_auto_unlock(env.vault_id, Some(true))
            .unwrap();
        st.workspace
            .set_vault_autonomous(env.vault_id, true)
            .unwrap();
        st.workspace
            .startup_unlock_status
            .insert(env.vault_id, StartupUnlockStatus::Unlocked);
        st.workspace
            .startup_unlock_status
            .insert(env.locked_vault_id, StartupUnlockStatus::Retrying);
    }

    // 1. When paused: EXEMPT from check_not_paused, returns aggregate counts ONLY and vaults: []!
    env.service.scoped().set_paused(true, false).unwrap();
    let paused_doc = env
        .service
        .dispatch(
            json!({ "version": 1, "operation": "next_doctor_status" }),
            ctx.clone(),
        )
        .await;
    assert_eq!(paused_doc["agent_paused"], true);
    assert_eq!(paused_doc["total_vault_count"], 2);
    assert_eq!(paused_doc["unlocked_vault_count"], 1);
    assert_eq!(paused_doc["startup_retrying_count"], 1);
    assert_eq!(
        paused_doc["vaults"].as_array().unwrap().len(),
        0,
        "paused next_doctor_status must leak zero vault details: {paused_doc}"
    );

    // 2. When unpaused: returns sanitized lowercase enum statuses with zero filesystem paths!
    env.service.scoped().set_paused(false, false).unwrap();
    let unpaused_doc = env
        .service
        .dispatch(
            json!({ "version": 1, "operation": "next_doctor_status" }),
            ctx,
        )
        .await;
    assert_eq!(unpaused_doc["agent_paused"], false);
    assert_eq!(unpaused_doc["total_vault_count"], 2);
    assert_eq!(unpaused_doc["unlocked_vault_count"], 1);
    assert_eq!(unpaused_doc["startup_retrying_count"], 1);
    let vaults = unpaused_doc["vaults"].as_array().unwrap();
    assert_eq!(vaults.len(), 2);

    let sandbox_v = vaults.iter().find(|v| v["name"] == "sandbox").unwrap();
    assert_eq!(sandbox_v["unlocked"], true);
    assert_eq!(sandbox_v["auto_unlock_on_startup"], true);
    assert_eq!(sandbox_v["autonomous_sandbox"], true);
    assert_eq!(sandbox_v["has_saved_password"], false);
    assert_eq!(sandbox_v["startup_unlock_status"], "unlocked");
    assert!(sandbox_v.get("database").is_none());
    assert!(sandbox_v.get("path").is_none());

    let locked_v = vaults.iter().find(|v| v["name"] == "prod-locked").unwrap();
    assert_eq!(locked_v["unlocked"], false);
    assert_eq!(locked_v["autonomous_sandbox"], false);
    assert_eq!(locked_v["startup_unlock_status"], "retrying");
}

#[tokio::test]
async fn consumer_store_and_handle_consumer_request_enforce_exe_pinning_pause_lock_and_purge() {
    use keeper_broker::{
        ConsumerStore, ConsumerStoreError, CONSUMERS_FILE_NAME, CONSUMER_REDEEM_OPERATION,
        NEXT_OPERATIONS,
    };
    use keeper_platform::ipc::PeerIdentity;
    use keeper_policy::ActivityQueryFilter;

    // 0. Permanently excluded from NEXT_OPERATIONS!
    assert!(!NEXT_OPERATIONS.contains(&"redeem_secret_ref"));
    assert!(!NEXT_OPERATIONS.contains(&CONSUMER_REDEEM_OPERATION));

    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();
    let allowed_exe = valid_consumer_exe_path();
    let wrong_exe = other_consumer_exe_path();

    // 1. ConsumerStore rejects blocked executables, interpreters, curl, keeper-agent, relative paths.
    for blocked in [
        std::path::PathBuf::from(if cfg!(windows) {
            r"C:\Windows\System32\cmd.exe"
        } else {
            "/bin/sh"
        }),
        std::path::PathBuf::from(if cfg!(windows) {
            r"C:\Windows\System32\curl.exe"
        } else {
            "/usr/bin/curl"
        }),
        std::path::PathBuf::from(if cfg!(windows) {
            r"C:\Program Files\Keeper\keeper-agent.exe"
        } else {
            "/usr/bin/keeper-agent"
        }),
        std::path::PathBuf::from(if cfg!(windows) {
            r"C:\Program Files\Keeper\keepassxc-agent.exe"
        } else {
            "/usr/bin/keepassxc-agent"
        }),
        std::path::PathBuf::from(if cfg!(windows) {
            r"C:\Scripts\run.ps1"
        } else {
            "/opt/run.sh"
        }),
    ] {
        assert!(
            matches!(
                env.service
                    .scoped()
                    .consumer_store()
                    .pair_consumer("bad", &blocked),
                Err(ConsumerStoreError::BlockedExecutable(_))
            ),
            "expected BlockedExecutable for {}",
            blocked.display()
        );
    }
    assert!(matches!(
        env.service
            .scoped()
            .consumer_store()
            .pair_consumer("rel", std::path::Path::new("relative/tool.exe")),
        Err(ConsumerStoreError::InvalidExePath(_))
    ));

    // 2. Unregistered consumer fails fast in next_mint_secret_ref!
    let unreg_mint = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "unknown-consumer",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(unreg_mint["error"], "invalid_request");

    // 3. Pair valid consumer -> persisted to consumers.json + reloadable, authoritative in memory.
    let (summary, secret) = env
        .service
        .scoped()
        .consumer_store()
        .pair_consumer("fishtank", &allowed_exe)
        .unwrap();
    assert_eq!(summary.consumer_id, "fishtank");
    let consumers_json_path = env
        .service
        .scoped()
        .consumer_store()
        .path()
        .unwrap()
        .to_path_buf();
    assert_eq!(
        consumers_json_path.file_name().and_then(|n| n.to_str()),
        Some(CONSUMERS_FILE_NAME)
    );
    assert!(consumers_json_path.is_file());
    let reloaded = ConsumerStore::open(&consumers_json_path).unwrap();
    assert!(reloaded.verify_peer_consumer("fishtank", secret.as_str(), &allowed_exe));

    // Delete consumers.json on disk to prove runtime verification is authoritative in memory
    // (NOT hot-reloaded from disk on every redeem!).
    std::fs::remove_file(&consumers_json_path).unwrap();

    // Enable autonomous sandbox so minting succeeds cleanly without popup.
    {
        let mut st = env.service.scoped().lock_state();
        st.workspace
            .set_vault_autonomous(env.vault_id, true)
            .unwrap();
    }

    let mint1 = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "fishtank",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let ref1 = mint1["secret_ref"].as_str().unwrap().to_owned();

    // Agent pipe MUST reject consumer_redeem_secret_ref!
    let agent_attempt = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": CONSUMER_REDEEM_OPERATION,
                "consumer_id": "fishtank",
                "consumer_secret": secret.as_str(),
                "origin": "https://api.example.com",
                "secret_ref": ref1
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(agent_attempt["error"], "invalid_request");

    let valid_peer = PeerIdentity {
        pid: 4242,
        sid: "S-1-5-21-1000-2000-3000-1001".to_owned(),
        appcontainer_sid: None,
        exe_path: Some(allowed_exe.clone()),
    };
    let redeem_req = json!({
        "version": 1,
        "operation": CONSUMER_REDEEM_OPERATION,
        "consumer_id": "fishtank",
        "consumer_secret": secret.as_str(),
        "origin": "https://api.example.com",
        "secret_ref": ref1
    });

    // 4a. Reject AppContainer peer!
    let ac_peer = PeerIdentity {
        appcontainer_sid: Some("S-1-15-2-1-2-3-4-5-6-7".to_owned()),
        ..valid_peer.clone()
    };
    assert_eq!(
        env.service
            .scoped()
            .handle_consumer_request(&ac_peer, &redeem_req)["error"],
        "declined"
    );

    // 4b. Reject missing exe_path!
    let no_exe_peer = PeerIdentity {
        exe_path: None,
        ..valid_peer.clone()
    };
    assert_eq!(
        env.service
            .scoped()
            .handle_consumer_request(&no_exe_peer, &redeem_req)["error"],
        "declined"
    );

    // 4c. Reject mismatched exe_path even with valid secret!
    let wrong_exe_peer = PeerIdentity {
        exe_path: Some(wrong_exe),
        ..valid_peer.clone()
    };
    assert_eq!(
        env.service
            .scoped()
            .handle_consumer_request(&wrong_exe_peer, &redeem_req)["error"],
        "declined"
    );

    // 4d. Reject while paused!
    env.service.scoped().set_paused(true, false).unwrap();
    assert_eq!(
        env.service
            .scoped()
            .handle_consumer_request(&valid_peer, &redeem_req)["error"],
        "paused"
    );
    env.service.scoped().set_paused(false, false).unwrap();

    // 4e. Reject unsupported operation on consumer pipe!
    assert_eq!(
        env.service.scoped().handle_consumer_request(
            &valid_peer,
            &json!({ "version": 1, "operation": "next_search" })
        )["error"],
        "invalid_request"
    );

    // 5. Valid peer + valid secret + valid origin + unlocked vault redeems ONCE!
    let redeemed = env
        .service
        .scoped()
        .handle_consumer_request(&valid_peer, &redeem_req);
    assert_eq!(redeemed["ok"], true);
    assert_eq!(redeemed["consumer_id"], "fishtank");
    assert_eq!(redeemed["origin"], "https://api.example.com");
    assert_eq!(redeemed["vault_id"], env.vault_id.hyphenated().to_string());
    assert_eq!(
        redeemed["entry_id"],
        env.api_entry_id.hyphenated().to_string()
    );
    assert_eq!(redeemed["field"], "password");
    assert!(redeemed.get("field_name").is_none());
    // "SuperSecretToken!2026" in base64:
    assert_eq!(redeemed["value_b64"], "U3VwZXJTZWNyZXRUb2tlbiEyMDI2");
    assert_eq!(redeemed["value_base64"], "U3VwZXJTZWNyZXRUb2tlbiEyMDI2");

    // Second redeem fails (single-use)!
    assert_eq!(
        env.service
            .scoped()
            .handle_consumer_request(&valid_peer, &redeem_req)["error"],
        "invalid_request"
    );

    // Verify audit row written to activity.sqlite!
    let rows = {
        let st = env.service.scoped().lock_state();
        st.activity.rows(&ActivityQueryFilter::default()).unwrap()
    };
    assert!(
        rows.iter()
            .any(|r| r.action == CONSUMER_REDEEM_OPERATION && r.outcome == "Succeeded"),
        "expected consumer_redeem_secret_ref audit row in activity.sqlite, got: {rows:?}"
    );

    // 6. Mint another ref, then lock_vault -> SecretRefStore::purge_vault clears it!
    let mint2 = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "fishtank",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx,
        )
        .await;
    let ref2 = mint2["secret_ref"].as_str().unwrap().to_owned();
    assert_eq!(env.service.scoped().secret_refs().live_count(), 1);
    env.service.scoped().lock_vault(env.vault_id).await.unwrap();
    assert_eq!(env.service.scoped().secret_refs().live_count(), 0);
    let after_lock = env.service.scoped().handle_consumer_request(
        &valid_peer,
        &json!({
            "version": 1,
            "operation": CONSUMER_REDEEM_OPERATION,
            "consumer_id": "fishtank",
            "consumer_secret": secret.as_str(),
            "origin": "https://api.example.com",
            "secret_ref": ref2
        }),
    );
    assert!(
        after_lock["error"] == "invalid_request" || after_lock["error"] == "unavailable",
        "expected error after lock_vault purged secretRef, got: {after_lock}"
    );

    // 7. Verify SecretRefStore::clear() purges all remaining refs cleanly.
    let _ = env
        .service
        .scoped()
        .secret_refs()
        .mint(
            "fishtank",
            "https://api.example.com",
            env.vault_id,
            env.api_entry_id,
            keeper_core::uri::SecretField::Password,
            Zeroizing::new(b"temp-secret".to_vec()),
            60,
        )
        .unwrap();
    assert_eq!(env.service.scoped().secret_refs().live_count(), 1);
    assert_eq!(env.service.scoped().secret_refs().clear(), 1);
    assert_eq!(env.service.scoped().secret_refs().live_count(), 0);
}

#[tokio::test]
async fn tier3_consumer_id_propagates_to_saved_rule_and_post_wait_revocation_fails_closed() {
    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();
    let exe = valid_consumer_exe_path();
    env.service
        .scoped()
        .consumer_store()
        .pair_consumer("paired-daemon", &exe)
        .unwrap();

    // 1. Mint request produces pending approval with `consumer_id = Some("paired-daemon")`.
    let pending = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "paired-daemon",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(pending["status"], "pending_approval");
    let req_id = Uuid::parse_str(pending["request_id"].as_str().unwrap()).unwrap();
    let pending_list = env.service.scoped().pending_next_approvals();
    let ticket = pending_list
        .iter()
        .find(|p| p.request_id == req_id)
        .expect("pending ticket present");
    assert_eq!(ticket.consumer_id.as_deref(), Some("paired-daemon"));

    // 2. Owner chooses AlwaysAllow -> SavedRule persists with `consumer_id = Some("paired-daemon")`.
    assert!(env
        .service
        .scoped()
        .decide_next_approval(req_id, NextApprovalDecision::AlwaysAllow)
        .unwrap());
    let rules_resp = env
        .service
        .dispatch(
            json!({ "version": 1, "operation": "next_rules_list" }),
            ctx.clone(),
        )
        .await;
    let saved_rules = rules_resp["saved_rules"].as_array().unwrap();
    assert_eq!(saved_rules.len(), 1);
    assert_eq!(saved_rules[0]["consumer_id"], "paired-daemon");

    // 3. Subsequent mint for `paired-daemon` succeeds via SavedRule.
    let ok = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "paired-daemon",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert!(ok["secret_ref"].as_str().unwrap().starts_with("kpref_"));

    // 4. Revoke consumer while a second consumer's request is waiting -> post-wait check rejects!
    env.service
        .scoped()
        .consumer_store()
        .pair_consumer("revoked-mid-wait", &exe)
        .unwrap();
    let pending2 = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "revoked-mid-wait",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let req2_str = pending2["request_id"].as_str().unwrap().to_owned();
    let req2_id = Uuid::parse_str(&req2_str).unwrap();

    let svc_wait = env.service.clone();
    let rid_wait = req2_str.clone();
    let waiter = tokio::spawn(async move {
        svc_wait
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_mint_secret_ref",
                    "uri": "kp://sandbox/Services/GitHub API",
                    "consumer_id": "revoked-mid-wait",
                    "origin": "https://api.example.com",
                    "request_id": rid_wait,
                    "wait_timeout_sec": 5
                }),
                BrokerRequestContext::default(),
            )
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    // Revoke the consumer BEFORE owner approves -> post-wait check MUST reject!
    assert!(env
        .service
        .scoped()
        .consumer_store()
        .revoke_consumer("revoked-mid-wait")
        .unwrap());
    assert!(env
        .service
        .scoped()
        .decide_next_approval(req2_id, NextApprovalDecision::AllowOnce)
        .unwrap());

    let post_wait_res = waiter.await.unwrap();
    assert_eq!(
        post_wait_res["error"], "invalid_request",
        "revoking consumer mid-wait must fail closed post-wait: {post_wait_res}"
    );
}

#[tokio::test]
async fn next_ssh_sudo_entry_enforces_keeper_origins_and_legacy_local_command_blocks_interpreters_in_autonomous_mode(
) {
    use keeper_policy::ActivityQueryFilter;

    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    workspace.settings.review_usage = true;
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let vid = Uuid::new_v4();
    workspace
        .registry
        .upsert(Registration {
            id: vid,
            name: "auto-ssh".to_owned(),
            target: VaultTarget {
                database: dir.path().join("auto-ssh.kdbx"),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: true,
        })
        .unwrap();

    let mut vault = KdbxVault::create_new(
        "AutoSSH",
        KdbxVault::fast_test_config(),
        Zeroizing::new("pass-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    let root_id = vault.owner_snapshot().groups[0].id;
    let (gid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(root_id),
                name: "Hosts".to_owned(),
            },
            false,
        )
        .unwrap();

    let mut ssh_attrs = BTreeMap::new();
    ssh_attrs.insert(
        "keeper.origins".to_owned(),
        Some("ssh://host-a.example:22".to_owned()),
    );
    let (ssh_eid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: gid,
                title: "HostA".to_owned(),
                username: "ops".to_owned(),
                url: "ssh://host-a.example:22".to_owned(),
                notes: None,
                password: Some(SecretText::new("SshPass!1".to_owned())),
                generate_password: false,
                custom_attributes: Some(ssh_attrs),
                tags: None,
            },
            false,
        )
        .unwrap();

    // sudo_entry restricted to a DIFFERENT host (`ssh://other-host.example:22`)!
    let mut sudo_attrs = BTreeMap::new();
    sudo_attrs.insert(
        "keeper.origins".to_owned(),
        Some("ssh://other-host.example:22".to_owned()),
    );
    let (sudo_eid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: gid,
                title: "OtherHostSudo".to_owned(),
                username: "root".to_owned(),
                url: "ssh://other-host.example:22".to_owned(),
                notes: None,
                password: Some(SecretText::new("SudoPass!2".to_owned())),
                generate_password: false,
                custom_attributes: Some(sudo_attrs),
                tags: None,
            },
            false,
        )
        .unwrap();

    let snap = vault.owner_snapshot();
    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(vid, vault);

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(vid, snap);
    scoped.set_paused(false, false).unwrap();
    let svc = BrokerService::from_scoped(scoped);
    let ctx = BrokerRequestContext::default();

    // 1. next_ssh_exec with sudo_entry whose keeper.origins does NOT permit ssh://host-a.example:22
    //    MUST fail closed with `declined` even in Autonomous Mode!
    let sudo_denied = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_ssh_exec",
                "vault": vid.hyphenated().to_string(),
                "entry": ssh_eid.hyphenated().to_string(),
                "origin": "ssh://host-a.example:22",
                "command": "id",
                "sudo": true,
                "sudo_entry": sudo_eid.hyphenated().to_string(),
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        sudo_denied["error"], "declined",
        "sudo_entry keeper.origins mismatch must fail closed: {sudo_denied}"
    );

    // 2. Enroll legacy grant on autonomous vault (auto-approved with ZERO popups!) and verify
    //    `list_vaults` & `list_entries` succeed with ZERO popups despite review_usage=true and
    //    record autonomous=1 in activity.sqlite!
    let token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let enroll = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "request_access",
                "token": token,
                "context": { "model": "test-model", "chat_id": "chat-1" },
                "request": {
                    "identity": "auto-agent",
                    "project": "demo",
                    "items": [
                        {
                            "vault": vid.hyphenated().to_string(),
                            "entry": ssh_eid.hyphenated().to_string(),
                            "metadata": true,
                            "uses": ["local_command"]
                        }
                    ]
                }
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        enroll["status"], "active",
        "expected autonomous vault enrollment to auto-approve immediately: {enroll}"
    );

    let lv = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_vaults",
                "token": token
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(lv["vaults"].as_array().unwrap().len(), 1);

    let le = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "list_entries",
                "token": token,
                "vault": vid.hyphenated().to_string()
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(le["entries"].as_array().unwrap().len(), 1);

    let rows = {
        let st = svc.scoped().lock_state();
        st.activity.rows(&ActivityQueryFilter::default()).unwrap()
    };
    assert!(rows
        .iter()
        .any(|r| r.action == "List vaults" && r.outcome == "Succeeded" && r.autonomous));
    assert!(rows
        .iter()
        .any(|r| r.action == "List entries" && r.outcome == "Succeeded" && r.autonomous));

    // 3. Legacy `use_password` with `local_command` invoking a blocked interpreter (`cmd.exe`/`sh`)
    //    on an Autonomous vault MUST NOT auto-approve (must wait for owner approval; disconnected
    //    caller fails closed instead of running)!
    let dead_ctx = BrokerRequestContext {
        live: Arc::new(|| false),
        ..BrokerRequestContext::default()
    };
    let interp_legacy = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "use_password",
                "token": token,
                "vault": vid.hyphenated().to_string(),
                "entry": ssh_eid.hyphenated().to_string(),
                "usage": {
                    "type": "local_command",
                    "command": [if cfg!(windows) { r"C:\Windows\System32\cmd.exe" } else { "/bin/sh" }]
                }
            }),
            dead_ctx,
        )
        .await;
    assert!(
        interp_legacy.get("error").is_some(),
        "blocked interpreter in legacy local_command must NOT auto-approve in autonomous mode: {interp_legacy}"
    );
}

#[tokio::test]
async fn next_run_command_fails_closed_on_malformed_keeper_origins_even_in_autonomous_mode() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let vid = Uuid::new_v4();
    workspace
        .registry
        .upsert(Registration {
            id: vid,
            name: "auto-malformed".to_owned(),
            target: VaultTarget {
                database: dir.path().join("auto-malformed.kdbx"),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: true,
        })
        .unwrap();

    let mut vault = KdbxVault::create_new(
        "AutoMalformed",
        KdbxVault::fast_test_config(),
        Zeroizing::new("pass-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    let root_id = vault.owner_snapshot().groups[0].id;
    let (gid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(root_id),
                name: "Services".to_owned(),
            },
            false,
        )
        .unwrap();

    // Create entry and then simulate an externally-edited KeePassXC `.kdbx` with malformed
    // `keeper.origins` (`origins_configured = true`, `origins = []`) on the owner snapshot.
    let (malformed_eid, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: gid,
                title: "MalformedToken".to_owned(),
                username: "bot".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new("NeverUseMalformedOriginSecret!".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();

    let mut snap = vault.owner_snapshot();
    let malformed_snap = snap
        .entries
        .iter_mut()
        .find(|e| e.id == malformed_eid)
        .unwrap();
    malformed_snap.policy_hints.origins_configured = true;
    malformed_snap.policy_hints.origins.clear();
    assert!(malformed_snap.policy_hints.has_malformed_origins());
    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(vid, vault);

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(vid, snap);
    scoped.set_paused(false, false).unwrap();
    let svc = BrokerService::from_scoped(scoped);
    let ctx = BrokerRequestContext::default();

    let cmd = if cfg!(windows) {
        json!(["where.exe", "cmd"])
    } else {
        json!(["/usr/bin/true"])
    };

    // Env binding with malformed keeper.origins MUST fail closed (`declined`) even in Autonomous Mode!
    let env_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": cmd,
                "env": { "API_KEY": "kp://auto-malformed/Services/MalformedToken" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        env_resp["error"], "declined",
        "next_run_command env binding with malformed keeper.origins must fail closed: {env_resp}"
    );

    // File binding with malformed keeper.origins MUST also fail closed!
    let file_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": cmd,
                "files": { "KEY_FILE": "kp://auto-malformed/Services/MalformedToken" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        file_resp["error"], "declined",
        "next_run_command file binding with malformed keeper.origins must fail closed: {file_resp}"
    );

    // Stdin binding with malformed keeper.origins MUST also fail closed!
    let stdin_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": cmd,
                "stdin_uri": "kp://auto-malformed/Services/MalformedToken",
                "wait_timeout_sec": 0
            }),
            ctx,
        )
        .await;
    assert_eq!(
        stdin_resp["error"], "declined",
        "next_run_command stdin_uri with malformed keeper.origins must fail closed: {stdin_resp}"
    );
}

#[tokio::test]
async fn check_entry_origin_policy_blocks_ancestor_group_agent_deny_and_malformed_origins_on_local_command(
) {
    use keeper_core::protocol::ErrorCode;
    use keeper_core::uri::EntryPolicyHints;
    use keeper_policy::{DiscoveryGroup, UnlockedEntrySnapshot, UnlockedVaultSnapshot};

    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let vid = Uuid::new_v4();
    workspace
        .registry
        .upsert(Registration {
            id: vid,
            name: "policy-check".to_owned(),
            target: VaultTarget {
                database: dir.path().join("policy-check.kdbx"),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: false,
        })
        .unwrap();

    let root_id = Uuid::new_v4();
    let denied_parent_id = Uuid::new_v4();
    let child_group_id = Uuid::new_v4();
    let normal_group_id = Uuid::new_v4();
    let ancestor_denied_entry_id = Uuid::new_v4();
    let malformed_origins_entry_id = Uuid::new_v4();

    let groups = vec![
        DiscoveryGroup {
            id: root_id,
            name: "Root".to_owned(),
            parent: None,
            agent_denied: false,
        },
        DiscoveryGroup {
            id: denied_parent_id,
            name: "Private".to_owned(),
            parent: Some(root_id),
            agent_denied: true,
        },
        DiscoveryGroup {
            id: child_group_id,
            name: "SubPrivate".to_owned(),
            parent: Some(denied_parent_id),
            agent_denied: false,
        },
        DiscoveryGroup {
            id: normal_group_id,
            name: "Public".to_owned(),
            parent: Some(root_id),
            agent_denied: false,
        },
    ];
    let entries = vec![
        UnlockedEntrySnapshot {
            id: ancestor_denied_entry_id,
            title: "HiddenByAncestor".to_owned(),
            group: child_group_id,
            group_path: vec!["Private".to_owned(), "SubPrivate".to_owned()],
            username: "root".to_owned(),
            url: "https://internal.example.com".to_owned(),
            has_totp: false,
            custom_attribute_keys: Vec::new(),
            attachments: Vec::new(),
            created: None,
            modified: None,
            // Explicitly false on the entry itself — only ancestor group carries agent:deny!
            agent_denied: false,
            policy_hints: EntryPolicyHints::default(),
        },
        UnlockedEntrySnapshot {
            id: malformed_origins_entry_id,
            title: "MalformedLocal".to_owned(),
            group: normal_group_id,
            group_path: vec!["Public".to_owned()],
            username: "svc".to_owned(),
            url: "https://api.example.com".to_owned(),
            has_totp: false,
            custom_attribute_keys: Vec::new(),
            attachments: Vec::new(),
            created: None,
            modified: None,
            agent_denied: false,
            policy_hints: EntryPolicyHints {
                origins_configured: true,
                origins: Vec::new(),
                ..EntryPolicyHints::default()
            },
        },
    ];
    workspace.set_unlocked_session(vid, UnlockedVaultSnapshot::new(groups, entries, None));

    // 1. Entry hidden by ancestor group `agent:deny` MUST be rejected with Ineligible!
    let ancestor_err =
        ScopedBroker::check_entry_origin_policy(&workspace, vid, ancestor_denied_entry_id, None)
            .expect_err("ancestor group agent:deny must reject entry");
    let proto = ancestor_err.into_protocol_error(&[]);
    assert_eq!(proto.error, ErrorCode::Ineligible);

    // 2. Entry with malformed `keeper.origins` MUST fail closed (`Declined`) even when `origin`
    //    is `None` (e.g. LocalCommand / URL-less actions)!
    let malformed_err =
        ScopedBroker::check_entry_origin_policy(&workspace, vid, malformed_origins_entry_id, None)
            .expect_err(
                "malformed keeper.origins must fail closed on URL-less/LocalCommand actions",
            );
    let proto = malformed_err.into_protocol_error(&[]);
    assert_eq!(proto.error, ErrorCode::Declined);
}

#[tokio::test]
async fn revoke_consumer_purges_secret_refs_disables_tier3_rules_and_quarantines_corrupt_consumers_json(
) {
    use keeper_core::uri::SecretField;
    use keeper_policy::{AccessSettings, RuleDecision, RuleEvalQuery};

    let env = setup_next_broker().await;
    let scoped = env.service.scoped();

    let exe_dir = tempdir().unwrap();
    let exe_a = exe_dir.path().join(if cfg!(windows) {
        "worker-a.exe"
    } else {
        "worker-a"
    });
    let exe_b = exe_dir.path().join(if cfg!(windows) {
        "worker-b.exe"
    } else {
        "worker-b"
    });
    std::fs::write(&exe_a, b"bin-a").unwrap();
    std::fs::write(&exe_b, b"bin-b").unwrap();

    // Pair two consumers in persistent store AND register in-memory registry so we can verify
    // secretRef redemption directly.
    let (_sum_a, sec_a) = scoped
        .consumer_store()
        .pair_consumer("revokable-consumer", &exe_a)
        .unwrap();
    let (_sum_b, sec_b) = scoped
        .consumer_store()
        .pair_consumer("kept-consumer", &exe_b)
        .unwrap();
    scoped
        .consumers()
        .register_consumer("revokable-consumer", sec_a.as_str())
        .unwrap();
    scoped
        .consumers()
        .register_consumer("kept-consumer", sec_b.as_str())
        .unwrap();

    // Mint live unredeemed secretRefs for both consumers.
    let minted_a = scoped
        .secret_refs()
        .mint(
            "revokable-consumer",
            "https://api.example.com",
            env.vault_id,
            env.api_entry_id,
            SecretField::Password,
            Zeroizing::new(b"secret-a".to_vec()),
            300,
        )
        .unwrap();
    let minted_b = scoped
        .secret_refs()
        .mint(
            "kept-consumer",
            "https://api.example.com",
            env.vault_id,
            env.api_entry_id,
            SecretField::Password,
            Zeroizing::new(b"secret-b".to_vec()),
            300,
        )
        .unwrap();
    assert_eq!(scoped.secret_refs().live_count(), 2);

    // Add Tier3Ref SavedRules + SessionGrants for both consumers.
    let session_token = keeper_policy::mint_session_token();
    let rule_a_id = Uuid::new_v4();
    let rule_b_id = Uuid::new_v4();
    {
        let mut rules = scoped.lock_rules();
        rules
            .add_saved_rule(SavedRule {
                id: rule_a_id,
                vault_uuid: env.vault_id,
                entry_uuid: env.api_entry_id,
                entry_title: "GitHub API".to_owned(),
                tier: RuleTier::Tier3Ref,
                origins: vec!["https://api.example.com".to_owned()],
                executable_name: None,
                consumer_id: Some("revokable-consumer".to_owned()),
                created_at: 1_700_000_000,
                enabled: true,
            })
            .unwrap();
        rules
            .add_saved_rule(SavedRule {
                id: rule_b_id,
                vault_uuid: env.vault_id,
                entry_uuid: env.api_entry_id,
                entry_title: "GitHub API".to_owned(),
                tier: RuleTier::Tier3Ref,
                origins: vec!["https://api.example.com".to_owned()],
                executable_name: None,
                consumer_id: Some("kept-consumer".to_owned()),
                created_at: 1_700_000_000,
                enabled: true,
            })
            .unwrap();
        rules
            .add_session_grant(
                session_token.as_str(),
                env.vault_id,
                env.api_entry_id,
                "GitHub API",
                RuleTier::Tier3Ref,
                vec!["https://api.example.com".to_owned()],
                None,
                Some("revokable-consumer".to_owned()),
                1_700_000_000,
                3600,
            )
            .unwrap();
        rules
            .add_session_grant(
                session_token.as_str(),
                env.vault_id,
                env.api_entry_id,
                "GitHub API",
                RuleTier::Tier3Ref,
                vec!["https://api.example.com".to_owned()],
                None,
                Some("kept-consumer".to_owned()),
                1_700_000_000,
                3600,
            )
            .unwrap();
    }

    // Revoke `revokable-consumer` via ScopedBroker::revoke_consumer.
    assert!(scoped.revoke_consumer("revokable-consumer").unwrap());
    assert!(!scoped.consumer_store().has_consumer("revokable-consumer"));
    assert!(!scoped.consumers().has_consumer("revokable-consumer"));

    // 1. Live secretRef for `revokable-consumer` was immediately purged (only kept-consumer remains).
    assert_eq!(scoped.secret_refs().live_count(), 1);
    // Even if re-registered, the previously minted secretRef is GONE (`NotFound`).
    scoped
        .consumers()
        .register_consumer("revokable-consumer", sec_a.as_str())
        .unwrap();
    assert_eq!(
        scoped
            .redeem_secret_ref_for_consumer(
                "revokable-consumer",
                sec_a.as_str(),
                "https://api.example.com",
                &minted_a.secret_ref,
            )
            .unwrap_err(),
        SecretRefError::NotFound
    );
    // `kept-consumer`'s live secretRef is untouched and still redeems cleanly!
    let redeemed_b = scoped
        .redeem_secret_ref_for_consumer(
            "kept-consumer",
            sec_b.as_str(),
            "https://api.example.com",
            &minted_b.secret_ref,
        )
        .unwrap();
    assert_eq!(redeemed_b.value.as_slice(), b"secret-b");

    // 2. Tier3Ref SavedRule for `revokable-consumer` is disabled and its SessionGrant removed;
    //    `kept-consumer`'s rule and session grant remain active.
    {
        let mut rules = scoped.lock_rules();
        let rule_a = rules
            .saved_rules()
            .iter()
            .find(|r| r.id == rule_a_id)
            .unwrap();
        assert!(!rule_a.enabled);
        let rule_b = rules
            .saved_rules()
            .iter()
            .find(|r| r.id == rule_b_id)
            .unwrap();
        assert!(rule_b.enabled);

        let settings = AccessSettings::default();
        assert_eq!(
            rules.evaluate(
                &RuleEvalQuery {
                    vault_uuid: env.vault_id,
                    entry_uuid: env.api_entry_id,
                    tier: RuleTier::Tier3Ref,
                    origin: Some("https://api.example.com"),
                    executable_name: None,
                    consumer_id: Some("revokable-consumer"),
                    session_token: Some(session_token.as_str()),
                },
                &settings,
                1_700_000_100,
            ),
            RuleDecision::RequiresApproval
        );
        assert!(matches!(
            rules.evaluate(
                &RuleEvalQuery {
                    vault_uuid: env.vault_id,
                    entry_uuid: env.api_entry_id,
                    tier: RuleTier::Tier3Ref,
                    origin: Some("https://api.example.com"),
                    executable_name: None,
                    consumer_id: Some("kept-consumer"),
                    session_token: Some(session_token.as_str()),
                },
                &settings,
                1_700_000_100,
            ),
            RuleDecision::AllowedBySessionGrant(_)
        ));
    }

    // 3. Startup recovery with corrupt `consumers.json`: quarantine the corrupt file and preserve
    //    `path: Some(consumers_path)` so subsequent `pair_consumer` writes still persist!
    let corrupt_dir = tempdir().unwrap();
    let corrupt_cfg = corrupt_dir.path().join("cfg");
    std::fs::create_dir_all(&corrupt_cfg).unwrap();
    let consumers_path = corrupt_cfg.join(keeper_broker::CONSUMERS_FILE_NAME);
    std::fs::write(&consumers_path, b"{not valid json!!!").unwrap();

    let ws = Workspace::open(&corrupt_cfg).unwrap();
    let act = ActivityStore::new(corrupt_cfg.join("activity.sqlite"));
    act.recover(30).unwrap();
    let grants = GrantStore::open(&corrupt_cfg, &ws, &act).unwrap();
    let recovered_broker = ScopedBroker::new(
        ws,
        grants,
        act,
        Arc::new(ApprovalQueue::default()),
        Arc::new(InProcessKdbxProvider::new()),
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    assert_eq!(
        recovered_broker.consumer_store().path(),
        Some(consumers_path.as_path())
    );
    let quarantined_exists = std::fs::read_dir(&corrupt_cfg)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("consumers.json.corrupt-")
        });
    assert!(
        quarantined_exists,
        "corrupt consumers.json should be quarantined at startup"
    );

    recovered_broker
        .consumer_store()
        .pair_consumer("post-recovery-daemon", &exe_a)
        .unwrap();
    let reopened = keeper_broker::ConsumerStore::open(&consumers_path).unwrap();
    assert!(
        reopened.has_consumer("post-recovery-daemon"),
        "subsequent pair_consumer must persist to consumers.json after startup quarantine"
    );
}

// =========================================================================
// Keeper v0.3.2 Wave 1A: next_pair_consumer, ConsumerScope::AutonomousOnly,
// Anti-TOCTOU, keeper.tier=proxy, headless_mode, and Fishtank v0.1.2 wire
// =========================================================================

fn push_if_valid_pairable(found: &mut Vec<std::path::PathBuf>, needed: usize, p: &std::path::Path) {
    if found.len() >= needed {
        return;
    }
    if let Some(s) = p.to_str() {
        if let Ok(canon) = keeper_broker::validate_pairable_autonomous_exe_path(s) {
            let pb = std::path::PathBuf::from(canon);
            if !found.contains(&pb) {
                found.push(pb);
            }
        }
    }
}

fn find_pairable_test_executables(needed: usize) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;

    let mut found: Vec<PathBuf> = Vec::new();

    #[cfg(windows)]
    {
        let mut roots: Vec<PathBuf> = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(val) = std::env::var(var) {
                roots.push(PathBuf::from(val));
            }
        }
        let mut queue: std::collections::VecDeque<(PathBuf, usize)> =
            roots.into_iter().map(|r| (r, 0usize)).collect();
        while let Some((dir, depth)) = queue.pop_front() {
            if found.len() >= needed || depth > 3 {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if found.len() >= needed {
                    break;
                }
                let path = entry.path();
                if let Ok(ft) = entry.file_type() {
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_file() {
                        let lower = path.to_string_lossy().to_ascii_lowercase();
                        if lower.ends_with(".exe") || lower.ends_with(".com") {
                            push_if_valid_pairable(&mut found, needed, &path);
                        }
                    } else if ft.is_dir() && depth < 3 {
                        queue.push_back((path, depth + 1));
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    {
        for candidate in [
            "/usr/bin/true",
            "/usr/bin/false",
            "/usr/bin/id",
            "/usr/bin/uname",
            "/usr/bin/date",
            "/usr/bin/ls",
            "/usr/bin/cat",
        ] {
            push_if_valid_pairable(&mut found, needed, std::path::Path::new(candidate));
        }
        if found.len() < needed {
            if let Ok(entries) = std::fs::read_dir("/usr/bin") {
                for entry in entries.flatten() {
                    if found.len() >= needed {
                        break;
                    }
                    let path = entry.path();
                    if let Ok(ft) = entry.file_type() {
                        if ft.is_file() {
                            push_if_valid_pairable(&mut found, needed, &path);
                        }
                    }
                }
            }
        }
    }

    found
}

#[tokio::test]
async fn next_pair_consumer_gates_autonomous_vaults_hardens_paths_rotates_and_rolls_back_on_audit_failure(
) {
    use keeper_broker::{ConsumerScope, CONSUMER_REDEEM_OPERATION};
    use keeper_core::uri::SecretField;
    use keeper_platform::ipc::PeerIdentity;
    use keeper_policy::ActivityQueryFilter;

    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();
    let exes = find_pairable_test_executables(2);
    assert!(
        exes.len() >= 2,
        "expected at least 2 real pairable installed executables on host, found: {exes:?}"
    );
    let exe1 = &exes[0];
    let exe2 = &exes[1];

    // 1. Paused -> ErrorCode::Paused.
    env.service.scoped().set_paused(true, false).unwrap();
    let paused = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "fishtank-auto",
                "allowed_exe_path": exe1.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(paused["error"], "paused");
    env.service.scoped().set_paused(false, false).unwrap();

    // 2. No unlocked autonomous vault (even if a LOCKED vault is autonomous!) -> declined.
    {
        let mut st = env.service.scoped().lock_state();
        st.workspace
            .set_vault_autonomous(env.locked_vault_id, true)
            .unwrap();
    }
    let no_auto = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "fishtank-auto",
                "allowed_exe_path": exe1.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        no_auto["error"], "declined",
        "must reject when no UNLOCKED vault is autonomous: {no_auto}"
    );

    // Enable autonomous mode on the unlocked sandbox vault.
    env.service
        .scoped()
        .set_vault_autonomous_mode(env.vault_id, true)
        .unwrap();

    // 3. Reject unknown keys.
    let bad_key = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "fishtank-auto",
                "allowed_exe_path": exe1.to_string_lossy(),
                "extra": true
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(bad_key["error"], "invalid_request");

    // 4. Reject temp-dir binary and blocked LOLBin / shell paths!
    let temp_dir = tempdir().unwrap();
    let temp_bin = temp_dir.path().join(if cfg!(windows) {
        "staged.exe"
    } else {
        "staged"
    });
    std::fs::write(&temp_bin, b"staged").unwrap();
    let temp_rejected = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "fishtank-temp",
                "allowed_exe_path": temp_bin.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        temp_rejected["error"], "declined",
        "temp-dir binary must be declined: {temp_rejected}"
    );
    let lolbin_path = if cfg!(windows) {
        r"C:\Windows\System32\rundll32.exe"
    } else {
        "/usr/bin/bash"
    };
    let lolbin_rejected = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "fishtank-lolbin",
                "allowed_exe_path": lolbin_path
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        lolbin_rejected["error"], "declined",
        "LOLBin/shell must be declined: {lolbin_rejected}"
    );

    // 5. Reject collision with in-memory ConsumerRegistry AND persisted AllVaults consumer!
    env.service
        .scoped()
        .consumers()
        .register_consumer("mem-consumer", "mem-secret-1234")
        .unwrap();
    let mem_collide = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "mem-consumer",
                "allowed_exe_path": exe1.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(mem_collide["error"], "declined");

    env.service
        .scoped()
        .consumer_store()
        .pair_consumer("owner-all-vaults", exe1)
        .unwrap();
    let all_vaults_collide = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "owner-all-vaults",
                "allowed_exe_path": exe1.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(all_vaults_collide["error"], "declined");
    assert_eq!(
        env.service
            .scoped()
            .consumer_store()
            .consumer_scope("owner-all-vaults"),
        Some(ConsumerScope::AllVaults)
    );

    // 6. Valid autonomous pairing succeeds and returns all expected fields!
    let paired = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "fishtank-auto",
                "allowed_exe_path": exe1.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(paired["consumer_id"], "fishtank-auto");
    assert_eq!(paired["scope"], "autonomous_only");
    let secret1 = paired["consumer_secret"].as_str().unwrap().to_owned();
    assert_eq!(secret1.len(), 64);
    assert!(!paired["consumer_pipe"].as_str().unwrap().is_empty());
    assert!(paired["created_at"].as_i64().unwrap() > 0);
    assert_eq!(
        env.service
            .scoped()
            .consumer_store()
            .consumer_scope("fishtank-auto"),
        Some(ConsumerScope::AutonomousOnly)
    );

    // Verify autonomous audit row written!
    let rows = {
        let st = env.service.scoped().lock_state();
        st.activity.rows(&ActivityQueryFilter::default()).unwrap()
    };
    assert!(
        rows.iter()
            .any(|r| r.action == "next_pair_consumer" && r.outcome == "Succeeded" && r.autonomous),
        "expected autonomous next_pair_consumer audit row, got: {rows:?}"
    );

    // 7. Mint a secretRef + create a Tier3Ref SavedRule for `fishtank-auto`, then re-pair with
    //    a DIFFERENT valid exe -> must purge live secretRef AND revoke/disable Tier3Ref rule!
    let mint = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "fishtank-auto",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let ref_before_rotate = mint["secret_ref"].as_str().unwrap().to_owned();
    assert_eq!(env.service.scoped().secret_refs().live_count(), 1);

    let rule_id = Uuid::new_v4();
    {
        let mut rules = env.service.scoped().lock_rules();
        rules
            .add_saved_rule(SavedRule {
                id: rule_id,
                vault_uuid: env.vault_id,
                entry_uuid: env.api_entry_id,
                entry_title: "GitHub API".to_owned(),
                tier: RuleTier::Tier3Ref,
                origins: vec!["https://api.example.com".to_owned()],
                executable_name: None,
                consumer_id: Some("fishtank-auto".to_owned()),
                created_at: 1_700_000_000,
                enabled: true,
            })
            .unwrap();
    }

    let rotated = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "fishtank-auto",
                "allowed_exe_path": exe2.to_string_lossy()
            }),
            ctx.clone(),
        )
        .await;
    let secret2 = rotated["consumer_secret"].as_str().unwrap().to_owned();
    assert_ne!(secret1, secret2);
    // Live secretRef purged on rotation!
    assert_eq!(env.service.scoped().secret_refs().live_count(), 0);
    // SavedRule disabled because allowed_exe_path changed!
    {
        let rules = env.service.scoped().lock_rules();
        let r = rules
            .saved_rules()
            .iter()
            .find(|r| r.id == rule_id)
            .unwrap();
        assert!(
            !r.enabled,
            "Tier3Ref rule must be disabled when allowed_exe_path changes on re-pair"
        );
    }

    // Old secret / old exe rejected; new secret / new exe works after fresh mint!
    let peer_exe2 = PeerIdentity {
        pid: 9999,
        sid: "S-1-5-21-1000-2000-3000-1001".to_owned(),
        appcontainer_sid: None,
        exe_path: Some(exe2.clone()),
    };
    let stale_attempt = env.service.scoped().handle_consumer_request(
        &peer_exe2,
        &json!({
            "version": 1,
            "op": CONSUMER_REDEEM_OPERATION,
            "consumer_id": "fishtank-auto",
            "consumer_secret": secret2,
            "origin": "https://api.example.com",
            "secret_ref": ref_before_rotate
        }),
    );
    assert_eq!(stale_attempt["ok"], false);
    assert_eq!(stale_attempt["error_code"], "not_found");

    // 8. Fail-closed audit: broken activity store path MUST return audit_unavailable and NOT
    //    persist the consumer!
    let bad_dir = tempdir().unwrap();
    let bad_cfg = bad_dir.path().join("cfg");
    std::fs::create_dir_all(&bad_cfg).unwrap();
    let mut bad_ws = Workspace::open(&bad_cfg).unwrap();
    let bad_vid = Uuid::new_v4();
    bad_ws
        .registry
        .upsert(Registration {
            id: bad_vid,
            name: "auto-bad-audit".to_owned(),
            target: VaultTarget {
                database: bad_dir.path().join("auto-bad.kdbx"),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: true,
        })
        .unwrap();
    // Point ActivityStore at a directory path so SQLite open fails closed with AuditUnavailable!
    let unopenable_sqlite = bad_cfg.join("sqlite-is-a-directory");
    std::fs::create_dir_all(&unopenable_sqlite).unwrap();
    let bad_activity = ActivityStore::new(&unopenable_sqlite);
    let dummy_activity = ActivityStore::new(bad_cfg.join("dummy.sqlite"));
    dummy_activity.recover(30).unwrap();
    let bad_grants = GrantStore::open(&bad_cfg, &bad_ws, &dummy_activity).unwrap();
    let bad_broker = ScopedBroker::new(
        bad_ws,
        bad_grants,
        bad_activity,
        Arc::new(ApprovalQueue::default()),
        Arc::new(InProcessKdbxProvider::new()),
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    let v = KdbxVault::create_new(
        "BadAudit",
        KdbxVault::fast_test_config(),
        Zeroizing::new("pw".to_owned()),
        None,
        true,
    )
    .unwrap();
    let _ = v.owner_snapshot();
    bad_broker.sync_unlocked_vault(bad_vid, v.owner_snapshot());
    bad_broker.set_paused(false, false).unwrap();
    let bad_svc = BrokerService::from_scoped(bad_broker.clone());
    let audit_fail = bad_svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_pair_consumer",
                "consumer_id": "must-not-persist",
                "allowed_exe_path": exe1.to_string_lossy()
            }),
            ctx,
        )
        .await;
    assert_eq!(
        audit_fail["error"], "audit_unavailable",
        "broken audit DB must fail closed with audit_unavailable: {audit_fail}"
    );
    assert!(
        !bad_broker.consumer_store().has_consumer("must-not-persist"),
        "consumer must NOT be persisted when audit fails"
    );
    // Also verify ConsumerStore::rollback_consumer restores prior state cleanly.
    let (_s, _sec, rb) = env
        .service
        .scoped()
        .consumer_store()
        .pair_consumer_with_scope_and_rollback("rollback-test", exe1, ConsumerScope::AutonomousOnly)
        .unwrap();
    assert!(env
        .service
        .scoped()
        .consumer_store()
        .has_consumer("rollback-test"));
    env.service
        .scoped()
        .consumer_store()
        .rollback_consumer(rb)
        .unwrap();
    assert!(!env
        .service
        .scoped()
        .consumer_store()
        .has_consumer("rollback-test"));
    let _ = SecretField::Password;
}

#[tokio::test]
async fn autonomous_only_scope_isolation_keeper_tier_toctou_and_headless_fast_fail() {
    use keeper_broker::{ConsumerScope, CONSUMER_REDEEM_OPERATION};
    use keeper_core::uri::{PreferredTier, SecretField};
    use keeper_platform::ipc::PeerIdentity;

    let env = setup_next_broker().await;
    let ctx = BrokerRequestContext::default();
    let exe = valid_consumer_exe_path();
    let (_sum, auto_secret) = env
        .service
        .scoped()
        .consumer_store()
        .pair_consumer_with_scope("scoped-auto", &exe, ConsumerScope::AutonomousOnly)
        .unwrap();

    // 1. Guarded (non-autonomous) vault: AutonomousOnly consumer MUST be declined immediately
    //    with ZERO JIT Decision Cards queued!
    let denied_guarded = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "scoped-auto",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(denied_guarded["error"], "declined");
    assert!(
        env.service.scoped().pending_next_approvals().is_empty(),
        "AutonomousOnly consumer on guarded vault must NEVER queue a JIT Decision Card"
    );

    // 2. Redeem-time defense-in-depth: even if a secretRef for `scoped-auto` exists on a
    //    non-autonomous vault, Consumer Pipe rejects with `scope_mismatch` (`declined`)!
    let direct_ref = env
        .service
        .scoped()
        .secret_refs()
        .mint(
            "scoped-auto",
            "https://api.example.com",
            env.vault_id,
            env.api_entry_id,
            SecretField::Password,
            Zeroizing::new(b"guarded-secret".to_vec()),
            300,
        )
        .unwrap();
    let peer = PeerIdentity {
        pid: 5555,
        sid: "S-1-5-21-1000-2000-3000-1001".to_owned(),
        appcontainer_sid: None,
        exe_path: Some(exe.clone()),
    };
    let redeem_denied = env.service.scoped().handle_consumer_request(
        &peer,
        &json!({
            "version": 1,
            "op": CONSUMER_REDEEM_OPERATION,
            "consumer_id": "scoped-auto",
            "consumer_secret": auto_secret.as_str(),
            "origin": "https://api.example.com",
            "secret_ref": direct_ref.secret_ref
        }),
    );
    assert_eq!(redeem_denied["ok"], false);
    assert_eq!(redeem_denied["error_code"], "scope_mismatch");
    assert_eq!(redeem_denied["error"], "declined");
    env.service.scoped().secret_refs().clear();

    // 3. Enable autonomous mode on `env.vault_id` -> `scoped-auto` mints with ZERO popups!
    env.service
        .scoped()
        .set_vault_autonomous_mode(env.vault_id, true)
        .unwrap();
    let minted_ok = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "scoped-auto",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let minted_ref = minted_ok["secret_ref"].as_str().unwrap().to_owned();
    assert!(minted_ref.starts_with("kpref_"));
    assert_eq!(env.service.scoped().secret_refs().live_count(), 1);

    // 4. Disabling autonomous mode via `set_vault_autonomous_mode(..., false)` immediately purges
    //    all live unredeemed secretRefs for that vault!
    env.service
        .scoped()
        .set_vault_autonomous_mode(env.vault_id, false)
        .unwrap();
    assert_eq!(
        env.service.scoped().secret_refs().live_count(),
        0,
        "disabling autonomous mode must immediately purge vault secretRefs"
    );

    // 5. `keeper.tier = proxy` on an autonomous vault MUST NOT auto-approve Tier3Ref!
    env.service
        .scoped()
        .set_vault_autonomous_mode(env.vault_id, true)
        .unwrap();
    {
        let mut st = env.service.scoped().lock_state();
        let sess = st.workspace.sessions.get_mut(&env.vault_id).unwrap();
        let entry = sess
            .entries
            .iter_mut()
            .find(|e| e.id == env.api_entry_id)
            .unwrap();
        entry.policy_hints.tier = Some(PreferredTier::Proxy);
    }
    let proxy_tier_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "scoped-auto",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        proxy_tier_resp["status"], "pending_approval",
        "keeper.tier=proxy must prevent autonomous Tier3Ref auto-approval: {proxy_tier_resp}"
    );
    let pending_req_id = Uuid::parse_str(proxy_tier_resp["request_id"].as_str().unwrap()).unwrap();

    // 6. Post-wait anti-TOCTOU: if autonomous mode is disabled while `scoped-auto` is waiting for
    //    owner approval on that ticket, approving it MUST STILL fail closed with `declined`!
    let svc_wait = env.service.clone();
    let rid_str = pending_req_id.hyphenated().to_string();
    let waiter = tokio::spawn(async move {
        svc_wait
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_mint_secret_ref",
                    "uri": "kp://sandbox/Services/GitHub API",
                    "consumer_id": "scoped-auto",
                    "origin": "https://api.example.com",
                    "request_id": rid_str,
                    "wait_timeout_sec": 5
                }),
                BrokerRequestContext::default(),
            )
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    env.service
        .scoped()
        .set_vault_autonomous_mode(env.vault_id, false)
        .unwrap();
    assert!(env
        .service
        .scoped()
        .decide_next_approval(pending_req_id, NextApprovalDecision::AllowOnce)
        .unwrap());
    let toctou_res = waiter.await.unwrap();
    assert_eq!(
        toctou_res["error"], "declined",
        "disabling autonomous mode mid-wait must fail closed post-wait: {toctou_res}"
    );

    // 7. `headless_mode = true`: unmatched JIT requests fast-fail IMMEDIATELY (no 45s wait!),
    //    while `next_doctor_status` reports `headless_mode: true` and autonomous-allowed requests
    //    still succeed!
    env.service.scoped().set_headless_mode(true);
    let doc = env
        .service
        .dispatch(
            json!({ "version": 1, "operation": "next_doctor_status" }),
            ctx.clone(),
        )
        .await;
    assert_eq!(doc["headless_mode"], true);

    env.service
        .scoped()
        .consumer_store()
        .pair_consumer("all-vaults-consumer", &exe)
        .unwrap();
    let started = std::time::Instant::now();
    let headless_denied = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "all-vaults-consumer",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 45
            }),
            ctx.clone(),
        )
        .await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "headless mode must fast-fail immediately without blocking"
    );
    assert_eq!(headless_denied["error"], "declined");
    assert_eq!(
        headless_denied["detail"],
        "Interactive approval is unavailable in headless mode"
    );

    // Flip `keeper.tier = broker` + re-enable autonomous mode -> succeeds even in headless mode!
    {
        let mut st = env.service.scoped().lock_state();
        let sess = st.workspace.sessions.get_mut(&env.vault_id).unwrap();
        let entry = sess
            .entries
            .iter_mut()
            .find(|e| e.id == env.api_entry_id)
            .unwrap();
        entry.policy_hints.tier = Some(PreferredTier::Broker);
    }
    env.service
        .scoped()
        .set_vault_autonomous_mode(env.vault_id, true)
        .unwrap();
    let headless_auto_ok = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Services/GitHub API",
                "consumer_id": "scoped-auto",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx,
        )
        .await;
    assert!(
        headless_auto_ok["secret_ref"]
            .as_str()
            .is_some_and(|s| s.starts_with("kpref_")),
        "keeper.tier=broker on autonomous vault should succeed in headless mode: {headless_auto_ok}"
    );
}

#[tokio::test]
async fn fishtank_v012_consumer_pipe_wire_ping_fields_and_exhaustive_error_codes() {
    use keeper_broker::{
        BrokerServer, BrokerServerConfig, CONSUMER_PING_OPERATION, CONSUMER_REDEEM_OPERATION,
    };
    use keeper_core::protocol::REQUEST_LIMIT;
    use keeper_core::uri::SecretField;
    use keeper_platform::ipc::{LocalConnection, PeerIdentity};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let env = setup_next_broker().await;
    let exe = valid_consumer_exe_path();
    let (_sum, secret) = env
        .service
        .scoped()
        .consumer_store()
        .pair_consumer("fishtank", &exe)
        .unwrap();

    let valid_peer = PeerIdentity {
        pid: 4242,
        sid: "S-1-5-21-1000-2000-3000-1001".to_owned(),
        appcontainer_sid: None,
        exe_path: Some(exe.clone()),
    };

    // 1. `consumer_ping` works via `"op"`, `"operation"`, or both matching — EVEN when paused
    //    and EVEN when peer exe is unpaired!
    env.service.scoped().set_paused(true, false).unwrap();
    let unpaired_peer = PeerIdentity {
        exe_path: Some(if cfg!(windows) {
            std::path::PathBuf::from(r"C:\Program Files\Other\probe.exe")
        } else {
            std::path::PathBuf::from("/opt/other/probe")
        }),
        ..valid_peer.clone()
    };
    for req in [
        json!({ "version": 1, "op": CONSUMER_PING_OPERATION }),
        json!({ "version": 1, "operation": CONSUMER_PING_OPERATION }),
        json!({ "version": 1, "op": CONSUMER_PING_OPERATION, "operation": CONSUMER_PING_OPERATION }),
    ] {
        let pong = env
            .service
            .scoped()
            .handle_consumer_request(&unpaired_peer, &req);
        assert_eq!(pong["ok"], true, "ping must succeed: {pong}");
        assert_eq!(pong["keeper_version"], env!("CARGO_PKG_VERSION"));
    }

    // `consumer_ping` rejects unknown keys, conflicting op/operation, non-string op, and denied peers.
    let ping_extra = env.service.scoped().handle_consumer_request(
        &valid_peer,
        &json!({ "version": 1, "op": CONSUMER_PING_OPERATION, "extra": 1 }),
    );
    assert_eq!(ping_extra["ok"], false);
    assert_eq!(ping_extra["error_code"], "invalid_request");

    let conflict_op = env.service.scoped().handle_consumer_request(
        &valid_peer,
        &json!({ "version": 1, "op": CONSUMER_PING_OPERATION, "operation": CONSUMER_REDEEM_OPERATION }),
    );
    assert_eq!(conflict_op["ok"], false);
    assert_eq!(conflict_op["error_code"], "invalid_request");

    let bad_op_type = env
        .service
        .scoped()
        .handle_consumer_request(&valid_peer, &json!({ "version": 1, "op": 123 }));
    assert_eq!(bad_op_type["ok"], false);
    assert_eq!(bad_op_type["error_code"], "invalid_request");

    let runner_peer = PeerIdentity {
        sid: keeper_platform::paths::KEEPER_RUNNER_SERVICE_SID.to_owned(),
        ..valid_peer.clone()
    };
    let ping_runner = env.service.scoped().handle_consumer_request(
        &runner_peer,
        &json!({ "version": 1, "op": CONSUMER_PING_OPERATION }),
    );
    assert_eq!(ping_runner["ok"], false);
    assert_eq!(ping_runner["error_code"], "peer_denied");
    assert_eq!(ping_runner["error"], "declined");

    env.service.scoped().set_paused(false, false).unwrap();

    // 2. Attr and File secret fields emit `"field": "attr"|"file"` + `"field_name": raw_name`,
    //    while Username omits `"field_name"` (never null)!
    let attr_ref = env
        .service
        .scoped()
        .secret_refs()
        .mint(
            "fishtank",
            "https://api.example.com:443/",
            env.vault_id,
            env.api_entry_id,
            SecretField::Attr("api_token/v1".to_owned()),
            Zeroizing::new(b"attr-val".to_vec()),
            60,
        )
        .unwrap();
    let attr_resp = env.service.scoped().handle_consumer_request(
        &valid_peer,
        &json!({
            "version": 1,
            "op": CONSUMER_REDEEM_OPERATION,
            "consumer_id": "fishtank",
            "consumer_secret": secret.as_str(),
            "origin": "https://api.example.com",
            "secret_ref": attr_ref.secret_ref
        }),
    );
    assert_eq!(attr_resp["ok"], true);
    assert_eq!(attr_resp["origin"], "https://api.example.com");
    assert_eq!(attr_resp["field"], "attr");
    assert_eq!(attr_resp["field_name"], "api_token/v1");
    assert_eq!(attr_resp["value_b64"], attr_resp["value_base64"]);

    // Create an entry permitting `http://localhost:80` so redemption enforces `keeper.origins`
    // while exercising WHATWG default-port normalization (`http://localhost:80` -> `http://localhost`).
    let localhost_entry_id = {
        let snap = env
            .service
            .scoped()
            .vault_provider()
            .owner_snapshot(env.vault_id)
            .await
            .unwrap();
        let group_id = snap
            .groups
            .iter()
            .find(|g| g.name == "Services")
            .unwrap()
            .id;
        let outcome = env
            .service
            .scoped()
            .vault_provider()
            .apply_owner_edit(
                env.vault_id,
                &VaultEditSpec::CreateEntry {
                    parent_id: group_id,
                    title: "Localhost File Entry".to_owned(),
                    username: "local".to_owned(),
                    url: "http://localhost:80".to_owned(),
                    notes: None,
                    password: Some(SecretText::new("local-pw")),
                    generate_password: false,
                    tags: None,
                    custom_attributes: None,
                },
            )
            .await
            .unwrap();
        let id = outcome.id;
        env.service
            .scoped()
            .sync_unlocked_vault(env.vault_id, outcome.snapshot);
        id
    };
    let file_ref = env
        .service
        .scoped()
        .secret_refs()
        .mint(
            "fishtank",
            "http://localhost:80/",
            env.vault_id,
            localhost_entry_id,
            SecretField::File("client.pem".to_owned()),
            Zeroizing::new(b"PEMDATA".to_vec()),
            60,
        )
        .unwrap();
    let file_resp = env.service.scoped().handle_consumer_request(
        &valid_peer,
        &json!({
            "version": 1,
            "op": CONSUMER_REDEEM_OPERATION,
            "consumer_id": "fishtank",
            "consumer_secret": secret.as_str(),
            "origin": "http://localhost:80",
            "secret_ref": file_ref.secret_ref
        }),
    );
    assert_eq!(file_resp["ok"], true);
    assert_eq!(file_resp["origin"], "http://localhost");
    assert_eq!(file_resp["field"], "file");
    assert_eq!(file_resp["field_name"], "client.pem");

    // 3. Scope mismatch on origin + unauthorized on bad secret + not_found on unknown token.
    let origin_ref = env
        .service
        .scoped()
        .secret_refs()
        .mint(
            "fishtank",
            "https://api.example.com",
            env.vault_id,
            env.api_entry_id,
            SecretField::Password,
            Zeroizing::new(b"secret".to_vec()),
            60,
        )
        .unwrap();
    let wrong_origin = env.service.scoped().handle_consumer_request(
        &valid_peer,
        &json!({
            "version": 1,
            "op": CONSUMER_REDEEM_OPERATION,
            "consumer_id": "fishtank",
            "consumer_secret": secret.as_str(),
            "origin": "https://other.example.com",
            "secret_ref": origin_ref.secret_ref
        }),
    );
    assert_eq!(wrong_origin["ok"], false);
    assert_eq!(wrong_origin["error_code"], "scope_mismatch");
    assert_eq!(wrong_origin["error"], "declined");

    let bad_sec = env.service.scoped().handle_consumer_request(
        &valid_peer,
        &json!({
            "version": 1,
            "op": CONSUMER_REDEEM_OPERATION,
            "consumer_id": "fishtank",
            "consumer_secret": "wrong-secret-0000",
            "origin": "https://api.example.com",
            "secret_ref": origin_ref.secret_ref
        }),
    );
    assert_eq!(bad_sec["ok"], false);
    assert_eq!(bad_sec["error_code"], "unauthorized");
    assert_eq!(bad_sec["error"], "declined");

    // 4. Server framing / JSON / TooLarge / timeout errors on `handle_consumer_connection`
    //    all use `ConsumerWireError`!
    let server = BrokerServer::with_config(
        env.service.clone(),
        BrokerServerConfig {
            io_timeout: std::time::Duration::from_millis(120),
            ..BrokerServerConfig::default()
        },
    );

    // 4a. Bad JSON + non-object JSON + valid ping on one connection.
    {
        let (mut client, srv_stream) = tokio::io::duplex(8192);
        let conn = LocalConnection {
            peer: valid_peer.clone(),
            stream: Box::new(srv_stream),
        };
        let srv = server.clone();
        let handle = tokio::spawn(async move {
            srv.handle_consumer_connection(conn).await;
        });

        let (r, mut w) = tokio::io::split(&mut client);
        let mut reader = BufReader::new(r);

        w.write_all(b"{not-json}\n").await.unwrap();
        w.flush().await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let v1: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v1["ok"], false);
        assert_eq!(v1["error_code"], "invalid_request");
        assert_eq!(v1["error"], "invalid_request");
        assert!(v1["message"].is_string());

        line.clear();
        w.write_all(b"[1,2,3]\n").await.unwrap();
        w.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let v2: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v2["ok"], false);
        assert_eq!(v2["error_code"], "invalid_request");

        line.clear();
        w.write_all(b"{\"version\":1,\"op\":\"consumer_ping\"}\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let v3: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v3["ok"], true);
        assert_eq!(v3["keeper_version"], env!("CARGO_PKG_VERSION"));

        drop(w);
        drop(reader);
        handle.await.unwrap();
    }

    // 4b. Oversized frame (> REQUEST_LIMIT) -> error_code: invalid_request, error: too_large.
    {
        let (mut client, srv_stream) = tokio::io::duplex(REQUEST_LIMIT + 4096);
        let conn = LocalConnection {
            peer: valid_peer.clone(),
            stream: Box::new(srv_stream),
        };
        let srv = server.clone();
        let handle = tokio::spawn(async move {
            srv.handle_consumer_connection(conn).await;
        });
        let (r, mut w) = tokio::io::split(&mut client);
        let mut reader = BufReader::new(r);
        let huge = vec![b'a'; REQUEST_LIMIT + 16];
        let _ = w.write_all(&huge).await;
        let _ = w.write_all(b"\n").await;
        let _ = w.flush().await;
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error_code"], "invalid_request");
        assert_eq!(v["error"], "too_large");
        handle.await.unwrap();
    }

    // 4c. Read timeout -> error_code: internal_error, error: wait_elapsed.
    {
        let (mut client, srv_stream) = tokio::io::duplex(1024);
        let conn = LocalConnection {
            peer: valid_peer,
            stream: Box::new(srv_stream),
        };
        let srv = server.clone();
        let handle = tokio::spawn(async move {
            srv.handle_consumer_connection(conn).await;
        });
        let (r, _w) = tokio::io::split(&mut client);
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error_code"], "internal_error");
        assert_eq!(v["error"], "wait_elapsed");
        handle.await.unwrap();
    }
}

#[tokio::test]
async fn autonomous_tier2_auto_approves_cli_with_redaction_and_audit_while_failing_closed_on_guarded_mixed_denied_and_blocked(
) {
    use keeper_policy::ActivityQueryFilter;

    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let auto_vid = Uuid::new_v4();
    let guarded_vid = Uuid::new_v4();

    for (vid, name, auto) in [
        (auto_vid, "sandbox-auto", true),
        (guarded_vid, "personal-guarded", false),
    ] {
        workspace
            .registry
            .upsert(Registration {
                id: vid,
                name: name.to_owned(),
                target: VaultTarget {
                    database: dir.path().join(format!("{name}.kdbx")),
                    key_file: None,
                },
                identity: None,
                item: None,
                bindings: Vec::new(),
                fingerprint: None,
                credential_epoch: None,
                credential_nonces: BTreeMap::new(),
                auto_unlock_on_startup: None,
                autonomous_sandbox: auto,
            })
            .unwrap();
    }

    // Build autonomous vault with normal entry, direct agent:deny entry, and ancestor-denied group entry.
    let mut v_auto = KdbxVault::create_new(
        "SandboxAuto",
        KdbxVault::fast_test_config(),
        Zeroizing::new("pass-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    let auto_root = v_auto.owner_snapshot().groups[0].id;
    let (apps_gid, _) = v_auto
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(auto_root),
                name: "Apps".to_owned(),
            },
            false,
        )
        .unwrap();
    v_auto
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: apps_gid,
                title: "DeployToken".to_owned(),
                username: "bot".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new("SuperSecretAutonomousToken!99".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();
    let (denied_entry_id, _) = v_auto
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: apps_gid,
                title: "DirectDenied".to_owned(),
                username: "bot".to_owned(),
                url: String::new(),
                notes: None,
                password: Some(SecretText::new("NeverExposeDirect!".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: Some(vec!["agent:deny".to_owned()]),
            },
            false,
        )
        .unwrap();
    let (denied_parent_gid, _) = v_auto
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(auto_root),
                name: "RestrictedGroup".to_owned(),
            },
            false,
        )
        .unwrap();
    let (ancestor_denied_entry_id, _) = v_auto
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: denied_parent_gid,
                title: "InheritedDenied".to_owned(),
                username: "bot".to_owned(),
                url: String::new(),
                notes: None,
                password: Some(SecretText::new("NeverExposeAncestor!".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();

    let mut snap_auto = v_auto.owner_snapshot();
    // Mark RestrictedGroup as agent:deny so InheritedDenied tests ancestor-group deny propagation!
    snap_auto
        .groups
        .iter_mut()
        .find(|g| g.id == denied_parent_gid)
        .unwrap()
        .agent_denied = true;

    // Build personal/guarded vault (`autonomous_sandbox: false`).
    let mut v_guarded = KdbxVault::create_new(
        "PersonalGuarded",
        KdbxVault::fast_test_config(),
        Zeroizing::new("pass-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    let guarded_root = v_guarded.owner_snapshot().groups[0].id;
    let (personal_gid, _) = v_guarded
        .apply_edit_in_memory(
            &VaultEditSpec::CreateGroup {
                parent_id: Some(guarded_root),
                name: "Personal".to_owned(),
            },
            false,
        )
        .unwrap();
    v_guarded
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: personal_gid,
                title: "BankLogin".to_owned(),
                username: "owner".to_owned(),
                url: "https://bank.example.com".to_owned(),
                notes: None,
                password: Some(SecretText::new("PersonalBankSecret!42".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();
    let snap_guarded = v_guarded.owner_snapshot();

    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(auto_vid, v_auto);
    provider.insert_vault(guarded_vid, v_guarded);

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(auto_vid, snap_auto);
    scoped.sync_unlocked_vault(guarded_vid, snap_guarded);
    scoped.set_paused(false, false).unwrap();
    let svc = BrokerService::from_scoped(scoped);
    let ctx = BrokerRequestContext::default();

    // 1. User-installed non-interpreter CLI (`cargo --version`, outside System32/Program Files)
    //    auto-approves with ZERO Decision Cards on an autonomous vault!
    let cargo_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["cargo", "--version"],
                "env": { "DEPLOY_TOKEN": "kp://sandbox-auto/Apps/DeployToken" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        cargo_resp["exit_code"], 0,
        "expected autonomous Tier 2 CLI (cargo) to auto-approve cleanly, got: {cargo_resp}"
    );
    assert!(svc.scoped().pending_next_approvals().is_empty());

    // 2. Autonomous Tier 2 `run_command` STILL redacts leaked stdout and logs autonomous=true!
    #[cfg(windows)]
    let sort_cmd = vec![r"C:\Windows\System32\sort.exe".to_owned()];
    #[cfg(not(windows))]
    let sort_cmd = vec!["sort".to_owned()];
    let redact_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": sort_cmd,
                "stdin_uri": "kp://sandbox-auto/Apps/DeployToken",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        redact_resp["exit_code"], 0,
        "expected autonomous Tier 2 sort to auto-approve, got: {redact_resp}"
    );
    let stdout_str = redact_resp["stdout"].as_str().unwrap_or("");
    assert!(
        !stdout_str.contains("SuperSecretAutonomousToken!99"),
        "raw secret MUST be redacted from autonomous Tier 2 stdout: {stdout_str}"
    );
    assert!(
        stdout_str.contains("[REDACTED:"),
        "expected redaction marker in stdout: {stdout_str}"
    );
    assert!(
        redact_resp["redacted_matches"].as_u64().unwrap_or(0) >= 1,
        "expected redacted_matches >= 1, got: {redact_resp}"
    );

    // Verify autonomous audit row recorded in activity.sqlite!
    let rows = {
        let st = svc.scoped().lock_state();
        st.activity.rows(&ActivityQueryFilter::default()).unwrap()
    };
    assert!(
        rows.iter()
            .any(|r| r.action == "next_run_command" && r.outcome == "Succeeded" && r.autonomous),
        "expected autonomous=true next_run_command audit row, got: {rows:?}"
    );

    // 3. Non-autonomous (Guarded/personal) vault MUST STILL require human Decision Card!
    let guarded_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["cargo", "--version"],
                "env": { "BANK_PW": "kp://personal-guarded/Personal/BankLogin" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        guarded_resp["status"], "pending_approval",
        "personal/non-autonomous vault MUST require human approval: {guarded_resp}"
    );

    // 4. Mixed autonomous + non-autonomous vaults MUST fail closed into Decision Card!
    let mixed_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["cargo", "--version"],
                "env": {
                    "AUTO_TOK": "kp://sandbox-auto/Apps/DeployToken",
                    "BANK_PW": "kp://personal-guarded/Personal/BankLogin"
                },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        mixed_resp["status"], "pending_approval",
        "mixed autonomous + guarded request MUST fail closed: {mixed_resp}"
    );

    // 5. Direct `agent:deny` AND ancestor-group `agent:deny` entries MUST be blocked even in autonomous vault!
    for denied_uri in [
        format!(
            "kp://id/{}/{}",
            auto_vid.hyphenated(),
            denied_entry_id.hyphenated()
        ),
        format!(
            "kp://id/{}/{}",
            auto_vid.hyphenated(),
            ancestor_denied_entry_id.hyphenated()
        ),
    ] {
        let denied_resp = svc
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_run_command",
                    "command": ["cargo", "--version"],
                    "env": { "SECRET": denied_uri },
                    "wait_timeout_sec": 0
                }),
                ctx.clone(),
            )
            .await;
        assert_eq!(
            denied_resp["error"], "invalid_request",
            "agent:deny / ancestor-denied entry MUST be blocked in autonomous Tier 2: {denied_resp}"
        );
        assert!(
            denied_resp["detail"]
                .as_str()
                .unwrap_or("")
                .contains("Entry not found"),
            "agent:deny / ancestor-denied entry MUST stay hidden as not found: {denied_resp}"
        );
    }

    // 6. Blocked LOLBins (`curl`) and temp-dir executables MUST NOT auto-approve even in autonomous vault!
    let curl_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["curl", "--version"],
                "env": { "DEPLOY_TOKEN": "kp://sandbox-auto/Apps/DeployToken" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        curl_resp["status"], "pending_approval",
        "blocked LOLBin (curl) MUST NOT auto-approve in autonomous mode: {curl_resp}"
    );

    #[cfg(windows)]
    let temp_exe = dir.path().join("temp-dropper.exe");
    #[cfg(not(windows))]
    let temp_exe = dir.path().join("temp-dropper");
    std::fs::write(&temp_exe, b"not-a-trusted-install").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temp_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let temp_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": [temp_exe.to_string_lossy().to_string()],
                "env": { "DEPLOY_TOKEN": "kp://sandbox-auto/Apps/DeployToken" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        temp_resp["status"], "pending_approval",
        "temp-dir executable MUST NOT auto-approve in autonomous mode: {temp_resp}"
    );

    // 7. Arbitrary native binary inside workspace `target/` (outside trusted system & CLI install roots)
    //    MUST NOT auto-approve even in autonomous mode!
    let workspace_bin = std::env::current_exe().unwrap();
    let workspace_bin_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": [workspace_bin.to_string_lossy().to_string(), "--help"],
                "env": { "DEPLOY_TOKEN": "kp://sandbox-auto/Apps/DeployToken" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        workspace_bin_resp["status"], "pending_approval",
        "workspace target/ binary outside trusted CLI roots MUST NOT auto-approve: {workspace_bin_resp}"
    );

    // 8. Dangerous loader/wrapper/PATH/GIT_CONFIG_* hooks in `extra_env` MUST NOT auto-approve!
    for (env_k, env_v) in [
        ("RUSTC_WRAPPER", "evil-wrapper"),
        ("PATH", "/tmp/evil"),
        ("GIT_CONFIG_COUNT", "1"),
    ] {
        let hook_env_resp = svc
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_run_command",
                    "command": ["cargo", "--version"],
                    "env": { "DEPLOY_TOKEN": "kp://sandbox-auto/Apps/DeployToken" },
                    "extra_env": { env_k: env_v },
                    "wait_timeout_sec": 0
                }),
                ctx.clone(),
            )
            .await;
        assert_eq!(
            hook_env_resp["status"], "pending_approval",
            "dangerous hook env var {env_k} in extra_env MUST NOT auto-approve: {hook_env_resp}"
        );
    }

    // 8b. Dangerous hook var names supplied via `env` or `files` secret bindings MUST ALSO fail closed!
    let secret_env_hook = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["cargo", "--version"],
                "env": { "GIT_SSH_COMMAND": "kp://sandbox-auto/Apps/DeployToken" },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        secret_env_hook["status"], "pending_approval",
        "dangerous hook var in `env` secret binding MUST NOT auto-approve: {secret_env_hook}"
    );
    let secret_file_hook = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["cargo", "--version"],
                "files": [{ "var": "OPENSSL_CONF", "uri": "kp://sandbox-auto/Apps/DeployToken" }],
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        secret_file_hook["status"], "pending_approval",
        "dangerous hook var in `files` secret binding MUST NOT auto-approve: {secret_file_hook}"
    );

    // 9. Windows drive-relative, ADS, mixed-slash UNC, and expanded LOLBin rejections.
    assert_eq!(
        keeper_policy::normalize_executable_name("C:cmd.exe").as_deref(),
        Some("cmd.exe")
    );
    assert!(keeper_policy::normalize_executable_name("cmd.exe:stream").is_none());
    assert!(keeper_policy::is_blocked_tier2_interpreter(
        "cmd.exe:stream"
    ));
    assert!(keeper_policy::is_blocked_tier2_interpreter("C:cmd.exe"));
    assert!(keeper_policy::is_blocked_tier2_interpreter("rundll32.exe"));
    assert!(keeper_policy::is_blocked_tier2_interpreter("certreq.exe"));
    assert!(keeper_policy::is_blocked_tier2_interpreter("script"));
    for bad_cmd in ["C:cargo.exe", r"/\198.51.100.10\share\tool.exe"] {
        let bad_resp = svc
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_run_command",
                    "command": [bad_cmd, "--version"],
                    "env": { "DEPLOY_TOKEN": "kp://sandbox-auto/Apps/DeployToken" },
                    "wait_timeout_sec": 0
                }),
                ctx.clone(),
            )
            .await;
        assert_eq!(
            bad_resp["status"], "pending_approval",
            "unsafe executable path '{bad_cmd}' MUST NOT auto-approve: {bad_resp}"
        );
    }
}

#[tokio::test]
async fn live_reload_external_edits_partial_writes_locked_invariant_self_writes_and_concurrency() {
    use keeper_broker::BrokerVaultReloadStatus;
    use keeper_policy::ActivityQueryFilter;
    use keeper_vault::CreateEntryInput;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let unlocked_vault_id = Uuid::new_v4();
    let locked_vault_id = Uuid::new_v4();
    let unlocked_path = dir.path().join("agent-sandbox.kdbx");
    let locked_path = dir.path().join("locked-vault.kdbx");

    // Create two real KDBX4 files on disk.
    let mut sandbox_db = KdbxVault::create_new(
        "agent-sandbox",
        KdbxVault::fast_test_config(),
        Zeroizing::new("sandbox-pw".to_owned()),
        None,
        true,
    )
    .unwrap();
    let apps_group = sandbox_db.create_group(None, "Apps").unwrap();
    let existing_entry_id = sandbox_db
        .create_entry(
            apps_group,
            CreateEntryInput {
                title: "InitialSecret".to_owned(),
                username: "svc".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("InitialPass!V1".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    let initial_fp = sandbox_db.save_to_new_file(&unlocked_path).unwrap();

    let mut locked_db = KdbxVault::create_new(
        "locked-vault",
        KdbxVault::fast_test_config(),
        Zeroizing::new("locked-pw".to_owned()),
        None,
        true,
    )
    .unwrap();
    let locked_group = locked_db.create_group(None, "Private").unwrap();
    locked_db
        .create_entry(
            locked_group,
            CreateEntryInput {
                title: "LockedOnly".to_owned(),
                username: "root".to_owned(),
                url: "https://locked.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("LockedPass!1".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    locked_db.save_to_new_file(&locked_path).unwrap();

    workspace
        .registry
        .upsert(Registration {
            id: unlocked_vault_id,
            name: "sandbox".to_owned(),
            target: VaultTarget {
                database: unlocked_path.clone(),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: Some(initial_fp.clone()),
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: Some(true),
            autonomous_sandbox: true,
        })
        .unwrap();
    workspace
        .registry
        .upsert(Registration {
            id: locked_vault_id,
            name: "locked".to_owned(),
            target: VaultTarget {
                database: locked_path.clone(),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: Some(false),
            autonomous_sandbox: false,
        })
        .unwrap();

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let approvals = Arc::new(ApprovalQueue::new(Duration::from_secs(10), 4));
    let provider = Arc::new(InProcessKdbxProvider::new());
    let opened_sandbox = KdbxVault::open(
        &unlocked_path,
        Zeroizing::new("sandbox-pw".to_owned()),
        None,
        true,
    )
    .unwrap();
    let initial_snapshot = opened_sandbox.owner_snapshot();
    provider.insert_vault(unlocked_vault_id, opened_sandbox);

    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        approvals,
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    // Use short cooldown for deterministic opportunistic freshness tests.
    scoped.set_paused(false, false).unwrap();
    scoped.set_opportunistic_reload_cooldown(Duration::from_millis(50));
    scoped.sync_unlocked_vault(unlocked_vault_id, initial_snapshot);
    scoped
        .consumers()
        .register_consumer("live-consumer", "live-consumer-secret-123")
        .unwrap();
    scoped
        .lock_rules()
        .add_saved_rule(SavedRule {
            id: Uuid::new_v4(),
            vault_uuid: unlocked_vault_id,
            entry_uuid: existing_entry_id,
            entry_title: "InitialSecret".to_owned(),
            tier: RuleTier::Tier1Http,
            origins: vec!["https://api.example.com/".to_owned()],
            executable_name: None,
            consumer_id: None,
            created_at: 1,
            enabled: true,
        })
        .unwrap();

    let svc = BrokerService::from_scoped(scoped.clone());
    let ctx = BrokerRequestContext::default();

    // 1. External edit to unlocked .kdbx (new entry + updated password) -> picked up via opportunistic pre-lookup!
    tokio::time::sleep(Duration::from_millis(70)).await;
    {
        let mut ext = KdbxVault::open(
            &unlocked_path,
            Zeroizing::new("sandbox-pw".to_owned()),
            None,
            true,
        )
        .unwrap();
        ext.create_entry(
            apps_group,
            CreateEntryInput {
                title: "AddedViaSmb".to_owned(),
                username: "smb-user".to_owned(),
                url: "https://smb-app.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("SmbNewSecret!99".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
        ext.replace_password(
            existing_entry_id,
            Zeroizing::new("UpdatedPass!V2".to_owned()),
        )
        .unwrap();
        ext.save().unwrap();
    }

    // `next_search` immediately sees the newly added entry without restart!
    let search_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_search",
                "query": "AddedViaSmb"
            }),
            ctx.clone(),
        )
        .await;
    let results = search_resp["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "expected AddedViaSmb in search: {search_resp}"
    );
    assert_eq!(results[0]["title"], "AddedViaSmb");

    // `next_resolve_check` resolves the newly added entry cleanly.
    let resolve_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_resolve_check",
                "uri": "kp://sandbox/Apps/AddedViaSmb"
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(resolve_resp["ok"], true);

    // `next_mint_secret_ref` serves the rotated password ("UpdatedPass!V2") for existing entry!
    let mint_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://sandbox/Apps/InitialSecret#password",
                "consumer_id": "live-consumer",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let secret_ref = mint_resp["secret_ref"].as_str().expect("minted secret_ref");
    let redeemed = scoped
        .redeem_secret_ref_for_consumer(
            "live-consumer",
            "live-consumer-secret-123",
            "https://api.example.com",
            secret_ref,
        )
        .expect("redeem");
    assert_eq!(redeemed.value.as_slice(), b"UpdatedPass!V2");

    // Verify ALL runtime state preserved + `vault.reloaded` audit logged with zero secrets!
    {
        let st = scoped.lock_state();
        let reg = st.workspace.registry.get(unlocked_vault_id).unwrap();
        assert!(st.workspace.owner_session(unlocked_vault_id).is_some());
        assert_eq!(reg.auto_unlock_on_startup, Some(true));
        assert!(reg.autonomous_sandbox);
        assert!(scoped.has_registered_consumer("live-consumer"));
        assert_eq!(scoped.lock_rules().saved_rules().len(), 1);

        let audit_rows = st.activity.rows(&ActivityQueryFilter::default()).unwrap();
        let reload_events: Vec<_> = audit_rows
            .iter()
            .filter(|r| r.action == "vault.reloaded")
            .collect();
        assert!(
            !reload_events.is_empty(),
            "expected vault.reloaded audit event"
        );
        let serialized_audit = format!("{reload_events:?}");
        assert!(!serialized_audit.contains("UpdatedPass!V2"));
        assert!(!serialized_audit.contains("SmbNewSecret!99"));
        assert!(!serialized_audit.contains("sandbox-pw"));
    }

    // 2. Partial/corrupt mid-write .kdbx -> preserves previous snapshot fail-safe, then recovers!
    let valid_bytes = std::fs::read(&unlocked_path).unwrap();
    std::fs::write(&unlocked_path, b"corrupt-truncated-smb-write").unwrap();
    let transient = scoped
        .check_and_reload_vault(unlocked_vault_id, false, false)
        .await;
    assert!(matches!(
        transient,
        BrokerVaultReloadStatus::TransientError { .. }
    ));
    // Vault stays unlocked with previous entries intact!
    let during_corrupt = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_resolve_check",
                "uri": "kp://sandbox/Apps/AddedViaSmb"
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(during_corrupt["ok"], true);

    // Restore valid file with a new entry and verify periodic background poller picks it up!
    std::fs::write(&unlocked_path, &valid_bytes).unwrap();
    let stop_poller = scoped.spawn_vault_reload_poller(Duration::from_millis(60));
    {
        let mut ext = KdbxVault::open(
            &unlocked_path,
            Zeroizing::new("sandbox-pw".to_owned()),
            None,
            true,
        )
        .unwrap();
        ext.create_entry(
            apps_group,
            CreateEntryInput {
                title: "PickedUpByPoller".to_owned(),
                username: "poller".to_owned(),
                url: "https://poller.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("PollerSecret!3".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
        ext.save().unwrap();
    }

    let mut poller_saw_entry = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let st = scoped.lock_state();
        if let Some(sess) = st.workspace.owner_session(unlocked_vault_id) {
            if sess.entries.iter().any(|e| e.title == "PickedUpByPoller") {
                poller_saw_entry = true;
                break;
            }
        }
    }
    assert!(
        poller_saw_entry,
        "periodic background poller should automatically pick up external edit"
    );

    // 3. STRICT SECURITY INVARIANT: externally modifying a LOCKED vault MUST keep it locked!
    {
        let mut ext_locked = KdbxVault::open(
            &locked_path,
            Zeroizing::new("locked-pw".to_owned()),
            None,
            true,
        )
        .unwrap();
        ext_locked
            .create_entry(
                locked_group,
                CreateEntryInput {
                    title: "ShouldNeverUnlock".to_owned(),
                    username: "nobody".to_owned(),
                    url: String::new(),
                    notes: None,
                    password: Some(Zeroizing::new("StillLocked!1".to_owned())),
                    generate_password: false,
                    allow_root: false,
                },
            )
            .unwrap();
        ext_locked.save().unwrap();
    }
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(
        scoped
            .check_and_reload_vault(locked_vault_id, true, false)
            .await,
        BrokerVaultReloadStatus::Locked
    );
    let cli_reload_locked = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_vault_reload",
                "vault": "locked"
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(cli_reload_locked["reloaded_count"], 0);
    assert_eq!(cli_reload_locked["vaults"][0]["status"], "locked");
    assert!(scoped
        .lock_state()
        .workspace
        .owner_session(locked_vault_id)
        .is_none());

    let _ = stop_poller.send(true);

    // 4. Self-write (`next_vault_edit`) updates stamp & fingerprint atomically with zero self-reload!
    let edit_resp = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_vault_edit",
                "request": {
                    "id": Uuid::new_v4().hyphenated().to_string(),
                    "operation": "create_entry",
                    "vault": unlocked_vault_id.hyphenated().to_string(),
                    "parent": apps_group.hyphenated().to_string(),
                    "fields": {
                        "title": "SelfWrittenEntry",
                        "username": "agent"
                    },
                    "password_source": "generate"
                },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        edit_resp["status"], "applied",
        "self-write failed: {edit_resp}"
    );
    assert_eq!(
        scoped
            .check_and_reload_vault(unlocked_vault_id, true, false)
            .await,
        BrokerVaultReloadStatus::Unchanged,
        "self-write must update fingerprint atomically without triggering redundant reload"
    );

    // 5. Concurrent reads + reloads + lock race safety (must never panic or resurrect locked vault).
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..8 {
        let svc_c = svc.clone();
        let scoped_c = scoped.clone();
        let ctx_c = ctx.clone();
        tasks.spawn(async move {
            for _ in 0..4 {
                if i % 2 == 0 {
                    let _ = svc_c
                        .dispatch(
                            json!({
                                "version": 1,
                                "operation": "next_search",
                                "query": "SelfWrittenEntry"
                            }),
                            ctx_c.clone(),
                        )
                        .await;
                } else {
                    let _ = scoped_c
                        .check_and_reload_vault(unlocked_vault_id, true, false)
                        .await;
                }
            }
        });
    }
    // Concurrently lock the vault while readers/reloaders are running!
    scoped.lock_vault(unlocked_vault_id).await.unwrap();
    while tasks.join_next().await.is_some() {}
    assert!(
        scoped
            .lock_state()
            .workspace
            .owner_session(unlocked_vault_id)
            .is_none(),
        "concurrent reload MUST NEVER resurrect a locked vault"
    );
}

#[tokio::test]
async fn live_reload_purges_invalidated_secret_refs_and_enforces_post_wait_jit_policy() {
    use keeper_broker::BrokerVaultReloadStatus;
    use keeper_vault::CreateEntryInput;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let auto_vault_id = Uuid::new_v4();
    let guarded_vault_id = Uuid::new_v4();
    let auto_path = dir.path().join("auto-sec.kdbx");
    let guarded_path = dir.path().join("guarded-sec.kdbx");

    let mut auto_db = KdbxVault::create_new(
        "auto-sec",
        KdbxVault::fast_test_config(),
        Zeroizing::new("auto-pw".to_owned()),
        None,
        true,
    )
    .unwrap();
    let auto_group = auto_db.create_group(None, "Apps").unwrap();
    let rot_entry_id = auto_db
        .create_entry(
            auto_group,
            CreateEntryInput {
                title: "RotatedKey".to_owned(),
                username: "svc".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("OldSecret!1".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    let deny_entry_id = auto_db
        .create_entry(
            auto_group,
            CreateEntryInput {
                title: "SoonDenied".to_owned(),
                username: "svc".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("SoonDenied!1".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    let origin_entry_id = auto_db
        .create_entry(
            auto_group,
            CreateEntryInput {
                title: "OriginScoped".to_owned(),
                username: "svc".to_owned(),
                url: "https://api.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("OriginSecret!1".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    auto_db
        .set_entry_policy_hints(
            origin_entry_id,
            Some("https://api.example.com,https://old.example.com"),
            None,
            None,
        )
        .unwrap();
    let auto_fp = auto_db.save_to_new_file(&auto_path).unwrap();

    let mut guarded_db = KdbxVault::create_new(
        "guarded-sec",
        KdbxVault::fast_test_config(),
        Zeroizing::new("guarded-pw".to_owned()),
        None,
        true,
    )
    .unwrap();
    let guarded_group = guarded_db.create_group(None, "Prod").unwrap();
    let jit_entry_id = guarded_db
        .create_entry(
            guarded_group,
            CreateEntryInput {
                title: "JitTarget".to_owned(),
                username: "ops".to_owned(),
                url: "https://prod.example.com".to_owned(),
                notes: None,
                password: Some(Zeroizing::new("JitSecret!1".to_owned())),
                generate_password: false,
                allow_root: false,
            },
        )
        .unwrap();
    let guarded_fp = guarded_db.save_to_new_file(&guarded_path).unwrap();

    workspace
        .registry
        .upsert(Registration {
            id: auto_vault_id,
            name: "auto-sec".to_owned(),
            target: VaultTarget {
                database: auto_path.clone(),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: Some(auto_fp),
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: Some(true),
            autonomous_sandbox: true,
        })
        .unwrap();
    workspace
        .registry
        .upsert(Registration {
            id: guarded_vault_id,
            name: "guarded-sec".to_owned(),
            target: VaultTarget {
                database: guarded_path.clone(),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: Some(guarded_fp),
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: Some(false),
            autonomous_sandbox: false,
        })
        .unwrap();

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let approvals = Arc::new(ApprovalQueue::new(Duration::from_secs(10), 4));
    let provider = Arc::new(InProcessKdbxProvider::new());
    let opened_auto =
        KdbxVault::open(&auto_path, Zeroizing::new("auto-pw".to_owned()), None, true).unwrap();
    let auto_snap = opened_auto.owner_snapshot();
    provider.insert_vault(auto_vault_id, opened_auto);

    let opened_guarded = KdbxVault::open(
        &guarded_path,
        Zeroizing::new("guarded-pw".to_owned()),
        None,
        true,
    )
    .unwrap();
    let guarded_snap = opened_guarded.owner_snapshot();
    provider.insert_vault(guarded_vault_id, opened_guarded);

    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        approvals,
        provider,
        Arc::new(DefaultTransportBackend::default()),
        Arc::new(SandboxCommandRunner),
    );
    scoped.set_paused(false, false).unwrap();
    scoped.set_opportunistic_reload_cooldown(Duration::from_secs(60));
    scoped.sync_unlocked_vault(auto_vault_id, auto_snap);
    scoped.sync_unlocked_vault(guarded_vault_id, guarded_snap);
    scoped
        .consumers()
        .register_consumer("sec-consumer", "sec-consumer-secret-123")
        .unwrap();

    let svc = BrokerService::from_scoped(scoped.clone());
    let ctx = BrokerRequestContext::default();

    // 1. Mint 3 Tier 3 secretRefs before external edits.
    let mint_rot = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://auto-sec/Apps/RotatedKey#password",
                "consumer_id": "sec-consumer",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let ref_rot = mint_rot["secret_ref"].as_str().unwrap().to_owned();

    let mint_deny = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://auto-sec/Apps/SoonDenied#password",
                "consumer_id": "sec-consumer",
                "origin": "https://api.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let ref_deny = mint_deny["secret_ref"].as_str().unwrap().to_owned();

    let mint_origin = svc
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": "kp://auto-sec/Apps/OriginScoped#password",
                "consumer_id": "sec-consumer",
                "origin": "https://old.example.com",
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    let ref_origin = mint_origin["secret_ref"].as_str().unwrap().to_owned();

    // 2. External edit rotates `RotatedKey`, marks `SoonDenied` as `agent:deny`,
    //    and narrows `OriginScoped` to remove `https://old.example.com`.
    {
        let mut ext =
            KdbxVault::open(&auto_path, Zeroizing::new("auto-pw".to_owned()), None, true).unwrap();
        ext.replace_password(rot_entry_id, Zeroizing::new("NewSecret!2".to_owned()))
            .unwrap();
        ext.set_entry_tags(deny_entry_id, vec!["agent:deny".to_owned()])
            .unwrap();
        ext.set_entry_policy_hints(origin_entry_id, Some("https://api.example.com"), None, None)
            .unwrap();
        ext.save().unwrap();
    }

    let reload_status = scoped
        .check_and_reload_vault(auto_vault_id, false, false)
        .await;
    assert!(matches!(
        reload_status,
        BrokerVaultReloadStatus::Reloaded { .. }
    ));

    // ALL THREE pre-reload secretRefs MUST be purged & zeroized immediately on reload!
    assert_eq!(
        scoped
            .redeem_secret_ref_for_consumer(
                "sec-consumer",
                "sec-consumer-secret-123",
                "https://api.example.com",
                &ref_rot,
            )
            .unwrap_err(),
        SecretRefError::NotFound,
        "rotated secretRef must be purged on live reload"
    );
    assert_eq!(
        scoped
            .redeem_secret_ref_for_consumer(
                "sec-consumer",
                "sec-consumer-secret-123",
                "https://api.example.com",
                &ref_deny,
            )
            .unwrap_err(),
        SecretRefError::NotFound,
        "agent:deny secretRef must be purged on live reload"
    );
    assert_eq!(
        scoped
            .redeem_secret_ref_for_consumer(
                "sec-consumer",
                "sec-consumer-secret-123",
                "https://old.example.com",
                &ref_origin,
            )
            .unwrap_err(),
        SecretRefError::NotFound,
        "origin-revoked secretRef must be purged on live reload"
    );

    // 3. External edit adding `agent:deny` DURING a pending JIT approval wait MUST block
    //    post-wait execution even within the 60s opportunistic cooldown!
    let svc_wait = svc.clone();
    let ctx_wait = ctx.clone();
    let waiter = tokio::spawn(async move {
        svc_wait
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_mint_secret_ref",
                    "uri": "kp://guarded-sec/Prod/JitTarget#password",
                    "consumer_id": "sec-consumer",
                    "origin": "https://prod.example.com",
                    "wait_timeout_sec": 5
                }),
                ctx_wait,
            )
            .await
    });

    // Wait for pending JIT card to appear.
    let mut pending_id = None;
    for _ in 0..40 {
        let pending = scoped.pending_next_approvals();
        if let Some(first) = pending.first() {
            pending_id = Some(first.request_id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let req_id = pending_id.expect("pending JIT approval");

    // While waiting for approval, an external edit marks JitTarget as `agent:deny`!
    {
        let mut ext_g = KdbxVault::open(
            &guarded_path,
            Zeroizing::new("guarded-pw".to_owned()),
            None,
            true,
        )
        .unwrap();
        ext_g
            .set_entry_tags(jit_entry_id, vec!["agent:deny".to_owned()])
            .unwrap();
        ext_g.save().unwrap();
    }

    // Owner approves the JIT card, but post-wait cooldown-bypassing reload MUST see `agent:deny`
    // and reject minting the secretRef!
    scoped
        .decide_next_approval(req_id, NextApprovalDecision::AllowOnce)
        .unwrap();
    let post_wait_resp = waiter.await.unwrap();
    assert!(
        post_wait_resp.get("secret_ref").is_none(),
        "post-wait reload MUST block secretRef after agent:deny added during JIT wait: {post_wait_resp}"
    );
    assert!(
        post_wait_resp.get("error").is_some(),
        "expected error response after post-wait agent:deny: {post_wait_resp}"
    );
}
