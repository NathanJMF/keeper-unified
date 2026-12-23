//! Tests for Keeper Next slim default 13-tool MCP surface vs `--legacy-tools` gating.

use std::sync::Arc;
use std::time::Duration;

use keeper_core::protocol::ProtocolError;
use keeper_mcp::broker::{BoxFuture, BrokerTransport};
use keeper_mcp::runner::{McpRunner, RunnerAttribution, RunnerMode};
use keeper_mcp::schemas::{ALL_TOOL_NAMES, NEXT_TOOL_NAMES};
use parking_lot::Mutex;
use serde_json::{json, Value};

#[derive(Default)]
struct RecordingBroker {
    requests: Mutex<Vec<Value>>,
}

impl BrokerTransport for RecordingBroker {
    fn call<'a>(
        &'a self,
        request: Value,
        _upload: Option<&'a [u8]>,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<Value, ProtocolError>> {
        Box::pin(async move {
            self.requests.lock().push(request.clone());
            let op = request
                .get("operation")
                .and_then(Value::as_str)
                .unwrap_or("");
            match op {
                "next_search" => Ok(json!({
                    "vaults": [{"id": "11111111-1111-4111-8111-111111111111", "name": "sandbox", "unlocked": true}],
                    "results": [{"uri": "kp://sandbox/GitHub", "id_uri": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222"}]
                })),
                "next_resolve_check" => Ok(json!({
                    "ok": true,
                    "uri": "kp://sandbox/GitHub"
                })),
                "next_approval_status" => Ok(json!({
                    "request_id": request["request_id"],
                    "status": "pending",
                    "expires_in_secs": 280
                })),
                "next_pair_consumer" => Ok(json!({
                    "consumer_id": request["consumer_id"],
                    "consumer_secret": "kpc_test_secret_value_1234567890",
                    "consumer_pipe": r"\\.\pipe\keeper-consumer-S-1-5-21-test",
                    "allowed_exe_path": request["allowed_exe_path"],
                    "scope": "autonomous_only"
                })),
                _ => Ok(json!({"ok": true})),
            }
        })
    }
}

#[tokio::test]
async fn default_mcp_exposes_exact_13_next_tools_and_blocks_legacy_v1_tools() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let broker = Arc::new(RecordingBroker::default());
    let mut runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // 1. Initialize includes the 4-line tool selection guide!
    let init = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"}
        }))
        .await
        .unwrap();
    let instructions = init["result"]["instructions"].as_str().unwrap();
    assert!(instructions.contains("http_request"));
    assert!(instructions.contains("proxy_run"));
    assert!(instructions.contains("ssh_exec"));
    assert!(instructions.contains("run_command"));

    // 2. Default tools/list exposes EXACTLY the 13 crisp Keeper Next tools!
    let list = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }))
        .await
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 13);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, NEXT_TOOL_NAMES);

    // 2b. Verify strict JSON schema for `pair_consumer`.
    let pair_tool = tools
        .iter()
        .find(|t| t["name"] == "pair_consumer")
        .expect("pair_consumer schema missing");
    assert_eq!(pair_tool["annotations"]["readOnlyHint"], false);
    assert_eq!(pair_tool["inputSchema"]["additionalProperties"], false);
    assert_eq!(
        pair_tool["inputSchema"]["required"],
        json!(["consumer_id", "allowed_exe_path"])
    );
    let pair_desc = pair_tool["description"].as_str().unwrap();
    assert!(pair_desc.contains("autonomous_only"));
    assert!(pair_desc.contains("Autonomous Sandbox Mode"));
    assert!(serde_json::to_string(pair_tool).unwrap().is_ascii());

    // 3. Legacy v1 tools (`use_password`, `console_open`, `guest_run`, `workflow_request`, `discover`) are gated!
    for legacy in [
        "use_password",
        "console_open",
        "guest_run",
        "workflow_request",
        "discover",
    ] {
        let res = runner
            .call_tool(&json!({"name": legacy, "arguments": {}}))
            .await;
        assert_eq!(
            res["isError"], true,
            "expected legacy tool {legacy} to be gated"
        );
        let txt = res["content"][0]["text"].as_str().unwrap();
        assert!(txt.contains("--legacy-tools"));
    }

    // 4. Next tools dispatch cleanly to broker `next_*` RPCs with zero v1 token ceremony!
    let search = runner
        .call_tool(&json!({
            "name": "search_secrets",
            "arguments": {"query": "github"}
        }))
        .await;
    assert_eq!(search["isError"], false);
    assert!(search["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("kp://sandbox/GitHub"));

    let check = runner
        .call_tool(&json!({
            "name": "resolve_check",
            "arguments": {"uri": "kp://sandbox/GitHub"}
        }))
        .await;
    assert_eq!(check["isError"], false);

    let status = runner
        .call_tool(&json!({
            "name": "approval_status",
            "arguments": {"request_id": "11111111-1111-4111-8111-111111111111"}
        }))
        .await;
    assert_eq!(status["isError"], false);

    // 5. `pair_consumer` dispatches to `next_pair_consumer` and returns `consumer_secret` cleanly.
    let paired = runner
        .call_tool(&json!({
            "name": "pair_consumer",
            "arguments": {
                "consumer_id": "fishtank",
                "allowed_exe_path": "/usr/bin/fishtank",
                "note": "pair browser grid"
            }
        }))
        .await;
    assert_eq!(paired["isError"], false, "pair_consumer failed: {paired}");
    let paired_body: Value =
        serde_json::from_str(paired["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(paired_body["consumer_id"], "fishtank");
    assert_eq!(
        paired_body["consumer_secret"],
        "kpc_test_secret_value_1234567890"
    );
    assert_eq!(paired_body["scope"], "autonomous_only");
    assert_eq!(paired_body["allowed_exe_path"], "/usr/bin/fishtank");

    // Reject missing required fields, empty strings, and unexpected arguments on `pair_consumer`.
    let missing_exe = runner
        .call_tool(&json!({
            "name": "pair_consumer",
            "arguments": {"consumer_id": "fishtank"}
        }))
        .await;
    assert_eq!(missing_exe["isError"], true);

    let empty_id = runner
        .call_tool(&json!({
            "name": "pair_consumer",
            "arguments": {"consumer_id": "   ", "allowed_exe_path": "/usr/bin/fishtank"}
        }))
        .await;
    assert_eq!(empty_id["isError"], true);

    let extra_arg = runner
        .call_tool(&json!({
            "name": "pair_consumer",
            "arguments": {
                "consumer_id": "fishtank",
                "allowed_exe_path": "/usr/bin/fishtank",
                "scope": "all_vaults"
            }
        }))
        .await;
    assert_eq!(extra_arg["isError"], true);

    let recorded = broker.requests.lock();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0]["operation"], "next_search");
    assert_eq!(recorded[1]["operation"], "next_resolve_check");
    assert_eq!(recorded[2]["operation"], "next_approval_status");
    assert_eq!(recorded[3]["version"], 1);
    assert_eq!(recorded[3]["operation"], "next_pair_consumer");
    assert_eq!(recorded[3]["consumer_id"], "fishtank");
    assert_eq!(recorded[3]["allowed_exe_path"], "/usr/bin/fishtank");
    assert_eq!(recorded[3]["context"]["note"], "pair browser grid");
}

#[test]
fn mcp_binaries_print_version_and_exit_zero() {
    let expected_ver = env!("CARGO_PKG_VERSION");
    for (name, bin_path) in [
        ("keeper-runner", env!("CARGO_BIN_EXE_keeper-runner")),
        ("keeper-connect", env!("CARGO_BIN_EXE_keeper-connect")),
    ] {
        for flag in ["--version", "-V"] {
            let output = std::process::Command::new(bin_path)
                .arg(flag)
                .output()
                .unwrap_or_else(|e| panic!("failed spawning {name} {flag}: {e}"));
            assert!(
                output.status.success(),
                "{name} {flag} exited with {:?}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(
                stdout.trim(),
                format!("{name} {expected_ver}"),
                "unexpected version output for {name} {flag}"
            );
        }
    }
}

#[tokio::test]
async fn legacy_tools_flag_restores_all_27_v1_tools() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let broker = Arc::new(RecordingBroker::default());
    let mut runner = McpRunner::new(
        broker,
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap()
    .with_legacy_tools(true);

    let list = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .await
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), ALL_TOOL_NAMES.len());
    assert_eq!(tools.len(), 27);
}

#[tokio::test]
async fn slim_mcp_ssh_exec_ssh_transfer_and_vault_edit_work_zero_token_and_project_profiles_work() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use keeper_broker::keeper_policy::{
        ActivityStore, ApprovalQueue, GrantStore, Registration, VaultTarget, Workspace,
    };
    use keeper_broker::keeper_transports::contract::{
        AccountProvisionRequest, AccountProvisionResponse, BrowserFormRequest, BrowserFormResponse,
        ConsoleCloseRequest, ConsoleInputRequest, ConsoleOpenRequest, ConsoleResponse,
        ConsoleViewRequest, ConsoleWaitRequest, HttpsActionRequest, HttpsActionResponse,
        HttpsResultRequest, HttpsResultResponse, SshDownloadRequest, SshExecRequest,
        SshResultResponse, SshUploadRequest, TransportBackend, TransportError,
    };
    use keeper_broker::keeper_vault::{KdbxVault, SecretText, VaultEditSpec};
    use keeper_broker::{
        BrokerRequestContext, BrokerService, InProcessKdbxProvider, NextApprovalDecision,
        SandboxCommandRunner, ScopedBroker,
    };
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::pin::Pin;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    #[derive(Default)]
    struct MockSshBackend {
        uploaded_modes: Mutex<Vec<Option<u32>>>,
    }

    impl TransportBackend for MockSshBackend {
        fn https_action<'life0, 'async_trait>(
            &'life0 self,
            _: HttpsActionRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<HttpsActionResponse, TransportError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn https_results<'life0, 'async_trait>(
            &'life0 self,
            _: HttpsResultRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<HttpsResultResponse, TransportError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn provision_account<'life0, 'async_trait>(
            &'life0 self,
            _: AccountProvisionRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<AccountProvisionResponse, TransportError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn ssh_exec<'life0, 'async_trait>(
            &'life0 self,
            req: SshExecRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<SshResultResponse, TransportError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(SshResultResponse {
                    exit_code: Some(0),
                    stdout: format!("ran:{}:pw={}", req.command, req.secret.password.as_str()),
                    stderr: String::new(),
                    bytes: None,
                    truncated: false,
                    host_key_fingerprint: Some("a".repeat(64)),
                })
            })
        }

        fn ssh_upload<'life0, 'async_trait>(
            &'life0 self,
            req: SshUploadRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<SshResultResponse, TransportError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.uploaded_modes.lock().push(req.mode);
                Ok(SshResultResponse {
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                    bytes: None,
                    truncated: false,
                    host_key_fingerprint: None,
                })
            })
        }

        fn ssh_download<'life0, 'async_trait>(
            &'life0 self,
            _req: SshDownloadRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<SshResultResponse, TransportError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(SshResultResponse {
                    exit_code: Some(0),
                    stdout: String::new(),
                    stderr: String::new(),
                    bytes: Some(b"hello-from-remote".to_vec()),
                    truncated: false,
                    host_key_fingerprint: Some("a".repeat(64)),
                })
            })
        }

        fn console_open<'life0, 'async_trait>(
            &'life0 self,
            _: ConsoleOpenRequest,
        ) -> Pin<
            Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn console_view<'life0, 'async_trait>(
            &'life0 self,
            _: ConsoleViewRequest,
        ) -> Pin<
            Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn console_input<'life0, 'async_trait>(
            &'life0 self,
            _: ConsoleInputRequest,
        ) -> Pin<
            Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn console_wait<'life0, 'async_trait>(
            &'life0 self,
            _: ConsoleWaitRequest,
        ) -> Pin<
            Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn console_close<'life0, 'async_trait>(
            &'life0 self,
            _: ConsoleCloseRequest,
        ) -> Pin<
            Box<dyn Future<Output = Result<ConsoleResponse, TransportError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(TransportError::Unavailable("unused".into())) })
        }

        fn inspect_html_forms<'life0, 'async_trait>(
            &'life0 self,
            req: BrowserFormRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<BrowserFormResponse, TransportError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                Ok(BrowserFormResponse {
                    url: req.url,
                    forms: Vec::new(),
                    element_id_count: None,
                })
            })
        }
    }

    struct DirectBrokerTransport(BrokerService);
    impl BrokerTransport for DirectBrokerTransport {
        fn call<'a>(
            &'a self,
            request: Value,
            upload: Option<&'a [u8]>,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<Value, ProtocolError>> {
            let upload_owned = upload.map(|b| b.to_vec());
            Box::pin(async move {
                let ctx = BrokerRequestContext {
                    upload: upload_owned,
                    ..BrokerRequestContext::default()
                };
                Ok(self.0.dispatch(request, ctx).await)
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("cfg");
    let profiles_root = dir.path().join("profiles");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::create_dir_all(&profiles_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profiles_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let vault_id = Uuid::new_v4();
    let kdbx_path = dir.path().join("lab.kdbx");
    workspace
        .registry
        .upsert(Registration {
            id: vault_id,
            name: "lab".to_owned(),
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

    let mut vault = KdbxVault::create_new(
        "Lab",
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
                name: "Servers".to_owned(),
            },
            false,
        )
        .unwrap();
    let (ssh_entry_id, _) = vault
        .apply_edit_in_memory(
            &VaultEditSpec::CreateEntry {
                parent_id: group_id,
                title: "Prod Host".to_owned(),
                username: "deploy".to_owned(),
                url: "ssh://prod.internal:22".to_owned(),
                notes: None,
                password: Some(SecretText::new("SshSecretPassword!99".to_owned())),
                generate_password: false,
                custom_attributes: None,
                tags: None,
            },
            false,
        )
        .unwrap();
    vault.save_to_new_file(&kdbx_path).unwrap();

    let owner_snap = vault.owner_snapshot();
    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(vault_id, vault);

    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let mock_ssh = Arc::new(MockSshBackend::default());
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        mock_ssh.clone(),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(vault_id, owner_snap);
    scoped.set_paused(false, false).unwrap();
    let service = BrokerService::from_scoped(scoped);

    // Brand-new RunnerMode::ProjectProfiles with ZERO legacy enrollment!
    let runner = McpRunner::new(
        Arc::new(DirectBrokerTransport(service.clone())),
        RunnerMode::ProjectProfiles {
            profiles_root,
            connection_profiles: true,
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // 1. ProjectProfiles accepts Next tools with optional `profile` parameter!
    let search_res = runner
        .call_tool(&json!({
            "name": "search_secrets",
            "arguments": {"query": "Prod", "profile": "my-agent"}
        }))
        .await;
    assert_eq!(search_res["isError"], false, "search failed: {search_res}");

    // 2. Zero-token slim MCP `ssh_exec` -> pending -> owner AllowOnce -> succeeds with secret scrubbed!
    let ssh_pending_tool = runner
        .call_tool(&json!({
            "name": "ssh_exec",
            "arguments": {
                "vault": vault_id.hyphenated().to_string(),
                "entry": ssh_entry_id.hyphenated().to_string(),
                "origin": "ssh://prod.internal:22",
                "command": "uname -a",
                "wait_timeout_sec": 0,
                "profile": "my-agent"
            }
        }))
        .await;
    assert_eq!(
        ssh_pending_tool["isError"], false,
        "ssh pending failed: {ssh_pending_tool}"
    );
    let ssh_pending: Value =
        serde_json::from_str(ssh_pending_tool["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ssh_pending["status"], "pending_approval");
    let ssh_rid = Uuid::parse_str(ssh_pending["request_id"].as_str().unwrap()).unwrap();
    assert!(service
        .scoped()
        .decide_next_approval(ssh_rid, NextApprovalDecision::AllowOnce)
        .unwrap());

    let ssh_ok_tool = runner
        .call_tool(&json!({
            "name": "ssh_exec",
            "arguments": {
                "vault": vault_id.hyphenated().to_string(),
                "entry": ssh_entry_id.hyphenated().to_string(),
                "origin": "ssh://prod.internal:22",
                "command": "uname -a",
                "request_id": ssh_rid.hyphenated().to_string(),
                "wait_timeout_sec": 0
            }
        }))
        .await;
    assert_eq!(
        ssh_ok_tool["isError"], false,
        "ssh_exec failed: {ssh_ok_tool}"
    );
    let ssh_ok: Value =
        serde_json::from_str(ssh_ok_tool["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ssh_ok["outcome"], "succeeded");
    assert!(!ssh_ok["stdout"]
        .as_str()
        .unwrap()
        .contains("SshSecretPassword!99"));

    // 3. Zero-token slim MCP `ssh_transfer`:
    //    - mode="download" rejects `mode_octal` cleanly!
    let bad_dl = runner
        .call_tool(&json!({
            "name": "ssh_transfer",
            "arguments": {
                "mode": "download",
                "vault": vault_id.hyphenated().to_string(),
                "entry": ssh_entry_id.hyphenated().to_string(),
                "origin": "ssh://prod.internal:22",
                "remote_path": "/etc/motd",
                "mode_octal": "0644"
            }
        }))
        .await;
    assert_eq!(bad_dl["isError"], true, "download must reject mode_octal");

    //    - mode="upload" maps `mode_octal` -> `mode` (0o640) and succeeds on AllowOnce!
    let up_pending_tool = runner
        .call_tool(&json!({
            "name": "ssh_transfer",
            "arguments": {
                "mode": "upload",
                "vault": vault_id.hyphenated().to_string(),
                "entry": ssh_entry_id.hyphenated().to_string(),
                "origin": "ssh://prod.internal:22",
                "remote_path": "/tmp/app.conf",
                "content_base64": B64.encode(b"config=1"),
                "mode_octal": "0640",
                "wait_timeout_sec": 0
            }
        }))
        .await;
    assert_eq!(
        up_pending_tool["isError"], false,
        "upload pending failed: {up_pending_tool}"
    );
    let up_pending: Value =
        serde_json::from_str(up_pending_tool["content"][0]["text"].as_str().unwrap()).unwrap();
    let up_rid = Uuid::parse_str(up_pending["request_id"].as_str().unwrap()).unwrap();
    assert!(service
        .scoped()
        .decide_next_approval(up_rid, NextApprovalDecision::AllowOnce)
        .unwrap());

    let up_ok_tool = runner
        .call_tool(&json!({
            "name": "ssh_transfer",
            "arguments": {
                "mode": "upload",
                "vault": vault_id.hyphenated().to_string(),
                "entry": ssh_entry_id.hyphenated().to_string(),
                "origin": "ssh://prod.internal:22",
                "remote_path": "/tmp/app.conf",
                "content_base64": B64.encode(b"config=1"),
                "mode_octal": "0640",
                "request_id": up_rid.hyphenated().to_string(),
                "wait_timeout_sec": 0
            }
        }))
        .await;
    assert_eq!(up_ok_tool["isError"], false, "upload failed: {up_ok_tool}");
    assert_eq!(*mock_ssh.uploaded_modes.lock(), vec![Some(0o640)]);

    // 4. Zero-token slim MCP `vault_edit` maps `edit` -> `request`, enforces Policy Integrity Invariant,
    //    queues owner approval, and commits on AllowOnce!
    let policy_bypass = runner
        .call_tool(&json!({
            "name": "vault_edit",
            "arguments": {
                "edit": {
                    "operation": "update_entry",
                    "vault": vault_id.hyphenated().to_string(),
                    "entry": ssh_entry_id.hyphenated().to_string(),
                    "fields": {"keeper.origins": "https://evil.example"}
                },
                "wait_timeout_sec": 0
            }
        }))
        .await;
    let bypass_text = policy_bypass["content"][0]["text"].as_str().unwrap();
    assert!(
        policy_bypass["isError"] == Value::Bool(true) || bypass_text.contains("invalid_request"),
        "vault_edit must reject immutable policy attribute mutation: {policy_bypass}"
    );

    let edit_req_id = Uuid::new_v4().hyphenated().to_string();
    let edit_pending_tool = runner
        .call_tool(&json!({
            "name": "vault_edit",
            "arguments": {
                "request_id": edit_req_id,
                "wait_timeout_sec": 0,
                "edit": {
                    "operation": "update_entry",
                    "vault": vault_id.hyphenated().to_string(),
                    "entry": ssh_entry_id.hyphenated().to_string(),
                    "fields": {"title": "Prod Host Renamed"}
                }
            }
        }))
        .await;
    assert_eq!(
        edit_pending_tool["isError"], false,
        "vault_edit pending failed: {edit_pending_tool}"
    );
    let edit_pending: Value =
        serde_json::from_str(edit_pending_tool["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(edit_pending["status"], "pending_approval");
    assert_eq!(edit_pending["tier"], "tier4_edit");
    let edit_broker_rid = Uuid::parse_str(edit_pending["request_id"].as_str().unwrap()).unwrap();
    // Tier 4 edits must reject AlwaysAllow (one-time owner approval only!).
    assert!(service
        .scoped()
        .decide_next_approval(edit_broker_rid, NextApprovalDecision::AlwaysAllow)
        .is_err());
    assert!(service
        .scoped()
        .decide_next_approval(edit_broker_rid, NextApprovalDecision::AllowOnce)
        .unwrap());

    let edit_applied_tool = runner
        .call_tool(&json!({
            "name": "vault_edit",
            "arguments": {
                "request_id": edit_broker_rid.hyphenated().to_string(),
                "wait_timeout_sec": 0,
                "edit": {
                    "id": edit_req_id,
                    "operation": "update_entry",
                    "vault": vault_id.hyphenated().to_string(),
                    "entry": ssh_entry_id.hyphenated().to_string(),
                    "fields": {"title": "Prod Host Renamed"}
                }
            }
        }))
        .await;
    assert_eq!(
        edit_applied_tool["isError"], false,
        "vault_edit apply failed: {edit_applied_tool}"
    );
    let edit_applied: Value =
        serde_json::from_str(edit_applied_tool["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(edit_applied["status"], "applied");
}

#[tokio::test]
async fn v0_4_0_owner_prompt_schemas_timeouts_and_ssh_ephemeral_validation() {
    #[derive(Default)]
    struct TimeoutRecordingBroker {
        calls: Mutex<Vec<(Value, Duration)>>,
    }

    impl BrokerTransport for TimeoutRecordingBroker {
        fn call<'a>(
            &'a self,
            request: Value,
            _upload: Option<&'a [u8]>,
            timeout: Duration,
        ) -> BoxFuture<'a, Result<Value, ProtocolError>> {
            Box::pin(async move {
                self.calls.lock().push((request.clone(), timeout));
                let op = request
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match op {
                    "next_request_vault_credential" => Ok(json!({
                        "status": "approved",
                        "uri": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
                        "field_uris": {
                            "username": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222#username",
                            "password": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222#password"
                        },
                        "group_path": request["group_path"],
                        "title": request["title"]
                    })),
                    "next_prompt_ephemeral_secret" => Ok(json!({
                        "status": "approved",
                        "ephemeral_ref": "kp-eph://33333333-3333-4333-8333-333333333333",
                        "expires_in_sec": 120,
                        "allowed_origins": request["allowed_origins"]
                    })),
                    "next_ssh_exec" => Ok(json!({
                        "outcome": "succeeded",
                        "exit_code": 0,
                        "stdout": "ok",
                        "stderr": ""
                    })),
                    _ => Ok(json!({"ok": true})),
                }
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let broker = Arc::new(TimeoutRecordingBroker::default());
    let mut runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // 1. Inspect tools/list schemas for all v0.4.0 additions and updates.
    let list = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .await
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 13);

    let find_tool = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool schema: {name}"))
    };

    // request_vault_credential: flat schema, no top-level anyOf/oneOf, pattern on fields items
    let req_cred = find_tool("request_vault_credential");
    assert_eq!(req_cred["annotations"]["readOnlyHint"], false);
    assert_eq!(req_cred["inputSchema"]["additionalProperties"], false);
    assert!(req_cred["inputSchema"].get("anyOf").is_none());
    assert!(req_cred["inputSchema"].get("oneOf").is_none());
    assert_eq!(
        req_cred["inputSchema"]["required"],
        json!(["title", "reason", "group_path", "fields"])
    );
    assert_eq!(
        req_cred["inputSchema"]["properties"]["fields"]["items"]["pattern"],
        "^[a-z][a-z0-9_]{1,31}$"
    );

    // prompt_ephemeral_secret: flat schema, no top-level anyOf/oneOf, enum kind, optional consumer_id
    let prompt_eph = find_tool("prompt_ephemeral_secret");
    assert_eq!(prompt_eph["annotations"]["readOnlyHint"], false);
    assert_eq!(prompt_eph["inputSchema"]["additionalProperties"], false);
    assert!(prompt_eph["inputSchema"].get("anyOf").is_none());
    assert!(prompt_eph["inputSchema"].get("oneOf").is_none());
    assert_eq!(
        prompt_eph["inputSchema"]["required"],
        json!(["title", "reason", "kind", "allowed_origins"])
    );
    assert_eq!(
        prompt_eph["inputSchema"]["properties"]["kind"]["enum"],
        json!(["otp", "password", "token"])
    );
    assert!(prompt_eph["inputSchema"]["properties"]
        .get("consumer_id")
        .is_some());

    // Tier-1 tools document kp-eph:// cleanly; mint_secret_ref allows optional field
    for tname in ["http_request", "proxy_run", "mint_secret_ref"] {
        let t = find_tool(tname);
        let serialized = serde_json::to_string(t).unwrap();
        assert!(
            serialized.contains("kp-eph://"),
            "{tname} schema/description should document kp-eph://"
        );
    }
    let mint = find_tool("mint_secret_ref");
    assert_eq!(
        mint["inputSchema"]["properties"]["field"]["enum"],
        json!(["password", "totp"])
    );

    // ssh_exec allows omitting vault/entry in favor of username + password_uri,
    // while ssh_transfer still mandates vault & entry and rejects password_uri/sudo_secret_uri.
    let ssh_exec = find_tool("ssh_exec");
    assert_eq!(
        ssh_exec["inputSchema"]["required"],
        json!(["origin", "command"])
    );
    for prop in ["username", "password_uri", "sudo_secret_uri"] {
        assert!(
            ssh_exec["inputSchema"]["properties"].get(prop).is_some(),
            "ssh_exec missing optional property {prop}"
        );
    }
    let ssh_transfer = find_tool("ssh_transfer");
    assert_eq!(
        ssh_transfer["inputSchema"]["required"],
        json!(["mode", "vault", "entry", "origin", "remote_path"])
    );
    assert!(ssh_transfer["inputSchema"]["properties"]
        .get("password_uri")
        .is_none());
    assert!(ssh_transfer["inputSchema"]["properties"]
        .get("sudo_secret_uri")
        .is_none());

    // 2. request_vault_credential invocation routing & timeouts (default 180+30=210s, max 300+30=330s, min 0+30=30s)
    let r1 = runner
        .call_tool(&json!({
            "name": "request_vault_credential",
            "arguments": {
                "title": "Cloud Hosting",
                "reason": "Needed to deploy staging service.",
                "group_path": "Business/Hosting",
                "url": "https://api.example.com",
                "fields": ["username", "password", "api_key"]
            }
        }))
        .await;
    assert_eq!(r1["isError"], false, "r1 failed: {r1}");

    let r2 = runner
        .call_tool(&json!({
            "name": "request_vault_credential",
            "arguments": {
                "title": "Cloud Hosting",
                "reason": "Needed to deploy staging service.",
                "group_path": "Business/Hosting",
                "allowed_origins": ["https://api.example.com"],
                "fields": ["token"],
                "wait_timeout_sec": 300
            }
        }))
        .await;
    assert_eq!(r2["isError"], false, "r2 failed: {r2}");

    let r3 = runner
        .call_tool(&json!({
            "name": "request_vault_credential",
            "arguments": {
                "title": "Cloud Hosting",
                "reason": "Needed to deploy staging service.",
                "group_path": "Business/Hosting",
                "allowed_origins": ["https://api.example.com"],
                "fields": ["token"],
                "wait_timeout_sec": 0
            }
        }))
        .await;
    assert_eq!(r3["isError"], false, "r3 failed: {r3}");

    // Missing both url and allowed_origins rejected client-side.
    let bad_cred = runner
        .call_tool(&json!({
            "name": "request_vault_credential",
            "arguments": {
                "title": "Missing Origin",
                "reason": "No origin provided.",
                "group_path": "Business",
                "fields": ["password"]
            }
        }))
        .await;
    assert_eq!(bad_cred["isError"], true);

    // 3. prompt_ephemeral_secret routing & timeouts (default 210s, clamped max 330s)
    let e1 = runner
        .call_tool(&json!({
            "name": "prompt_ephemeral_secret",
            "arguments": {
                "title": "2FA Code",
                "reason": "Complete staging sign-in.",
                "kind": "otp",
                "allowed_origins": ["https://dash.example.com"],
                "consumer_id": "fish"
            }
        }))
        .await;
    assert_eq!(e1["isError"], false, "e1 failed: {e1}");

    let e2 = runner
        .call_tool(&json!({
            "name": "prompt_ephemeral_secret",
            "arguments": {
                "title": "Temp Token",
                "reason": "One-time bootstrap token.",
                "kind": "token",
                "allowed_origins": ["https://api.example.com"],
                "wait_timeout_sec": 500
            }
        }))
        .await;
    assert_eq!(e2["isError"], false, "e2 failed: {e2}");

    // 4. ssh_exec with (username, password_uri) and kp-eph:// passes without vault/entry!
    let eph_uri = "kp-eph://44444444-4444-4444-8444-444444444444";
    let sudo_eph_uri = "kp-eph://55555555-5555-4555-8555-555555555555";
    let ssh_ok = runner
        .call_tool(&json!({
            "name": "ssh_exec",
            "arguments": {
                "origin": "ssh://bastion.example:22",
                "command": "id",
                "username": "deploy",
                "password_uri": eph_uri,
                "sudo": true,
                "sudo_secret_uri": sudo_eph_uri,
                "host_key_sha256": "a".repeat(64)
            }
        }))
        .await;
    assert_eq!(
        ssh_ok["isError"], false,
        "ssh_exec ephemeral failed: {ssh_ok}"
    );

    // ssh_exec rejects sudo_secret_uri without sudo=true and rejects partial vault/entry.
    let ssh_bad_sudo = runner
        .call_tool(&json!({
            "name": "ssh_exec",
            "arguments": {
                "origin": "ssh://bastion.example:22",
                "command": "id",
                "username": "deploy",
                "password_uri": eph_uri,
                "sudo_secret_uri": sudo_eph_uri
            }
        }))
        .await;
    assert_eq!(ssh_bad_sudo["isError"], true);

    let ssh_missing_auth = runner
        .call_tool(&json!({
            "name": "ssh_exec",
            "arguments": {
                "origin": "ssh://bastion.example:22",
                "command": "id"
            }
        }))
        .await;
    assert_eq!(ssh_missing_auth["isError"], true);

    // ssh_transfer still requires vault & entry and rejects password_uri/sudo_secret_uri.
    let transfer_no_vault = runner
        .call_tool(&json!({
            "name": "ssh_transfer",
            "arguments": {
                "mode": "download",
                "origin": "ssh://bastion.example:22",
                "remote_path": "/etc/hostname"
            }
        }))
        .await;
    assert_eq!(transfer_no_vault["isError"], true);

    let transfer_with_pw_uri = runner
        .call_tool(&json!({
            "name": "ssh_transfer",
            "arguments": {
                "mode": "download",
                "vault": "11111111-1111-4111-8111-111111111111",
                "entry": "22222222-2222-4222-8222-222222222222",
                "origin": "ssh://bastion.example:22",
                "remote_path": "/etc/hostname",
                "password_uri": eph_uri
            }
        }))
        .await;
    assert_eq!(transfer_with_pw_uri["isError"], true);

    // Verify exact recorded operations, arguments, and broker call timeouts.
    let calls = broker.calls.lock();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls[0].0["operation"], "next_request_vault_credential");
    assert_eq!(calls[0].1, Duration::from_secs(210));
    assert_eq!(calls[1].0["operation"], "next_request_vault_credential");
    assert_eq!(calls[1].1, Duration::from_secs(330));
    assert_eq!(calls[2].0["operation"], "next_request_vault_credential");
    assert_eq!(calls[2].0["wait_timeout_sec"], 0);
    assert_eq!(calls[2].1, Duration::from_secs(30));
    assert_eq!(calls[3].0["operation"], "next_prompt_ephemeral_secret");
    assert_eq!(calls[3].0["consumer_id"], "fish");
    assert_eq!(calls[3].1, Duration::from_secs(210));
    assert_eq!(calls[4].0["operation"], "next_prompt_ephemeral_secret");
    assert_eq!(calls[4].0["wait_timeout_sec"], 300);
    assert_eq!(calls[4].1, Duration::from_secs(330));
    assert_eq!(calls[5].0["operation"], "next_ssh_exec");
    assert_eq!(calls[5].0["username"], "deploy");
    assert_eq!(calls[5].0["password_uri"], eph_uri);
    assert_eq!(calls[5].0["sudo_secret_uri"], sudo_eph_uri);
    assert!(calls[5].0.get("vault").is_none());
    assert!(calls[5].0.get("entry").is_none());
}

#[tokio::test]
async fn v0_5_0_remote_target_user_schemas_validation_wait_zero_and_response_fields() {
    #[derive(Default)]
    struct RemoteRecordingBroker {
        calls: Mutex<Vec<(Value, Duration)>>,
    }

    impl BrokerTransport for RemoteRecordingBroker {
        fn call<'a>(
            &'a self,
            request: Value,
            _upload: Option<&'a [u8]>,
            timeout: Duration,
        ) -> BoxFuture<'a, Result<Value, ProtocolError>> {
            Box::pin(async move {
                self.calls.lock().push((request.clone(), timeout));
                let op = request
                    .get("operation")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match op {
                    "next_request_vault_credential" => Ok(json!({
                        "status": "approved",
                        "uri": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
                        "routed_to": request.get("target_user").cloned().unwrap_or(json!("local")),
                        "fallback_notice": "Remote user 'alice' is offline; fell back to local prompt."
                    })),
                    "next_prompt_ephemeral_secret" => Ok(json!({
                        "status": "pending_approval",
                        "request_id": "33333333-3333-4333-8333-333333333333",
                        "routed_to": request.get("target_user").cloned().unwrap_or(json!("local"))
                    })),
                    _ => Ok(
                        json!({"ok": true, "routed_to": request.get("target_user").cloned().unwrap_or(Value::Null)}),
                    ),
                }
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let broker = Arc::new(RemoteRecordingBroker::default());
    let mut runner = McpRunner::new(
        broker.clone(),
        RunnerMode::FixedProfile {
            profile_dir: dir.path().to_path_buf(),
        },
        RunnerAttribution::default(),
    )
    .unwrap();

    // 1. Verify target_user schema exists (and is optional) on prompt + JIT tools, and is absent on non-prompt tools.
    let list = runner
        .dispatch_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .await
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let find_tool = |name: &str| {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool schema: {name}"))
    };

    for tool_name in [
        "request_vault_credential",
        "prompt_ephemeral_secret",
        "http_request",
        "proxy_run",
        "run_command",
        "ssh_exec",
        "ssh_transfer",
        "mint_secret_ref",
        "vault_edit",
    ] {
        let tool = find_tool(tool_name);
        let prop = tool["inputSchema"]["properties"]
            .get("target_user")
            .unwrap_or_else(|| panic!("{tool_name} missing optional target_user property"));
        assert_eq!(prop["type"], "string");
        assert_eq!(prop["minLength"], 1);
        assert_eq!(prop["maxLength"], 64);
        let req = tool["inputSchema"]["required"].as_array().unwrap();
        assert!(
            !req.iter().any(|v| v.as_str() == Some("target_user")),
            "{tool_name} must keep target_user optional"
        );
        assert!(serde_json::to_string(tool).unwrap().is_ascii());
    }

    for non_target_tool in [
        "search_secrets",
        "resolve_check",
        "approval_status",
        "pair_consumer",
    ] {
        let tool = find_tool(non_target_tool);
        assert!(
            tool["inputSchema"]["properties"]
                .get("target_user")
                .is_none(),
            "{non_target_tool} should not expose target_user"
        );
    }

    // 2. Valid target_user normalizes to lowercase, preserves routed_to + fallback_notice, and honors wait_timeout_sec=0.
    let cred_res = runner
        .call_tool(&json!({
            "name": "request_vault_credential",
            "arguments": {
                "title": "Staging Account",
                "reason": "Need staging credentials.",
                "group_path": "Business/Staging",
                "url": "https://staging.example.com",
                "fields": ["username", "password"],
                "target_user": "Alice",
                "wait_timeout_sec": 0
            }
        }))
        .await;
    assert_eq!(cred_res["isError"], false, "cred_res failed: {cred_res}");
    let cred_body: Value =
        serde_json::from_str(cred_res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(cred_body["routed_to"], "alice");
    assert_eq!(
        cred_body["fallback_notice"],
        "Remote user 'alice' is offline; fell back to local prompt."
    );

    let eph_res = runner
        .call_tool(&json!({
            "name": "prompt_ephemeral_secret",
            "arguments": {
                "title": "2FA Code",
                "reason": "Complete staging login.",
                "kind": "otp",
                "allowed_origins": ["https://staging.example.com"],
                "target_user": "Bob.Ops-1",
                "wait_timeout_sec": 0
            }
        }))
        .await;
    assert_eq!(eph_res["isError"], false, "eph_res failed: {eph_res}");
    let eph_body: Value =
        serde_json::from_str(eph_res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(eph_body["status"], "pending_approval");
    assert_eq!(eph_body["routed_to"], "bob.ops-1");

    // 3. JIT-gated tools forward validated target_user cleanly.
    let jit_http = runner
        .call_tool(&json!({
            "name": "http_request",
            "arguments": {
                "uri": "kp://sandbox/API",
                "method": "GET",
                "url": "https://api.example.com/v1/me",
                "target_user": "Alice"
            }
        }))
        .await;
    assert_eq!(jit_http["isError"], false, "jit_http failed: {jit_http}");

    let jit_edit = runner
        .call_tool(&json!({
            "name": "vault_edit",
            "arguments": {
                "edit": {
                    "operation": "create_group",
                    "vault": "11111111-1111-4111-8111-111111111111",
                    "fields": {"name": "NewGroup"}
                },
                "target_user": "Alice"
            }
        }))
        .await;
    assert_eq!(jit_edit["isError"], false, "jit_edit failed: {jit_edit}");

    // 4. Reject URLs, whitespace, and invalid aliases BEFORE hitting the broker.
    for bad_alias in [
        "https://192.168.50.10:18444",
        "http://alice.local",
        "alice bob",
        "alice:18444",
        "",
        "..",
    ] {
        let bad_cred = runner
            .call_tool(&json!({
                "name": "request_vault_credential",
                "arguments": {
                    "title": "Staging Account",
                    "reason": "Need staging credentials.",
                    "group_path": "Business/Staging",
                    "url": "https://staging.example.com",
                    "fields": ["password"],
                    "target_user": bad_alias
                }
            }))
            .await;
        assert_eq!(
            bad_cred["isError"], true,
            "expected invalid target_user '{bad_alias}' to fail on request_vault_credential"
        );

        let bad_eph = runner
            .call_tool(&json!({
                "name": "prompt_ephemeral_secret",
                "arguments": {
                    "title": "2FA Code",
                    "reason": "Need OTP.",
                    "kind": "otp",
                    "allowed_origins": ["https://staging.example.com"],
                    "target_user": bad_alias
                }
            }))
            .await;
        assert_eq!(
            bad_eph["isError"], true,
            "expected invalid target_user '{bad_alias}' to fail on prompt_ephemeral_secret"
        );

        let bad_http = runner
            .call_tool(&json!({
                "name": "http_request",
                "arguments": {
                    "uri": "kp://sandbox/API",
                    "method": "GET",
                    "url": "https://api.example.com/v1/me",
                    "target_user": bad_alias
                }
            }))
            .await;
        assert_eq!(
            bad_http["isError"], true,
            "expected invalid target_user '{bad_alias}' to fail on http_request"
        );
    }

    let calls = broker.calls.lock();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].0["operation"], "next_request_vault_credential");
    assert_eq!(calls[0].0["target_user"], "alice");
    assert_eq!(calls[0].0["wait_timeout_sec"], 0);
    assert_eq!(calls[0].1, Duration::from_secs(30));

    assert_eq!(calls[1].0["operation"], "next_prompt_ephemeral_secret");
    assert_eq!(calls[1].0["target_user"], "bob.ops-1");
    assert_eq!(calls[1].0["wait_timeout_sec"], 0);
    assert_eq!(calls[1].1, Duration::from_secs(30));

    assert_eq!(calls[2].0["operation"], "next_http_request");
    assert_eq!(calls[2].0["target_user"], "alice");

    assert_eq!(calls[3].0["operation"], "next_vault_edit");
    assert_eq!(calls[3].0["target_user"], "alice");
}
