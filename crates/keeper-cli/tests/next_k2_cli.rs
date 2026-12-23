//! Tests for Keeper Next ergonomic CLI subcommands (`search`, `proxy-run`, `run`, `http`,
//! `resolve --check`, `ref mint`, `rules list/revoke`) and `keeper doctor`.

use std::io::Cursor;
use std::sync::{Arc, Mutex};

use keeper_cli::entrypoint::run_keeper_agent_with;
use keeper_cli::next::DoctorReport;
use keeper_cli::transport::{BoxFuture, CliError, CliTransport};
use keeper_platform::ipc::AsyncTransportStream;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Default)]
struct MockNextTransport {
    captured: Arc<Mutex<Vec<Value>>>,
}

impl CliTransport for MockNextTransport {
    fn connect<'a>(
        &'a self,
        _endpoint: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncTransportStream>, CliError>> {
        let captured = Arc::clone(&self.captured);
        Box::pin(async move {
            let (client_end, server_end) = tokio::io::duplex(65_536);
            tokio::spawn(async move {
                let (r, mut w) = tokio::io::split(server_end);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let req: Value = serde_json::from_str(&line).unwrap();
                captured.lock().unwrap().push(req.clone());
                let op = req["operation"].as_str().unwrap_or("");
                let resp = match op {
                    "next_search" => json!({
                        "vaults": [
                            {"id": "11111111-1111-4111-8111-111111111111", "name": "sandbox", "unlocked": true},
                            {"id": "22222222-2222-4222-8222-222222222222", "name": "prod", "unlocked": false}
                        ],
                        "results": [
                            {"title": "GitHub", "uri": "kp://sandbox/GitHub"}
                        ]
                    }),
                    "next_resolve_check" => json!({"ok": true, "uri": req["uri"]}),
                    "next_http_request" => {
                        json!({"status": 200, "headers": {}, "body": "ok", "redacted_matches": 0})
                    }
                    "next_proxy_run" => {
                        json!({"exit_code": 0, "stdout": "ok", "stderr": "", "redacted_matches": 0, "exfil_blocked_count": 0, "exfil_events": [], "timed_out": false})
                    }
                    "next_run_command" => {
                        json!({"exit_code": 0, "stdout": "ok", "stderr": "", "redacted_matches": 0, "timed_out": false})
                    }
                    "next_mint_secret_ref" => {
                        json!({"secret_ref": "kpref_deadbeef", "consumer_id": req["consumer_id"], "origin": req["origin"], "ttl_secs": 300})
                    }
                    "next_pair_consumer" => json!({
                        "consumer_id": req["consumer_id"],
                        "consumer_secret": "kpc_cli_secret_value_1234567890",
                        "consumer_pipe": r"\\.\pipe\keeper-consumer-S-1-5-21-test",
                        "allowed_exe_path": req["allowed_exe_path"],
                        "scope": "autonomous_only"
                    }),
                    "next_rules_list" => json!({"saved_rules": [], "active_session_grants": 0}),
                    "next_rules_revoke" => json!({"rule_id": req["rule_id"], "revoked": true}),
                    "next_vault_reload" => json!({
                        "vaults": [
                            {"id": "11111111-1111-4111-8111-111111111111", "name": "sandbox", "status": "reloaded", "reloaded": true}
                        ],
                        "reloaded_count": 1
                    }),
                    "next_request_vault_credential" => {
                        let mut resp = json!({
                            "status": "approved",
                            "uri": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222",
                            "field_uris": {
                                "username": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222#username",
                                "password": "kp://id/11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222#password"
                            },
                            "group_path": req["group_path"],
                            "title": req["title"]
                        });
                        if let Some(tu) = req.get("target_user").and_then(Value::as_str) {
                            resp["routed_to"] = Value::String(tu.to_owned());
                            if tu == "fallback-user" {
                                resp["fallback_notice"] = Value::String(
                                    "Remote user 'fallback-user' is offline; fell back to local prompt."
                                        .to_owned(),
                                );
                            }
                        }
                        resp
                    }
                    "next_prompt_ephemeral_secret" => {
                        let mut resp = json!({
                            "status": "approved",
                            "ephemeral_ref": "kp-eph://33333333-3333-4333-8333-333333333333",
                            "expires_in_sec": 120,
                            "allowed_origins": req["allowed_origins"]
                        });
                        if let Some(tu) = req.get("target_user").and_then(Value::as_str) {
                            resp["routed_to"] = Value::String(tu.to_owned());
                            if tu == "fallback-user" {
                                resp["fallback_notice"] = Value::String(
                                    "Remote user 'fallback-user' is paused; fell back to local prompt."
                                        .to_owned(),
                                );
                            }
                        }
                        resp
                    }
                    _ => json!({"error": "invalid_request", "detail": "unexpected op"}),
                };
                let mut bytes = serde_json::to_vec(&resp).unwrap();
                bytes.push(b'\n');
                let _ = w.write_all(&bytes).await;
                let _ = w.flush().await;
            });
            Ok(Box::new(client_end) as Box<dyn AsyncTransportStream>)
        })
    }
}

#[tokio::test]
async fn keeper_doctor_reports_broker_vaults_keyring_lock_and_cross_os_mcp_configs() {
    let dir = tempdir().unwrap();
    let transport = MockNextTransport::default();

    // 1. JSON mode
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));

    let report: DoctorReport = serde_json::from_slice(&stdout).unwrap();
    assert!(report.broker_reachable);
    assert_eq!(report.unlocked_vault_count, 1);
    assert_eq!(report.vaults.len(), 2);
    assert!(!report.keyring_backend.is_empty());
    assert!(!report.session_lock_state.is_empty());
    assert!(report.mcp_configs.contains_key("windows-11"));
    assert!(report.mcp_configs.contains_key("ubuntu-26.04"));
    assert!(report.mcp_configs.contains_key("arch-linux"));
    assert_eq!(
        report.mcp_configs["ubuntu-26.04"]["mcpServers"]["keeper"]["command"],
        "/usr/libexec/keeper/keeper-runner"
    );
    assert_eq!(
        report.mcp_configs["arch-linux"]["mcpServers"]["keeper"]["command"],
        "/usr/lib/keeper/keeper-runner"
    );

    // 2. Human-readable mode prints ready-to-paste MCP configs for all 3 OSes.
    let mut stdout_txt = Vec::new();
    let mut stderr_txt = Vec::new();
    let code2 = run_keeper_agent_with(
        ["keeper-agent", "doctor"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout_txt,
        &mut stderr_txt,
    )
    .await;
    assert_eq!(code2, 0);
    let text = String::from_utf8(stdout_txt).unwrap();
    assert!(text.contains("Keeper Next Doctor"));
    assert!(text.contains("windows-11"));
    assert!(text.contains("ubuntu-26.04"));
    assert!(text.contains("arch-linux"));
    assert!(text.contains("keeper-runner"));
}

#[tokio::test]
async fn ergonomic_next_cli_subcommands_dispatch_cleanly_without_v1_profile() {
    let dir = tempdir().unwrap();
    let env_file = dir.path().join(".env.kp");
    std::fs::write(&env_file, "DB_PASS=kp://sandbox/DB#password\n").unwrap();
    let transport = MockNextTransport::default();

    let invocations: Vec<Vec<String>> = vec![
        vec!["keeper-agent".into(), "search".into(), "github".into()],
        vec![
            "keeper-agent".into(),
            "proxy-run".into(),
            "--secret".into(),
            "GH_TOKEN=kp://sandbox/GitHub".into(),
            "--origin".into(),
            "https://api.github.com".into(),
            "--".into(),
            "git".into(),
            "ls-remote".into(),
        ],
        vec![
            "keeper-agent".into(),
            "run".into(),
            "--env".into(),
            "API_KEY=kp://sandbox/API".into(),
            "--env-file".into(),
            env_file.to_string_lossy().into_owned(),
            "--file".into(),
            "CERT_FILE=kp://sandbox/Cert#file.tls.pem".into(),
            "--stdin".into(),
            "kp://sandbox/StdinSecret".into(),
            "--".into(),
            "psql".into(),
            "-c".into(),
            "select 1".into(),
        ],
        vec![
            "keeper-agent".into(),
            "http".into(),
            "POST".into(),
            "https://api.github.com/repos".into(),
            "--uri".into(),
            "kp://sandbox/GitHub".into(),
            "--auth".into(),
            "bearer".into(),
            "--header".into(),
            "Accept: application/vnd.github+json".into(),
            "--json".into(),
            r#"{"name":"demo"}"#.into(),
        ],
        vec![
            "keeper-agent".into(),
            "resolve".into(),
            "--check".into(),
            "kp://sandbox/GitHub".into(),
        ],
        vec![
            "keeper-agent".into(),
            "ref".into(),
            "mint".into(),
            "kp://sandbox/GitHub".into(),
            "--consumer".into(),
            "daemon-1".into(),
            "--origin".into(),
            "https://api.github.com".into(),
            "--ttl".into(),
            "300".into(),
        ],
        vec!["keeper-agent".into(), "rules".into(), "list".into()],
        vec![
            "keeper-agent".into(),
            "rules".into(),
            "revoke".into(),
            "11111111-1111-4111-8111-111111111111".into(),
        ],
    ];

    for argv in invocations {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keeper_agent_with(
            argv.clone(),
            dir.path(),
            r"\\.\pipe\keeper-broker-test",
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(
            code,
            0,
            "argv={argv:?} failed with stderr={}",
            String::from_utf8_lossy(&stderr)
        );
    }

    let captured = transport.captured.lock().unwrap();
    let ops: Vec<&str> = captured
        .iter()
        .map(|v| v["operation"].as_str().unwrap())
        .collect();
    assert_eq!(
        ops,
        vec![
            "next_search",
            "next_proxy_run",
            "next_run_command",
            "next_http_request",
            "next_resolve_check",
            "next_mint_secret_ref",
            "next_rules_list",
            "next_rules_revoke",
        ]
    );
    // Verify --env-file merged DB_PASS alongside --env API_KEY in next_run_command.
    assert_eq!(captured[2]["env"]["API_KEY"], "kp://sandbox/API");
    assert_eq!(captured[2]["env"]["DB_PASS"], "kp://sandbox/DB#password");
    assert_eq!(
        captured[2]["files"]["CERT_FILE"],
        "kp://sandbox/Cert#file.tls.pem"
    );
    assert_eq!(captured[2]["stdin_uri"], "kp://sandbox/StdinSecret");
}

#[tokio::test]
async fn env_file_strips_matching_quotes_and_run_rejects_mixed_legacy_and_next_flags() {
    let dir = tempdir().unwrap();
    let env_file = dir.path().join(".env.quoted");
    std::fs::write(
        &env_file,
        "# quoted values\nexport API_KEY=\"kp://sandbox/API\"\nDB_PASS='kp://sandbox/DB#password'\n",
    )
    .unwrap();
    let transport = MockNextTransport::default();

    // 1. Quoted --env-file entries parse cleanly!
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        vec![
            "keeper-agent".to_owned(),
            "run".to_owned(),
            "--env-file".to_owned(),
            env_file.to_string_lossy().into_owned(),
            "--".to_owned(),
            "psql".to_owned(),
            "-c".to_owned(),
            "select 1".to_owned(),
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    {
        let cap = transport.captured.lock().unwrap();
        assert_eq!(cap[0]["env"]["API_KEY"], "kp://sandbox/API");
        assert_eq!(cap[0]["env"]["DB_PASS"], "kp://sandbox/DB#password");
    }

    // 2. Mixing legacy `--entry` with Next `--env` MUST fail cleanly with exit code 2!
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let mixed_code = run_keeper_agent_with(
        vec![
            "keeper-agent".to_owned(),
            "run".to_owned(),
            "--entry".to_owned(),
            "11111111-1111-4111-8111-111111111111".to_owned(),
            "--env".to_owned(),
            "API_KEY=kp://sandbox/API".to_owned(),
            "--".to_owned(),
            "psql".to_owned(),
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout2,
        &mut stderr2,
    )
    .await;
    assert_eq!(
        mixed_code,
        2,
        "expected exit code 2 when mixing legacy + Next flags, stderr={}",
        String::from_utf8_lossy(&stderr2)
    );
    assert!(String::from_utf8_lossy(&stderr2).contains("cannot mix legacy"));
}

struct MockDoctorStatusTransport {
    captured: Arc<Mutex<Vec<Value>>>,
    doctor_status_response: Value,
    fallback_search_response: Option<Value>,
}

impl MockDoctorStatusTransport {
    fn new(doctor_status_response: Value, fallback_search_response: Option<Value>) -> Self {
        Self {
            captured: Arc::new(Mutex::new(Vec::new())),
            doctor_status_response,
            fallback_search_response,
        }
    }
}

impl CliTransport for MockDoctorStatusTransport {
    fn connect<'a>(
        &'a self,
        _endpoint: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncTransportStream>, CliError>> {
        let captured = Arc::clone(&self.captured);
        let doctor_resp = self.doctor_status_response.clone();
        let fallback_resp = self.fallback_search_response.clone();
        Box::pin(async move {
            let (client_end, server_end) = tokio::io::duplex(65_536);
            tokio::spawn(async move {
                let (r, mut w) = tokio::io::split(server_end);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let req: Value = serde_json::from_str(&line).unwrap();
                captured.lock().unwrap().push(req.clone());
                let op = req["operation"].as_str().unwrap_or("");
                let resp = match op {
                    "next_doctor_status" => doctor_resp,
                    "next_search" => fallback_resp.unwrap_or_else(
                        || json!({"error": "invalid_request", "detail": "unexpected fallback"}),
                    ),
                    _ => json!({"error": "invalid_request", "detail": "unexpected op"}),
                };
                let mut bytes = serde_json::to_vec(&resp).unwrap();
                bytes.push(b'\n');
                let _ = w.write_all(&bytes).await;
                let _ = w.flush().await;
                // Stream closes immediately after responding (mirrors single-request framing).
            });
            Ok(Box::new(client_end) as Box<dyn AsyncTransportStream>)
        })
    }
}

#[tokio::test]
async fn doctor_parses_next_doctor_status_unpaused_with_autonomous_and_startup_tags() {
    let dir = tempdir().unwrap();
    let transport = MockDoctorStatusTransport::new(
        json!({
            "agent_paused": false,
            "total_vault_count": 4,
            "unlocked_vault_count": 1,
            "startup_retrying_count": 1,
            "vaults": [
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "name": "agent-sandbox",
                    "unlocked": true,
                    "auto_unlock_on_startup": true,
                    "autonomous_sandbox": true,
                    "has_saved_password": true,
                    "startup_unlock_status": "unlocked"
                },
                {
                    "id": "22222222-2222-4222-8222-222222222222",
                    "name": "smb-sandbox",
                    "unlocked": false,
                    "auto_unlock_on_startup": true,
                    "autonomous_sandbox": true,
                    "has_saved_password": true,
                    "startup_unlock_status": "retrying"
                },
                {
                    "id": "33333333-3333-4333-8333-333333333333",
                    "name": "personal",
                    "unlocked": false,
                    "auto_unlock_on_startup": false,
                    "autonomous_sandbox": false,
                    "has_saved_password": false,
                    "startup_unlock_status": "idle"
                },
                {
                    "id": "44444444-4444-4444-8444-444444444444",
                    "name": "broken-vault",
                    "unlocked": false,
                    "auto_unlock_on_startup": true,
                    "autonomous_sandbox": false,
                    "has_saved_password": true,
                    "startup_unlock_status": "failed"
                }
            ]
        }),
        None,
    );

    // 1. JSON mode
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));

    let report: DoctorReport = serde_json::from_slice(&stdout).unwrap();
    assert!(report.broker_reachable);
    assert!(report.broker_error.is_none());
    assert_eq!(report.agent_paused, Some(false));
    assert_eq!(report.total_vault_count, Some(4));
    assert_eq!(report.unlocked_vault_count, 1);
    assert_eq!(report.startup_retrying_count, Some(1));
    assert_eq!(report.vaults.len(), 4);

    assert!(report.vaults[0].auto_unlock_on_startup);
    assert!(report.vaults[0].autonomous_sandbox);
    assert!(report.vaults[0].has_saved_password);
    assert_eq!(
        report.vaults[0].startup_unlock_status.as_deref(),
        Some("unlocked")
    );
    assert_eq!(
        report.vaults[1].startup_unlock_status.as_deref(),
        Some("retrying")
    );
    assert!(!report.vaults[2].auto_unlock_on_startup);
    assert!(!report.vaults[2].autonomous_sandbox);
    assert!(!report.vaults[2].has_saved_password);
    assert_eq!(
        report.vaults[2].startup_unlock_status.as_deref(),
        Some("idle")
    );
    assert_eq!(
        report.vaults[3].startup_unlock_status.as_deref(),
        Some("failed")
    );

    // Only `next_doctor_status` was sent (no fallback to `next_search`).
    {
        let ops: Vec<String> = transport
            .captured
            .lock()
            .unwrap()
            .iter()
            .map(|v| v["operation"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ops, vec!["next_doctor_status"]);
    }

    // 2. Human-readable mode renders clear tags per vault.
    let mut stdout_txt = Vec::new();
    let mut stderr_txt = Vec::new();
    let code2 = run_keeper_agent_with(
        ["keeper-agent", "doctor"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout_txt,
        &mut stderr_txt,
    )
    .await;
    assert_eq!(code2, 0);
    let text = String::from_utf8(stdout_txt).unwrap();
    assert!(text.contains(
        "- agent-sandbox (11111111-1111-4111-8111-111111111111) [unlocked, auto-unlock, AUTONOMOUS]"
    ));
    assert!(text.contains(
        "- smb-sandbox (22222222-2222-4222-8222-222222222222) [locked, auto-unlock, AUTONOMOUS, startup=retrying]"
    ));
    assert!(text.contains("- personal (33333333-3333-4333-8333-333333333333) [locked, manual]"));
    assert!(text.contains(
        "- broken-vault (44444444-4444-4444-8444-444444444444) [locked, auto-unlock, startup=failed]"
    ));
    assert!(text.contains("Startup retrying:  1"));
}

#[tokio::test]
async fn doctor_parses_next_doctor_status_paused_aggregates_without_broker_error() {
    let dir = tempdir().unwrap();
    let transport = MockDoctorStatusTransport::new(
        json!({
            "agent_paused": true,
            "total_vault_count": 3,
            "unlocked_vault_count": 2,
            "startup_retrying_count": 1,
            "vaults": []
        }),
        None,
    );

    // 1. JSON mode
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));

    let report: DoctorReport = serde_json::from_slice(&stdout).unwrap();
    assert!(report.broker_reachable);
    assert!(report.broker_error.is_none());
    assert_eq!(report.agent_paused, Some(true));
    assert_eq!(report.total_vault_count, Some(3));
    assert_eq!(report.unlocked_vault_count, 2);
    assert_eq!(report.startup_retrying_count, Some(1));
    assert!(report.vaults.is_empty());

    // 2. Human-readable mode displays PAUSED summary without treating it as a broker error.
    let mut stdout_txt = Vec::new();
    let mut stderr_txt = Vec::new();
    let code2 = run_keeper_agent_with(
        ["keeper-agent", "doctor"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout_txt,
        &mut stderr_txt,
    )
    .await;
    assert_eq!(code2, 0);
    let text = String::from_utf8(stdout_txt).unwrap();
    assert!(text.contains("Agent access: PAUSED (2/3 vaults unlocked)"));
    assert!(text.contains("Vaults unlocked:   2 / 3"));
    assert!(text.contains("Startup retrying:  1"));
    assert!(!text.contains("Broker notice:"));
}

#[tokio::test]
async fn doctor_surfaces_headless_mode_and_unlocked_session_state() {
    let dir = tempdir().unwrap();
    let transport = MockDoctorStatusTransport::new(
        json!({
            "agent_paused": false,
            "headless_mode": true,
            "total_vault_count": 1,
            "unlocked_vault_count": 1,
            "startup_retrying_count": 0,
            "vaults": [
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "name": "agent-sandbox",
                    "unlocked": true,
                    "auto_unlock_on_startup": true,
                    "autonomous_sandbox": true,
                    "has_saved_password": true,
                    "startup_unlock_status": "unlocked"
                }
            ]
        }),
        None,
    );

    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        "/run/user/1000/keeper/broker.sock",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));

    let report: DoctorReport = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report.headless_mode, Some(true));
    assert_eq!(
        report.session_lock_state,
        "Unlocked (headless daemon; desktop session lock disabled)"
    );

    let mut stdout_txt = Vec::new();
    let mut stderr_txt = Vec::new();
    let code2 = run_keeper_agent_with(
        ["keeper-agent", "doctor"],
        dir.path(),
        "/run/user/1000/keeper/broker.sock",
        &transport,
        &mut stdin,
        &mut stdout_txt,
        &mut stderr_txt,
    )
    .await;
    assert_eq!(code2, 0);
    let text = String::from_utf8(stdout_txt).unwrap();
    assert!(text.contains("Broker mode:       headless daemon"));
    assert!(text
        .contains("Session lock:      Unlocked (headless daemon; desktop session lock disabled)"));
    assert!(!text.contains("15m idle auto-lock enforced"));
}

#[tokio::test]
async fn doctor_falls_back_to_next_search_over_second_connection_for_legacy_broker() {
    let dir = tempdir().unwrap();
    let transport = MockDoctorStatusTransport::new(
        json!({"error": "invalid_request", "detail": "unsupported operation next_doctor_status"}),
        Some(json!({
            "vaults": [
                {"id": "11111111-1111-4111-8111-111111111111", "name": "sandbox", "unlocked": true},
                {"id": "22222222-2222-4222-8222-222222222222", "name": "prod", "unlocked": false}
            ],
            "results": []
        })),
    );

    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));

    // Verify two separate requests were sent: `next_doctor_status`, then `next_search`.
    let ops: Vec<String> = transport
        .captured
        .lock()
        .unwrap()
        .iter()
        .map(|v| v["operation"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ops, vec!["next_doctor_status", "next_search"]);

    let report: DoctorReport = serde_json::from_slice(&stdout).unwrap();
    assert!(report.broker_reachable);
    assert!(report.broker_error.is_none());
    assert_eq!(report.agent_paused, None);
    assert_eq!(report.total_vault_count, Some(2));
    assert_eq!(report.unlocked_vault_count, 1);
    assert_eq!(report.startup_retrying_count, None);
    assert_eq!(report.vaults.len(), 2);
    assert!(!report.vaults[0].auto_unlock_on_startup);
    assert!(!report.vaults[0].autonomous_sandbox);
    assert!(!report.vaults[0].has_saved_password);
    assert_eq!(report.vaults[0].startup_unlock_status, None);

    // Also verify `unsupported_operation` triggers the same fallback cleanly.
    let transport2 = MockDoctorStatusTransport::new(
        json!({"error": "unsupported_operation", "detail": "unknown op"}),
        Some(json!({
            "vaults": [
                {"id": "11111111-1111-4111-8111-111111111111", "name": "sandbox", "unlocked": true}
            ],
            "results": []
        })),
    );
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let code2 = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport2,
        &mut stdin,
        &mut stdout2,
        &mut stderr2,
    )
    .await;
    assert_eq!(code2, 0);
    let ops2: Vec<String> = transport2
        .captured
        .lock()
        .unwrap()
        .iter()
        .map(|v| v["operation"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ops2, vec!["next_doctor_status", "next_search"]);
    let report2: DoctorReport = serde_json::from_slice(&stdout2).unwrap();
    assert_eq!(report2.unlocked_vault_count, 1);

    // Verify backward-compatible deserialization of legacy v0.3.0 DoctorReport JSON.
    let legacy_json = json!({
        "os": "windows",
        "broker_endpoint": r"\\.\pipe\keeper-broker-test",
        "broker_reachable": true,
        "vaults": [
            {"id": "11111111-1111-4111-8111-111111111111", "name": "sandbox", "unlocked": true}
        ],
        "unlocked_vault_count": 1,
        "keyring_backend": "WinCred",
        "session_lock_state": "Unlocked",
        "mcp_configs": {}
    });
    let parsed_legacy: DoctorReport = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(parsed_legacy.agent_paused, None);
    assert_eq!(parsed_legacy.total_vault_count, None);
    assert_eq!(parsed_legacy.unlocked_vault_count, 1);
    assert_eq!(parsed_legacy.startup_retrying_count, None);
    assert!(!parsed_legacy.vaults[0].auto_unlock_on_startup);
    assert!(!parsed_legacy.vaults[0].autonomous_sandbox);
    assert!(!parsed_legacy.vaults[0].has_saved_password);
    assert_eq!(parsed_legacy.vaults[0].startup_unlock_status, None);
}

#[tokio::test]
async fn consumer_pair_is_next_command_and_supports_human_and_json_output() {
    use clap::Parser;
    use keeper_cli::cli::{AgentCommand, KeepassxcAgentArgs};
    use keeper_cli::entrypoint::{KeeperAgentArgs, KeeperAgentCommand};

    let parsed = KeeperAgentArgs::try_parse_from([
        "keeper-agent",
        "consumer",
        "pair",
        "--id",
        "fishtank",
        "--exe",
        "/usr/bin/fishtank",
    ])
    .unwrap();
    match parsed.command {
        KeeperAgentCommand::Agent(ref cmd) => {
            assert!(
                cmd.is_next_command(),
                "AgentCommand::Consumer must be a Keeper Next command"
            );
            assert!(matches!(cmd, AgentCommand::Consumer(_)));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // Also verify `keepassxc-agent` parses `consumer pair`.
    let parsed_legacy = KeepassxcAgentArgs::try_parse_from([
        "keepassxc-agent",
        "consumer",
        "pair",
        "--id",
        "fishtank",
        "--exe",
        "/usr/bin/fishtank",
        "--json",
    ])
    .unwrap();
    assert!(parsed_legacy.command.is_next_command());

    let dir = tempdir().unwrap();
    let transport = MockNextTransport::default();

    // 1. Human-readable output (no --profile required).
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        [
            "keeper-agent",
            "--note",
            "pair fishtank",
            "consumer",
            "pair",
            "--id",
            "fishtank",
            "--exe",
            "/usr/bin/fishtank",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let human = String::from_utf8(stdout).unwrap();
    assert!(human.contains("consumer_id:      fishtank"), "got: {human}");
    assert!(
        human.contains("scope:            autonomous_only"),
        "got: {human}"
    );
    assert!(
        human.contains(r"consumer_pipe:    \\.\pipe\keeper-consumer-S-1-5-21-test"),
        "got: {human}"
    );
    assert!(
        human.contains("consumer_secret:  kpc_cli_secret_value_1234567890"),
        "got: {human}"
    );
    assert!(
        human.contains("allowed_exe_path: /usr/bin/fishtank"),
        "got: {human}"
    );

    // 2. JSON output with `--json` after `pair` AND before `pair`.
    for argv in [
        [
            "keeper-agent",
            "consumer",
            "pair",
            "--id",
            "fishtank",
            "--exe",
            "/usr/bin/fishtank",
            "--json",
        ],
        [
            "keeper-agent",
            "consumer",
            "--json",
            "pair",
            "--id",
            "fishtank",
            "--exe",
            "/usr/bin/fishtank",
        ],
    ] {
        let mut out_json = Vec::new();
        let mut err_json = Vec::new();
        let rc = run_keeper_agent_with(
            argv,
            dir.path(),
            r"\\.\pipe\keeper-broker-test",
            &transport,
            &mut stdin,
            &mut out_json,
            &mut err_json,
        )
        .await;
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err_json));
        let val: Value = serde_json::from_slice(&out_json).unwrap();
        assert_eq!(val["consumer_id"], "fishtank");
        assert_eq!(val["scope"], "autonomous_only");
        assert_eq!(val["consumer_secret"], "kpc_cli_secret_value_1234567890");
        assert_eq!(val["allowed_exe_path"], "/usr/bin/fishtank");
    }

    // 3. Reject empty `--id` / `--exe` with exit code 2 without contacting broker.
    let mut err_empty = Vec::new();
    let mut out_empty = Vec::new();
    let rc_empty = run_keeper_agent_with(
        [
            "keeper-agent",
            "consumer",
            "pair",
            "--id",
            "   ",
            "--exe",
            "/usr/bin/fishtank",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut out_empty,
        &mut err_empty,
    )
    .await;
    assert_eq!(rc_empty, 2);

    // Verify wire request format sent to broker.
    let captured = transport.captured.lock().unwrap();
    assert_eq!(captured.len(), 3);
    assert_eq!(captured[0]["version"], 1);
    assert_eq!(captured[0]["operation"], "next_pair_consumer");
    assert_eq!(captured[0]["consumer_id"], "fishtank");
    assert_eq!(captured[0]["allowed_exe_path"], "/usr/bin/fishtank");
    assert_eq!(captured[0]["context"]["note"], "pair fishtank");
}

#[test]
fn cli_binaries_and_parsers_handle_version_flags() {
    use clap::error::ErrorKind;
    use clap::Parser;
    use keeper_cli::cli::KeepassxcAgentArgs;
    use keeper_cli::entrypoint::KeeperAgentArgs;

    let expected_ver = env!("CARGO_PKG_VERSION");

    for flag in ["--version", "-V"] {
        let err1 = KeeperAgentArgs::try_parse_from(["keeper-agent", flag]).unwrap_err();
        assert_eq!(err1.kind(), ErrorKind::DisplayVersion);
        assert_eq!(
            err1.to_string().trim(),
            format!("keeper-agent {expected_ver}")
        );

        let err2 = KeepassxcAgentArgs::try_parse_from(["keepassxc-agent", flag]).unwrap_err();
        assert_eq!(err2.kind(), ErrorKind::DisplayVersion);
        assert_eq!(
            err2.to_string().trim(),
            format!("keepassxc-agent {expected_ver}")
        );
    }

    for (name, bin_path) in [
        ("keeper-agent", env!("CARGO_BIN_EXE_keeper-agent")),
        ("keepassxc-agent", env!("CARGO_BIN_EXE_keepassxc-agent")),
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
async fn keeper_agent_vault_reload_sends_next_vault_reload_rpc() {
    let dir = tempdir().unwrap();
    let transport = MockNextTransport::default();
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let code = run_keeper_agent_with(
        [
            "keeper-agent",
            "vault",
            "reload",
            "--vault",
            "sandbox",
            "--json",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    let out: Value = serde_json::from_slice(&stdout).expect("json output");
    assert_eq!(out["reloaded_count"], 1);
    assert_eq!(out["vaults"][0]["status"], "reloaded");

    let captured = transport.captured.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0]["operation"], "next_vault_reload");
    assert_eq!(captured[0]["vault"], "sandbox");
    assert_eq!(captured[0]["force"], true);
}

#[tokio::test]
async fn tier1_cli_subcommands_accept_kp_eph_uris() {
    let dir = tempdir().unwrap();
    let transport = MockNextTransport::default();
    let eph_uri = "kp-eph://44444444-4444-4444-8444-444444444444";

    let invocations: Vec<Vec<&str>> = vec![
        vec![
            "keeper-agent",
            "http",
            "POST",
            "https://api.example.com/v1/verify",
            "--uri",
            eph_uri,
            "--auth",
            "bearer",
        ],
        vec![
            "keeper-agent",
            "proxy-run",
            "--secret",
            "OTP_TOKEN=kp-eph://44444444-4444-4444-8444-444444444444",
            "--origin",
            "https://api.example.com",
            "--",
            "curl",
            "https://api.example.com/v1/check",
        ],
        vec![
            "keeper-agent",
            "ref",
            "mint",
            eph_uri,
            "--consumer",
            "fish",
            "--origin",
            "https://dash.example.com",
            "--field",
            "totp",
            "--ttl",
            "120",
        ],
    ];

    for argv in invocations {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keeper_agent_with(
            argv.clone(),
            dir.path(),
            r"\\.\pipe\keeper-broker-test",
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(
            code,
            0,
            "argv={argv:?} failed: {}",
            String::from_utf8_lossy(&stderr)
        );
    }

    let captured = transport.captured.lock().unwrap();
    assert_eq!(captured.len(), 3);
    assert_eq!(captured[0]["operation"], "next_http_request");
    assert_eq!(captured[0]["uri"], eph_uri);
    assert_eq!(captured[1]["operation"], "next_proxy_run");
    assert_eq!(captured[1]["secrets"][0]["uri"], eph_uri);
    assert_eq!(captured[2]["operation"], "next_mint_secret_ref");
    assert_eq!(captured[2]["uri"], eph_uri);
    assert_eq!(captured[2]["field"], "totp");
    assert_eq!(captured[2]["ttl_secs"], 120);
}

#[tokio::test]
async fn tier2_run_rejects_kp_eph_uris_across_env_env_file_file_and_stdin() {
    let dir = tempdir().unwrap();
    let eph_uri = "kp-eph://55555555-5555-4555-8555-555555555555";
    let env_file = dir.path().join(".env.eph");
    std::fs::write(&env_file, format!("TEMP_SECRET={eph_uri}\n")).unwrap();
    let transport = MockNextTransport::default();

    let bad_invocations: Vec<Vec<String>> = vec![
        vec![
            "keeper-agent".into(),
            "run".into(),
            "--env".into(),
            format!("TEMP_SECRET={eph_uri}"),
            "--".into(),
            "psql".into(),
            "-c".into(),
            "select 1".into(),
        ],
        vec![
            "keeper-agent".into(),
            "run".into(),
            "--env-file".into(),
            env_file.to_string_lossy().into_owned(),
            "--".into(),
            "psql".into(),
            "-c".into(),
            "select 1".into(),
        ],
        vec![
            "keeper-agent".into(),
            "run".into(),
            "--file".into(),
            format!("CERT_PATH={eph_uri}"),
            "--".into(),
            "psql".into(),
            "-c".into(),
            "select 1".into(),
        ],
        vec![
            "keeper-agent".into(),
            "run".into(),
            "--stdin".into(),
            eph_uri.into(),
            "--".into(),
            "psql".into(),
            "-c".into(),
            "select 1".into(),
        ],
    ];

    for argv in bad_invocations {
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_keeper_agent_with(
            argv.clone(),
            dir.path(),
            r"\\.\pipe\keeper-broker-test",
            &transport,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(code, 2, "expected exit 2 for argv={argv:?}");
        let err_txt = String::from_utf8_lossy(&stderr);
        assert!(
            err_txt.contains(
                "Ephemeral secrets (kp-eph://) are strictly prohibited in Tier 2 run_command"
            ),
            "missing explicit Tier-2 kp-eph rejection message for argv={argv:?}, stderr={err_txt}"
        );
    }

    assert!(
        transport.captured.lock().unwrap().is_empty(),
        "rejected Tier-2 kp-eph:// calls must never reach the broker"
    );
}

#[tokio::test]
async fn request_credential_and_prompt_ephemeral_cli_parsing_and_dispatch() {
    use clap::Parser;
    use keeper_cli::entrypoint::{
        resolve_env_broker_endpoint, KeeperAgentArgs, KeeperAgentCommand,
    };

    let dir = tempdir().unwrap();
    let transport = MockNextTransport::default();
    let req_uuid = "66666666-6666-4666-8666-666666666666";

    // 1. Parse & verify both commands are zero-profile Keeper Next commands.
    let parsed_cred = KeeperAgentArgs::try_parse_from([
        "keeper-agent",
        "request-credential",
        "--title",
        "Cloud Hosting",
        "--reason",
        "Deploy staging service",
        "--group-path",
        "Business/Hosting",
        "--url",
        "https://api.example.com",
        "--origin",
        "https://api.example.com",
        "--field",
        "username",
        "--field",
        "password",
        "--field",
        "totp",
        "--vault",
        "sandbox",
        "--wait-timeout",
        "240",
        "--request-id",
        req_uuid,
        "--json",
    ])
    .unwrap();
    match parsed_cred.command {
        KeeperAgentCommand::Agent(ref cmd) => assert!(cmd.is_next_command()),
        _ => panic!("expected Agent subcommand"),
    }

    let parsed_eph = KeeperAgentArgs::try_parse_from([
        "keeper-agent",
        "prompt-ephemeral",
        "--title",
        "Authenticator Code",
        "--reason",
        "Complete staging 2FA",
        "--kind",
        "otp",
        "--origin",
        "https://dash.example.com",
        "--consumer",
        "fish",
        "--wait-timeout",
        "180",
        "--request-id",
        req_uuid,
        "--json",
    ])
    .unwrap();
    match parsed_eph.command {
        KeeperAgentCommand::Agent(ref cmd) => assert!(cmd.is_next_command()),
        _ => panic!("expected Agent subcommand"),
    }

    // Invalid --kind is rejected by clap.
    assert!(KeeperAgentArgs::try_parse_from([
        "keeper-agent",
        "prompt-ephemeral",
        "--title",
        "Bad",
        "--reason",
        "Bad",
        "--kind",
        "ssh_key",
        "--origin",
        "https://dash.example.com",
    ])
    .is_err());

    // 2. Dispatch request-credential over mock transport.
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout1 = Vec::new();
    let mut stderr1 = Vec::new();
    let rc1 = run_keeper_agent_with(
        [
            "keeper-agent",
            "request-credential",
            "--title",
            "Cloud Hosting",
            "--reason",
            "Deploy staging service",
            "--group-path",
            "Business/Hosting",
            "--url",
            "https://api.example.com",
            "--origin",
            "https://api.example.com",
            "--field",
            "username",
            "--field",
            "password",
            "--vault",
            "sandbox",
            "--wait-timeout",
            "240",
            "--request-id",
            req_uuid,
            "--json",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout1,
        &mut stderr1,
    )
    .await;
    assert_eq!(rc1, 0, "stderr1={}", String::from_utf8_lossy(&stderr1));
    let out1: Value = serde_json::from_slice(&stdout1).unwrap();
    assert_eq!(out1["status"], "approved");
    assert_eq!(out1["group_path"], "Business/Hosting");

    // Missing both --url and --origin fails with exit code 2.
    let mut stdout_bad = Vec::new();
    let mut stderr_bad = Vec::new();
    let rc_bad = run_keeper_agent_with(
        [
            "keeper-agent",
            "request-credential",
            "--title",
            "Missing Origin",
            "--reason",
            "Need origin",
            "--group-path",
            "Business",
            "--field",
            "password",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout_bad,
        &mut stderr_bad,
    )
    .await;
    assert_eq!(rc_bad, 2);

    // 3. Dispatch prompt-ephemeral over mock transport.
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let rc2 = run_keeper_agent_with(
        [
            "keeper-agent",
            "prompt-ephemeral",
            "--title",
            "Authenticator Code",
            "--reason",
            "Complete staging 2FA",
            "--kind",
            "otp",
            "--origin",
            "https://dash.example.com",
            "--consumer",
            "fish",
            "--wait-timeout",
            "180",
            "--request-id",
            req_uuid,
            "--json",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout2,
        &mut stderr2,
    )
    .await;
    assert_eq!(rc2, 0, "stderr2={}", String::from_utf8_lossy(&stderr2));
    let out2: Value = serde_json::from_slice(&stdout2).unwrap();
    assert_eq!(out2["status"], "approved");
    assert_eq!(
        out2["ephemeral_ref"],
        "kp-eph://33333333-3333-4333-8333-333333333333"
    );

    let captured = transport.captured.lock().unwrap();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0]["operation"], "next_request_vault_credential");
    assert_eq!(captured[0]["group_path"], "Business/Hosting");
    assert_eq!(captured[0]["fields"], json!(["username", "password"]));
    assert_eq!(captured[0]["vault"], "sandbox");
    assert_eq!(captured[0]["wait_timeout_sec"], 240);
    assert_eq!(captured[0]["request_id"], req_uuid);
    assert_eq!(captured[1]["operation"], "next_prompt_ephemeral_secret");
    assert_eq!(captured[1]["kind"], "otp");
    assert_eq!(captured[1]["consumer_id"], "fish");
    assert_eq!(captured[1]["wait_timeout_sec"], 180);
    assert_eq!(captured[1]["request_id"], req_uuid);

    // 4. Verify env broker endpoint override priority:
    //    KEEPASSXC_AGENT_PIPE > KEEPASSXC_AGENT_SOCKET > KEEPER_BROKER_PIPE.
    let p1 = resolve_env_broker_endpoint(|k| match k {
        "KEEPASSXC_AGENT_PIPE" => Some(r"\\.\pipe\test-pipe".into()),
        "KEEPASSXC_AGENT_SOCKET" => Some("/tmp/test.sock".into()),
        "KEEPER_BROKER_PIPE" => Some(r"\\.\pipe\fallback".into()),
        _ => None,
    });
    assert_eq!(p1.as_deref(), Some(r"\\.\pipe\test-pipe"));

    let p2 = resolve_env_broker_endpoint(|k| match k {
        "KEEPASSXC_AGENT_PIPE" => Some("   ".into()),
        "KEEPASSXC_AGENT_SOCKET" => Some("/tmp/test.sock".into()),
        "KEEPER_BROKER_PIPE" => Some(r"\\.\pipe\fallback".into()),
        _ => None,
    });
    assert_eq!(p2.as_deref(), Some("/tmp/test.sock"));

    let p3 = resolve_env_broker_endpoint(|k| match k {
        "KEEPER_BROKER_PIPE" => Some(r"\\.\pipe\fallback".into()),
        _ => None,
    });
    assert_eq!(p3.as_deref(), Some(r"\\.\pipe\fallback"));

    let p4 = resolve_env_broker_endpoint(|_| None);
    assert_eq!(p4, None);
}

#[tokio::test]
async fn target_user_cli_flags_validation_and_human_output_for_owner_prompts() {
    use clap::Parser;
    use keeper_cli::cli::AgentCommand;
    use keeper_cli::entrypoint::{KeeperAgentArgs, KeeperAgentCommand};

    let dir = tempdir().unwrap();
    let transport = MockNextTransport::default();

    // 1. Both `--target-user` and `--user` alias parse on request-credential & prompt-ephemeral.
    let parsed_cred_long = KeeperAgentArgs::try_parse_from([
        "keeper-agent",
        "request-credential",
        "--title",
        "Cloud Hosting",
        "--reason",
        "Deploy staging service",
        "--group-path",
        "Business/Hosting",
        "--url",
        "https://api.example.com",
        "--field",
        "password",
        "--target-user",
        "alice",
    ])
    .unwrap();
    match parsed_cred_long.command {
        KeeperAgentCommand::Agent(AgentCommand::RequestCredential(args)) => {
            assert_eq!(args.target_user.as_deref(), Some("alice"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed_cred_alias = KeeperAgentArgs::try_parse_from([
        "keeper-agent",
        "request-credential",
        "--title",
        "Cloud Hosting",
        "--reason",
        "Deploy staging service",
        "--group-path",
        "Business/Hosting",
        "--url",
        "https://api.example.com",
        "--field",
        "password",
        "--user",
        "bob",
    ])
    .unwrap();
    match parsed_cred_alias.command {
        KeeperAgentCommand::Agent(AgentCommand::RequestCredential(args)) => {
            assert_eq!(args.target_user.as_deref(), Some("bob"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed_eph_alias = KeeperAgentArgs::try_parse_from([
        "keeper-agent",
        "prompt-ephemeral",
        "--title",
        "2FA Code",
        "--reason",
        "Sign in to staging",
        "--kind",
        "otp",
        "--origin",
        "https://dash.example.com",
        "--user",
        "alice",
    ])
    .unwrap();
    match parsed_eph_alias.command {
        KeeperAgentCommand::Agent(AgentCommand::PromptEphemeral(args)) => {
            assert_eq!(args.target_user.as_deref(), Some("alice"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // 2. Reject URLs and invalid aliases with exit code 2 before contacting broker.
    let mut stdin = Cursor::new(Vec::<u8>::new());
    for bad_alias in [
        "https://192.168.50.10:18444",
        "http://alice.local",
        "alice bob",
        "alice:18444",
        "",
    ] {
        let mut out_c = Vec::new();
        let mut err_c = Vec::new();
        let rc_c = run_keeper_agent_with(
            [
                "keeper-agent",
                "request-credential",
                "--title",
                "Cloud Hosting",
                "--reason",
                "Deploy staging service",
                "--group-path",
                "Business/Hosting",
                "--url",
                "https://api.example.com",
                "--field",
                "password",
                "--target-user",
                bad_alias,
            ],
            dir.path(),
            r"\\.\pipe\keeper-broker-test",
            &transport,
            &mut stdin,
            &mut out_c,
            &mut err_c,
        )
        .await;
        assert_eq!(rc_c, 2, "expected exit 2 for bad_alias={bad_alias}");
        assert!(
            String::from_utf8_lossy(&err_c).contains("--target-user"),
            "stderr={}",
            String::from_utf8_lossy(&err_c)
        );

        let mut out_e = Vec::new();
        let mut err_e = Vec::new();
        let rc_e = run_keeper_agent_with(
            [
                "keeper-agent",
                "prompt-ephemeral",
                "--title",
                "2FA Code",
                "--reason",
                "Sign in to staging",
                "--kind",
                "otp",
                "--origin",
                "https://dash.example.com",
                "--user",
                bad_alias,
            ],
            dir.path(),
            r"\\.\pipe\keeper-broker-test",
            &transport,
            &mut stdin,
            &mut out_e,
            &mut err_e,
        )
        .await;
        assert_eq!(rc_e, 2, "expected exit 2 for bad_alias={bad_alias}");
        assert!(
            String::from_utf8_lossy(&err_e).contains("--target-user"),
            "stderr={}",
            String::from_utf8_lossy(&err_e)
        );
    }
    assert!(
        transport.captured.lock().unwrap().is_empty(),
        "invalid --target-user must never reach the broker"
    );

    // 3. Human-readable output prints `Routed to: <alias>` and `Fallback notice: ...` cleanly.
    let mut out1 = Vec::new();
    let mut err1 = Vec::new();
    let rc1 = run_keeper_agent_with(
        [
            "keeper-agent",
            "request-credential",
            "--title",
            "Cloud Hosting",
            "--reason",
            "Deploy staging service",
            "--group-path",
            "Business/Hosting",
            "--url",
            "https://api.example.com",
            "--field",
            "username",
            "--field",
            "password",
            "--target-user",
            "Fallback-User",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut out1,
        &mut err1,
    )
    .await;
    assert_eq!(rc1, 0, "stderr1={}", String::from_utf8_lossy(&err1));
    let text1 = String::from_utf8(out1).unwrap();
    assert!(text1.contains("Status: approved"), "got: {text1}");
    assert!(text1.contains("Routed to: fallback-user"), "got: {text1}");
    assert!(
        text1.contains(
            "Fallback notice: Remote user 'fallback-user' is offline; fell back to local prompt."
        ),
        "got: {text1}"
    );
    assert!(text1.contains("URI: kp://id/"), "got: {text1}");

    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let rc2 = run_keeper_agent_with(
        [
            "keeper-agent",
            "prompt-ephemeral",
            "--title",
            "2FA Code",
            "--reason",
            "Sign in to staging",
            "--kind",
            "otp",
            "--origin",
            "https://dash.example.com",
            "--user",
            "Alice",
        ],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut out2,
        &mut err2,
    )
    .await;
    assert_eq!(rc2, 0, "stderr2={}", String::from_utf8_lossy(&err2));
    let text2 = String::from_utf8(out2).unwrap();
    assert!(text2.contains("Status: approved"), "got: {text2}");
    assert!(text2.contains("Routed to: alice"), "got: {text2}");
    assert!(!text2.contains("Fallback notice:"), "got: {text2}");
    assert!(
        text2.contains("Ephemeral Ref: kp-eph://33333333-3333-4333-8333-333333333333"),
        "got: {text2}"
    );

    let captured = transport.captured.lock().unwrap();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0]["target_user"], "fallback-user");
    assert_eq!(captured[1]["target_user"], "alice");
}

#[tokio::test]
async fn doctor_parses_and_renders_remote_user_prompts_without_leaking_secrets() {
    let dir = tempdir().unwrap();
    let transport = MockDoctorStatusTransport::new(
        json!({
            "agent_paused": false,
            "headless_mode": false,
            "total_vault_count": 1,
            "unlocked_vault_count": 1,
            "startup_retrying_count": 0,
            "vaults": [
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "name": "sandbox",
                    "unlocked": true,
                    "auto_unlock_on_startup": true,
                    "autonomous_sandbox": true,
                    "has_saved_password": true,
                    "startup_unlock_status": "unlocked"
                }
            ],
            "remote_users": ["alice", "bob"],
            "default_target_user": "alice",
            "remote_receiver": {
                "enabled": true,
                "running": true,
                "paused": false,
                "bind_addr": "192.168.50.10:18444",
                "owner_label": "alice",
                "pairing_count": 2,
                "token": "kp_rt_should_never_appear_in_doctor_output"
            }
        }),
        None,
    );

    // 1. JSON mode populates remote fields and drops any unexpected secret fields.
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));
    let json_text = String::from_utf8(stdout.clone()).unwrap();
    assert!(
        !json_text.contains("kp_rt_should_never_appear_in_doctor_output"),
        "doctor JSON must never include tokens"
    );

    let report: DoctorReport = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report.remote_users, vec!["alice", "bob"]);
    assert_eq!(report.default_target_user.as_deref(), Some("alice"));
    let rx = report
        .remote_receiver
        .as_ref()
        .expect("remote_receiver present");
    assert!(rx.enabled);
    assert!(rx.running);
    assert_eq!(rx.paused, Some(false));
    assert_eq!(rx.bind_addr.as_deref(), Some("192.168.50.10:18444"));
    assert_eq!(rx.owner_label.as_deref(), Some("alice"));
    assert_eq!(rx.pairing_count, Some(2));

    // 2. Human-readable output includes concise Remote User Prompts section with zero secrets.
    let mut stdout_txt = Vec::new();
    let mut stderr_txt = Vec::new();
    let code2 = run_keeper_agent_with(
        ["keeper-agent", "doctor"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout_txt,
        &mut stderr_txt,
    )
    .await;
    assert_eq!(code2, 0);
    let text = String::from_utf8(stdout_txt).unwrap();
    assert!(text.contains("Remote User Prompts:"), "got: {text}");
    assert!(text.contains("Paired users:    alice, bob"), "got: {text}");
    assert!(text.contains("Default target:  alice"), "got: {text}");
    assert!(
        text.contains(
            "Receiver:        running, bind=192.168.50.10:18444, owner=alice, pairings=2"
        ),
        "got: {text}"
    );
    assert!(!text.contains("kp_rt_should_never_appear_in_doctor_output"));

    // 3. Backward-compatible deserialization of DoctorReport JSON without remote fields.
    let legacy_json = json!({
        "os": "linux",
        "broker_endpoint": "/run/user/1000/keeper/broker.sock",
        "broker_reachable": true,
        "vaults": [],
        "unlocked_vault_count": 0,
        "keyring_backend": "oo7",
        "session_lock_state": "Unlocked",
        "mcp_configs": {}
    });
    let parsed_legacy: DoctorReport = serde_json::from_value(legacy_json).unwrap();
    assert!(parsed_legacy.remote_users.is_empty());
    assert_eq!(parsed_legacy.default_target_user, None);
    assert_eq!(parsed_legacy.remote_receiver, None);
}

#[tokio::test]
async fn doctor_parses_broker_object_shaped_remote_users_payload() {
    let dir = tempdir().unwrap();
    // Exact JSON shape emitted by keeper-broker's `handle_next_doctor_status`.
    let transport = MockDoctorStatusTransport::new(
        json!({
            "agent_paused": false,
            "headless_mode": true,
            "unlocked_vault_count": 1,
            "total_vault_count": 1,
            "startup_retrying_count": 0,
            "vaults": [
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "name": "sandbox",
                    "unlocked": true,
                    "auto_unlock_on_startup": true,
                    "autonomous_sandbox": true,
                    "has_saved_password": true,
                    "startup_unlock_status": "unlocked"
                }
            ],
            "remote_users": {
                "aliases": ["alice"],
                "default_target_user": "alice"
            },
            "remote_receiver": {
                "enabled": true,
                "running": true,
                "paused": false,
                "owner_label": "alice",
                "bind_addr": "192.168.50.10:17435",
                "advertise_host": "192.168.50.10",
                "port": 17435,
                "allow_loopback": false,
                "pairing_count": 1
            }
        }),
        None,
    );

    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_keeper_agent_with(
        ["keeper-agent", "doctor", "--json"],
        dir.path(),
        r"\\.\pipe\keeper-broker-test",
        &transport,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
    .await;
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&stderr));

    let report: DoctorReport = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report.remote_users, vec!["alice"]);
    assert_eq!(report.default_target_user.as_deref(), Some("alice"));
    let rx = report
        .remote_receiver
        .as_ref()
        .expect("remote_receiver present");
    assert!(rx.enabled);
    assert!(rx.running);
    assert_eq!(rx.bind_addr.as_deref(), Some("192.168.50.10:17435"));
    assert_eq!(rx.owner_label.as_deref(), Some("alice"));
    assert_eq!(rx.pairing_count, Some(1));
}
