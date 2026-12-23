//! Ergonomic Keeper Next CLI subcommands (`search`, `proxy-run`, `run`, `http`, `resolve --check`,
//! `ref mint`, `consumer pair`, `rules list/revoke`) and `keeper doctor` diagnostics + cross-OS MCP config generator.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Args, Subcommand, ValueEnum};
use keeper_core::protocol::{encode_ndjson_frame, CLIENT_TIMEOUT, PROTOCOL_VERSION};
use keeper_core::remote::validate_remote_alias;
use keeper_core::uri::{
    validate_credential_field_name, validate_group_path, validate_prompt_origin, SecretUri,
    Tier1SecretUri, KP_EPH_URI_SCHEME,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::cli::CliRuntimeConfig;
use crate::transport::{send_broker_request, CliError, CliTransport};

/// Client RPC timeout for interactive owner prompts (`request-credential` & `prompt-ephemeral`):
/// max broker wait (`300s`) + `30s` headroom.
pub const OWNER_PROMPT_CLIENT_TIMEOUT_SECS: u64 = 330;

/// `search [query]` — zero-approval catalog search returning `kp://` and `kp://id/...` URIs.
#[derive(Debug, Clone, Args)]
pub struct SearchArgs {
    /// Optional substring query matching vault, group path, title, URL, or URI.
    pub query: Option<String>,
    /// Optional vault name or UUID filter.
    #[arg(long)]
    pub vault: Option<String>,
    /// Emit compact NDJSON output.
    #[arg(long)]
    pub json: bool,
}

/// `proxy-run --secret VAR=kp://... [--origin ...] -- <cmd...>` — Tier 1 placeholder MITM proxy.
#[derive(Debug, Clone, Args)]
pub struct ProxyRunArgs {
    /// Secret mapping `VAR=kp://...` or `VAR=kp-eph://<uuid>` (repeatable). Real secret NEVER enters the child process.
    #[arg(long = "secret", value_name = "VAR=URI", required = true)]
    pub secrets: Vec<String>,
    /// Approved target origin (`https://host[:port]` or localhost `http://...`, repeatable).
    #[arg(long = "origin", value_name = "ORIGIN")]
    pub origins: Vec<String>,
    /// Optional pinned leaf certificate SHA-256 hex fingerprint.
    #[arg(long = "cert-sha256")]
    pub cert_sha256: Option<String>,
    /// Working directory for the child process.
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// Child process timeout in seconds (default 60, max 300).
    #[arg(long)]
    pub timeout: Option<i64>,
    /// Optional JIT approval request UUID to attach/retry without duplicating prompts.
    #[arg(long = "request-id")]
    pub request_id: Option<String>,
    /// Optional bounded JIT wait timeout in seconds (default 45).
    #[arg(long = "wait-timeout")]
    pub wait_timeout: Option<i64>,
    /// Emit JSON output.
    #[arg(long)]
    pub json: bool,
    /// Command and arguments to execute (after `--`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
    pub command: Vec<String>,
}

/// `http <METHOD> <URL> --uri kp://...` — Tier 1 single-call HTTPS request with response scrubbing.
#[derive(Debug, Clone, Args)]
pub struct HttpArgs {
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`).
    pub method: String,
    /// Target URL (`https://...` or explicitly approved localhost `http://...`).
    pub url: String,
    /// Canonical `kp://`, `kp://id/...`, or single-use `kp-eph://<uuid>` secret URI.
    #[arg(long, required = true)]
    pub uri: String,
    /// Authentication mode (`bearer`, `basic`, `template`, `none`).
    #[arg(long, default_value = "bearer")]
    pub auth: String,
    /// Optional HTTP header `Key: Value` (repeatable).
    #[arg(long = "header", value_name = "K:V")]
    pub headers: Vec<String>,
    /// Optional JSON request body string (sets `Content-Type: application/json`).
    #[arg(long = "json", value_name = "JSON")]
    pub json_body: Option<String>,
    /// Optional raw string request body.
    #[arg(long = "body")]
    pub body: Option<String>,
    /// Optional pinned leaf certificate SHA-256 hex fingerprint.
    #[arg(long = "cert-sha256")]
    pub cert_sha256: Option<String>,
    /// Opt-in redirect following (strips auth/cookie headers and re-validates every hop).
    #[arg(long = "allow-redirects")]
    pub allow_redirects: bool,
    /// Request timeout in seconds (default 30, max 120).
    #[arg(long)]
    pub timeout: Option<i64>,
    /// Optional JIT approval request UUID.
    #[arg(long = "request-id")]
    pub request_id: Option<String>,
    /// Optional bounded JIT wait timeout in seconds (default 45).
    #[arg(long = "wait-timeout")]
    pub wait_timeout: Option<i64>,
}

/// `resolve --check kp://...` — verify unlock & URI resolution without returning secret bytes.
#[derive(Debug, Clone, Args)]
pub struct ResolveArgs {
    /// Verify that the URI resolves and the requested field exists without printing secrets.
    #[arg(long, required = true)]
    pub check: bool,
    /// Canonical `kp://` or `kp://id/...` URI to verify.
    pub uri: String,
    /// Emit compact JSON output.
    #[arg(long)]
    pub json: bool,
}

/// `ref` subcommands (`ref mint`).
#[derive(Debug, Clone, Subcommand)]
pub enum RefCommand {
    /// Mint a single-use consumer-isolated opaque `kpref_...` token.
    Mint(RefMintArgs),
}

/// `ref mint <kp://...|kp-eph://...> --consumer <id> --origin <origin> [--field password|totp] [--ttl 300]` arguments.
#[derive(Debug, Clone, Args)]
pub struct RefMintArgs {
    /// Canonical `kp://`, `kp://id/...`, or single-use `kp-eph://<uuid>` secret URI.
    pub uri: String,
    /// Target out-of-band consumer identifier.
    #[arg(long, required = true)]
    pub consumer: String,
    /// Approved target origin bound to this `secretRef`.
    #[arg(long, required = true)]
    pub origin: String,
    /// Optional field label (`password` or `totp`) for `kp-eph://` redemption.
    #[arg(long)]
    pub field: Option<String>,
    /// TTL in seconds (default 300, max 600).
    #[arg(long, default_value_t = 300)]
    pub ttl: i64,
    /// Optional JIT approval request UUID.
    #[arg(long = "request-id")]
    pub request_id: Option<String>,
    /// Optional bounded JIT wait timeout in seconds (default 45).
    #[arg(long = "wait-timeout")]
    pub wait_timeout: Option<i64>,
    /// Emit compact JSON output.
    #[arg(long)]
    pub json: bool,
}

/// `request-credential` — ask the owner to save a new permanent account credential to `.kdbx`.
#[derive(Debug, Clone, Args)]
pub struct RequestCredentialArgs {
    /// Short human-readable title for the new KeePass entry.
    #[arg(long, required = true)]
    pub title: String,
    /// Clear explanation shown to the owner describing why this credential is needed.
    #[arg(long, required = true)]
    pub reason: String,
    /// Target KeePass folder path separated by `/` (1..=8 segments, e.g. `Business/Hosting`).
    #[arg(long = "group-path", required = true)]
    pub group_path: String,
    /// Optional login or API URL (at least one of `--url` or `--origin` is required).
    #[arg(long)]
    pub url: Option<String>,
    /// Approved target origin saved to `keeper.origins` (repeatable; at least one of `--url` or `--origin` is required).
    #[arg(long = "origin", value_name = "ORIGIN")]
    pub origins: Vec<String>,
    /// Field to collect from the owner (repeatable; e.g. `username`, `password`, `token`, `totp`, `url`, `notes`, or custom lowercase key).
    #[arg(long = "field", value_name = "FIELD", required = true)]
    pub fields: Vec<String>,
    /// Optional target vault UUID or display name.
    #[arg(long)]
    pub vault: Option<String>,
    /// Optional bounded wait timeout in seconds (default 180, max 300; pass 0 for non-blocking).
    #[arg(long = "wait-timeout", value_name = "SEC")]
    pub wait_timeout: Option<i64>,
    /// Optional pending owner prompt request UUID for caller-bound idempotent re-attach.
    #[arg(long = "request-id", value_name = "UUID")]
    pub request_id: Option<String>,
    /// Optional paired remote user alias (e.g. `alice`) to ping over private LAN/Tailscale instead of prompting locally.
    #[arg(long = "target-user", alias = "user", value_name = "ALIAS")]
    pub target_user: Option<String>,
    /// Emit compact JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Ephemeral one-time secret kind accepted by `prompt-ephemeral --kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum EphemeralKindArg {
    Otp,
    Password,
    Token,
}

impl EphemeralKindArg {
    /// Wire kind string sent to `next_prompt_ephemeral_secret`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Otp => "otp",
            Self::Password => "password",
            Self::Token => "token",
        }
    }
}

/// `prompt-ephemeral` — ask the owner for a RAM-only single-use `kp-eph://<uuid>` secret.
#[derive(Debug, Clone, Args)]
pub struct PromptEphemeralArgs {
    /// Short human-readable prompt title shown to the owner.
    #[arg(long, required = true)]
    pub title: String,
    /// Clear explanation shown to the owner describing why this one-time secret is needed.
    #[arg(long, required = true)]
    pub reason: String,
    /// Type of one-time secret requested (`otp`, `password`, or `token`).
    #[arg(long, value_enum, required = true)]
    pub kind: EphemeralKindArg,
    /// Approved target origin pinning where `kp-eph://` may be consumed (repeatable).
    #[arg(long = "origin", value_name = "ORIGIN", required = true)]
    pub origins: Vec<String>,
    /// Optional out-of-band consumer ID (for example `fish`) pinning `ref mint` redemption.
    #[arg(long = "consumer", value_name = "CONSUMER")]
    pub consumer: Option<String>,
    /// Optional bounded wait timeout in seconds (default 180, max 300; pass 0 for non-blocking).
    #[arg(long = "wait-timeout", value_name = "SEC")]
    pub wait_timeout: Option<i64>,
    /// Optional pending owner prompt request UUID for caller-bound idempotent re-attach.
    #[arg(long = "request-id", value_name = "UUID")]
    pub request_id: Option<String>,
    /// Optional paired remote user alias (e.g. `alice`) to ping over private LAN/Tailscale instead of prompting locally.
    #[arg(long = "target-user", alias = "user", value_name = "ALIAS")]
    pub target_user: Option<String>,
    /// Emit compact JSON output.
    #[arg(long)]
    pub json: bool,
}

/// `consumer` subcommand wrapper (`consumer pair`).
#[derive(Debug, Clone, Args)]
pub struct ConsumerArgs {
    /// Emit compact JSON output.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: ConsumerCommand,
}

/// `consumer` subcommands (`consumer pair`).
#[derive(Debug, Clone, Subcommand)]
pub enum ConsumerCommand {
    /// Pair an `autonomous_only` consumer without GUI prompts (requires Autonomous Sandbox Mode).
    Pair {
        /// Unique consumer identifier (for example `fishtank`).
        #[arg(long)]
        id: String,
        /// Absolute executable path of the local consumer binary under a trusted install root.
        #[arg(long)]
        exe: String,
    },
}

/// `rules` subcommands (`rules list`, `rules revoke <id>`).
#[derive(Debug, Clone, Subcommand)]
pub enum RulesCommand {
    /// List saved rules and active session grant count.
    List(RulesListArgs),
    /// Revoke a saved rule by UUID.
    Revoke(RulesRevokeArgs),
}

/// `rules list` arguments.
#[derive(Debug, Clone, Args)]
pub struct RulesListArgs {
    /// Emit compact JSON output.
    #[arg(long)]
    pub json: bool,
}

/// `rules revoke <id>` arguments.
#[derive(Debug, Clone, Args)]
pub struct RulesRevokeArgs {
    /// Saved rule UUID to revoke.
    pub id: String,
    /// Emit compact JSON output.
    #[arg(long)]
    pub json: bool,
}

/// `vault` subcommands (`vault reload`).
#[derive(Debug, Clone, Subcommand)]
pub enum VaultCommand {
    /// Check unlocked vaults for external `.kdbx` modifications and reload them in place.
    Reload(VaultReloadArgs),
}

/// `vault reload [--vault <NAME_OR_UUID>] [--json]` arguments.
#[derive(Debug, Clone, Args)]
pub struct VaultReloadArgs {
    /// Optional vault name or UUID filter (defaults to all unlocked vaults).
    #[arg(long)]
    pub vault: Option<String>,
    /// Emit compact JSON output.
    #[arg(long)]
    pub json: bool,
}

/// `doctor` — local diagnostics & ready-to-paste MCP JSON config for Windows/Ubuntu/Arch.
#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Emit structured JSON report instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Vault status row reported by [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorVaultStatus {
    pub id: String,
    pub name: String,
    pub unlocked: bool,
    #[serde(default)]
    pub auto_unlock_on_startup: bool,
    #[serde(default)]
    pub autonomous_sandbox: bool,
    #[serde(default)]
    pub has_saved_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_unlock_status: Option<String>,
}

/// Non-secret Remote Prompt Receiver summary reported by [`DoctorReport`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DoctorRemoteReceiverStatus {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_count: Option<usize>,
}

/// Structured diagnostics report emitted by `keeper doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub os: String,
    pub broker_endpoint: String,
    pub broker_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_paused: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headless_mode: Option<bool>,
    pub vaults: Vec<DoctorVaultStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_vault_count: Option<usize>,
    #[serde(default)]
    pub unlocked_vault_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_retrying_count: Option<usize>,
    #[serde(default)]
    pub remote_users: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_target_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_receiver: Option<DoctorRemoteReceiverStatus>,
    pub keyring_backend: String,
    pub session_lock_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle_path: Option<String>,
    pub mcp_configs: BTreeMap<String, Value>,
}

fn validate_cli_env_var(var: &str, flag: &str) -> Result<(), CliError> {
    if var.is_empty()
        || var.len() > 64
        || !(var.as_bytes()[0].is_ascii_alphabetic() || var.as_bytes()[0] == b'_')
        || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CliError::Usage(format!(
            "Invalid environment variable name '{var}' in {flag}."
        )));
    }
    Ok(())
}

/// Parses `VAR=kp://...` pairs for Tier 2 `--env`, `--env-file`, and `--file` (strictly rejecting `kp-eph://`).
pub fn parse_var_uri_pair(raw: &str, flag: &str) -> Result<(String, String), CliError> {
    let Some((var_raw, uri_raw)) = raw.split_once('=') else {
        return Err(CliError::Usage(format!(
            "Invalid {flag} argument '{raw}': expected VAR=kp://..."
        )));
    };
    let var = var_raw.trim();
    let uri = uri_raw.trim();
    validate_cli_env_var(var, flag)?;
    if uri.to_ascii_lowercase().starts_with(KP_EPH_URI_SCHEME) {
        return Err(CliError::Usage(format!(
            "Ephemeral secrets (kp-eph://) are strictly prohibited in Tier 2 run_command (in {flag})."
        )));
    }
    SecretUri::parse(uri)
        .map_err(|e| CliError::Usage(format!("Invalid kp:// URI in {flag} '{raw}': {e}")))?;
    Ok((var.to_owned(), uri.to_owned()))
}

/// Parses `VAR=kp://...` or `VAR=kp-eph://<uuid>` pairs for Tier 1 `proxy-run --secret`.
pub fn parse_tier1_var_uri_pair(raw: &str, flag: &str) -> Result<(String, String), CliError> {
    let Some((var_raw, uri_raw)) = raw.split_once('=') else {
        return Err(CliError::Usage(format!(
            "Invalid {flag} argument '{raw}': expected VAR=kp://... or VAR=kp-eph://<uuid>"
        )));
    };
    let var = var_raw.trim();
    let uri = uri_raw.trim();
    validate_cli_env_var(var, flag)?;
    Tier1SecretUri::parse(uri).map_err(|e| {
        CliError::Usage(format!(
            "Invalid kp:// or kp-eph:// URI in {flag} '{raw}': {e}"
        ))
    })?;
    Ok((var.to_owned(), uri.to_owned()))
}

/// Parses a `--env-file` template file (`KEY=kp://...` lines, ignoring blank & `#` comments,
/// and stripping matching surrounding single/double quotes around the URI value).
pub fn parse_env_file_lines(contents: &str) -> Result<Vec<(String, String)>, CliError> {
    let mut out = Vec::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let flag = format!("--env-file line {}", idx + 1);
        let Some((var_raw, uri_raw)) = line.split_once('=') else {
            return Err(CliError::Usage(format!(
                "Invalid {flag} argument '{line}': expected VAR=kp://..."
            )));
        };
        let mut val = uri_raw.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        let reconstructed = format!("{}={}", var_raw.trim(), val);
        let (var, uri) = parse_var_uri_pair(&reconstructed, &flag)?;
        out.push((var, uri));
    }
    Ok(out)
}

fn parse_header_pair(raw: &str) -> Result<(String, String), CliError> {
    let Some((k, v)) = raw.split_once(':') else {
        return Err(CliError::Usage(format!(
            "Invalid --header '{raw}': expected 'Key: Value'."
        )));
    };
    let key = k.trim();
    if key.is_empty() {
        return Err(CliError::Usage(format!(
            "Empty header name in --header '{raw}'."
        )));
    }
    Ok((key.to_owned(), v.trim().to_owned()))
}

fn strip_leading_double_dash(cmd: &[String]) -> Vec<String> {
    if cmd.first().map(String::as_str) == Some("--") {
        cmd[1..].to_vec()
    } else {
        cmd.to_vec()
    }
}

fn attach_optional_context(payload: &mut Map<String, Value>, config: &CliRuntimeConfig) {
    let mut ctx = Map::new();
    if let Some(ref m) = config.context.model {
        ctx.insert("model".to_owned(), Value::String(m.clone()));
    }
    if let Some(ref c) = config.context.chat {
        ctx.insert("chat".to_owned(), Value::String(c.clone()));
    }
    if let Some(ref cid) = config.context.chat_id {
        ctx.insert("chat_id".to_owned(), Value::String(cid.clone()));
    }
    if let Some(ref n) = config.context.note {
        ctx.insert("note".to_owned(), Value::String(n.clone()));
    }
    if !ctx.is_empty() {
        payload.insert("context".to_owned(), Value::Object(ctx));
    }
}

fn write_json_line(stdout: &mut dyn Write, val: &Value) -> Result<(), CliError> {
    let bytes = encode_ndjson_frame(val, usize::MAX)
        .map_err(|e| CliError::Usage(format!("Failed encoding JSON output: {e}")))?;
    stdout
        .write_all(&bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| CliError::Usage(format!("Failed writing stdout: {e}")))
}

async fn send_next_rpc_response(
    payload: Value,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    timeout_secs: u64,
    stderr: &mut dyn Write,
) -> Result<Value, u8> {
    let endpoint = match config.endpoint.as_deref() {
        Some(ep) if !ep.is_empty() => ep.to_owned(),
        _ => match crate::entrypoint::default_broker_endpoint() {
            Ok(ep) => ep,
            Err(err) => {
                let _ = writeln!(stderr, "Keeper: {err}");
                return Err(1);
            }
        },
    };
    match send_broker_request(
        transport,
        &endpoint,
        &payload,
        None,
        Some(Instant::now() + Duration::from_secs(timeout_secs)),
    )
    .await
    {
        Ok(resp) => {
            if let Some(err_code) = resp.get("error").and_then(Value::as_str) {
                let detail = resp
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or(err_code);
                let _ = writeln!(stderr, "Keeper ({err_code}): {detail}");
                return Err(1);
            }
            Ok(resp)
        }
        Err(err) => {
            let _ = writeln!(stderr, "Keeper: {err}");
            Err(1)
        }
    }
}

async fn send_next_rpc(
    payload: Value,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    timeout_secs: u64,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    match send_next_rpc_response(payload, config, transport, timeout_secs, stderr).await {
        Ok(resp) => {
            if let Err(err) = write_json_line(stdout, &resp) {
                let _ = writeln!(stderr, "Keeper: {err}");
                return 1;
            }
            0
        }
        Err(code) => code,
    }
}

/// Executes `search [query]`.
pub async fn run_search(
    args: SearchArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    payload.insert("operation".to_owned(), Value::String("next_search".into()));
    if let Some(q) = args.query {
        payload.insert("query".to_owned(), Value::String(q));
    }
    if let Some(v) = args.vault {
        payload.insert("vault".to_owned(), Value::String(v));
    }
    attach_optional_context(&mut payload, config);
    send_next_rpc(
        Value::Object(payload),
        config,
        transport,
        CLIENT_TIMEOUT,
        stdout,
        stderr,
    )
    .await
}

/// Executes `proxy-run --secret VAR=kp://... [--origin ...] -- <cmd...>`.
pub async fn run_proxy_run(
    args: ProxyRunArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let command = strip_leading_double_dash(&args.command);
    if command.is_empty() {
        let _ = writeln!(stderr, "Keeper: proxy-run requires a command after `--`.");
        return 2;
    }
    let mut secrets_json = Vec::with_capacity(args.secrets.len());
    for raw in &args.secrets {
        match parse_tier1_var_uri_pair(raw, "--secret") {
            Ok((var, uri)) => secrets_json.push(json!({"env_var": var, "uri": uri})),
            Err(err) => {
                let _ = writeln!(stderr, "Keeper: {err}");
                return 2;
            }
        }
    }

    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    payload.insert(
        "operation".to_owned(),
        Value::String("next_proxy_run".into()),
    );
    payload.insert("secrets".to_owned(), Value::Array(secrets_json));
    payload.insert(
        "command".to_owned(),
        Value::Array(command.into_iter().map(Value::String).collect()),
    );
    if !args.origins.is_empty() {
        payload.insert(
            "origins".to_owned(),
            Value::Array(args.origins.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(cert) = args.cert_sha256 {
        payload.insert("certificate_sha256".to_owned(), Value::String(cert));
    }
    if let Some(cwd) = args.cwd {
        payload.insert(
            "cwd".to_owned(),
            Value::String(cwd.to_string_lossy().into_owned()),
        );
    }
    if let Some(t) = args.timeout {
        payload.insert("timeout_secs".to_owned(), Value::from(t));
    }
    if let Some(rid) = args.request_id {
        if Uuid::parse_str(&rid).is_err() {
            let _ = writeln!(stderr, "Keeper: --request-id must be a valid UUID.");
            return 2;
        }
        payload.insert("request_id".to_owned(), Value::String(rid));
    }
    if let Some(wt) = args.wait_timeout {
        payload.insert("wait_timeout_sec".to_owned(), Value::from(wt));
    }
    attach_optional_context(&mut payload, config);
    let total_timeout = args.timeout.unwrap_or(60).max(1) as u64
        + args.wait_timeout.unwrap_or(45).max(0) as u64
        + 20;
    send_next_rpc(
        Value::Object(payload),
        config,
        transport,
        total_timeout,
        stdout,
        stderr,
    )
    .await
}

/// Executes Next Tier 2 `run [--env VAR=kp://...] [--env-file .env.kp] [--file VAR=kp://...] [--stdin kp://...] -- <cmd...>`.
#[allow(clippy::too_many_arguments)]
pub async fn run_next_command(
    env_pairs: Vec<String>,
    env_files: Vec<PathBuf>,
    file_pairs: Vec<String>,
    stdin_uri: Option<String>,
    cwd: Option<PathBuf>,
    timeout: Option<i64>,
    request_id: Option<String>,
    wait_timeout: Option<i64>,
    command_raw: Vec<String>,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let command = strip_leading_double_dash(&command_raw);
    if command.is_empty() {
        let _ = writeln!(stderr, "Keeper: run requires a command after `--`.");
        return 2;
    }

    let mut env_map = Map::new();
    for path in env_files {
        let contents = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(
                    stderr,
                    "Keeper: failed reading --env-file '{}': {e}",
                    path.display()
                );
                return 2;
            }
        };
        match parse_env_file_lines(&contents) {
            Ok(pairs) => {
                for (var, uri) in pairs {
                    env_map.insert(var, Value::String(uri));
                }
            }
            Err(err) => {
                let _ = writeln!(stderr, "Keeper: {err}");
                return 2;
            }
        }
    }
    for raw in &env_pairs {
        match parse_var_uri_pair(raw, "--env") {
            Ok((var, uri)) => {
                env_map.insert(var, Value::String(uri));
            }
            Err(err) => {
                let _ = writeln!(stderr, "Keeper: {err}");
                return 2;
            }
        }
    }

    let mut files_map = Map::new();
    for raw in &file_pairs {
        match parse_var_uri_pair(raw, "--file") {
            Ok((var, uri)) => {
                files_map.insert(var, Value::String(uri));
            }
            Err(err) => {
                let _ = writeln!(stderr, "Keeper: {err}");
                return 2;
            }
        }
    }

    if let Some(ref u) = stdin_uri {
        if u.trim().to_ascii_lowercase().starts_with(KP_EPH_URI_SCHEME) {
            let _ = writeln!(
                stderr,
                "Keeper: Ephemeral secrets (kp-eph://) are strictly prohibited in Tier 2 run_command (in --stdin)."
            );
            return 2;
        }
        if let Err(e) = SecretUri::parse(u) {
            let _ = writeln!(stderr, "Keeper: invalid --stdin kp:// URI '{u}': {e}");
            return 2;
        }
    }

    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    payload.insert(
        "operation".to_owned(),
        Value::String("next_run_command".into()),
    );
    payload.insert(
        "command".to_owned(),
        Value::Array(command.into_iter().map(Value::String).collect()),
    );
    if !env_map.is_empty() {
        payload.insert("env".to_owned(), Value::Object(env_map));
    }
    if !files_map.is_empty() {
        payload.insert("files".to_owned(), Value::Object(files_map));
    }
    if let Some(u) = stdin_uri {
        payload.insert("stdin_uri".to_owned(), Value::String(u));
    }
    if let Some(c) = cwd {
        payload.insert(
            "cwd".to_owned(),
            Value::String(c.to_string_lossy().into_owned()),
        );
    }
    if let Some(t) = timeout {
        payload.insert("timeout_secs".to_owned(), Value::from(t));
    }
    if let Some(rid) = request_id {
        if Uuid::parse_str(&rid).is_err() {
            let _ = writeln!(stderr, "Keeper: --request-id must be a valid UUID.");
            return 2;
        }
        payload.insert("request_id".to_owned(), Value::String(rid));
    }
    if let Some(wt) = wait_timeout {
        payload.insert("wait_timeout_sec".to_owned(), Value::from(wt));
    }
    attach_optional_context(&mut payload, config);
    let total_timeout =
        timeout.unwrap_or(60).max(1) as u64 + wait_timeout.unwrap_or(45).max(0) as u64 + 20;
    send_next_rpc(
        Value::Object(payload),
        config,
        transport,
        total_timeout,
        stdout,
        stderr,
    )
    .await
}

/// Executes `http <METHOD> <URL> --uri <kp://...|kp-eph://...>`.
pub async fn run_http(
    args: HttpArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    if let Err(e) = Tier1SecretUri::parse(&args.uri) {
        let _ = writeln!(stderr, "Keeper: invalid --uri '{}': {e}", args.uri);
        return 2;
    }

    let mut headers_obj = Map::new();
    for h in &args.headers {
        match parse_header_pair(h) {
            Ok((k, v)) => {
                headers_obj.insert(k, Value::String(v));
            }
            Err(err) => {
                let _ = writeln!(stderr, "Keeper: {err}");
                return 2;
            }
        }
    }

    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    payload.insert(
        "operation".to_owned(),
        Value::String("next_http_request".into()),
    );
    payload.insert("uri".to_owned(), Value::String(args.uri));
    payload.insert(
        "method".to_owned(),
        Value::String(args.method.to_ascii_uppercase()),
    );
    payload.insert("url".to_owned(), Value::String(args.url));
    payload.insert(
        "auth".to_owned(),
        Value::String(args.auth.to_ascii_lowercase()),
    );
    if !headers_obj.is_empty() {
        payload.insert("headers".to_owned(), Value::Object(headers_obj));
    }
    if let Some(json_raw) = args.json_body {
        match serde_json::from_str::<Value>(&json_raw) {
            Ok(parsed) => {
                payload.insert("json".to_owned(), parsed);
            }
            Err(e) => {
                let _ = writeln!(stderr, "Keeper: invalid --json payload: {e}");
                return 2;
            }
        }
    }
    if let Some(raw_body) = args.body {
        payload.insert("body".to_owned(), Value::String(raw_body));
    }
    if let Some(cert) = args.cert_sha256 {
        payload.insert("certificate_sha256".to_owned(), Value::String(cert));
    }
    if args.allow_redirects {
        payload.insert("allow_redirects".to_owned(), Value::Bool(true));
    }
    if let Some(t) = args.timeout {
        payload.insert("timeout_secs".to_owned(), Value::from(t));
    }
    if let Some(rid) = args.request_id {
        if Uuid::parse_str(&rid).is_err() {
            let _ = writeln!(stderr, "Keeper: --request-id must be a valid UUID.");
            return 2;
        }
        payload.insert("request_id".to_owned(), Value::String(rid));
    }
    if let Some(wt) = args.wait_timeout {
        payload.insert("wait_timeout_sec".to_owned(), Value::from(wt));
    }
    attach_optional_context(&mut payload, config);
    let total_timeout = (args.timeout.unwrap_or(30).clamp(1, 120) as u64)
        .saturating_add(args.wait_timeout.unwrap_or(45).clamp(0, 120) as u64)
        .saturating_add(30)
        .min(450);
    send_next_rpc(
        Value::Object(payload),
        config,
        transport,
        total_timeout,
        stdout,
        stderr,
    )
    .await
}

/// Executes `resolve --check kp://...`.
pub async fn run_resolve(
    args: ResolveArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    if !args.check {
        let _ = writeln!(
            stderr,
            "Keeper: resolve only supports `--check` (raw secret printing is never allowed)."
        );
        return 2;
    }
    if let Err(e) = SecretUri::parse(&args.uri) {
        let _ = writeln!(stderr, "Keeper: invalid kp:// URI '{}': {e}", args.uri);
        return 2;
    }
    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    payload.insert(
        "operation".to_owned(),
        Value::String("next_resolve_check".into()),
    );
    payload.insert("uri".to_owned(), Value::String(args.uri));
    attach_optional_context(&mut payload, config);
    send_next_rpc(
        Value::Object(payload),
        config,
        transport,
        CLIENT_TIMEOUT,
        stdout,
        stderr,
    )
    .await
}

/// Executes `ref mint <kp://...|kp-eph://...> --consumer <id> --origin <origin> [--field password|totp] [--ttl 300]`.
pub async fn run_ref(
    cmd: RefCommand,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    match cmd {
        RefCommand::Mint(args) => {
            if let Err(e) = Tier1SecretUri::parse(&args.uri) {
                let _ = writeln!(
                    stderr,
                    "Keeper: invalid kp:// or kp-eph:// URI '{}': {e}",
                    args.uri
                );
                return 2;
            }
            if !(1..=600).contains(&args.ttl) {
                let _ = writeln!(stderr, "Keeper: --ttl must be between 1 and 600 seconds.");
                return 2;
            }
            if let Some(ref field) = args.field {
                if !matches!(field.as_str(), "password" | "totp") {
                    let _ = writeln!(
                        stderr,
                        "Keeper: --field must be 'password' or 'totp' (got '{field}')."
                    );
                    return 2;
                }
            }
            let mut payload = Map::new();
            payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
            payload.insert(
                "operation".to_owned(),
                Value::String("next_mint_secret_ref".into()),
            );
            payload.insert("uri".to_owned(), Value::String(args.uri));
            payload.insert("consumer_id".to_owned(), Value::String(args.consumer));
            payload.insert("origin".to_owned(), Value::String(args.origin));
            if let Some(field) = args.field {
                payload.insert("field".to_owned(), Value::String(field));
            }
            payload.insert("ttl_secs".to_owned(), Value::from(args.ttl));
            if let Some(rid) = args.request_id {
                if Uuid::parse_str(&rid).is_err() {
                    let _ = writeln!(stderr, "Keeper: --request-id must be a valid UUID.");
                    return 2;
                }
                payload.insert("request_id".to_owned(), Value::String(rid));
            }
            if let Some(wt) = args.wait_timeout {
                payload.insert("wait_timeout_sec".to_owned(), Value::from(wt));
            }
            attach_optional_context(&mut payload, config);
            let total_timeout = (args.wait_timeout.unwrap_or(45).clamp(0, 120) as u64)
                .saturating_add(30)
                .clamp(CLIENT_TIMEOUT, 450);
            send_next_rpc(
                Value::Object(payload),
                config,
                transport,
                total_timeout,
                stdout,
                stderr,
            )
            .await
        }
    }
}

/// Formats a concise human-readable summary for `request-credential`.
pub fn format_request_credential_output(resp: &Value) -> String {
    let mut out = String::new();
    let status = resp
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    out.push_str(&format!("Status: {status}\n"));
    if let Some(routed_to) = resp
        .get("routed_to")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("Routed to: {routed_to}\n"));
    }
    if let Some(notice) = resp
        .get("fallback_notice")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("Fallback notice: {notice}\n"));
    }
    if let Some(request_id) = resp.get("request_id").and_then(Value::as_str) {
        out.push_str(&format!("Request ID: {request_id}\n"));
    }
    if let Some(title) = resp.get("title").and_then(Value::as_str) {
        out.push_str(&format!("Title: {title}\n"));
    }
    if let Some(group_path) = resp.get("group_path").and_then(Value::as_str) {
        out.push_str(&format!("Group path: {group_path}\n"));
    }
    if let Some(uri) = resp.get("uri").and_then(Value::as_str) {
        out.push_str(&format!("URI: {uri}\n"));
    }
    if let Some(field_uris) = resp.get("field_uris").and_then(Value::as_object) {
        if !field_uris.is_empty() {
            out.push_str("Field URIs:\n");
            for (k, v) in field_uris {
                if let Some(uri) = v.as_str() {
                    out.push_str(&format!("  {k}: {uri}\n"));
                }
            }
        }
    }
    if let Some(reason) = resp
        .get("reason")
        .or_else(|| resp.get("detail"))
        .or_else(|| resp.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("Reason: {reason}\n"));
    }
    out
}

/// Formats a concise human-readable summary for `prompt-ephemeral`.
pub fn format_prompt_ephemeral_output(resp: &Value) -> String {
    let mut out = String::new();
    let status = resp
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    out.push_str(&format!("Status: {status}\n"));
    if let Some(routed_to) = resp
        .get("routed_to")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("Routed to: {routed_to}\n"));
    }
    if let Some(notice) = resp
        .get("fallback_notice")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("Fallback notice: {notice}\n"));
    }
    if let Some(request_id) = resp.get("request_id").and_then(Value::as_str) {
        out.push_str(&format!("Request ID: {request_id}\n"));
    }
    if let Some(ephemeral_ref) = resp.get("ephemeral_ref").and_then(Value::as_str) {
        out.push_str(&format!("Ephemeral Ref: {ephemeral_ref}\n"));
    }
    if let Some(expires) = resp.get("expires_in_sec").and_then(Value::as_u64) {
        out.push_str(&format!("Expires in: {expires}s\n"));
    }
    if let Some(origins) = resp.get("allowed_origins").and_then(Value::as_array) {
        let origin_strs: Vec<&str> = origins.iter().filter_map(Value::as_str).collect();
        if !origin_strs.is_empty() {
            out.push_str(&format!("Allowed origins: {}\n", origin_strs.join(", ")));
        }
    }
    if let Some(reason) = resp
        .get("reason")
        .or_else(|| resp.get("detail"))
        .or_else(|| resp.get("message"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("Reason: {reason}\n"));
    }
    out
}

/// Executes `request-credential --title <T> --reason <R> --group-path <G> ...`.
pub async fn run_request_credential(
    args: RequestCredentialArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let title = args.title.trim();
    if title.is_empty() || title.chars().count() > 120 {
        let _ = writeln!(
            stderr,
            "Keeper: --title must be between 1 and 120 characters."
        );
        return 2;
    }
    let reason = args.reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        let _ = writeln!(
            stderr,
            "Keeper: --reason must be between 1 and 500 characters."
        );
        return 2;
    }
    if let Err(e) = validate_group_path(&args.group_path) {
        let _ = writeln!(stderr, "Keeper: invalid --group-path: {e}");
        return 2;
    }
    if args.url.is_none() && args.origins.is_empty() {
        let _ = writeln!(
            stderr,
            "Keeper: at least one of --url or --origin is required."
        );
        return 2;
    }
    if args.origins.len() > 8 {
        let _ = writeln!(stderr, "Keeper: --origin supports at most 8 entries.");
        return 2;
    }
    let mut validated_origins = Vec::with_capacity(args.origins.len());
    for raw_origin in &args.origins {
        match validate_prompt_origin(raw_origin) {
            Ok(norm) => {
                if !validated_origins.contains(&norm) {
                    validated_origins.push(norm);
                }
            }
            Err(e) => {
                let _ = writeln!(stderr, "Keeper: invalid --origin '{raw_origin}': {e}");
                return 2;
            }
        }
    }
    if args.fields.is_empty() || args.fields.len() > 8 {
        let _ = writeln!(stderr, "Keeper: --field requires between 1 and 8 entries.");
        return 2;
    }
    let mut validated_fields = Vec::with_capacity(args.fields.len());
    for raw_field in &args.fields {
        match validate_credential_field_name(raw_field) {
            Ok(f) => {
                if !validated_fields.contains(&f) {
                    validated_fields.push(f);
                }
            }
            Err(e) => {
                let _ = writeln!(stderr, "Keeper: invalid --field '{raw_field}': {e}");
                return 2;
            }
        }
    }
    if let Some(wt) = args.wait_timeout {
        if !(0..=300).contains(&wt) {
            let _ = writeln!(
                stderr,
                "Keeper: --wait-timeout must be between 0 and 300 seconds."
            );
            return 2;
        }
    }
    if let Some(ref rid) = args.request_id {
        if Uuid::parse_str(rid).is_err() {
            let _ = writeln!(stderr, "Keeper: --request-id must be a valid UUID.");
            return 2;
        }
    }
    let target_user = match args.target_user.as_deref() {
        None => None,
        Some(raw) => match validate_remote_alias(raw) {
            Ok(alias) => Some(alias),
            Err(err) => {
                let _ = writeln!(
                    stderr,
                    "Keeper: invalid --target-user: {err} (pass a paired alias like 'alice', never a URL)."
                );
                return 2;
            }
        },
    };

    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    payload.insert(
        "operation".to_owned(),
        Value::String("next_request_vault_credential".into()),
    );
    payload.insert("title".to_owned(), Value::String(title.to_owned()));
    payload.insert("reason".to_owned(), Value::String(reason.to_owned()));
    payload.insert(
        "group_path".to_owned(),
        Value::String(args.group_path.clone()),
    );
    if let Some(url) = args.url {
        payload.insert("url".to_owned(), Value::String(url));
    }
    if !validated_origins.is_empty() {
        payload.insert(
            "allowed_origins".to_owned(),
            Value::Array(validated_origins.into_iter().map(Value::String).collect()),
        );
    }
    payload.insert(
        "fields".to_owned(),
        Value::Array(validated_fields.into_iter().map(Value::String).collect()),
    );
    if let Some(vault) = args.vault {
        payload.insert("vault".to_owned(), Value::String(vault));
    }
    if let Some(wt) = args.wait_timeout {
        payload.insert("wait_timeout_sec".to_owned(), Value::from(wt));
    }
    if let Some(rid) = args.request_id {
        payload.insert("request_id".to_owned(), Value::String(rid));
    }
    if let Some(target_user) = target_user {
        payload.insert("target_user".to_owned(), Value::String(target_user));
    }
    attach_optional_context(&mut payload, config);
    let resp = match send_next_rpc_response(
        Value::Object(payload),
        config,
        transport,
        OWNER_PROMPT_CLIENT_TIMEOUT_SECS,
        stderr,
    )
    .await
    {
        Ok(r) => r,
        Err(code) => return code,
    };

    if args.json {
        if let Err(err) = write_json_line(stdout, &resp) {
            let _ = writeln!(stderr, "Keeper: {err}");
            return 1;
        }
        return 0;
    }

    let formatted = format_request_credential_output(&resp);
    if stdout.write_all(formatted.as_bytes()).is_err() || stdout.flush().is_err() {
        return 1;
    }
    0
}

/// Executes `prompt-ephemeral --title <T> --reason <R> --kind <otp|password|token> --origin <O>...`.
pub async fn run_prompt_ephemeral(
    args: PromptEphemeralArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let title = args.title.trim();
    if title.is_empty() || title.chars().count() > 120 {
        let _ = writeln!(
            stderr,
            "Keeper: --title must be between 1 and 120 characters."
        );
        return 2;
    }
    let reason = args.reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 {
        let _ = writeln!(
            stderr,
            "Keeper: --reason must be between 1 and 500 characters."
        );
        return 2;
    }
    if args.origins.is_empty() || args.origins.len() > 8 {
        let _ = writeln!(stderr, "Keeper: --origin requires between 1 and 8 entries.");
        return 2;
    }
    let mut validated_origins = Vec::with_capacity(args.origins.len());
    for raw_origin in &args.origins {
        match validate_prompt_origin(raw_origin) {
            Ok(norm) => {
                if !validated_origins.contains(&norm) {
                    validated_origins.push(norm);
                }
            }
            Err(e) => {
                let _ = writeln!(stderr, "Keeper: invalid --origin '{raw_origin}': {e}");
                return 2;
            }
        }
    }
    if let Some(ref cid) = args.consumer {
        let trimmed = cid.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 128 {
            let _ = writeln!(
                stderr,
                "Keeper: --consumer must be between 1 and 128 characters."
            );
            return 2;
        }
    }
    if let Some(wt) = args.wait_timeout {
        if !(0..=300).contains(&wt) {
            let _ = writeln!(
                stderr,
                "Keeper: --wait-timeout must be between 0 and 300 seconds."
            );
            return 2;
        }
    }
    if let Some(ref rid) = args.request_id {
        if Uuid::parse_str(rid).is_err() {
            let _ = writeln!(stderr, "Keeper: --request-id must be a valid UUID.");
            return 2;
        }
    }
    let target_user = match args.target_user.as_deref() {
        None => None,
        Some(raw) => match validate_remote_alias(raw) {
            Ok(alias) => Some(alias),
            Err(err) => {
                let _ = writeln!(
                    stderr,
                    "Keeper: invalid --target-user: {err} (pass a paired alias like 'alice', never a URL)."
                );
                return 2;
            }
        },
    };

    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    payload.insert(
        "operation".to_owned(),
        Value::String("next_prompt_ephemeral_secret".into()),
    );
    payload.insert("title".to_owned(), Value::String(title.to_owned()));
    payload.insert("reason".to_owned(), Value::String(reason.to_owned()));
    payload.insert("kind".to_owned(), Value::String(args.kind.as_str().into()));
    payload.insert(
        "allowed_origins".to_owned(),
        Value::Array(validated_origins.into_iter().map(Value::String).collect()),
    );
    if let Some(consumer) = args.consumer {
        payload.insert(
            "consumer_id".to_owned(),
            Value::String(consumer.trim().to_owned()),
        );
    }
    if let Some(wt) = args.wait_timeout {
        payload.insert("wait_timeout_sec".to_owned(), Value::from(wt));
    }
    if let Some(rid) = args.request_id {
        payload.insert("request_id".to_owned(), Value::String(rid));
    }
    if let Some(target_user) = target_user {
        payload.insert("target_user".to_owned(), Value::String(target_user));
    }
    attach_optional_context(&mut payload, config);
    let resp = match send_next_rpc_response(
        Value::Object(payload),
        config,
        transport,
        OWNER_PROMPT_CLIENT_TIMEOUT_SECS,
        stderr,
    )
    .await
    {
        Ok(r) => r,
        Err(code) => return code,
    };

    if args.json {
        if let Err(err) = write_json_line(stdout, &resp) {
            let _ = writeln!(stderr, "Keeper: {err}");
            return 1;
        }
        return 0;
    }

    let formatted = format_prompt_ephemeral_output(&resp);
    if stdout.write_all(formatted.as_bytes()).is_err() || stdout.flush().is_err() {
        return 1;
    }
    0
}

/// Formats a concise human-readable summary for `consumer pair`.
pub fn format_consumer_pair_output(resp: &Value) -> String {
    let consumer_id = resp
        .get("consumer_id")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>");
    let scope = resp
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("autonomous_only");
    let consumer_pipe = resp
        .get("consumer_pipe")
        .and_then(Value::as_str)
        .unwrap_or("<unavailable>");
    let consumer_secret = resp
        .get("consumer_secret")
        .and_then(Value::as_str)
        .unwrap_or("<unavailable>");
    let allowed_exe_path = resp
        .get("allowed_exe_path")
        .and_then(Value::as_str)
        .unwrap_or("<unavailable>");
    format!(
        "consumer_id:      {consumer_id}\n\
         scope:            {scope}\n\
         consumer_pipe:    {consumer_pipe}\n\
         consumer_secret:  {consumer_secret}\n\
         allowed_exe_path: {allowed_exe_path}\n"
    )
}

/// Executes `consumer pair --id <id> --exe <path> [--json]`.
pub async fn run_consumer(
    args: ConsumerArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    match args.command {
        ConsumerCommand::Pair { id, exe } => {
            let consumer_id = id.trim();
            if consumer_id.is_empty() || consumer_id.chars().count() > 128 {
                let _ = writeln!(
                    stderr,
                    "Keeper: --id must be a non-empty string of at most 128 characters."
                );
                return 2;
            }
            let allowed_exe_path = exe.trim();
            if allowed_exe_path.is_empty() || allowed_exe_path.chars().count() > 1024 {
                let _ = writeln!(
                    stderr,
                    "Keeper: --exe must be a non-empty string of at most 1024 characters."
                );
                return 2;
            }

            let mut payload = Map::new();
            payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
            payload.insert(
                "operation".to_owned(),
                Value::String("next_pair_consumer".into()),
            );
            payload.insert(
                "consumer_id".to_owned(),
                Value::String(consumer_id.to_owned()),
            );
            payload.insert(
                "allowed_exe_path".to_owned(),
                Value::String(allowed_exe_path.to_owned()),
            );
            attach_optional_context(&mut payload, config);

            let resp = match send_next_rpc_response(
                Value::Object(payload),
                config,
                transport,
                CLIENT_TIMEOUT,
                stderr,
            )
            .await
            {
                Ok(r) => r,
                Err(code) => return code,
            };

            if args.json {
                if let Err(err) = write_json_line(stdout, &resp) {
                    let _ = writeln!(stderr, "Keeper: {err}");
                    return 1;
                }
                return 0;
            }

            let formatted = format_consumer_pair_output(&resp);
            if stdout.write_all(formatted.as_bytes()).is_err() || stdout.flush().is_err() {
                return 1;
            }
            0
        }
    }
}

/// Executes `rules list` or `rules revoke <id>`.
pub async fn run_rules(
    cmd: RulesCommand,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    match cmd {
        RulesCommand::List(_) => {
            payload.insert(
                "operation".to_owned(),
                Value::String("next_rules_list".into()),
            );
        }
        RulesCommand::Revoke(args) => {
            if Uuid::parse_str(&args.id).is_err() {
                let _ = writeln!(stderr, "Keeper: rule ID must be a valid UUID.");
                return 2;
            }
            payload.insert(
                "operation".to_owned(),
                Value::String("next_rules_revoke".into()),
            );
            payload.insert("rule_id".to_owned(), Value::String(args.id));
        }
    }
    attach_optional_context(&mut payload, config);
    send_next_rpc(
        Value::Object(payload),
        config,
        transport,
        CLIENT_TIMEOUT,
        stdout,
        stderr,
    )
    .await
}

/// Executes `vault reload [--vault <NAME_OR_UUID>] [--json]`.
pub async fn run_vault(
    cmd: VaultCommand,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::from(PROTOCOL_VERSION));
    match cmd {
        VaultCommand::Reload(args) => {
            payload.insert(
                "operation".to_owned(),
                Value::String("next_vault_reload".into()),
            );
            payload.insert("force".to_owned(), Value::Bool(true));
            if let Some(vault) = args.vault {
                payload.insert("vault".to_owned(), Value::String(vault));
            }
        }
    }
    attach_optional_context(&mut payload, config);
    send_next_rpc(
        Value::Object(payload),
        config,
        transport,
        CLIENT_TIMEOUT,
        stdout,
        stderr,
    )
    .await
}

struct DoctorBrokerProbe {
    broker_reachable: bool,
    broker_error: Option<String>,
    agent_paused: Option<bool>,
    headless_mode: Option<bool>,
    vaults: Vec<DoctorVaultStatus>,
    total_vault_count: Option<usize>,
    unlocked_vault_count: usize,
    startup_retrying_count: Option<usize>,
    remote_users: Vec<String>,
    default_target_user: Option<String>,
    remote_receiver: Option<DoctorRemoteReceiverStatus>,
}

fn sanitize_startup_unlock_status(raw: Option<&str>) -> Option<String> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "idle" => Some("idle".to_owned()),
        "retrying" => Some("retrying".to_owned()),
        "unlocked" => Some("unlocked".to_owned()),
        "failed" => Some("failed".to_owned()),
        _ => None,
    }
}

fn is_unsupported_doctor_op_error(err_code: &str) -> bool {
    matches!(
        err_code,
        "invalid_request" | "unsupported_operation" | "unknown_operation"
    )
}

fn parse_doctor_vaults(resp: &Value) -> Vec<DoctorVaultStatus> {
    resp.get("vaults")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    Some(DoctorVaultStatus {
                        id: v.get("id")?.as_str()?.to_owned(),
                        name: v.get("name")?.as_str()?.to_owned(),
                        unlocked: v.get("unlocked")?.as_bool()?,
                        auto_unlock_on_startup: v
                            .get("auto_unlock_on_startup")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        autonomous_sandbox: v
                            .get("autonomous_sandbox")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        has_saved_password: v
                            .get("has_saved_password")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        startup_unlock_status: sanitize_startup_unlock_status(
                            v.get("startup_unlock_status").and_then(Value::as_str),
                        ),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_doctor_status_response(resp: &Value) -> DoctorBrokerProbe {
    let vaults = parse_doctor_vaults(resp);
    let agent_paused = resp.get("agent_paused").and_then(Value::as_bool);
    let headless_mode = resp.get("headless_mode").and_then(Value::as_bool);
    let total_vault_count = resp
        .get("total_vault_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .or_else(|| {
            if agent_paused == Some(true) && vaults.is_empty() {
                None
            } else {
                Some(vaults.len())
            }
        });
    let unlocked_vault_count = resp
        .get("unlocked_vault_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or_else(|| vaults.iter().filter(|v| v.unlocked).count());
    let startup_retrying_count = resp
        .get("startup_retrying_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .or_else(|| {
            if agent_paused == Some(true) && vaults.is_empty() {
                None
            } else {
                Some(
                    vaults
                        .iter()
                        .filter(|v| v.startup_unlock_status.as_deref() == Some("retrying"))
                        .count(),
                )
            }
        });

    let remote_users_val = resp.get("remote_users");
    let remote_users = remote_users_val
        .and_then(|v| {
            v.as_array()
                .or_else(|| v.get("aliases").and_then(Value::as_array))
        })
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.as_str()
                        .or_else(|| item.get("alias").and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    let default_target_user = resp
        .get("default_target_user")
        .and_then(Value::as_str)
        .or_else(|| {
            remote_users_val
                .and_then(|v| v.get("default_target_user"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let remote_receiver = resp
        .get("remote_receiver")
        .filter(|v| v.is_object())
        .and_then(|v| serde_json::from_value::<DoctorRemoteReceiverStatus>(v.clone()).ok());

    DoctorBrokerProbe {
        broker_reachable: true,
        broker_error: None,
        agent_paused,
        headless_mode,
        vaults,
        total_vault_count,
        unlocked_vault_count,
        startup_retrying_count,
        remote_users,
        default_target_user,
        remote_receiver,
    }
}

/// Builds a [`DoctorReport`] probing broker reachability, unlocked vaults, OS keyring backend,
/// desktop session lock state, CA bundle discovery, and ready-to-paste MCP configs for
/// Windows 11, Ubuntu 26.04, and Arch Linux.
pub async fn collect_doctor_report(
    broker_endpoint: &str,
    transport: &dyn CliTransport,
) -> DoctorReport {
    let status_req = json!({
        "version": PROTOCOL_VERSION,
        "operation": "next_doctor_status"
    });
    let probe = match send_broker_request(
        transport,
        broker_endpoint,
        &status_req,
        None,
        Some(Instant::now() + Duration::from_secs(5)),
    )
    .await
    {
        Ok(resp) => {
            if let Some(err) = resp.get("error").and_then(Value::as_str) {
                if is_unsupported_doctor_op_error(err) {
                    // Legacy broker/mock that does not recognize `next_doctor_status`:
                    // issue `next_search` over a fresh connection.
                    let fallback_req = json!({
                        "version": PROTOCOL_VERSION,
                        "operation": "next_search"
                    });
                    match send_broker_request(
                        transport,
                        broker_endpoint,
                        &fallback_req,
                        None,
                        Some(Instant::now() + Duration::from_secs(5)),
                    )
                    .await
                    {
                        Ok(fb_resp) => {
                            if let Some(fb_err) = fb_resp.get("error").and_then(Value::as_str) {
                                let detail = fb_resp
                                    .get("detail")
                                    .and_then(Value::as_str)
                                    .unwrap_or(fb_err)
                                    .to_owned();
                                DoctorBrokerProbe {
                                    broker_reachable: true,
                                    broker_error: Some(format!("{fb_err}: {detail}")),
                                    agent_paused: None,
                                    headless_mode: None,
                                    vaults: Vec::new(),
                                    total_vault_count: None,
                                    unlocked_vault_count: 0,
                                    startup_retrying_count: None,
                                    remote_users: Vec::new(),
                                    default_target_user: None,
                                    remote_receiver: None,
                                }
                            } else {
                                let vaults = parse_doctor_vaults(&fb_resp);
                                let total_vault_count = Some(vaults.len());
                                let unlocked_vault_count =
                                    vaults.iter().filter(|v| v.unlocked).count();
                                DoctorBrokerProbe {
                                    broker_reachable: true,
                                    broker_error: None,
                                    agent_paused: None,
                                    headless_mode: None,
                                    vaults,
                                    total_vault_count,
                                    unlocked_vault_count,
                                    startup_retrying_count: None,
                                    remote_users: Vec::new(),
                                    default_target_user: None,
                                    remote_receiver: None,
                                }
                            }
                        }
                        Err(fb_err) => DoctorBrokerProbe {
                            broker_reachable: false,
                            broker_error: Some(fb_err.to_string()),
                            agent_paused: None,
                            headless_mode: None,
                            vaults: Vec::new(),
                            total_vault_count: None,
                            unlocked_vault_count: 0,
                            startup_retrying_count: None,
                            remote_users: Vec::new(),
                            default_target_user: None,
                            remote_receiver: None,
                        },
                    }
                } else {
                    let detail = resp
                        .get("detail")
                        .and_then(Value::as_str)
                        .unwrap_or(err)
                        .to_owned();
                    DoctorBrokerProbe {
                        broker_reachable: true,
                        broker_error: Some(format!("{err}: {detail}")),
                        agent_paused: None,
                        headless_mode: None,
                        vaults: Vec::new(),
                        total_vault_count: None,
                        unlocked_vault_count: 0,
                        startup_retrying_count: None,
                        remote_users: Vec::new(),
                        default_target_user: None,
                        remote_receiver: None,
                    }
                }
            } else {
                parse_doctor_status_response(&resp)
            }
        }
        Err(err) => DoctorBrokerProbe {
            broker_reachable: false,
            broker_error: Some(err.to_string()),
            agent_paused: None,
            headless_mode: None,
            vaults: Vec::new(),
            total_vault_count: None,
            unlocked_vault_count: 0,
            startup_retrying_count: None,
            remote_users: Vec::new(),
            default_target_user: None,
            remote_receiver: None,
        },
    };

    let keyring_backend = detect_keyring_backend();
    let session_lock_state = if probe.headless_mode == Some(true) {
        "Unlocked (headless daemon; desktop session lock disabled)".to_owned()
    } else {
        detect_session_lock_state()
    };
    let ca_bundle_path =
        keeper_platform::paths::discover_ca_bundle().map(|p| p.to_string_lossy().into_owned());
    let mcp_configs = build_cross_os_mcp_configs(broker_endpoint);

    DoctorReport {
        os: std::env::consts::OS.to_owned(),
        broker_endpoint: broker_endpoint.to_owned(),
        broker_reachable: probe.broker_reachable,
        broker_error: probe.broker_error,
        agent_paused: probe.agent_paused,
        headless_mode: probe.headless_mode,
        vaults: probe.vaults,
        total_vault_count: probe.total_vault_count,
        unlocked_vault_count: probe.unlocked_vault_count,
        startup_retrying_count: probe.startup_retrying_count,
        remote_users: probe.remote_users,
        default_target_user: probe.default_target_user,
        remote_receiver: probe.remote_receiver,
        keyring_backend,
        session_lock_state,
        ca_bundle_path,
        mcp_configs,
    }
}

/// Renders a human-readable diagnostic summary from a [`DoctorReport`].
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str("Keeper Next Doctor\n");
    out.push_str("==================\n");
    out.push_str(&format!("OS:                {}\n", report.os));
    out.push_str(&format!("Broker endpoint:   {}\n", report.broker_endpoint));
    out.push_str(&format!(
        "Broker reachable:  {}\n",
        if report.broker_reachable { "yes" } else { "NO" }
    ));
    if report.headless_mode == Some(true) {
        out.push_str("Broker mode:       headless daemon\n");
    }
    if let Some(ref err) = report.broker_error {
        out.push_str(&format!("Broker notice:     {err}\n"));
    }

    let total_vaults = report.total_vault_count.unwrap_or(report.vaults.len());
    if let Some(paused) = report.agent_paused {
        if paused {
            out.push_str(&format!(
                "Agent access: PAUSED ({}/{} vaults unlocked)\n",
                report.unlocked_vault_count, total_vaults
            ));
        } else {
            out.push_str("Agent access:      active\n");
        }
    }

    out.push_str(&format!(
        "Vaults unlocked:   {} / {}\n",
        report.unlocked_vault_count, total_vaults
    ));
    if let Some(retrying) = report.startup_retrying_count.filter(|&n| n > 0) {
        out.push_str(&format!("Startup retrying:  {retrying}\n"));
    }
    for v in &report.vaults {
        let mut tags: Vec<String> = Vec::with_capacity(4);
        tags.push(if v.unlocked {
            "unlocked".to_owned()
        } else {
            "locked".to_owned()
        });
        tags.push(if v.auto_unlock_on_startup {
            "auto-unlock".to_owned()
        } else {
            "manual".to_owned()
        });
        if v.autonomous_sandbox {
            tags.push("AUTONOMOUS".to_owned());
        }
        if let Some(status) = v.startup_unlock_status.as_deref() {
            if matches!(status, "retrying" | "failed") {
                tags.push(format!("startup={status}"));
            }
        }
        out.push_str(&format!(
            "  - {} ({}) [{}]\n",
            v.name,
            v.id,
            tags.join(", ")
        ));
    }
    out.push_str(&format!("OS keyring:        {}\n", report.keyring_backend));
    out.push_str(&format!(
        "Session lock:      {}\n",
        report.session_lock_state
    ));
    out.push_str(&format!(
        "System CA bundle:  {}\n",
        report
            .ca_bundle_path
            .as_deref()
            .unwrap_or("OS native certificate store (no SSL_CERT_FILE override)")
    ));
    out.push_str("\nRemote User Prompts:\n");
    if report.remote_users.is_empty() {
        out.push_str("  Paired users:    none\n");
    } else {
        out.push_str(&format!(
            "  Paired users:    {}\n",
            report.remote_users.join(", ")
        ));
    }
    out.push_str(&format!(
        "  Default target:  {}\n",
        report
            .default_target_user
            .as_deref()
            .unwrap_or("none (local)")
    ));
    match report.remote_receiver.as_ref() {
        Some(rx) => {
            let state = if !rx.enabled {
                "disabled"
            } else if rx.paused == Some(true) {
                "paused"
            } else if rx.running {
                "running"
            } else {
                "stopped"
            };
            let bind = rx
                .bind_addr
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("unset");
            let mut details = vec![state.to_owned()];
            if rx.enabled {
                details.push(format!("bind={bind}"));
            }
            if let Some(label) = rx.owner_label.as_deref().filter(|s| !s.is_empty()) {
                details.push(format!("owner={label}"));
            }
            if let Some(count) = rx.pairing_count {
                details.push(format!("pairings={count}"));
            }
            out.push_str(&format!("  Receiver:        {}\n", details.join(", ")));
        }
        None => {
            out.push_str("  Receiver:        not configured\n");
        }
    }
    out.push_str("\nReady-to-paste MCP JSON configuration:\n");
    for (platform, cfg) in &report.mcp_configs {
        out.push_str(&format!("\n--- {platform} ---\n"));
        if let Ok(pretty) = serde_json::to_string_pretty(cfg) {
            out.push_str(&pretty);
            out.push('\n');
        }
    }
    out
}

/// Runs `keeper doctor`, outputting either structured JSON (`--json`) or a clean diagnostic summary
/// with ready-to-paste MCP JSON configs for Windows 11, Ubuntu 26.04, and Arch Linux.
pub async fn run_doctor(
    args: DoctorArgs,
    config: &CliRuntimeConfig,
    transport: &dyn CliTransport,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let endpoint = config
        .endpoint
        .clone()
        .or_else(|| crate::entrypoint::default_broker_endpoint().ok())
        .unwrap_or_else(|| "<unavailable>".to_owned());

    let report = collect_doctor_report(&endpoint, transport).await;

    if args.json {
        match serde_json::to_value(&report) {
            Ok(val) => {
                if let Err(err) = write_json_line(stdout, &val) {
                    let _ = writeln!(stderr, "Keeper: {err}");
                    return 1;
                }
                return if report.broker_reachable { 0 } else { 1 };
            }
            Err(e) => {
                let _ = writeln!(stderr, "Keeper: failed serializing doctor report: {e}");
                return 1;
            }
        }
    }

    let out = format_doctor_report(&report);
    if stdout.write_all(out.as_bytes()).is_err() || stdout.flush().is_err() {
        return 1;
    }
    if report.broker_reachable {
        0
    } else {
        1
    }
}

fn detect_keyring_backend() -> String {
    #[cfg(windows)]
    {
        "Windows DPAPI + Credential Manager (WinCredDpapiKeyring)".to_owned()
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
            "Linux Secret Service (oo7 / org.freedesktop.secrets)".to_owned()
        } else {
            "Linux headless file keyring fallback (oo7::file; no D-Bus session bus)".to_owned()
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "Platform keyring".to_owned()
    }
}

fn detect_session_lock_state() -> String {
    #[cfg(windows)]
    {
        use keeper_platform::session::{windows_session::WinSessionLockProbe, SessionLockMonitor};
        format!("{:?}", WinSessionLockProbe.probe_state())
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
            || std::env::var_os("XDG_SESSION_ID").is_some()
        {
            "D-Bus logind / ScreenSaver monitor available".to_owned()
        } else {
            "Unavailable (headless; 15m idle auto-lock enforced)".to_owned()
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        "Unknown".to_owned()
    }
}

/// Generates copy-ready MCP JSON snippets for Windows 11, Ubuntu 26.04, and Arch Linux.
pub fn build_cross_os_mcp_configs(active_broker_endpoint: &str) -> BTreeMap<String, Value> {
    let mut configs = BTreeMap::new();

    let win_endpoint = if cfg!(windows) && active_broker_endpoint.starts_with(r"\\.\pipe\") {
        active_broker_endpoint.to_owned()
    } else {
        r"\\.\pipe\keeper-broker-<YOUR-SID>".to_owned()
    };

    configs.insert(
        "windows-11".to_owned(),
        json!({
            "mcpServers": {
                "keeper": {
                    "command": r"C:\Program Files\Keeper\keeper-runner.exe",
                    "args": [
                        "--socket", win_endpoint,
                        "--project-profiles", r"C:\Users\<USER>\AppData\Local\Keeper\mcp-profiles",
                        "--connection-profiles"
                    ]
                }
            }
        }),
    );

    let linux_sock = {
        #[cfg(target_os = "linux")]
        {
            if active_broker_endpoint.starts_with('/') {
                active_broker_endpoint.to_owned()
            } else {
                keeper_platform::linux::ipc::default_broker_socket_path()
                    .to_string_lossy()
                    .into_owned()
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if cfg!(target_os = "linux") && active_broker_endpoint.starts_with('/') {
                active_broker_endpoint.to_owned()
            } else {
                "/run/user/1000/keeper/broker.sock".to_owned()
            }
        }
    };

    configs.insert(
        "ubuntu-26.04".to_owned(),
        json!({
            "mcpServers": {
                "keeper": {
                    "command": "/usr/libexec/keeper/keeper-runner",
                    "args": [
                        "--socket", linux_sock.clone(),
                        "--project-profiles", "/home/<USER>/.local/state/keeper/mcp-profiles",
                        "--connection-profiles"
                    ]
                }
            }
        }),
    );

    configs.insert(
        "arch-linux".to_owned(),
        json!({
            "mcpServers": {
                "keeper": {
                    "command": "/usr/lib/keeper/keeper-runner",
                    "args": [
                        "--socket", linux_sock,
                        "--project-profiles", "/home/<USER>/.local/state/keeper/mcp-profiles",
                        "--connection-profiles"
                    ]
                }
            }
        }),
    );

    configs
}
