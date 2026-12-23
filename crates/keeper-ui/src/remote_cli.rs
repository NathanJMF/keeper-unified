//! Owner-plane CLI subcommands (`remote-user` and `remote-receiver`) shared by both
//! `keeper-daemon` and `keeper` desktop binary.
//!
//! Security & hygiene invariants:
//! - Operates directly on `<data_dir>/remote-users.json` + OS keyring and
//!   `<data_dir>/remote-receiver.json` WITHOUT acquiring `WorkspaceInstanceLock`, so operators
//!   can manage pairings safely while Keeper is running.
//! - `remote-user add` STRICTLY REFUSES raw `--token <secret>` or `--uri <keeper-pair://...>`
//!   on command-line argv (preventing `ps` / shell history leaks). Pairing URIs and tokens must
//!   be passed via `--uri-stdin`, `--token-stdin`, or an interactive TTY prompt.
//! - `remote-user list` and `remote-receiver status` NEVER print plaintext tokens or pairing URIs.

use std::io::{self, BufRead, IsTerminal, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use keeper_broker::RemoteUserStore;
use keeper_core::origin::Destination;
use keeper_core::remote::{
    classify_private_transport, validate_remote_alias, PairingUri, REMOTE_TOKEN_PREFIX,
};
use keeper_platform::keyring::KeyringBackend;
use keeper_transports::remote_client::ping_remote_user;
use zeroize::Zeroizing;

use crate::live::LiveWorkspaceConfig;
use crate::remote_receiver::{
    create_pairing, load_or_generate_receiver_tls, load_remote_receiver_config, revoke_pairing,
    save_remote_receiver_config, status_dto_from_config, validate_advertise_host,
    validate_receiver_bind_addr,
};

/// Attaches to the parent console on Windows so GUI-subsystem Release binaries (`keeper.exe`)
/// emit CLI stdout/stderr cleanly when invoked from PowerShell/cmd. No-op on non-Windows.
pub fn attach_parent_console() {
    #[cfg(windows)]
    unsafe {
        let _ = windows::Win32::System::Console::AttachConsole(
            windows::Win32::System::Console::ATTACH_PARENT_PROCESS,
        );
    }
}

/// Returns `true` when `args` (excluding argv[0]) invokes `remote-user` or `remote-receiver`.
pub fn is_remote_cli_subcommand(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "remote-user" | "remote-receiver" => return true,
            "--data-dir" => {
                i += 2;
            }
            s if s.starts_with("--data-dir=") => {
                i += 1;
            }
            _ => return false,
        }
    }
    false
}

/// Rejects any raw token or `keeper-pair://` URI containing secrets on CLI argv.
pub fn reject_secret_argv_tokens(args: &[String]) -> Result<(), String> {
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if lower == "--token"
            || lower.starts_with("--token=")
            || lower == "--uri"
            || lower.starts_with("--uri=")
            || lower.contains("keeper-pair://")
            || lower.contains("token=")
            || arg.contains(REMOTE_TOKEN_PREFIX)
        {
            return Err(
                "Refusing secret token or keeper-pair:// URI on command-line argv (leaks to ps/shell history). Use --uri-stdin, --token-stdin, or interactive stdin prompt instead."
                    .to_owned(),
            );
        }
    }
    Ok(())
}

#[derive(Debug, Parser)]
#[command(
    name = "keeper",
    about = "Keeper owner-plane remote pairing & receiver management CLI",
    no_binary_name = true
)]
struct RemoteCli {
    /// Custom Keeper workspace data directory.
    #[arg(long = "data-dir", value_name = "PATH", global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: RemoteCommand,
}

#[derive(Debug, Subcommand)]
enum RemoteCommand {
    /// Manage paired Remote User Prompt Receivers (Agent VM sender side).
    #[command(name = "remote-user")]
    RemoteUser {
        #[command(subcommand)]
        action: RemoteUserAction,
    },
    /// Manage this host's Remote User Prompt Receiver (Desktop/Daemon receiver side).
    #[command(name = "remote-receiver")]
    RemoteReceiver {
        #[command(subcommand)]
        action: RemoteReceiverAction,
    },
}

#[derive(Debug, Subcommand)]
enum RemoteUserAction {
    /// Pair a remote user receiver (reads pairing URI via --uri-stdin, token via --token-stdin, or TTY prompt).
    Add(RemoteUserAddArgs),
    /// List paired remote users (never prints tokens).
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a paired remote user and delete its token from the OS keyring.
    Remove {
        alias: String,
        #[arg(long)]
        json: bool,
    },
    /// Show, set, or clear the default remote user alias.
    Default {
        alias: Option<String>,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        json: bool,
    },
    /// Ping a paired remote user receiver over pinned TLS 1.3 and report latency and transport.
    Test {
        alias: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct RemoteUserAddArgs {
    /// Optional local alias override (defaults to the pairing URI's owner label when using --uri-stdin).
    alias: Option<String>,
    /// Read a one-time `keeper-pair://v1?...` URI from stdin.
    #[arg(long = "uri-stdin", conflicts_with = "token_stdin")]
    uri_stdin: bool,
    /// Read a raw pairing Bearer token (`kp_rt_...`) from stdin (requires <alias>, --url, and --pin).
    #[arg(long = "token-stdin", conflicts_with = "uri_stdin")]
    token_stdin: bool,
    /// Receiver HTTPS origin (`https://<private-ip-or-host>:<port>`), required with --token-stdin.
    #[arg(long = "url", value_name = "HTTPS_URL")]
    url: Option<String>,
    /// Receiver leaf certificate SHA-256 hex fingerprint (64 hex chars), required with --token-stdin.
    #[arg(long = "pin", value_name = "SHA256")]
    pin: Option<String>,
    /// Optional friendly display name for this remote user.
    #[arg(long = "display-name", value_name = "NAME")]
    display_name: Option<String>,
    /// Set this remote user as the default target user when agents omit `target_user`.
    #[arg(long = "default")]
    set_default: bool,
    /// Allow loopback (`127.0.0.1` / `::1`) endpoint addresses (testing/local dev only).
    #[arg(long = "allow-loopback")]
    allow_loopback: bool,
    /// Output structured JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum RemoteReceiverAction {
    /// Enable and configure this host's Remote User Prompt Receiver.
    Enable {
        /// Owner label advertised in pairing URIs (e.g. `alice`).
        #[arg(long = "label", value_name = "OWNER")]
        label: Option<String>,
        /// Bind address (`IP:PORT`), e.g. `192.168.50.10:17435`.
        #[arg(long = "bind", value_name = "IP:PORT")]
        bind: Option<String>,
        /// Advertised hostname or IP included in generated `keeper-pair://` URIs.
        #[arg(long = "advertise", value_name = "HOST")]
        advertise: Option<String>,
        /// Permit loopback clients (testing/local dev only).
        #[arg(long = "allow-loopback")]
        allow_loopback: bool,
        #[arg(long)]
        json: bool,
    },
    /// Disable this host's Remote User Prompt Receiver.
    Disable {
        #[arg(long)]
        json: bool,
    },
    /// Show Remote Receiver configuration and paired VM labels (never prints tokens or URIs).
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Generate a new per-VM pairing and print the one-time `keeper-pair://v1?...` URI once.
    Pair {
        /// Unique VM/agent pairing label (e.g. `dev-vm-01`).
        #[arg(long = "label", value_name = "VM_LABEL")]
        label: String,
        #[arg(long)]
        json: bool,
    },
    /// Revoke an existing VM pairing by UUID or label.
    Revoke {
        id_or_label: String,
        #[arg(long)]
        json: bool,
    },
}

/// Runs a `remote-user` or `remote-receiver` owner-plane CLI command, printing output to stdout.
pub async fn run_remote_cli(args: &[String]) -> Result<(), String> {
    let output = run_remote_cli_with_io(args, None, None, None).await?;
    if !output.is_empty() {
        println!("{output}");
    }
    Ok(())
}

/// Testable entry point for owner-plane `remote-user` and `remote-receiver` CLI subcommands.
pub async fn run_remote_cli_with_io(
    args: &[String],
    data_dir_override: Option<&Path>,
    keyring_override: Option<Arc<dyn KeyringBackend>>,
    stdin_override: Option<&str>,
) -> Result<String, String> {
    // Strictly refuse raw secrets on argv BEFORE clap parses arguments!
    reject_secret_argv_tokens(args)?;

    let cli = RemoteCli::try_parse_from(args).map_err(|e| e.to_string())?;
    let data_dir = match (data_dir_override, cli.data_dir) {
        (_, Some(dir)) => dir,
        (Some(dir), None) => dir.to_path_buf(),
        (None, None) => LiveWorkspaceConfig::default_data_dir(),
    };

    match cli.command {
        RemoteCommand::RemoteUser { action } => {
            let store = match keyring_override {
                Some(kr) => RemoteUserStore::new_with_keyring(&data_dir, kr),
                None => RemoteUserStore::new(&data_dir),
            };
            run_remote_user_action(&store, action, stdin_override).await
        }
        RemoteCommand::RemoteReceiver { action } => run_remote_receiver_action(&data_dir, action),
    }
}

async fn run_remote_user_action(
    store: &RemoteUserStore,
    action: RemoteUserAction,
    stdin_override: Option<&str>,
) -> Result<String, String> {
    match action {
        RemoteUserAction::Add(add) => {
            let summary = if add.uri_stdin {
                let raw_uri = read_secret_line(stdin_override, None)?;
                let parsed = PairingUri::parse(raw_uri.as_str()).map_err(|e| e.to_string())?;
                store
                    .add_user_from_pairing_uri(
                        &parsed,
                        add.alias.as_deref(),
                        add.display_name.as_deref(),
                        add.set_default,
                        add.allow_loopback,
                    )
                    .map_err(|e| e.to_string())?
            } else if add.token_stdin {
                let alias = add
                    .alias
                    .as_deref()
                    .ok_or_else(|| "Alias is required when using --token-stdin.".to_owned())?;
                let url = add.url.as_deref().ok_or_else(|| {
                    "--url <https://...> is required when using --token-stdin.".to_owned()
                })?;
                let pin = add.pin.as_deref().ok_or_else(|| {
                    "--pin <sha256> is required when using --token-stdin.".to_owned()
                })?;
                let token = read_secret_line(stdin_override, None)?;
                store
                    .add_user(
                        alias,
                        add.display_name.as_deref(),
                        url,
                        pin,
                        token.as_str(),
                        add.set_default,
                        add.allow_loopback,
                    )
                    .map_err(|e| e.to_string())?
            } else if add.url.is_some() || add.pin.is_some() {
                let alias = add
                    .alias
                    .as_deref()
                    .ok_or_else(|| "Alias is required when using --url and --pin.".to_owned())?;
                let url = add
                    .url
                    .as_deref()
                    .ok_or_else(|| "--url <https://...> is required.".to_owned())?;
                let pin = add
                    .pin
                    .as_deref()
                    .ok_or_else(|| "--pin <sha256> is required.".to_owned())?;
                let token = read_secret_line(
                    stdin_override,
                    Some("Paste pairing token (kp_rt_...) and press Enter: "),
                )?;
                store
                    .add_user(
                        alias,
                        add.display_name.as_deref(),
                        url,
                        pin,
                        token.as_str(),
                        add.set_default,
                        add.allow_loopback,
                    )
                    .map_err(|e| e.to_string())?
            } else {
                let raw_uri = read_secret_line(
                    stdin_override,
                    Some("Paste keeper-pair://v1?... URI and press Enter: "),
                )?;
                let parsed = PairingUri::parse(raw_uri.as_str()).map_err(|e| e.to_string())?;
                store
                    .add_user_from_pairing_uri(
                        &parsed,
                        add.alias.as_deref(),
                        add.display_name.as_deref(),
                        add.set_default,
                        add.allow_loopback,
                    )
                    .map_err(|e| e.to_string())?
            };

            if add.json {
                serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())
            } else {
                Ok(format!(
                    "Paired remote user '{}' ({}) at {}{}",
                    summary.alias,
                    summary.display_name,
                    summary.endpoint_url,
                    if summary.is_default { " [default]" } else { "" }
                ))
            }
        }
        RemoteUserAction::List { json } => {
            let users = store.list_users();
            if json {
                serde_json::to_string_pretty(&users).map_err(|e| e.to_string())
            } else if users.is_empty() {
                Ok("No paired remote users.".to_owned())
            } else {
                let mut lines = Vec::with_capacity(users.len());
                for u in users {
                    let def = if u.is_default { " [default]" } else { "" };
                    let lb = if u.allow_loopback { " [loopback]" } else { "" };
                    let short_pin = &u.cert_sha256[..u.cert_sha256.len().min(12)];
                    lines.push(format!(
                        "{}{}  {}  pin:{}…{}",
                        u.alias, def, u.endpoint_url, short_pin, lb
                    ));
                }
                Ok(lines.join("\n"))
            }
        }
        RemoteUserAction::Remove { alias, json } => {
            let removed = store.remove_user(&alias).map_err(|e| e.to_string())?;
            if json {
                serde_json::to_string_pretty(&serde_json::json!({
                    "alias": alias,
                    "removed": removed,
                }))
                .map_err(|e| e.to_string())
            } else if removed {
                Ok(format!("Removed paired remote user '{alias}'."))
            } else {
                Err(format!("Remote user '{alias}' is not paired."))
            }
        }
        RemoteUserAction::Default { alias, clear, json } => {
            if clear {
                store.set_default_user(None).map_err(|e| e.to_string())?;
            } else if let Some(ref target) = alias {
                store
                    .set_default_user(Some(target))
                    .map_err(|e| e.to_string())?;
            }
            let current = store.default_target_user();
            if json {
                serde_json::to_string_pretty(&serde_json::json!({
                    "default_target_user": current,
                }))
                .map_err(|e| e.to_string())
            } else {
                match current {
                    Some(def) => Ok(format!("Default remote user: {def}")),
                    None => Ok("Default remote user: (none)".to_owned()),
                }
            }
        }
        RemoteUserAction::Test { alias, json } => {
            let cfg = store
                .resolve_client_config(&alias)
                .map_err(|e| e.to_string())?;
            let transport = detect_endpoint_transport(&cfg.endpoint_url).await;
            match ping_remote_user(&cfg).await {
                Ok((pong, latency_ms)) => {
                    if json {
                        serde_json::to_string_pretty(&serde_json::json!({
                            "alias": alias,
                            "reachable": true,
                            "latency_ms": latency_ms,
                            "owner_label": pong.owner_label,
                            "pairing_label": pong.pairing_label,
                            "remote_version": pong.keeper_version,
                            "mode": pong.mode,
                            "transport": transport,
                        }))
                        .map_err(|e| e.to_string())
                    } else {
                        Ok(format!(
                            "OK {} -> owner={} pairing={} version={} mode={} transport={} latency={}ms",
                            alias,
                            pong.owner_label,
                            pong.pairing_label,
                            pong.keeper_version,
                            pong.mode,
                            transport.as_deref().unwrap_or("unknown"),
                            latency_ms
                        ))
                    }
                }
                Err(err) => {
                    if json {
                        let out = serde_json::to_string_pretty(&serde_json::json!({
                            "alias": alias,
                            "reachable": false,
                            "latency_ms": null,
                            "owner_label": null,
                            "pairing_label": null,
                            "remote_version": null,
                            "transport": transport,
                            "error": err.to_string(),
                        }))
                        .map_err(|e| e.to_string())?;
                        Err(out)
                    } else {
                        Err(format!("Remote user '{alias}' ping failed: {err}"))
                    }
                }
            }
        }
    }
}

fn run_remote_receiver_action(
    data_dir: &Path,
    action: RemoteReceiverAction,
) -> Result<String, String> {
    match action {
        RemoteReceiverAction::Enable {
            label,
            bind,
            advertise,
            allow_loopback,
            json,
        } => {
            let mut cfg = load_remote_receiver_config(data_dir)?;
            cfg.enabled = true;
            if let Some(l) = label {
                cfg.owner_label = validate_remote_alias(&l).map_err(|e| e.to_string())?;
            }
            if let Some(b) = bind {
                validate_receiver_bind_addr(&b)?;
                cfg.bind_addr = b;
            }
            if let Some(adv) = advertise {
                if adv.trim().is_empty() {
                    cfg.advertise_host = None;
                } else {
                    cfg.advertise_host = Some(validate_advertise_host(&adv)?);
                }
            }
            if allow_loopback {
                cfg.allow_loopback = true;
            }
            let (_, _, cert_sha256) = load_or_generate_receiver_tls(data_dir)?;
            save_remote_receiver_config(data_dir, &cfg)?;

            let status =
                status_dto_from_config(data_dir, &cfg, false, false, None, Some(cert_sha256), None);
            if json {
                serde_json::to_string_pretty(&status).map_err(|e| e.to_string())
            } else {
                let mut msg = format!(
                    "Remote Prompt Receiver enabled (owner={}, bind={}, advertise={}:{}, pin={})",
                    status.owner_label,
                    status.bind_addr,
                    status.advertise_host,
                    status.port,
                    status.cert_sha256
                );
                if cfg
                    .bind_addr
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|a| a.ip().is_unspecified())
                {
                    msg.push_str("\nWARNING: Binding on 0.0.0.0 / [::] exposes the TLS listener on all interfaces; per-VM Bearer tokens are the primary security boundary on shared LANs.");
                }
                Ok(msg)
            }
        }
        RemoteReceiverAction::Disable { json } => {
            let mut cfg = load_remote_receiver_config(data_dir)?;
            cfg.enabled = false;
            save_remote_receiver_config(data_dir, &cfg)?;
            let status = status_dto_from_config(data_dir, &cfg, false, false, None, None, None);
            if json {
                serde_json::to_string_pretty(&status).map_err(|e| e.to_string())
            } else {
                Ok("Remote Prompt Receiver disabled.".to_owned())
            }
        }
        RemoteReceiverAction::Status { json } => {
            let cfg = load_remote_receiver_config(data_dir)?;
            let status = status_dto_from_config(data_dir, &cfg, false, false, None, None, None);
            if json {
                serde_json::to_string_pretty(&status).map_err(|e| e.to_string())
            } else {
                let mut lines = vec![
                    format!("Enabled:    {}", status.enabled),
                    format!("Owner:      {}", status.owner_label),
                    format!("Bind:       {}", status.bind_addr),
                    format!("Advertise:  {}:{}", status.advertise_host, status.port),
                    format!("Loopback:   {}", status.allow_loopback),
                    format!(
                        "Cert SHA256:{}",
                        if status.cert_sha256.is_empty() {
                            " (not yet generated)"
                        } else {
                            &status.cert_sha256
                        }
                    ),
                    format!("Pairings:   {}", status.pairings.len()),
                ];
                for p in &status.pairings {
                    lines.push(format!(
                        "  - {} ({}, created {})",
                        p.label, p.id, p.created_at
                    ));
                }
                Ok(lines.join("\n"))
            }
        }
        RemoteReceiverAction::Pair { label, json } => {
            let (summary, pairing_uri, _) = create_pairing(data_dir, &label, None)?;
            if json {
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "pairing": summary,
                    "pairing_uri": pairing_uri.as_str(),
                }))
                .map_err(|e| e.to_string())?;
                drop(pairing_uri);
                Ok(out)
            } else {
                let out = format!(
                    "Created remote pairing '{}' (id={}).\nOne-time pairing URI (shown once — pipe to `keeper remote-user add --uri-stdin` on the Agent VM):\n{}",
                    summary.label,
                    summary.id,
                    pairing_uri.as_str()
                );
                drop(pairing_uri);
                Ok(out)
            }
        }
        RemoteReceiverAction::Revoke { id_or_label, json } => {
            let (removed, cfg) = revoke_pairing(data_dir, &id_or_label)?;
            let status = status_dto_from_config(data_dir, &cfg, false, false, None, None, None);
            if json {
                serde_json::to_string_pretty(&serde_json::json!({
                    "revoked": removed,
                    "remaining_pairings": status.pairings,
                }))
                .map_err(|e| e.to_string())
            } else if removed {
                Ok(format!("Revoked remote pairing '{id_or_label}'."))
            } else {
                Err(format!("Remote pairing '{id_or_label}' not found."))
            }
        }
    }
}

fn read_secret_line(
    stdin_override: Option<&str>,
    interactive_prompt: Option<&str>,
) -> Result<Zeroizing<String>, String> {
    if let Some(raw) = stdin_override {
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            return Err("No secret input provided on stdin.".to_owned());
        }
        return Ok(Zeroizing::new(trimmed));
    }

    if let Some(prompt) = interactive_prompt {
        if !io::stdin().is_terminal() {
            return Err(
                "Standard input is not an interactive terminal; pass --uri-stdin or --token-stdin."
                    .to_owned(),
            );
        }
        let mut stderr = io::stderr();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
    }

    let stdin = io::stdin();
    let mut line = Zeroizing::new(String::new());
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|err| format!("Failed reading secret input from stdin: {err}"))?;
    let trimmed = line.trim().to_owned();
    if trimmed.is_empty() {
        return Err("Empty secret input provided.".to_owned());
    }
    Ok(Zeroizing::new(trimmed))
}

/// Best-effort transport classification (`"tailscale"`, `"lan"`, `"loopback"`) for an endpoint URL.
pub async fn detect_endpoint_transport(endpoint_url: &str) -> Option<String> {
    let dest = Destination::parse_https_origin(endpoint_url).ok()?;
    if let Ok(ip) = dest.host.parse::<IpAddr>() {
        return Some(classify_private_transport(ip).to_owned());
    }
    let mut addrs = tokio::net::lookup_host((dest.host.as_str(), dest.port))
        .await
        .ok()?;
    addrs
        .next()
        .map(|addr| classify_private_transport(addr.ip()).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use keeper_platform::keyring::InMemoryKeyring;
    use tempfile::tempdir;

    #[test]
    fn remote_cli_refuses_raw_token_and_uri_on_argv() {
        let forbidden_cases = [
            vec![
                "remote-user".into(),
                "add".into(),
                "alice".into(),
                "--token".into(),
                "kp_rt_secret_0123456789abcdefghijklmnopqrstuvwxyz".into(),
            ],
            vec![
                "remote-user".into(),
                "add".into(),
                "alice".into(),
                "--token=kp_rt_secret_0123456789abcdefghijklmnopqrstuvwxyz".into(),
            ],
            vec![
                "remote-user".into(),
                "add".into(),
                "--uri".into(),
                "keeper-pair://v1?user=alice&url=https://192.168.50.10:17435&pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&token=kp_rt_secret_0123456789abcdefghijklmnopqrstuvwxyz".into(),
            ],
            vec![
                "remote-user".into(),
                "add".into(),
                "keeper-pair://v1?user=alice&url=https://192.168.50.10:17435&pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&token=kp_rt_secret_0123456789abcdefghijklmnopqrstuvwxyz".into(),
            ],
        ];

        for args in forbidden_cases {
            let err = reject_secret_argv_tokens(&args).unwrap_err();
            assert!(
                err.contains("Refusing secret token"),
                "unexpected error: {err}"
            );
        }
    }

    #[tokio::test]
    async fn remote_cli_end_to_end_receiver_and_user_crud_without_leaking_tokens() {
        let receiver_dir = tempdir().unwrap();
        let sender_dir = tempdir().unwrap();
        let kr: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());

        // 1. Enable receiver & create pairing.
        let enable_out = run_remote_cli_with_io(
            &[
                "remote-receiver".into(),
                "enable".into(),
                "--label".into(),
                "alice".into(),
                "--bind".into(),
                "127.0.0.1:17435".into(),
                "--allow-loopback".into(),
            ],
            Some(receiver_dir.path()),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(enable_out.contains("owner=alice"));

        let pair_json = run_remote_cli_with_io(
            &[
                "remote-receiver".into(),
                "pair".into(),
                "--label".into(),
                "dev-vm-01".into(),
                "--json".into(),
            ],
            Some(receiver_dir.path()),
            None,
            None,
        )
        .await
        .unwrap();
        let pair_val: serde_json::Value = serde_json::from_str(&pair_json).unwrap();
        let pairing_uri = pair_val["pairing_uri"].as_str().unwrap().to_owned();
        let parsed = PairingUri::parse(&pairing_uri).unwrap();

        // Status NEVER prints tokens or pairing URIs.
        let status_out = run_remote_cli_with_io(
            &["remote-receiver".into(), "status".into(), "--json".into()],
            Some(receiver_dir.path()),
            None,
            None,
        )
        .await
        .unwrap();
        assert!(!status_out.contains(parsed.token.as_str()));
        assert!(!status_out.contains("keeper-pair://"));
        assert!(status_out.contains("dev-vm-01"));

        // 2. Add remote user via --uri-stdin.
        let add_out = run_remote_cli_with_io(
            &[
                "remote-user".into(),
                "add".into(),
                "--uri-stdin".into(),
                "--default".into(),
                "--allow-loopback".into(),
                "--json".into(),
            ],
            Some(sender_dir.path()),
            Some(Arc::clone(&kr)),
            Some(&pairing_uri),
        )
        .await
        .unwrap();
        assert!(add_out.contains("\"alias\": \"alice\""));
        assert!(!add_out.contains(parsed.token.as_str()));

        // List never prints tokens.
        let list_out = run_remote_cli_with_io(
            &["remote-user".into(), "list".into()],
            Some(sender_dir.path()),
            Some(Arc::clone(&kr)),
            None,
        )
        .await
        .unwrap();
        assert!(list_out.contains("alice [default]"));
        assert!(!list_out.contains(parsed.token.as_str()));

        // Clear default and remove user.
        run_remote_cli_with_io(
            &["remote-user".into(), "default".into(), "--clear".into()],
            Some(sender_dir.path()),
            Some(Arc::clone(&kr)),
            None,
        )
        .await
        .unwrap();
        run_remote_cli_with_io(
            &["remote-user".into(), "remove".into(), "alice".into()],
            Some(sender_dir.path()),
            Some(Arc::clone(&kr)),
            None,
        )
        .await
        .unwrap();

        // Revoke pairing & disable receiver.
        run_remote_cli_with_io(
            &[
                "remote-receiver".into(),
                "revoke".into(),
                "dev-vm-01".into(),
            ],
            Some(receiver_dir.path()),
            None,
            None,
        )
        .await
        .unwrap();
        run_remote_cli_with_io(
            &["remote-receiver".into(), "disable".into()],
            Some(receiver_dir.path()),
            None,
            None,
        )
        .await
        .unwrap();
    }
}
