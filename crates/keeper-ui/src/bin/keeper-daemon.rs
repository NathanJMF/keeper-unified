//! Standalone headless Keeper daemon binary (`keeper-daemon`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use keeper_ui::daemon::{run_headless_daemon, HeadlessDaemonOptions};
use keeper_ui::owner_plane::DEFAULT_OWNER_PLANE_BIND;
use keeper_ui::remote_cli::{is_remote_cli_subcommand, run_remote_cli};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "keeper-daemon", version, about = "Keeper headless daemon")]
struct Cli {
    /// Custom Keeper workspace data directory.
    #[arg(long = "data-dir", value_name = "PATH")]
    data_dir: Option<PathBuf>,

    /// Restrict unlocking strictly to vaults marked Autonomous Sandbox Mode.
    #[arg(long = "autonomous-only")]
    autonomous_only: bool,

    /// Bind address (`IP:PORT`) for the Headless Server Owner Plane HTTPS server.
    #[arg(
        long = "owner-plane-bind",
        value_name = "ADDR:PORT",
        default_value = DEFAULT_OWNER_PLANE_BIND
    )]
    owner_plane_bind: String,

    /// Additional allowed Host header and TLS SAN hostname (repeatable).
    #[arg(long = "owner-plane-host", value_name = "HOST")]
    owner_plane_hosts: Vec<String>,

    /// Disable the Headless Server Owner Plane HTTPS server.
    #[arg(long = "owner-plane-disable")]
    owner_plane_disable: bool,

    /// Interactive helper to initialize or rotate the Owner Plane Argon2id passphrase.
    #[arg(long = "set-owner-passphrase")]
    set_owner_passphrase: bool,

    /// Path to a registered `.kdbx` vault used to prove master-password ownership during
    /// `--set-owner-passphrase` recovery.
    #[arg(long = "reset-with-vault", value_name = "PATH")]
    reset_with_vault: Option<PathBuf>,

    /// Enable isolated E2E test isolation flags.
    #[arg(long = "e2e-mode", hide = true)]
    e2e_mode: bool,

    /// Isolated broker IPC endpoint (requires `--e2e-mode`).
    #[arg(long = "e2e-broker-endpoint", value_name = "ENDPOINT", hide = true)]
    e2e_broker_endpoint: Option<String>,

    /// Isolated consumer IPC endpoint (requires `--e2e-mode`).
    #[arg(long = "e2e-consumer-endpoint", value_name = "ENDPOINT", hide = true)]
    e2e_consumer_endpoint: Option<String>,

    /// Isolated MCP connect IPC endpoint (requires `--e2e-mode`).
    #[arg(long = "e2e-connect-endpoint", value_name = "ENDPOINT", hide = true)]
    e2e_connect_endpoint: Option<String>,

    /// Skip spawning `keeper-runner` (requires `--e2e-mode`).
    #[arg(long = "e2e-skip-mcp-runner", hide = true)]
    e2e_skip_mcp_runner: bool,

    /// Read initial Owner Plane passphrase once from stdin on a brand-new empty `--data-dir`
    /// (requires `--e2e-mode`).
    #[arg(long = "owner-plane-passphrase-stdin", hide = true)]
    owner_plane_passphrase_stdin: bool,

    /// Optional Remote Prompt Receiver bind address (`IP:PORT`) override.
    #[arg(long = "remote-receiver-bind", value_name = "IP:PORT")]
    remote_receiver_bind: Option<String>,

    /// Optional Remote Prompt Receiver owner label override.
    #[arg(long = "remote-receiver-label", value_name = "OWNER")]
    remote_receiver_label: Option<String>,

    /// Allow loopback peers on the Remote Prompt Receiver (testing/local dev only).
    #[arg(long = "remote-receiver-allow-loopback")]
    remote_receiver_allow_loopback: bool,
}

impl Cli {
    fn into_options(self) -> Result<HeadlessDaemonOptions, String> {
        let options = HeadlessDaemonOptions {
            data_dir: self.data_dir,
            autonomous_only: self.autonomous_only,
            owner_plane_bind: self.owner_plane_bind,
            owner_plane_hosts: self.owner_plane_hosts,
            owner_plane_disable: self.owner_plane_disable,
            set_owner_passphrase: self.set_owner_passphrase,
            reset_with_vault: self.reset_with_vault,
            e2e_mode: self.e2e_mode,
            e2e_broker_endpoint: self.e2e_broker_endpoint,
            e2e_consumer_endpoint: self.e2e_consumer_endpoint,
            e2e_connect_endpoint: self.e2e_connect_endpoint,
            e2e_skip_mcp_runner: self.e2e_skip_mcp_runner,
            owner_plane_passphrase_stdin: self.owner_plane_passphrase_stdin,
            remote_receiver_bind: self.remote_receiver_bind,
            remote_receiver_label: self.remote_receiver_label,
            remote_receiver_allow_loopback: self.remote_receiver_allow_loopback,
        };
        options.validate()?;
        Ok(options)
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if is_remote_cli_subcommand(&raw_args) {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("keeper-daemon failed to initialize async runtime: {err}");
                return ExitCode::FAILURE;
            }
        };
        return match rt.block_on(run_remote_cli(&raw_args)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("keeper-daemon error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let cli = Cli::parse();
    let options = match cli.into_options() {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("keeper-daemon error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .try_init();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("keeper-daemon failed to initialize async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run_headless_daemon(options)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("keeper-daemon error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn keeper_daemon_supports_version_flags() {
        for flag in ["--version", "-V"] {
            let err = Cli::try_parse_from(["keeper-daemon", flag]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::DisplayVersion);
            assert_eq!(
                err.to_string().trim(),
                format!("keeper-daemon {}", env!("CARGO_PKG_VERSION"))
            );
        }
    }

    #[test]
    fn keeper_daemon_parses_owner_plane_and_daemon_flags() {
        let parsed = Cli::try_parse_from([
            "keeper-daemon",
            "--data-dir",
            "/tmp/keeper-headless-test",
            "--autonomous-only",
            "--owner-plane-bind",
            "127.0.0.1:18430",
            "--owner-plane-host",
            "keeper.example.test",
            "--owner-plane-host",
            "keeper-alt.example.test",
        ])
        .expect("valid daemon flags")
        .into_options()
        .expect("valid options");
        assert_eq!(
            parsed.data_dir,
            Some(PathBuf::from("/tmp/keeper-headless-test"))
        );
        assert!(parsed.autonomous_only);
        assert_eq!(parsed.owner_plane_bind, "127.0.0.1:18430");
        assert_eq!(
            parsed.owner_plane_hosts,
            vec!["keeper.example.test", "keeper-alt.example.test"]
        );
        assert!(!parsed.owner_plane_disable);
    }

    #[test]
    fn keeper_daemon_rejects_e2e_flags_without_e2e_mode() {
        for flag in [
            vec!["keeper-daemon", "--owner-plane-passphrase-stdin"],
            vec!["keeper-daemon", "--e2e-skip-mcp-runner"],
            vec!["keeper-daemon", "--e2e-broker-endpoint", "/tmp/b.sock"],
            vec!["keeper-daemon", "--e2e-consumer-endpoint", "/tmp/c.sock"],
            vec!["keeper-daemon", "--e2e-connect-endpoint", "/tmp/m.sock"],
        ] {
            let parsed = Cli::try_parse_from(flag).expect("clap parse");
            assert!(
                parsed.into_options().is_err(),
                "E2E flag must be rejected without --e2e-mode"
            );
        }

        let allowed = Cli::try_parse_from([
            "keeper-daemon",
            "--e2e-mode",
            "--owner-plane-passphrase-stdin",
            "--e2e-skip-mcp-runner",
        ])
        .expect("clap parse")
        .into_options()
        .expect("valid with --e2e-mode");
        assert!(allowed.e2e_mode);
        assert!(allowed.owner_plane_passphrase_stdin);
        assert!(allowed.e2e_skip_mcp_runner);
    }
}
