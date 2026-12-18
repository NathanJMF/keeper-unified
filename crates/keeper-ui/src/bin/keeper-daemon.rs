//! Standalone headless Keeper daemon binary (`keeper-daemon`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use keeper_ui::daemon::{run_headless_daemon, HeadlessDaemonOptions};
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();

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

    let options = HeadlessDaemonOptions {
        data_dir: cli.data_dir,
        autonomous_only: cli.autonomous_only,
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
    fn keeper_daemon_parses_data_dir_and_autonomous_only() {
        let parsed = Cli::try_parse_from([
            "keeper-daemon",
            "--data-dir",
            "/tmp/keeper-headless-test",
            "--autonomous-only",
        ])
        .expect("valid daemon flags");
        assert_eq!(
            parsed.data_dir,
            Some(PathBuf::from("/tmp/keeper-headless-test"))
        );
        assert!(parsed.autonomous_only);
    }
}
