//! `keeper-service` binary: Windows Service dispatcher (`KeeperConnectService` and
//! `KeeperBrokerService`) and foreground WFP helper mode.
//!
//! Gated cleanly for non-Windows platforms so `cargo test --workspace` compiles with zero
//! warnings on both Windows and Linux.

#[cfg(windows)]
mod win_main {
    use std::str::FromStr;

    use keeper_platform::ipc::validate_windows_sid;
    use keeper_platform::service::KeeperServiceKind;
    use keeper_platform::{Result, SandboxError};

    struct CliArgs {
        kind: KeeperServiceKind,
        service_name: String,
        owner_sid: String,
        foreground: bool,
    }

    fn parse_args() -> Result<CliArgs> {
        let mut args = std::env::args().skip(1);
        let mut kind = KeeperServiceKind::Broker;
        let mut service_name = kind.service_name().to_owned();
        let mut owner_sid: Option<String> = None;
        let mut foreground = false;

        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--service" => {
                    let val = args.next().ok_or_else(|| {
                        SandboxError::Service("--service requires a service name".into())
                    })?;
                    kind = KeeperServiceKind::from_str(&val)?;
                    service_name = val;
                }
                "--owner-sid" => {
                    let val = args.next().ok_or_else(|| {
                        SandboxError::Service("--owner-sid requires a Windows SID".into())
                    })?;
                    validate_windows_sid(&val)?;
                    owner_sid = Some(val);
                }
                "--foreground" => foreground = true,
                other => {
                    return Err(SandboxError::Service(format!(
                        "unexpected keeper-service argument: {other}"
                    )));
                }
            }
        }

        let owner_sid = owner_sid
            .ok_or_else(|| SandboxError::Service("--owner-sid <SID> is required".into()))?;

        Ok(CliArgs {
            kind,
            service_name,
            owner_sid,
            foreground,
        })
    }

    pub fn run_service() -> Result<()> {
        let cli = parse_args()?;

        if !cli.foreground {
            return keeper_platform::service::windows_scm::run_windows_service_dispatcher_named(
                cli.kind,
                cli.service_name,
                cli.owner_sid,
            );
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        rt.block_on(async move {
            let (_tx, rx) = tokio::sync::watch::channel(false);
            match cli.kind {
                KeeperServiceKind::Broker => {
                    let pipe_cfg =
                        keeper_platform::service::wfp_pipe_server_config(&cli.owner_sid)?;
                    let pipe_srv = std::sync::Arc::new(
                        keeper_platform::ipc::windows_pipe::WindowsNamedPipeServer::bind(pipe_cfg)?,
                    );
                    let wfp_mgr = std::sync::Arc::new(
                        keeper_platform::wfp::windows_wfp::WindowsWfpManager::open_dynamic()?,
                    );
                    let server = keeper_platform::service::WfpPipeServer::new(
                        cli.owner_sid,
                        pipe_srv,
                        wfp_mgr,
                    )?;
                    server.run(rx).await
                }
                KeeperServiceKind::Connect => Ok(()),
            }
        })
    }
}

#[cfg(windows)]
fn main() {
    if let Err(err) = win_main::run_service() {
        eprintln!("keeper-service error: {err}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("keeper-service is only supported on Windows (use systemd user unit on Linux).");
    std::process::exit(1);
}
