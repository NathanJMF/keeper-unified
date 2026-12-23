//! Tier 2 — Ergonomic command runner (`run_command` / `keeper run`).
//!
//! Honest security model: **"Accidental-Leak Redaction & Audit — Child Process Receives Raw
//! Secret (Not Adversarial Containment)"**.
//!
//! Capabilities & safeguards:
//! - Resolves normal user executables on `PATH` via [`keeper_platform::paths::resolve_executable_on_path`].
//! - Supports `--env`, `--env-file` template parsing (`KEY=kp://...`), `--file` (materialized in
//!   [`keeper_platform::acl::EphemeralSecretDir`] — RAM-backed tmpfs on Linux, owner-only DACL on
//!   Windows, overwritten + unlinked on `Drop`), and `--stdin`.
//! - Attaches the child to [`keeper_platform::process::ProcessGuard`] (`KILL_ON_JOB_CLOSE` Job
//!   Object on Windows; `setpgid`/`killpg` on Linux) with configurable timeout (default 60s, max 300s).
//! - Exfil-friction guardrail rejecting trivial dump invocations (`printenv`, `env`, `set`,
//!   `Get-ChildItem Env:`, or direct `cat`/`type`/`Get-Content` targeting an injected ephemeral file).
//! - Always-on streaming multi-variant [`keeper_core::redactor::StreamingRedactor`] across both
//!   `stdout` and `stderr` (capped 256 KiB each).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use keeper_core::redactor::SecretRedactor;
use keeper_core::uri::SecretUri;
use keeper_platform::acl::EphemeralSecretDir;
use keeper_platform::paths::resolve_executable_on_path;
use keeper_platform::process::{configure_tokio_command, ProcessGuard};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::contract::TransportError;
use crate::proxy::{read_stream_redacted, MAX_CHILD_STREAM_BYTES};

/// Default Tier 2 command execution timeout in seconds.
pub const DEFAULT_RUN_TIMEOUT_SECS: u64 = 60;
/// Maximum Tier 2 command execution timeout in seconds.
pub const MAX_RUN_TIMEOUT_SECS: u64 = 300;

/// Environment variable secret binding (`--env VAR=kp://...`).
#[derive(Clone)]
pub struct SecretEnvBinding {
    pub var_name: String,
    pub label: String,
    pub value: Zeroizing<String>,
    pub username: Option<String>,
}

impl std::fmt::Debug for SecretEnvBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretEnvBinding")
            .field("var_name", &self.var_name)
            .field("label", &self.label)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Ephemeral file secret binding (`--file VAR=kp://...`).
#[derive(Clone)]
pub struct SecretFileBinding {
    pub var_name: String,
    pub filename: String,
    pub label: String,
    pub bytes: Zeroizing<Vec<u8>>,
    pub username: Option<String>,
}

impl std::fmt::Debug for SecretFileBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretFileBinding")
            .field("var_name", &self.var_name)
            .field("filename", &self.filename)
            .field("label", &self.label)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

/// Standard-input secret binding (`--stdin kp://...`).
#[derive(Clone)]
pub struct SecretStdinBinding {
    pub label: String,
    pub bytes: Zeroizing<Vec<u8>>,
    pub username: Option<String>,
}

impl std::fmt::Debug for SecretStdinBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStdinBinding")
            .field("label", &self.label)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

/// Full specification for a Tier 2 [`run_tier2_command`] execution.
#[derive(Debug, Clone)]
pub struct RunCommandSpec {
    pub command: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env_secrets: Vec<SecretEnvBinding>,
    pub extra_env: BTreeMap<String, String>,
    pub file_secrets: Vec<SecretFileBinding>,
    pub stdin_secret: Option<SecretStdinBinding>,
    pub timeout_secs: u64,
}

/// Result returned by [`run_tier2_command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunCommandResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub redacted_matches: usize,
    pub timed_out: bool,
}

/// Parses a `--env-file` template file containing `KEY=kp://...` lines.
///
/// Blank lines and `#` comment lines are ignored. Every entry must map a valid POSIX/Windows
/// environment variable identifier to a syntactically valid `kp://` [`SecretUri`].
pub fn parse_env_file_template(contents: &str) -> Result<Vec<(String, String)>, TransportError> {
    let mut out = Vec::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((var_raw, uri_raw)) = line.split_once('=') else {
            return Err(TransportError::InvalidUsage(format!(
                "invalid --env-file line {}: expected VAR=kp://...",
                idx + 1
            )));
        };
        let var = var_raw.trim();
        let uri = uri_raw.trim().trim_matches('"').trim_matches('\'');
        validate_env_var_name(var)?;
        SecretUri::parse(uri).map_err(|e| {
            TransportError::InvalidUsage(format!(
                "invalid kp:// URI on --env-file line {}: {e}",
                idx + 1
            ))
        })?;
        out.push((var.to_owned(), uri.to_owned()));
    }
    Ok(out)
}

/// Validates an environment variable name (`[A-Za-z_][A-Za-z0-9_]*`, max 64 chars).
pub fn validate_env_var_name(name: &str) -> Result<(), TransportError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(TransportError::InvalidUsage(format!(
            "invalid environment variable name '{name}'"
        )));
    }
    Ok(())
}

/// Exfil-friction guardrail rejecting trivial dump invocations:
/// - `printenv`, `env`, `set` (direct executable or shell command body)
/// - `Get-ChildItem Env:` (and aliases `gci env:`, `ls env:`, `dir env:`)
/// - Direct `cat` / `type` / `Get-Content` targeting an injected ephemeral file path or its variable.
pub fn check_exfil_guardrail(
    command: &[String],
    ephemeral_file_vars: &[String],
    ephemeral_file_paths: &[PathBuf],
) -> Result<(), TransportError> {
    let Some(_) = command.first() else {
        return Err(TransportError::InvalidUsage(
            "run_command requires a non-empty command".to_owned(),
        ));
    };

    // Unwrap leading `env` wrapper(s) (`env [flags/KEY=VAL...] <cmd> ...`).
    // If `env` has no remaining command (e.g. `env`, `env -0`, `env -u FOO`, `env A=1`),
    // it dumps the environment and is blocked immediately.
    let mut effective: &[String] = command;
    while let Some(first) = effective.first() {
        if executable_stem_lower(first) != "env" {
            break;
        }
        let mut idx = 1usize;
        while idx < effective.len() {
            let tok = effective[idx].as_str();
            if tok == "--" {
                idx += 1;
                break;
            }
            if matches!(tok, "-u" | "-C" | "--unset" | "--chdir") {
                idx += 2;
                continue;
            }
            if matches!(tok, "-S" | "--split-string") {
                if let Some(script) = effective.get(idx + 1) {
                    if shell_script_is_trivial_dump(
                        script,
                        ephemeral_file_vars,
                        ephemeral_file_paths,
                    ) {
                        return Err(TransportError::InvalidUsage(
                            "blocked by Tier 2 exfil-friction guardrail: trivial secret dump command in env -S is forbidden"
                                .to_owned(),
                        ));
                    }
                }
                idx += 2;
                continue;
            }
            if let Some(script) = tok.strip_prefix("--split-string=") {
                if shell_script_is_trivial_dump(script, ephemeral_file_vars, ephemeral_file_paths) {
                    return Err(TransportError::InvalidUsage(
                        "blocked by Tier 2 exfil-friction guardrail: trivial secret dump command in env --split-string is forbidden"
                            .to_owned(),
                    ));
                }
                idx += 1;
                continue;
            }
            if tok.starts_with('-') || tok.contains('=') {
                idx += 1;
                continue;
            }
            break;
        }
        if idx >= effective.len() {
            return Err(TransportError::InvalidUsage(
                "blocked by Tier 2 exfil-friction guardrail: trivial environment dump command 'env' is forbidden"
                    .to_owned(),
            ));
        }
        effective = &effective[idx..];
    }

    let first = effective
        .first()
        .expect("effective command is non-empty after env unwrap");
    let exe_base = executable_stem_lower(first);

    // 1. Direct trivial env-dumping binaries.
    if matches!(exe_base.as_str(), "printenv" | "set") {
        return Err(TransportError::InvalidUsage(format!(
            "blocked by Tier 2 exfil-friction guardrail: trivial environment dump command '{exe_base}' is forbidden"
        )));
    }

    // 2. Direct file-dumping tools (`cat`, `type`, `get-content`, `gc`, `more`, `head`, `tail`)
    //    targeting an injected ephemeral file path or its env var.
    if matches!(
        exe_base.as_str(),
        "cat" | "type" | "get-content" | "gc" | "more" | "head" | "tail"
    ) {
        for arg in &effective[1..] {
            if arg_targets_ephemeral_file(arg, ephemeral_file_vars, ephemeral_file_paths) {
                return Err(TransportError::InvalidUsage(format!(
                    "blocked by Tier 2 exfil-friction guardrail: direct '{exe_base}' on an injected ephemeral secret file is forbidden"
                )));
            }
        }
    }

    // 3. Shell invocations (`cmd`, `powershell`, `pwsh`, `sh`, `bash`, `zsh`, `fish`)
    //    containing trivial dump commands (`printenv`, `env`, `set`, `Get-ChildItem Env:`,
    //    or `cat`/`type`/`Get-Content`/`head`/`tail` targeting an injected ephemeral file).
    let is_shell = matches!(
        exe_base.as_str(),
        "sh" | "bash" | "zsh" | "fish" | "dash" | "cmd" | "powershell" | "pwsh"
    );
    if is_shell {
        let joined = effective[1..].join(" ");
        if shell_script_is_trivial_dump(&joined, ephemeral_file_vars, ephemeral_file_paths) {
            return Err(TransportError::InvalidUsage(
                "blocked by Tier 2 exfil-friction guardrail: trivial secret dump command in shell invocation is forbidden"
                    .to_owned(),
            ));
        }
    }

    Ok(())
}

fn executable_stem_lower(program: &str) -> String {
    let base = program
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    base.strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".com"))
        .or_else(|| base.strip_suffix(".bat"))
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(&base)
        .to_owned()
}

fn arg_targets_ephemeral_file(
    arg: &str,
    ephemeral_file_vars: &[String],
    ephemeral_file_paths: &[PathBuf],
) -> bool {
    let arg_lower = arg
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    for path in ephemeral_file_paths {
        let p_str = path.to_string_lossy().to_ascii_lowercase();
        if !p_str.is_empty() && arg_lower.contains(&p_str) {
            return true;
        }
    }
    for var in ephemeral_file_vars {
        let v_lower = var.to_ascii_lowercase();
        let patterns = [
            format!("${v_lower}"),
            format!("${{{v_lower}}}"),
            format!("%{v_lower}%"),
            format!("$env:{v_lower}"),
        ];
        if patterns.iter().any(|p| arg_lower.contains(p)) {
            return true;
        }
    }
    false
}

fn shell_script_is_trivial_dump(
    script: &str,
    ephemeral_file_vars: &[String],
    ephemeral_file_paths: &[PathBuf],
) -> bool {
    let lower = script.to_ascii_lowercase();

    // Check PowerShell `Get-ChildItem Env:` and aliases (`gci env:`, `ls env:`, `dir env:`).
    for ps_dump in ["get-childitem env:", "gci env:", "ls env:", "dir env:"] {
        if lower.contains(ps_dump) {
            return true;
        }
    }

    // Split shell command clauses (`;`, `&&`, `||`, `|`, `\n`) and check leading verb of each clause.
    for clause in lower.split([';', '|', '&', '\n', '\r']) {
        let trimmed = clause.trim();
        let raw_tokens: Vec<&str> = trimmed.split_whitespace().collect();
        // Skip arbitrary leading shell flags (`-*`, Windows `/*` without path separator) and
        // `-executionpolicy <val>` / `-ep <val>`.
        let mut idx = 0usize;
        while idx < raw_tokens.len() {
            let tok = raw_tokens[idx].trim_matches('"').trim_matches('\'');
            if matches!(tok, "-executionpolicy" | "-ep") {
                idx += 2;
                continue;
            }
            if tok.starts_with('-') || (tok.starts_with('/') && !tok[1..].contains('/')) {
                idx += 1;
                continue;
            }
            break;
        }
        let mut tokens = &raw_tokens[idx.min(raw_tokens.len())..];

        // Unwrap leading `env` tokens inside the clause (`env`, `env -u FOO`, `env printenv`, etc.).
        while let Some(&first_raw) = tokens.first() {
            let first = executable_stem_lower(first_raw.trim_matches('"').trim_matches('\''));
            if first != "env" {
                break;
            }
            let mut j = 1usize;
            while j < tokens.len() {
                let t = tokens[j].trim_matches('"').trim_matches('\'');
                if t == "--" {
                    j += 1;
                    break;
                }
                if matches!(t, "-u" | "-c" | "--unset" | "--chdir") {
                    j += 2;
                    continue;
                }
                if t.starts_with('-') || t.contains('=') {
                    j += 1;
                    continue;
                }
                break;
            }
            if j >= tokens.len() {
                return true;
            }
            tokens = &tokens[j..];
        }

        let Some(&verb_raw) = tokens.first() else {
            continue;
        };
        let verb = executable_stem_lower(verb_raw.trim_matches('"').trim_matches('\''));
        if verb == "printenv" {
            return true;
        }
        if verb == "set" {
            // Bare `set` or `set` with only flags (and no `=` assignment) dumps environment/vars.
            let trailing = &tokens[1..];
            let all_flags = trailing
                .iter()
                .all(|a| a.trim_matches('"').trim_matches('\'').starts_with('-'));
            let is_assignment = trailing.iter().any(|a| a.contains('='));
            if trailing.is_empty() || (all_flags && !is_assignment) {
                return true;
            }
        }
        if matches!(
            verb.as_str(),
            "cat" | "type" | "get-content" | "gc" | "more" | "head" | "tail"
        ) {
            let rest = tokens[1..].join(" ");
            if arg_targets_ephemeral_file(&rest, ephemeral_file_vars, ephemeral_file_paths) {
                return true;
            }
        }
    }

    false
}

/// Executes a Tier 2 local command with secret env/file/stdin injection, `ProcessGuard` lifecycle
/// cleanup, ephemeral file shredding on drop, and streaming `stdout`/`stderr` redaction.
pub async fn run_tier2_command(spec: RunCommandSpec) -> Result<RunCommandResult, TransportError> {
    if spec.command.is_empty() {
        return Err(TransportError::InvalidUsage(
            "run_command requires a non-empty command".to_owned(),
        ));
    }

    for env_binding in &spec.env_secrets {
        validate_env_var_name(&env_binding.var_name)?;
    }
    for file_binding in &spec.file_secrets {
        validate_env_var_name(&file_binding.var_name)?;
    }

    let ephemeral_vars: Vec<String> = spec
        .file_secrets
        .iter()
        .map(|f| f.var_name.clone())
        .collect();

    // Fast pre-check before materializing any ephemeral files.
    check_exfil_guardrail(&spec.command, &ephemeral_vars, &[])?;

    let program = resolve_executable_on_path(&spec.command[0]).ok_or_else(|| {
        TransportError::InvalidUsage(format!(
            "executable '{}' was not found on PATH",
            spec.command[0]
        ))
    })?;

    // Materialize ephemeral `--file` secrets inside a private RAII EphemeralSecretDir.
    let ephemeral_dir = if spec.file_secrets.is_empty() {
        None
    } else {
        Some(EphemeralSecretDir::create().map_err(|e| {
            TransportError::Unavailable(format!("failed to create ephemeral secret dir: {e}"))
        })?)
    };

    let mut materialized_files: Vec<(String, PathBuf)> =
        Vec::with_capacity(spec.file_secrets.len());
    let mut materialized_paths: Vec<PathBuf> = Vec::with_capacity(spec.file_secrets.len());
    if let Some(ref dir) = ephemeral_dir {
        for (idx, file_binding) in spec.file_secrets.iter().enumerate() {
            let filename = if file_binding.filename.trim().is_empty() {
                format!("secret-{idx}.dat")
            } else {
                file_binding.filename.trim().to_owned()
            };
            let path = dir
                .write_secret(&filename, file_binding.bytes.as_slice())
                .map_err(|e| {
                    TransportError::Unavailable(format!(
                        "failed to write ephemeral secret file '{filename}': {e}"
                    ))
                })?;
            materialized_paths.push(path.clone());
            materialized_files.push((file_binding.var_name.clone(), path));
        }
    }

    // Re-check guardrail with concrete materialized ephemeral file paths too.
    check_exfil_guardrail(&spec.command, &ephemeral_vars, &materialized_paths)?;

    // Build always-on multi-variant SecretRedactor from ALL injected secrets (env, file, stdin).
    let mut redactor_builder = SecretRedactor::builder();
    for env_b in &spec.env_secrets {
        if let Some(ref user) = env_b.username {
            redactor_builder.add_secret_with_username(&env_b.label, user, env_b.value.as_str());
        } else {
            redactor_builder.add_secret(&env_b.label, env_b.value.as_str());
        }
    }
    for file_b in &spec.file_secrets {
        if let Ok(text) = std::str::from_utf8(file_b.bytes.as_slice()) {
            if let Some(ref user) = file_b.username {
                redactor_builder.add_secret_with_username(&file_b.label, user, text);
            } else {
                redactor_builder.add_secret(&file_b.label, text);
            }
        }
    }
    if let Some(ref stdin_b) = spec.stdin_secret {
        if let Ok(text) = std::str::from_utf8(stdin_b.bytes.as_slice()) {
            if let Some(ref user) = stdin_b.username {
                redactor_builder.add_secret_with_username(&stdin_b.label, user, text);
            } else {
                redactor_builder.add_secret(&stdin_b.label, text);
            }
        }
    }
    let redactor = Arc::new(redactor_builder.build());

    let timeout_secs = if spec.timeout_secs == 0 {
        DEFAULT_RUN_TIMEOUT_SECS
    } else {
        spec.timeout_secs.min(MAX_RUN_TIMEOUT_SECS)
    };

    let mut cmd = tokio::process::Command::new(&program);
    strip_keeper_env_vars(&mut cmd);
    cmd.args(&spec.command[1..]);
    if let Some(ref cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }
    cmd.stdin(if spec.stdin_secret.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    for (k, v) in &spec.extra_env {
        cmd.env(k, v);
    }
    for env_b in &spec.env_secrets {
        cmd.env(&env_b.var_name, env_b.value.as_str());
    }
    for (var_name, file_path) in &materialized_files {
        cmd.env(var_name, file_path);
    }

    configure_tokio_command(&mut cmd);
    let mut guard = ProcessGuard::new()
        .map_err(|e| TransportError::Unavailable(format!("ProcessGuard init failed: {e}")))?;

    let mut child = cmd
        .spawn()
        .map_err(|e| TransportError::Unavailable(format!("failed to spawn command: {e}")))?;
    if let Some(pid) = child.id() {
        let _ = guard.attach_pid(pid);
    }

    // Feed `--stdin` secret asynchronously and close stdin pipe cleanly.
    if let (Some(stdin_b), Some(mut child_stdin)) = (spec.stdin_secret, child.stdin.take()) {
        tokio::spawn(async move {
            let _ = child_stdin.write_all(stdin_b.bytes.as_slice()).await;
            let _ = child_stdin.shutdown().await;
            drop(child_stdin);
            drop(stdin_b);
        });
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_redactor = Arc::clone(&redactor);
    let stdout_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(pipe) => read_stream_redacted(pipe, out_redactor, MAX_CHILD_STREAM_BYTES).await,
            None => (String::new(), 0usize),
        }
    });

    let err_redactor = Arc::clone(&redactor);
    let stderr_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(pipe) => read_stream_redacted(pipe, err_redactor, MAX_CHILD_STREAM_BYTES).await,
            None => (String::new(), 0usize),
        }
    });

    let mut timed_out = false;
    let exit_code = match timeout(Duration::from_secs(timeout_secs), child.wait()).await {
        Ok(Ok(status)) => status.code(),
        Ok(Err(e)) => {
            guard.terminate();
            drop(guard);
            drop(ephemeral_dir);
            return Err(TransportError::Unavailable(format!(
                "failed waiting for child process: {e}"
            )));
        }
        Err(_) => {
            timed_out = true;
            guard.terminate();
            let _ = child.kill().await;
            let _ = child.wait().await;
            None
        }
    };

    drop(guard);
    // Explicitly shred and remove ephemeral secret files immediately upon child exit!
    drop(ephemeral_dir);

    let (stdout, out_matches) = stdout_task.await.unwrap_or_default();
    let (stderr, err_matches) = stderr_task.await.unwrap_or_default();

    Ok(RunCommandResult {
        exit_code,
        stdout,
        stderr,
        redacted_matches: out_matches + err_matches,
        timed_out,
    })
}

/// Strips all inherited `KEEPER_*` environment variables (case-insensitively) from a child
/// command as defense-in-depth so no Keeper runtime configuration can ever leak to subprocesses.
pub(crate) fn strip_keeper_env_vars(cmd: &mut tokio::process::Command) {
    for (key, _) in std::env::vars_os() {
        if key
            .to_str()
            .is_some_and(|s| s.to_ascii_uppercase().starts_with("KEEPER_"))
        {
            cmd.env_remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_tier2_command_strips_inherited_keeper_env_vars() {
        const SENTINEL_KEY: &str = "KEEPER_TEST_RUNNER_STRIP_SENTINEL";
        const SENTINEL_VAL: &str = "must_not_leak_to_runner_child";
        std::env::set_var(SENTINEL_KEY, SENTINEL_VAL);

        let command = if cfg!(windows) {
            vec![
                "powershell".to_owned(),
                "-NoProfile".to_owned(),
                "-Command".to_owned(),
                format!("Write-Output \"VAL=$($env:{SENTINEL_KEY})\""),
            ]
        } else {
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("printf 'VAL=%s\\n' \"${{{SENTINEL_KEY}:-}}\""),
            ]
        };

        let res = run_tier2_command(RunCommandSpec {
            command,
            cwd: None,
            env_secrets: Vec::new(),
            extra_env: BTreeMap::new(),
            file_secrets: Vec::new(),
            stdin_secret: None,
            timeout_secs: 15,
        })
        .await
        .expect("run_tier2_command");

        std::env::remove_var(SENTINEL_KEY);

        assert_eq!(res.exit_code, Some(0));
        assert!(
            !res.stdout.contains(SENTINEL_VAL),
            "KEEPER_* env var leaked into Tier 2 child: stdout={:?}",
            res.stdout
        );
        assert!(
            res.stdout.trim() == "VAL=",
            "expected empty stripped KEEPER_* value, got stdout={:?}",
            res.stdout
        );
    }
}
