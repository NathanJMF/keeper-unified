//! Scoped Rule Engine (`rules.json`) for Saved Rules and broker-bound Session Grants.
//!
//! Security invariants:
//! - Session Grants bind exclusively to an unforgeable broker-issued session token (SHA-256
//!   hashed at rest in memory), NEVER client-supplied `project_dir`, and auto-expire on session
//!   end or TTL.
//! - `"Always allow"` Saved Rules are strictly prohibited for `Tier2Run` when `executable_name`
//!   is missing or identifies a generic shell/interpreter (`bash`, `sh`, `zsh`, `fish`, `pwsh`,
//!   `powershell`, `cmd`, `cmd.exe`, `python`, `python3`, `node`, `ruby`, `perl`, `php`, `lua`,
//!   `env`, `awk`, `sed`, and versioned/extension variants).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use keeper_core::uri::validate_policy_origin;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{PolicyError, PolicyResult};
use crate::settings::{read_strict_json_file, write_private_json, AccessSettings};

/// Generic shells and script interpreters prohibited from `"Always allow"` `Tier2Run` Saved Rules.
pub const BLOCKED_TIER2_SAVED_RULE_EXECUTABLES: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
    "cmd.exe",
    "python",
    "python3",
    "node",
    "ruby",
    "perl",
    "php",
    "lua",
    "env",
    "awk",
    "sed",
    "xargs",
    "find",
    "busybox",
    "rbash",
    "mksh",
    "deno",
    "bun",
    "timeout",
    "nice",
    "nohup",
    "expect",
    "tclsh",
    "py",
    "powershell_ise",
    "curl",
    "wget",
    "certutil",
    "bitsadmin",
    "scp",
    "sftp",
    "nc",
    "ncat",
    "socat",
    "xxd",
    "od",
    "hexdump",
    "base64",
    "ssh",
    "ftp",
    "forfiles",
    "openssl",
    "rundll32",
    "regsvr32",
    "msiexec",
    "msbuild",
    "csc",
    "wmic",
    "schtasks",
    "sc",
    "reg",
    "script",
    "watch",
    "strace",
    "ltrace",
    "gdb",
    "lldb",
    "luajit",
    "certreq",
    "installutil",
    "msdt",
    "odbcconf",
    "cmstp",
    "coreutils",
    "uutils",
    "uutils-coreutils",
    "rust-coreutils",
    "jshell",
    "jrunscript",
    "apt-helper",
    "ld.so",
];

/// Versioned interpreter prefixes also blocked (e.g., `python3.12`, `python3.13t`, `py3.12`, `node22`, `ruby3.3`, `php8.3`, `lua5.4`).
const BLOCKED_VERSIONED_PREFIXES: &[&str] = &["python", "py", "node", "ruby", "perl", "php", "lua"];

/// Execution tier governed by a [`SavedRule`] or [`SessionGrant`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTier {
    /// Tier 1: Zero-knowledge placeholder egress proxy (`proxy_run`).
    Tier1Proxy,
    /// Tier 1: Broker-executed HTTPS request (`http_request`).
    Tier1Http,
    /// Tier 1: Broker-executed SSH/SFTP (`ssh_exec`, `ssh_transfer`).
    Tier1Ssh,
    /// Tier 2: Local command runner (process receives raw secret; output redacted).
    Tier2Run,
    /// Tier 3: Consumer-isolated opaque `secretRef`.
    Tier3Ref,
    /// Tier 4: Owner-assisted vault edit (never auto-approved via saved rules or session grants).
    Tier4Edit,
}

impl RuleTier {
    /// Returns `true` when this tier requires at least one validated remote origin.
    pub const fn requires_origins(self) -> bool {
        matches!(
            self,
            Self::Tier1Proxy | Self::Tier1Http | Self::Tier1Ssh | Self::Tier3Ref
        )
    }

    /// Plain-English tier description used in rule summaries and JIT Decision Cards.
    pub const fn plain_english_label(self) -> &'static str {
        match self {
            Self::Tier1Proxy => "Proxy-only (secret hidden)",
            Self::Tier1Http => "HTTPS-only (secret hidden)",
            Self::Tier1Ssh => "SSH/SFTP (secret hidden)",
            Self::Tier2Run => "Command Runner (process receives secret, output redacted)",
            Self::Tier3Ref => "Opaque SecretRef (consumer-isolated)",
            Self::Tier4Edit => "Vault Edit (owner-assisted)",
        }
    }
}

/// Normalizes an executable path or name down to its lowercase basename (without directory or Windows drive prefix).
pub fn normalize_executable_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let after_sep = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    // Strip leading Windows drive-relative prefix (e.g. `C:cmd.exe` -> `cmd.exe`).
    let bytes = after_sep.as_bytes();
    let basename = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        after_sep[2..].trim()
    } else {
        after_sep
    };
    if basename.is_empty() || basename.contains(':') {
        return None;
    }
    Some(basename.to_ascii_lowercase())
}

/// Returns `true` when `executable` is a generic shell or script interpreter prohibited from
/// `"Always allow"` `Tier2Run` Saved Rules.
pub fn is_blocked_tier2_interpreter(executable: &str) -> bool {
    let Some(base) = normalize_executable_name(executable) else {
        return true;
    };
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".com"))
        .or_else(|| base.strip_suffix(".bat"))
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(&base);

    if BLOCKED_TIER2_SAVED_RULE_EXECUTABLES
        .iter()
        .any(|&blocked| blocked == base || blocked == stem)
    {
        return true;
    }
    if matches!(
        stem,
        "dash"
            | "ash"
            | "ksh"
            | "csh"
            | "tcsh"
            | "gawk"
            | "mawk"
            | "nawk"
            | "gsed"
            | "pythonw"
            | "python2"
            | "nodejs"
            | "cscript"
            | "wscript"
            | "mshta"
            | "wsl"
    ) {
        return true;
    }
    // Block ELF dynamic linkers and shared objects (`ld.so`, `ld64.so*`, `ld-linux*`, `ld-musl*`,
    // `*.so`, `*.so.*`), which can execute arbitrary binaries or preload libraries directly.
    if base.ends_with(".so")
        || base.contains(".so.")
        || stem.starts_with("ld-linux")
        || stem.starts_with("ld-musl")
        || stem.starts_with("ld64.so")
    {
        return true;
    }
    for prefix in BLOCKED_VERSIONED_PREFIXES {
        if let Some(rest) = stem.strip_prefix(prefix) {
            let version_part = rest.strip_suffix('t').unwrap_or(rest);
            if !version_part.is_empty()
                && version_part
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.' || b == b'w')
            {
                return true;
            }
        }
    }
    false
}

/// Mints a high-entropy 256-bit unforgeable broker session token (64 lowercase hex chars).
pub fn mint_session_token() -> Zeroizing<String> {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = Zeroizing::new(hex::encode(raw));
    raw.fill(0);
    token
}

/// Computes the SHA-256 hex digest of a broker-issued session token (rejecting malformed tokens).
pub fn session_token_hash(token: &str) -> PolicyResult<String> {
    if token.len() != 64
        || !token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PolicyError::Validation(
            "Invalid broker-issued session token.".to_owned(),
        ));
    }
    Ok(hex::encode(Sha256::digest(token.as_bytes())))
}

/// Persistent `"Always allow"` rule stored in `rules.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRule {
    pub id: Uuid,
    pub vault_uuid: Uuid,
    pub entry_uuid: Uuid,
    #[serde(default)]
    pub entry_title: String,
    pub tier: RuleTier,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_id: Option<String>,
    pub created_at: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

fn normalize_consumer_id(raw: &str) -> PolicyResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::Validation(
            "Invalid consumer_id in rule.".to_owned(),
        ));
    }
    crate::settings::validate_label(trimmed, 160)
        .map_err(|_| PolicyError::Validation("Invalid consumer_id in rule.".to_owned()))
}

impl SavedRule {
    /// Validates and canonicalizes a [`SavedRule`], enforcing hard security guardrails:
    /// - Validates and normalizes all `origins` (rejecting unsafe/wildcard/non-localhost-HTTP origins).
    /// - Requires at least one origin for network/consumer tiers (`Tier1Proxy`, `Tier1Http`, `Tier1Ssh`, `Tier3Ref`).
    /// - Requires a paired `consumer_id` for `Tier3Ref`.
    /// - Strictly prohibits `"Always allow"` `Tier2Run` rules without a specific non-interpreter
    ///   `executable_name` (blocking `bash`, `sh`, `pwsh`, `cmd`, `python`, `node`, etc.).
    pub fn validated(mut self) -> PolicyResult<Self> {
        if self.tier == RuleTier::Tier4Edit {
            return Err(PolicyError::Validation(
                "Tier 4 vault edits always require explicit one-time owner approval and cannot be saved as 'Always allow' rules."
                    .to_owned(),
            ));
        }
        self.origins = normalize_rule_origins(&self.origins, self.tier)?;

        if let Some(ref exe) = self.executable_name {
            let norm = normalize_executable_name(exe).ok_or_else(|| {
                PolicyError::Validation("Invalid executable_name in saved rule.".to_owned())
            })?;
            self.executable_name = Some(norm);
        }

        if let Some(ref cid) = self.consumer_id {
            self.consumer_id = Some(normalize_consumer_id(cid)?);
        }

        if self.tier == RuleTier::Tier3Ref && self.consumer_id.is_none() {
            return Err(PolicyError::Validation(
                "Saved 'Always allow' rules for Tier 3 SecretRef must bind to a paired consumer_id."
                    .to_owned(),
            ));
        }

        if self.tier == RuleTier::Tier2Run {
            let Some(ref exe) = self.executable_name else {
                return Err(PolicyError::Validation(
                    "Saved 'Always allow' rules for Tier 2 Command Runner must pin a specific non-shell executable."
                        .to_owned(),
                ));
            };
            if is_blocked_tier2_interpreter(exe) {
                return Err(PolicyError::Validation(format!(
                    "'Always allow' Saved Rules are prohibited for Tier 2 Command Runner with generic shell/interpreter '{exe}'. Use a session grant instead."
                )));
            }
        }

        Ok(self)
    }

    /// Renders a concise plain-English summary of this saved rule for UI preview and Saved Rules tab.
    ///
    /// Example: `"Allow Proxy-only (secret hidden) use of 'GitHub PAT' to https://api.github.com"`
    pub fn summary(&self) -> String {
        render_rule_summary(
            self.tier,
            &self.entry_title,
            self.entry_uuid,
            &self.origins,
            self.executable_name.as_deref(),
            self.consumer_id.as_deref(),
        )
    }
}

/// Ephemeral in-memory Session Grant bound to an unforgeable broker-issued session token.
///
/// Auto-expires on session end (`revoke_session`) or when `now >= expires_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrant {
    pub id: Uuid,
    /// SHA-256 hex digest of the broker-issued session token (NEVER client-supplied `project_dir`).
    pub session_token_hash: String,
    pub vault_uuid: Uuid,
    pub entry_uuid: Uuid,
    #[serde(default)]
    pub entry_title: String,
    pub tier: RuleTier,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_id: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

impl SessionGrant {
    /// Returns `true` when this grant has reached or passed its TTL expiration timestamp.
    pub const fn is_expired(&self, now_unix: i64) -> bool {
        now_unix >= self.expires_at
    }

    /// Renders a plain-English summary of this session grant.
    pub fn summary(&self) -> String {
        format!(
            "{} (session grant)",
            render_rule_summary(
                self.tier,
                &self.entry_title,
                self.entry_uuid,
                &self.origins,
                self.executable_name.as_deref(),
                self.consumer_id.as_deref(),
            )
        )
    }
}

/// Query evaluated against [`RuleStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEvalQuery<'a> {
    pub vault_uuid: Uuid,
    pub entry_uuid: Uuid,
    pub tier: RuleTier,
    /// Target origin being accessed (required for network tiers and `Tier3Ref`).
    pub origin: Option<&'a str>,
    /// Executable name being invoked (required for `Tier2Run`, optional for `Tier1Proxy`).
    pub executable_name: Option<&'a str>,
    /// Paired consumer ID (required for `Tier3Ref`).
    pub consumer_id: Option<&'a str>,
    /// Unforgeable broker-issued session token for the active caller session (if any).
    pub session_token: Option<&'a str>,
}

/// Outcome of evaluating a [`RuleEvalQuery`] against [`RuleStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleDecision {
    /// Matched an active, unexpired broker-bound [`SessionGrant`].
    AllowedBySessionGrant(Uuid),
    /// Matched an enabled [`SavedRule`].
    AllowedBySavedRule(Uuid),
    /// Auto-approved because all target vaults are in Autonomous Sandbox Mode.
    AllowedByAutonomousVault,
    /// Matched no rule/grant; caller must prompt owner via JIT Decision Card.
    RequiresApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RulesFile {
    version: u32,
    rules: Vec<SavedRule>,
}

/// Store coordinating persistent [`SavedRule`]s (`rules.json`) and ephemeral in-memory [`SessionGrant`]s.
#[derive(Debug, Clone)]
pub struct RuleStore {
    path: PathBuf,
    saved_rules: Vec<SavedRule>,
    session_grants: Vec<SessionGrant>,
}

impl RuleStore {
    /// Opens or initializes `rules.json` at `path`. Session grants always start empty.
    ///
    /// Legacy v0.3.0 `Tier3Ref` rules missing `origins` or `consumer_id` are quarantined
    /// (`enabled = false`) with a warning instead of failing startup.
    pub fn open(path: impl Into<PathBuf>) -> PolicyResult<Self> {
        let path = path.into();
        let mut saved_rules = Vec::new();
        let mut quarantined_any = false;
        if let Some(value) = read_strict_json_file(&path)? {
            let parsed: RulesFile = serde_json::from_value(value).map_err(|err| {
                PolicyError::Settings(format!("Saved rules could not be read: {err}"))
            })?;
            if parsed.version != 1 {
                return Err(PolicyError::Settings(format!(
                    "Unsupported rules.json version: {}",
                    parsed.version
                )));
            }
            for mut rule in parsed.rules {
                let is_legacy_tier3 = rule.tier == RuleTier::Tier3Ref
                    && (rule.origins.is_empty()
                        || rule
                            .consumer_id
                            .as_deref()
                            .is_none_or(|c| c.trim().is_empty()));
                if is_legacy_tier3 {
                    if rule.enabled {
                        tracing::warn!(
                            rule_id = %rule.id,
                            entry_uuid = %rule.entry_uuid,
                            "Quarantining legacy v0.3.0 Tier3Ref saved rule missing origins or consumer_id (setting enabled=false)"
                        );
                        rule.enabled = false;
                        quarantined_any = true;
                    } else {
                        tracing::warn!(
                            rule_id = %rule.id,
                            entry_uuid = %rule.entry_uuid,
                            "Loaded disabled legacy v0.3.0 Tier3Ref saved rule missing origins or consumer_id"
                        );
                    }
                    if !rule.origins.is_empty() {
                        if let Ok(norm) = normalize_rule_origins(&rule.origins, RuleTier::Tier2Run)
                        {
                            rule.origins = norm;
                        } else {
                            rule.origins.clear();
                        }
                    }
                    if let Some(ref cid) = rule.consumer_id {
                        rule.consumer_id = normalize_consumer_id(cid).ok();
                    }
                    saved_rules.push(rule);
                    continue;
                }
                saved_rules.push(rule.validated()?);
            }
        }
        let store = Self {
            path,
            saved_rules,
            session_grants: Vec::new(),
        };
        if quarantined_any {
            let _ = store.save();
        }
        Ok(store)
    }

    /// Returns the underlying `rules.json` file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Lists all persisted [`SavedRule`]s.
    pub fn saved_rules(&self) -> &[SavedRule] {
        &self.saved_rules
    }

    /// Lists all currently live (unexpired) [`SessionGrant`]s.
    pub fn active_session_grants(&self, now_unix: i64) -> Vec<&SessionGrant> {
        self.session_grants
            .iter()
            .filter(|g| !g.is_expired(now_unix))
            .collect()
    }

    /// Validates, inserts (or updates by `id`), and atomically persists a [`SavedRule`].
    pub fn add_saved_rule(&mut self, rule: SavedRule) -> PolicyResult<SavedRule> {
        let validated = rule.validated()?;
        if let Some(existing) = self.saved_rules.iter_mut().find(|r| r.id == validated.id) {
            *existing = validated.clone();
        } else {
            self.saved_rules.push(validated.clone());
        }
        self.save()?;
        Ok(validated)
    }

    /// Enables or disables a persisted [`SavedRule`] by `rule_id`.
    ///
    /// Re-validates the rule when enabling so quarantined legacy `Tier3Ref` rules missing
    /// `origins` or `consumer_id` cannot be re-enabled.
    pub fn set_rule_enabled(&mut self, rule_id: Uuid, enabled: bool) -> PolicyResult<bool> {
        let Some(rule) = self.saved_rules.iter_mut().find(|r| r.id == rule_id) else {
            return Ok(false);
        };
        if enabled {
            let validated = rule.clone().validated()?;
            *rule = validated;
        }
        rule.enabled = enabled;
        self.save()?;
        Ok(true)
    }

    /// Deletes a persisted [`SavedRule`] by `rule_id`.
    pub fn remove_saved_rule(&mut self, rule_id: Uuid) -> PolicyResult<bool> {
        let before = self.saved_rules.len();
        self.saved_rules.retain(|r| r.id != rule_id);
        let removed = self.saved_rules.len() != before;
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    /// Grants an ephemeral [`SessionGrant`] bound to a broker-issued `session_token` for `ttl_secs`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_session_grant(
        &mut self,
        session_token: &str,
        vault_uuid: Uuid,
        entry_uuid: Uuid,
        entry_title: impl Into<String>,
        tier: RuleTier,
        origins: Vec<String>,
        executable_name: Option<String>,
        consumer_id: Option<String>,
        now_unix: i64,
        ttl_secs: i64,
    ) -> PolicyResult<SessionGrant> {
        if tier == RuleTier::Tier4Edit {
            return Err(PolicyError::Validation(
                "Tier 4 vault edits always require explicit one-time owner approval and cannot use session grants."
                    .to_owned(),
            ));
        }
        if ttl_secs <= 0 {
            return Err(PolicyError::Validation(
                "Session grant TTL must be positive.".to_owned(),
            ));
        }
        let token_hash = session_token_hash(session_token)?;
        let origins = normalize_rule_origins(&origins, tier)?;
        let exe = match executable_name {
            Some(raw) => Some(normalize_executable_name(&raw).ok_or_else(|| {
                PolicyError::Validation("Invalid executable_name in session grant.".to_owned())
            })?),
            None => None,
        };
        let consumer_id = match consumer_id {
            Some(raw) => Some(normalize_consumer_id(&raw)?),
            None => None,
        };
        if tier == RuleTier::Tier3Ref && consumer_id.is_none() {
            return Err(PolicyError::Validation(
                "Tier 3 SecretRef session grants must bind to a paired consumer_id.".to_owned(),
            ));
        }

        let grant = SessionGrant {
            id: Uuid::new_v4(),
            session_token_hash: token_hash,
            vault_uuid,
            entry_uuid,
            entry_title: entry_title.into(),
            tier,
            origins,
            executable_name: exe,
            consumer_id,
            created_at: now_unix,
            expires_at: now_unix.saturating_add(ttl_secs),
        };
        self.session_grants.push(grant.clone());
        Ok(grant)
    }

    /// Revokes all ephemeral session grants bound to `session_token` (called on session end).
    pub fn revoke_session(&mut self, session_token: &str) -> PolicyResult<usize> {
        let token_hash = session_token_hash(session_token)?;
        let before = self.session_grants.len();
        self.session_grants
            .retain(|g| g.session_token_hash != token_hash);
        Ok(before - self.session_grants.len())
    }

    /// Disables all persisted `Tier3Ref` [`SavedRule`]s and removes all active `Tier3Ref`
    /// [`SessionGrant`]s bound to `consumer_id`.
    ///
    /// Persists `rules.json` when any saved rule was disabled. Returns
    /// `(disabled_saved_rules, removed_session_grants)`.
    pub fn revoke_consumer_rules(&mut self, consumer_id: &str) -> PolicyResult<(usize, usize)> {
        let trimmed = consumer_id.trim();
        if trimmed.is_empty() {
            return Ok((0, 0));
        }
        let mut disabled_rules = 0usize;
        for rule in &mut self.saved_rules {
            if rule.tier == RuleTier::Tier3Ref
                && rule.enabled
                && rule.consumer_id.as_deref().map(str::trim) == Some(trimmed)
            {
                rule.enabled = false;
                disabled_rules += 1;
            }
        }
        let before_grants = self.session_grants.len();
        self.session_grants.retain(|g| {
            !(g.tier == RuleTier::Tier3Ref
                && g.consumer_id.as_deref().map(str::trim) == Some(trimmed))
        });
        let removed_grants = before_grants - self.session_grants.len();
        if disabled_rules > 0 {
            self.save()?;
        }
        Ok((disabled_rules, removed_grants))
    }

    /// Prunes all expired session grants at `now_unix`.
    pub fn prune_expired_sessions(&mut self, now_unix: i64) -> usize {
        let before = self.session_grants.len();
        self.session_grants.retain(|g| !g.is_expired(now_unix));
        before - self.session_grants.len()
    }

    /// Evaluates whether `query` is pre-authorized by an active [`SessionGrant`] or enabled [`SavedRule`].
    ///
    /// Fails closed on invalid origins, expired sessions, mismatched session tokens, or
    /// blocked Tier 2 generic interpreters.
    pub fn evaluate(
        &mut self,
        query: &RuleEvalQuery<'_>,
        settings: &AccessSettings,
        now_unix: i64,
    ) -> RuleDecision {
        self.prune_expired_sessions(now_unix);

        if settings.review_usage {
            return RuleDecision::RequiresApproval;
        }

        let normalized_origin = match query.origin {
            Some(raw) => match validate_policy_origin(raw) {
                Ok(norm) => Some(norm),
                Err(_) => return RuleDecision::RequiresApproval,
            },
            None => {
                if query.tier.requires_origins() {
                    return RuleDecision::RequiresApproval;
                }
                None
            }
        };
        let normalized_exe = query.executable_name.and_then(normalize_executable_name);
        let normalized_consumer = query
            .consumer_id
            .and_then(|c| normalize_consumer_id(c).ok());

        // 1. Check broker-issued Session Grants first (highest specificity, ephemeral).
        if let Some(token) = query.session_token {
            if let Ok(token_hash) = session_token_hash(token) {
                for grant in &self.session_grants {
                    if grant.session_token_hash == token_hash
                        && !grant.is_expired(now_unix)
                        && scope_matches(
                            grant.vault_uuid,
                            grant.entry_uuid,
                            grant.tier,
                            &grant.origins,
                            grant.executable_name.as_deref(),
                            grant.consumer_id.as_deref(),
                            query.vault_uuid,
                            query.entry_uuid,
                            query.tier,
                            normalized_origin.as_deref(),
                            normalized_exe.as_deref(),
                            normalized_consumer.as_deref(),
                        )
                    {
                        return RuleDecision::AllowedBySessionGrant(grant.id);
                    }
                }
            }
        }

        // 2. Check enabled Saved Rules.
        for rule in &self.saved_rules {
            if !rule.enabled {
                continue;
            }
            if rule.tier == RuleTier::Tier2Run {
                // Defense-in-depth: never allow a Tier 2 Saved Rule to match a generic shell/interpreter
                // even if a rules file was hand-edited on disk.
                let Some(ref req_exe) = normalized_exe else {
                    continue;
                };
                if is_blocked_tier2_interpreter(req_exe) {
                    continue;
                }
                if !settings.auto_approve_tier2 || rule.executable_name.is_none() {
                    continue;
                }
            }
            if scope_matches(
                rule.vault_uuid,
                rule.entry_uuid,
                rule.tier,
                &rule.origins,
                rule.executable_name.as_deref(),
                rule.consumer_id.as_deref(),
                query.vault_uuid,
                query.entry_uuid,
                query.tier,
                normalized_origin.as_deref(),
                normalized_exe.as_deref(),
                normalized_consumer.as_deref(),
            ) {
                return RuleDecision::AllowedBySavedRule(rule.id);
            }
        }

        RuleDecision::RequiresApproval
    }

    /// Atomically persists `rules.json`.
    pub fn save(&self) -> PolicyResult<()> {
        let payload = RulesFile {
            version: 1,
            rules: self.saved_rules.clone(),
        };
        write_private_json(&self.path, &payload)
    }
}

#[allow(clippy::too_many_arguments)]
fn scope_matches(
    rule_vault: Uuid,
    rule_entry: Uuid,
    rule_tier: RuleTier,
    rule_origins: &[String],
    rule_exe: Option<&str>,
    rule_consumer: Option<&str>,
    req_vault: Uuid,
    req_entry: Uuid,
    req_tier: RuleTier,
    req_origin: Option<&str>,
    req_exe: Option<&str>,
    req_consumer: Option<&str>,
) -> bool {
    if rule_vault != req_vault || rule_entry != req_entry || rule_tier != req_tier {
        return false;
    }
    if let Some(origin) = req_origin {
        if !rule_origins.iter().any(|allowed| allowed == origin) {
            return false;
        }
    } else if rule_tier.requires_origins() {
        return false;
    }
    if let Some(expected_exe) = rule_exe {
        if req_exe != Some(expected_exe) {
            return false;
        }
    }
    rule_tier != RuleTier::Tier3Ref || (rule_consumer.is_some() && rule_consumer == req_consumer)
}

fn normalize_rule_origins(origins: &[String], tier: RuleTier) -> PolicyResult<Vec<String>> {
    let mut set = BTreeSet::new();
    for raw in origins {
        let norm = validate_policy_origin(raw)
            .map_err(|err| PolicyError::Validation(format!("Invalid origin in rule: {err}")))?;
        set.insert(norm);
    }
    if tier.requires_origins() && set.is_empty() {
        return Err(PolicyError::Validation(
            "Network tier rules require at least one safe origin.".to_owned(),
        ));
    }
    Ok(set.into_iter().collect())
}

fn format_origin_for_human(origin: &str) -> String {
    let trimmed = origin.strip_suffix('/').unwrap_or(origin);
    if let Some(rest) = trimmed.strip_prefix("https://") {
        if let Some(host_only) = rest.strip_suffix(":443") {
            return format!("https://{host_only}");
        }
    }
    trimmed.to_owned()
}

fn render_rule_summary(
    tier: RuleTier,
    entry_title: &str,
    entry_uuid: Uuid,
    origins: &[String],
    executable_name: Option<&str>,
    consumer_id: Option<&str>,
) -> String {
    let entry_display = if entry_title.trim().is_empty() {
        entry_uuid.to_string()
    } else {
        entry_title.trim().to_owned()
    };
    let mut out = format!(
        "Allow {} use of '{}'",
        tier.plain_english_label(),
        entry_display
    );
    if !origins.is_empty() {
        let rendered: Vec<String> = origins.iter().map(|o| format_origin_for_human(o)).collect();
        out.push_str(&format!(" to {}", rendered.join(", ")));
    }
    if let Some(exe) = executable_name.filter(|e| !e.trim().is_empty()) {
        out.push_str(&format!(" via '{}'", exe.trim()));
    }
    if let Some(cid) = consumer_id.filter(|c| !c.trim().is_empty()) {
        out.push_str(&format!(" for consumer '{}'", cid.trim()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn plain_english_summary_matches_expected_format() {
        let rule = SavedRule {
            id: Uuid::new_v4(),
            vault_uuid: Uuid::new_v4(),
            entry_uuid: Uuid::new_v4(),
            entry_title: "GitHub PAT".into(),
            tier: RuleTier::Tier1Proxy,
            origins: vec!["https://api.github.com".into()],
            executable_name: None,
            consumer_id: None,
            created_at: 1_700_000_000,
            enabled: true,
        }
        .validated()
        .unwrap();

        assert_eq!(
            rule.summary(),
            "Allow Proxy-only (secret hidden) use of 'GitHub PAT' to https://api.github.com"
        );
    }

    #[test]
    fn prohibits_tier2_saved_rules_for_all_generic_shells_and_interpreters() {
        let vid = Uuid::new_v4();
        let eid = Uuid::new_v4();

        for blocked in [
            "bash",
            "/bin/bash",
            "sh",
            "zsh",
            "fish",
            "pwsh",
            "pwsh.exe",
            "powershell",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "cmd",
            "cmd.exe",
            r"C:\Windows\System32\cmd.exe",
            "python",
            "python3",
            "python3.12",
            "python3.13t",
            "python.exe",
            "node",
            "node22",
            "node.exe",
            "ruby",
            "perl",
            "php",
            "lua",
            "env",
            "awk",
            "sed",
            "xargs",
            "find",
            "busybox",
            "rbash",
            "mksh",
            "deno",
            "bun",
            "timeout",
            "nice",
            "nohup",
            "expect",
            "tclsh",
        ] {
            let rule = SavedRule {
                id: Uuid::new_v4(),
                vault_uuid: vid,
                entry_uuid: eid,
                entry_title: "DB Secret".into(),
                tier: RuleTier::Tier2Run,
                origins: vec![],
                executable_name: Some(blocked.into()),
                consumer_id: None,
                created_at: 1_700_000_000,
                enabled: true,
            };
            assert!(
                rule.validated().is_err(),
                "expected Tier2Run SavedRule rejection for generic shell/interpreter '{blocked}'"
            );
        }

        // Tier2Run SavedRule without executable_name must also be rejected!
        let wildcard_tier2 = SavedRule {
            id: Uuid::new_v4(),
            vault_uuid: vid,
            entry_uuid: eid,
            entry_title: "DB Secret".into(),
            tier: RuleTier::Tier2Run,
            origins: vec![],
            executable_name: None,
            consumer_id: None,
            created_at: 1_700_000_000,
            enabled: true,
        };
        assert!(wildcard_tier2.validated().is_err());

        // Specific non-shell tool like `psql` or `kubectl` is permitted!
        let psql_rule = SavedRule {
            id: Uuid::new_v4(),
            vault_uuid: vid,
            entry_uuid: eid,
            entry_title: "DB Secret".into(),
            tier: RuleTier::Tier2Run,
            origins: vec![],
            executable_name: Some("/usr/bin/psql".into()),
            consumer_id: None,
            created_at: 1_700_000_000,
            enabled: true,
        }
        .validated()
        .expect("psql saved rule must be allowed");
        assert_eq!(psql_rule.executable_name.as_deref(), Some("psql"));
    }

    #[test]
    fn rule_store_persists_saved_rules_and_enforces_unforgeable_session_grants() {
        let dir = tempdir().unwrap();
        let rules_path = dir.path().join("rules.json");
        let vid = Uuid::new_v4();
        let eid = Uuid::new_v4();
        let settings = AccessSettings::default();
        assert!(!settings.auto_approve_tier2);

        let mut store = RuleStore::open(&rules_path).unwrap();
        let saved = store
            .add_saved_rule(SavedRule {
                id: Uuid::new_v4(),
                vault_uuid: vid,
                entry_uuid: eid,
                entry_title: "GitHub PAT".into(),
                tier: RuleTier::Tier1Proxy,
                origins: vec!["https://api.github.com".into()],
                executable_name: None,
                consumer_id: None,
                created_at: 1000,
                enabled: true,
            })
            .unwrap();

        // Reload from disk to verify persistence.
        let mut reloaded = RuleStore::open(&rules_path).unwrap();
        assert_eq!(reloaded.saved_rules().len(), 1);

        // Matching query allowed by saved rule; unapproved origin requires approval.
        assert_eq!(
            reloaded.evaluate(
                &RuleEvalQuery {
                    vault_uuid: vid,
                    entry_uuid: eid,
                    tier: RuleTier::Tier1Proxy,
                    origin: Some("https://api.github.com"),
                    executable_name: Some("git"),
                    consumer_id: None,
                    session_token: None,
                },
                &settings,
                1005
            ),
            RuleDecision::AllowedBySavedRule(saved.id)
        );
        assert_eq!(
            reloaded.evaluate(
                &RuleEvalQuery {
                    vault_uuid: vid,
                    entry_uuid: eid,
                    tier: RuleTier::Tier1Proxy,
                    origin: Some("https://evil.example.com"),
                    executable_name: Some("git"),
                    consumer_id: None,
                    session_token: None,
                },
                &settings,
                1005
            ),
            RuleDecision::RequiresApproval
        );

        // Broker-bound session grant for Tier 2 (can temporarily allow bash for ONE session TTL).
        let tok_real = mint_session_token();
        let tok_other = mint_session_token();
        let grant = reloaded
            .add_session_grant(
                &tok_real,
                vid,
                eid,
                "DB Admin",
                RuleTier::Tier2Run,
                vec![],
                Some("bash".into()),
                None,
                2000,
                300,
            )
            .unwrap();

        // Wrong or missing session token cannot use the grant!
        assert_eq!(
            reloaded.evaluate(
                &RuleEvalQuery {
                    vault_uuid: vid,
                    entry_uuid: eid,
                    tier: RuleTier::Tier2Run,
                    origin: None,
                    executable_name: Some("bash"),
                    consumer_id: None,
                    session_token: Some(&tok_other),
                },
                &settings,
                2100
            ),
            RuleDecision::RequiresApproval
        );
        // Correct broker-issued token matches before TTL expiry!
        assert_eq!(
            reloaded.evaluate(
                &RuleEvalQuery {
                    vault_uuid: vid,
                    entry_uuid: eid,
                    tier: RuleTier::Tier2Run,
                    origin: None,
                    executable_name: Some("bash"),
                    consumer_id: None,
                    session_token: Some(&tok_real),
                },
                &settings,
                2100
            ),
            RuleDecision::AllowedBySessionGrant(grant.id)
        );
        // Auto-expires once now >= expires_at (2300)!
        assert_eq!(
            reloaded.evaluate(
                &RuleEvalQuery {
                    vault_uuid: vid,
                    entry_uuid: eid,
                    tier: RuleTier::Tier2Run,
                    origin: None,
                    executable_name: Some("bash"),
                    consumer_id: None,
                    session_token: Some(&tok_real),
                },
                &settings,
                2300
            ),
            RuleDecision::RequiresApproval
        );
    }

    #[test]
    fn evaluate_enforces_auto_approve_tier2_and_review_usage_flags() {
        let dir = tempdir().unwrap();
        let rules_path = dir.path().join("rules.json");
        let vid = Uuid::new_v4();
        let eid = Uuid::new_v4();

        let mut store = RuleStore::open(&rules_path).unwrap();
        let tier1_rule = store
            .add_saved_rule(SavedRule {
                id: Uuid::new_v4(),
                vault_uuid: vid,
                entry_uuid: eid,
                entry_title: "GitHub PAT".into(),
                tier: RuleTier::Tier1Proxy,
                origins: vec!["https://api.github.com".into()],
                executable_name: None,
                consumer_id: None,
                created_at: 1000,
                enabled: true,
            })
            .unwrap();
        let tier2_rule = store
            .add_saved_rule(SavedRule {
                id: Uuid::new_v4(),
                vault_uuid: vid,
                entry_uuid: eid,
                entry_title: "DB Admin".into(),
                tier: RuleTier::Tier2Run,
                origins: vec![],
                executable_name: Some("psql".into()),
                consumer_id: None,
                created_at: 1000,
                enabled: true,
            })
            .unwrap();
        let tok = mint_session_token();
        let session_grant = store
            .add_session_grant(
                &tok,
                vid,
                eid,
                "GitHub PAT",
                RuleTier::Tier1Proxy,
                vec!["https://api.github.com".into()],
                None,
                None,
                1000,
                300,
            )
            .unwrap();

        let tier2_query = RuleEvalQuery {
            vault_uuid: vid,
            entry_uuid: eid,
            tier: RuleTier::Tier2Run,
            origin: None,
            executable_name: Some("psql"),
            consumer_id: None,
            session_token: None,
        };
        let tier1_saved_query = RuleEvalQuery {
            vault_uuid: vid,
            entry_uuid: eid,
            tier: RuleTier::Tier1Proxy,
            origin: Some("https://api.github.com"),
            executable_name: Some("git"),
            consumer_id: None,
            session_token: None,
        };
        let tier1_session_query = RuleEvalQuery {
            vault_uuid: vid,
            entry_uuid: eid,
            tier: RuleTier::Tier1Proxy,
            origin: Some("https://api.github.com"),
            executable_name: Some("git"),
            consumer_id: None,
            session_token: Some(&tok),
        };

        // 1. Default settings (auto_approve_tier2: false, review_usage: false) must suppress Tier2Run saved rules!
        let default_settings = AccessSettings::default();
        assert!(!default_settings.auto_approve_tier2);
        assert!(!default_settings.review_usage);
        assert_eq!(
            store.evaluate(&tier2_query, &default_settings, 1050),
            RuleDecision::RequiresApproval
        );
        assert_eq!(
            store.evaluate(&tier1_saved_query, &default_settings, 1050),
            RuleDecision::AllowedBySavedRule(tier1_rule.id)
        );
        assert_eq!(
            store.evaluate(&tier1_session_query, &default_settings, 1050),
            RuleDecision::AllowedBySessionGrant(session_grant.id)
        );

        // 2. Enabling auto_approve_tier2 allows the pinned non-interpreter Tier2Run saved rule.
        let tier2_enabled = AccessSettings {
            auto_approve_tier2: true,
            ..AccessSettings::default()
        };
        assert_eq!(
            store.evaluate(&tier2_query, &tier2_enabled, 1050),
            RuleDecision::AllowedBySavedRule(tier2_rule.id)
        );

        // 3. Enabling review_usage suppresses ALL pre-approved rules (SavedRule AND SessionGrant, Tier 1 AND Tier 2).
        let review_all = AccessSettings {
            auto_approve_tier2: true,
            review_usage: true,
            ..AccessSettings::default()
        };
        assert_eq!(
            store.evaluate(&tier1_saved_query, &review_all, 1050),
            RuleDecision::RequiresApproval
        );
        assert_eq!(
            store.evaluate(&tier1_session_query, &review_all, 1050),
            RuleDecision::RequiresApproval
        );
        assert_eq!(
            store.evaluate(&tier2_query, &review_all, 1050),
            RuleDecision::RequiresApproval
        );
    }
}
