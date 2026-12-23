//! Canonical `kp://` secret URI grammar, deterministic `kp://id/...` UUID URIs,
//! `.kdbx` policy hints (`agent:deny`, `keeper.origins`, `keeper.tier`, `keeper.env_map`),
//! and safe policy-origin validation.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::is_printable_char;
use crate::origin::{Destination, Scheme};

/// URI scheme prefix for canonical Keeper secret URIs.
pub const KP_URI_SCHEME: &str = "kp://";

/// URI scheme prefix for RAM-only single-use ephemeral secret URIs (`kp-eph://<uuid>`).
pub const KP_EPH_URI_SCHEME: &str = "kp-eph://";

/// Built-in credential field names accepted by `request_vault_credential` (Appendix A.5).
pub const BUILTIN_CREDENTIAL_FIELDS: &[&str] =
    &["username", "password", "token", "totp", "url", "notes"];

/// KeePass tag/attribute marking an entry or group completely hidden from AI agents.
pub const AGENT_DENY_TAG: &str = "agent:deny";

/// Custom `.kdbx` attribute listing approved egress origins for an entry.
pub const POLICY_ATTR_ORIGINS: &str = "keeper.origins";

/// Custom `.kdbx` attribute declaring the preferred execution tier (`proxy`, `run`, `broker`).
pub const POLICY_ATTR_TIER: &str = "keeper.tier";

/// Custom `.kdbx` attribute declaring default environment variable mappings for an entry.
pub const POLICY_ATTR_ENV_MAP: &str = "keeper.env_map";

/// `.kdbx` policy attributes that are strictly immutable to Tier 4 agent edits (owner UI only).
pub const IMMUTABLE_POLICY_ATTRIBUTES: &[&str] =
    &[AGENT_DENY_TAG, POLICY_ATTR_ORIGINS, POLICY_ATTR_TIER];

/// Returns `true` when `attr_name` is a policy-integrity attribute immutable to agents.
pub fn is_immutable_policy_attribute(attr_name: &str) -> bool {
    let trimmed = attr_name.trim();
    IMMUTABLE_POLICY_ATTRIBUTES
        .iter()
        .any(|immutable| trimmed.eq_ignore_ascii_case(immutable))
}

/// Returns `true` when `tag` represents the `agent:deny` tag (case-insensitive).
pub fn is_agent_deny_tag(tag: &str) -> bool {
    tag.trim().eq_ignore_ascii_case(AGENT_DENY_TAG)
}

/// Returns `true` when any tag in `tags` represents `agent:deny`, including
/// semicolon- or comma-delimited tag lists (e.g., `"work;agent:deny"` or `"work,agent:deny"`).
pub fn tags_contain_agent_deny<S: AsRef<str>>(tags: &[S]) -> bool {
    tags.iter()
        .any(|raw| raw.as_ref().split([';', ',']).any(is_agent_deny_tag))
}

/// Errors produced when parsing a `kp://` secret URI.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UriError {
    #[error("URI must start with 'kp://'")]
    InvalidScheme,
    #[error("URI is empty or exceeds maximum length")]
    InvalidLength,
    #[error("URI contains control or non-printable characters")]
    ControlCharacters,
    #[error("URI path must include at least <vault>/<entry>")]
    MissingSegments,
    #[error("URI path contains an empty, '.', or '..' segment")]
    InvalidSegment,
    #[error("invalid percent-encoding in URI: {0}")]
    InvalidPercentEncoding(String),
    #[error("invalid kp://id/<vault_uuid>/<entry_uuid> UUID URI: {0}")]
    InvalidIdUri(String),
    #[error("invalid kp-eph://<uuid> ephemeral secret URI: {0}")]
    InvalidEphemeralUri(String),
    #[error("unsupported or malformed URI field fragment '#{0}'")]
    InvalidField(String),
    #[error("invalid group path: {0}")]
    InvalidGroupPath(String),
    #[error("invalid credential field name '{0}'")]
    InvalidCredentialFieldName(String),
}

/// Secret field selector (`#<field>`) on a [`SecretUri`]. Defaults to `Password`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretField {
    #[default]
    Password,
    Username,
    Url,
    Totp,
    Attr(String),
    File(String),
}

impl SecretField {
    /// Parses the fragment text after `#` (empty string is rejected).
    pub fn parse_fragment(fragment: &str) -> Result<Self, UriError> {
        if fragment.is_empty() {
            return Err(UriError::InvalidField(String::new()));
        }
        match fragment {
            "password" => Ok(Self::Password),
            "username" => Ok(Self::Username),
            "url" => Ok(Self::Url),
            "totp" => Ok(Self::Totp),
            _ if fragment.starts_with("attr.") => {
                let raw = &fragment["attr.".len()..];
                let decoded = percent_decode(raw)?;
                if decoded.is_empty()
                    || decoded.len() > 64
                    || !decoded.chars().all(is_printable_char)
                {
                    return Err(UriError::InvalidField(fragment.to_owned()));
                }
                Ok(Self::Attr(decoded))
            }
            _ if fragment.starts_with("file.") => {
                let raw = &fragment["file.".len()..];
                let decoded = percent_decode(raw)?;
                if decoded.is_empty()
                    || decoded.len() > 256
                    || decoded.contains('/')
                    || decoded.contains('\\')
                    || decoded == "."
                    || decoded == ".."
                    || !decoded.chars().all(is_printable_char)
                {
                    return Err(UriError::InvalidField(fragment.to_owned()));
                }
                Ok(Self::File(decoded))
            }
            _ => Err(UriError::InvalidField(fragment.to_owned())),
        }
    }

    /// Formats the fragment portion (without leading `#`).
    pub fn to_fragment(&self) -> String {
        match self {
            Self::Password => "password".to_owned(),
            Self::Username => "username".to_owned(),
            Self::Url => "url".to_owned(),
            Self::Totp => "totp".to_owned(),
            Self::Attr(name) => format!("attr.{}", percent_encode_segment(name)),
            Self::File(name) => format!("file.{}", percent_encode_segment(name)),
        }
    }
}

impl fmt::Display for SecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_fragment())
    }
}

/// Canonical Keeper secret URI:
/// - Human-readable path: `kp://<vault>/<group-path>/<entry>[#<field>]`
/// - Deterministic UUID: `kp://id/<vault_uuid>/<entry_uuid>[#<field>]`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretUri {
    /// Human-readable vault + optional nested group path + entry title.
    Path {
        vault: String,
        group_path: Vec<String>,
        entry: String,
        field: SecretField,
    },
    /// Deterministic UUID-addressed secret URI (`kp://id/<vault_uuid>/<entry_uuid>[#<field>]`).
    Id {
        vault_id: Uuid,
        entry_id: Uuid,
        field: SecretField,
    },
}

impl SecretUri {
    /// Constructs a human-readable [`SecretUri::Path`].
    pub fn path(
        vault: impl Into<String>,
        group_path: Vec<String>,
        entry: impl Into<String>,
        field: SecretField,
    ) -> Self {
        Self::Path {
            vault: vault.into(),
            group_path,
            entry: entry.into(),
            field,
        }
    }

    /// Constructs a deterministic [`SecretUri::Id`].
    pub fn id(vault_id: Uuid, entry_id: Uuid, field: SecretField) -> Self {
        Self::Id {
            vault_id,
            entry_id,
            field,
        }
    }

    /// Returns the requested [`SecretField`].
    pub fn field(&self) -> &SecretField {
        match self {
            Self::Path { field, .. } | Self::Id { field, .. } => field,
        }
    }

    /// Returns a copy of this URI with a different [`SecretField`].
    pub fn with_field(&self, field: SecretField) -> Self {
        match self {
            Self::Path {
                vault,
                group_path,
                entry,
                ..
            } => Self::Path {
                vault: vault.clone(),
                group_path: group_path.clone(),
                entry: entry.clone(),
                field,
            },
            Self::Id {
                vault_id, entry_id, ..
            } => Self::Id {
                vault_id: *vault_id,
                entry_id: *entry_id,
                field,
            },
        }
    }

    /// Parses a `kp://...` secret URI string.
    ///
    /// Supports nested groups, raw spaces or `%20`, percent-encoding for `/`, `#`, `%`,
    /// default `#password` when omitted, and deterministic `kp://id/<vault_uuid>/<entry_uuid>`.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        if raw.is_empty() || raw.len() > 2048 {
            return Err(UriError::InvalidLength);
        }
        if !raw.chars().all(is_printable_char) {
            return Err(UriError::ControlCharacters);
        }
        let Some(after_scheme) = raw.strip_prefix(KP_URI_SCHEME) else {
            return Err(UriError::InvalidScheme);
        };

        let (path_part, field) = match after_scheme.split_once('#') {
            Some((p, frag)) => (p, SecretField::parse_fragment(frag)?),
            None => (after_scheme, SecretField::Password),
        };

        let raw_segments: Vec<&str> = path_part.split('/').collect();
        if raw_segments.len() < 2 {
            return Err(UriError::MissingSegments);
        }

        // Handle deterministic UUID namespace: kp://id/<vault_uuid>/<entry_uuid>[#<field>]
        if raw_segments[0] == "id" {
            if raw_segments.len() != 3 {
                return Err(UriError::InvalidIdUri(
                    "expected kp://id/<vault_uuid>/<entry_uuid>".into(),
                ));
            }
            let vault_id = Uuid::parse_str(raw_segments[1]).map_err(|_| {
                UriError::InvalidIdUri(format!("invalid vault UUID '{}'", raw_segments[1]))
            })?;
            let entry_id = Uuid::parse_str(raw_segments[2]).map_err(|_| {
                UriError::InvalidIdUri(format!("invalid entry UUID '{}'", raw_segments[2]))
            })?;
            return Ok(Self::Id {
                vault_id,
                entry_id,
                field,
            });
        }

        let mut decoded = Vec::with_capacity(raw_segments.len());
        for seg in raw_segments {
            if seg.is_empty() {
                return Err(UriError::InvalidSegment);
            }
            let value = percent_decode(seg)?;
            if value.is_empty()
                || value == "."
                || value == ".."
                || !value.chars().all(is_printable_char)
            {
                return Err(UriError::InvalidSegment);
            }
            decoded.push(value);
        }

        let vault = decoded.remove(0);
        let entry = decoded.pop().ok_or(UriError::MissingSegments)?;
        let group_path = decoded;

        Ok(Self::Path {
            vault,
            group_path,
            entry,
            field,
        })
    }

    /// Formats the canonical URI string, omitting `#password` when `field == SecretField::Password`.
    pub fn to_uri_string(&self) -> String {
        self.format_inner(false)
    }

    /// Formats the canonical URI string, always including the `#<field>` suffix.
    pub fn to_uri_string_with_field(&self) -> String {
        self.format_inner(true)
    }

    fn format_inner(&self, always_include_field: bool) -> String {
        let base = match self {
            Self::Path {
                vault,
                group_path,
                entry,
                ..
            } => {
                let mut parts = Vec::with_capacity(2 + group_path.len());
                parts.push(percent_encode_segment(vault));
                for g in group_path {
                    parts.push(percent_encode_segment(g));
                }
                parts.push(percent_encode_segment(entry));
                format!("{KP_URI_SCHEME}{}", parts.join("/"))
            }
            Self::Id {
                vault_id, entry_id, ..
            } => format!(
                "{KP_URI_SCHEME}id/{}/{}",
                vault_id.hyphenated(),
                entry_id.hyphenated()
            ),
        };

        let field = self.field();
        if always_include_field || *field != SecretField::Password {
            format!("{base}#{}", field.to_fragment())
        } else {
            base
        }
    }
}

impl fmt::Display for SecretUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri_string())
    }
}

impl FromStr for SecretUri {
    type Err = UriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SecretUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_uri_string())
    }
}

impl<'de> Deserialize<'de> for SecretUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Strict RAM-only ephemeral secret URI (`kp-eph://<canonical-lowercase-uuid>`).
///
/// Rejects paths, queries, fragments, non-canonical UUID formatting, and control characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EphemeralSecretUri {
    id: Uuid,
}

impl EphemeralSecretUri {
    /// Constructs an [`EphemeralSecretUri`] from an existing [`Uuid`].
    pub const fn new(id: Uuid) -> Self {
        Self { id }
    }

    /// Returns the underlying [`Uuid`].
    pub const fn id(&self) -> Uuid {
        self.id
    }

    /// Strictly parses `kp-eph://<canonical-uuid>` (no path, query, or fragment).
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        if raw.is_empty() || raw.len() > 2048 {
            return Err(UriError::InvalidLength);
        }
        if !raw.chars().all(is_printable_char) {
            return Err(UriError::ControlCharacters);
        }
        let Some(after_scheme) = raw.strip_prefix(KP_EPH_URI_SCHEME) else {
            return Err(UriError::InvalidScheme);
        };
        if after_scheme.contains('/')
            || after_scheme.contains('?')
            || after_scheme.contains('#')
            || after_scheme.contains('\\')
            || after_scheme.contains(' ')
        {
            return Err(UriError::InvalidEphemeralUri(
                "ephemeral URI must not contain path, query, fragment, or whitespace".into(),
            ));
        }
        let uuid = Uuid::parse_str(after_scheme)
            .map_err(|_| UriError::InvalidEphemeralUri(format!("invalid UUID '{after_scheme}'")))?;
        let canonical = uuid.hyphenated().to_string();
        if after_scheme != canonical {
            return Err(UriError::InvalidEphemeralUri(
                "UUID must be in canonical lowercase hyphenated format".into(),
            ));
        }
        Ok(Self { id: uuid })
    }

    /// Formats the canonical `kp-eph://<uuid>` string.
    pub fn to_uri_string(&self) -> String {
        format!("{KP_EPH_URI_SCHEME}{}", self.id.hyphenated())
    }
}

impl fmt::Display for EphemeralSecretUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri_string())
    }
}

impl FromStr for EphemeralSecretUri {
    type Err = UriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for EphemeralSecretUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_uri_string())
    }
}

impl<'de> Deserialize<'de> for EphemeralSecretUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Union URI type permitted exclusively by Tier-1 tools (`http_request`, `proxy_run`,
/// `ssh_exec`, `mint_secret_ref`). Tier-2 `run_command` strictly rejects `kp-eph://`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Tier1SecretUri {
    Vault(SecretUri),
    Ephemeral(EphemeralSecretUri),
}

impl Tier1SecretUri {
    /// Parses either a `kp://...` vault URI or a `kp-eph://<uuid>` ephemeral URI.
    pub fn parse(raw: &str) -> Result<Self, UriError> {
        if raw.starts_with(KP_EPH_URI_SCHEME) {
            EphemeralSecretUri::parse(raw).map(Self::Ephemeral)
        } else {
            SecretUri::parse(raw).map(Self::Vault)
        }
    }

    /// Formats the canonical URI string.
    pub fn to_uri_string(&self) -> String {
        match self {
            Self::Vault(u) => u.to_uri_string(),
            Self::Ephemeral(u) => u.to_uri_string(),
        }
    }

    /// Returns `true` when this URI points to a RAM-only ephemeral secret.
    pub const fn is_ephemeral(&self) -> bool {
        matches!(self, Self::Ephemeral(_))
    }
}

impl fmt::Display for Tier1SecretUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri_string())
    }
}

impl FromStr for Tier1SecretUri {
    type Err = UriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Tier1SecretUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_uri_string())
    }
}

impl<'de> Deserialize<'de> for Tier1SecretUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Percent-encodes URI-structural characters (`/`, `#`, `%`, space, and control chars) inside a segment
/// while keeping human-readable UTF-8 characters intact.
pub fn percent_encode_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '/' | '#' | '%' | ' ' | '?' | '\\') || ch.is_control() {
            let mut buf = [0u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strictly percent-decodes a UTF-8 URI segment, rejecting truncated or non-hex `%` escapes.
pub fn percent_decode(input: &str) -> Result<String, UriError> {
    if !input.contains('%') {
        return Ok(input.to_owned());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(UriError::InvalidPercentEncoding(input.to_owned()));
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| UriError::InvalidPercentEncoding(input.to_owned()))?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| UriError::InvalidPercentEncoding(input.to_owned()))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| UriError::InvalidPercentEncoding(input.to_owned()))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Preferred agent usage tier declared via `.kdbx` `keeper.tier` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PreferredTier {
    /// Tier 1: Zero-knowledge placeholder egress proxy (`proxy_run` / `http_request`).
    Proxy,
    /// Tier 2: Ergonomic command runner with streaming redaction (`run_command`).
    Run,
    /// Tier 3: Consumer-isolated opaque `secretRef` broker.
    Broker,
}

impl PreferredTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Run => "run",
            Self::Broker => "broker",
        }
    }
}

impl FromStr for PreferredTier {
    type Err = PolicyOriginError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "proxy" => Ok(Self::Proxy),
            "run" => Ok(Self::Run),
            "broker" => Ok(Self::Broker),
            other => Err(PolicyOriginError::InvalidTier(other.to_owned())),
        }
    }
}

/// Errors produced when validating `.kdbx` policy hints (`keeper.origins`, `keeper.tier`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyOriginError {
    #[error("wildcard origins are forbidden: {0}")]
    WildcardForbidden(String),
    #[error("plain http:// origins are only permitted for localhost/127.0.0.1/[::1]: {0}")]
    InsecureHttpOrigin(String),
    #[error("unsupported or unsafe origin scheme: {0}")]
    UnsupportedScheme(String),
    #[error("invalid policy origin '{0}': {1}")]
    InvalidOrigin(String, String),
    #[error("invalid keeper.tier value '{0}' (expected proxy, run, or broker)")]
    InvalidTier(String),
}

/// Validates and normalizes a single `.kdbx` policy origin (`keeper.origins`).
///
/// Permits:
/// - `https://host[:port]` (normalized via [`Destination::parse_origin`])
/// - `ssh://host[:port]` and `tcp://host:port`
/// - `http://localhost:<port>`, `http://127.0.0.1:<port>`, `http://[::1]:<port>` ONLY
///
/// Rejects wildcards (`*`), non-localhost `http://`, non-HTTP/SSH/TCP schemes (`file://`,
/// `ftp://`, `javascript:`, etc.), userinfo, queries, fragments, and non-root paths.
pub fn validate_policy_origin(raw: &str) -> Result<String, PolicyOriginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(PolicyOriginError::InvalidOrigin(
            trimmed.to_owned(),
            "origin is empty or too long".into(),
        ));
    }
    if trimmed.contains('*') {
        return Err(PolicyOriginError::WildcardForbidden(trimmed.to_owned()));
    }
    let Some((scheme_raw, after_scheme)) = trimmed.split_once("://") else {
        return Err(PolicyOriginError::UnsupportedScheme(trimmed.to_owned()));
    };
    let scheme_lower = scheme_raw.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "https" | "ssh" | "tcp" => {
            let dest =
                Destination::parse_origin(trimmed, &[Scheme::Https, Scheme::Ssh, Scheme::Tcp])
                    .map_err(|err| {
                        PolicyOriginError::InvalidOrigin(trimmed.to_owned(), err.to_string())
                    })?;
            Ok(dest.url())
        }
        "http" => {
            if trimmed.contains('?') || trimmed.contains('#') || trimmed.contains('\\') {
                return Err(PolicyOriginError::InvalidOrigin(
                    trimmed.to_owned(),
                    "query, fragment, or backslash forbidden".into(),
                ));
            }
            let (netloc, raw_path) = match after_scheme.find('/') {
                Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
                None => (after_scheme, ""),
            };
            if !raw_path.is_empty() && raw_path != "/" {
                return Err(PolicyOriginError::InvalidOrigin(
                    trimmed.to_owned(),
                    "non-root path forbidden on origin".into(),
                ));
            }
            if netloc.is_empty() || netloc.contains('@') || netloc.contains('%') {
                return Err(PolicyOriginError::InvalidOrigin(
                    trimmed.to_owned(),
                    "invalid authority".into(),
                ));
            }
            let (host, port) = parse_localhost_http_authority(netloc, trimmed)?;
            let authority_host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host
            };
            Ok(format!("http://{authority_host}:{port}/"))
        }
        _ => Err(PolicyOriginError::UnsupportedScheme(trimmed.to_owned())),
    }
}

fn parse_localhost_http_authority(
    netloc: &str,
    full: &str,
) -> Result<(String, u16), PolicyOriginError> {
    let (host, port_opt) = if let Some(rest) = netloc.strip_prefix('[') {
        let (addr, after) = rest.split_once(']').ok_or_else(|| {
            PolicyOriginError::InvalidOrigin(full.to_owned(), "invalid IPv6 bracket".into())
        })?;
        let ip: Ipv6Addr = addr.parse().map_err(|_| {
            PolicyOriginError::InvalidOrigin(full.to_owned(), "invalid IPv6 address".into())
        })?;
        if !ip.is_loopback() {
            return Err(PolicyOriginError::InsecureHttpOrigin(full.to_owned()));
        }
        let port = if after.is_empty() {
            None
        } else if let Some(p) = after.strip_prefix(':') {
            Some(parse_nonzero_port(p, full)?)
        } else {
            return Err(PolicyOriginError::InvalidOrigin(
                full.to_owned(),
                "invalid port suffix".into(),
            ));
        };
        (ip.to_string(), port)
    } else {
        let (h, p) = match netloc.split_once(':') {
            Some((h, p)) => (h, Some(parse_nonzero_port(p, full)?)),
            None => (netloc, None),
        };
        let lower = h.to_ascii_lowercase();
        if lower != "localhost" && lower != "127.0.0.1" {
            return Err(PolicyOriginError::InsecureHttpOrigin(full.to_owned()));
        }
        (lower, p)
    };
    let port = port_opt.unwrap_or(80);
    Ok((host, port))
}

fn parse_nonzero_port(raw: &str, full: &str) -> Result<u16, PolicyOriginError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PolicyOriginError::InvalidOrigin(
            full.to_owned(),
            "invalid port".into(),
        ));
    }
    let port: u16 = raw.parse().map_err(|_| {
        PolicyOriginError::InvalidOrigin(full.to_owned(), "port out of range".into())
    })?;
    if port == 0 {
        return Err(PolicyOriginError::InvalidOrigin(
            full.to_owned(),
            "port cannot be 0".into(),
        ));
    }
    Ok(port)
}

/// Validates and normalizes an origin accepted by owner credential/ephemeral prompts.
///
/// Delegates to [`validate_policy_origin`] and restricts schemes strictly to `https://`,
/// `ssh://`, and loopback-only `http://(localhost|127.0.0.1|[::1])` (rejecting `tcp://` and
/// remote cleartext `http://`).
pub fn validate_prompt_origin(raw: &str) -> Result<String, PolicyOriginError> {
    let normalized = validate_policy_origin(raw)?;
    if normalized.starts_with("https://")
        || normalized.starts_with("ssh://")
        || normalized.starts_with("http://")
    {
        Ok(normalized)
    } else {
        Err(PolicyOriginError::UnsupportedScheme(raw.trim().to_owned()))
    }
}

fn is_forbidden_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061C | 0x180E | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2069 | 0xFEFF
    )
}

/// Sanitizes agent-supplied display text (`title`, `reason`, etc.) for owner UI surfaces.
///
/// Strips bidi-control (`U+061C`, `U+180E`, `U+2028..=U+202E`, `U+2060..=U+2069`),
/// zero-width (`U+200B..=U+200F`, `U+FEFF`), and ASCII/C1 control characters (`0x00..=0x1F`,
/// `0x7F..=0x9F`), collapsing runs of whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`) into single
/// ASCII spaces, trimming ends, and truncating to `max_chars` Unicode scalar values.
pub fn sanitize_agent_display_text(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut pending_space = false;
    let mut count = 0usize;

    for ch in input.chars() {
        if is_forbidden_bidi_or_zero_width(ch) {
            continue;
        }
        if matches!(ch, ' ' | '\t' | '\n' | '\r') {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if ch.is_control() || !is_printable_char(ch) {
            continue;
        }
        if pending_space {
            if count >= max_chars {
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
    }

    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Validates a `/`-separated KeePass target group path (1..=8 segments, 1..=64 chars each).
///
/// Rejects empty paths, leading/trailing `/`, empty segments, backslashes, `.` / `..`,
/// `"Recycle Bin"` (case-insensitive), ASCII/C1 control characters, and bidi/zero-width marks.
pub fn validate_group_path(raw: &str) -> Result<Vec<String>, UriError> {
    if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') {
        return Err(UriError::InvalidGroupPath(
            "group_path must be a non-empty '/'-separated path without leading or trailing '/'"
                .into(),
        ));
    }
    if raw.contains('\\') {
        return Err(UriError::InvalidGroupPath(
            "group_path must use '/' separators and must not contain '\\'".into(),
        ));
    }

    let raw_segments: Vec<&str> = raw.split('/').collect();
    if raw_segments.is_empty() || raw_segments.len() > 8 {
        return Err(UriError::InvalidGroupPath(
            "group_path must contain between 1 and 8 segments".into(),
        ));
    }

    let mut segments = Vec::with_capacity(raw_segments.len());
    for seg in raw_segments {
        let char_len = seg.chars().count();
        if char_len == 0 || char_len > 64 {
            return Err(UriError::InvalidGroupPath(
                "each group_path segment must be between 1 and 64 characters".into(),
            ));
        }
        if seg.trim().is_empty() || seg != seg.trim() {
            return Err(UriError::InvalidGroupPath(
                "group_path segments must not be blank or have leading/trailing whitespace".into(),
            ));
        }
        if seg == "." || seg == ".." || seg.eq_ignore_ascii_case("Recycle Bin") {
            return Err(UriError::InvalidGroupPath(format!(
                "forbidden group_path segment '{seg}'"
            )));
        }
        if seg.chars().any(|ch| {
            ch.is_control() || is_forbidden_bidi_or_zero_width(ch) || !is_printable_char(ch)
        }) {
            return Err(UriError::InvalidGroupPath(
                "group_path segment contains control, bidi, or non-printable characters".into(),
            ));
        }
        segments.push(seg.to_owned());
    }
    Ok(segments)
}

/// Validates a `request_vault_credential` field name per Appendix A.5.
///
/// Accepts built-in field names (`username`, `password`, `token`, `totp`, `url`, `notes`)
/// OR custom protected attribute names strictly matching `^[a-z][a-z0-9_]{1,31}$` excluding
/// reserved/policy keys (`title`, `otp`, `totp_seed`, `totp_settings`, `agent_deny`, `keeper_*`).
pub fn validate_credential_field_name(raw: &str) -> Result<String, UriError> {
    if BUILTIN_CREDENTIAL_FIELDS.contains(&raw) {
        return Ok(raw.to_owned());
    }
    let bytes = raw.as_bytes();
    if bytes.len() < 2
        || bytes.len() > 32
        || !bytes[0].is_ascii_lowercase()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(UriError::InvalidCredentialFieldName(raw.to_owned()));
    }
    if matches!(
        raw,
        "title" | "otp" | "totp_seed" | "totp_settings" | "agent_deny"
    ) || raw.starts_with("keeper_")
        || is_immutable_policy_attribute(raw)
    {
        return Err(UriError::InvalidCredentialFieldName(raw.to_owned()));
    }
    Ok(raw.to_owned())
}

/// Parses a `.kdbx` `keeper.origins` custom attribute value (comma, semicolon, or whitespace separated)
/// into validated, deduplicated canonical origins.
pub fn parse_policy_origins(raw: &str) -> Result<Vec<String>, PolicyOriginError> {
    let mut out = Vec::new();
    for token in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let normalized = validate_policy_origin(t)?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// Parses a `.kdbx` `keeper.env_map` custom attribute into `ENV_VAR -> field_name` pairs.
///
/// Accepts either JSON object (`{"GITHUB_TOKEN":"password"}`) or comma/newline-separated
/// `VAR=field` (or bare `VAR`, defaulting to `"password"`).
pub fn parse_env_map(raw: &str) -> BTreeMap<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return BTreeMap::new();
    }
    if trimmed.starts_with('{') {
        if let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(trimmed) {
            return map
                .into_iter()
                .filter(|(k, v)| is_valid_env_var_name(k) && !v.trim().is_empty())
                .collect();
        }
    }
    let mut out = BTreeMap::new();
    for entry in trimmed.split([',', ';', '\n', '\r']) {
        let item = entry.trim();
        if item.is_empty() {
            continue;
        }
        let (var, field) = match item.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (item, "password"),
        };
        if is_valid_env_var_name(var) && !field.is_empty() {
            out.insert(var.to_owned(), field.to_owned());
        }
    }
    out
}

fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Non-secret `.kdbx` policy hints parsed from entry tags and custom attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPolicyHints {
    /// True when the entry or any ancestor group carries `agent:deny`.
    #[serde(default)]
    pub agent_denied: bool,
    /// True whenever the raw `keeper.origins` attribute on the entry is non-empty,
    /// even if every token fails `validate_policy_origin` (fail-closed enforcement).
    #[serde(default)]
    pub origins_configured: bool,
    /// Validated safe origins parsed from `keeper.origins` (unsafe origins rejected).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
    /// Preferred tier parsed from `keeper.tier` (`proxy` | `run` | `broker`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<PreferredTier>,
    /// Optional environment variable map parsed from `keeper.env_map`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_map: BTreeMap<String, String>,
    /// Validation diagnostics for any rejected/malformed policy hints on the entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl EntryPolicyHints {
    /// Returns `true` when `keeper.origins` was explicitly configured on the entry
    /// but every token failed validation (leaving `origins` empty).
    pub fn has_malformed_origins(&self) -> bool {
        self.origins_configured && self.origins.is_empty()
    }

    /// Returns `true` when this entry restricts egress origins via `keeper.origins`
    /// (including fail-closed when the raw attribute was non-empty even if all tokens
    /// failed validation).
    pub fn has_origin_restrictions(&self) -> bool {
        self.origins_configured || !self.origins.is_empty()
    }

    /// Returns `true` when `normalized_origin` is permitted by this entry's `keeper.origins`
    /// policy hint. Fails closed whenever `origins_configured` is true and the origin is not
    /// explicitly listed in `origins`.
    pub fn allows_origin(&self, normalized_origin: &str) -> bool {
        if !self.has_origin_restrictions() {
            return true;
        }
        self.origins.iter().any(|o| o == normalized_origin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_nested_group_and_space_uris() {
        let uri = SecretUri::parse("kp://sandbox/Infra/Node01#password").unwrap();
        assert_eq!(
            uri,
            SecretUri::Path {
                vault: "sandbox".into(),
                group_path: vec!["Infra".into()],
                entry: "Node01".into(),
                field: SecretField::Password,
            }
        );
        assert_eq!(uri.to_uri_string(), "kp://sandbox/Infra/Node01");
        assert_eq!(
            uri.to_uri_string_with_field(),
            "kp://sandbox/Infra/Node01#password"
        );

        // Raw spaces and %20 decode identically.
        let raw_space =
            SecretUri::parse("kp://My Vault/Infra/Web Prod/API Token#username").unwrap();
        let pct_space =
            SecretUri::parse("kp://My%20Vault/Infra/Web%20Prod/API%20Token#username").unwrap();
        assert_eq!(raw_space, pct_space);
        assert_eq!(
            raw_space.to_uri_string(),
            "kp://My%20Vault/Infra/Web%20Prod/API%20Token#username"
        );

        // Default field is Password when fragment omitted.
        let default_field = SecretUri::parse("kp://vault/entry").unwrap();
        assert_eq!(default_field.field(), &SecretField::Password);
    }

    #[test]
    fn roundtrips_percent_encoded_slashes_hashes_and_percents() {
        let orig = SecretUri::path(
            "Ops/Main",
            vec!["Team #1".into(), "100% Core".into()],
            "API/Key #2 %v1",
            SecretField::Attr("token/v1#a".into()),
        );
        let encoded = orig.to_uri_string();
        assert_eq!(
            encoded,
            "kp://Ops%2FMain/Team%20%231/100%25%20Core/API%2FKey%20%232%20%25v1#attr.token%2Fv1%23a"
        );
        let parsed = SecretUri::parse(&encoded).unwrap();
        assert_eq!(parsed, orig);
    }

    #[test]
    fn parses_all_supported_fields_and_uuid_uris() {
        let vid = Uuid::new_v4();
        let eid = Uuid::new_v4();

        for (frag, expected) in [
            ("password", SecretField::Password),
            ("username", SecretField::Username),
            ("url", SecretField::Url),
            ("totp", SecretField::Totp),
            ("attr.api_key", SecretField::Attr("api_key".into())),
            ("file.id_ed25519", SecretField::File("id_ed25519".into())),
        ] {
            let raw = format!("kp://id/{vid}/{eid}#{frag}");
            let parsed = SecretUri::parse(&raw).unwrap();
            assert_eq!(
                parsed,
                SecretUri::Id {
                    vault_id: vid,
                    entry_id: eid,
                    field: expected,
                }
            );
            assert_eq!(parsed.to_uri_string_with_field(), raw);
        }

        // Reject invalid fragments, traversal, bad UUIDs, and bad schemes.
        for bad in [
            "http://vault/entry",
            "kp://onlyvault",
            "kp://vault//entry",
            "kp://vault/../entry",
            "kp://vault/entry#",
            "kp://vault/entry#unknown",
            "kp://vault/entry#attr.",
            "kp://vault/entry#file..",
            "kp://vault/entry#file.a/b",
            "kp://id/not-a-uuid/also-bad",
            "kp://id/11111111-1111-4111-8111-111111111111",
            "kp://vault/bad%2",
            "kp://vault/bad%ZZ",
        ] {
            assert!(SecretUri::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn policy_origin_validation_rejects_unsafe_origins() {
        assert_eq!(
            validate_policy_origin("https://api.github.com").unwrap(),
            "https://api.github.com:443/"
        );
        assert_eq!(
            validate_policy_origin("https://192.0.2.10:8006").unwrap(),
            "https://192.0.2.10:8006/"
        );
        assert_eq!(
            validate_policy_origin("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080/"
        );
        assert_eq!(
            validate_policy_origin("http://localhost:3000/").unwrap(),
            "http://localhost:3000/"
        );
        assert_eq!(
            validate_policy_origin("http://[::1]:9000").unwrap(),
            "http://[::1]:9000/"
        );
        assert_eq!(
            validate_policy_origin("ssh://prod.example").unwrap(),
            "ssh://prod.example:22"
        );

        for unsafe_origin in [
            "http://api.github.com",
            "http://192.0.2.10:8006",
            "https://*.github.com",
            "https://api.*.example.com",
            "*",
            "ftp://files.example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@api.github.com",
            "https://api.github.com/v1/repos",
        ] {
            assert!(
                validate_policy_origin(unsafe_origin).is_err(),
                "expected rejection for unsafe origin: {unsafe_origin}"
            );
        }
    }

    #[test]
    fn immutable_policy_attribute_detection_is_case_insensitive() {
        assert!(is_immutable_policy_attribute("agent:deny"));
        assert!(is_immutable_policy_attribute("AGENT:DENY"));
        assert!(is_immutable_policy_attribute("keeper.origins"));
        assert!(is_immutable_policy_attribute("Keeper.Origins"));
        assert!(is_immutable_policy_attribute("keeper.tier"));
        assert!(!is_immutable_policy_attribute("keeper.env_map"));
        assert!(!is_immutable_policy_attribute("api_token"));
    }

    #[test]
    fn tags_contain_agent_deny_handles_delimited_and_mixed_case_tags() {
        assert!(tags_contain_agent_deny(&["agent:deny"]));
        assert!(tags_contain_agent_deny(&["work;agent:deny"]));
        assert!(tags_contain_agent_deny(&["work,agent:deny"]));
        assert!(tags_contain_agent_deny(&["work ; AGENT:DENY , prod"]));
        assert!(!tags_contain_agent_deny(&["work;prod", "agent:allow"]));
        assert!(!tags_contain_agent_deny(&["agent:deny-not"]));
    }

    #[test]
    fn ephemeral_and_tier1_uri_parsing_enforces_strict_boundaries() {
        let id = Uuid::new_v4();
        let raw = format!("kp-eph://{}", id.hyphenated());

        // SecretUri::parse MUST remain strictly kp://-only.
        assert!(matches!(
            SecretUri::parse(&raw),
            Err(UriError::InvalidScheme)
        ));

        let eph = EphemeralSecretUri::parse(&raw).unwrap();
        assert_eq!(eph.id(), id);
        assert_eq!(eph.to_uri_string(), raw);

        let tier1_eph = Tier1SecretUri::parse(&raw).unwrap();
        assert_eq!(tier1_eph, Tier1SecretUri::Ephemeral(eph));
        assert!(tier1_eph.is_ephemeral());
        assert_eq!(tier1_eph.to_uri_string(), raw);

        let tier1_vault = Tier1SecretUri::parse("kp://sandbox/Infra/Node01#password").unwrap();
        assert!(!tier1_vault.is_ephemeral());

        let upper = format!("kp-eph://{}", id.hyphenated().to_string().to_uppercase());
        let simple = format!("kp-eph://{}", id.simple());
        for bad in [
            "",
            "kp-eph://",
            "kp-eph://not-a-uuid",
            &upper,
            &simple,
            &format!("{raw}/extra"),
            &format!("{raw}?q=1"),
            &format!("{raw}#password"),
            &format!("{raw} "),
            "kp://id/11111111-1111-4111-8111-111111111111",
        ] {
            assert!(
                EphemeralSecretUri::parse(bad).is_err(),
                "expected EphemeralSecretUri rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn validate_prompt_origin_allows_https_ssh_and_loopback_http_only() {
        assert_eq!(
            validate_prompt_origin("https://api.example.com").unwrap(),
            "https://api.example.com:443/"
        );
        assert_eq!(
            validate_prompt_origin("ssh://bastion.example:2222").unwrap(),
            "ssh://bastion.example:2222"
        );
        assert_eq!(
            validate_prompt_origin("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080/"
        );
        assert_eq!(
            validate_prompt_origin("http://localhost:3000/").unwrap(),
            "http://localhost:3000/"
        );
        assert_eq!(
            validate_prompt_origin("http://[::1]:9000").unwrap(),
            "http://[::1]:9000/"
        );

        for bad in [
            "tcp://192.0.2.10:5432",
            "http://example.com:8080",
            "http://192.0.2.10:8080",
            "https://*.example.com",
            "https://api.example.com/v1",
            "ftp://files.example.com",
        ] {
            assert!(
                validate_prompt_origin(bad).is_err(),
                "expected validate_prompt_origin rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn sanitize_agent_display_text_strips_bidi_zw_and_controls() {
        let poisoned = " \u{202E}Cloud\u{200B}  Hosting\n\t\u{061C}\u{180E}\u{2066}\u{2069}\u{FEFF}\x00\x1B\u{0085}Account\u{2028}One ";
        assert_eq!(
            sanitize_agent_display_text(poisoned, 120),
            "Cloud Hosting AccountOne"
        );
        assert_eq!(sanitize_agent_display_text("abcdef", 4), "abcd");
        assert_eq!(sanitize_agent_display_text("abc def", 4), "abc");
        assert_eq!(
            sanitize_agent_display_text("   \x00\u{202E}\u{200B}  ", 10),
            ""
        );
    }

    #[test]
    fn validate_group_path_enforces_depth_length_and_safety() {
        assert_eq!(
            validate_group_path("Business/Hosting").unwrap(),
            vec!["Business", "Hosting"]
        );
        assert_eq!(validate_group_path("a/b/c/d/e/f/g/h").unwrap().len(), 8);
        let seg64 = "x".repeat(64);
        assert_eq!(validate_group_path(&seg64).unwrap(), vec![seg64]);

        let seg65 = "x".repeat(65);
        for bad in [
            "",
            "/Leading",
            "Trailing/",
            "A//B",
            "A\\B",
            "a/b/c/d/e/f/g/h/i",
            &seg65,
            ".",
            "..",
            "Work/..",
            "Recycle Bin",
            "Work/recycle bin/Sub",
            "Work/Bad\u{202E}Name",
            "Work/Bad\x07Name",
            "Work/ LeadingSpace",
        ] {
            assert!(
                validate_group_path(bad).is_err(),
                "expected validate_group_path rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn validate_credential_field_name_matches_appendix_a5() {
        for ok in [
            "username",
            "password",
            "token",
            "totp",
            "url",
            "notes",
            "api_key",
            "account_id_2",
            "a1",
        ] {
            assert_eq!(validate_credential_field_name(ok).unwrap(), ok);
        }
        for bad in [
            "",
            "a",
            "1abc",
            "ApiKey",
            "api-key",
            "title",
            "otp",
            "totp_seed",
            "totp_settings",
            "agent:deny",
            "agent_deny",
            "keeper.origins",
            "keeper.tier",
            "keeper_tier",
            "a_very_long_custom_field_name_exceeding_32_chars",
        ] {
            assert!(
                validate_credential_field_name(bad).is_err(),
                "expected validate_credential_field_name rejection for {bad:?}"
            );
        }
    }
}
