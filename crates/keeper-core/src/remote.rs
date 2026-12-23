//! Frozen v0.5.0 Remote User Prompt wire protocol, private LAN/Tailscale IP policy,
//! pairing URI parser/formatter, and zeroized secret wire types.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::origin::Destination;
use crate::uri::sanitize_agent_display_text;

/// Current version of the Remote User Prompt HTTP/JSON wire protocol.
pub const REMOTE_PROTOCOL_VERSION: u32 = 1;

/// Required prefix for per-VM remote pairing Bearer tokens.
pub const REMOTE_TOKEN_PREFIX: &str = "kp_rt_";

/// Maximum HTTP request/response body size for remote prompt endpoints (64 KiB).
pub const REMOTE_MAX_BODY_BYTES: usize = 64 * 1024;

/// Maximum server-side long-poll wait slice in seconds (`GET /api/v1/remote/prompts/{id}?wait=...`).
pub const REMOTE_LONG_POLL_MAX_SECS: u64 = 25;

/// HTTP header name carrying the per-prompt one-time retrieval nonce.
pub const REMOTE_RETRIEVAL_NONCE_HEADER: &str = "x-keeper-retrieval-nonce";

/// Minimum required length (in bytes) of a `kp_rt_...` pairing token.
const REMOTE_TOKEN_MIN_LEN: usize = 32;

/// Maximum allowed length (in bytes) of a `kp_rt_...` pairing token.
const REMOTE_TOKEN_MAX_LEN: usize = 512;

/// Errors produced when validating remote user aliases, endpoints, certificate pins, or pairing URIs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteConfigError {
    #[error("invalid remote alias: {0}")]
    InvalidAlias(String),
    #[error("invalid remote endpoint URL: {0}")]
    InvalidEndpointUrl(String),
    #[error("invalid TLS certificate SHA-256 pin: {0}")]
    InvalidCertPin(String),
    #[error("invalid remote pairing token: {0}")]
    InvalidToken(String),
    #[error("invalid keeper-pair:// URI: {0}")]
    InvalidPairingUri(String),
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their embedded IPv4 address.
///
/// Uses [`Ipv6Addr::to_ipv4_mapped`] exclusively (never deprecated `to_ipv4()`), so `::1`, `::`,
/// and deprecated IPv4-compatible IPv6 addresses are NOT collapsed into IPv4.
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn is_tailscale_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_tailscale_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
}

/// Returns `true` when `ip` is strictly an allowed private LAN or Tailscale IP address
/// (or loopback when `allow_loopback` is `true`).
///
/// Allowed ranges:
/// - RFC 1918 (`10/8`, `172.16/12`, `192.168/16`)
/// - Tailscale RFC 6598 CGNAT (`100.64/10`) EXCEPT cloud metadata (`.100.200`)
///   and Tailscale MagicDNS/Quad100 service IP
/// - Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`) and RFC 4193 ULA (`fc00::/7`)
/// - Loopback (`127.0.0.0/8`, `::1`) ONLY when `allow_loopback == true`
///
/// Explicitly rejected:
/// - `0.0.0.0/8`, `::`, `169.254.0.0/16`, cloud metadata (`.100.200`), Quad100 service IP,
///   `fe80::/10`, multicast (`224.0.0.0/4`, `ff00::/8`), broadcast (`255.255.255.255`),
///   `64:ff9b::/96`, `2002::/16`, `2001::/32`, and all public unicast IPs.
pub fn is_private_lan_or_tailscale_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            // Explicitly deny unspecified/this-network, link-local/metadata,
            // cloud metadata (.100.200), Tailscale Quad100 service IP,
            // multicast, and broadcast.
            if a == 0
                || (a == 169 && b == 254)
                || (a == 100 && b == 100 && c == 100 && (d == 200 || d == 100))
                || v4.is_multicast()
                || v4.is_broadcast()
            {
                return false;
            }
            if a == 127 {
                return allow_loopback;
            }
            let is_rfc1918 =
                a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
            is_rfc1918 || is_tailscale_v4(v4)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // Explicitly deny unspecified (`::`), multicast (`ff00::/8`),
            // link-local (`fe80::/10`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`),
            // and Teredo (`2001::/32`).
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_nat64 = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_6to4 = segs[0] == 0x2002;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            if v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_nat64
                || is_6to4
                || is_teredo
            {
                return false;
            }
            if v6.is_loopback() {
                return allow_loopback;
            }
            // Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`) and general RFC 4193 ULA (`fc00::/7`).
            is_tailscale_v6(v6) || (segs[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Classifies an allowed private peer IP address into its transport badge label:
/// - `"tailscale"` for RFC 6598 CGNAT (`100.64/10`) or `fd7a:115c:a1e0::/48`
/// - `"loopback"` for `127.0.0.0/8` or `::1`
/// - `"lan"` for RFC 1918 or other RFC 4193 `fc00::/7` addresses
pub fn classify_private_transport(ip: IpAddr) -> &'static str {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                "loopback"
            } else if is_tailscale_v4(v4) {
                "tailscale"
            } else {
                "lan"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                "loopback"
            } else if is_tailscale_v6(v6) {
                "tailscale"
            } else {
                "lan"
            }
        }
    }
}

/// Validates and normalizes a remote user alias / owner label / pairing label.
///
/// Accepts `[a-z0-9._-]{1,64}` (trimmed and ASCII-lowercased), rejecting URLs,
/// colons, slashes, whitespace, `.`, and `..`.
pub fn validate_remote_alias(s: &str) -> Result<String, RemoteConfigError> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(RemoteConfigError::InvalidAlias(
            "alias must be between 1 and 64 characters".to_owned(),
        ));
    }
    if trimmed.contains("://")
        || trimmed.contains(':')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(RemoteConfigError::InvalidAlias(
            "alias must not contain URLs, colons, slashes, or whitespace".to_owned(),
        ));
    }
    let normalized = trimmed.to_ascii_lowercase();
    if normalized == "." || normalized == ".." {
        return Err(RemoteConfigError::InvalidAlias(
            "alias cannot be '.' or '..'".to_owned(),
        ));
    }
    if !normalized
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(RemoteConfigError::InvalidAlias(
            "alias may only contain lowercase letters, digits, '.', '_', and '-'".to_owned(),
        ));
    }
    Ok(normalized)
}

/// Validates and normalizes a remote receiver endpoint URL as a strict `https://` origin.
///
/// Rejects `http://`, userinfo (`@`), query strings (`?`), fragments (`#`), backslashes,
/// percent-encoded authority, and non-root paths. Returns normalized `https://host:port`
/// without a trailing slash (with bracketed `[ipv6]` for IPv6 literals).
pub fn validate_remote_endpoint_url(url: &str) -> Result<String, RemoteConfigError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(RemoteConfigError::InvalidEndpointUrl(
            "endpoint URL cannot be empty".to_owned(),
        ));
    }

    let dest = Destination::parse_https_origin(trimmed)
        .map_err(|err| RemoteConfigError::InvalidEndpointUrl(err.to_string()))?;

    let authority_host = if dest.host.contains(':') {
        format!("[{}]", dest.host)
    } else {
        dest.host.clone()
    };
    let normalized = format!("https://{authority_host}:{}", dest.port);

    // Belt-and-suspenders URL validation catches malformed IPv4 literals (e.g. 999.999.999.999).
    let parsed = Url::parse(&normalized)
        .map_err(|err| RemoteConfigError::InvalidEndpointUrl(err.to_string()))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.host().is_none()
    {
        return Err(RemoteConfigError::InvalidEndpointUrl(
            "endpoint URL must be a bare https:// origin".to_owned(),
        ));
    }

    Ok(normalized)
}

/// Validates a TLS leaf certificate SHA-256 pin (strictly 64 ASCII hex chars)
/// and returns it normalized to lowercase.
pub fn validate_cert_pin_sha256(pin: &str) -> Result<String, RemoteConfigError> {
    let trimmed = pin.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RemoteConfigError::InvalidCertPin(
            "certificate pin must be exactly 64 hexadecimal characters".to_owned(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a per-VM remote pairing Bearer token (`kp_rt_` prefix, `>= 32` printable ASCII chars).
pub fn validate_remote_token(token: &str) -> Result<Zeroizing<String>, RemoteConfigError> {
    if !token.starts_with(REMOTE_TOKEN_PREFIX) {
        return Err(RemoteConfigError::InvalidToken(format!(
            "token must start with '{REMOTE_TOKEN_PREFIX}'"
        )));
    }
    if token.len() < REMOTE_TOKEN_MIN_LEN || token.len() > REMOTE_TOKEN_MAX_LEN {
        return Err(RemoteConfigError::InvalidToken(format!(
            "token length must be between {REMOTE_TOKEN_MIN_LEN} and {REMOTE_TOKEN_MAX_LEN} characters"
        )));
    }
    if !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(RemoteConfigError::InvalidToken(
            "token must contain only printable non-whitespace ASCII characters".to_owned(),
        ));
    }
    Ok(Zeroizing::new(token.to_owned()))
}

/// Sanitizes untrusted remote display labels (`reported_host`, `reported_agent`, etc.).
///
/// Strips control characters, Unicode bidi overrides (`U+202A..=U+202E`, `U+2066..=U+2069`),
/// and zero-width characters (`U+200B..=U+200F`, `U+FEFF`), collapses whitespace, and trims
/// to at most `max_len` Unicode scalar values.
pub fn sanitize_remote_label(s: &str, max_len: usize) -> String {
    let stripped: String = s
        .chars()
        .filter(|&ch| {
            !matches!(
                ch as u32,
                0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF
            )
        })
        .collect();
    sanitize_agent_display_text(&stripped, max_len)
}

/// Parsed `keeper-pair://v1?user=<owner_label>&url=<https-origin>&pin=<sha256>&token=<kp_rt_...>` URI.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingUri {
    pub owner_label: String,
    pub endpoint_url: String,
    pub cert_sha256: String,
    pub token: Zeroizing<String>,
}

impl fmt::Debug for PairingUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingUri")
            .field("owner_label", &self.owner_label)
            .field("endpoint_url", &self.endpoint_url)
            .field("cert_sha256", &self.cert_sha256)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl PairingUri {
    /// Constructs a validated [`PairingUri`], normalizing `owner_label`, `endpoint_url`, and `cert_sha256`.
    pub fn new(
        owner_label: &str,
        endpoint_url: &str,
        cert_sha256: &str,
        token: &str,
    ) -> Result<Self, RemoteConfigError> {
        Ok(Self {
            owner_label: validate_remote_alias(owner_label)?,
            endpoint_url: validate_remote_endpoint_url(endpoint_url)?,
            cert_sha256: validate_cert_pin_sha256(cert_sha256)?,
            token: validate_remote_token(token)?,
        })
    }

    /// Parses and strictly validates a `keeper-pair://v1?...` URI string.
    pub fn parse(raw: &str) -> Result<Self, RemoteConfigError> {
        let trimmed = raw.trim();
        if !trimmed.starts_with("keeper-pair://v1?") && !trimmed.starts_with("keeper-pair://v1/?") {
            return Err(RemoteConfigError::InvalidPairingUri(
                "URI must start with 'keeper-pair://v1?'".to_owned(),
            ));
        }

        let parsed = Url::parse(trimmed)
            .map_err(|err| RemoteConfigError::InvalidPairingUri(err.to_string()))?;

        if parsed.scheme() != "keeper-pair" {
            return Err(RemoteConfigError::InvalidPairingUri(
                "scheme must be 'keeper-pair'".to_owned(),
            ));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.port().is_some()
            || parsed.fragment().is_some()
        {
            return Err(RemoteConfigError::InvalidPairingUri(
                "pairing URI must not contain userinfo, port, or fragment".to_owned(),
            ));
        }
        match parsed.host() {
            Some(Host::Domain("v1")) => {}
            _ => {
                return Err(RemoteConfigError::InvalidPairingUri(
                    "pairing URI version host must be 'v1'".to_owned(),
                ));
            }
        }
        if !parsed.path().is_empty() && parsed.path() != "/" {
            return Err(RemoteConfigError::InvalidPairingUri(
                "pairing URI must not contain a non-root path".to_owned(),
            ));
        }

        let mut user: Option<String> = None;
        let mut endpoint: Option<String> = None;
        let mut pin: Option<String> = None;
        let mut token: Option<Zeroizing<String>> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "user" => {
                    if user.replace(v.into_owned()).is_some() {
                        return Err(RemoteConfigError::InvalidPairingUri(
                            "duplicate 'user' query parameter".to_owned(),
                        ));
                    }
                }
                "url" => {
                    if endpoint.replace(v.into_owned()).is_some() {
                        return Err(RemoteConfigError::InvalidPairingUri(
                            "duplicate 'url' query parameter".to_owned(),
                        ));
                    }
                }
                "pin" => {
                    if pin.replace(v.into_owned()).is_some() {
                        return Err(RemoteConfigError::InvalidPairingUri(
                            "duplicate 'pin' query parameter".to_owned(),
                        ));
                    }
                }
                "token" => {
                    if token.replace(Zeroizing::new(v.into_owned())).is_some() {
                        return Err(RemoteConfigError::InvalidPairingUri(
                            "duplicate 'token' query parameter".to_owned(),
                        ));
                    }
                }
                other => {
                    return Err(RemoteConfigError::InvalidPairingUri(format!(
                        "unexpected query parameter '{other}'"
                    )));
                }
            }
        }

        let raw_user = user.ok_or_else(|| {
            RemoteConfigError::InvalidPairingUri("missing 'user' parameter".to_owned())
        })?;
        let raw_url = endpoint.ok_or_else(|| {
            RemoteConfigError::InvalidPairingUri("missing 'url' parameter".to_owned())
        })?;
        let raw_pin = pin.ok_or_else(|| {
            RemoteConfigError::InvalidPairingUri("missing 'pin' parameter".to_owned())
        })?;
        let raw_token = token.ok_or_else(|| {
            RemoteConfigError::InvalidPairingUri("missing 'token' parameter".to_owned())
        })?;

        Ok(Self {
            owner_label: validate_remote_alias(&raw_user)?,
            endpoint_url: validate_remote_endpoint_url(&raw_url)?,
            cert_sha256: validate_cert_pin_sha256(&raw_pin)?,
            token: validate_remote_token(raw_token.as_str())?,
        })
    }

    /// Formats this pairing URI as a `Zeroizing<String>` (`keeper-pair://v1?...`).
    pub fn to_uri_string(&self) -> Zeroizing<String> {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer
            .append_pair("user", &self.owner_label)
            .append_pair("url", &self.endpoint_url)
            .append_pair("pin", &self.cert_sha256)
            .append_pair("token", self.token.as_str());
        let query = Zeroizing::new(serializer.finish());
        Zeroizing::new(format!("keeper-pair://v1?{}", query.as_str()))
    }
}

/// Serde helper for `Zeroizing<String>` fields without copying secret text unnecessarily.
pub mod serde_zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// Zeroized wire-protocol secret string wrapper.
///
/// Intentionally does NOT implement `Clone` and always redacts its value in `Debug`.
pub struct SecretWireText(Zeroizing<String>);

impl SecretWireText {
    /// Wraps a secret string in [`SecretWireText`].
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Wraps an existing [`Zeroizing<String>`].
    pub fn from_zeroizing(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    /// Borrows the secret text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if the secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the byte length of the secret string.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Consumes this wrapper and returns the inner [`Zeroizing<String>`].
    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.0
    }
}

impl From<String> for SecretWireText {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<Zeroizing<String>> for SecretWireText {
    fn from(value: Zeroizing<String>) -> Self {
        Self::from_zeroizing(value)
    }
}

impl AsRef<str> for SecretWireText {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for SecretWireText {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl Eq for SecretWireText {}

impl fmt::Debug for SecretWireText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Serialize for SecretWireText {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretWireText {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Verified remote prompt provenance metadata attached to a Receiver prompt ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePromptSource {
    /// Receiver-verified pairing label (primary trust signal).
    pub pairing_label: String,
    /// Receiver-verified TCP peer IP address.
    pub peer_ip: String,
    /// Transport classification (`"tailscale"`, `"lan"`, or `"loopback"`).
    pub transport: String,
    /// Sanitized self-reported sender hostname (secondary context only).
    pub reported_host: String,
    /// Sanitized self-reported sender agent name (secondary context only).
    pub reported_agent: String,
}

/// Response returned by `GET /api/v1/remote/ping`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePingResponse {
    pub protocol_version: u32,
    pub owner_label: String,
    pub keeper_version: String,
    pub mode: String,
    pub pairing_label: String,
}

/// Kind-specific specification for a remote prompt creation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemotePromptKindSpec {
    VaultCredential {
        title: String,
        reason: String,
        group_path: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        allowed_origins: Vec<String>,
        fields: Vec<String>,
    },
    EphemeralSecret {
        title: String,
        reason: String,
        secret_kind: String,
        #[serde(default)]
        allowed_origins: Vec<String>,
        #[serde(default)]
        consumer_id: Option<String>,
    },
    JitApproval {
        tier: String,
        tier_group: String,
        tier_label: String,
        summary: String,
        rule_preview: String,
        #[serde(default)]
        origins: Vec<String>,
        #[serde(default)]
        executable_name: Option<String>,
        #[serde(default)]
        consumer_id: Option<String>,
    },
}

/// Request payload for `POST /api/v1/remote/prompts`.
///
/// Unknown fields at the top level or inside the flattened `spec` are strictly rejected
/// by `RemotePromptKindSpec`'s `#[serde(deny_unknown_fields)]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePromptCreateRequest {
    pub protocol_version: u32,
    #[serde(default)]
    pub client_request_id: Option<Uuid>,
    pub reported_host: String,
    pub reported_agent: String,
    #[serde(flatten)]
    pub spec: RemotePromptKindSpec,
}

/// Response payload for `201 Created` on `POST /api/v1/remote/prompts`.
///
/// Intentionally does NOT implement `Clone` and redacts `retrieval_nonce` in `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePromptCreateResponse {
    pub remote_prompt_id: Uuid,
    #[serde(with = "serde_zeroizing_string")]
    pub retrieval_nonce: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for RemotePromptCreateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemotePromptCreateResponse")
            .field("remote_prompt_id", &self.remote_prompt_id)
            .field("retrieval_nonce", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Decision returned by a remote JIT approval prompt.
///
/// Intentionally omits `AlwaysAllow`: permanent/autonomous rules cannot be granted remotely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteJitDecision {
    AllowOnce,
    AllowSession,
}

/// Approved secret or decision payload returned once on `GET /api/v1/remote/prompts/{id}`.
///
/// Intentionally does NOT implement `Clone` and always redacts secret material in `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemotePromptApprovedPayload {
    VaultCredential {
        values: BTreeMap<String, SecretWireText>,
    },
    EphemeralSecret {
        secret: SecretWireText,
    },
    JitApproval {
        decision: RemoteJitDecision,
        #[serde(default)]
        session_ttl_secs: Option<u64>,
    },
}

impl fmt::Debug for RemotePromptApprovedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultCredential { values } => f
                .debug_struct("VaultCredential")
                .field("field_count", &values.len())
                .field("values", &"[REDACTED]")
                .finish(),
            Self::EphemeralSecret { .. } => f
                .debug_struct("EphemeralSecret")
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::JitApproval {
                decision,
                session_ttl_secs,
            } => f
                .debug_struct("JitApproval")
                .field("decision", decision)
                .field("session_ttl_secs", session_ttl_secs)
                .finish(),
        }
    }
}

/// Response payload for `GET /api/v1/remote/prompts/{id}?wait=...`.
///
/// Intentionally does NOT implement `Clone` and always redacts secret material in `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemotePromptPollResponse {
    Pending,
    Approved {
        result: RemotePromptApprovedPayload,
    },
    Denied {
        #[serde(default)]
        reason: Option<String>,
    },
    Expired,
}

impl fmt::Debug for RemotePromptPollResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::Approved { result } => {
                f.debug_struct("Approved").field("result", result).finish()
            }
            Self::Denied { reason } => f.debug_struct("Denied").field("reason", reason).finish(),
            Self::Expired => f.write_str("Expired"),
        }
    }
}

/// Structured error body returned by remote receiver endpoints (e.g. `423`, `503`, `401`, `429`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteErrorResponse {
    pub code: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).unwrap()
    }

    #[test]
    fn ip_predicate_allows_private_lan_and_tailscale_and_rejects_unsafe_ranges() {
        // Allowed RFC 1918 + Tailscale IPv4 + Tailscale IPv6 + RFC 4193 ULA + IPv4-mapped LAN.
        let allowed_ips = [
            ip("10.0.0.1"),
            ip("10.255.255.254"),
            ip("172.16.0.1"),
            ip("172.31.255.254"),
            IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1)),
            ip("192.168.1.10"),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
            ip("fd7a:115c:a1e0::1"),
            ip("fc00::1"),
            ip("fd12:3456:789a::1"),
            ip("::ffff:192.168.1.10"),
            IpAddr::V6(Ipv4Addr::new(100, 64, 0, 10).to_ipv6_mapped()),
        ];
        for allowed in allowed_ips {
            assert!(
                is_private_lan_or_tailscale_ip(allowed, false),
                "expected {allowed} to be allowed"
            );
            assert!(
                is_private_lan_or_tailscale_ip(allowed, true),
                "expected {allowed} to be allowed with loopback enabled"
            );
        }

        // Loopback allowed ONLY when allow_loopback == true.
        for lo in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            assert!(
                !is_private_lan_or_tailscale_ip(ip(lo), false),
                "expected loopback {lo} rejected when allow_loopback=false"
            );
            assert!(
                is_private_lan_or_tailscale_ip(ip(lo), true),
                "expected loopback {lo} allowed when allow_loopback=true"
            );
        }

        // Always rejected even when allow_loopback == true.
        let rejected_ips = [
            ip("8.8.8.8"),
            ip("1.1.1.1"),
            ip("192.0.2.1"),
            ip("172.15.255.255"),
            ip("172.32.0.1"),
            ip("100.63.255.255"),
            ip("100.128.0.1"),
            ip("169.254.169.254"),
            ip("169.254.0.1"),
            IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
            IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
            IpAddr::V6(Ipv4Addr::new(100, 100, 100, 200).to_ipv6_mapped()),
            IpAddr::V6(Ipv4Addr::new(100, 100, 100, 100).to_ipv6_mapped()),
            ip("::ffff:8.8.8.8"),
            ip("::ffff:169.254.169.254"),
            ip("0.0.0.0"),
            ip("0.1.2.3"),
            ip("224.0.0.1"),
            ip("239.255.255.250"),
            ip("255.255.255.255"),
            ip("::"),
            ip("fe80::1"),
            ip("febf::1"),
            ip("ff02::1"),
            ip("64:ff9b::1"),
            ip("2002::1"),
            ip("2001::1"),
            ip("2001:db8::1"),
            ip("2606:4700:4700::1111"),
            // Deprecated IPv4-compatible IPv6 must NOT be treated as IPv4 LAN.
            ip("::10.0.0.1"),
            ip("::192.168.1.1"),
        ];
        for rejected in rejected_ips {
            assert!(
                !is_private_lan_or_tailscale_ip(rejected, false),
                "expected {rejected} rejected (allow_loopback=false)"
            );
            assert!(
                !is_private_lan_or_tailscale_ip(rejected, true),
                "expected {rejected} rejected (allow_loopback=true)"
            );
        }
    }

    #[test]
    fn transport_classification_matches_spec() {
        assert_eq!(
            classify_private_transport(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10))),
            "tailscale"
        );
        assert_eq!(
            classify_private_transport(IpAddr::V6(Ipv4Addr::new(100, 64, 0, 10).to_ipv6_mapped())),
            "tailscale"
        );
        assert_eq!(
            classify_private_transport(ip("fd7a:115c:a1e0::1")),
            "tailscale"
        );
        assert_eq!(classify_private_transport(ip("127.0.0.1")), "loopback");
        assert_eq!(classify_private_transport(ip("::1")), "loopback");
        assert_eq!(
            classify_private_transport(ip("::ffff:127.0.0.1")),
            "loopback"
        );
        assert_eq!(classify_private_transport(ip("192.168.1.10")), "lan");
        assert_eq!(classify_private_transport(ip("10.0.0.5")), "lan");
        assert_eq!(classify_private_transport(ip("fc00::1")), "lan");
        assert_eq!(classify_private_transport(ip("fd12:3456::1")), "lan");
    }

    #[test]
    fn validators_and_sanitization_enforce_constraints() {
        assert_eq!(validate_remote_alias(" Alice_01 ").unwrap(), "alice_01");
        assert_eq!(validate_remote_alias("dev-vm.01").unwrap(), "dev-vm.01");
        for bad_alias in [
            "",
            "   ",
            ".",
            "..",
            "https://alice.local",
            "alice:9443",
            "alice/bob",
            "alice bob",
            &"a".repeat(65),
        ] {
            assert!(
                validate_remote_alias(bad_alias).is_err(),
                "expected alias '{bad_alias}' to fail"
            );
        }

        assert_eq!(
            validate_remote_endpoint_url("HTTPS://192.168.50.10:9443/").unwrap(),
            "https://192.168.50.10:9443"
        );
        assert_eq!(
            validate_remote_endpoint_url("https://alice.internal").unwrap(),
            "https://alice.internal:443"
        );
        assert_eq!(
            validate_remote_endpoint_url("https://[fd7a:115c:a1e0::1]:9443/").unwrap(),
            "https://[fd7a:115c:a1e0::1]:9443"
        );
        for bad_url in [
            "http://192.168.50.10:9443",
            "https://user:pass@192.168.50.10:9443",
            "https://user@192.168.50.10:9443",
            "https://192.168.50.10:9443/api",
            "https://192.168.50.10:9443/?x=1",
            "https://192.168.50.10:9443/#frag",
            "https://999.999.999.999:9443",
        ] {
            assert!(
                validate_remote_endpoint_url(bad_url).is_err(),
                "expected URL '{bad_url}' to fail"
            );
        }

        let upper_pin = "A".repeat(64);
        assert_eq!(
            validate_cert_pin_sha256(&upper_pin).unwrap(),
            "a".repeat(64)
        );
        assert!(validate_cert_pin_sha256("a".repeat(63).as_str()).is_err());
        assert!(validate_cert_pin_sha256(&format!("sha256:{}", "a".repeat(64))).is_err());
        assert!(validate_cert_pin_sha256(&"g".repeat(64)).is_err());

        let dirty = "  dev-\u{202e}vm\u{200b}-\u{feff}\u{2066}01\n\t host  ";
        assert_eq!(sanitize_remote_label(dirty, 64), "dev-vm-01 host");
        assert_eq!(sanitize_remote_label("abcdefghij", 5), "abcde");
    }

    #[test]
    fn pairing_uri_round_trips_and_redacts_token_in_debug() {
        let pin = "0123456789abcdef".repeat(4);
        let token = "kp_rt_abcdefghijklmnopqrstuvwxyz0123456789";
        let raw = format!(
            "keeper-pair://v1?user=Alice&url=https%3A%2F%2F192.168.50.10%3A9443%2F&pin={}&token={token}",
            pin.to_ascii_uppercase()
        );

        let parsed = PairingUri::parse(&raw).unwrap();
        assert_eq!(parsed.owner_label, "alice");
        assert_eq!(parsed.endpoint_url, "https://192.168.50.10:9443");
        assert_eq!(parsed.cert_sha256, pin);
        assert_eq!(parsed.token.as_str(), token);

        let dbg = format!("{parsed:?}");
        assert!(
            !dbg.contains(token),
            "Debug output must redact token: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));

        let encoded = parsed.to_uri_string();
        let reparsed = PairingUri::parse(encoded.as_str()).unwrap();
        assert_eq!(parsed, reparsed);

        // Reject http://, wrong scheme, short token, missing prefix, unknown params.
        assert!(PairingUri::parse(&format!(
            "keeper-pair://v1?user=alice&url=http%3A%2F%2F192.168.50.10%3A9443&pin={pin}&token={token}"
        ))
        .is_err());
        assert!(PairingUri::parse(&format!(
            "keeper-pair://v2?user=alice&url=https%3A%2F%2F192.168.50.10%3A9443&pin={pin}&token={token}"
        ))
        .is_err());
        assert!(PairingUri::parse(&format!(
            "keeper-pair://v1?user=alice&url=https%3A%2F%2F192.168.50.10%3A9443&pin={pin}&token=short"
        ))
        .is_err());
        assert!(PairingUri::parse(&format!(
            "keeper-pair://v1?user=alice&url=https%3A%2F%2F192.168.50.10%3A9443&pin={pin}&token=wrong_prefix_123456789012345678901234"
        ))
        .is_err());
        assert!(PairingUri::parse(&format!(
            "keeper-pair://v1?user=alice&url=https%3A%2F%2F192.168.50.10%3A9443&pin={pin}&token={token}&extra=1"
        ))
        .is_err());
    }

    #[test]
    fn wire_protocol_serde_round_trip_redaction_and_deny_unknown_fields() {
        let req = RemotePromptCreateRequest {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            client_request_id: Some(Uuid::new_v4()),
            reported_host: "dev-vm-01".to_owned(),
            reported_agent: "agent-cli".to_owned(),
            spec: RemotePromptKindSpec::VaultCredential {
                title: "Example API".to_owned(),
                reason: "Need credentials".to_owned(),
                group_path: "Work/Services".to_owned(),
                url: Some("https://api.example.com".to_owned()),
                allowed_origins: vec!["https://api.example.com".to_owned()],
                fields: vec!["username".to_owned(), "password".to_owned()],
            },
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: RemotePromptCreateRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, req);

        // Unknown field on flattened create request must be rejected.
        let mut val: serde_json::Value = serde_json::from_str(&json).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("unknown_extra".to_owned(), serde_json::json!(true));
        assert!(serde_json::from_value::<RemotePromptCreateRequest>(val).is_err());

        // JIT approval cannot accept unknown fields like `can_always_allow`.
        let jit_bad = serde_json::json!({
            "protocol_version": 1,
            "reported_host": "dev-vm-01",
            "reported_agent": "agent-cli",
            "kind": "jit_approval",
            "tier": "tier1_https",
            "tier_group": "network",
            "tier_label": "HTTPS Request",
            "summary": "GET https://api.example.com",
            "rule_preview": "Allow HTTPS",
            "can_always_allow": true
        });
        assert!(serde_json::from_value::<RemotePromptCreateRequest>(jit_bad).is_err());

        // Create response redacts retrieval_nonce in Debug.
        let create_resp = RemotePromptCreateResponse {
            remote_prompt_id: Uuid::new_v4(),
            retrieval_nonce: Zeroizing::new("secret-nonce-value-123456".to_owned()),
            expires_at: Utc::now(),
        };
        let create_dbg = format!("{create_resp:?}");
        assert!(!create_dbg.contains("secret-nonce-value-123456"));
        assert!(create_dbg.contains("[REDACTED]"));
        let create_json = serde_json::to_string(&create_resp).unwrap();
        let create_parsed: RemotePromptCreateResponse = serde_json::from_str(&create_json).unwrap();
        assert_eq!(create_parsed.remote_prompt_id, create_resp.remote_prompt_id);
        assert_eq!(
            create_parsed.retrieval_nonce.as_str(),
            "secret-nonce-value-123456"
        );

        // Approved payloads redact secret bytes in Debug and reject unknown fields / always_allow.
        let mut values = BTreeMap::new();
        values.insert(
            "password".to_owned(),
            SecretWireText::new("super-secret-pw"),
        );
        let poll_approved = RemotePromptPollResponse::Approved {
            result: RemotePromptApprovedPayload::VaultCredential { values },
        };
        let poll_dbg = format!("{poll_approved:?}");
        assert!(!poll_dbg.contains("super-secret-pw"));
        assert!(poll_dbg.contains("[REDACTED]"));
        let poll_json = serde_json::to_string(&poll_approved).unwrap();
        let poll_parsed: RemotePromptPollResponse = serde_json::from_str(&poll_json).unwrap();
        match poll_parsed {
            RemotePromptPollResponse::Approved {
                result: RemotePromptApprovedPayload::VaultCredential { values },
            } => {
                assert_eq!(values["password"].as_str(), "super-secret-pw");
            }
            other => panic!("unexpected poll response: {other:?}"),
        }

        // `always_allow` must be rejected by RemoteJitDecision.
        let bad_jit_decision = serde_json::json!({
            "status": "approved",
            "result": {
                "kind": "jit_approval",
                "decision": "always_allow"
            }
        });
        assert!(serde_json::from_value::<RemotePromptPollResponse>(bad_jit_decision).is_err());

        // Unknown fields rejected on RemotePingResponse & RemoteErrorResponse.
        let bad_ping = serde_json::json!({
            "protocol_version": 1,
            "owner_label": "alice",
            "keeper_version": "0.5.0",
            "mode": "desktop",
            "pairing_label": "dev-vm-01",
            "extra": 42
        });
        assert!(serde_json::from_value::<RemotePingResponse>(bad_ping).is_err());
    }
}
