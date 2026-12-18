//! Tier 1 — Simplified single-call HTTPS request (`http_request`) with strict SSRF pinning,
//! zero redirects by default (with auth-stripped, origin-revalidated opt-in redirects),
//! `Accept-Encoding: identity` enforcement, and header+body [`StreamingRedactor`] scrubbing.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine as _;
use http::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE,
    HOST, LOCATION, PROXY_AUTHORIZATION,
};
use http::{HeaderMap, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use keeper_core::redactor::SecretRedactor;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::contract::TransportError;
use crate::proxy::{
    is_private_ip_explicitly_approved, resolve_and_validate_socket_addr, ApprovedOrigin,
};
use crate::tls::{
    build_tls_client_config, decompress_bounded_body, normalize_sha256_pin,
    parse_single_content_encoding, TlsTrustOptions,
};

/// Maximum scrubbed response body size returned by [`execute_next_http_request`] (512 KiB).
pub const NEXT_HTTP_MAX_RESPONSE_BYTES: usize = 512 * 1024;
/// Default timeout for [`execute_next_http_request`] in seconds.
pub const NEXT_HTTP_DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Maximum timeout for [`execute_next_http_request`] in seconds.
pub const NEXT_HTTP_MAX_TIMEOUT_SECS: u64 = 120;
/// Maximum redirect hops when `allow_redirects == true`.
pub const NEXT_HTTP_MAX_REDIRECTS: u8 = 5;

/// Authentication injection mode for [`NextHttpRequest`].
#[derive(Clone)]
pub enum NextHttpAuth {
    /// Inject `Authorization: Bearer <secret>`.
    Bearer {
        secret: Zeroizing<String>,
        label: String,
    },
    /// Inject `Authorization: Basic base64(<username>:<password>)`.
    Basic {
        username: String,
        password: Zeroizing<String>,
        label: String,
    },
    /// Substitute `{{secret}}` / `{{password}}` / `{{username}}` inside headers and/or JSON/body.
    Template {
        secret: Zeroizing<String>,
        username: Option<String>,
        label: String,
    },
    /// No auth header injected (secrets may still be registered in redactor if provided).
    None,
}

impl std::fmt::Debug for NextHttpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer { label, .. } => f.debug_struct("Bearer").field("label", label).finish(),
            Self::Basic { label, .. } => f.debug_struct("Basic").field("label", label).finish(),
            Self::Template { label, .. } => {
                f.debug_struct("Template").field("label", label).finish()
            }
            Self::None => f.write_str("None"),
        }
    }
}

/// Request specification for Tier 1 simplified `http_request`.
#[derive(Debug, Clone)]
pub struct NextHttpRequest {
    pub method: String,
    pub url: String,
    pub auth: NextHttpAuth,
    pub headers: BTreeMap<String, String>,
    pub json: Option<serde_json::Value>,
    pub body: Option<String>,
    pub certificate_sha256: Option<String>,
    pub allow_redirects: bool,
    pub approved_origins: Vec<ApprovedOrigin>,
    pub timeout_secs: u64,
    pub max_response_bytes: usize,
    pub trust: TlsTrustOptions,
}

/// Scrubbed response returned by [`execute_next_http_request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub redacted_matches: usize,
}

/// Executes a Tier 1 single-call HTTPS request (or explicitly approved localhost HTTP request),
/// scrubbing BOTH response headers and body via [`SecretRedactor`].
pub async fn execute_next_http_request(
    req: NextHttpRequest,
) -> Result<NextHttpResponse, TransportError> {
    let mut method = parse_http_method(&req.method)?;
    let mut current_url = url::Url::parse(req.url.trim())
        .map_err(|e| TransportError::InvalidUsage(format!("invalid request URL: {e}")))?;

    let timeout_dur = Duration::from_secs(if req.timeout_secs == 0 {
        NEXT_HTTP_DEFAULT_TIMEOUT_SECS
    } else {
        req.timeout_secs.min(NEXT_HTTP_MAX_TIMEOUT_SECS)
    });
    let max_resp_bytes = if req.max_response_bytes == 0 {
        NEXT_HTTP_MAX_RESPONSE_BYTES
    } else {
        req.max_response_bytes.min(NEXT_HTTP_MAX_RESPONSE_BYTES)
    };

    let explicit_pin = req
        .certificate_sha256
        .as_deref()
        .map(normalize_sha256_pin)
        .transpose()?;

    // Build redactor from all injected secret material.
    let mut redactor_builder = SecretRedactor::builder();
    match &req.auth {
        NextHttpAuth::Bearer { secret, label } => {
            redactor_builder.add_secret(label, secret.as_str());
        }
        NextHttpAuth::Basic {
            username,
            password,
            label,
        } => {
            redactor_builder.add_secret_with_username(label, username, password.as_str());
        }
        NextHttpAuth::Template {
            secret,
            username,
            label,
        } => {
            if let Some(u) = username {
                redactor_builder.add_secret_with_username(label, u, secret.as_str());
            } else {
                redactor_builder.add_secret(label, secret.as_str());
            }
        }
        NextHttpAuth::None => {}
    }
    let redactor = Arc::new(redactor_builder.build());

    // Prepare initial body & headers (applying template substitution if auth is Template).
    let (mut body_bytes, mut body_has_secret): (Zeroizing<Vec<u8>>, bool) =
        if let Some(ref json_val) = req.json {
            let serialized = serde_json::to_string(json_val)
                .map_err(|e| TransportError::InvalidUsage(format!("invalid JSON body: {e}")))?;
            let substituted = apply_template(&serialized, &req.auth);
            let has_secret = substituted != serialized;
            (Zeroizing::new(substituted.into_bytes()), has_secret)
        } else if let Some(ref raw_body) = req.body {
            let substituted = apply_template(raw_body, &req.auth);
            let has_secret = substituted != *raw_body;
            (Zeroizing::new(substituted.into_bytes()), has_secret)
        } else {
            (Zeroizing::new(Vec::new()), false)
        };

    let mut injected_secret_headers: Vec<String> = Vec::new();
    let mut headers = HeaderMap::new();
    for (k, v) in &req.headers {
        let key_lower = k.trim().to_ascii_lowercase();
        if key_lower == "accept-encoding" || key_lower == "host" || key_lower == "content-length" {
            continue;
        }
        let substituted = apply_template(v, &req.auth);
        if substituted != *v {
            injected_secret_headers.push(key_lower.clone());
        }
        let name = HeaderName::from_bytes(key_lower.as_bytes())
            .map_err(|_| TransportError::InvalidUsage(format!("invalid header name '{k}'")))?;
        let val = HeaderValue::from_str(&substituted)
            .map_err(|_| TransportError::InvalidUsage(format!("invalid header value for '{k}'")))?;
        headers.append(name, val);
    }

    if req.json.is_some() && !headers.contains_key(CONTENT_TYPE) {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }

    match &req.auth {
        NextHttpAuth::Bearer { secret, .. } => {
            let val = Zeroizing::new(format!("Bearer {}", secret.as_str()));
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(val.as_str()).map_err(|_| {
                    TransportError::InvalidUsage("secret contains invalid header bytes".to_owned())
                })?,
            );
            injected_secret_headers.push("authorization".to_owned());
        }
        NextHttpAuth::Basic {
            username, password, ..
        } => {
            let pair = Zeroizing::new(format!("{username}:{}", password.as_str()));
            let val = Zeroizing::new(format!("Basic {}", B64_STANDARD.encode(pair.as_bytes())));
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(val.as_str()).map_err(|_| {
                    TransportError::InvalidUsage("secret contains invalid header bytes".to_owned())
                })?,
            );
            injected_secret_headers.push("authorization".to_owned());
        }
        NextHttpAuth::Template { .. } | NextHttpAuth::None => {}
    }

    let mut hops: u8 = 0;
    loop {
        let (scheme, host, port, path_and_query) =
            parse_and_validate_target(&current_url, method.as_str(), &req.approved_origins)?;

        let origin_refs: Vec<&ApprovedOrigin> = req.approved_origins.iter().collect();
        let validated_addr = resolve_and_validate_socket_addr(&host, port, timeout_dur, |ip| {
            is_private_ip_explicitly_approved(&origin_refs, &scheme, &host, port, ip)
        })
        .await?;

        // Determine certificate pin (explicit request pin or approved origin pin).
        let hop_pin = explicit_pin.clone().or_else(|| {
            req.approved_origins
                .iter()
                .find(|o| o.matches_endpoint(&scheme, &host, port))
                .and_then(|o| o.certificate_sha256.clone())
        });

        let mut req_headers = headers.clone();
        req_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        let authority_host = format_host_header(&host, port, scheme == "https");
        req_headers.insert(
            HOST,
            HeaderValue::from_str(&authority_host)
                .map_err(|_| TransportError::InvalidUsage("invalid Host header".to_owned()))?,
        );
        if !body_bytes.is_empty() || matches!(method, Method::POST | Method::PUT | Method::PATCH) {
            req_headers.insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&body_bytes.len().to_string()).map_err(|_| {
                    TransportError::InvalidUsage("invalid Content-Length".to_owned())
                })?,
            );
        }

        let uri: Uri = path_and_query
            .parse()
            .map_err(|_| TransportError::InvalidUsage("invalid request path/query".to_owned()))?;
        let mut builder = Request::builder().method(method.clone()).uri(uri);
        *builder.headers_mut().expect("headers_mut") = req_headers;
        let hyper_req = builder
            .body(Full::new(Bytes::from(body_bytes.to_vec())))
            .map_err(|e| TransportError::InvalidUsage(format!("invalid HTTP request: {e}")))?;

        let tcp = timeout(timeout_dur, TcpStream::connect(validated_addr))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Unavailable(format!("TCP connect failed: {e}")))?;
        let _ = tcp.set_nodelay(true);

        let upstream_resp = if scheme == "https" {
            let (client_cfg, verifier) =
                build_tls_client_config(hop_pin, vec![b"http/1.1".to_vec()], &req.trust)?;
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|_| TransportError::InvalidUsage(format!("invalid TLS host '{host}'")))?;
            let connector = TlsConnector::from(client_cfg);
            let tls = timeout(timeout_dur, connector.connect(server_name, tcp))
                .await
                .map_err(|_| TransportError::Timeout)?
                .map_err(|e| {
                    let origin = format!("https://{authority_host}/");
                    if verifier.had_pin_mismatch() {
                        TransportError::CertificateMismatch { origin }
                    } else if let Some(fp) = verifier.pin_required_fingerprint() {
                        TransportError::CertificatePinRequired {
                            origin,
                            fingerprint: fp,
                        }
                    } else {
                        TransportError::Unavailable(format!("TLS handshake failed: {e}"))
                    }
                })?;

            let io = TokioIo::new(tls);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| {
                        TransportError::Unavailable(format!("HTTP/1.1 handshake failed: {e}"))
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            timeout(timeout_dur, sender.send_request(hyper_req))
                .await
                .map_err(|_| TransportError::Timeout)?
                .map_err(|e| TransportError::Unavailable(format!("HTTPS request failed: {e}")))?
        } else {
            let io = TokioIo::new(tcp);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| {
                        TransportError::Unavailable(format!("HTTP/1.1 handshake failed: {e}"))
                    })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            timeout(timeout_dur, sender.send_request(hyper_req))
                .await
                .map_err(|_| TransportError::Timeout)?
                .map_err(|e| TransportError::Unavailable(format!("HTTP request failed: {e}")))?
        };

        let status = upstream_resp.status().as_u16();

        // Handle opt-in redirects (`allow_redirects: true`): strip ALL auth/cookie/secret headers
        // and re-validate the next hop against approved_origins + SSRF!
        if req.allow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc_val) = upstream_resp.headers().get(LOCATION) {
                if hops >= NEXT_HTTP_MAX_REDIRECTS {
                    return Err(TransportError::InvalidUsage(
                        "maximum redirect hops exceeded".to_owned(),
                    ));
                }
                let loc_str = loc_val.to_str().map_err(|_| {
                    TransportError::InvalidUsage("invalid redirect Location header".to_owned())
                })?;
                current_url = current_url.join(loc_str).map_err(|e| {
                    TransportError::InvalidUsage(format!(
                        "invalid redirect Location '{loc_str}': {e}"
                    ))
                })?;
                // Strip ALL injected auth, cookie, and secret-bearing headers on redirect!
                headers.remove(AUTHORIZATION);
                headers.remove(PROXY_AUTHORIZATION);
                headers.remove(COOKIE);
                headers.remove(HeaderName::from_static("x-api-key"));
                for name in &injected_secret_headers {
                    if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                        headers.remove(hn);
                    }
                }
                if status == 303 || ((status == 301 || status == 302) && method == Method::POST) {
                    method = Method::GET;
                    body_bytes = Zeroizing::new(Vec::new());
                    body_has_secret = false;
                    headers.remove(CONTENT_TYPE);
                } else if body_has_secret && !body_bytes.is_empty() {
                    return Err(TransportError::InvalidUsage(format!(
                        "refusing HTTP {status} redirect that preserves a secret-bearing request body"
                    )));
                }
                hops += 1;
                continue;
            }
        }

        // Extract and scrub response headers + body.
        let content_encoding = parse_single_content_encoding(upstream_resp.headers())?;

        let mut total_matches = 0usize;
        let mut scrubbed_headers = BTreeMap::new();
        for (name, val) in upstream_resp.headers() {
            let key = name.as_str().to_ascii_lowercase();
            let raw_str = val
                .to_str()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|_| String::from_utf8_lossy(val.as_bytes()).into_owned());
            let red = redactor.redact(&raw_str);
            total_matches += red.match_count;
            scrubbed_headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    if !existing.is_empty() {
                        existing.push_str(", ");
                    }
                    existing.push_str(&red.output);
                })
                .or_insert(red.output);
        }

        let raw_body = timeout(
            timeout_dur,
            read_bounded_body(upstream_resp.into_body(), max_resp_bytes),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;
        let plain_body = decompress_bounded_body(&raw_body, &content_encoding, max_resp_bytes)?;

        // Streaming redaction of body bytes.
        let mut stream = redactor.streaming();
        let mut scrubbed_bytes = Vec::with_capacity(plain_body.len());
        for chunk in plain_body.chunks(8192) {
            let step = stream.push_bytes(chunk);
            scrubbed_bytes.extend_from_slice(&step.output);
            total_matches += step.match_count;
        }
        let tail = stream.finish_bytes();
        scrubbed_bytes.extend_from_slice(&tail.output);
        total_matches += tail.match_count;

        let body_text = String::from_utf8_lossy(&scrubbed_bytes).into_owned();
        return Ok(NextHttpResponse {
            status,
            headers: scrubbed_headers,
            body: body_text,
            redacted_matches: total_matches,
        });
    }
}

fn parse_http_method(raw: &str) -> Result<Method, TransportError> {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "GET" => Ok(Method::GET),
        "HEAD" => Ok(Method::HEAD),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        "OPTIONS" => Ok(Method::OPTIONS),
        other => Err(TransportError::InvalidUsage(format!(
            "unsupported HTTP method '{other}'"
        ))),
    }
}

fn parse_and_validate_target(
    url: &url::Url,
    method: &str,
    approved_origins: &[ApprovedOrigin],
) -> Result<(String, String, u16, String), TransportError> {
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(TransportError::InvalidUsage(format!(
            "unsupported URL scheme '{scheme}'"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TransportError::InvalidUsage(
            "URL userinfo is forbidden".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| TransportError::InvalidUsage("URL is missing host".to_owned()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| TransportError::InvalidUsage("URL is missing port".to_owned()))?;
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    let path_and_query = match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    };

    if scheme == "http" {
        let is_local = host == "localhost" || host == "127.0.0.1" || host == "::1";
        if !is_local {
            return Err(TransportError::InvalidUsage(
                "plain http:// is forbidden for non-localhost destinations".to_owned(),
            ));
        }
    }

    if !approved_origins.is_empty() {
        let allowed = approved_origins
            .iter()
            .any(|o| o.matches_request(&scheme, &host, port, method, path));
        if !allowed {
            return Err(TransportError::InvalidUsage(format!(
                "destination {scheme}://{host}:{port}{path} is not permitted by approved origins"
            )));
        }
    } else if scheme == "http" {
        return Err(TransportError::InvalidUsage(
            "plain http:// requires an explicitly approved localhost origin".to_owned(),
        ));
    }

    Ok((scheme, host, port, path_and_query))
}

fn apply_template(input: &str, auth: &NextHttpAuth) -> String {
    let NextHttpAuth::Template {
        secret, username, ..
    } = auth
    else {
        return input.to_owned();
    };
    let mut out = input
        .replace("{{secret}}", secret.as_str())
        .replace("{{password}}", secret.as_str());
    if let Some(u) = username {
        out = out.replace("{{username}}", u);
    }
    out
}

fn format_host_header(host: &str, port: u16, is_https: bool) -> String {
    let bare = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if (is_https && port == 443) || (!is_https && port == 80) {
        bare
    } else {
        format!("{bare}:{port}")
    }
}

async fn read_bounded_body(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            TransportError::Unavailable(format!("failed reading HTTP response body: {e}"))
        })?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(TransportError::TooLarge);
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}
