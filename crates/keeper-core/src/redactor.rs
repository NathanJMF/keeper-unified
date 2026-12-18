//! Boundary-safe streaming multi-variant secret redactor built on `aho-corasick`.
//!
//! Expands every registered secret (`len >= 4`, skipping empty/short values) into:
//! - raw
//! - trimmed (when distinct and `len >= 4`)
//! - percent/URL-encoded (`quote` and `quote_plus`, both uppercase `%XX` and lowercase `%xx`)
//! - Base64 (`STANDARD` and `STANDARD_NO_PAD`)
//! - Base64URL (`URL_SAFE` and `URL_SAFE_NO_PAD`)
//! - JSON-escaped
//! - lowercase hex and uppercase hex
//! - Basic-auth `base64(user:pass)` (when username is provided)
//!
//! [`StreamingRedactor`] retains a sliding `max_pattern_len - 1` byte tail window across chunks
//! so secrets split at arbitrary byte boundaries (including 1 byte per chunk) are never missed,
//! while maintaining UTF-8 character boundary safety for text streams.

use std::collections::BTreeMap;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::engine::general_purpose::{
    STANDARD as B64_STANDARD, STANDARD_NO_PAD as B64_STANDARD_NO_PAD, URL_SAFE as B64_URL_SAFE,
    URL_SAFE_NO_PAD as B64_URL_SAFE_NO_PAD,
};
use base64::Engine as _;
use zeroize::{Zeroize, Zeroizing};

use crate::escape_json_to_ascii;

/// Minimum byte length for registered secrets to prevent false-positive stdout corruption.
pub const MIN_REDACTED_SECRET_LEN: usize = 4;

/// Output of a string redaction step (`redact`, `push_str`, or `finish`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactOutput {
    /// Scrubbed UTF-8 text emitted by this call.
    pub output: String,
    /// Number of secret variant matches replaced in this call.
    pub match_count: usize,
}

/// Output of a raw byte redaction step (`redact_bytes`, `push_bytes`, or `finish_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactBytesOutput {
    /// Scrubbed bytes emitted by this call.
    pub output: Vec<u8>,
    /// Number of secret variant matches replaced in this call.
    pub match_count: usize,
}

/// Builder for [`SecretRedactor`].
#[derive(Default)]
pub struct SecretRedactorBuilder {
    // Map pattern bytes -> replacement token (longest-first preference if colliding across labels).
    patterns: BTreeMap<Vec<u8>, String>,
}

impl Drop for SecretRedactorBuilder {
    fn drop(&mut self) {
        let old = std::mem::take(&mut self.patterns);
        for (mut pat, _) in old {
            pat.zeroize();
        }
    }
}

impl SecretRedactorBuilder {
    /// Creates an empty [`SecretRedactorBuilder`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret value under `label` (emits `[REDACTED:<label>]`, or `[REDACTED]` if empty).
    ///
    /// Secrets shorter than [`MIN_REDACTED_SECRET_LEN`] (4 bytes) are skipped to avoid corrupting
    /// normal output.
    pub fn add_secret(&mut self, label: impl AsRef<str>, secret: &str) -> &mut Self {
        if secret.len() < MIN_REDACTED_SECRET_LEN {
            return self;
        }
        let replacement = format_replacement(label.as_ref());
        for variant in expand_secret_variants(secret, None) {
            self.insert_pattern(variant.as_bytes().to_vec(), &replacement);
        }
        self
    }

    /// Registers a secret value along with its paired `username`, also adding HTTP Basic-auth
    /// `base64(username:secret)` variants when `username` is non-empty.
    pub fn add_secret_with_username(
        &mut self,
        label: impl AsRef<str>,
        username: &str,
        secret: &str,
    ) -> &mut Self {
        if secret.len() < MIN_REDACTED_SECRET_LEN {
            return self;
        }
        let replacement = format_replacement(label.as_ref());
        let user_opt = (!username.is_empty()).then_some(username);
        for variant in expand_secret_variants(secret, user_opt) {
            self.insert_pattern(variant.as_bytes().to_vec(), &replacement);
        }
        self
    }

    fn insert_pattern(&mut self, bytes: Vec<u8>, replacement: &str) {
        if bytes.len() < MIN_REDACTED_SECRET_LEN {
            return;
        }
        self.patterns
            .entry(bytes)
            .or_insert_with(|| replacement.to_owned());
    }

    /// Compiles the Aho-Corasick automaton (`MatchKind::LeftmostLongest`) into an immutable [`SecretRedactor`].
    pub fn build(mut self) -> SecretRedactor {
        let entries = std::mem::take(&mut self.patterns);
        if entries.is_empty() {
            return SecretRedactor {
                ac: None,
                replacements: Vec::new(),
                max_pattern_len: 0,
            };
        }

        // Order patterns longest-first for deterministic tie-breaking.
        let mut ordered: Vec<(Vec<u8>, String)> = entries.into_iter().collect();
        ordered.sort_by(|(a, _), (b, _)| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        let max_pattern_len = ordered.iter().map(|(p, _)| p.len()).max().unwrap_or(0);
        let replacements: Vec<String> = ordered.iter().map(|(_, r)| r.clone()).collect();
        let pattern_refs: Vec<&[u8]> = ordered.iter().map(|(p, _)| p.as_slice()).collect();

        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&pattern_refs)
            .expect("aho-corasick build with non-empty byte patterns");

        for (mut pat, _) in ordered {
            pat.zeroize();
        }

        SecretRedactor {
            ac: Some(ac),
            replacements,
            max_pattern_len,
        }
    }
}

/// Immutable compiled multi-variant secret redactor backed by `aho-corasick`.
#[derive(Clone)]
pub struct SecretRedactor {
    ac: Option<AhoCorasick>,
    replacements: Vec<String>,
    max_pattern_len: usize,
}

impl std::fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRedactor")
            .field("pattern_count", &self.replacements.len())
            .field("max_pattern_len", &self.max_pattern_len)
            .finish()
    }
}

impl SecretRedactor {
    /// Returns a new [`SecretRedactorBuilder`].
    pub fn builder() -> SecretRedactorBuilder {
        SecretRedactorBuilder::new()
    }

    /// Returns an empty no-op redactor.
    pub fn empty() -> Self {
        Self::builder().build()
    }

    /// Returns the number of compiled variant patterns.
    pub fn pattern_count(&self) -> usize {
        self.replacements.len()
    }

    /// Returns the byte length of the longest registered variant pattern (`0` when empty).
    pub fn max_pattern_len(&self) -> usize {
        self.max_pattern_len
    }

    /// Redacts a complete UTF-8 string in one shot.
    pub fn redact(&self, input: &str) -> RedactOutput {
        let mut stream = self.streaming();
        let mut first = stream.push_str(input);
        let tail = stream.finish();
        first.output.push_str(&tail.output);
        first.match_count += tail.match_count;
        first
    }

    /// Redacts a complete byte slice in one shot.
    pub fn redact_bytes(&self, input: &[u8]) -> RedactBytesOutput {
        let mut stream = self.streaming();
        let mut first = stream.push_bytes(input);
        let tail = stream.finish_bytes();
        first.output.extend_from_slice(&tail.output);
        first.match_count += tail.match_count;
        first
    }

    /// Starts a stateful [`StreamingRedactor`] retaining a sliding `max_pattern_len - 1` window.
    pub fn streaming(&self) -> StreamingRedactor {
        StreamingRedactor {
            redactor: Arc::new(self.clone()),
            pending: Vec::new(),
            total_matches: 0,
        }
    }

    /// Starts a stateful [`StreamingRedactor`] sharing an existing `Arc<SecretRedactor>`.
    pub fn streaming_shared(redactor: Arc<Self>) -> StreamingRedactor {
        StreamingRedactor {
            redactor,
            pending: Vec::new(),
            total_matches: 0,
        }
    }
}

/// Stateful boundary-safe streaming secret redactor.
///
/// Retains a sliding tail of up to `max_pattern_len - 1` bytes across chunks so secrets
/// split at any byte boundary are still matched and redacted cleanly. Zeroizes its internal
/// tail buffer on drop.
pub struct StreamingRedactor {
    redactor: Arc<SecretRedactor>,
    pending: Vec<u8>,
    total_matches: usize,
}

impl Drop for StreamingRedactor {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

impl StreamingRedactor {
    /// Total number of secret matches redacted so far across all pushed chunks.
    pub fn total_matches(&self) -> usize {
        self.total_matches
    }

    /// Feeds a chunk of raw bytes and emits all bytes guaranteed not to be part of an
    /// incomplete pattern spanning into the next chunk.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> RedactBytesOutput {
        if self.redactor.ac.is_none() {
            return RedactBytesOutput {
                output: chunk.to_vec(),
                match_count: 0,
            };
        }
        if chunk.is_empty() {
            return RedactBytesOutput {
                output: Vec::new(),
                match_count: 0,
            };
        }

        self.pending.extend_from_slice(chunk);
        self.drain_safe_bytes(false)
    }

    /// Feeds a UTF-8 string chunk and emits only valid UTF-8 output guaranteed not to split
    /// multi-byte UTF-8 characters or pending secret patterns.
    pub fn push_str(&mut self, chunk: &str) -> RedactOutput {
        if self.redactor.ac.is_none() {
            return RedactOutput {
                output: chunk.to_owned(),
                match_count: 0,
            };
        }
        if chunk.is_empty() {
            return RedactOutput {
                output: String::new(),
                match_count: 0,
            };
        }

        self.pending.extend_from_slice(chunk.as_bytes());
        let res = self.drain_safe_bytes(true);
        let output = String::from_utf8(res.output)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
        RedactOutput {
            output,
            match_count: res.match_count,
        }
    }

    /// Flushes the remaining sliding tail buffer at EOF and returns the final redacted bytes.
    pub fn finish_bytes(mut self) -> RedactBytesOutput {
        let Some(ref ac) = self.redactor.ac else {
            let output = std::mem::take(&mut self.pending);
            return RedactBytesOutput {
                output,
                match_count: 0,
            };
        };
        if self.pending.is_empty() {
            return RedactBytesOutput {
                output: Vec::new(),
                match_count: 0,
            };
        }

        let mut output = Vec::with_capacity(self.pending.len());
        let mut cursor = 0usize;
        let mut match_count = 0usize;

        for mat in ac.find_iter(&self.pending) {
            output.extend_from_slice(&self.pending[cursor..mat.start()]);
            output
                .extend_from_slice(self.redactor.replacements[mat.pattern().as_usize()].as_bytes());
            cursor = mat.end();
            match_count += 1;
        }
        output.extend_from_slice(&self.pending[cursor..]);
        self.pending.zeroize();
        self.pending.clear();
        self.total_matches += match_count;

        RedactBytesOutput {
            output,
            match_count,
        }
    }

    /// Flushes the remaining sliding tail buffer at EOF and returns the final redacted UTF-8 text.
    pub fn finish(self) -> RedactOutput {
        let res = self.finish_bytes();
        let output = String::from_utf8(res.output)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
        RedactOutput {
            output,
            match_count: res.match_count,
        }
    }

    fn drain_safe_bytes(&mut self, utf8_safe: bool) -> RedactBytesOutput {
        let Some(ref ac) = self.redactor.ac else {
            return RedactBytesOutput {
                output: Vec::new(),
                match_count: 0,
            };
        };
        let max_len = self.redactor.max_pattern_len;
        let holdback = max_len.saturating_sub(1);
        let buf_len = self.pending.len();

        let mut output = Vec::new();
        let mut cursor = 0usize;
        let mut match_count = 0usize;

        // Only commit a match when `mat.start() + max_len <= buf_len`:
        // every pattern has length <= max_len, so no longer pattern starting at `mat.start()`
        // can possibly depend on future bytes beyond `buf_len`.
        for mat in ac.find_iter(&self.pending) {
            if mat.start() + max_len > buf_len {
                break;
            }
            output.extend_from_slice(&self.pending[cursor..mat.start()]);
            output
                .extend_from_slice(self.redactor.replacements[mat.pattern().as_usize()].as_bytes());
            cursor = mat.end();
            match_count += 1;
        }

        // Everything strictly before `buf_len - holdback` cannot start an unfinalized match.
        let safe_emit = buf_len.saturating_sub(holdback);
        if cursor < safe_emit {
            let mut emit_end = safe_emit;
            if utf8_safe {
                emit_end = utf8_floor_boundary(&self.pending, cursor, emit_end);
            }
            if emit_end > cursor {
                output.extend_from_slice(&self.pending[cursor..emit_end]);
                cursor = emit_end;
            }
        }

        if cursor > 0 {
            let remaining = self.pending.len() - cursor;
            self.pending.copy_within(cursor.., 0);
            for b in &mut self.pending[remaining..] {
                *b = 0;
            }
            self.pending.truncate(remaining);
        }

        self.total_matches += match_count;
        RedactBytesOutput {
            output,
            match_count,
        }
    }
}

/// Finds the largest index `<= end` (and `>= start`) such that `&buf[start..idx]` does not end
/// mid-UTF-8 codepoint.
fn utf8_floor_boundary(buf: &[u8], start: usize, end: usize) -> usize {
    if end <= start {
        return start;
    }
    if end == buf.len() {
        // Check if trailing bytes form an incomplete multi-byte UTF-8 sequence.
        let slice = &buf[start..end];
        return match std::str::from_utf8(slice) {
            Ok(_) => end,
            Err(err) => start + err.valid_up_to(),
        };
    }
    // Walk backward across UTF-8 continuation bytes (0b10xx_xxxx) at `end`.
    let mut idx = end;
    while idx > start && (buf[idx] & 0xC0) == 0x80 {
        idx -= 1;
    }
    // Verify `&buf[start..idx]` is valid UTF-8; if trailing lead byte is incomplete, back up to valid_up_to.
    match std::str::from_utf8(&buf[start..idx]) {
        Ok(_) => idx,
        Err(err) => start + err.valid_up_to(),
    }
}

fn format_replacement(label: &str) -> String {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        "[REDACTED]".to_owned()
    } else {
        format!("[REDACTED:{trimmed}]")
    }
}

fn percent_encode_utf8(value: &str, space_as_plus: bool, uppercase: bool) -> String {
    let hex_table: &[u8; 16] = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'~');
        if unreserved {
            out.push(byte as char);
        } else if space_as_plus && byte == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(hex_table[(byte >> 4) as usize] as char);
            out.push(hex_table[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn json_escaped_inner(value: &str) -> String {
    let serialized = serde_json::to_string(value).unwrap_or_default();
    let ascii = escape_json_to_ascii(&serialized);
    ascii
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(&ascii)
        .to_owned()
}

/// Expands `secret` (and optional `username`) into all encoded variants (`len >= 4`).
fn expand_secret_variants(secret: &str, username: Option<&str>) -> Vec<Zeroizing<String>> {
    let mut out = Vec::new();
    let mut push_variants_for = |val: &str| {
        if val.len() < MIN_REDACTED_SECRET_LEN {
            return;
        }
        let raw = val.as_bytes();
        let candidates = [
            val.to_owned(),
            percent_encode_utf8(val, false, true),
            percent_encode_utf8(val, false, false),
            percent_encode_utf8(val, true, true),
            percent_encode_utf8(val, true, false),
            B64_STANDARD.encode(raw),
            B64_STANDARD_NO_PAD.encode(raw),
            B64_URL_SAFE.encode(raw),
            B64_URL_SAFE_NO_PAD.encode(raw),
            json_escaped_inner(val),
            hex::encode(raw),
            hex::encode_upper(raw),
        ];
        for c in candidates {
            if c.len() >= MIN_REDACTED_SECRET_LEN {
                out.push(Zeroizing::new(c));
            }
        }
    };

    push_variants_for(secret);
    let trimmed = secret.trim();
    if trimmed != secret && trimmed.len() >= MIN_REDACTED_SECRET_LEN {
        push_variants_for(trimmed);
    }

    if let Some(user) = username {
        if !user.is_empty() {
            let pair = Zeroizing::new(format!("{user}:{secret}"));
            let pair_bytes = pair.as_bytes();
            for encoded in [
                B64_STANDARD.encode(pair_bytes),
                B64_STANDARD_NO_PAD.encode(pair_bytes),
                B64_URL_SAFE.encode(pair_bytes),
                B64_URL_SAFE_NO_PAD.encode(pair_bytes),
            ] {
                if encoded.len() >= MIN_REDACTED_SECRET_LEN {
                    out.push(Zeroizing::new(encoded));
                }
            }
            if trimmed != secret && trimmed.len() >= MIN_REDACTED_SECRET_LEN {
                let pair_trimmed = Zeroizing::new(format!("{user}:{trimmed}"));
                for encoded in [
                    B64_STANDARD.encode(pair_trimmed.as_bytes()),
                    B64_STANDARD_NO_PAD.encode(pair_trimmed.as_bytes()),
                ] {
                    if encoded.len() >= MIN_REDACTED_SECRET_LEN {
                        out.push(Zeroizing::new(encoded));
                    }
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream_one_byte_at_a_time(redactor: &SecretRedactor, input: &[u8]) -> (Vec<u8>, usize) {
        let mut stream = redactor.streaming();
        let mut out = Vec::new();
        let mut count = 0usize;
        for byte in input {
            let step = stream.push_bytes(std::slice::from_ref(byte));
            out.extend_from_slice(&step.output);
            count += step.match_count;
        }
        let tail = stream.finish_bytes();
        out.extend_from_slice(&tail.output);
        count += tail.match_count;
        (out, count)
    }

    fn stream_one_char_at_a_time(redactor: &SecretRedactor, input: &str) -> (String, usize) {
        let mut stream = redactor.streaming();
        let mut out = String::new();
        let mut count = 0usize;
        let mut buf = [0u8; 4];
        for ch in input.chars() {
            let s = ch.encode_utf8(&mut buf);
            let step = stream.push_str(s);
            out.push_str(&step.output);
            count += step.match_count;
        }
        let tail = stream.finish();
        out.push_str(&tail.output);
        count += tail.match_count;
        (out, count)
    }

    #[test]
    fn skips_empty_and_short_secrets_under_4_bytes() {
        let mut b = SecretRedactor::builder();
        b.add_secret("kp://v/empty", "");
        b.add_secret("kp://v/short", "abc");
        let r = b.build();
        assert_eq!(r.pattern_count(), 0);
        let res = r.redact("abc should remain untouched");
        assert_eq!(res.output, "abc should remain untouched");
        assert_eq!(res.match_count, 0);
    }

    #[test]
    fn streams_one_byte_at_a_time_across_every_encoding_variant() {
        let secret = "  p@ss w/rd\"1\n";
        let trimmed = secret.trim();
        let user = "octocat";
        let label = "kp://vault/GitHub";
        let expected_tag = format!("[REDACTED:{label}]");

        let mut builder = SecretRedactor::builder();
        builder.add_secret_with_username(label, user, secret);
        let redactor = builder.build();

        let variants = vec![
            ("raw", secret.to_owned()),
            ("trimmed", trimmed.to_owned()),
            ("url_quote_upper", percent_encode_utf8(trimmed, false, true)),
            (
                "url_quote_lower",
                percent_encode_utf8(trimmed, false, false),
            ),
            ("url_plus_upper", percent_encode_utf8(trimmed, true, true)),
            ("base64_std", B64_STANDARD.encode(trimmed.as_bytes())),
            (
                "base64_nopad",
                B64_STANDARD_NO_PAD.encode(trimmed.as_bytes()),
            ),
            ("base64_url", B64_URL_SAFE.encode(trimmed.as_bytes())),
            (
                "base64_url_nopad",
                B64_URL_SAFE_NO_PAD.encode(trimmed.as_bytes()),
            ),
            ("json_escaped", json_escaped_inner(secret)),
            ("hex_lower", hex::encode(trimmed.as_bytes())),
            ("hex_upper", hex::encode_upper(trimmed.as_bytes())),
            (
                "basic_auth_raw",
                B64_STANDARD.encode(format!("{user}:{secret}").as_bytes()),
            ),
            (
                "basic_auth_trimmed",
                B64_STANDARD.encode(format!("{user}:{trimmed}").as_bytes()),
            ),
        ];

        for (name, encoded_secret) in variants {
            let payload = format!("prefix::{encoded_secret}::suffix");
            let expected = format!("prefix::{expected_tag}::suffix");

            // One-shot check
            let one_shot = redactor.redact(&payload);
            assert_eq!(
                one_shot.output, expected,
                "one-shot failed for variant {name}"
            );
            assert!(
                one_shot.match_count >= 1,
                "expected match_count >= 1 for {name}"
            );

            // 1-byte-at-a-time streaming check
            let (streamed_bytes, byte_matches) =
                stream_one_byte_at_a_time(&redactor, payload.as_bytes());
            assert_eq!(
                String::from_utf8(streamed_bytes).unwrap(),
                expected,
                "1-byte streaming failed for variant {name}"
            );
            assert!(byte_matches >= 1, "expected byte_matches >= 1 for {name}");

            // 1-char-at-a-time UTF-8 streaming check
            let (streamed_str, str_matches) = stream_one_char_at_a_time(&redactor, &payload);
            assert_eq!(
                streamed_str, expected,
                "1-char streaming failed for variant {name}"
            );
            assert!(str_matches >= 1);
        }
    }

    #[test]
    fn handles_overlapping_secrets_longest_first_even_at_1_byte_chunks() {
        let mut builder = SecretRedactor::builder();
        builder.add_secret("kp://v/short", "tok_alpha");
        builder.add_secret("kp://v/long", "tok_alpha_omega_9999");
        let redactor = builder.build();

        let text = "auth=tok_alpha_omega_9999 and fallback=tok_alpha!";
        let expected = "auth=[REDACTED:kp://v/long] and fallback=[REDACTED:kp://v/short]!";

        let one_shot = redactor.redact(text);
        assert_eq!(one_shot.output, expected);
        assert_eq!(one_shot.match_count, 2);

        let (streamed, count) = stream_one_byte_at_a_time(&redactor, text.as_bytes());
        assert_eq!(String::from_utf8(streamed).unwrap(), expected);
        assert_eq!(count, 2);
    }

    #[test]
    fn preserves_multibyte_utf8_across_arbitrary_chunk_splits() {
        let secret = "S3cr3t!UTF8#Key";
        let mut builder = SecretRedactor::builder();
        builder.add_secret("kp://v/utf8", secret);
        let redactor = builder.build();

        let text = "🔐 café 日本語 🚀 S3cr3t!UTF8#Key — naïve Ω≈ç√∫˜µ≤≥÷ end";
        let expected = "🔐 café 日本語 🚀 [REDACTED:kp://v/utf8] — naïve Ω≈ç√∫˜µ≤≥÷ end";

        // Feed raw UTF-8 text in every small chunk size (1, 2, 3, 5, 7 bytes via push_bytes,
        // and 1 char at a time via push_str).
        for chunk_size in [1usize, 2, 3, 5, 7] {
            let mut stream = redactor.streaming();
            let mut out = Vec::new();
            let mut count = 0usize;
            for chunk in text.as_bytes().chunks(chunk_size) {
                let step = stream.push_bytes(chunk);
                out.extend_from_slice(&step.output);
                count += step.match_count;
            }
            let tail = stream.finish_bytes();
            out.extend_from_slice(&tail.output);
            count += tail.match_count;
            assert_eq!(String::from_utf8(out).unwrap(), expected);
            assert_eq!(count, 1);
        }

        // Verify every emitted piece of push_str is individually valid UTF-8.
        let (streamed_str, count) = stream_one_char_at_a_time(&redactor, text);
        assert_eq!(streamed_str, expected);
        assert_eq!(count, 1);
    }
}
