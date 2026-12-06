//! Payload templates sent once when a custom tunnel starts.
//!
//! The syntax is the one SSH/payload users already know from HTTP Injector and
//! similar clients: `[crlf]`, `[host]`, `[port]`, `[auth]`, `[ua]`, `[random]`
//! and `[random=N]`, plus `\r`, `\n`, `\t` escapes. Tokens are
//! case-insensitive. An unknown `[...]` token is kept literally, so a payload
//! that really wants to send brackets still works.
//!
//! The result is bytes, not text: a payload is whatever the server or proxy on
//! the other end expects, and it may carry arbitrary bytes once expanded.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::base64;

/// Upper bound on an expanded payload. Anything larger is almost certainly a
/// template mistake, and it would be sent before every connect.
pub const MAX_PAYLOAD_BYTES: usize = 8192;

/// Length used by a bare `[random]`.
const DEFAULT_RANDOM_LENGTH: usize = 8;

/// Length cap for `[random=N]`, so a typo cannot allocate megabytes.
const MAX_RANDOM_LENGTH: usize = 256;

const RANDOM_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

static RANDOM_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Values substituted into a payload template.
pub struct PayloadContext<'a> {
    /// Tunnel host: the SSH server or the WebSocket relay.
    pub host: &'a str,
    pub port: u16,
    pub user: &'a str,
    pub password: &'a str,
    pub user_agent: &'a str,
}

impl<'a> PayloadContext<'a> {
    /// Context for a template with no credentials, used by the tests and by
    /// callers that only need host/port substitution.
    pub fn new(host: &'a str, port: u16) -> Self {
        Self {
            host,
            port,
            user: "",
            password: "",
            user_agent: "Lintas",
        }
    }
}

/// Expands `template` into the bytes to write on the tunnel socket.
pub fn expand(template: &str, context: &PayloadContext) -> Vec<u8> {
    let chars: Vec<char> = template.chars().collect();
    let mut out = Vec::with_capacity(template.len());
    let mut index = 0;

    while index < chars.len() {
        match chars[index] {
            '\\' => match chars.get(index + 1).copied() {
                Some('r') => {
                    push(&mut out, b"\r");
                    index += 2;
                }
                Some('n') => {
                    push(&mut out, b"\n");
                    index += 2;
                }
                Some('t') => {
                    push(&mut out, b"\t");
                    index += 2;
                }
                Some('\\') => {
                    push(&mut out, b"\\");
                    index += 2;
                }
                Some(other) => {
                    push(&mut out, b"\\");
                    push_char(&mut out, other);
                    index += 2;
                }
                None => {
                    push(&mut out, b"\\");
                    index += 1;
                }
            },
            '[' => match read_token(&chars, index + 1) {
                Some((token, next)) => {
                    match resolve(&token, context) {
                        Some(bytes) => push(&mut out, &bytes),
                        None => push(&mut out, format!("[{token}]").as_bytes()),
                    }
                    index = next;
                }
                None => {
                    // Unterminated or nested: emit the bracket and let the
                    // following characters be parsed normally.
                    push(&mut out, b"[");
                    index += 1;
                }
            },
            other => {
                push_char(&mut out, other);
                index += 1;
            }
        }
    }

    out
}

/// Whether a payload would send nothing at all.
pub fn is_empty(template: &str) -> bool {
    template.trim().is_empty()
}

/// Reads a token starting at `start` (just past the opening `[`) up to its
/// closing `]`. Returns the token and the index after the bracket, or `None`
/// when the template ends or a second `[` starts before the closing bracket.
/// Nothing is consumed on failure, so the caller can emit the bracket and keep
/// parsing the rest literally.
fn read_token(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut token = String::new();
    let mut index = start;
    while let Some(&ch) = chars.get(index) {
        match ch {
            ']' => return Some((token, index + 1)),
            '[' => return None,
            other => {
                if token.len() >= 64 {
                    return None;
                }
                token.push(other);
                index += 1;
            }
        }
    }
    None
}

fn resolve(token: &str, context: &PayloadContext) -> Option<Vec<u8>> {
    let name = token.to_ascii_lowercase();
    match name.as_str() {
        "crlf" => Some(b"\r\n".to_vec()),
        "lf" => Some(b"\n".to_vec()),
        "cr" => Some(b"\r".to_vec()),
        "host" => Some(context.host.as_bytes().to_vec()),
        "port" => Some(context.port.to_string().into_bytes()),
        "user" => Some(context.user.as_bytes().to_vec()),
        "pass" | "password" => Some(context.password.as_bytes().to_vec()),
        "auth" => {
            let credentials = format!("{}:{}", context.user, context.password);
            Some(base64::encode(credentials.as_bytes()).into_bytes())
        }
        "ua" | "user-agent" => Some(context.user_agent.as_bytes().to_vec()),
        "random" => Some(random_string(DEFAULT_RANDOM_LENGTH).into_bytes()),
        _ => name
            .strip_prefix("random=")
            .and_then(|length| length.parse::<usize>().ok())
            .map(|length| random_string(length.min(MAX_RANDOM_LENGTH)).into_bytes()),
    }
}

fn push(out: &mut Vec<u8>, bytes: &[u8]) {
    let room = MAX_PAYLOAD_BYTES.saturating_sub(out.len());
    if room == 0 {
        return;
    }
    out.extend_from_slice(&bytes[..bytes.len().min(room)]);
}

fn push_char(out: &mut Vec<u8>, ch: char) {
    let mut buffer = [0u8; 4];
    push(out, ch.encode_utf8(&mut buffer).as_bytes());
}

fn random_string(length: usize) -> String {
    let mut state = splitmix64(seed());
    let mut out = String::with_capacity(length);
    for _ in 0..length {
        state = splitmix64(state);
        out.push(RANDOM_CHARS[(state % RANDOM_CHARS.len() as u64) as usize] as char);
    }
    out
}

fn seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ RANDOM_COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
}

fn splitmix64(state: u64) -> u64 {
    let state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context<'a>() -> PayloadContext<'a> {
        PayloadContext {
            host: "server.example",
            port: 443,
            user: "user",
            password: "pass",
            user_agent: "Lintas/1.0",
        }
    }

    #[test]
    fn expands_the_common_http_injector_lines() {
        let template = "CONNECT [host]:[port] HTTP/1.1[crlf]Host: [host][crlf][crlf]";
        assert_eq!(
            expand(template, &context()),
            b"CONNECT server.example:443 HTTP/1.1\r\nHost: server.example\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn understands_backslash_escapes() {
        assert_eq!(
            expand("a\\r\\nb\\tc\\\\d\\q", &context()),
            b"a\r\nb\tc\\d\\q".to_vec()
        );
    }

    #[test]
    fn substitutes_credentials_and_user_agent() {
        let expanded = expand("[user]:[pass] [ua] [AUTH]", &context());
        assert_eq!(expanded, b"user:pass Lintas/1.0 dXNlcjpwYXNz".to_vec());
    }

    #[test]
    fn keeps_unknown_tokens_literal() {
        assert_eq!(expand("[nope] [host", &context()), b"[nope] [host".to_vec());
    }

    #[test]
    fn random_tokens_have_the_requested_shape() {
        let expanded = expand("[random]|[random=16]|[random=999]", &context());
        let text = String::from_utf8(expanded).unwrap();
        let parts: Vec<&str> = text.split('|').collect();

        assert_eq!(parts[0].len(), DEFAULT_RANDOM_LENGTH);
        assert_eq!(parts[1].len(), 16);
        assert_eq!(parts[2].len(), MAX_RANDOM_LENGTH);
        for part in parts {
            assert!(part.bytes().all(|byte| RANDOM_CHARS.contains(&byte)));
        }
    }

    #[test]
    fn two_expansions_do_not_repeat() {
        let first = expand("[random=16]", &context());
        let second = expand("[random=16]", &context());
        assert_ne!(first, second);
    }

    #[test]
    fn an_empty_template_sends_nothing() {
        assert!(is_empty(""));
        assert!(is_empty(" \r\n\t "));
        assert!(expand("", &context()).is_empty());
        assert!(!is_empty("[crlf]"));
    }

    #[test]
    fn the_payload_is_capped() {
        let template = "A".repeat(MAX_PAYLOAD_BYTES * 2);
        assert_eq!(expand(&template, &context()).len(), MAX_PAYLOAD_BYTES);
    }

    #[test]
    fn non_ascii_text_survives() {
        assert_eq!(
            expand("halo — [host]", &context()),
            "halo — server.example".as_bytes().to_vec()
        );
    }
}
