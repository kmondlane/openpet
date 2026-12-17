//! Small helpers: hex, HMAC-SHA256, UTC timestamps. Kept here so the trusted
//! core has no extra crates beyond sha2.

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let out = Sha256::digest(data);
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(ih);
    let out = outer.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// Constant-time comparison of two strings of equal length.
pub fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// RFC 3339 UTC timestamp with milliseconds, e.g. 2026-12-13T18:30:00.123Z.
pub fn rfc3339_ms(ms: u128) -> String {
    let secs = (ms / 1000) as i64;
    let millis = (ms % 1000) as u32;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's algorithm.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse the "HH:MM:SS" part out of an RFC 3339 timestamp for display.
pub fn clock(ts: &str) -> &str {
    ts.get(11..19).unwrap_or(ts)
}

/// Shorten to `max` chars on one line, replacing control characters so a
/// hostile command string can't drive the terminal.
pub fn one_line(s: &str, max: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() <= max {
        clean
    } else {
        let mut out: String = clean.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339_ms(1_797_185_400_123), "2026-12-13T18:10:00.123Z");
    }

    #[test]
    fn one_line_strips_escapes() {
        assert_eq!(one_line("a\x1b[31mb\nc", 20), "a [31mb c");
        assert_eq!(one_line("abcdef", 4), "abc…");
    }
}

/// Days from 1970-01-01 for a civil date. Inverse of civil_from_days.
/// Tokens taken out of text bound for the log. The log is for seeing what the
/// agent did, and a token in it would outlive the session it was for. Keeps
/// the kind of token so the entry still says what happened.
pub fn redact(s: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(concat!(
            r"(?i)",
            // Known token shapes.
            r"(?P<k>\b(?:sk-ant-|sk-proj-|sk-|ghp_|gho_|ghs_|ghu_|ghr_|github_pat_|glpat-|xox[abposr]-|AKIA|ASIA|AIza))[A-Za-z0-9_\-]{12,}",
            r"|(?P<k2>\b(?:hf_|npm_))[A-Za-z0-9]{20,}",
            // Authorization headers and bearer tokens.
            r"|(?P<h>\b(?:authorization|x-api-key|api-key|private-token)\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?)[^\s'\x22]+",
            r"|(?P<b>\bbearer\s+)[^\s'\x22]+",
            // name=value for names that hold secrets.
            r"|(?P<n>\b[A-Z0-9_]*(?:password|passwd|secret|token|api_?key|access_?key)[A-Z0-9_]*=)[^\s'\x22&;]+",
            // user:password@ in URLs.
            r"|(?P<u>://[^/\s:@]+:)[^/\s@]+@",
        ))
        .expect("redact pattern")
    });
    re.replace_all(s, |c: &regex::Captures| {
        let keep = ["k", "k2", "h", "b", "n", "u"]
            .iter()
            .find_map(|g| c.name(g))
            .map_or("", |m| m.as_str());
        let tail = if c.name("u").is_some() { "@" } else { "" };
        format!("{keep}[redacted]{tail}")
    })
    .into_owned()
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse the timestamps openpet writes (YYYY-MM-DDTHH:MM:SS[.mmm]Z).
pub fn parse_rfc3339_ms(ts: &str) -> Option<u128> {
    let num = |a: usize, b: usize| ts.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let ms = if ts.get(19..20) == Some(".") {
        num(20, 23).unwrap_or(0)
    } else {
        0
    };
    let days = days_from_civil(y, mo as u32, d as u32);
    let total = ((days * 86_400 + h * 3600 + mi * 60 + s) * 1000 + ms) as i128;
    u128::try_from(total).ok()
}

#[cfg(test)]
mod parse_tests {
    use super::*;
    #[test]
    fn round_trip() {
        let ms = 1_797_185_400_123u128;
        assert_eq!(parse_rfc3339_ms(&rfc3339_ms(ms)), Some(ms));
    }

    #[test]
    fn redact_takes_out_tokens_and_keeps_the_rest() {
        let cases = [
            (
                "git push https://kris:ghp_abcdefghijklmnopqrstuvwxyz0123@github.com/x",
                "git push https://kris:[redacted]@github.com/x",
            ),
            (
                "export GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123",
                "export GITHUB_TOKEN=[redacted]",
            ),
            (
                "aws s3 ls # AKIAABCDEFGHIJKLMNOP",
                "aws s3 ls # AKIA[redacted]",
            ),
            (
                "curl -H 'x-api-key: abc123' u",
                "curl -H 'x-api-key: [redacted]' u",
            ),
            (
                "psql postgres://u:hunter2@db/x",
                "psql postgres://u:[redacted]@db/x",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(redact(input), want, "{input}");
        }
        for plain in [
            "cargo test -q",
            "npm_config_registry=x npm i",
            "pip install scikit-learn",
            "rm -rf ~/projects",
        ] {
            assert_eq!(redact(plain), plain);
        }
    }
}

/// Extensions of files that a shell or script host runs directly.
const SCRIPT_EXTENSIONS: [&str; 12] = [
    "sh", "bash", "zsh", "ksh", "dash", "fish", "command", "ps1", "psm1", "bat", "cmd", "nu",
];

/// A file name that a shell runs as a script.
pub fn is_script_name(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && SCRIPT_EXTENSIONS
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e))
    })
}

/// Source files that an interpreter runs when named on its command line
/// (`python a.py`). Only used to remember what the agent wrote: their content
/// is not judged as a shell script.
const RUN_BY_INTERPRETER: [&str; 13] = [
    "py", "pyw", "js", "mjs", "cjs", "ts", "mts", "rb", "pl", "php", "lua", "tcl", "awk",
];

/// A file the agent wrote that a later line could run: a script, a source
/// file an interpreter runs, or a file with no extension (`sh c`).
pub fn may_be_run(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    is_script_name(path)
        || match name.rsplit_once('.') {
            None | Some(("", _)) => !name.is_empty(),
            Some((_, ext)) => RUN_BY_INTERPRETER
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e)),
        }
}

/// A script: named like one, or starting with `#!`.
pub fn is_script(path: &str, content: &[String]) -> bool {
    is_script_name(path) || content.iter().any(|c| c.trim_start().starts_with("#!"))
}
