//! More probes of a running server: authentication (who you are), authorization (what
//! you may reach), injection beyond SQL, and files a server shouldn't serve.
//!
//! Like `security_scan`, they only read: every probe is a GET, except the login checks,
//! which send wrong passwords to the login form, a read-only GraphQL query, and the
//! authorization test's changed methods (PATCH, PUT, POST, DELETE), which are sent only
//! when asked for because they can change or delete data.

use crate::security_scan::{
    self as scan, Evidence, Finding, ParamTarget, Progress, Reply, Severity, is_local, request,
    same_record, similar,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use regex::Regex;
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// One check: what was sent, what came back, and what is wrong (nothing when it passed).
#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    /// What was sent, e.g. "GET /api/me without credentials".
    pub sent: String,
    pub status: Option<u16>,
    pub ms: u128,
    /// What it showed, e.g. "refused (401)".
    pub note: String,
    pub finding: Option<Finding>,
    /// The response the attack got back (headers and a trimmed body), kept as proof of what
    /// the route returned and the data it exposed. `None` for checks with no request.
    pub evidence: Option<Evidence>,
}

impl Check {
    fn new(
        name: impl Into<String>,
        sent: impl Into<String>,
        reply: &Result<Reply, String>,
    ) -> Self {
        let (status, ms, note) = match reply {
            Ok(r) => (Some(r.status), r.ms, String::new()),
            Err(e) => (None, 0, e.clone()),
        };
        Self {
            name: name.into(),
            sent: sent.into(),
            status,
            ms,
            note,
            finding: None,
            evidence: reply.as_ref().ok().map(Evidence::capture),
        }
    }

    /// A check with no request of its own (worked out from a token, say).
    fn offline(name: impl Into<String>, note: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            sent: String::new(),
            status: None,
            ms: 0,
            note: note.into(),
            finding: None,
            evidence: None,
        }
    }

    fn note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }

    fn fail(
        mut self,
        severity: Severity,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        self.finding = Some(Finding::new(severity, title, detail));
        self
    }
}

fn push(progress: &Arc<Mutex<Progress<Check>>>, check: Check) {
    if let Ok(mut p) = progress.lock() {
        p.done_count += 1;
        p.total = p.total.max(p.done_count);
        p.rows.push(check);
    }
}

fn get(url: &str, headers: &[(String, String)]) -> Result<Reply, String> {
    request("GET", url, headers, None, Duration::from_secs(15))
}

fn ok(r: &Result<Reply, String>) -> bool {
    r.as_ref().is_ok_and(|r| (200..300).contains(&r.status))
}

/// Refused: 401, 403, 404, or a redirect to a sign-in page.
fn refused(r: &Result<Reply, String>) -> bool {
    r.as_ref().is_ok_and(|r| {
        matches!(r.status, 401 | 403 | 404)
            || ((300..400).contains(&r.status)
                && r.header("location").is_some_and(|l| {
                    let l = l.to_ascii_lowercase();
                    ["login", "signin", "sign-in", "auth", "sso"]
                        .iter()
                        .any(|w| l.contains(w))
                }))
    })
}

fn outcome(r: &Result<Reply, String>) -> String {
    match r {
        Ok(r) if refused(&Ok(r.clone())) => format!("refused ({})", r.status),
        Ok(r) if (200..300).contains(&r.status) => format!("served ({})", r.status),
        Ok(r) => format!("answered {}", r.status),
        Err(e) => e.clone(),
    }
}

/// A value nobody would have chosen, to tell this probe's text from the page's own.
pub fn marker() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut x = (nanos as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15;
    // xorshift, so markers made in the same nanosecond still differ in their last letters.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    x ^= COUNTER.fetch_add(0x2545_F491, Ordering::Relaxed);
    let mut s = String::from("zq");
    for _ in 0..8 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push((b'a' + (x % 26) as u8) as char);
    }
    s
}

fn without(headers: &[(String, String)], names: &[&str]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| !names.iter().any(|n| k.eq_ignore_ascii_case(n)))
        .cloned()
        .collect()
}

fn path_of(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    match rest.find('/') {
        Some(i) => rest[i..].to_string(),
        None => "/".into(),
    }
}

fn origin_of(url: &str) -> String {
    let scheme = url.split("://").next().unwrap_or("http");
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("");
    format!("{scheme}://{host}")
}

/// A path or full URL, made absolute against `base`.
pub fn absolute(base: &str, path_or_url: &str) -> String {
    let p = path_or_url.trim();
    if p.starts_with("http://") || p.starts_with("https://") {
        p.to_string()
    } else {
        format!(
            "{}/{}",
            base.trim().trim_end_matches('/'),
            p.trim_start_matches('/')
        )
    }
}

// ---------------------------------------------------------------------------------------
// JSON Web Tokens
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Jwt {
    pub raw: String,
    pub header: Value,
    pub payload: Value,
    parts: [String; 3],
}

/// The first JSON Web Token in the headers' values.
pub fn find_jwt(headers: &[(String, String)]) -> Option<Jwt> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*").unwrap()
    });
    headers
        .iter()
        .find_map(|(_, v)| re.find(v))
        .and_then(|m| parse_jwt(m.as_str()))
}

pub fn parse_jwt(token: &str) -> Option<Jwt> {
    let mut it = token.split('.');
    let (h, p, s) = (it.next()?, it.next()?, it.next().unwrap_or(""));
    let header = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).ok()?).ok()?;
    let payload = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
    Some(Jwt {
        raw: token.to_string(),
        header,
        payload,
        parts: [h.into(), p.into(), s.into()],
    })
}

fn b64_json(v: &Value) -> String {
    URL_SAFE_NO_PAD.encode(v.to_string())
}

impl Jwt {
    /// The same claims with no signature, saying so in its header ("alg": "none").
    pub fn unsigned(&self) -> String {
        let mut h = self.header.clone();
        h["alg"] = "none".into();
        format!("{}.{}.", b64_json(&h), self.parts[1])
    }

    /// Changed claims under the original signature.
    pub fn tampered(&self) -> String {
        let mut p = self.payload.clone();
        if let Some(o) = p.as_object_mut() {
            o.insert("zq_probe".into(), "tampered".into());
        }
        format!("{}.{}.{}", self.parts[0], b64_json(&p), self.parts[2])
    }

    /// The token without its signature.
    pub fn stripped(&self) -> String {
        format!("{}.{}.", self.parts[0], self.parts[1])
    }

    /// The same claims with the algorithm written `alg` (e.g. "NONE") and no signature:
    /// for libraries that only block the lowercase "none".
    pub fn none_cased(&self, alg: &str) -> String {
        let mut h = self.header.clone();
        h["alg"] = alg.into();
        format!("{}.{}.", b64_json(&h), self.parts[1])
    }

    /// A token whose `kid` names an empty file, HS256-signed with an empty key: accepted
    /// by libraries that read the signing key from the path in `kid`.
    pub fn kid_empty_file(&self) -> String {
        let mut h = self.header.clone();
        h["alg"] = "HS256".into();
        h["kid"] = "../../../../../../../../dev/null".into();
        let signing = format!("{}.{}", b64_json(&h), self.parts[1]);
        let sig = hmac("HS256", b"", signing.as_bytes())
            .map(|s| URL_SAFE_NO_PAD.encode(s))
            .unwrap_or_default();
        format!("{signing}.{sig}")
    }

    fn alg(&self) -> &str {
        self.header["alg"].as_str().unwrap_or("")
    }
}

/// A hash function, from its input to its digest.
type HashFn = fn(&[u8]) -> Vec<u8>;

fn hmac(alg: &str, key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256, Sha384, Sha512};
    let (hash, block): (HashFn, usize) = match alg {
        "HS256" => (|d| Sha256::digest(d).to_vec(), 64),
        "HS384" => (|d| Sha384::digest(d).to_vec(), 128),
        "HS512" => (|d| Sha512::digest(d).to_vec(), 128),
        _ => return None,
    };
    let mut k = if key.len() > block {
        hash(key)
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let inner: Vec<u8> = k
        .iter()
        .map(|b| b ^ 0x36)
        .chain(msg.iter().copied())
        .collect();
    let outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).chain(hash(&inner)).collect();
    Some(hash(&outer))
}

/// Secrets people sign tokens with when nobody changed the default.
const WEAK_SECRETS: &[&str] = &[
    "secret",
    "secretkey",
    "secret_key",
    "secret-key",
    "jwt_secret",
    "jwt-secret",
    "jwtsecret",
    "your-256-bit-secret",
    "your_jwt_secret",
    "your-secret-key",
    "changeme",
    "change-me",
    "password",
    "123456",
    "12345678",
    "qwerty",
    "admin",
    "test",
    "key",
    "private",
    "default",
    "supersecret",
    "mysecret",
    "s3cr3t",
    "token",
    "jwt",
    "auth",
    "development",
    "dev",
    "",
];

/// The secret an HMAC-signed token was signed with, when it is a well-known one.
pub fn weak_secret(jwt: &Jwt) -> Option<&'static str> {
    let signature = URL_SAFE_NO_PAD.decode(&jwt.parts[2]).ok()?;
    let msg = format!("{}.{}", jwt.parts[0], jwt.parts[1]);
    WEAK_SECRETS
        .iter()
        .find(|s| hmac(jwt.alg(), s.as_bytes(), msg.as_bytes()).is_some_and(|h| h == signature))
        .copied()
}

/// What anyone can read in a token's claims: no expiry, a long life, private data.
pub fn claim_checks(jwt: &Jwt) -> Vec<Check> {
    let mut out = Vec::new();
    let exp = jwt.payload["exp"].as_i64();
    let iat = jwt.payload["iat"].as_i64().or(jwt.payload["nbf"].as_i64());
    let mut c = Check::offline(
        "Token expiry",
        match exp {
            Some(_) => "has an expiry (exp)",
            None => "no expiry",
        },
    );
    match (exp, iat) {
        (None, _) => c = c.fail(Severity::Medium, "Token never expires", "It has no exp claim, so a stolen token works forever. Give tokens a short life and refresh them."),
        (Some(e), Some(i)) if e - i > 30 * 86_400 => {
            let days = (e - i) / 86_400;
            c = c.note(format!("lives {days} days")).fail(Severity::Low, format!("Token lives {days} days"), "A stolen token stays useful that long. Access tokens usually last minutes to hours.");
        }
        _ => {}
    }
    out.push(c);
    static PRIVATE: OnceLock<Regex> = OnceLock::new();
    let re = PRIVATE.get_or_init(|| {
        Regex::new(r"(?i)pass(word)?|secret|ssn|social|card|cvv|iban|private").unwrap()
    });
    let private: Vec<String> = jwt
        .payload
        .as_object()
        .map(|o| o.keys().filter(|k| re.is_match(k)).cloned().collect())
        .unwrap_or_default();
    let mut c = Check::offline("Token contents", "claims readable by anyone holding it");
    if !private.is_empty() {
        c = c.fail(
            Severity::Medium,
            "Private data in the token",
            format!(
                "Claims {} can be read by anyone with the token: a JWT is signed, not encrypted.",
                private.join(", ")
            ),
        );
    }
    out.push(c);
    let mut c = Check::offline("Signing secret", format!("{} signature", jwt.alg()));
    if let Some(s) = weak_secret(jwt) {
        let shown = if s.is_empty() {
            "an empty string".to_string()
        } else {
            format!("\"{s}\"")
        };
        c = c.note("guessed").fail(Severity::High, "Token signed with a guessable secret", format!("It is signed with {shown}, so anyone can make tokens for any user. Use a long random secret and rotate it."));
    } else if jwt.alg().eq_ignore_ascii_case("none") {
        c = c.fail(
            Severity::High,
            "Token isn't signed",
            "Its alg is none: anyone can write one.",
        );
    }
    out.push(c);
    out
}

// ---------------------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct AuthnConfig {
    /// A URL that should need signing in.
    pub protected_url: String,
    /// The headers that sign in: Authorization, Cookie.
    pub credentials: Vec<(String, String)>,
    /// Headers sent with every request.
    pub extra: Vec<(String, String)>,
    pub login_url: String,
    /// The login request's body, with {user} and {password} where they go. JSON when it
    /// starts with `{`, a form otherwise.
    pub login_body: String,
    /// A test account that exists.
    pub account: String,
    /// Wrong passwords to send to it, to see whether it locks or slows down.
    pub failed_logins: usize,
}

pub const MAX_FAILED_LOGINS: usize = 50;

fn credential_headers(cfg: &AuthnConfig) -> Vec<(String, String)> {
    cfg.extra
        .iter()
        .chain(cfg.credentials.iter())
        .cloned()
        .collect()
}

/// The token in the credentials replaced with `token`.
fn with_token(headers: &[(String, String)], old: &str, token: &str) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.clone(), v.replace(old, token)))
        .collect()
}

fn login(cfg: &AuthnConfig, user: &str, password: &str) -> Result<Reply, String> {
    let json = cfg.login_body.trim_start().starts_with('{');
    let quote = |v: &str| {
        if json {
            let s = serde_json::to_string(v).unwrap_or_default();
            s[1..s.len() - 1].to_string()
        } else {
            scan::encode(v)
        }
    };
    let body = cfg
        .login_body
        .replace("{user}", &quote(user))
        .replace("{password}", &quote(password));
    let mut h = cfg.extra.clone();
    h.push((
        "Content-Type".into(),
        if json {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        }
        .into(),
    ));
    request(
        "POST",
        &cfg.login_url,
        &h,
        Some(&body),
        Duration::from_secs(20),
    )
}

fn limited(r: &Result<Reply, String>) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?i)too many|locked|lockout|try again (later|in)|captcha|rate limit|temporarily|slow down").unwrap());
    r.as_ref().is_ok_and(|r| {
        matches!(r.status, 429 | 423 | 503)
            || r.header("retry-after").is_some()
            || re.is_match(&r.body)
    })
}

fn median(mut v: Vec<u128>) -> u128 {
    v.sort_unstable();
    v.get(v.len() / 2).copied().unwrap_or(0)
}

pub fn authn(cfg: AuthnConfig, progress: &Arc<Mutex<Progress<Check>>>, cancel: &AtomicBool) {
    let stop = || cancel.load(Ordering::Relaxed);
    let url = cfg.protected_url.trim().to_string();
    let path = path_of(&url);
    let cred_names: Vec<String> = cfg.credentials.iter().map(|(k, _)| k.clone()).collect();
    let jwt = find_jwt(&cfg.credentials);
    if let Ok(mut p) = progress.lock() {
        p.total = if url.is_empty() {
            0
        } else {
            3 + if jwt.is_some() { 8 } else { 0 }
        } + if cfg.login_url.trim().is_empty() {
            0
        } else {
            5 + cfg.failed_logins
        };
    }

    if !url.is_empty() {
        let with = credential_headers(&cfg);
        let base = (!cfg.credentials.is_empty()).then(|| get(&url, &with));
        if let Some(b) = &base {
            let mut c =
                Check::new("Your credentials", format!("GET {path} with them"), b).note(outcome(b));
            if !ok(b) {
                c = c.fail(Severity::Info, "Your credentials were refused", "The checks that compare with them can't tell much. Check the Authorization or Cookie header.");
            }
            push(progress, c);
        }
        let base_reply = base
            .as_ref()
            .and_then(|b| b.as_ref().ok())
            .filter(|r| (200..300).contains(&r.status))
            .cloned();
        let names: Vec<&str> = cred_names
            .iter()
            .map(String::as_str)
            .chain(["Authorization", "Cookie"])
            .collect();
        let bare = without(&cfg.extra, &names);

        if stop() {
            return;
        }
        let r = get(&url, &bare);
        let mut c =
            Check::new("No credentials", format!("GET {path} without any"), &r).note(outcome(&r));
        if ok(&r) {
            c = match &base_reply {
                Some(b) if similar(r.as_ref().unwrap(), b) => c.fail(Severity::High, "Protected page served without signing in", "It answers the same with no credentials at all: the check that should refuse it is missing."),
                Some(_) => c.fail(Severity::Low, "Served without signing in, with different content", "Check it shows nothing private when signed out."),
                None => c.fail(Severity::Medium, "Served without signing in", "Nothing was asked of the caller. Is it meant to be public?"),
            };
        }
        push(progress, c);
        let anonymous_refused = refused(&r);

        if stop() {
            return;
        }
        let fake = marker();
        let mut h = bare.clone();
        h.push(("Authorization".into(), format!("Bearer {fake}")));
        let r = get(&url, &h);
        let mut c = Check::new(
            "Made-up bearer token",
            format!("GET {path} with Bearer {fake}"),
            &r,
        )
        .note(outcome(&r));
        if ok(&r) && anonymous_refused {
            c = c.fail(
                Severity::High,
                "A made-up token is accepted",
                "A random Bearer token got through: the token isn't checked.",
            );
        }
        push(progress, c);

        if stop() {
            return;
        }
        let mut h = bare.clone();
        h.push((
            "Cookie".into(),
            format!("session={fake}; sid={fake}; connect.sid={fake}; token={fake}"),
        ));
        let r = get(&url, &h);
        let mut c = Check::new(
            "Made-up session cookie",
            format!("GET {path} with session={fake}"),
            &r,
        )
        .note(outcome(&r));
        if ok(&r) && anonymous_refused {
            c = c.fail(Severity::High, "A made-up session cookie is accepted", "A random session id got through: sessions aren't checked against the server's own.");
        }
        push(progress, c);

        if let (Some(jwt), Some(base_reply)) = (&jwt, &base_reply) {
            let forged = [
                (
                    "Unsigned token (alg none)",
                    jwt.unsigned(),
                    "Accepts tokens with no signature",
                    "Anyone can write a token for any user. Reject alg none and pin the algorithm you sign with.",
                ),
                (
                    "Changed claims, old signature",
                    jwt.tampered(),
                    "Accepts tokens whose claims were changed",
                    "The signature isn't checked, so anyone can edit their token (their user id, their role).",
                ),
                (
                    "Token without its signature",
                    jwt.stripped(),
                    "Accepts tokens without a signature",
                    "The signature isn't checked.",
                ),
                (
                    "Algorithm none, upper case",
                    jwt.none_cased("NONE"),
                    "Accepts the algorithm none when it is upper-cased",
                    "Only the lowercase \"none\" was blocked. Reject every casing of none and pin the algorithm you sign with.",
                ),
                (
                    "kid names an empty key file",
                    jwt.kid_empty_file(),
                    "Accepts a token whose signing key it read from a file the token named",
                    "The kid header picks the key file; pointing it at an empty file and signing with an empty key got through. Don't build the key path from the token.",
                ),
            ];
            for (name, token, title, detail) in forged {
                if stop() {
                    return;
                }
                let r = get(&url, &with_token(&with, &jwt.raw, &token));
                let mut c = Check::new(name, format!("GET {path}"), &r).note(outcome(&r));
                if ok(&r) && similar(r.as_ref().unwrap(), base_reply) && anonymous_refused {
                    c = c.fail(Severity::High, title, detail);
                }
                push(progress, c);
            }
        }
        if let Some(jwt) = &jwt {
            for c in claim_checks(jwt) {
                push(progress, c);
            }
        }
    }

    let login_url = cfg.login_url.trim();
    if login_url.is_empty() || cfg.login_body.trim().is_empty() || cfg.account.trim().is_empty() {
        return;
    }
    let lpath = path_of(login_url);
    if !login_url.starts_with("https://") && !is_local(login_url) {
        push(
            progress,
            Check::offline("Login encryption", "plain http").fail(
                Severity::High,
                "Login over plain HTTP",
                "Passwords cross the network readable. Serve the login over HTTPS.",
            ),
        );
    }

    // Does the answer say whether the account exists?
    let nobody = format!("{}@probe.invalid", marker());
    let (mut real_ms, mut fake_ms) = (Vec::new(), Vec::new());
    let (mut real, mut fake) = (None, None);
    for _ in 0..2 {
        if stop() {
            return;
        }
        let r = login(&cfg, &cfg.account, &marker());
        let f = login(&cfg, &nobody, &marker());
        if let (Ok(r), Ok(f)) = (&r, &f) {
            real_ms.push(r.ms);
            fake_ms.push(f.ms);
        }
        push(
            progress,
            Check::new(
                "Wrong password, real account",
                format!("POST {lpath} as {}", cfg.account),
                &r,
            )
            .note(outcome(&r)),
        );
        push(
            progress,
            Check::new(
                "Wrong password, no such account",
                format!("POST {lpath} as {nobody}"),
                &f,
            )
            .note(outcome(&f)),
        );
        real = Some(r);
        fake = Some(f);
    }
    if let (Some(Ok(r)), Some(Ok(f))) = (&real, &fake) {
        let rb = r.body.replace(&cfg.account, "{user}");
        let fb = f.body.replace(&nobody, "{user}");
        let mut c = Check::offline("Account enumeration", "compares the two answers");
        if r.status != f.status || rb != fb {
            c = c.note("answers differ").fail(Severity::Medium, "Login tells which accounts exist", format!("A wrong password got {} ({} bytes) for the real account and {} ({} bytes) for one that doesn't exist. Answer both the same way.", r.status, rb.len(), f.status, fb.len()));
        } else {
            let (rm, fm) = (median(real_ms), median(fake_ms));
            if rm.abs_diff(fm) > 150 && rm.max(fm) * 2 > rm.min(fm) * 3 {
                c = c.note("times differ").fail(Severity::Low, "Login time shows which accounts exist", format!("Wrong passwords took {rm} ms for the real account and {fm} ms for a missing one. Check the password hash either way."));
            }
        }
        push(progress, c);
    }

    // Does it lock or slow down after failed logins?
    if cfg.failed_logins > 0 {
        let mut hit = None;
        for i in 0..cfg.failed_logins.min(MAX_FAILED_LOGINS) {
            if stop() {
                return;
            }
            let r = login(&cfg, &cfg.account, &marker());
            let is_limited = limited(&r);
            push(
                progress,
                Check::new(
                    format!("Failed login {}", i + 1),
                    format!("POST {lpath} as {}", cfg.account),
                    &r,
                )
                .note(if is_limited {
                    "limited".to_string()
                } else {
                    outcome(&r)
                }),
            );
            if is_limited {
                hit = Some(i + 1);
                break;
            }
        }
        let tried = cfg.failed_logins.min(MAX_FAILED_LOGINS) + 4;
        let mut c = Check::offline(
            "Lockout",
            match hit {
                Some(n) => format!("limited after {} wrong passwords", n + 4),
                None => format!("not limited after {tried} wrong passwords"),
            },
        );
        if hit.is_none() {
            c = c.fail(Severity::Medium, format!("No lockout after {tried} failed logins"), "Passwords can be guessed without end. Slow down or lock after a few failures per account and per address.");
        }
        push(progress, c);
    }
}

// ---------------------------------------------------------------------------------------
// One-time codes and password-reset flows
// ---------------------------------------------------------------------------------------

/// Which unauthenticated flow to probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    /// Verifying a one-time code (OTP, 2FA, email/phone confirmation): the question is
    /// whether a wrong code can be tried without end.
    Otp,
    /// Asking for a reset or "forgot" mail/text: the questions are whether it reveals who
    /// has an account, and whether it can be sent again and again.
    Reset,
}

#[derive(Debug, Clone)]
pub struct AuthFlowConfig {
    pub kind: FlowKind,
    /// The endpoint: where a code is verified, or where a reset is requested.
    pub url: String,
    /// The POST body. `{code}` marks the one-time code (OTP); `{email}` marks the address
    /// (reset). JSON when it starts with `{`, a form otherwise.
    pub body: String,
    /// Headers sent with every request.
    pub extra: Vec<(String, String)>,
    /// A real address or account that exists, for the reset enumeration check. Optional.
    pub account: String,
    /// How many wrong codes to try (OTP), or how many times to ask (reset).
    pub attempts: usize,
}

/// Never send more than this, however large `attempts` is.
pub const MAX_FLOW_ATTEMPTS: usize = 50;

/// POST `body` with each `{name}` replaced by its value, quoted for JSON or a form.
fn post_body(
    url: &str,
    body: &str,
    extra: &[(String, String)],
    subs: &[(&str, &str)],
) -> Result<Reply, String> {
    let json = body.trim_start().starts_with('{');
    let quote = |v: &str| {
        if json {
            let s = serde_json::to_string(v).unwrap_or_default();
            s[1..s.len() - 1].to_string()
        } else {
            scan::encode(v)
        }
    };
    let mut out = body.to_string();
    for (name, value) in subs {
        out = out.replace(name, &quote(value));
    }
    let mut h = extra.to_vec();
    h.push((
        "Content-Type".into(),
        if json {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        }
        .into(),
    ));
    request("POST", url, &h, Some(&out), Duration::from_secs(20))
}

pub fn auth_flow(cfg: AuthFlowConfig, progress: &Arc<Mutex<Progress<Check>>>, cancel: &AtomicBool) {
    let stop = || cancel.load(Ordering::Relaxed);
    let url = cfg.url.trim().to_string();
    if url.is_empty() {
        return;
    }
    let path = path_of(&url);
    let n = cfg.attempts.min(MAX_FLOW_ATTEMPTS);
    if let Ok(mut p) = progress.lock() {
        p.total = match cfg.kind {
            FlowKind::Otp => n + 1,
            FlowKind::Reset => (if cfg.account.trim().is_empty() { 0 } else { 4 }) + n + 1,
        };
    }

    // A code or a reset link in the clear can be read off the wire.
    if !url.starts_with("https://") && !is_local(&url) {
        let (title, detail) = match cfg.kind {
            FlowKind::Otp => (
                "One-time code sent over plain HTTP",
                "The code crosses the network readable. Serve this over HTTPS.",
            ),
            FlowKind::Reset => (
                "Reset request over plain HTTP",
                "The reset link or token crosses the network readable. Serve this over HTTPS.",
            ),
        };
        push(
            progress,
            Check::offline("Encryption", "plain http").fail(Severity::High, title, detail),
        );
    }

    match cfg.kind {
        FlowKind::Otp => {
            // Try wrong codes and watch for a limit. We only ever send codes that are
            // clearly not a real one; the point is whether the server stops us.
            let mut hit = None;
            for i in 0..n {
                if stop() {
                    return;
                }
                let code = format!("{i:06}");
                let r = post_body(&url, &cfg.body, &cfg.extra, &[("{code}", &code)]);
                let is_limited = limited(&r);
                push(
                    progress,
                    Check::new(format!("Wrong code {}", i + 1), format!("POST {path}"), &r).note(
                        if is_limited {
                            "limited".to_string()
                        } else {
                            outcome(&r)
                        },
                    ),
                );
                if is_limited {
                    hit = Some(i + 1);
                    break;
                }
            }
            let mut c = Check::offline(
                "Brute force",
                match hit {
                    Some(k) => format!("limited after {k} wrong codes"),
                    None => format!("not limited after {n} wrong codes"),
                },
            );
            if hit.is_none() {
                c = c.fail(
                    Severity::High,
                    format!("One-time code isn't limited after {n} wrong tries"),
                    "A short code can be found by trying them all. Lock the code after a few wrong tries, expire it quickly, and make it long enough.",
                );
            }
            push(progress, c);
        }
        FlowKind::Reset => {
            // Does the answer say whether an address has an account?
            if !cfg.account.trim().is_empty() {
                let nobody = format!("{}@probe.invalid", marker());
                let (mut real_ms, mut fake_ms) = (Vec::new(), Vec::new());
                let (mut real, mut fake) = (None, None);
                for _ in 0..2 {
                    if stop() {
                        return;
                    }
                    let r = post_body(&url, &cfg.body, &cfg.extra, &[("{email}", &cfg.account)]);
                    let f = post_body(&url, &cfg.body, &cfg.extra, &[("{email}", &nobody)]);
                    if let (Ok(r), Ok(f)) = (&r, &f) {
                        real_ms.push(r.ms);
                        fake_ms.push(f.ms);
                    }
                    push(
                        progress,
                        Check::new("Reset, real account", format!("POST {path}"), &r)
                            .note(outcome(&r)),
                    );
                    push(
                        progress,
                        Check::new("Reset, no such account", format!("POST {path}"), &f)
                            .note(outcome(&f)),
                    );
                    real = Some(r);
                    fake = Some(f);
                }
                if let (Some(Ok(r)), Some(Ok(f))) = (&real, &fake) {
                    let rb = r.body.replace(&cfg.account, "{id}");
                    let fb = f.body.replace(&nobody, "{id}");
                    let mut c = Check::offline("Account enumeration", "compares the two answers");
                    if r.status != f.status || rb != fb {
                        c = c.note("answers differ").fail(Severity::Medium, "Reset tells which accounts exist", format!("The real account got {} ({} bytes) and one that doesn't exist got {} ({} bytes). Answer both the same way.", r.status, rb.len(), f.status, fb.len()));
                    } else {
                        let (rm, fm) = (median(real_ms), median(fake_ms));
                        if rm.abs_diff(fm) > 150 && rm.max(fm) * 2 > rm.min(fm) * 3 {
                            c = c.note("times differ").fail(Severity::Low, "Reset time shows which accounts exist", format!("The real account took {rm} ms and a missing one {fm} ms. Answer in the same time either way."));
                        }
                    }
                    push(progress, c);
                }
            }

            // Can the reset be asked for again and again (mail or text flooding)?
            let who = if cfg.account.trim().is_empty() {
                format!("{}@probe.invalid", marker())
            } else {
                cfg.account.clone()
            };
            let mut hit = None;
            for i in 0..n {
                if stop() {
                    return;
                }
                let r = post_body(&url, &cfg.body, &cfg.extra, &[("{email}", &who)]);
                let is_limited = limited(&r);
                push(
                    progress,
                    Check::new(
                        format!("Reset request {}", i + 1),
                        format!("POST {path}"),
                        &r,
                    )
                    .note(if is_limited {
                        "limited".to_string()
                    } else {
                        outcome(&r)
                    }),
                );
                if is_limited {
                    hit = Some(i + 1);
                    break;
                }
            }
            let mut c = Check::offline(
                "Flooding",
                match hit {
                    Some(k) => format!("limited after {k} requests"),
                    None => format!("not limited after {n} requests"),
                },
            );
            if hit.is_none() {
                c = c.fail(
                    Severity::Medium,
                    format!("Reset requests aren't limited after {n}"),
                    "Anyone can flood a victim with reset mail or texts, and burn your send quota. Limit requests per address and per account.",
                );
            }
            push(progress, c);
        }
    }
}

// ---------------------------------------------------------------------------------------
// Authorization
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct AuthzConfig {
    pub base: String,
    /// User A's sign-in headers.
    pub user_a: Vec<(String, String)>,
    /// Another ordinary user's.
    pub user_b: Vec<(String, String)>,
    pub extra: Vec<(String, String)>,
    /// URLs of things that belong to user A (an order, a profile).
    pub owned: Vec<String>,
    /// URLs only an administrator should reach.
    pub admin: Vec<String>,
    /// Also guess admin functions at the usual paths (GET only).
    pub guess_admin: bool,
    /// Also send the methods that change data (PATCH, PUT, POST, DELETE): to the admin
    /// URLs as user A, and to user A's records as user B. Off unless asked for.
    pub write_methods: bool,
}

/// Admin functions often found where nobody linked them, relative to an API prefix: the
/// paths OWASP's API5 examples guess (`/api/v1/users/export_all`,
/// `/api/admin/v1/users/all`) and their usual neighbours.
const ADMIN_GUESSES: &[&str] = &[
    "admin",
    "admins",
    "admin/users",
    "admin/users/all",
    "admin/v1/users/all",
    "admin/config",
    "admin/settings",
    "users/all",
    "users/export",
    "users/export_all",
    "internal/users",
    "management/users",
];

/// The admin functions to guess for a test: [`ADMIN_GUESSES`] under `/api` and under the
/// API prefixes of the given URLs (such as `/api/v1`), leaving out the URLs already
/// listed. Full URLs, without duplicates.
pub fn admin_guesses(cfg: &AuthzConfig) -> Vec<String> {
    let urls: Vec<String> = cfg
        .owned
        .iter()
        .chain(cfg.admin.iter())
        .map(|u| absolute(&cfg.base, u))
        .collect();
    let origin = origin_of(&absolute(&cfg.base, "/"));
    let listed: Vec<String> = urls.iter().map(|u| path_of(u)).collect();
    let mut prefixes = vec!["/api".to_string()];
    for p in crate::security_routes::api_prefixes(listed.iter().map(String::as_str)) {
        if !prefixes.contains(&p) {
            prefixes.push(p);
        }
    }
    let mut out = Vec::new();
    for prefix in &prefixes {
        for g in ADMIN_GUESSES {
            let path = format!("{prefix}/{g}");
            let url = format!("{origin}{path}");
            if !listed.contains(&path) && !out.contains(&url) {
                out.push(url);
            }
        }
    }
    out
}

/// The methods that change data, in the order they are sent: the gentlest first, DELETE
/// last.
const WRITE_METHODS: &[&str] = &["PATCH", "PUT", "POST", "DELETE"];

/// The URL with its last number changed by `delta`.
pub fn neighbour_id(url: &str, delta: i64) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\d+").unwrap());
    let path_start = url
        .find("://")
        .map(|i| i + 3)
        .and_then(|i| url[i..].find('/').map(|j| i + j))
        .unwrap_or(0);
    let m = re.find_iter(&url[path_start..]).last()?;
    let n: i64 = m.as_str().parse().ok()?;
    let next = n.checked_add(delta).filter(|v| *v >= 0)?;
    let (s, e) = (path_start + m.start(), path_start + m.end());
    Some(format!("{}{next}{}", &url[..s], &url[e..]))
}

type Headers = Vec<(String, String)>;

/// Ways around a check on a path that some servers fall for: each one's name, the URL to
/// ask for and the headers to add.
pub fn bypass_variants(url: &str) -> Vec<(String, String, Headers)> {
    let origin = origin_of(url);
    let path = path_of(url);
    let trimmed = path.trim_end_matches('/');
    let mut v: Vec<(String, String, Headers)> = Vec::new();
    let mut add =
        |name: &str, p: String, h: Headers| v.push((name.to_string(), format!("{origin}{p}"), h));
    add("Upper case", trimmed.to_uppercase(), vec![]);
    add("Trailing slash", format!("{trimmed}/"), vec![]);
    add("Trailing /.", format!("{trimmed}/."), vec![]);
    add("Double slash", format!("/{trimmed}"), vec![]);
    add("Semicolon", format!("{trimmed};"), vec![]);
    add("Encoded letter", encode_first_letter(trimmed), vec![]);
    add("Trailing %20", format!("{trimmed}%20"), vec![]);
    add("Trailing %09 (tab)", format!("{trimmed}%09"), vec![]);
    add("Trailing %00 (null)", format!("{trimmed}%00"), vec![]);
    add("Trailing ?", format!("{trimmed}?"), vec![]);
    add(".json extension", format!("{trimmed}.json"), vec![]);
    let (parent, last) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
    add("Double slash in path", format!("{parent}//{last}"), vec![]);
    let method_override: Headers = [
        "X-HTTP-Method-Override",
        "X-HTTP-Method",
        "X-Method-Override",
    ]
    .iter()
    .map(|h| (h.to_string(), "GET".to_string()))
    .collect();
    add("Method override header", path.clone(), method_override);
    add(
        "X-Original-URL",
        "/".into(),
        vec![
            ("X-Original-URL".into(), path.clone()),
            ("X-Rewrite-URL".into(), path.clone()),
        ],
    );
    let local: Vec<(String, String)> = [
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Client-IP",
        "X-Originating-IP",
        "X-Remote-Addr",
    ]
    .iter()
    .map(|h| (h.to_string(), "127.0.0.1".to_string()))
    .collect();
    add("Spoofed local address", path.clone(), local);
    v
}

fn encode_first_letter(path: &str) -> String {
    let Some(i) = path.rfind('/') else {
        return path.to_string();
    };
    let rest = &path[i + 1..];
    match rest.chars().next() {
        Some(c) if c.is_ascii_alphabetic() => {
            format!("{}%{:02X}{}", &path[..=i], c as u8, &rest[1..])
        }
        _ => path.to_string(),
    }
}

pub fn authz(mut cfg: AuthzConfig, progress: &Arc<Mutex<Progress<Check>>>, cancel: &AtomicBool) {
    let stop = || cancel.load(Ordering::Relaxed);
    // Never send A's or B's credentials to another host. An owned/admin entry written as a full
    // URL on a different origin is dropped with a warning; relative paths resolve to the base
    // origin and are kept.
    let base_origin = origin_of(&absolute(&cfg.base, "/"));
    let off_origin = |u: &String| {
        let t = u.trim();
        (t.starts_with("http://") || t.starts_with("https://")) && origin_of(t) != base_origin
    };
    let mut dropped: Vec<String> = Vec::new();
    let mut keep_on_origin = |list: &mut Vec<String>| {
        list.retain(|u| {
            if off_origin(u) {
                dropped.push(u.clone());
                false
            } else {
                true
            }
        })
    };
    keep_on_origin(&mut cfg.owned);
    keep_on_origin(&mut cfg.admin);
    for u in &dropped {
        push(
            progress,
            Check::offline("Off-origin target skipped", u.clone()).fail(
                Severity::Info,
                "Target on another host was skipped",
                format!("{u} is not on {base_origin}. Credentials are only ever sent to the base origin, so this URL was not tested. Set the base URL to that host to test it there."),
            ),
        );
    }
    let a: Vec<(String, String)> = cfg.extra.iter().chain(cfg.user_a.iter()).cloned().collect();
    let b: Vec<(String, String)> = cfg.extra.iter().chain(cfg.user_b.iter()).cloned().collect();
    let anon = cfg.extra.clone();
    let guesses = if cfg.guess_admin {
        admin_guesses(&cfg)
    } else {
        Vec::new()
    };
    if let Ok(mut p) = progress.lock() {
        p.total = cfg.owned.len() * 5 + cfg.admin.len() * 3;
        if !guesses.is_empty() {
            p.total += 1;
        }
        if cfg.write_methods {
            p.total += cfg.admin.len();
            if !cfg.user_b.is_empty() {
                p.total += cfg.owned.len();
            }
        }
    }

    for owned in &cfg.owned {
        let url = absolute(&cfg.base, owned);
        let path = path_of(&url);
        if stop() {
            return;
        }
        let base = get(&url, &a);
        let mut c = Check::new("User A reads their own", format!("GET {path} as A"), &base)
            .note(outcome(&base));
        let Some(base_reply) = base
            .as_ref()
            .ok()
            .filter(|r| (200..300).contains(&r.status))
            .cloned()
        else {
            c = c.fail(
                Severity::Info,
                format!("User A can't read {path}"),
                "The checks on it need a URL user A can read: check A's headers.",
            );
            push(progress, c);
            continue;
        };
        push(progress, c);

        let r = get(&url, &anon);
        let mut c = Check::new("Signed out", format!("GET {path} with no credentials"), &r)
            .note(outcome(&r));
        if ok(&r) {
            let reply = r.as_ref().unwrap();
            if same_record(reply, &base_reply) {
                c = c.fail(
                    Severity::High,
                    format!("Anyone can read {path}"),
                    "User A's data is served with no credentials at all.",
                );
            } else if similar(reply, &base_reply) {
                c = c.note("same shape, different content").fail(
                    Severity::Low,
                    format!("{path} answers without credentials"),
                    "It serves a page of the same shape as A's with no credentials, but not A's data. Confirm it shows nothing private when signed out.",
                );
            }
        }
        push(progress, c);

        if !cfg.user_b.is_empty() {
            if stop() {
                return;
            }
            let r = get(&url, &b);
            let mut c =
                Check::new("User B reads A's", format!("GET {path} as B"), &r).note(outcome(&r));
            if ok(&r) {
                let reply = r.as_ref().unwrap();
                c = if same_record(reply, &base_reply) {
                    c.note("B sees A's record").fail(Severity::High, format!("User B can read user A's {path} (IDOR)"), "B's reply carries A's own data: the server checks that B is signed in but not that the record is B's. Check ownership on every request.")
                } else if similar(reply, &base_reply) {
                    c.note("same shape, B's own data").fail(
                        Severity::Low,
                        format!("User B got {path}, same shape as A's"),
                        "B is served the resource, but its content differs from A's — most likely B's own record at a shared URL. Confirm it holds none of A's data.",
                    )
                } else {
                    c.fail(
                        Severity::Low,
                        format!("User B got {path} with different content"),
                        "Check that what B sees holds none of A's data.",
                    )
                };
            }
            push(progress, c);
        }

        for delta in [1, -1] {
            if stop() {
                return;
            }
            let Some(other) = neighbour_id(&url, delta) else {
                continue;
            };
            let opath = path_of(&other);
            let r = get(&other, &a);
            let mut c = Check::new("Next ID", format!("GET {opath} as A"), &r).note(outcome(&r));
            // Another record: served, and not the same page as A's own.
            if ok(&r) && r.as_ref().unwrap().body != base_reply.body {
                c = c.fail(Severity::Medium, format!("User A can read {opath} too"), "Make sure that record is A's: guessing IDs is how most data leaks start. Unguessable IDs help, ownership checks fix it.");
            }
            push(progress, c);
        }
    }

    for admin in &cfg.admin {
        let url = absolute(&cfg.base, admin);
        let path = path_of(&url);
        if stop() {
            return;
        }
        let r = get(&url, &anon);
        let mut c = Check::new(
            "Admin, signed out",
            format!("GET {path} with no credentials"),
            &r,
        )
        .note(outcome(&r));
        if ok(&r) {
            c = c.fail(
                Severity::High,
                format!("Admin page {path} is open to anyone"),
                "It needs a check that the caller is an administrator.",
            );
        }
        push(progress, c);

        let who = if cfg.user_a.is_empty() { &anon } else { &a };
        let r = get(&url, who);
        let mut c =
            Check::new("Admin, as user A", format!("GET {path} as A"), &r).note(outcome(&r));
        if ok(&r) && !cfg.user_a.is_empty() {
            c = c.fail(
                Severity::High,
                format!("Ordinary user A can reach {path}"),
                "Being signed in isn't enough: check the caller's role.",
            );
            push(progress, c);
            continue;
        }
        push(progress, c);
        if !refused(&r) {
            continue;
        }

        // Refused: try the ways around it some servers fall for.
        let home = get(&format!("{}/", origin_of(&url)), who).ok();
        let mut bypassed = None;
        for (name, variant, extra) in bypass_variants(&url) {
            if stop() {
                return;
            }
            let h: Vec<(String, String)> =
                who.iter().cloned().chain(extra.iter().cloned()).collect();
            let r = get(&variant, &h);
            let rewritten = name == "X-Original-URL";
            // The header trick asks for "/": it only counts when the answer isn't the home page.
            let through = ok(&r)
                && !(rewritten
                    && home
                        .as_ref()
                        .is_some_and(|hm| similar(r.as_ref().unwrap(), hm)));
            if through {
                bypassed = Some((name, path_of(&variant)));
                break;
            }
        }
        let mut c = Check::offline(
            "Bypass tricks",
            format!("{} tried on {path}", bypass_variants(&url).len()),
        );
        if let Some((name, p)) = bypassed {
            c = c.note(format!("{name} got through")).fail(Severity::High, format!("Access check on {path} bypassed ({name})"), format!("{p} was served although {path} is refused. Check access on the normalized path, after the router, and ignore client-sent address headers."));
        }
        push(progress, c);
    }

    // Admin functions nobody listed, at the paths they usually sit (OWASP API5, scenario 2).
    if !guesses.is_empty() {
        let who = if cfg.user_a.is_empty() { &anon } else { &a };
        let origin = origin_of(&absolute(&cfg.base, "/"));
        // What the server answers for a path that can't exist, and for its home page: a
        // guess that looks like either isn't a page of its own.
        let missing = get(&format!("{origin}/api/{}", marker()), who).ok();
        let home = get(&format!("{origin}/"), who).ok();
        let looks_like =
            |r: &Reply, other: &Option<Reply>| other.as_ref().is_some_and(|o| similar(r, o));
        let mut found = 0;
        for url in &guesses {
            if stop() {
                return;
            }
            let r = get(url, who);
            let Ok(reply) = r.as_ref() else { continue };
            if !ok(&r) || looks_like(reply, &missing) || looks_like(reply, &home) {
                continue;
            }
            found += 1;
            let path = path_of(url);
            let open = get(url, &anon);
            let c = if ok(&open) && !looks_like(open.as_ref().unwrap(), &missing) {
                Check::new("Guessed admin function", format!("GET {path} with no credentials"), &open)
                    .note(outcome(&open))
                    .fail(Severity::High, format!("Unlisted admin function {path} is open to anyone"), "It was found by guessing its path and needs no sign-in. Deny by default, and check the caller's role on every function.")
            } else if cfg.user_a.is_empty() {
                continue;
            } else {
                Check::new("Guessed admin function", format!("GET {path} as A"), &r)
                    .note(outcome(&r))
                    .fail(Severity::Medium, format!("Ordinary user A can reach {path}"), "It was found by guessing its path. If it's meant for administrators, check the caller's role, not only that they are signed in: an admin function can sit beside the regular ones, not only under /admin.")
            };
            push(progress, c);
        }
        push(
            progress,
            Check::offline(
                "Guessed admin functions",
                format!("{} paths tried, {found} answered", guesses.len()),
            ),
        );
    }

    // The methods that change data (OWASP API5, scenario 1): a refused GET doesn't mean a
    // refused DELETE. Only when asked for.
    if cfg.write_methods {
        let send = |method: &str, url: &str, h: &[(String, String)]| {
            let mut h = h.to_vec();
            h.push(("Content-Type".into(), "application/json".into()));
            request(method, url, &h, Some("{}"), Duration::from_secs(15))
        };
        let who = if cfg.user_a.is_empty() { &anon } else { &a };
        let as_whom = if cfg.user_a.is_empty() {
            "signed out"
        } else {
            "as A"
        };
        for admin in &cfg.admin {
            let url = absolute(&cfg.base, admin);
            let path = path_of(&url);
            let mut c = Check::offline(
                "Admin, other methods",
                format!("{} {path} {as_whom}", WRITE_METHODS.join(", ")),
            );
            let mut allowed = Vec::new();
            for m in WRITE_METHODS {
                if stop() {
                    return;
                }
                if ok(&send(m, &url, who)) {
                    allowed.push(*m);
                }
            }
            if allowed.is_empty() {
                c = c.note("all refused");
            } else {
                let list = allowed.join(", ");
                c = c.note(format!("{list} accepted")).fail(Severity::High, format!("{list} on admin page {path} accepted {as_whom}"), "Changing the method got past the check: it may only guard GET. Check the caller's role for every method, and deny the rest by default.");
            }
            push(progress, c);
        }
        if !cfg.user_b.is_empty() {
            for owned in &cfg.owned {
                let url = absolute(&cfg.base, owned);
                let path = path_of(&url);
                let mut c = Check::offline(
                    "User B changes A's",
                    format!("PATCH, PUT, DELETE {path} as B"),
                );
                let mut allowed = Vec::new();
                for m in WRITE_METHODS.iter().filter(|m| **m != "POST") {
                    if stop() {
                        return;
                    }
                    if ok(&send(m, &url, &b)) {
                        allowed.push(*m);
                    }
                }
                if allowed.is_empty() {
                    c = c.note("all refused");
                } else {
                    let list = allowed.join(", ");
                    c = c.note(format!("{list} accepted")).fail(Severity::High, format!("User B can {list} user A's {path}"), "B may change or delete a record that is A's. Check ownership for every method, not only for reads.");
                }
                push(progress, c);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Injection beyond SQL
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct InjectConfig {
    pub target: ParamTarget,
    pub headers: Vec<(String, String)>,
    /// Also probe the URL's other parameters, JSON fields and common headers.
    pub fan_out: bool,
    /// Add filter-dodging payload variants.
    pub evasion: bool,
}

pub const CMD_SLEEP_S: u64 = 4;

/// The marker product used to spot server-side template evaluation (7 * 191).
const SSTI_PRODUCT: &str = "1337";

/// The template expressions tried, one per engine family.
fn ssti_templates() -> &'static [(&'static str, &'static str)] {
    &[
        ("{{7*191}}", "Jinja2 / Twig / Nunjucks"),
        ("${7*191}", "JSP EL / Freemarker"),
        ("#{7*191}", "Ruby / JSF"),
        ("<%= 7*191 %>", "ERB / EJS"),
        ("{7*191}", "simple"),
        ("${{7*191}}", "nested EL"),
        ("#{{7*191}}", "nested hash"),
        ("*{7*191}", "Thymeleaf"),
        ("@(7*191)", "Razor"),
        ("{{=7*191}}", "doT / EJS"),
        ("#set($q=7*191)$q", "Velocity"),
        ("{php}echo 7*191;{/php}", "Smarty"),
    ]
}

pub fn inject(cfg: InjectConfig, progress: &Arc<Mutex<Progress<Check>>>, cancel: &AtomicBool) {
    let points = scan::insertion_points(&cfg.target, cfg.fan_out);
    let annotate = points.len() > 1;
    if let Ok(mut p) = progress.lock() {
        p.total = points
            .iter()
            .enumerate()
            .map(|(i, _)| if i == 0 { 34 } else { 14 })
            .sum();
    }
    for (i, (label, t)) in points.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        inject_point(
            &t,
            &cfg.headers,
            &label,
            i == 0,
            cfg.evasion,
            annotate,
            progress,
            cancel,
        );
    }
}

/// All the injection probes against one insertion point. `full` runs the heavier,
/// slower probes (path traversal, command injection, SSRF, LDAP); light points skip them.
#[allow(clippy::too_many_arguments)]
fn inject_point(
    t: &ParamTarget,
    headers: &[(String, String)],
    label: &str,
    full: bool,
    evasion: bool,
    annotate: bool,
    progress: &Arc<Mutex<Progress<Check>>>,
    cancel: &AtomicBool,
) {
    let stop = || cancel.load(Ordering::Relaxed);
    let send = |v: &str| scan::send_param(t, v, headers);
    let m = marker();
    let v = &t.value;
    let html = |r: &Reply| r.header("content-type").is_none_or(|c| c.contains("html"));
    // Tag each check and finding with the point when there is more than one.
    let emit = |mut c: Check| {
        if annotate {
            c.name = format!("{label} · {}", c.name);
            if let Some(f) = c.finding.as_mut() {
                f.detail = format!("[in {label}] {}", f.detail);
            }
        }
        push(progress, c);
    };

    let base = send(v);
    emit(Check::new("Baseline", format!("{}={v}", t.param), &base).note(outcome(&base)));
    let Ok(base_reply) = base else { return };

    // Reflected XSS.
    let r = send(&format!("{v}{m}"));
    let reflected = r.as_ref().is_ok_and(|r| r.body.contains(&m));
    emit(
        Check::new("Reflection", format!("{v}{m}"), &r).note(if reflected {
            "comes back in the page"
        } else {
            "not reflected"
        }),
    );
    if reflected {
        // Does a raw tag come back as HTML?
        let payload = format!("{v}<{m}>");
        let r = send(&payload);
        let tag_runs = r
            .as_ref()
            .is_ok_and(|rr| rr.body.contains(&format!("<{m}>")) && html(rr));
        let mut c = Check::new("HTML tag", payload, &r);
        c = if tag_runs {
            c.note("unescaped").fail(Severity::High, "Reflected XSS", format!("The tag <{m}> came back as HTML, so a <script> would run in the victim's browser. Escape output for HTML."))
        } else if r
            .as_ref()
            .is_ok_and(|rr| rr.body.contains(&format!("<{m}>")))
        {
            c.note("unescaped, not HTML")
        } else {
            c.note("escaped")
        };
        emit(c);

        // If the plain tag was escaped, the value may still break out of an attribute or a
        // <script> string.
        if !tag_runs {
            let contexts = [
                ("Attribute (double quote)", format!("{v}\"><{m}>")),
                ("Attribute (single quote)", format!("{v}'><{m}>")),
                ("Script string", format!("{v}</script><{m}>")),
            ];
            for (ctx, payload) in contexts {
                if stop() {
                    return;
                }
                let r = send(&payload);
                let mut c = Check::new(ctx, payload, &r).note(outcome(&r));
                if r.as_ref()
                    .is_ok_and(|rr| rr.body.contains(&format!("<{m}>")) && html(rr))
                {
                    c = c.note("breaks out").fail(Severity::High, format!("Reflected XSS ({})", ctx.to_ascii_lowercase()), format!("The value broke out of its {} and the tag <{m}> came back as HTML. Escape output for the context it lands in.", ctx.to_ascii_lowercase()));
                    emit(c);
                    break;
                }
                emit(c);
            }
        }

        // Quotes, for attribute-context injection.
        let payload = format!("{v}{m}\"'");
        let r = send(&payload);
        let mut c = Check::new("Quotes", payload, &r);
        if r.as_ref()
            .is_ok_and(|rr| rr.body.contains(&format!("{m}\"")) && html(rr))
        {
            c = c.note("unescaped").fail(Severity::Medium, "Quotes come back unescaped", "Inside an HTML attribute, a quote lets the value add its own attributes (onerror=…). Escape quotes too.");
        } else {
            c = c.note("escaped");
        }
        emit(c);

        if evasion {
            // A polyglot that runs in several contexts at once.
            let poly = format!("{v}\"'/><svg/onload=/*{m}*/alert({m})>");
            let r = send(&poly);
            let mut c =
                Check::new("Polyglot", format!("{v}…<svg/onload…{m}>"), &r).note(outcome(&r));
            if r.as_ref()
                .is_ok_and(|rr| rr.body.contains(&format!("onload=/*{m}*/")) && html(rr))
            {
                c = c.note("unescaped").fail(Severity::High, "Reflected XSS (svg onload)", "An <svg onload=…> payload came back unescaped: it runs without a <script> tag. Escape output for HTML.");
            }
            emit(c);
        }
    }

    // Template injection: the server works out 7*191 = 1337.
    for (template, engine) in ssti_templates() {
        if stop() {
            return;
        }
        let payload = format!("{m}{template}");
        let r = send(&payload);
        let mut c = Check::new("Template", format!("{m}{template}"), &r).note(outcome(&r));
        if r.as_ref()
            .is_ok_and(|r| r.body.contains(&format!("{m}{SSTI_PRODUCT}")))
        {
            c = c.note("evaluated").fail(Severity::High, format!("Template injection ({template})"), format!("The server ran the {engine} expression it was sent: templates are built from input, which usually leads to running code. Pass values to templates as data."));
            emit(c);
            break;
        }
        emit(c);
    }

    // Header injection (CRLF).
    let mut crlf = vec![(
        "New line (CRLF)",
        format!("{v}\r\nX-Zq-Probe: {m}"),
        format!("{v}%0D%0AX-Zq-Probe: {m}"),
    )];
    if evasion {
        crlf.push((
            "Bare line feed",
            format!("{v}\nX-Zq-Probe: {m}"),
            format!("{v}%0AX-Zq-Probe: {m}"),
        ));
        // Overlong UTF-8 new line some servers fold back to CR LF.
        crlf.push((
            "Unicode new line",
            format!("{v}\u{560a}\u{560d}X-Zq-Probe: {m}"),
            format!("{v}%E5%98%8A%E5%98%8DX-Zq-Probe: {m}"),
        ));
    }
    for (name, payload, shown) in crlf {
        if stop() {
            return;
        }
        let r = send(&payload);
        let mut c = Check::new(name, shown, &r).note(outcome(&r));
        if r.as_ref()
            .is_ok_and(|r| r.header("x-zq-probe").is_some_and(|h| h.contains(&m)))
        {
            c = c.note("header added").fail(Severity::High, "Header injection (CRLF)", "A new line in the value starts a new response header: cookies can be set and responses split. Strip CR and LF from header values.");
            emit(c);
            break;
        }
        emit(c);
    }

    if !full {
        return;
    }

    // Path traversal.
    static FILE: OnceLock<Regex> = OnceLock::new();
    let file_re = FILE.get_or_init(|| {
        Regex::new(r"root:[^:\n]*:0:0:|\[fonts\]|for 16-bit app support|\[extensions\]").unwrap()
    });
    let base_has_file = file_re.is_match(&base_reply.body);
    let mut traversal = vec![
        "../../../../../../../../etc/passwd".to_string(),
        "....//....//....//....//....//etc/passwd".to_string(),
        "/etc/passwd".to_string(),
        "/proc/self/environ".to_string(),
        "..\\..\\..\\..\\..\\..\\windows\\win.ini".to_string(),
    ];
    if evasion {
        // A null byte truncates the name in some old handlers, past an appended extension.
        traversal.push("../../../../../../../../etc/passwd\u{0}.png".to_string());
        traversal.push("....\\\\....\\\\....\\\\windows\\win.ini".to_string());
        // URL- and double-URL-encoded separators, and `..;/` which some routers collapse.
        traversal.push("..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd".to_string());
        traversal.push("%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd".to_string());
        traversal.push("..;/..;/..;/..;/..;/etc/passwd".to_string());
    }
    for payload in &traversal {
        if stop() {
            return;
        }
        let r = send(payload);
        let mut c =
            Check::new("Path traversal", payload.replace('\u{0}', "%00"), &r).note(outcome(&r));
        if !base_has_file && r.as_ref().is_ok_and(|r| file_re.is_match(&r.body)) {
            c = c.note("system file read").fail(Severity::High, "Path traversal", format!("{} returned a system file: the value picks files outside the folder meant for them. Resolve the path and check it stays inside.", payload.replace('\u{0}', "%00")));
            emit(c);
            break;
        }
        emit(c);
    }

    // SSRF: does the value make the server fetch a URL it shouldn't reach, and return it?
    static META: OnceLock<Regex> = OnceLock::new();
    let meta_re = META.get_or_init(|| {
        Regex::new(
            // Markers that appear in a metadata *response* body, never in the request URL
            // itself (otherwise a server that merely echoes the payload would self-match).
            r#"(?i)ami-id|instance-id|iam/security-credentials/.|accessKeyId|instance-identity/|gserviceaccount|"subscriptionId""#,
        )
        .unwrap()
    });
    if !meta_re.is_match(&base_reply.body) {
        for payload in [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://2852039166/latest/meta-data/",
        ] {
            if stop() {
                return;
            }
            let r = send(payload);
            let mut c = Check::new("SSRF", payload, &r).note(outcome(&r));
            if r.as_ref().is_ok_and(|r| meta_re.is_match(&r.body)) {
                c = c.note("fetched metadata").fail(Severity::High, "Server-side request forgery (SSRF)", format!("{payload} made the server fetch a cloud metadata URL and return it: the value is used as a URL the server requests. Allow only the hosts you mean to reach."));
                emit(c);
                break;
            }
            emit(c);
        }
    }

    // LDAP injection.
    static LDAP: OnceLock<Regex> = OnceLock::new();
    let ldap_re = LDAP.get_or_init(|| Regex::new(r"(?i)javax\.naming|LDAPException|com\.sun\.jndi|Invalid DN syntax|valid LDAP|ldap_search").unwrap());
    if !ldap_re.is_match(&base_reply.body) {
        for payload in [format!("{v})(uid=*"), format!("{v}*)(|(uid=*")] {
            if stop() {
                return;
            }
            let r = send(&payload);
            let mut c = Check::new("LDAP", payload.clone(), &r).note(outcome(&r));
            if r.as_ref().is_ok_and(|r| ldap_re.is_match(&r.body)) {
                c = c.note("LDAP error").fail(Severity::Medium, "LDAP injection", format!("{payload} brought back an LDAP error: the value reaches an LDAP filter unescaped. Escape filter special characters."));
                emit(c);
                break;
            }
            emit(c);
        }
    }

    // Command injection, seen by the delay it causes.
    let slow = base_reply.ms + CMD_SLEEP_S as u128 * 1000 - 500;
    let mut cmds = vec![
        ";sleep {S};".to_string(),
        "|sleep {S}|".to_string(),
        "||sleep {S}".to_string(),
        "$(sleep {S})".to_string(),
        "`sleep {S}`".to_string(),
        "&& sleep {S}".to_string(),
        "\nsleep {S}\n".to_string(),
        "& ping -n {P} 127.0.0.1 &".to_string(),
    ];
    if evasion {
        cmds.push("{{sleep,{S}}}".to_string()); // brace style, no spaces
        cmds.push("';sleep {S};'".to_string());
        cmds.push("\"|sleep {S}|\"".to_string());
    }
    for template in &cmds {
        if stop() {
            return;
        }
        let payload = format!(
            "{v}{}",
            template
                .replace("{S}", &CMD_SLEEP_S.to_string())
                .replace("{P}", &(CMD_SLEEP_S + 1).to_string())
        );
        let r = send(&payload);
        let shown = payload.replace('\n', "\\n");
        let mut c = Check::new("Command", shown.clone(), &r).note(outcome(&r));
        // A real injected `sleep` delays every time; a one-off slow response does not. Re-send
        // before reporting so a single server hiccup can't read as command injection.
        if r.as_ref().is_ok_and(|r| r.ms >= slow)
            && !stop()
            && send(&payload).is_ok_and(|r| r.ms >= slow)
        {
            c = c.note("delayed twice").fail(Severity::High, "Command injection", format!("{shown} took {} ms against {} ms for the plain value, on two sends: the value reaches a shell. Run programs with an argument list, never a command string.", r.as_ref().map(|r| r.ms).unwrap_or(0), base_reply.ms));
            emit(c);
            break;
        }
        emit(c);
    }

    // Open redirect.
    let mut redirects = vec![
        "https://probe.invalid/",
        "//probe.invalid/",
        "/\\probe.invalid/",
    ];
    if evasion {
        redirects.extend([
            "https:/probe.invalid/",
            "////probe.invalid/",
            "https:\\\\probe.invalid/",
            "/%2f%2fprobe.invalid/",
        ]);
    }
    for payload in redirects {
        if stop() {
            return;
        }
        let r = send(payload);
        let mut c = Check::new("Redirect", payload, &r).note(outcome(&r));
        let to = r
            .as_ref()
            .ok()
            .filter(|r| (300..400).contains(&r.status))
            .and_then(|r| r.header("location"));
        if to.is_some_and(|l| l.contains("probe.invalid")) {
            c = c.note("redirects there").fail(Severity::Medium, "Open redirect", "The value sends visitors to any site, which makes phishing links look like yours. Only redirect to paths or hosts you allow.");
            emit(c);
            break;
        }
        emit(c);
    }
}

// ---------------------------------------------------------------------------------------
// Files a server shouldn't serve
// ---------------------------------------------------------------------------------------

struct Exposed {
    path: &'static str,
    /// The file's contents look like this; a page that doesn't is a "not found" page.
    looks_like: &'static str,
    severity: Severity,
    title: &'static str,
}

fn exposed_list() -> &'static [Exposed] {
    use Severity::*;
    const LIST: &[Exposed] = &[
        Exposed {
            path: "/.env",
            looks_like: r"(?m)^[A-Z][A-Z0-9_]+\s*=",
            severity: High,
            title: ".env file served",
        },
        Exposed {
            path: "/.env.local",
            looks_like: r"(?m)^[A-Z][A-Z0-9_]+\s*=",
            severity: High,
            title: ".env.local file served",
        },
        Exposed {
            path: "/.env.production",
            looks_like: r"(?m)^[A-Z][A-Z0-9_]+\s*=",
            severity: High,
            title: ".env.production file served",
        },
        Exposed {
            path: "/.git/config",
            looks_like: r"\[core\]",
            severity: High,
            title: "Git repository served",
        },
        Exposed {
            path: "/.git/HEAD",
            looks_like: r"^ref: refs/",
            severity: High,
            title: "Git repository served",
        },
        Exposed {
            path: "/.svn/entries",
            looks_like: r"^\d+\s*$|svn",
            severity: High,
            title: "Subversion folder served",
        },
        Exposed {
            path: "/.aws/credentials",
            looks_like: r"aws_access_key_id",
            severity: High,
            title: "AWS credentials served",
        },
        Exposed {
            path: "/.npmrc",
            looks_like: r"_authToken|registry\s*=",
            severity: High,
            title: ".npmrc served",
        },
        Exposed {
            path: "/.htpasswd",
            looks_like: r"(?m)^[\w.-]+:\$?[\w./$]{10,}",
            severity: High,
            title: ".htpasswd served",
        },
        Exposed {
            path: "/id_rsa",
            looks_like: r"PRIVATE KEY",
            severity: High,
            title: "Private key served",
        },
        Exposed {
            path: "/backup.sql",
            looks_like: r"(?i)CREATE TABLE|INSERT INTO",
            severity: High,
            title: "Database dump served",
        },
        Exposed {
            path: "/dump.sql",
            looks_like: r"(?i)CREATE TABLE|INSERT INTO",
            severity: High,
            title: "Database dump served",
        },
        Exposed {
            path: "/db.sql",
            looks_like: r"(?i)CREATE TABLE|INSERT INTO",
            severity: High,
            title: "Database dump served",
        },
        Exposed {
            path: "/database.sqlite",
            looks_like: r"^SQLite format 3",
            severity: High,
            title: "SQLite database served",
        },
        Exposed {
            path: "/wp-config.php.bak",
            looks_like: r"DB_PASSWORD",
            severity: High,
            title: "WordPress config backup served",
        },
        Exposed {
            path: "/config.php.bak",
            looks_like: r"(?i)password|\$db",
            severity: High,
            title: "Config backup served",
        },
        Exposed {
            path: "/.vscode/sftp.json",
            looks_like: r#""password"|"host""#,
            severity: High,
            title: "Editor SFTP settings served",
        },
        Exposed {
            path: "/actuator/env",
            looks_like: r#""propertySources"|"activeProfiles""#,
            severity: High,
            title: "Spring actuator env open",
        },
        Exposed {
            path: "/actuator/heapdump",
            looks_like: r"JAVA PROFILE",
            severity: High,
            title: "Spring heap dump open",
        },
        Exposed {
            path: "/console",
            looks_like: r"(?i)werkzeug|interactive console",
            severity: High,
            title: "Debug console open",
        },
        Exposed {
            path: "/phpinfo.php",
            looks_like: r"phpinfo\(\)|PHP Version",
            severity: Medium,
            title: "phpinfo page served",
        },
        Exposed {
            path: "/server-status",
            looks_like: r"Apache Server Status",
            severity: Medium,
            title: "Apache server-status open",
        },
        Exposed {
            path: "/elmah.axd",
            looks_like: r"Error Log for",
            severity: Medium,
            title: "ELMAH error log open",
        },
        Exposed {
            path: "/trace.axd",
            looks_like: r"Application Trace",
            severity: Medium,
            title: "ASP.NET trace open",
        },
        Exposed {
            path: "/.DS_Store",
            looks_like: r"Bud1",
            severity: Low,
            title: ".DS_Store served (lists files)",
        },
        Exposed {
            path: "/docker-compose.yml",
            looks_like: r"(?m)^services:",
            severity: Medium,
            title: "docker-compose.yml served",
        },
        Exposed {
            path: "/Dockerfile",
            looks_like: r"(?m)^FROM\s",
            severity: Low,
            title: "Dockerfile served",
        },
        Exposed {
            path: "/package.json",
            looks_like: r#""dependencies"|"scripts""#,
            severity: Low,
            title: "package.json served",
        },
        Exposed {
            path: "/composer.json",
            looks_like: r#""require""#,
            severity: Low,
            title: "composer.json served",
        },
        Exposed {
            path: "/crossdomain.xml",
            looks_like: r#"allow-access-from domain="\*""#,
            severity: Medium,
            title: "crossdomain.xml allows every site",
        },
        Exposed {
            path: "/swagger.json",
            looks_like: r#""swagger"|"openapi""#,
            severity: Info,
            title: "API documentation is public",
        },
        Exposed {
            path: "/openapi.json",
            looks_like: r#""openapi""#,
            severity: Info,
            title: "API documentation is public",
        },
        Exposed {
            path: "/v2/api-docs",
            looks_like: r#""swagger""#,
            severity: Info,
            title: "API documentation is public",
        },
        Exposed {
            path: "/swagger-ui.html",
            looks_like: r"(?i)swagger",
            severity: Info,
            title: "Swagger UI is public",
        },
        Exposed {
            path: "/.env.development",
            looks_like: r"(?m)^[A-Z][A-Z0-9_]+\s*=",
            severity: High,
            title: ".env.development served",
        },
        Exposed {
            path: "/.env.backup",
            looks_like: r"(?m)^[A-Z][A-Z0-9_]+\s*=",
            severity: High,
            title: ".env backup served",
        },
        Exposed {
            path: "/.git/credentials",
            looks_like: r"https?://[^:@\s]+:[^@\s]+@",
            severity: High,
            title: "Git stored credentials served",
        },
        Exposed {
            path: "/.ssh/id_rsa",
            looks_like: r"PRIVATE KEY",
            severity: High,
            title: "SSH private key served",
        },
        Exposed {
            path: "/id_ecdsa",
            looks_like: r"PRIVATE KEY",
            severity: High,
            title: "Private key served",
        },
        Exposed {
            path: "/.pgpass",
            looks_like: r"(?m)^[^:\n]+:[^:\n]+:[^:\n]+:[^:\n]+:",
            severity: High,
            title: ".pgpass served",
        },
        Exposed {
            path: "/.bash_history",
            looks_like: r"(?m)^(cd|ls|git|npm|sudo|ssh|curl|export) ",
            severity: Medium,
            title: ".bash_history served",
        },
        Exposed {
            path: "/web.config",
            looks_like: r"(?is)<configuration>.*<system\.web",
            severity: Medium,
            title: "web.config served",
        },
        Exposed {
            path: "/.htaccess",
            looks_like: r"(?i)RewriteEngine|AuthType|<Files",
            severity: Medium,
            title: ".htaccess served",
        },
        Exposed {
            path: "/appsettings.json",
            looks_like: r#"(?i)"ConnectionStrings"|"AllowedHosts""#,
            severity: High,
            title: "appsettings.json served",
        },
        Exposed {
            path: "/config/database.yml",
            looks_like: r"(?im)^(production|development):\s*$|adapter:",
            severity: High,
            title: "Rails database.yml served",
        },
        Exposed {
            path: "/.terraform/terraform.tfstate",
            looks_like: r#""terraform_version"|"resources""#,
            severity: High,
            title: "Terraform state served",
        },
        Exposed {
            path: "/terraform.tfstate",
            looks_like: r#""terraform_version"|"resources""#,
            severity: High,
            title: "Terraform state served",
        },
        Exposed {
            path: "/.gitlab-ci.yml",
            looks_like: r"(?m)^(stages|image|script):",
            severity: Low,
            title: ".gitlab-ci.yml served",
        },
        Exposed {
            path: "/.circleci/config.yml",
            looks_like: r"(?m)^version:\s*2|jobs:",
            severity: Low,
            title: "CircleCI config served",
        },
        Exposed {
            path: "/.well-known/mcp.json",
            looks_like: r#""mcpServers"|"tools""#,
            severity: Low,
            title: "MCP manifest served",
        },
        Exposed {
            path: "/sftp-config.json",
            looks_like: r#""password"|"host""#,
            severity: High,
            title: "SFTP settings served",
        },
        Exposed {
            path: "/.aws/config",
            looks_like: r"(?m)^\[(default|profile )",
            severity: Medium,
            title: "AWS config served",
        },
    ];
    LIST
}

fn listing(body: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)<title>\s*Index of /|Directory listing for /|<h1>Index of /").unwrap()
    })
    .is_match(body)
}

pub fn exposed_files(
    base: String,
    headers: Vec<(String, String)>,
    progress: &Arc<Mutex<Progress<Check>>>,
    cancel: &AtomicBool,
) {
    let stop = || cancel.load(Ordering::Relaxed);
    let origin = base.trim().trim_end_matches('/').to_string();
    let dirs = [
        "/",
        "/uploads/",
        "/files/",
        "/backup/",
        "/static/",
        "/images/",
    ];
    if let Ok(mut p) = progress.lock() {
        p.total = exposed_list().len() + dirs.len() + 3;
    }
    // What this server answers for a file that can't exist.
    let missing = get(&format!("{origin}/{}.txt", marker()), &headers).ok();
    for e in exposed_list() {
        if stop() {
            return;
        }
        let r = get(&format!("{origin}{}", e.path), &headers);
        let mut c = Check::new(e.path, format!("GET {}", e.path), &r).note(outcome(&r));
        let soft_404 = |r: &Reply| missing.as_ref().is_some_and(|m| m.body == r.body);
        if let Ok(rr) = &r {
            let re = Regex::new(e.looks_like).unwrap();
            if (200..300).contains(&rr.status) && !soft_404(rr) && re.is_match(&rr.body) {
                c = c.note("served").fail(e.severity, e.title, format!("{} is served to anyone. Keep it out of the public folder or block it in the server.", e.path));
            }
        }
        push(progress, c);
    }
    for dir in dirs {
        if stop() {
            return;
        }
        let r = get(&format!("{origin}{dir}"), &headers);
        let mut c = Check::new("Directory listing", format!("GET {dir}"), &r).note(outcome(&r));
        if r.as_ref()
            .is_ok_and(|r| (200..300).contains(&r.status) && listing(&r.body))
        {
            c = c.note("listed").fail(
                Severity::Medium,
                format!("Directory listing at {dir}"),
                "Anyone can see every file in it. Turn off directory indexes.",
            );
        }
        push(progress, c);
    }
    if stop() {
        return;
    }
    let r = get(&format!("{origin}/.well-known/security.txt"), &headers);
    let mut c = Check::new("security.txt", "GET /.well-known/security.txt", &r).note(outcome(&r));
    if !r
        .as_ref()
        .is_ok_and(|r| (200..300).contains(&r.status) && r.body.contains("Contact:"))
    {
        c = c.fail(
            Severity::Info,
            "No security.txt",
            "It tells researchers how to report a problem to you (RFC 9116).",
        );
    }
    push(progress, c);

    // GraphQL introspection: a read-only query for the schema.
    for path in ["/graphql", "/api/graphql"] {
        if stop() {
            return;
        }
        let mut h = headers.clone();
        h.push(("Content-Type".into(), "application/json".into()));
        let r = request(
            "POST",
            &format!("{origin}{path}"),
            &h,
            Some(r#"{"query":"{__schema{queryType{name}}}"}"#),
            Duration::from_secs(15),
        );
        let mut c =
            Check::new("GraphQL introspection", format!("POST {path}"), &r).note(outcome(&r));
        if r.as_ref()
            .is_ok_and(|r| (200..300).contains(&r.status) && r.body.contains("queryType"))
        {
            c = c.note("schema served").fail(Severity::Low, format!("GraphQL introspection is on at {path}"), "Anyone can list every query, mutation and field. Turn introspection off in production.");
        }
        push(progress, c);
    }
}

// ---------------------------------------------------------------------------------------
// Previews: what each tool will send, before it runs
// ---------------------------------------------------------------------------------------

pub fn plan_authn(cfg: &AuthnConfig) -> Vec<String> {
    let mut out = Vec::new();
    let url = cfg.protected_url.trim();
    if !url.is_empty() {
        if !cfg.credentials.is_empty() {
            out.push(format!("GET {url}   with your sign-in headers"));
        }
        out.push(format!("GET {url}   with no credentials"));
        out.push(format!("GET {url}   Authorization: Bearer zq… (made up)"));
        out.push(format!("GET {url}   Cookie: session=zq… (made up)"));
        if let Some(jwt) = find_jwt(&cfg.credentials) {
            out.push(format!(
                "GET {url}   your token with alg none ({} → none)",
                jwt.alg()
            ));
            out.push(format!("GET {url}   your token with a changed claim"));
            out.push(format!("GET {url}   your token without its signature"));
            out.push("(no request)   your token's secret, expiry and claims checked here".into());
        }
    }
    let login = cfg.login_url.trim();
    if !login.is_empty() && !cfg.account.trim().is_empty() {
        let body = cfg
            .login_body
            .replace("{user}", cfg.account.trim())
            .replace("{password}", "zq…");
        out.push(format!(
            "POST {login}   {body}   ×2, then the same for an account that doesn't exist ×2"
        ));
        if cfg.failed_logins > 0 {
            out.push(format!(
                "POST {login}   {body}   ×{} (stops early when limited)",
                cfg.failed_logins.min(MAX_FAILED_LOGINS)
            ));
        }
    }
    out
}

pub fn plan_authz(cfg: &AuthzConfig) -> Vec<String> {
    let mut out = Vec::new();
    for owned in &cfg.owned {
        let url = absolute(&cfg.base, owned);
        out.push(format!(
            "GET {url}   as A, signed out{}",
            if cfg.user_b.is_empty() { "" } else { ", as B" }
        ));
        for d in [1, -1] {
            if let Some(n) = neighbour_id(&url, d) {
                out.push(format!("GET {n}   as A (neighbouring id)"));
            }
        }
    }
    for admin in &cfg.admin {
        let url = absolute(&cfg.base, admin);
        out.push(format!("GET {url}   signed out, as A"));
        for (name, variant, _) in bypass_variants(&url) {
            out.push(format!("GET {variant}   {name} (only if refused)"));
        }
    }
    if cfg.guess_admin {
        for url in admin_guesses(cfg) {
            out.push(format!("GET {url}   guessed admin function"));
        }
    }
    if cfg.write_methods {
        for admin in &cfg.admin {
            let url = absolute(&cfg.base, admin);
            for m in WRITE_METHODS {
                out.push(format!("{m} {url}   as A, body {{}}  (can change data)"));
            }
        }
        if !cfg.user_b.is_empty() {
            for owned in &cfg.owned {
                let url = absolute(&cfg.base, owned);
                for m in WRITE_METHODS.iter().filter(|m| **m != "POST") {
                    out.push(format!("{m} {url}   as B, body {{}}  (can change data)"));
                }
            }
        }
    }
    out
}

/// The values the injection probes send, with `zq…` for the marker made at run time.
pub fn plan_inject(t: &ParamTarget, fan_out: bool, evasion: bool) -> Vec<String> {
    let points = scan::insertion_points(t, fan_out);
    let mut out = Vec::new();
    for (i, (label, t)) in points.iter().enumerate() {
        let v = &t.value;
        let m = "zq…";
        let mut values = vec![
            v.to_string(),
            format!("{v}{m}"),
            format!("{v}<{m}>"),
            format!("{v}{m}\"'"),
        ];
        for (template, _) in ssti_templates() {
            values.push(format!("{m}{template}"));
        }
        values.push(format!("{v}%0D%0AX-Zq-Probe: {m}"));
        if i == 0 {
            // The heavier probes run only on the chosen point.
            values.extend(
                [
                    "../../../../../../../../etc/passwd",
                    "/etc/passwd",
                    "..\\..\\..\\..\\windows\\win.ini",
                ]
                .map(String::from),
            );
            values.push("http://169.254.169.254/latest/meta-data/".to_string());
            for template in [
                ";sleep {S};",
                "|sleep {S}|",
                "$(sleep {S})",
                "`sleep {S}`",
                "&& sleep {S}",
                "& ping -n {P} 127.0.0.1 &",
            ] {
                values.push(format!(
                    "{v}{}",
                    template
                        .replace("{S}", &CMD_SLEEP_S.to_string())
                        .replace("{P}", &(CMD_SLEEP_S + 1).to_string())
                ));
            }
        }
        values.extend(
            [
                "https://probe.invalid/",
                "//probe.invalid/",
                "/\\probe.invalid/",
            ]
            .map(String::from),
        );
        if evasion {
            values.push(format!("{v}\"'/><svg/onload=/*{m}*/alert({m})>"));
        }
        for value in values {
            out.push(format!("[{label}] {}", t.describe(&value)));
        }
    }
    out
}

pub fn plan_files(base: &str) -> Vec<String> {
    let origin = base.trim().trim_end_matches('/');
    let mut out: Vec<String> = exposed_list()
        .iter()
        .map(|e| format!("GET {origin}{}", e.path))
        .collect();
    out.extend(
        [
            "/",
            "/uploads/",
            "/files/",
            "/backup/",
            "/static/",
            "/images/",
        ]
        .map(|d| format!("GET {origin}{d}   (directory listing?)")),
    );
    out.push(format!("GET {origin}/.well-known/security.txt"));
    out.push(format!(
        "POST {origin}/graphql, {origin}/api/graphql   {{__schema{{queryType{{name}}}}}}"
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_scan::ParamPlace;
    use crate::security_scan::test_server::{Ans, serve};

    fn run(f: impl FnOnce(&Arc<Mutex<Progress<Check>>>, &AtomicBool)) -> Vec<Check> {
        let p = Arc::new(Mutex::new(Progress::default()));
        f(&p, &AtomicBool::new(false));
        p.lock().unwrap().rows.clone()
    }

    fn failed(checks: &[Check]) -> Vec<String> {
        checks
            .iter()
            .filter_map(|c| c.finding.as_ref())
            .filter(|f| f.severity != Severity::Info)
            .map(|f| f.title.clone())
            .collect()
    }

    fn token(alg: &str, secret: &str, claims: Value) -> String {
        let h = b64_json(&serde_json::json!({"alg": alg, "typ": "JWT"}));
        let p = b64_json(&claims);
        let sig = hmac(alg, secret.as_bytes(), format!("{h}.{p}").as_bytes()).unwrap();
        format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    #[test]
    fn previews_list_what_will_be_sent() {
        let cfg = AuthnConfig {
            protected_url: "http://h/api/me".into(),
            login_url: "http://h/login".into(),
            login_body: r#"{"email":"{user}","password":"{password}"}"#.into(),
            account: "t@example.com".into(),
            failed_logins: 5,
            ..Default::default()
        };
        let plan = plan_authn(&cfg);
        assert_eq!(plan.len(), 5);
        assert!(
            plan[3].contains(r#"{"email":"t@example.com","password":"zq…"}"#),
            "{}",
            plan[3]
        );
        let authz = plan_authz(&AuthzConfig {
            base: "http://h".into(),
            owned: vec!["/orders/7".into()],
            admin: vec!["/admin".into()],
            ..Default::default()
        });
        assert_eq!(
            authz[..3],
            [
                "GET http://h/orders/7   as A, signed out",
                "GET http://h/orders/8   as A (neighbouring id)",
                "GET http://h/orders/6   as A (neighbouring id)"
            ]
        );
        let target = ParamTarget {
            url: "http://h/s?q=a".into(),
            place: ParamPlace::Query,
            param: "q".into(),
            value: "a".into(),
            body: None,
        };
        assert_eq!(
            plan_inject(&target, false, false)[0],
            "[query q] GET http://h/s?q=a"
        );
        assert_eq!(plan_files("http://h/").len(), exposed_list().len() + 8);
    }

    #[test]
    fn hmac_matches_a_known_value() {
        // RFC 4231, test case 2.
        let h = hmac("HS256", b"Jefe", b"what do ya want for nothing?").unwrap();
        let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn tokens_are_read_and_judged() {
        let weak = token(
            "HS256",
            "secret",
            serde_json::json!({"sub": "1", "password": "x"}),
        );
        let jwt = find_jwt(&[("Authorization".into(), format!("Bearer {weak}"))]).unwrap();
        assert_eq!(weak_secret(&jwt), Some("secret"));
        let titles: Vec<_> = claim_checks(&jwt)
            .into_iter()
            .filter_map(|c| c.finding)
            .map(|f| f.title)
            .collect();
        assert_eq!(
            titles,
            [
                "Token never expires",
                "Private data in the token",
                "Token signed with a guessable secret"
            ]
        );

        let strong = token(
            "HS256",
            &marker().repeat(4),
            serde_json::json!({"sub": "1", "iat": 0, "exp": 900}),
        );
        let jwt = parse_jwt(&strong).unwrap();
        assert_eq!(weak_secret(&jwt), None);
        assert!(claim_checks(&jwt).iter().all(|c| c.finding.is_none()));
        assert!(parse_jwt(&jwt.unsigned()).unwrap().header["alg"] == "none");
        assert_eq!(
            parse_jwt(&jwt.tampered()).unwrap().payload["zq_probe"],
            "tampered"
        );
    }

    /// A server that only looks at whether a token was sent, not whether it is good.
    #[test]
    fn authentication_holes_are_found() {
        let good = token(
            "HS256",
            &marker().repeat(4),
            serde_json::json!({"sub": "1", "iat": 0, "exp": 900}),
        );
        let url = serve(|_, r| {
            if r.target().starts_with("/me") {
                if r.header("authorization")
                    .is_some_and(|a| a.starts_with("Bearer eyJ"))
                {
                    Ans::new(200, "{\"user\":\"ada\"}")
                } else {
                    Ans::new(401, "{\"error\":\"sign in\"}")
                }
            } else if r.body.contains("ada@example.org") {
                Ans::new(401, "{\"error\":\"wrong password\"}")
            } else {
                Ans::new(404, "{\"error\":\"no such user\"}")
            }
        });
        let cfg = AuthnConfig {
            protected_url: format!("{url}/me"),
            credentials: vec![("Authorization".into(), format!("Bearer {good}"))],
            login_url: format!("{url}/login"),
            login_body: r#"{"email":"{user}","password":"{password}"}"#.into(),
            account: "ada@example.org".into(),
            failed_logins: 3,
            ..Default::default()
        };
        let checks = run(|p, c| authn(cfg, p, c));
        assert_eq!(
            failed(&checks),
            [
                "Accepts tokens with no signature",
                "Accepts tokens whose claims were changed",
                "Accepts tokens without a signature",
                "Accepts the algorithm none when it is upper-cased",
                "Accepts a token whose signing key it read from a file the token named",
                "Login tells which accounts exist",
                "No lockout after 7 failed logins",
            ]
        );
    }

    #[test]
    fn a_careful_server_passes_authentication() {
        let url = serve(|n, r| {
            if r.target().starts_with("/me") {
                Ans::new(401, "{\"error\":\"sign in\"}")
            } else if n > 9 {
                Ans::new(429, "too many attempts").header("Retry-After", "60")
            } else {
                Ans::new(401, "{\"error\":\"wrong email or password\"}")
            }
        });
        let cfg = AuthnConfig {
            protected_url: format!("{url}/me"),
            login_url: format!("{url}/login"),
            login_body: "email={user}&password={password}".into(),
            account: "ada@example.org".into(),
            failed_logins: 10,
            ..Default::default()
        };
        let checks = run(|p, c| authn(cfg, p, c));
        assert!(failed(&checks).is_empty(), "{:?}", failed(&checks));
        assert!(
            checks
                .iter()
                .any(|c| c.name == "Lockout" && c.note.starts_with("limited"))
        );
    }

    #[test]
    fn neighbour_ids_and_bypasses_are_built() {
        assert_eq!(
            neighbour_id("http://h:3000/api/orders/41", 1).as_deref(),
            Some("http://h:3000/api/orders/42")
        );
        assert_eq!(neighbour_id("http://h/api/orders/0", -1), None);
        assert_eq!(
            neighbour_id("http://h/users?id=7", -1).as_deref(),
            Some("http://h/users?id=6")
        );
        let names: Vec<String> = bypass_variants("http://h/admin/users")
            .into_iter()
            .map(|(_, u, _)| u)
            .collect();
        assert!(names.contains(&"http://h/ADMIN/USERS".to_string()));
        assert!(names.contains(&"http://h/admin/%75sers".to_string()));
    }

    /// A server that checks sign-in but not ownership, and checks admin with a
    /// case-sensitive path.
    #[test]
    fn authorization_holes_are_found() {
        let url = serve(|_, r| {
            let who = r.header("authorization").unwrap_or("").to_string();
            let t = r.target();
            if t.starts_with("/admin") {
                return if who == "Bearer admin" {
                    Ans::new(200, "admin panel")
                } else {
                    Ans::new(403, "forbidden")
                };
            }
            if let Some(id) = t.strip_prefix("/orders/") {
                return if who.is_empty() {
                    Ans::new(401, "sign in")
                } else {
                    Ans::new(200, format!("{{\"order\":{id},\"owner\":\"a\"}}"))
                };
            }
            if t == "/ADMIN" {
                return Ans::new(200, "admin panel");
            }
            Ans::new(200, "home")
        });
        let cfg = AuthzConfig {
            base: url.clone(),
            user_a: vec![("Authorization".into(), "Bearer a".into())],
            user_b: vec![("Authorization".into(), "Bearer b".into())],
            owned: vec!["/orders/7".into()],
            admin: vec!["/admin".into()],
            ..Default::default()
        };
        let checks = run(|p, c| authz(cfg, p, c));
        assert_eq!(
            failed(&checks),
            [
                "User B can read user A's /orders/7 (IDOR)",
                "User A can read /orders/8 too",
                "User A can read /orders/6 too",
                "Access check on /admin bypassed (Upper case)",
            ]
        );
    }

    /// The holes OWASP's API5 describes: an admin page that only guards GET, a record whose
    /// owner is checked on reads but not on DELETE, an unlisted admin endpoint open to
    /// anyone, and an export function any signed-in user can call.
    #[test]
    fn function_level_holes_are_found() {
        let url = serve(|_, r| {
            let method = r.line.split(' ').next().unwrap_or("").to_string();
            let who = r.header("authorization").unwrap_or("").to_string();
            let t = r.target();
            match (method.as_str(), t.as_str()) {
                ("GET", "/") => Ans::new(200, "home"),
                (_, "/admin") if method == "GET" || method == "PATCH" => Ans::new(403, "forbidden"),
                ("DELETE", "/admin") => Ans::new(200, "{\"deleted\":true}"),
                ("GET", "/api/v1/orders/7") => match who.as_str() {
                    "Bearer a" => Ans::new(200, "{\"order\":7,\"owner\":\"a\"}"),
                    "" => Ans::new(401, "sign in"),
                    _ => Ans::new(403, "not yours"),
                },
                ("DELETE", "/api/v1/orders/7") if !who.is_empty() => {
                    Ans::new(200, "{\"deleted\":7}")
                }
                ("GET", "/api/admin") => Ans::new(
                    200,
                    "{\"users\":[\"a\",\"b\"],\"settings\":{\"open\":true}}",
                ),
                ("GET", "/api/v1/users/export_all") if !who.is_empty() => {
                    Ans::new(200, "id,email\n1,a@example.com\n2,b@example.com\n")
                }
                ("GET", "/api/v1/users/export_all") => Ans::new(401, "sign in"),
                _ => Ans::new(404, "not found"),
            }
        });
        let cfg = AuthzConfig {
            base: url.clone(),
            user_a: vec![("Authorization".into(), "Bearer a".into())],
            user_b: vec![("Authorization".into(), "Bearer b".into())],
            owned: vec!["/api/v1/orders/7".into()],
            admin: vec!["/admin".into()],
            guess_admin: true,
            write_methods: true,
            ..Default::default()
        };
        let checks = run(|p, c| authz(cfg, p, c));
        assert_eq!(
            failed(&checks),
            [
                "Unlisted admin function /api/admin is open to anyone",
                "Ordinary user A can reach /api/v1/users/export_all",
                "DELETE on admin page /admin accepted as A",
                "User B can DELETE user A's /api/v1/orders/7",
            ]
        );

        // Without asking, nothing that changes data is sent and nothing is guessed.
        let cfg = AuthzConfig {
            base: url,
            user_a: vec![("Authorization".into(), "Bearer a".into())],
            user_b: vec![("Authorization".into(), "Bearer b".into())],
            owned: vec!["/api/v1/orders/7".into()],
            admin: vec!["/admin".into()],
            ..Default::default()
        };
        let checks = run(|p, c| authz(cfg, p, c));
        assert!(failed(&checks).is_empty(), "{:?}", failed(&checks));
        assert!(checks.iter().all(|c| !c.sent.starts_with("DELETE")));
    }

    #[test]
    fn admin_functions_are_guessed_under_the_api_prefixes() {
        let cfg = AuthzConfig {
            base: "http://h".into(),
            owned: vec!["/api/v1/orders/7".into()],
            admin: vec!["/api/admin".into()],
            guess_admin: true,
            ..Default::default()
        };
        let g = admin_guesses(&cfg);
        assert!(
            g.contains(&"http://h/api/v1/users/export_all".to_string()),
            "{g:?}"
        );
        assert!(
            g.contains(&"http://h/api/admin/v1/users/all".to_string()),
            "{g:?}"
        );
        // Already listed: not guessed again.
        assert!(!g.contains(&"http://h/api/admin".to_string()), "{g:?}");
        let plan = plan_authz(&AuthzConfig {
            write_methods: true,
            user_b: vec![("Authorization".into(), "Bearer b".into())],
            ..cfg
        });
        assert!(
            plan.iter()
                .any(|l| l.starts_with("DELETE http://h/api/admin   as A")),
            "{plan:?}"
        );
        assert!(
            plan.iter()
                .any(|l| l.starts_with("DELETE http://h/api/v1/orders/7   as B")),
            "{plan:?}"
        );
        assert!(
            !plan
                .iter()
                .any(|l| l.starts_with("POST http://h/api/v1/orders/7")),
            "{plan:?}"
        );
    }

    /// A server that echoes the value into HTML, evaluates {{…}}, redirects to it and
    /// reads files with it.
    #[test]
    fn more_injection_techniques_are_found() {
        // Evaluates ${7*191} (not the default engine), leaks cloud metadata for a URL
        // value, and reflects the User-Agent header unescaped.
        let url = serve(|_, req| {
            let t = req.target();
            let q = t
                .split("q=")
                .nth(1)
                .unwrap_or("")
                .split('&')
                .next()
                .unwrap_or("")
                .to_string();
            let ua = req.header("user-agent").unwrap_or("").to_string();
            if q.contains("169.254.169.254") {
                return Ans::new(200, "instance-id: i-0abc123");
            }
            let shown = match q.find("${7*191}") {
                Some(i) => format!("{}1337", &q[..i]),
                None => q.clone(),
            };
            Ans::new(200, format!("<html><p>{shown}</p><!-- ua:{ua} --></html>"))
                .header("Content-Type", "text/html")
        });
        let target = ParamTarget {
            url: format!("{url}/search?q=shoes"),
            place: ParamPlace::Query,
            param: "q".into(),
            value: "shoes".into(),
            body: None,
        };
        let cfg = InjectConfig {
            target,
            headers: vec![],
            fan_out: true,
            evasion: false,
        };
        let checks = run(|p, c| inject(cfg, p, c));
        let failed = failed(&checks);
        assert!(
            failed.iter().any(|t| t == "Template injection (${7*191})"),
            "{failed:?}"
        );
        assert!(
            failed
                .iter()
                .any(|t| t == "Server-side request forgery (SSRF)"),
            "{failed:?}"
        );
        // The User-Agent header was probed and its reflection found.
        assert!(
            checks
                .iter()
                .any(|c| c.name.starts_with("header User-Agent")
                    && c.finding
                        .as_ref()
                        .is_some_and(|f| f.title.starts_with("Reflected XSS"))),
            "{:?}",
            checks
                .iter()
                .filter_map(|c| c.finding.as_ref().map(|f| (&c.name, &f.title)))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn injections_are_found() {
        let url = serve(|_, r| {
            let t = r.target();
            let q = t.split("q=").nth(1).unwrap_or("").to_string();
            if q.contains("etc/passwd") {
                return Ans::new(200, "root:x:0:0:root:/root:/bin/bash");
            }
            if q.starts_with("https://") || q.starts_with("//") {
                return Ans::new(302, "").header("Location", &q);
            }
            let shown = match q.find("{{7*191}}") {
                Some(i) => format!("{}1337", &q[..i]),
                None => q.clone(),
            };
            Ans::new(200, format!("<html><p>You searched {shown}</p></html>"))
                .header("Content-Type", "text/html")
        });
        let target = ParamTarget {
            url: format!("{url}/search?q=shoes"),
            place: ParamPlace::Query,
            param: "q".into(),
            value: "shoes".into(),
            body: None,
        };
        let cfg = InjectConfig {
            target,
            headers: vec![],
            fan_out: false,
            evasion: false,
        };
        let checks = run(|p, c| inject(cfg, p, c));
        assert_eq!(
            failed(&checks),
            [
                "Reflected XSS",
                "Quotes come back unescaped",
                "Template injection ({{7*191}})",
                "Path traversal",
                "Open redirect"
            ]
        );
    }

    #[test]
    fn exposed_files_are_found_but_not_404_pages() {
        let url = serve(|_, r| match r.target().as_str() {
            "/.env" => Ans::new(200, "DATABASE_URL=postgres://x\nSECRET=y\n"),
            "/.git/HEAD" => Ans::new(200, "ref: refs/heads/main\n"),
            "/uploads/" => Ans::new(200, "<html><title>Index of /uploads</title></html>"),
            // A single-page app answers every path with its page.
            _ => Ans::new(200, "<html><div id=app></div></html>"),
        });
        let checks = run(|p, c| exposed_files(url, vec![], p, c));
        assert_eq!(
            failed(&checks),
            [
                ".env file served",
                "Git repository served",
                "Directory listing at /uploads/"
            ]
        );
    }

    #[test]
    fn ssti_payloads_only_match_once_evaluated() {
        // A template echoed back verbatim (not run) must not look "evaluated": its literal form
        // never contains marker+1337, only marker+"7*191".
        let m = "zqp";
        for (template, engine) in super::ssti_templates() {
            let verbatim = format!("{m}{template}");
            assert!(
                !verbatim.contains(&format!("{m}1337")),
                "{engine} template {template:?} self-matches before evaluation"
            );
        }
    }

    #[test]
    fn reading_your_own_record_at_a_shared_url_is_not_an_idor() {
        // /api/me returns the caller's *own* data: A and B each get a different record. This
        // must not read as "B can read A's data".
        let url = serve(|_, r| {
            let who = r.header("authorization").unwrap_or("");
            if r.target() == "/api/me" {
                match who {
                    "Bearer a" => Ans::new(
                        200,
                        r#"{"id":"u-1","email":"alice@example.com","name":"Alice"}"#,
                    ),
                    "Bearer b" => Ans::new(
                        200,
                        r#"{"id":"u-2","email":"bob@example.com","name":"Bob"}"#,
                    ),
                    _ => Ans::new(401, "sign in"),
                }
            } else {
                Ans::new(404, "not found")
            }
        });
        let cfg = AuthzConfig {
            base: url.clone(),
            user_a: vec![("Authorization".into(), "Bearer a".into())],
            user_b: vec![("Authorization".into(), "Bearer b".into())],
            owned: vec!["/api/me".into()],
            ..Default::default()
        };
        let checks = run(|p, c| authz(cfg, p, c));
        assert!(
            !failed(&checks).iter().any(|t| t.contains("IDOR")),
            "self-read must not be an IDOR: {:?}",
            failed(&checks)
        );
    }

    #[test]
    fn an_off_origin_target_is_skipped_and_gets_no_credentials() {
        let seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let s2 = seen.clone();
        let other = serve(move |_, r| {
            s2.lock()
                .unwrap()
                .push(r.header("authorization").map(String::from));
            Ans::new(200, "{\"secret\":true}")
        });
        let base = serve(|_, _| Ans::new(200, "{}"));
        let cfg = AuthzConfig {
            base: base.clone(),
            user_a: vec![("Authorization".into(), "Bearer a".into())],
            user_b: vec![("Authorization".into(), "Bearer b".into())],
            owned: vec![format!("{other}/secret")],
            ..Default::default()
        };
        let checks = run(|p, c| authz(cfg, p, c));
        assert!(
            seen.lock().unwrap().is_empty(),
            "the off-origin host must never be contacted"
        );
        assert!(
            checks.iter().any(|c| c.name == "Off-origin target skipped"),
            "a skip notice should be shown"
        );
    }

    #[test]
    fn otp_without_a_limit_is_a_finding() {
        // Always says the code is wrong, never limits.
        let url = serve(|_, _| Ans::new(400, "{\"error\":\"invalid code\"}"));
        let cfg = AuthFlowConfig {
            kind: FlowKind::Otp,
            url: format!("{url}/verify"),
            body: r#"{"otp":"{code}"}"#.into(),
            extra: Vec::new(),
            account: String::new(),
            attempts: 8,
        };
        let checks = run(|p, c| auth_flow(cfg, p, c));
        assert_eq!(
            failed(&checks),
            ["One-time code isn't limited after 8 wrong tries"]
        );
    }

    #[test]
    fn otp_that_locks_passes() {
        let url = serve(|n, _| {
            if n > 3 {
                Ans::new(429, "too many attempts").header("Retry-After", "60")
            } else {
                Ans::new(400, "{\"error\":\"invalid code\"}")
            }
        });
        let cfg = AuthFlowConfig {
            kind: FlowKind::Otp,
            url: format!("{url}/verify"),
            body: r#"{"otp":"{code}"}"#.into(),
            extra: Vec::new(),
            account: String::new(),
            attempts: 20,
        };
        let checks = run(|p, c| auth_flow(cfg, p, c));
        assert!(
            failed(&checks).is_empty(),
            "a locking server should pass: {:?}",
            failed(&checks)
        );
    }

    #[test]
    fn reset_that_enumerates_and_floods_is_two_findings() {
        // Different answer for a known address, and never limited.
        let url = serve(|_, r| {
            if r.body.contains("ada@example.org") {
                Ans::new(200, "{\"sent\":true}")
            } else {
                Ans::new(404, "{\"error\":\"no such user\"}")
            }
        });
        let cfg = AuthFlowConfig {
            kind: FlowKind::Reset,
            url: format!("{url}/forgot"),
            body: r#"{"email":"{email}"}"#.into(),
            extra: Vec::new(),
            account: "ada@example.org".into(),
            attempts: 6,
        };
        let checks = run(|p, c| auth_flow(cfg, p, c));
        assert_eq!(
            failed(&checks),
            [
                "Reset tells which accounts exist",
                "Reset requests aren't limited after 6"
            ]
        );
    }

    #[test]
    fn a_careful_reset_passes() {
        // Same answer either way, and limits after a few. The threshold is above the 4
        // enumeration requests so the limit only shows up during the flooding check.
        let url = serve(|n, _| {
            if n > 7 {
                Ans::new(429, "slow down").header("Retry-After", "60")
            } else {
                Ans::new(
                    200,
                    "{\"message\":\"if that address has an account, we sent a link\"}",
                )
            }
        });
        let cfg = AuthFlowConfig {
            kind: FlowKind::Reset,
            url: format!("{url}/forgot"),
            body: r#"{"email":"{email}"}"#.into(),
            extra: Vec::new(),
            account: "ada@example.org".into(),
            attempts: 20,
        };
        let checks = run(|p, c| auth_flow(cfg, p, c));
        assert!(
            failed(&checks).is_empty(),
            "a careful reset should pass: {:?}",
            failed(&checks)
        );
    }
}
