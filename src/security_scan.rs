//! Security testing: scans of the project's files for secret keys and risky code, and
//! probes of a running server (its endpoints' headers, its rate limits, SQL injection).
//!
//! The probes only read: endpoints declared with another method than GET are asked with
//! OPTIONS, and the SQL injection probes use `AND` conditions, never `OR`, so a probe
//! sent to an update or delete route can't widen what it touches. Still, they are meant
//! for servers you own or may test.

use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

/// Something a scan or a probe found.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// The file it is in, for the file scans.
    pub file: Option<PathBuf>,
    /// 1-based; 0 when it is about a whole file or a response.
    pub line: usize,
    /// The line it is on, cut short, with any secret on it masked.
    pub snippet: String,
}

impl Finding {
    pub fn new(severity: Severity, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            severity,
            title: title.into(),
            detail: detail.into(),
            file: None,
            line: 0,
            snippet: String::new(),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Background jobs
// ---------------------------------------------------------------------------------------

/// The rows a job running on another thread has produced so far.
#[derive(Debug)]
pub struct Progress<T> {
    pub rows: Vec<T>,
    /// What there is to do in all (files to read, requests to send), when known.
    pub total: usize,
    /// How much of it is done.
    pub done_count: usize,
    pub finished: bool,
    /// How long the work took, set once it finishes.
    pub elapsed: Option<Duration>,
    pub error: Option<String>,
    /// A non-fatal note shown alongside the results, e.g. when they were capped or a response
    /// was too large to read in full. Unlike `error`, it does not mean the run failed.
    pub note: Option<String>,
}

impl<T> Default for Progress<T> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            total: 0,
            done_count: 0,
            finished: false,
            elapsed: None,
            error: None,
            note: None,
        }
    }
}

/// A job on another thread: what it found so far, and a flag that asks it to stop.
pub struct Job<T> {
    pub progress: Arc<Mutex<Progress<T>>>,
    cancel: Arc<AtomicBool>,
    pub started: Instant,
}

impl<T: Send + 'static> Job<T> {
    pub fn spawn(
        work: impl FnOnce(&Arc<Mutex<Progress<T>>>, &AtomicBool) + Send + 'static,
    ) -> Self {
        let progress = Arc::new(Mutex::new(Progress::default()));
        let cancel = Arc::new(AtomicBool::new(false));
        let (p, c) = (progress.clone(), cancel.clone());
        let started = Instant::now();
        std::thread::spawn(move || {
            work(&p, &c);
            if let Ok(mut p) = p.lock() {
                p.finished = true;
                p.elapsed = Some(started.elapsed());
            }
        });
        Self {
            progress,
            cancel,
            started,
        }
    }
}

impl<T> Job<T> {
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn finished(&self) -> bool {
        self.progress.lock().map(|p| p.finished).unwrap_or(true)
    }

    pub fn stopping(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------------------
// Walking the project
// ---------------------------------------------------------------------------------------

/// Folders that hold dependencies, builds or history rather than the project's own code.
pub(crate) const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "out",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    ".idea",
    ".vscode",
    "coverage",
    ".gradle",
    "Pods",
    ".dart_tool",
    ".svelte-kit",
    ".turbo",
    ".cache",
    "bower_components",
];

/// Files that are generated, so a hash or a long string in them is not a finding.
const SKIP_FILES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "poetry.lock",
    "Gemfile.lock",
    "composer.lock",
    "go.sum",
    "Podfile.lock",
    "pubspec.lock",
];

const MAX_FILE_BYTES: u64 = 1 << 20;
const MAX_FILES: usize = 20_000;

/// The project's text files worth reading: not in dependency or build folders, not
/// generated, not binary or very large.
pub fn project_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(path);
                }
            } else if kind.is_file()
                && !SKIP_FILES.contains(&name.as_str())
                && !name.ends_with(".min.js")
                && !name.ends_with(".map")
                && entry
                    .metadata()
                    .map(|m| m.len() <= MAX_FILE_BYTES)
                    .unwrap_or(false)
            {
                files.push(path);
                if files.len() >= MAX_FILES {
                    return files;
                }
            }
        }
    }
    files
}

/// The file's text, or None for a binary file.
fn read_text(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn clip(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}

/// Runs `scan_file` over every project file on this thread, adding what it finds to
/// `progress` as it goes. Stops early when `cancel` is set.
pub fn scan_files(
    root: &Path,
    progress: &Arc<Mutex<Progress<Finding>>>,
    cancel: &AtomicBool,
    scan_file: impl Fn(&Path, &str) -> Vec<Finding>,
) {
    let files = project_files(root);
    if let Ok(mut p) = progress.lock() {
        p.total = files.len();
    }
    for (i, file) in files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let found = read_text(file)
            .map(|text| scan_file(file, &text))
            .unwrap_or_default();
        if let Ok(mut p) = progress.lock() {
            p.done_count = i + 1;
            p.rows.extend(found);
        }
    }
    if let Ok(mut p) = progress.lock() {
        p.rows.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then(a.file.cmp(&b.file))
                .then(a.line.cmp(&b.line))
        });
    }
}

// ---------------------------------------------------------------------------------------
// Secret keys
// ---------------------------------------------------------------------------------------

struct SecretRule {
    name: &'static str,
    severity: Severity,
    /// The secret is the first group when there is one, else the whole match.
    pattern: Regex,
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let r = |name, severity, pattern: &str| SecretRule {
            name,
            severity,
            pattern: Regex::new(pattern).expect("secret pattern"),
        };
        use Severity::*;
        vec![
            r("Private key", High, r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
            r("AWS access key ID", High, r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
            r("AWS secret access key", High, r#"(?i)aws_?secret_?access_?key\W{0,4}[:=]\s*['"]?([A-Za-z0-9/+=]{40})\b"#),
            r("GitHub token", High, r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"),
            r("GitHub fine-grained token", High, r"\b(github_pat_[A-Za-z0-9_]{60,})\b"),
            r("GitLab token", High, r"\b(glpat-[A-Za-z0-9_\-]{20,})\b"),
            r("Slack token", High, r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b"),
            r("Slack webhook", Medium, r"(https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+)"),
            r("Stripe secret key", High, r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
            r("Stripe test secret key", Medium, r"\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b"),
            r("Google OAuth client secret", High, r"\b(GOCSPX-[A-Za-z0-9_\-]{28})\b"),
            r("Mailgun API key", High, r"\b(key-[0-9a-f]{32})\b"),
            r("Hugging Face token", High, r"\b(hf_[A-Za-z0-9]{34,})\b"),
            r("Mailchimp API key", High, r"\b([0-9a-f]{32}-us[0-9]{1,2})\b"),
            r("Google API key", High, r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
            r("Anthropic API key", High, r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b"),
            r("OpenAI API key", High, r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,})\b"),
            r("SendGrid API key", High, r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"),
            r("Twilio API key", High, r"\b(SK[0-9a-f]{32})\b"),
            r("npm token", High, r"\b(npm_[A-Za-z0-9]{36})\b"),
            r("Shopify access token", High, r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
            r("DigitalOcean token", High, r"\b(dop_v1_[a-f0-9]{64})\b"),
            r("Telegram bot token", High, r"\b([0-9]{8,10}:AA[A-Za-z0-9_\-]{33})\b"),
            r("Discord webhook", Medium, r"(https://(?:discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+)"),
            r("Square access token", High, r"\b(sq0atp-[A-Za-z0-9_\-]{22}|EAAA[A-Za-z0-9_\-]{60})\b"),
            r("Postman API key", High, r"\b(PMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34})\b"),
            r("JSON Web Token", Medium, r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"),
            r("Database URL with a password", High, r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s'\x22]+:([^@/\s'\x22]{3,})@[^\s'\x22]+)"),
            r("Wallet private key or mnemonic", High, r#"(?i)(?:private_?key|mnemonic|seed_?phrase)\W{0,4}[:=]\s*['"]((?:0x)?[0-9a-fA-F]{64}|(?:[a-z]+ ){11,23}[a-z]+)['"]"#),
            r("Hard-coded secret", Medium, r#"(?i)\b[\w.]*(?:api_?key|apikey|secret|token|passwd|password|auth_?key|access_?key|client_?secret)\w*['"]?\s*(?::=|=>|[:=])\s*['"]([^'"\s]{8,})['"]"#),
        ]
    })
}

/// Values in examples and templates, not real secrets.
fn looks_like_placeholder(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example",
        "placeholder",
        "your_",
        "your-",
        "yourkey",
        "changeme",
        "change_me",
        "xxxx",
        "****",
        "dummy",
        "sample",
        "redacted",
        "<",
        "${",
        "{{",
        "process.env",
        "os.environ",
        "env(",
        "getenv",
        "config.",
        "settings.",
        "secret_key_base",
        "test",
        "fake",
        "todo",
    ];
    WORDS.iter().any(|w| v.contains(w))
        || value.chars().all(|c| c == value.chars().next().unwrap_or('x'))
        // A word with no digits or symbols reads as a name, not a secret ("passwordField").
        || value.chars().all(|c| c.is_ascii_alphabetic() || c == '_' || c == '.')
}

/// Shows enough of a secret to recognize it, never all of it.
pub fn mask(secret: &str) -> String {
    let n = secret.chars().count();
    let shown = if n >= 16 { 4 } else { 2.min(n) };
    format!(
        "{}{} ({n} chars)",
        secret.chars().take(shown).collect::<String>(),
        "•".repeat(8)
    )
}

/// Secret keys, tokens and passwords written in one file.
pub fn scan_secrets(path: &Path, text: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let env_file = name == ".env" || (name.starts_with(".env.") && !is_env_template(&name));
    for (i, line) in text.lines().enumerate() {
        if line.len() > 4000 {
            continue;
        }
        let mut masked_line = line.to_string();
        let mut hits: Vec<(&SecretRule, String)> = Vec::new();
        for rule in secret_rules() {
            for caps in rule.pattern.captures_iter(line) {
                let m = caps.get(1).unwrap_or_else(|| caps.get(0).unwrap());
                let secret = m.as_str();
                // The database URL rule's second group is the password.
                let secret_part = caps.get(2).map(|g| g.as_str()).unwrap_or(secret);
                if rule.name == "Hard-coded secret" && looks_like_placeholder(secret) {
                    continue;
                }
                if rule.name == "Database URL with a password"
                    && looks_like_placeholder(secret_part)
                {
                    continue;
                }
                // One finding per secret: a specific rule wins over the generic one.
                if hits
                    .iter()
                    .any(|(_, s)| s.contains(secret) || secret.contains(s.as_str()))
                {
                    continue;
                }
                masked_line = masked_line.replace(secret_part, &mask(secret_part));
                hits.push((rule, secret.to_string()));
            }
        }
        for (rule, secret) in hits {
            let severity = if env_file && rule.severity == Severity::Medium {
                Severity::High
            } else {
                rule.severity
            };
            found.push(Finding {
                severity,
                title: rule.name.to_string(),
                detail: format!(
                    "{}. Move it to an environment variable or a secret store, and rotate it if it was ever committed.",
                    mask(&secret)
                ),
                file: Some(path.to_path_buf()),
                line: i + 1,
                snippet: clip(&masked_line, 160),
            });
        }
    }
    found
}

fn is_env_template(name: &str) -> bool {
    ["example", "sample", "template", "dist", "defaults"]
        .iter()
        .any(|w| name.contains(w))
}

/// `.env` files with values in them that git doesn't ignore, so they would be committed.
pub fn env_files_not_ignored(root: &Path, files: &[PathBuf]) -> Vec<Finding> {
    let mut found = Vec::new();
    for file in files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if !(name == ".env" || name.starts_with(".env.")) || is_env_template(&name) {
            continue;
        }
        let ignored = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["check-ignore", "-q", "--"])
            .arg(file)
            .status()
            .map(|s| s.success())
            .unwrap_or(true);
        if !ignored {
            found.push(Finding {
                severity: Severity::High,
                title: ".env file not ignored by git".into(),
                detail: "Add it to .gitignore so its secrets are never committed.".into(),
                file: Some(file.clone()),
                line: 0,
                snippet: String::new(),
            });
        }
    }
    found
}

// ---------------------------------------------------------------------------------------
// Code vulnerabilities
// ---------------------------------------------------------------------------------------

struct CodeRule {
    title: &'static str,
    severity: Severity,
    /// File extensions it applies to; empty for every text file.
    exts: &'static [&'static str],
    pattern: Regex,
    /// A line must also match this.
    require: Option<Regex>,
    /// A line matching this is fine.
    unless: Option<Regex>,
    advice: &'static str,
}

const JS: &[&str] = &[
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte", "html",
];
const PY: &[&str] = &["py"];
const RS: &[&str] = &["rs"];
const GO: &[&str] = &["go"];
const SOL: &[&str] = &["sol"];
const PHP: &[&str] = &["php"];
const CODE: &[&str] = &[
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte", "py", "rs", "go", "php", "rb", "java",
    "kt", "cs", "swift", "dart", "sol", "scala", "ex", "exs",
];
const EVERYTHING: &[&str] = &[];

fn code_rules() -> &'static [CodeRule] {
    static RULES: OnceLock<Vec<CodeRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let re = |p: &str| Regex::new(p).expect("code pattern");
        let rule = |title, severity, exts, pattern: &str, require: Option<&str>, unless: Option<&str>, advice| CodeRule {
            title,
            severity,
            exts,
            pattern: re(pattern),
            require: require.map(re),
            unless: unless.map(re),
            advice,
        };
        use Severity::*;
        vec![
            rule("SQL query built from strings", High, CODE,
                r"(?i)\b(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b",
                Some(r#"(["'`]\s*\+\s*\w|\w\s*\+\s*["'`]|\$\{|format!\(|\.format\(|%s|\bf["']|\{\w+\})"#),
                Some(r"(?i)\?\s*[,)]|\$\d\b|:\w+\b.*\bparams?\b"),
                "Pass values as query parameters (?, $1, :name) instead of building the SQL text."),
            rule("Code run from a string (eval)", High, &["js", "jsx", "ts", "tsx", "mjs", "cjs", "py", "php", "rb"],
                r"(^|[^\w.])eval\s*\(", None, None,
                "Don't evaluate text as code; parse the data you need instead."),
            rule("Code run from a string (new Function)", High, JS, r"\bnew\s+Function\s*\(", None, None,
                "Don't build functions from text."),
            rule("HTML set from a value (XSS)", Medium, JS,
                r"\.(innerHTML|outerHTML)\s*=|\bdangerouslySetInnerHTML\b|\bdocument\.write\s*\(|\bv-html\s*=|\binsertAdjacentHTML\s*\(",
                None, Some(r#"(innerHTML|outerHTML)\s*=\s*(["'`][^$]*["'`]\s*;?\s*$|"")"#),
                "Set textContent, or sanitize the HTML (DOMPurify) before inserting it."),
            rule("Shell command built from a value", High, &["js", "jsx", "ts", "tsx", "mjs", "cjs"],
                r"\b(exec|execSync|spawn|spawnSync)\s*\(\s*(`[^`]*\$\{|[^,)]*\+)", None, None,
                "Use execFile/spawn with an argument list, never a command string built from input."),
            rule("Shell command run with shell=True", High, PY, r"\bsubprocess\.\w+\(.*shell\s*=\s*True", None, None,
                "Pass a list of arguments and leave shell=False."),
            rule("Shell command (os.system)", Medium, PY, r"\bos\.(system|popen)\s*\(", None, None,
                "Use subprocess with a list of arguments."),
            rule("Shell command through sh -c", High, GO, r#"exec\.Command\(\s*"(sh|bash|/bin/sh|/bin/bash)"\s*,\s*"-c""#, None, None,
                "Run the program directly with its arguments."),
            rule("Shell command through a shell", Medium, RS, r#"Command::new\(\s*"(sh|bash|cmd|cmd\.exe|powershell)"\s*\)"#, None, None,
                "Run the program directly with its arguments."),
            rule("Shell command from request data", High, PHP, r"\b(shell_exec|system|passthru|exec|popen|proc_open)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)", None, None,
                "Never pass request data to a shell; escapeshellarg at the very least."),
            rule("Unsafe deserialization (pickle)", High, PY, r"\bpickle\.loads?\s*\(|\bcPickle\.loads?\s*\(", None, None,
                "Don't unpickle data you didn't write; use JSON."),
            rule("Unsafe YAML load", High, PY, r"\byaml\.load\s*\(", None, Some(r"SafeLoader|safe_load|CSafeLoader"),
                "Use yaml.safe_load."),
            rule("Unsafe deserialization (unserialize)", High, PHP, r"\bunserialize\s*\(\s*\$_", None, None,
                "Use json_decode for data from requests."),
            rule("TLS certificate checks turned off", High, EVERYTHING,
                r#"rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|danger_accept_invalid_certs\(\s*true|\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\W{0,4}0|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|ssl\._create_unverified_context"#,
                None, None,
                "Keep certificate checks on; trust a private CA explicitly instead."),
            rule("CORS open to every site", Medium, CODE,
                r#"(?i)access-control-allow-origin['"]?\s*[,:=]\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]|CorsLayer::(permissive|very_permissive)|allow_any_origin\s*\(|AllowAnyOrigin\s*\("#,
                None, None,
                "List the origins that may call the API."),
            rule("JWT accepted without checking it", High, CODE,
                r#"(?i)algorithms?\s*[:=]\s*\[?\s*['"]none['"]|verify_signature['"]?\s*:\s*False|jwt\.decode\(.*verify\s*=\s*False|ignoreExpiration\s*:\s*true|insecure_disable_signature_validation"#,
                None, None,
                "Verify the signature and expiry, with an explicit algorithm list."),
            rule("Math.random used for a secret", Medium, JS, r"\bMath\.random\s*\(", Some(r"(?i)token|secret|password|passwd|salt|nonce|otp|session|key"), None,
                "Use crypto.getRandomValues or crypto.randomBytes."),
            rule("Weak hash (MD5 or SHA-1)", Low, CODE,
                r#"(?i)createHash\(\s*['"](md5|sha1)['"]|hashlib\.(md5|sha1)\s*\(|\b(Md5|Sha1)::(new|digest)|\bmd5::compute|\bmd5\s*\(\$|\bsha1\s*\(\$|crypto/(md5|sha1)"|MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)""#,
                None, None,
                "Fine for checksums; use SHA-256, or argon2/bcrypt for passwords."),
            rule("Debug mode on", Medium, PY, r"\bapp\.run\(.*debug\s*=\s*True|^\s*DEBUG\s*=\s*True", None, None,
                "Turn debug off outside development: it shows code and allows running it."),
            rule("File path from the request (path traversal)", High, &["js", "jsx", "ts", "tsx", "mjs", "cjs", "py", "php"],
                r"\b(readFile|readFileSync|createReadStream|sendFile|unlink|open|file_get_contents|include|require)\s*\(\s*(req\.(query|params|body)|request\.(args|GET|POST|form)|\$_(GET|POST|REQUEST)|`[^`]*\$\{req\.)",
                None, None,
                "Resolve the path and check it stays inside the folder you serve."),
            rule("Redirect to an address from the request", Medium, &["js", "jsx", "ts", "tsx", "mjs", "cjs", "py"],
                r"\b(res\.redirect|redirect)\s*\(\s*(req\.(query|params|body)|request\.(args|GET))", None, None,
                "Only redirect to paths or hosts you allow."),
            rule("Request to a URL from the request (SSRF)", High, &["js", "jsx", "ts", "tsx", "mjs", "cjs", "py"],
                r"\b(axios\.(get|post|put|delete|request)|fetch|got|requests\.(get|post|put|delete)|urlopen|urlretrieve)\s*\(\s*(req\.(query|params|body)|request\.(args|GET|POST|form|json)|`[^`]*\$\{\s*req\.)",
                None, None,
                "Fetch only hosts you allow; never request a URL taken straight from the request (it can reach internal services and cloud metadata)."),
            rule("NoSQL query built from request data", High, &["js", "jsx", "ts", "tsx", "mjs", "cjs"],
                r"\$where\s*:|\.(find|findOne|findOneAndUpdate|update|updateOne|deleteOne|remove)\s*\(\s*(req\.(query|params|body)|\{[^}]*req\.(query|params|body))",
                None, None,
                "Validate and cast request data; never pass an object from the request straight into a query (it can carry operators like $ne or $gt)."),
            rule("CSRF protection turned off", Medium, CODE,
                r#"(?i)csrf\s*:\s*false|csrfProtection\s*:\s*false|@csrf_exempt\b|\bcsrf_exempt\b|WTF_CSRF_ENABLED\s*=\s*False"#,
                None, None,
                "Keep CSRF protection on for requests that change state."),
            rule("Insecure randomness", Medium, PY,
                r"\brandom\.(random|randint|randrange|choice|choices|getrandbits|uniform)\s*\(",
                Some(r"(?i)token|secret|password|passwd|salt|nonce|otp|session|api[_-]?key|reset|verify|csrf"),
                None,
                "Use the secrets module for anything security-sensitive; random is predictable."),
            rule("Authorization with tx.origin", High, SOL, r"\btx\.origin\b", Some(r"==|!=|require|if"), None,
                "Use msg.sender: tx.origin lets any contract the owner calls act as the owner."),
            rule("delegatecall", Medium, SOL, r"\.delegatecall\s*\(", None, None,
                "Only delegatecall to a fixed, trusted address: the callee runs with this contract's storage."),
            rule("selfdestruct", Medium, SOL, r"\b(selfdestruct|suicide)\s*\(", None, None,
                "Make sure only the owner can reach it, or remove it."),
            rule("Low-level call sending ether", Medium, SOL, r"\.call\{\s*value\s*:", None, None,
                "Check its result, and update state before the call (reentrancy)."),
            rule("Randomness from the block", Medium, SOL, r"\b(block\.timestamp|block\.difficulty|block\.prevrandao|blockhash)\b", Some(r"(?i)random|%|keccak|seed|winner|lottery"), None,
                "Validators can steer it; use a VRF (e.g. Chainlink VRF)."),
            rule("Old Solidity compiler", Low, SOL, r"pragma\s+solidity\s*[\^>=<~]*\s*0\.[0-7]\.", None, None,
                "Before 0.8, arithmetic wraps silently; move to 0.8 or use SafeMath."),
            rule("unsafe block", Low, RS, r"\bunsafe\s*\{", None, None,
                "Check the block keeps Rust's rules; explain why with a // SAFETY: comment."),
        ]
    })
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//")
        || t.starts_with("/*")
        || t.starts_with("* ")
        || t.starts_with("# ")
        || t.starts_with("--")
        || t == "*"
}

/// Code that is risky the way it is written: injection, unsafe settings, weak crypto.
pub fn scan_code(path: &Path, text: &str) -> Vec<Finding> {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let rules: Vec<&CodeRule> = code_rules()
        .iter()
        .filter(|r| {
            if r.exts.is_empty() {
                CODE.contains(&ext.as_str()) || is_config(&ext)
            } else {
                r.exts.contains(&ext.as_str())
            }
        })
        .collect();
    if rules.is_empty() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.len() > 2000 || is_comment(line) {
            continue;
        }
        for rule in &rules {
            if rule.pattern.is_match(line)
                && rule.require.as_ref().is_none_or(|r| r.is_match(line))
                && !rule.unless.as_ref().is_some_and(|r| r.is_match(line))
            {
                found.push(Finding {
                    severity: rule.severity,
                    title: rule.title.to_string(),
                    detail: rule.advice.to_string(),
                    file: Some(path.to_path_buf()),
                    line: i + 1,
                    snippet: clip(line, 160),
                });
            }
        }
    }
    found
}

fn is_config(ext: &str) -> bool {
    matches!(
        ext,
        "json" | "yaml" | "yml" | "toml" | "env" | "ini" | "conf" | "cfg"
    )
}

// ---------------------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------------------

/// A response, kept small: its headers (names in lower case) and body.
#[derive(Debug, Clone, Default)]
pub struct Reply {
    pub status: u16,
    pub ms: u128,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// The body was longer than [`BODY_LIMIT`] and was cut off here, so length and
    /// content comparisons against it are only a lower bound.
    pub truncated: bool,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn headers_named(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// How much of a response body to keep as evidence.
pub const EVIDENCE_MAX: usize = 2048;

/// How much of a response body to read. Past this the body is cut off and [`Reply::truncated`]
/// is set, rather than the whole body being dropped.
pub const BODY_LIMIT: usize = 2 << 20;

/// Cuts a string to at most `max` bytes, on a char boundary.
pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// A captured response, trimmed for display: a few notable headers and the body cut to
/// `EVIDENCE_MAX` bytes. It lets the security panel show what a route actually returned when
/// an attack works — the proof and the data exposed — not just the status code.
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    pub status: u16,
    pub ms: u128,
    /// Notable response headers (content-type, set-cookie, CORS, location, server, …).
    pub headers: Vec<(String, String)>,
    /// The body, already cut to `EVIDENCE_MAX` bytes.
    pub body: String,
    /// The full body length in bytes, before cutting.
    pub bytes: usize,
    /// The response body was longer than [`BODY_LIMIT`] and was read only up to there, so
    /// `bytes` and any content comparison against it are a lower bound.
    pub truncated: bool,
}

impl Evidence {
    /// Keeps a response's headers worth showing and its body (cut short) as proof.
    pub fn capture(r: &Reply) -> Self {
        const NOTABLE: &[&str] = &[
            "content-type",
            "content-length",
            "set-cookie",
            "location",
            "server",
            "www-authenticate",
            "x-powered-by",
            "access-control-allow-origin",
            "access-control-allow-credentials",
        ];
        let headers = r
            .headers
            .iter()
            .filter(|(k, _)| NOTABLE.contains(&k.as_str()))
            .cloned()
            .collect();
        Self {
            status: r.status,
            ms: r.ms,
            headers,
            body: cut(&r.body, EVIDENCE_MAX),
            bytes: r.body.len(),
            truncated: r.truncated,
        }
    }

    /// The body was cut short (more was returned than is shown).
    pub fn truncated(&self) -> bool {
        self.bytes > self.body.len()
    }
}

/// Masks things in a response body that look like personal or secret data — emails, JWTs and
/// bearer-style tokens, long card/account-like digit runs, and the values of password, token,
/// key and similar fields — so a leaked response can be shown as proof of an exploit without
/// spreading the real data. It errs toward over-masking; the panel can reveal the raw body.
pub fn redact(s: &str) -> String {
    static KV: OnceLock<Regex> = OnceLock::new();
    static JWT: OnceLock<Regex> = OnceLock::new();
    static EMAIL: OnceLock<Regex> = OnceLock::new();
    static DIGITS: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();

    let kv = KV.get_or_init(|| {
        Regex::new(
            r#"(?i)((?:password|passwd|secret|token|api[_-]?key|apikey|authorization|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|session|cookie|ssn|cvv|pin)["']?\s*[:=]\s*["']?)([^"'&,}\s]+)"#,
        )
        .expect("redact kv")
    });
    let jwt = JWT.get_or_init(|| {
        Regex::new(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")
            .expect("redact jwt")
    });
    let email = EMAIL.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})").expect("redact email")
    });
    let digits = DIGITS.get_or_init(|| Regex::new(r"\d[\d \-]{10,}\d").expect("redact digits"));
    let token =
        TOKEN.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_-]{40,}={0,2}").expect("redact token"));

    let out = kv.replace_all(s, "${1}[redacted]").into_owned();
    let out = jwt.replace_all(&out, "[jwt]").into_owned();
    let out = email.replace_all(&out, "***@$1").into_owned();
    let out = digits
        .replace_all(&out, |c: &regex::Captures| {
            let d: String = c[0].chars().filter(|ch| ch.is_ascii_digit()).collect();
            if d.len() < 12 {
                c[0].to_string()
            } else {
                format!("••••{}", &d[d.len() - 4..])
            }
        })
        .into_owned();
    token
        .replace_all(&out, |c: &regex::Captures| {
            let m = &c[0];
            // Only mask runs that look like a token (mixed digits and upper case), not plain
            // words, hashes of nothing, or long hyphenated identifiers.
            if m.bytes().any(|b| b.is_ascii_digit()) && m.bytes().any(|b| b.is_ascii_uppercase()) {
                "[token]".to_string()
            } else {
                m.to_string()
            }
        })
        .into_owned()
}

/// `Name: value` lines.
pub fn parse_headers(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

pub fn request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    timeout: Duration,
) -> Result<Reply, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .build()
        .into();
    let started = Instant::now();
    macro_rules! with_headers {
        ($req:expr) => {{
            let mut r = $req;
            for (k, v) in headers {
                r = r.header(k.as_str(), v.as_str());
            }
            r
        }};
    }
    let result = match (method, body) {
        ("POST", b) => with_headers!(agent.post(url)).send(b.unwrap_or_default()),
        ("PUT", b) => with_headers!(agent.put(url)).send(b.unwrap_or_default()),
        ("PATCH", b) => with_headers!(agent.patch(url)).send(b.unwrap_or_default()),
        ("DELETE", _) => with_headers!(agent.delete(url)).call(),
        ("HEAD", _) => with_headers!(agent.head(url)).call(),
        ("OPTIONS", _) => with_headers!(agent.options(url)).call(),
        _ => with_headers!(agent.get(url)).call(),
    };
    let mut resp = result.map_err(|e| match e {
        ureq::Error::Io(_) | ureq::Error::ConnectionFailed | ureq::Error::HostNotFound => {
            format!("Could not connect to {url}. Is the server running?")
        }
        ureq::Error::Timeout(_) => format!("No answer from {url} in {}s", timeout.as_secs()),
        e => e.to_string(),
    })?;
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    // Read up to BODY_LIMIT, keeping whatever arrived rather than dropping the whole body when
    // it is longer (the old `read_to_vec().limit(..)` errored past the cap, so a large page came
    // back empty and looked identical to every other large page). One extra byte tells us the
    // body was cut off. A mid-stream read error keeps the bytes gathered so far.
    use std::io::Read;
    let mut buf = Vec::new();
    let _ = resp
        .body_mut()
        .as_reader()
        .take(BODY_LIMIT as u64 + 1)
        .read_to_end(&mut buf);
    let truncated = buf.len() > BODY_LIMIT;
    buf.truncate(BODY_LIMIT);
    let body = String::from_utf8_lossy(&buf).into_owned();
    Ok(Reply {
        status,
        ms: started.elapsed().as_millis(),
        headers,
        body,
        truncated,
    })
}

/// The host part of a URL: the authority with any `user:pass@` and `:port` removed, and IPv6
/// brackets stripped. Lower-cased. `""` if there is no authority.
pub(crate) fn host_of(url: &str) -> String {
    // authority = everything after "://" (or the whole string) up to the first /, ? or #.
    let after = url.split("://").nth(1).unwrap_or(url);
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    // Drop userinfo: it comes before the last '@', so "user:p@ss@host" keeps "host".
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        // [IPv6]:port — the address is inside the brackets.
        rest.split(']').next().unwrap_or(rest)
    } else {
        // host:port — strip the port. A bare IPv6 without brackets has many ':', so only
        // treat the suffix as a port when there is exactly one ':'.
        match host_port.match_indices(':').count() {
            1 => host_port.split(':').next().unwrap_or(host_port),
            _ => host_port,
        }
    };
    host.to_ascii_lowercase()
}

/// Whether the URL points at this computer or a private network, where plain http is expected
/// and probes stay on the local side. Covers loopback, link-local and the RFC 1918 / ULA
/// private ranges, so `[::1]` counts and `localhost:x@evil.example` does not.
pub fn is_local(url: &str) -> bool {
    let host = host_of(url);
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback() // 127.0.0.0/8
            || v4.is_private() // 10/8, 172.16/12, 192.168/16
            || v4.is_link_local() // 169.254/16
            || v4.is_unspecified(); // 0.0.0.0
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return v6.is_loopback() // ::1
            || v6.is_unspecified() // ::
            || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
            || (v6.segments()[0] & 0xffc0) == 0xfe80; // fe80::/10 link-local
    }
    false
}

// ---------------------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------------------

/// The origin sent with endpoint probes, to see whether CORS lets any site in.
pub const PROBE_ORIGIN: &str = "https://probe.invalid";

/// One endpoint's probe: what was sent, what came back and what is wrong with it.
#[derive(Debug, Clone)]
pub struct EndpointResult {
    pub method: String,
    pub url: String,
    pub reply: Result<Reply, String>,
    pub findings: Vec<Finding>,
}

/// The endpoint check's targets from a base URL and lines of paths or URLs (`/login`,
/// `POST /api/users/{id}`, `https://example.org/x`), followed by `more` (the project's routes).
/// Path parameters (`{id}`, `:id`, `<id>`, `[id]`) get a plain value so the route matches;
/// a line without an upper-case method is a GET. Repeats are dropped, first one kept.
pub fn endpoint_targets(
    base: &str,
    lines: &str,
    more: impl IntoIterator<Item = (String, String)>,
) -> Vec<(String, String)> {
    static PARAM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\{[^}]*\}|:\w+|<[^>]*>|\[[^\]]*\]").unwrap());
    let base = base.trim().trim_end_matches('/');
    let mut seen = std::collections::HashSet::new();
    let mut targets = Vec::new();
    let from_lines = lines
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|line| {
            let (method, path) = match line.split_once(' ') {
                Some((m, p)) if m.chars().all(|c| c.is_ascii_uppercase()) => (m, p.trim()),
                _ => ("GET", line),
            };
            let url = if path.starts_with("http://") || path.starts_with("https://") {
                path.to_string()
            } else {
                format!(
                    "{base}/{}",
                    PARAM.replace_all(path, "1").trim_start_matches('/')
                )
            };
            (method.to_string(), url)
        });
    for t in from_lines.collect::<Vec<_>>().into_iter().chain(more) {
        if seen.insert(t.clone()) {
            targets.push(t);
        }
    }
    targets
}

/// The method a probe sends for an endpoint declared with `method`: GET and HEAD as they
/// are, OPTIONS for anything that could change data.
pub fn probe_method(method: &str) -> &'static str {
    match method.to_ascii_uppercase().as_str() {
        "GET" | "ANY" | "" => "GET",
        "HEAD" => "HEAD",
        _ => "OPTIONS",
    }
}

/// What is wrong with a response, from its headers, cookies and body.
pub fn check_response(url: &str, reply: &Reply) -> Vec<Finding> {
    use Severity::*;
    let mut f = Vec::new();
    let https = url.starts_with("https://");
    let html = reply
        .header("content-type")
        .is_some_and(|c| c.contains("html"));

    if !https && !is_local(url) {
        f.push(Finding::new(High, "Served over plain HTTP", "Anything sent, passwords and tokens included, can be read on the way. Serve it over HTTPS."));
    }
    if https && reply.header("strict-transport-security").is_none() {
        f.push(Finding::new(Medium, "No Strict-Transport-Security header", "Browsers may still try plain HTTP first. Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"));
    }
    if reply
        .header("x-content-type-options")
        .is_none_or(|v| !v.eq_ignore_ascii_case("nosniff"))
    {
        f.push(Finding::new(
            Low,
            "No X-Content-Type-Options: nosniff",
            "Browsers may guess the type of a response and run it as script.",
        ));
    }
    let csp = reply.header("content-security-policy");
    if html && csp.is_none() {
        f.push(Finding::new(
            Medium,
            "No Content-Security-Policy",
            "A CSP limits what scripts an injected tag could load or run.",
        ));
    }
    if html
        && reply.header("x-frame-options").is_none()
        && !csp.is_some_and(|c| c.contains("frame-ancestors"))
    {
        f.push(Finding::new(
            Medium,
            "Page can be framed (clickjacking)",
            "Add X-Frame-Options: DENY or a CSP frame-ancestors rule.",
        ));
    }
    if html && reply.header("referrer-policy").is_none() {
        f.push(Finding::new(Low, "No Referrer-Policy", "Full URLs, with any tokens in them, are sent to other sites. Add: Referrer-Policy: strict-origin-when-cross-origin"));
    }
    if html && reply.header("permissions-policy").is_none() {
        f.push(Finding::new(Low, "No Permissions-Policy", "Without it, scripts and embedded content may use the camera, microphone, geolocation and other features. Add a Permissions-Policy turning off what the page doesn't need."));
    }
    if html && reply.header("cross-origin-opener-policy").is_none() {
        f.push(Finding::new(Info, "No Cross-Origin-Opener-Policy", "COOP: same-origin cuts a page off from the windows that open it and that it opens, which blocks cross-window attacks (and enables precise timers safely)."));
    }
    for name in [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ] {
        if let Some(v) = reply
            .header(name)
            .filter(|v| v.chars().any(|c| c.is_ascii_digit()))
        {
            f.push(Finding::new(
                Low,
                format!("{name} header shows a version"),
                format!("\"{v}\" tells an attacker which known bugs to try. Remove the version."),
            ));
        }
    }
    let acao = reply.header("access-control-allow-origin");
    let credentials = reply
        .header("access-control-allow-credentials")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if acao == Some(PROBE_ORIGIN) {
        let severity = if credentials { High } else { Medium };
        let extra = if credentials { ", with cookies" } else { "" };
        f.push(Finding::new(severity, "CORS lets any site in", format!("It echoed the origin {PROBE_ORIGIN} back{extra}, so any website can read its responses. Allow a fixed list of origins.")));
    } else if acao == Some("*") {
        f.push(Finding::new(
            Low,
            "CORS allows every origin (*)",
            "Fine for public data; anything private needs a list of allowed origins.",
        ));
    }
    for cookie in reply.headers_named("set-cookie") {
        let lower = cookie.to_ascii_lowercase();
        let name = cookie.split('=').next().unwrap_or("cookie").trim();
        let mut missing = Vec::new();
        if !lower.contains("httponly") {
            missing.push("HttpOnly");
        }
        if https && !lower.contains("secure") {
            missing.push("Secure");
        }
        if !lower.contains("samesite") {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            f.push(Finding::new(Medium, format!("Cookie {name} is missing {}", missing.join(", ")), "Session cookies need HttpOnly (no script access), Secure (HTTPS only) and SameSite (no cross-site requests)."));
        }
    }
    if let Some(trace) = leaked_error(&reply.body) {
        f.push(Finding::new(
            Medium,
            "Error details in the response",
            format!(
                "\"{trace}\" shows how the server is built. Return a plain error message instead."
            ),
        ));
    }
    if reply.status >= 500 {
        f.push(Finding::new(
            Low,
            format!("Server error {}", reply.status),
            "The request made the server fail.",
        ));
    }
    f
}

/// A stack trace or database error in a response body.
fn leaked_error(body: &str) -> Option<String> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let re = PATTERN.get_or_init(|| {
        Regex::new(r"(Traceback \(most recent call last\)|panicked at|Exception in thread|\bat [\w.$<>]+ \([^)]*\.(js|ts):\d+:\d+\)|Fatal error:|Stack trace:|NullPointerException|ReferenceError:|TypeError:|SQLSTATE\[|You have an error in your SQL syntax)").unwrap()
    });
    re.find(body).map(|m| clip(m.as_str(), 80))
}

/// Probes every endpoint in turn, adding each result to `progress` as it comes back.
pub fn probe_endpoints(
    targets: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    progress: &Arc<Mutex<Progress<EndpointResult>>>,
    cancel: &AtomicBool,
) {
    if let Ok(mut p) = progress.lock() {
        p.total = targets.len();
    }
    for (i, (method, url)) in targets.into_iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let send = probe_method(&method);
        let mut h = headers.clone();
        h.push(("Origin".into(), PROBE_ORIGIN.into()));
        if send == "OPTIONS" {
            h.push((
                "Access-Control-Request-Method".into(),
                method.to_ascii_uppercase(),
            ));
        }
        let reply = request(send, &url, &h, None, Duration::from_secs(15));
        let findings = match &reply {
            Ok(r) => check_response(&url, r),
            Err(e) => vec![Finding::new(Severity::Info, "No response", e.clone())],
        };
        if let Ok(mut p) = progress.lock() {
            p.done_count = i + 1;
            p.rows.push(EndpointResult {
                method: send.to_string(),
                url,
                reply,
                findings,
            });
        }
    }
}

// ---------------------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RateHit {
    /// 1-based, in the order requests were sent.
    pub n: usize,
    pub status: Option<u16>,
    pub ms: u128,
    pub error: Option<String>,
    /// Rate-limit headers in the response (RateLimit-*, X-RateLimit-*, Retry-After).
    pub limit_headers: Vec<(String, String)>,
}

pub const MAX_RATE_REQUESTS: usize = 1000;
pub const MAX_RATE_WORKERS: usize = 20;

/// Sends `count` requests from `workers` threads at once, as fast as they come back.
#[allow(clippy::too_many_arguments)]
pub fn rate_test(
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
    count: usize,
    workers: usize,
    rotate_ip: bool,
    progress: &Arc<Mutex<Progress<RateHit>>>,
    cancel: &AtomicBool,
) {
    let count = count.clamp(1, MAX_RATE_REQUESTS);
    let workers = workers.clamp(1, MAX_RATE_WORKERS).min(count);
    if let Ok(mut p) = progress.lock() {
        p.total = count;
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let n = next.fetch_add(1, Ordering::Relaxed) + 1;
                    if n > count {
                        return;
                    }
                    let started = Instant::now();
                    // Spoof a new address each request, to see whether a per-IP limit is bypassed.
                    let mut h = headers.clone();
                    if rotate_ip {
                        let ip = format!(
                            "{}.{}.{}.{}",
                            10 + n % 200,
                            (n / 7) % 256,
                            (n / 13) % 256,
                            1 + n % 254
                        );
                        for name in ["X-Forwarded-For", "X-Real-IP", "X-Client-IP", "Forwarded"] {
                            let v = if name == "Forwarded" {
                                format!("for={ip}")
                            } else {
                                ip.clone()
                            };
                            h.push((name.to_string(), v));
                        }
                    }
                    let hit = match request(
                        &method,
                        &url,
                        &h,
                        body.as_deref(),
                        Duration::from_secs(20),
                    ) {
                        Ok(r) => RateHit {
                            n,
                            status: Some(r.status),
                            ms: r.ms,
                            error: None,
                            limit_headers: r
                                .headers
                                .iter()
                                .filter(|(k, _)| k.contains("ratelimit") || k == "retry-after")
                                .cloned()
                                .collect(),
                        },
                        Err(e) => RateHit {
                            n,
                            status: None,
                            ms: started.elapsed().as_millis(),
                            error: Some(e),
                            limit_headers: Vec::new(),
                        },
                    };
                    if let Ok(mut p) = progress.lock() {
                        p.done_count += 1;
                        p.rows.push(hit);
                    }
                }
            });
        }
    });
    if let Ok(mut p) = progress.lock() {
        p.rows.sort_by_key(|h| h.n);
    }
}

/// What a rate test showed.
#[derive(Debug, Clone, PartialEq)]
pub struct RateSummary {
    pub sent: usize,
    /// Status code (0 for no response) and how many times it came back.
    pub statuses: BTreeMap<u16, usize>,
    /// The first request answered 429 Too Many Requests.
    pub first_limited: Option<usize>,
    pub retry_after: Option<String>,
    /// The rate-limit headers of the first response that had any.
    pub limit_headers: Vec<(String, String)>,
    pub avg_ms: u128,
    pub max_ms: u128,
    pub verdict: Finding,
}

pub fn summarize_rate(hits: &[RateHit]) -> RateSummary {
    let mut statuses = BTreeMap::new();
    for h in hits {
        *statuses.entry(h.status.unwrap_or(0)).or_insert(0) += 1;
    }
    let first_limited = hits
        .iter()
        .filter(|h| h.status == Some(429))
        .map(|h| h.n)
        .min();
    let retry_after = hits
        .iter()
        .flat_map(|h| h.limit_headers.iter())
        .find(|(k, _)| k == "retry-after")
        .map(|(_, v)| v.clone());
    let limit_headers = hits
        .iter()
        .find(|h| !h.limit_headers.is_empty())
        .map(|h| h.limit_headers.clone())
        .unwrap_or_default();
    let answered: Vec<_> = hits.iter().filter(|h| h.status.is_some()).collect();
    let avg_ms = if answered.is_empty() {
        0
    } else {
        answered.iter().map(|h| h.ms).sum::<u128>() / answered.len() as u128
    };
    let max_ms = answered.iter().map(|h| h.ms).max().unwrap_or(0);
    let failed = statuses.get(&0).copied().unwrap_or(0);
    let errors: usize = statuses
        .iter()
        .filter(|(s, _)| **s >= 500)
        .map(|(_, n)| n)
        .sum();
    let sent = hits.len();
    let verdict = if let Some(n) = first_limited {
        Finding::new(
            Severity::Info,
            format!("Rate limited after {} requests", n - 1),
            "The server answered 429 Too Many Requests, so bursts are being limited.",
        )
    } else if sent > 0 && failed == sent {
        Finding::new(
            Severity::Info,
            "No responses",
            "Nothing came back. Is the server running at that address?",
        )
    } else if errors + failed > sent / 10 && sent >= 10 {
        Finding::new(
            Severity::High,
            "Server failed under load",
            format!(
                "{} of {sent} requests failed or got a 5xx, and none was limited. A burst like this could take it down: add a rate limit.",
                errors + failed
            ),
        )
    } else if !limit_headers.is_empty() {
        Finding::new(
            Severity::Low,
            format!("Not limited within {sent} requests"),
            "It sends rate-limit headers, but the limit is higher than this test went. Check it fits the endpoint (logins need a low one).",
        )
    } else {
        Finding::new(
            Severity::Medium,
            format!("No rate limit seen in {sent} requests"),
            "Every request was served. Logins, sign-ups, password resets and costly endpoints need a limit per client.",
        )
    };
    RateSummary {
        sent,
        statuses,
        first_limited,
        retry_after,
        limit_headers,
        avg_ms,
        max_ms,
        verdict,
    }
}

// ---------------------------------------------------------------------------------------
// SQL injection
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ParamPlace {
    /// In the URL's query string, sent with GET.
    #[default]
    Query,
    /// A `{name}` segment of the URL's path, sent with GET.
    Path,
    /// A field of a JSON body, sent with POST.
    Json,
    /// A form field (application/x-www-form-urlencoded), sent with POST.
    Form,
    /// A request header, sent with GET.
    Header,
    /// A single cookie (Cookie: name=value), sent with GET.
    Cookie,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    Baseline,
    Error,
    BoolTrue,
    BoolFalse,
    Time,
    /// A NoSQL operator object ({"$ne": null}) in place of a value.
    NoSql,
}

#[derive(Debug, Clone)]
pub struct SqlProbe {
    /// Where the value went: "query id", "json email", "header User-Agent".
    pub point: String,
    pub kind: ProbeKind,
    pub payload: String,
    pub reply: Result<Reply, String>,
    /// A database error message in the response, when there is one.
    pub sql_error: Option<String>,
    /// For a [`ProbeKind::Time`] probe that came back slow: whether a second send was slow
    /// too (a real injected delay, not a one-off hiccup). Meaningless for other kinds.
    pub confirmed: bool,
}

/// What SQL/NoSQL injection probes send for a value: the original value with each
/// payload after it. `evasion` adds comment, case and encoding variants that slip past
/// naive filters; NoSQL operator objects are added only for JSON bodies.
pub fn sql_payloads(value: &str, place: ParamPlace, evasion: bool) -> Vec<(ProbeKind, String)> {
    use ProbeKind::*;
    let v = value;
    let numeric = !v.is_empty() && v.chars().all(|c| c.is_ascii_digit());
    let mut p = vec![(Baseline, v.to_string())];

    // Error-based: break out of a string or number context several ways.
    for q in ["'", "\"", "')", "\")", "';", "`", "\\"] {
        p.push((Error, format!("{v}{q}")));
    }

    // Boolean-based, string context, with a few comment styles.
    p.push((BoolTrue, format!("{v}' AND '1'='1")));
    p.push((BoolFalse, format!("{v}' AND '1'='2")));
    p.push((BoolTrue, format!("{v}' AND '1'='1'-- -")));
    p.push((BoolFalse, format!("{v}' AND '1'='2'-- -")));
    p.push((BoolTrue, format!("{v}\" AND \"1\"=\"1")));
    p.push((BoolFalse, format!("{v}\" AND \"1\"=\"2")));
    if numeric {
        p.push((BoolTrue, format!("{v} AND 1=1")));
        p.push((BoolFalse, format!("{v} AND 1=2")));
        p.push((BoolTrue, format!("{v}) AND (1=1")));
        p.push((BoolFalse, format!("{v}) AND (1=2")));
    }

    // Time-based, one per common database.
    p.push((Time, format!("{v}' AND SLEEP({SLEEP_S})-- -"))); // MySQL
    p.push((Time, format!("{v}' RLIKE SLEEP({SLEEP_S})-- -"))); // MySQL, no space after AND
    p.push((
        Time,
        format!("{v}' AND (SELECT 1 FROM PG_SLEEP({SLEEP_S}))-- -"),
    )); // PostgreSQL
    p.push((Time, format!("{v}'; WAITFOR DELAY '0:0:{SLEEP_S}'-- -"))); // SQL Server
    p.push((
        Time,
        format!("{v}' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',{SLEEP_S})-- -"),
    )); // Oracle
    p.push((Time, format!("{v}' AND RANDOMBLOB({SLEEP_S}00000000)-- -"))); // SQLite (heavy query)
    if numeric {
        p.push((Time, format!("{v} AND SLEEP({SLEEP_S})")));
        p.push((Time, format!("{v};SELECT PG_SLEEP({SLEEP_S})")));
    }

    if evasion {
        // Filter-dodging: inline comments, mixed case, whitespace and encoding tricks.
        p.push((Error, format!("{v}%EF%BC%87"))); // fullwidth apostrophe
        p.push((Error, format!("{v}%2527"))); // double-URL-encoded quote
        p.push((Error, format!("{v}%bf%27"))); // GBK multibyte quote
        p.push((BoolTrue, format!("{v}'/**/AnD/**/'1'/**/=/**/'1")));
        p.push((BoolFalse, format!("{v}'/**/AnD/**/'1'/**/=/**/'2")));
        p.push((BoolTrue, format!("{v}'%0aAND%0a'1'='1")));
        p.push((BoolFalse, format!("{v}'%0aAND%0a'1'='2")));
        p.push((Time, format!("{v}'/**/AND/**/SLEEP({SLEEP_S})-- -")));
        p.push((Time, format!("{v}'%2bSLEEP({SLEEP_S})%2b'"))); // + concatenation
        p.push((Time, format!("{v}'||pg_sleep({SLEEP_S})--"))); // PostgreSQL concat
    }

    // NoSQL operator injection: only where a value can become an object (JSON bodies).
    if place == ParamPlace::Json {
        for op in [
            r#"{"$ne":null}"#,
            r#"{"$gt":""}"#,
            r#"{"$regex":".*"}"#,
            r#"{"$ne":"zqnotreal"}"#,
        ] {
            p.push((NoSql, format!("{RAW_JSON}{op}")));
        }
    }
    p
}

/// A value that stands for a raw JSON fragment rather than a string (a NoSQL operator).
pub(crate) const RAW_JSON: &str = "\u{1}json:";

/// A JSON value for a field: the raw fragment after the marker, else a plain string.
fn json_value(value: &str) -> serde_json::Value {
    match value.strip_prefix(RAW_JSON) {
        Some(raw) => serde_json::from_str(raw).unwrap_or_else(|_| raw.into()),
        None => value.into(),
    }
}

/// How long the time probes ask the database to wait.
pub const SLEEP_S: u64 = 4;

/// A database's error message in a response.
pub fn sql_error_in(body: &str) -> Option<String> {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    let re = PATTERN.get_or_init(|| {
        Regex::new(r#"(?i)(you have an error in your sql syntax|warning: mysql|mysql_fetch|mysqli_|MariaDB server version|unclosed quotation mark|quoted string not properly terminated|ORA-\d{5}|PostgreSQL.{0,40}ERROR|pg_query\(|PSQLException|syntax error at or near|unterminated quoted string|SQLite3?::|sqlite3\.OperationalError|SQLITE_ERROR|near "[^"]*": syntax error|SQLSTATE\[|Microsoft OLE DB|ODBC SQL Server Driver|SqlException|System\.Data\.SqlClient|JDBC|Hibernate.{0,20}Exception|DB2 SQL error|Sequelize\w*Error|QueryFailedError|PrismaClient\w*Error|ER_PARSE_ERROR|ER_BAD_FIELD_ERROR|Cassandra\w*Exception|SyntaxException:|Npgsql\.|MongoError|MongoServerError|BSONError|CouchDB|org\.hibernate|OLE DB provider|Conversion failed when converting|Incorrect syntax near|Unknown column '[^']*' in|supplied argument is not a valid)"#).unwrap()
    });
    re.find(body).map(|m| m.as_str().to_string())
}

/// The URL with `param` set to `value` in its query string, added when it isn't there.
pub fn with_query_param(url: &str, param: &str, value: &str) -> String {
    let (base, fragment) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let (path, query) = base.split_once('?').unwrap_or((base, ""));
    let encoded = encode(value);
    let mut found = false;
    let mut parts: Vec<String> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let key = p.split('=').next().unwrap_or("");
            if key == param && !found {
                found = true;
                format!("{param}={encoded}")
            } else {
                p.to_string()
            }
        })
        .collect();
    if !found {
        parts.push(format!("{param}={encoded}"));
    }
    let mut out = format!("{path}?{}", parts.join("&"));
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// The value of `param` in the URL's query string.
pub fn query_param(url: &str, param: &str) -> Option<String> {
    let query = url.split('#').next()?.split_once('?')?.1;
    query.split('&').find_map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (k == param).then(|| decode(v))
    })
}

/// The names of the parameters in the URL's query string.
pub fn query_params(url: &str) -> Vec<String> {
    let Some(query) = url
        .split('#')
        .next()
        .and_then(|u| u.split_once('?'))
        .map(|(_, q)| q)
    else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split('=').next().unwrap_or("").to_string())
        .collect()
}

pub(crate) fn encode(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub(crate) fn decode(v: &str) -> String {
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(b) => {
                        out.push(b);
                        i += 3;
                        continue;
                    }
                    None => out.push(b'%'),
                }
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Sends `value` in `param` as `place` says.
/// Where a probe's value goes: a URL and one parameter in it or in its body.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ParamTarget {
    /// For `ParamPlace::Path`, the URL keeps `{param}` where the value goes.
    pub url: String,
    pub place: ParamPlace,
    pub param: String,
    /// The parameter's ordinary value, which probes add to.
    pub value: String,
    /// For a JSON body: the rest of the body (an example from the project), with the
    /// parameter set in it. Without one the body is just the parameter.
    pub body: Option<String>,
}

impl ParamTarget {
    /// The method, URL and body that carry `value`.
    pub fn request_for(&self, value: &str) -> (&'static str, String, Option<String>) {
        match self.place {
            ParamPlace::Query => ("GET", with_query_param(&self.url, &self.param, value), None),
            ParamPlace::Path => (
                "GET",
                self.url
                    .replace(&format!("{{{}}}", self.param), &encode(value)),
                None,
            ),
            ParamPlace::Json => {
                let mut body = self
                    .body
                    .as_deref()
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                    .filter(|v| v.is_object())
                    .unwrap_or_else(|| serde_json::json!({}));
                body[self.param.as_str()] = json_value(value);
                ("POST", self.url.clone(), Some(body.to_string()))
            }
            ParamPlace::Form => (
                "POST",
                self.url.clone(),
                Some(format!("{}={}", encode(&self.param), encode(value))),
            ),
            // The value goes in a header or cookie; send_param adds it. The URL is a
            // plain GET to the same place.
            ParamPlace::Header | ParamPlace::Cookie => ("GET", self.url.clone(), None),
        }
    }

    /// A GET URL to this target's page, with its parameter at the ordinary value: the
    /// request a header or cookie probe is sent alongside.
    pub fn base_get_url(&self) -> String {
        match self.place {
            ParamPlace::Query => with_query_param(&self.url, &self.param, &self.value),
            ParamPlace::Path => self
                .url
                .replace(&format!("{{{}}}", self.param), &encode(&self.value)),
            _ => self.url.clone(),
        }
    }

    /// The request for `value` in one line, as the preview shows it.
    pub fn describe(&self, value: &str) -> String {
        let shown = value.strip_prefix(RAW_JSON).unwrap_or(value);
        match self.place {
            ParamPlace::Header => format!("GET {}   [{}: {shown}]", self.url, self.param),
            ParamPlace::Cookie => format!("GET {}   [Cookie: {}={shown}]", self.url, self.param),
            _ => match self.request_for(value) {
                (m, url, Some(body)) => format!("{m} {url}  {body}"),
                (m, url, None) => format!("{m} {url}"),
            },
        }
    }

    pub fn ready(&self) -> bool {
        (self.url.starts_with("http://") || self.url.starts_with("https://"))
            && !self.param.trim().is_empty()
            && (self.place != ParamPlace::Path || self.url.contains(&format!("{{{}}}", self.param)))
    }
}

/// Headers worth trying a payload in: many apps log or reflect them, or trust them in a
/// query (the IP ones).
pub const INJECT_HEADERS: &[&str] = &[
    "User-Agent",
    "Referer",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Real-IP",
    "X-Api-Version",
];

/// An ordinary value for one of those headers, which a probe adds to.
fn default_header_value(name: &str, origin: &str) -> String {
    match name {
        "User-Agent" => "Mozilla/5.0".to_string(),
        "Referer" => format!("{origin}/"),
        n if n.eq_ignore_ascii_case("x-forwarded-for")
            || n.eq_ignore_ascii_case("x-real-ip")
            || n.eq_ignore_ascii_case("x-forwarded-host") =>
        {
            if name.eq_ignore_ascii_case("x-forwarded-host") {
                origin
                    .split("://")
                    .nth(1)
                    .unwrap_or("localhost")
                    .to_string()
            } else {
                "127.0.0.1".to_string()
            }
        }
        _ => "1".to_string(),
    }
}

/// A short name for an insertion point: "query id", "header User-Agent".
fn point_label(t: &ParamTarget) -> String {
    let place = match t.place {
        ParamPlace::Query => "query",
        ParamPlace::Path => "path",
        ParamPlace::Json => "json",
        ParamPlace::Form => "form",
        ParamPlace::Header => "header",
        ParamPlace::Cookie => "cookie",
    };
    format!("{place} {}", t.param)
}

/// Every place a request lets a value in: the chosen target, and (when `fan_out`) the
/// URL's other query parameters, the other JSON body fields, and common headers.
pub fn insertion_points(target: &ParamTarget, fan_out: bool) -> Vec<(String, ParamTarget)> {
    let mut pts = vec![(point_label(target), target.clone())];
    if !fan_out {
        return pts;
    }
    // Other query parameters on the URL.
    for name in query_params(&target.url) {
        if target.place == ParamPlace::Query && name == target.param {
            continue;
        }
        let value = query_param(&target.url, &name).unwrap_or_default();
        pts.push((
            format!("query {name}"),
            ParamTarget {
                url: target.url.clone(),
                place: ParamPlace::Query,
                param: name,
                value,
                body: None,
            },
        ));
    }
    // Other fields of a JSON body.
    if target.place == ParamPlace::Json
        && let Some(obj) = target
            .body
            .as_deref()
            .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
        && let Some(o) = obj.as_object()
    {
        for (k, val) in o {
            if *k == target.param {
                continue;
            }
            let value = val
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| val.to_string());
            pts.push((
                format!("json {k}"),
                ParamTarget {
                    url: target.url.clone(),
                    place: ParamPlace::Json,
                    param: k.clone(),
                    value,
                    body: target.body.clone(),
                },
            ));
        }
    }
    // Common headers, sent with a GET to the target's page.
    let get_url = target.base_get_url();
    let origin = {
        let scheme = get_url.split("://").next().unwrap_or("http");
        let host = get_url
            .split("://")
            .nth(1)
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("");
        format!("{scheme}://{host}")
    };
    for h in INJECT_HEADERS {
        pts.push((
            format!("header {h}"),
            ParamTarget {
                url: get_url.clone(),
                place: ParamPlace::Header,
                param: h.to_string(),
                value: default_header_value(h, &origin),
                body: None,
            },
        ));
    }
    pts
}

pub(crate) fn send_param(
    t: &ParamTarget,
    value: &str,
    headers: &[(String, String)],
) -> Result<Reply, String> {
    let timeout = Duration::from_secs(SLEEP_S * 3 + 10);
    let (method, url, body) = t.request_for(value);
    let mut h = headers.to_vec();
    match t.place {
        ParamPlace::Json => h.push(("Content-Type".into(), "application/json".into())),
        ParamPlace::Form => h.push((
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )),
        // Set the chosen header to the payload; drop an existing one of the same name.
        ParamPlace::Header => {
            h.retain(|(k, _)| !k.eq_ignore_ascii_case(&t.param));
            h.push((t.param.clone(), value.to_string()));
        }
        ParamPlace::Cookie => h.push(("Cookie".into(), format!("{}={value}", t.param))),
        ParamPlace::Query | ParamPlace::Path => {}
    }
    request(method, &url, &h, body.as_deref(), timeout)
}

/// How a SQL injection run is set up.
#[derive(Debug, Clone)]
pub struct SqliConfig {
    pub target: ParamTarget,
    pub headers: Vec<(String, String)>,
    /// Also probe the URL's other parameters, JSON fields and common headers.
    pub fan_out: bool,
    /// Add filter-dodging payload variants.
    pub evasion: bool,
}

pub fn sql_probe(cfg: SqliConfig, progress: &Arc<Mutex<Progress<SqlProbe>>>, cancel: &AtomicBool) {
    let points = insertion_points(&cfg.target, cfg.fan_out);
    let total: usize = points
        .iter()
        .map(|(_, t)| sql_payloads(&t.value, t.place, cfg.evasion).len())
        .sum();
    if let Ok(mut p) = progress.lock() {
        p.total = total;
    }
    'outer: for (label, t) in points {
        // The baseline for this point, to judge whether a time probe is genuinely slow.
        let mut base_ms: Option<u128> = None;
        for (kind, payload) in sql_payloads(&t.value, t.place, cfg.evasion) {
            if cancel.load(Ordering::Relaxed) {
                break 'outer;
            }
            let reply = send_param(&t, &payload, &cfg.headers);
            if kind == ProbeKind::Baseline
                && let Ok(r) = &reply
            {
                base_ms = Some(r.ms);
            }
            let sql_error = reply.as_ref().ok().and_then(|r| sql_error_in(&r.body));
            // A slow time probe is re-sent once: a real injected delay repeats, a one-off
            // server hiccup usually doesn't. Only a confirmed delay becomes a finding.
            let confirmed = kind == ProbeKind::Time
                && reply
                    .as_ref()
                    .is_ok_and(|r| r.ms >= base_ms.unwrap_or(0) + SLEEP_S as u128 * 1000 - 500)
                && !cancel.load(Ordering::Relaxed)
                && send_param(&t, &payload, &cfg.headers)
                    .is_ok_and(|r| r.ms >= base_ms.unwrap_or(0) + SLEEP_S as u128 * 1000 - 500);
            if let Ok(mut p) = progress.lock() {
                p.done_count += 1;
                p.rows.push(SqlProbe {
                    point: label.clone(),
                    kind,
                    payload,
                    reply,
                    sql_error,
                    confirmed,
                });
            }
        }
    }
}

pub(crate) fn similar(a: &Reply, b: &Reply) -> bool {
    let (la, lb) = (a.body.len() as i64, b.body.len() as i64);
    a.status == b.status && ((la - lb).abs() <= 20 || (la - lb).abs() * 100 <= la.max(lb) * 3)
}

/// Distinctive values in a body that would identify one user's record: emails, UUIDs, long
/// opaque ids and long quoted values. Two users reading their *own* record at the same URL get
/// replies that look [`similar`] (same shape, close length) but share none of these values;
/// one user reading *another's* record echoes them. Used to tell real IDOR from a same-URL
/// self-record read.
pub(crate) fn identifying_values(body: &str) -> Vec<String> {
    static TOKEN: OnceLock<Regex> = OnceLock::new();
    static QUOTED: OnceLock<Regex> = OnceLock::new();
    let token = TOKEN.get_or_init(|| {
        Regex::new(
            r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b|\b[A-Za-z0-9_\-]{16,}\b",
        )
        .unwrap()
    });
    let quoted = QUOTED.get_or_init(|| Regex::new(r#""([^"\\]{6,80})""#).unwrap());
    let mut vals: Vec<String> = token
        .find_iter(body)
        .map(|m| m.as_str().to_string())
        .collect();
    for c in quoted.captures_iter(body) {
        let v = &c[1];
        // Keep only values distinctive enough to belong to one record: long, or carrying a
        // digit (emails, ids, card/phone numbers, dates). Skip short generic words so a shared
        // "active" or a field name can't masquerade as a shared record.
        if v.len() >= 12 || v.bytes().any(|b| b.is_ascii_digit()) {
            vals.push(v.to_string());
        }
    }
    vals.retain(|v| v.len() >= 6);
    vals.sort();
    vals.dedup();
    vals.truncate(50);
    vals
}

/// Whether `b` looks like it served the same record as `a`: byte-identical non-empty bodies, or
/// `a` carried distinctive [`identifying_values`] and `b` echoes at least one. False when the
/// two merely share a shape (the self-record case), so it will not call a self-read an IDOR.
pub(crate) fn same_record(a: &Reply, b: &Reply) -> bool {
    if !a.body.is_empty() && a.body == b.body {
        return true;
    }
    let vals = identifying_values(&a.body);
    !vals.is_empty() && vals.iter().any(|v| b.body.contains(v.as_str()))
}

/// What the SQL injection probes show, worst first; empty when nothing gave it away.
/// Probes are grouped by the insertion point they were sent to.
pub fn sql_verdict(probes: &[SqlProbe]) -> Vec<Finding> {
    let mut order: Vec<&str> = Vec::new();
    for p in probes {
        if !order.contains(&p.point.as_str()) {
            order.push(&p.point);
        }
    }
    let annotate = order.len() > 1;
    let mut out = Vec::new();
    for point in order {
        let group: Vec<&SqlProbe> = probes.iter().filter(|p| p.point == point).collect();
        for mut f in verdict_for_point(&group) {
            if annotate {
                f.detail = format!("[in {point}] {}", f.detail);
            }
            out.push(f);
        }
    }
    if out.is_empty()
        && probes
            .iter()
            .all(|p| p.kind != ProbeKind::Baseline || p.reply.is_err())
    {
        return vec![Finding::new(
            Severity::Info,
            "No baseline response",
            "The request with the original value didn't come back, so nothing could be compared.",
        )];
    }
    out
}

/// The findings for one insertion point's probes.
fn verdict_for_point(probes: &[&SqlProbe]) -> Vec<Finding> {
    use Severity::*;
    let mut f = Vec::new();
    let Some(base) = probes
        .iter()
        .find(|p| p.kind == ProbeKind::Baseline)
        .and_then(|p| p.reply.as_ref().ok())
    else {
        return f;
    };
    let base_error = sql_error_in(&base.body);
    for p in probes.iter().filter(|p| p.kind != ProbeKind::Baseline) {
        if let (Some(e), None) = (&p.sql_error, &base_error) {
            f.push(Finding::new(
                High,
                "Database error from a quote",
                format!(
                    "Sending {} brought back \"{e}\": the value reaches the SQL text unescaped.",
                    p.payload
                ),
            ));
            break;
        }
    }
    if f.is_empty()
        && let Some(p) = probes.iter().find(|p| {
            p.kind == ProbeKind::Error
                && p.reply.as_ref().is_ok_and(|r| r.status >= 500)
                && base.status < 500
        })
    {
        f.push(Finding::new(Medium, "Server error from a quote", format!("{} made the server fail with {}, while the plain value didn't. Check how the value reaches the database.", p.payload, p.reply.as_ref().map(|r| r.status).unwrap_or(0))));
    }
    // Pairs of true and false conditions, in the order they were sent.
    let trues: Vec<&&SqlProbe> = probes
        .iter()
        .filter(|p| p.kind == ProbeKind::BoolTrue)
        .collect();
    let falses: Vec<&&SqlProbe> = probes
        .iter()
        .filter(|p| p.kind == ProbeKind::BoolFalse)
        .collect();
    for (t, fa) in trues.iter().zip(falses.iter()) {
        if let (Ok(tr), Ok(fr)) = (&t.reply, &fa.reply)
            && similar(tr, base)
            && !similar(fr, base)
            && tr.status < 500
            && fr.status < 500
        {
            f.push(Finding::new(High, "Boolean-based SQL injection", format!("{} answered like the plain value and {} didn't: the condition ran in the query.", t.payload, fa.payload)));
            break;
        }
    }
    let slow_ms = base.ms + (SLEEP_S as u128 * 1000) - 500;
    if let Some(p) = probes.iter().find(|p| {
        p.kind == ProbeKind::Time && p.confirmed && p.reply.as_ref().is_ok_and(|r| r.ms >= slow_ms)
    }) {
        f.push(Finding::new(
            High,
            "Time-based SQL injection",
            format!(
                "{} took {} ms against {} ms for the plain value: the database ran the delay.",
                p.payload,
                p.reply.as_ref().map(|r| r.ms).unwrap_or(0),
                base.ms
            ),
        ));
    }
    // NoSQL operator injection: an operator object was accepted where a value was meant.
    for p in probes.iter().filter(|p| p.kind == ProbeKind::NoSql) {
        let Ok(r) = &p.reply else { continue };
        let shown = p.payload.strip_prefix(RAW_JSON).unwrap_or(&p.payload);
        if (200..300).contains(&r.status) && base.status >= 300 {
            f.push(Finding::new(High, "NoSQL operator injection", format!("Setting the field to {shown} was accepted ({}) while the plain value got {}: an operator object changes the query, which bypasses filters and logins. Reject objects where a value is expected.", r.status, base.status)));
            break;
        }
        if (200..300).contains(&r.status)
            && !similar(r, base)
            && r.body.len() > base.body.len() * 13 / 10
        {
            f.push(Finding::new(Medium, "NoSQL operator changes the result", format!("Setting the field to {shown} returned more than the plain value ({} vs {} bytes): the operator reached the query. Reject objects where a value is expected.", r.body.len(), base.body.len())));
            break;
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("alcatrace-sec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // Test secrets are put together at run time, so this file has no string that looks
    // like a real key to a secret scanner.
    fn fake(prefix: &str, body: &str, n: usize) -> String {
        format!("{prefix}{}", body.repeat(n))
    }

    #[test]
    fn job_records_its_run_time_not_time_since_spawn() {
        // The "Done · Xs" line must show how long the work took, and stay put after it
        // finishes — not keep climbing with wall-clock time while the panel is open.
        let job: Job<()> = Job::spawn(|p, _| {
            std::thread::sleep(Duration::from_millis(20));
            if let Ok(mut p) = p.lock() {
                p.done_count = 1;
            }
        });
        while !job.finished() {
            std::thread::sleep(Duration::from_millis(5));
        }
        let at_finish = job
            .progress
            .lock()
            .unwrap()
            .elapsed
            .expect("elapsed set on finish");
        // Let real time pass well past the work's own duration.
        std::thread::sleep(Duration::from_millis(80));
        let later = job.progress.lock().unwrap().elapsed.unwrap();
        assert_eq!(
            at_finish, later,
            "reported duration must not grow after the job finishes"
        );
        assert!(
            later >= Duration::from_millis(20),
            "should include the work time: {later:?}"
        );
        assert!(
            later < Duration::from_millis(80),
            "should not include time after finish: {later:?}"
        );
    }

    #[test]
    fn endpoint_targets_fill_in_path_parameters() {
        let t = endpoint_targets(
            "http://localhost:8080/",
            "/\nPOST /api/users/{id}\nhttps://example.org/x\n/items/:id\n/",
            [(
                "GET".to_string(),
                "http://localhost:8080/items/1".to_string(),
            )],
        );
        assert_eq!(
            t,
            [
                ("GET".to_string(), "http://localhost:8080/".to_string()),
                (
                    "POST".to_string(),
                    "http://localhost:8080/api/users/1".to_string()
                ),
                ("GET".to_string(), "https://example.org/x".to_string()),
                (
                    "GET".to_string(),
                    "http://localhost:8080/items/1".to_string()
                ),
            ]
        );
    }

    #[test]
    fn redact_masks_personal_and_secret_data() {
        let body = r#"{"email":"jane.doe@example.com","password":"hunter2","card":"4111 1111 1111 1111","token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcDEF123signature"}"#;
        let out = redact(body);
        assert!(
            !out.contains("jane.doe@example.com"),
            "email local part leaked: {out}"
        );
        assert!(
            out.contains("***@example.com"),
            "domain should remain: {out}"
        );
        assert!(!out.contains("hunter2"), "password leaked: {out}");
        assert!(
            !out.contains("4111 1111 1111 1111"),
            "card number leaked: {out}"
        );
        assert!(!out.contains("signature"), "jwt leaked: {out}");
        // Ordinary numbers and words are left alone.
        let plain = redact(r#"{"count":42,"status":"ok","name":"orders"}"#);
        assert!(
            plain.contains("42") && plain.contains("orders"),
            "over-masked: {plain}"
        );
    }

    #[test]
    fn evidence_caps_the_body() {
        let reply = Reply {
            status: 200,
            ms: 3,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-internal".into(), "secret-infra".into()),
            ],
            body: "A".repeat(EVIDENCE_MAX * 2),
            truncated: false,
        };
        let ev = Evidence::capture(&reply);
        assert_eq!(ev.body.len(), EVIDENCE_MAX);
        assert!(ev.truncated());
        assert_eq!(ev.bytes, EVIDENCE_MAX * 2);
        // Only notable headers are kept.
        assert!(ev.headers.iter().any(|(k, _)| k == "content-type"));
        assert!(!ev.headers.iter().any(|(k, _)| k == "x-internal"));
    }

    #[test]
    fn secrets_are_found_and_masked() {
        let aws = fake("AKIA", "QWERTYUI", 2);
        let gh = fake("ghp_", "a1B2c3D4e5", 4);
        let text = format!(
            "let key = \"{aws}\";\nconst token = \"{gh}\";\nDATABASE_URL=postgres://app:{}@db.internal/app\napi_key = \"{}\"\nconst password = \"passwordInput\";\n",
            "Hunter2Pass", "9f8e7d6c5b4a3210"
        );
        let found = scan_secrets(Path::new("src/config.js"), &text);
        let titles: Vec<_> = found.iter().map(|f| (f.title.as_str(), f.line)).collect();
        assert_eq!(
            titles,
            [
                ("AWS access key ID", 1),
                ("GitHub token", 2),
                ("Database URL with a password", 3),
                ("Hard-coded secret", 4)
            ]
        );
        for f in &found {
            assert!(
                !f.snippet.contains(&aws) && !f.snippet.contains(&gh),
                "{}",
                f.snippet
            );
            assert!(
                !f.snippet.contains("Hunter2Pass") && !f.snippet.contains("9f8e7d6c5b4a3210"),
                "{}",
                f.snippet
            );
            assert!(!f.detail.contains(&aws) && !f.detail.contains(&gh));
        }
        assert!(
            found[0].snippet.contains("AKIA••••••••"),
            "{}",
            found[0].snippet
        );
    }

    #[test]
    fn placeholders_are_not_secrets() {
        let text = "api_key = \"your_api_key_here\"\nsecret: \"${SECRET}\"\ntoken = process.env.TOKEN\npassword = \"xxxxxxxx\"\nDATABASE_URL=postgres://user:password@localhost/db\n";
        assert!(scan_secrets(Path::new("a.py"), text).is_empty());
    }

    #[test]
    fn more_vendor_tokens_are_found() {
        let cases = [
            (
                "STRIPE=sk_test_51Habcdefghijklmnopqrst",
                "Stripe test secret key",
            ),
            (
                "GOOGLE_SECRET=GOCSPX-abcdefghijklmnopqrstuvwxyz12",
                "Google OAuth client secret",
            ),
            (
                "HF_TOKEN=hf_abcdefghijklmnopqrstuvwxyz0123456789",
                "Hugging Face token",
            ),
            (
                "MC=abcdef0123456789abcdef0123456789-us21",
                "Mailchimp API key",
            ),
        ];
        for (line, title) in cases {
            let found = scan_secrets(Path::new(".env.local"), line);
            assert!(
                found.iter().any(|f| f.title == title),
                "{title} not found in {line:?}: {:?}",
                found.iter().map(|f| &f.title).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn a_private_key_is_found() {
        let text = format!("-----BEGIN {} KEY-----\nMIIB\n", "RSA PRIVATE");
        let found = scan_secrets(Path::new("id_rsa"), &text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::High);
    }

    #[test]
    fn risky_code_is_found_by_language() {
        let js = "db.query(\"SELECT * FROM users WHERE id = \" + req.params.id);\nel.innerHTML = userInput;\nconst t = Math.random().toString(36); // session token\n// eval(x) in a comment\nconst ok = eval(code);\nhttps.request({ rejectUnauthorized: false });\n";
        let titles: Vec<_> = scan_code(Path::new("app.js"), js)
            .into_iter()
            .map(|f| (f.title, f.line))
            .collect();
        assert_eq!(
            titles,
            [
                ("SQL query built from strings".to_string(), 1),
                ("HTML set from a value (XSS)".to_string(), 2),
                ("Math.random used for a secret".to_string(), 3),
                ("Code run from a string (eval)".to_string(), 5),
                ("TLS certificate checks turned off".to_string(), 6),
            ]
        );
        let py = "cur.execute(f\"SELECT * FROM t WHERE a = {name}\")\ncur.execute(\"SELECT * FROM t WHERE a = ?\", (name,))\nyaml.load(data)\nyaml.load(data, Loader=yaml.SafeLoader)\nsubprocess.run(cmd, shell=True)\n";
        let titles: Vec<_> = scan_code(Path::new("app.py"), py)
            .into_iter()
            .map(|f| f.line)
            .collect();
        assert_eq!(titles, [1, 3, 5]);
        let sol = "pragma solidity ^0.6.0;\nrequire(tx.origin == owner);\n(bool ok,) = to.call{value: amount}(\"\");\n";
        assert_eq!(scan_code(Path::new("Vault.sol"), sol).len(), 3);
        // A rule for one language doesn't fire on another's files.
        assert!(scan_code(Path::new("notes.md"), "eval(x)").is_empty());
    }

    #[test]
    fn project_files_skip_dependencies_and_binaries() {
        let dir = scratch("walk");
        std::fs::create_dir_all(dir.join("node_modules/x")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("node_modules/x/index.js"), "eval(x)").unwrap();
        std::fs::write(dir.join("src/main.js"), "eval(x)").unwrap();
        std::fs::write(dir.join("package-lock.json"), "{}").unwrap();
        std::fs::write(dir.join("logo.png"), [0u8, 1, 2]).unwrap();
        let files: Vec<_> = project_files(&dir)
            .iter()
            .map(|p| p.strip_prefix(&dir).unwrap().to_path_buf())
            .collect();
        assert_eq!(
            files,
            [PathBuf::from("logo.png"), PathBuf::from("src/main.js")]
        );
        let progress = Arc::new(Mutex::new(Progress::default()));
        scan_files(&dir, &progress, &AtomicBool::new(false), scan_code);
        let p = progress.lock().unwrap();
        assert_eq!((p.total, p.done_count, p.rows.len()), (2, 2, 1));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_target_places_its_value() {
        let t = |url: &str, place, body: Option<&str>| ParamTarget {
            url: url.into(),
            place,
            param: "id".into(),
            value: "1".into(),
            body: body.map(String::from),
        };
        assert_eq!(
            t("http://h/u/{id}/x", ParamPlace::Path, None).request_for("1'"),
            ("GET", "http://h/u/1%27/x".to_string(), None)
        );
        assert_eq!(
            t("http://h/u?id=1", ParamPlace::Query, None).describe("2"),
            "GET http://h/u?id=2"
        );
        let (m, _, body) = t(
            "http://h/u",
            ParamPlace::Json,
            Some("{\"id\": 1, \"name\": \"ada\"}"),
        )
        .request_for("1'");
        assert_eq!(
            (m, body.as_deref()),
            ("POST", Some("{\"id\":\"1'\",\"name\":\"ada\"}"))
        );
        assert!(!t("http://h/u/7", ParamPlace::Path, None).ready());
        assert!(t("http://h/u/{id}", ParamPlace::Path, None).ready());
    }

    #[test]
    fn query_params_are_set_and_read() {
        assert_eq!(
            with_query_param("http://h/u?id=1&x=2", "id", "1'"),
            "http://h/u?id=1%27&x=2"
        );
        assert_eq!(
            with_query_param("http://h/u", "q", "a b"),
            "http://h/u?q=a%20b"
        );
        assert_eq!(
            query_param("http://h/u?id=7&x=a%20b", "x").as_deref(),
            Some("a b")
        );
        assert_eq!(query_params("http://h/u?id=7&x=2#top"), ["id", "x"]);
    }

    fn reply(status: u16, headers: &[(&str, &str)], body: &str) -> Reply {
        Reply {
            status,
            ms: 5,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.into(),
            truncated: false,
        }
    }

    #[test]
    fn responses_are_checked() {
        let bare = reply(
            200,
            &[
                ("content-type", "text/html"),
                ("server", "nginx/1.18.0"),
                ("set-cookie", "sid=1; Path=/"),
            ],
            "<html>",
        );
        let titles: Vec<_> = check_response("https://example.org/", &bare)
            .into_iter()
            .map(|f| f.title)
            .collect();
        for t in [
            "No Strict-Transport-Security header",
            "No Content-Security-Policy",
            "Page can be framed (clickjacking)",
            "server header shows a version",
            "Cookie sid is missing HttpOnly, Secure, SameSite",
        ] {
            assert!(titles.iter().any(|x| x == t), "{t} not in {titles:?}");
        }
        let good = reply(
            200,
            &[
                ("content-type", "text/html"),
                ("strict-transport-security", "max-age=31536000"),
                ("x-content-type-options", "nosniff"),
                (
                    "content-security-policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                ("referrer-policy", "no-referrer"),
                ("permissions-policy", "geolocation=()"),
                ("cross-origin-opener-policy", "same-origin"),
                ("set-cookie", "sid=1; HttpOnly; Secure; SameSite=Lax"),
            ],
            "<html>",
        );
        assert!(check_response("https://example.org/", &good).is_empty());
        let open = reply(
            200,
            &[
                ("x-content-type-options", "nosniff"),
                ("access-control-allow-origin", PROBE_ORIGIN),
                ("access-control-allow-credentials", "true"),
            ],
            "{}",
        );
        let f = check_response("http://localhost:3000/api", &open);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert!(
            check_response("http://api.example.org/", &open)
                .iter()
                .any(|f| f.title == "Served over plain HTTP")
        );
    }

    #[test]
    fn only_safe_methods_are_sent() {
        assert_eq!(probe_method("GET"), "GET");
        assert_eq!(probe_method("ANY"), "GET");
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            assert_eq!(probe_method(m), "OPTIONS");
        }
    }

    /// A server on this computer that answers each request with `answer(n, request line)`.
    fn serve(answer: impl Fn(usize, &str) -> (u16, String, u64) + Send + Sync + 'static) -> String {
        test_server::serve(move |n, r| {
            let (status, body, delay_ms) = answer(n, &format!("{}{}", r.line, r.body));
            test_server::Ans {
                status,
                headers: Vec::new(),
                body,
                delay_ms,
            }
        })
    }

    #[test]
    fn a_rate_limit_is_seen() {
        let url = serve(|n, _| {
            if n > 5 {
                (429, "slow down".into(), 0)
            } else {
                (200, "ok".into(), 0)
            }
        });
        let progress = Arc::new(Mutex::new(Progress::default()));
        rate_test(
            "GET".into(),
            format!("{url}/login"),
            vec![],
            None,
            12,
            1,
            false,
            &progress,
            &AtomicBool::new(false),
        );
        let s = summarize_rate(&progress.lock().unwrap().rows);
        assert_eq!(s.sent, 12);
        assert_eq!(s.first_limited, Some(6));
        assert_eq!(s.verdict.title, "Rate limited after 5 requests");

        let url = serve(|_, _| (200, "ok".into(), 0));
        let progress = Arc::new(Mutex::new(Progress::default()));
        rate_test(
            "GET".into(),
            url,
            vec![],
            None,
            30,
            4,
            false,
            &progress,
            &AtomicBool::new(false),
        );
        let s = summarize_rate(&progress.lock().unwrap().rows);
        assert_eq!((s.sent, s.statuses.get(&200).copied()), (30, Some(30)));
        assert_eq!(s.verdict.severity, Severity::Medium);
    }

    #[test]
    fn rotating_the_address_sidesteps_a_per_ip_limit() {
        use std::collections::HashSet;
        let seen = Arc::new(Mutex::new(HashSet::new()));
        let s2 = seen.clone();
        let url = test_server::serve(move |_, req| {
            let ip = req.header("x-forwarded-for").unwrap_or("none").to_string();
            if s2.lock().unwrap().insert(ip) {
                test_server::Ans::new(200, "ok")
            } else {
                test_server::Ans::new(429, "slow down")
            }
        });
        // No rotation: the same (missing) address, so it is limited after the first.
        let progress = Arc::new(Mutex::new(Progress::default()));
        rate_test(
            "GET".into(),
            url.clone(),
            vec![],
            None,
            6,
            1,
            false,
            &progress,
            &AtomicBool::new(false),
        );
        assert!(
            summarize_rate(&progress.lock().unwrap().rows)
                .first_limited
                .is_some()
        );
        // Rotation: a new address each request, so a per-IP limit never triggers.
        let progress = Arc::new(Mutex::new(Progress::default()));
        rate_test(
            "GET".into(),
            url,
            vec![],
            None,
            6,
            1,
            true,
            &progress,
            &AtomicBool::new(false),
        );
        assert_eq!(
            summarize_rate(&progress.lock().unwrap().rows).first_limited,
            None
        );
    }

    #[test]
    fn sql_injection_is_seen() {
        // Builds its query from the id: a quote breaks it, a false condition finds no row.
        let url = serve(|_, req| {
            let id = req
                .split("id=")
                .nth(1)
                .unwrap_or("")
                .split([' ', '&'])
                .next()
                .unwrap_or("");
            let id = decode(id);
            if id.contains("SLEEP") {
                (200, "{\"user\":\"ada\"}".into(), SLEEP_S * 1000 + 200)
            } else if id.contains("'1'='2") {
                (200, "[]".into(), 0)
            } else if id.matches('\'').count() % 2 == 1 {
                (
                    500,
                    "You have an error in your SQL syntax near ''' at line 1".into(),
                    0,
                )
            } else {
                (
                    200,
                    "{\"user\":\"ada\",\"email\":\"ada@example.org\"}".into(),
                    0,
                )
            }
        });
        let progress = Arc::new(Mutex::new(Progress::default()));
        let target = ParamTarget {
            url: format!("{url}/user?id=1"),
            place: ParamPlace::Query,
            param: "id".into(),
            value: "1".into(),
            body: None,
        };
        sql_probe(
            SqliConfig {
                target,
                headers: vec![],
                fan_out: false,
                evasion: false,
            },
            &progress,
            &AtomicBool::new(false),
        );
        let found: Vec<_> = sql_verdict(&progress.lock().unwrap().rows)
            .into_iter()
            .map(|f| f.title)
            .collect();
        assert_eq!(
            found,
            [
                "Database error from a quote",
                "Boolean-based SQL injection",
                "Time-based SQL injection"
            ]
        );

        let url = serve(|_, _| (200, "{\"user\":\"ada\"}".into(), 0));
        let progress = Arc::new(Mutex::new(Progress::default()));
        let target = ParamTarget {
            url: format!("{url}/user"),
            place: ParamPlace::Json,
            param: "id".into(),
            value: "1".into(),
            body: Some("{\"id\":1,\"name\":\"ada\"}".into()),
        };
        sql_probe(
            SqliConfig {
                target,
                headers: vec![],
                fan_out: false,
                evasion: false,
            },
            &progress,
            &AtomicBool::new(false),
        );
        assert!(sql_verdict(&progress.lock().unwrap().rows).is_empty());
    }

    #[test]
    fn sql_injection_is_found_in_a_header_and_as_nosql() {
        // Only the User-Agent reaches the query unescaped, so fan-out must find it.
        let url = test_server::serve(|_, req| {
            let ua = req.header("user-agent").unwrap_or("");
            if ua.matches('\'').count() % 2 == 1 {
                test_server::Ans::new(500, "You have an error in your SQL syntax near ''")
            } else {
                test_server::Ans::new(200, "ok")
            }
        });
        let progress = Arc::new(Mutex::new(Progress::default()));
        let target = ParamTarget {
            url: format!("{url}/items?id=1"),
            place: ParamPlace::Query,
            param: "id".into(),
            value: "1".into(),
            body: None,
        };
        sql_probe(
            SqliConfig {
                target,
                headers: vec![],
                fan_out: true,
                evasion: false,
            },
            &progress,
            &AtomicBool::new(false),
        );
        let probes = progress.lock().unwrap().rows.clone();
        assert!(probes.iter().any(|p| p.point == "query id"));
        assert!(probes.iter().any(|p| p.point == "header User-Agent"));
        let findings = sql_verdict(&probes);
        assert!(
            findings
                .iter()
                .any(|f| f.title == "Database error from a quote"
                    && f.detail.contains("header User-Agent")),
            "{:?}",
            findings
                .iter()
                .map(|f| (&f.title, &f.detail))
                .collect::<Vec<_>>()
        );

        // NoSQL: an operator object gets in where a plain value is refused.
        let url = test_server::serve(|_, req| {
            if req.body.contains("$ne") || req.body.contains("$gt") || req.body.contains("$regex") {
                test_server::Ans::new(200, "{\"token\":\"abc\"}")
            } else {
                test_server::Ans::new(401, "no")
            }
        });
        let progress = Arc::new(Mutex::new(Progress::default()));
        let target = ParamTarget {
            url: format!("{url}/login"),
            place: ParamPlace::Json,
            param: "password".into(),
            value: "x".into(),
            body: Some("{\"user\":\"ada\",\"password\":\"x\"}".into()),
        };
        sql_probe(
            SqliConfig {
                target,
                headers: vec![],
                fan_out: false,
                evasion: false,
            },
            &progress,
            &AtomicBool::new(false),
        );
        let findings = sql_verdict(&progress.lock().unwrap().rows);
        assert!(
            findings
                .iter()
                .any(|f| f.title == "NoSQL operator injection"),
            "{findings:?}"
        );
    }

    #[test]
    fn endpoints_are_probed_with_safe_methods() {
        let url = serve(|_, req| (200, req.split(' ').next().unwrap_or("").to_string(), 0));
        let progress = Arc::new(Mutex::new(Progress::default()));
        probe_endpoints(
            vec![
                ("GET".into(), format!("{url}/a")),
                ("DELETE".into(), format!("{url}/b")),
            ],
            vec![],
            &progress,
            &AtomicBool::new(false),
        );
        let p = progress.lock().unwrap();
        let sent: Vec<_> = p
            .rows
            .iter()
            .map(|r| r.reply.as_ref().unwrap().body.clone())
            .collect();
        assert_eq!(sent, ["GET", "OPTIONS"]);
    }

    // --- Regression tests for the correctness fixes ---

    #[test]
    fn is_local_reads_the_authority_not_the_raw_string() {
        for u in [
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]:8080",
            "http://10.1.2.3",
            "http://192.168.0.9/app",
            "http://172.16.5.5",
            "http://169.254.1.1",
            "http://api.localhost:4000",
        ] {
            assert!(is_local(u), "{u} should be local");
        }
        for u in [
            "http://evil.example/",
            "http://localhost:x@evil.example/", // userinfo must not pass as host
            "http://localhost.evil.com/",
            "http://8.8.8.8",
            "http://172.32.0.1", // just outside 172.16/12
            "https://example.com",
        ] {
            assert!(!is_local(u), "{u} should not be local");
        }
    }

    #[test]
    fn a_large_body_is_truncated_not_dropped() {
        use test_server::{Ans, serve};
        let url = serve(|_, _| Ans::new(200, "A".repeat(BODY_LIMIT + 4096)));
        let r = request("GET", &url, &[], None, Duration::from_secs(20)).unwrap();
        assert_eq!(r.body.len(), BODY_LIMIT);
        assert!(r.truncated);
    }

    #[test]
    fn same_record_tells_a_self_read_from_an_idor() {
        let a = reply(
            200,
            &[("content-type", "application/json")],
            r#"{"id":"u-1","email":"alice@example.com","name":"Alice"}"#,
        );
        // B reading B's own record at the same URL: same shape, different values.
        let b_self = reply(
            200,
            &[("content-type", "application/json")],
            r#"{"id":"u-2","email":"bob@example.com","name":"Bob"}"#,
        );
        assert!(similar(&a, &b_self), "shapes should look similar");
        assert!(
            !same_record(&a, &b_self),
            "different users are not the same record"
        );
        // B reading A's record: A's distinctive values show up in B's reply.
        let b_reads_a = a.clone();
        assert!(same_record(&a, &b_reads_a));
    }

    #[test]
    fn a_one_off_slow_reply_is_not_called_injection() {
        use std::sync::atomic::AtomicBool as Flag;
        use test_server::{Ans, serve};
        // Delay only the first SLEEP probe ever seen; its confirming re-send is fast.
        static TRIPPED: Flag = Flag::new(false);
        TRIPPED.store(false, Ordering::SeqCst);
        let url = serve(|_, req| {
            let t = req.target();
            if t.contains("SLEEP") && !TRIPPED.swap(true, Ordering::SeqCst) {
                Ans {
                    status: 200,
                    headers: vec![],
                    body: "{}".into(),
                    delay_ms: SLEEP_S * 1000 + 300,
                }
            } else {
                Ans::new(200, "{}")
            }
        });
        let progress = Arc::new(Mutex::new(Progress::default()));
        sql_probe(
            SqliConfig {
                target: ParamTarget {
                    url: format!("{url}/?id=1"),
                    param: "id".into(),
                    value: "1".into(),
                    place: ParamPlace::Query,
                    body: None,
                },
                headers: vec![],
                fan_out: false,
                evasion: false,
            },
            &progress,
            &AtomicBool::new(false),
        );
        let titles: Vec<_> = sql_verdict(&progress.lock().unwrap().rows)
            .into_iter()
            .map(|f| f.title)
            .collect();
        assert!(
            !titles.iter().any(|t| t == "Time-based SQL injection"),
            "a single slow reply must not be reported: {titles:?}"
        );
    }
}

/// A small HTTP server on this computer for the probes' tests. Other crates' tests get it
/// with the `test-server` feature.
#[cfg(any(test, feature = "test-server"))]
pub mod test_server {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// A request: its first line (method, target, version), headers (names in lower case)
    /// and body.
    pub struct Req {
        pub line: String,
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    impl Req {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        }
        /// The target, decoded.
        pub fn target(&self) -> String {
            super::decode(self.line.split(' ').nth(1).unwrap_or(""))
        }
    }

    pub struct Ans {
        pub status: u16,
        pub headers: Vec<(String, String)>,
        pub body: String,
        pub delay_ms: u64,
    }

    impl Ans {
        pub fn new(status: u16, body: impl Into<String>) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: body.into(),
                delay_ms: 0,
            }
        }
        pub fn header(mut self, k: &str, v: &str) -> Self {
            self.headers.push((k.into(), v.into()));
            self
        }
    }

    /// Serves each request with `answer(n, request)`, n counting from 1. Returns its URL.
    pub fn serve(answer: impl Fn(usize, &Req) -> Ans + Send + Sync + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = Arc::new(answer);
        let count = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (answer, count) = (answer.clone(), count.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        return;
                    }
                    let mut headers = Vec::new();
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                        }
                    }
                    let length = headers
                        .iter()
                        .find(|(k, _)| k == "content-length")
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0; length];
                    let _ = reader.read_exact(&mut body);
                    let req = Req {
                        line: line.trim().to_string(),
                        headers,
                        body: String::from_utf8_lossy(&body).into_owned(),
                    };
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                    let ans = answer(n, &req);
                    std::thread::sleep(Duration::from_millis(ans.delay_ms));
                    let mut out = format!(
                        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                        ans.status,
                        ans.body.len()
                    );
                    for (k, v) in &ans.headers {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                    out.push_str("\r\n");
                    out.push_str(&ans.body);
                    let mut stream = stream;
                    let _ = stream.write_all(out.as_bytes());
                });
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }
}
