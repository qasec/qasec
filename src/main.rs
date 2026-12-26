//! `qasec`: the Security Lab's tests from the command line. Each command is one check; the
//! ones that take a while print their progress on stderr and their results on stdout.
//!
//! Exit status: 0 when nothing at LOW or above was found, 1 when something was, 2 when the
//! check could not run.

use clap::{Args, Parser, Subcommand, ValueEnum};
use qasec::security_cves::{self as cves, Status};
use qasec::security_probes::{
    self as probes, AuthFlowConfig, AuthnConfig, AuthzConfig, Check, FlowKind, InjectConfig,
};
use qasec::security_routes::{self as routes, Discovered, RoutesConfig};
use qasec::security_scan::{
    self as scan, Finding, Job, ParamPlace, ParamTarget, Progress, Severity, SqliConfig,
};
use qasec::{api_scan, owasp, security_deps as deps};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "qasec",
    version,
    about = "Security tests for a web app or API: secrets, code, dependencies, CVEs, routes, endpoints, auth, rate limits and injection.",
    after_help = "Exit status: 0 nothing at LOW or above found, 1 findings, 2 the check could not run.\nOnly test servers you own or are allowed to test."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Headers for the commands that send requests.
#[derive(Args)]
struct Http {
    /// A header sent with every request, as "Name: value". Repeat for more.
    #[arg(short = 'H', long = "header", value_name = "NAME: VALUE")]
    headers: Vec<String>,
}

/// The parameter the SQL injection and injection checks probe.
#[derive(Args)]
struct Param {
    /// The request URL. For --in path, put {name} where the value goes.
    url: String,
    /// The parameter to probe.
    #[arg(long)]
    param: String,
    /// Where the parameter goes.
    #[arg(long = "in", value_enum, default_value_t = Place::Query)]
    place: Place,
    /// Its ordinary value (default: the one in the URL for --in query, else 1).
    #[arg(long)]
    value: Option<String>,
    /// For --in json: the rest of the body, with the parameter in it.
    #[arg(long)]
    body: Option<String>,
    /// Probe only this parameter, not the others found alongside it.
    #[arg(long)]
    no_fan_out: bool,
    /// Skip the encoded variants that get past simple filters.
    #[arg(long)]
    no_evasion: bool,
    #[command(flatten)]
    http: Http,
}

#[derive(Clone, Copy, ValueEnum)]
enum Place {
    Query,
    Path,
    Json,
    Form,
    Header,
    Cookie,
}

#[derive(Subcommand)]
enum Command {
    /// Secret keys, tokens and passwords in a project's files, and .env files git doesn't ignore.
    Secrets {
        /// The project folder.
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Code vulnerabilities: injection, unsafe settings and weak crypto in a project's files.
    Code {
        /// The project folder.
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Dependencies with known advisories, from the project's lockfiles (asks OSV).
    Deps {
        /// The project folder.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// The OSV server to ask.
        #[arg(long, default_value = deps::OSV)]
        osv: String,
    },
    /// Widely exploited CVEs, and whether the project uses an affected version.
    Cves {
        /// The project folder.
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Every folder check at once: secrets, code, dependencies and CVEs, each under a heading.
    All {
        /// The project folder.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// The OSV server to ask for the dependency check.
        #[arg(long, default_value = deps::OSV)]
        osv: String,
    },
    /// Find a server's routes from its base URL: API docs, sitemaps, links, scripts, guesses.
    Routes {
        /// The server's base URL.
        base: String,
        /// Pages to read when following links; 0 reads none.
        #[arg(long, default_value_t = 30)]
        crawl: usize,
        /// Don't try common paths.
        #[arg(long)]
        no_guess: bool,
        /// Don't request the routes found to see which exist.
        #[arg(long)]
        no_check: bool,
        /// Also ask the Wayback Machine for the host's archived URLs.
        #[arg(long)]
        archive: bool,
        #[command(flatten)]
        http: Http,
    },
    /// Security headers, CORS, cookies and leaked errors on endpoints. Only GETs are sent;
    /// other methods are asked with OPTIONS, so nothing is changed.
    Endpoints {
        /// The server's base URL.
        base: String,
        /// Paths or URLs to check, e.g. /login or "POST /api/users/{id}". Default: /
        paths: Vec<String>,
        /// Also check the endpoints found in this project folder.
        #[arg(long)]
        project: Option<PathBuf>,
        #[command(flatten)]
        http: Http,
    },
    /// Authentication: signed-out access, forged tokens, JWT flaws, account enumeration, lockout.
    Authn {
        /// A URL that should need signing in.
        #[arg(long)]
        protected: String,
        /// A header that signs in, as "Name: value" (Authorization, Cookie). Repeat for more.
        #[arg(long = "cred", value_name = "NAME: VALUE")]
        creds: Vec<String>,
        /// The login URL, for the enumeration and lockout checks.
        #[arg(long)]
        login_url: Option<String>,
        /// The login body with {user} and {password} where they go. JSON if it starts with {.
        #[arg(long)]
        login_body: Option<String>,
        /// A test account that exists.
        #[arg(long)]
        account: Option<String>,
        /// Wrong passwords to send to that account.
        #[arg(long, default_value_t = 10)]
        failed_logins: usize,
        #[command(flatten)]
        http: Http,
    },
    /// One-time codes (OTP, 2FA, confirmation): whether a wrong code can be tried without end.
    Otp {
        /// The URL where the code is verified.
        url: String,
        /// The POST body, with {code} where the one-time code goes. JSON if it starts with {.
        #[arg(long, default_value = r#"{"otp":"{code}"}"#)]
        body: String,
        /// How many wrong codes to try (capped at 50).
        #[arg(long, default_value_t = 20)]
        attempts: usize,
        #[command(flatten)]
        http: Http,
    },
    /// Password reset / "forgot": whether it reveals who has an account, or can be flooded.
    Reset {
        /// The URL where a reset is requested.
        url: String,
        /// The POST body, with {email} where the address goes. JSON if it starts with {.
        #[arg(long, default_value = r#"{"email":"{email}"}"#)]
        body: String,
        /// A real address that has an account, for the enumeration check.
        #[arg(long)]
        account: Option<String>,
        /// How many times to ask, for the flooding check (capped at 50).
        #[arg(long, default_value_t = 10)]
        attempts: usize,
        #[command(flatten)]
        http: Http,
    },
    /// Authorization: one user reading another's data (IDOR), admin pages, access-check bypasses.
    Authz {
        /// The server's base URL.
        base: String,
        /// User A's sign-in header, as "Name: value". Repeat for more.
        #[arg(long = "user-a", value_name = "NAME: VALUE", required = true)]
        user_a: Vec<String>,
        /// Another ordinary user's sign-in header. Repeat for more.
        #[arg(long = "user-b", value_name = "NAME: VALUE")]
        user_b: Vec<String>,
        /// A path or URL of something that belongs to user A. Repeat for more.
        #[arg(long)]
        owned: Vec<String>,
        /// A path or URL only an administrator should reach. Repeat for more.
        #[arg(long)]
        admin: Vec<String>,
        /// Don't guess admin functions at the usual paths.
        #[arg(long)]
        no_guess_admin: bool,
        /// Also send methods that change data (PATCH, PUT, POST, DELETE).
        #[arg(long)]
        write_methods: bool,
        #[command(flatten)]
        http: Http,
    },
    /// Send a burst of requests and see when, or whether, the server limits them.
    Rate {
        /// The URL to send to.
        url: String,
        /// The request method.
        #[arg(short = 'X', long, default_value = "GET")]
        method: String,
        /// Requests to send.
        #[arg(long, default_value_t = 100)]
        count: usize,
        /// Requests sent at once.
        #[arg(long, default_value_t = 5)]
        workers: usize,
        /// The request body.
        #[arg(long)]
        body: Option<String>,
        /// Send a different X-Forwarded-For with each request.
        #[arg(long)]
        rotate_ip: bool,
        #[command(flatten)]
        http: Http,
    },
    /// SQL injection: probe a parameter with quotes, conditions and time delays.
    Sqli(Param),
    /// Command, template, path traversal, SSRF and other injection into a parameter.
    Inject(Param),
    /// Files a server shouldn't serve: .env, .git, backups, config and debug pages.
    Files {
        /// The server's base URL.
        base: String,
        #[command(flatten)]
        http: Http,
    },
    /// The OWASP API Security Top 10 (2023), each risk with the qasec command that tests it.
    Owasp,
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(found) => ExitCode::from(u8::from(found)),
        Err(e) => {
            eprintln!("qasec: {e}");
            ExitCode::from(2)
        }
    }
}

/// Run one command. `Ok(true)` when it found something at LOW or above.
fn run(command: Command) -> Result<bool, String> {
    match command {
        Command::Secrets { dir } => check_secrets(&dir),
        Command::Code { dir } => check_code(&dir),
        Command::Deps { dir, osv } => check_deps(&dir, &osv),
        Command::Cves { dir } => check_cves(&dir),
        Command::All { dir, osv } => {
            folder(&dir)?;
            let mut found = false;
            let mut failed = false;
            // Each section runs even if an earlier one couldn't: a missing lockfile shouldn't
            // stop the secrets or code checks from being reported.
            let mut section = |name: &str, out: Result<bool, String>| match out {
                Ok(hit) => found |= hit,
                Err(e) => {
                    failed = true;
                    eprintln!("{name}: could not run: {e}");
                }
            };
            println!("== secrets ==");
            section("secrets", check_secrets(&dir));
            println!("\n== code ==");
            section("code", check_code(&dir));
            println!("\n== deps ==");
            section("deps", check_deps(&dir, &osv));
            println!("\n== cves ==");
            section("cves", check_cves(&dir));
            // Findings take precedence (exit 1); otherwise a section that couldn't run is
            // surfaced as exit 2, and a fully clean run is exit 0.
            if !found && failed {
                return Err("one or more checks could not run (see above)".into());
            }
            Ok(found)
        }
        Command::Routes {
            base,
            crawl,
            no_guess,
            no_check,
            archive,
            http,
        } => {
            let cfg = RoutesConfig {
                base,
                headers: headers(&http),
                crawl_pages: crawl,
                guess: !no_guess,
                check: !no_check,
                archive,
            };
            let p = wait("routes", move |p, c| routes::discover(cfg, p, c))?;
            let mut found: Vec<_> = p
                .rows
                .iter()
                .filter_map(|d| match d {
                    Discovered::Route(r) if !r.missing => Some(r),
                    _ => None,
                })
                .collect();
            found.sort_by(|a, b| a.path.cmp(&b.path));
            for r in &found {
                let methods: Vec<&str> = r.methods.iter().map(String::as_str).collect();
                let status = r.status.map_or("   ".to_string(), |s| s.to_string());
                println!("{status}  {:<14} {}", methods.join(","), r.url);
            }
            println!("\n{} routes found.", found.len());
            Ok(false)
        }
        Command::Endpoints {
            base,
            paths,
            project,
            http,
        } => {
            let mut lines = if paths.is_empty() && project.is_none() {
                "/".to_string()
            } else {
                paths.join("\n")
            };
            if let Some(dir) = project {
                for e in api_scan::scan(&folder(&dir)?).endpoints {
                    lines.push_str(&format!("\n{} {}", e.method, e.path));
                }
            }
            let targets = scan::endpoint_targets(&base, &lines, []);
            let headers = headers(&http);
            let p = wait("endpoints", move |p, c| {
                scan::probe_endpoints(targets, headers, p, c)
            })?;
            let mut all = Vec::new();
            for r in &p.rows {
                let status = match &r.reply {
                    Ok(reply) => reply.status.to_string(),
                    Err(e) => format!("error: {e}"),
                };
                println!("{} {}  {status}", scan::probe_method(&r.method), r.url);
                for f in &r.findings {
                    print_finding(f);
                }
                all.extend(r.findings.iter().cloned());
            }
            Ok(summary(&all))
        }
        Command::Authn {
            protected,
            creds,
            login_url,
            login_body,
            account,
            failed_logins,
            http,
        } => {
            let cfg = AuthnConfig {
                protected_url: protected,
                credentials: parse(&creds),
                extra: headers(&http),
                login_url: login_url.unwrap_or_default(),
                login_body: login_body.unwrap_or_default(),
                account: account.unwrap_or_default(),
                failed_logins,
            };
            let p = wait("authn", move |p, c| probes::authn(cfg, p, c))?;
            Ok(report_checks(&p.rows))
        }
        Command::Otp {
            url,
            body,
            attempts,
            http,
        } => {
            let cfg = AuthFlowConfig {
                kind: FlowKind::Otp,
                url,
                body,
                extra: headers(&http),
                account: String::new(),
                attempts,
            };
            let p = wait("otp", move |p, c| probes::auth_flow(cfg, p, c))?;
            Ok(report_checks(&p.rows))
        }
        Command::Reset {
            url,
            body,
            account,
            attempts,
            http,
        } => {
            let cfg = AuthFlowConfig {
                kind: FlowKind::Reset,
                url,
                body,
                extra: headers(&http),
                account: account.unwrap_or_default(),
                attempts,
            };
            let p = wait("reset", move |p, c| probes::auth_flow(cfg, p, c))?;
            Ok(report_checks(&p.rows))
        }
        Command::Authz {
            base,
            user_a,
            user_b,
            owned,
            admin,
            no_guess_admin,
            write_methods,
            http,
        } => {
            let cfg = AuthzConfig {
                base,
                user_a: parse(&user_a),
                user_b: parse(&user_b),
                extra: headers(&http),
                owned,
                admin,
                guess_admin: !no_guess_admin,
                write_methods,
            };
            let p = wait("authz", move |p, c| probes::authz(cfg, p, c))?;
            Ok(report_checks(&p.rows))
        }
        Command::Rate {
            url,
            method,
            count,
            workers,
            body,
            rotate_ip,
            http,
        } => {
            let headers = headers(&http);
            let p = wait("rate", move |p, c| {
                scan::rate_test(method, url, headers, body, count, workers, rotate_ip, p, c)
            })?;
            let s = scan::summarize_rate(&p.rows);
            let statuses: Vec<String> =
                s.statuses.iter().map(|(k, v)| format!("{k}×{v}")).collect();
            println!("Sent {}: {}", s.sent, statuses.join("  "));
            match s.first_limited {
                Some(n) => println!("First 429 at request {n}"),
                None => println!("Never limited (no 429)"),
            }
            if let Some(r) = &s.retry_after {
                println!("Retry-After: {r}");
            }
            for (k, v) in &s.limit_headers {
                println!("{k}: {v}");
            }
            println!("Time: {} ms average, {} ms slowest\n", s.avg_ms, s.max_ms);
            print_finding(&s.verdict);
            Ok(counts(&s.verdict))
        }
        Command::Sqli(a) => {
            let cfg = SqliConfig {
                headers: headers(&a.http),
                fan_out: !a.no_fan_out,
                evasion: !a.no_evasion,
                target: target(&a),
            };
            let p = wait("sqli", move |p, c| scan::sql_probe(cfg, p, c))?;
            Ok(report(&scan::sql_verdict(&p.rows)))
        }
        Command::Inject(a) => {
            let cfg = InjectConfig {
                headers: headers(&a.http),
                fan_out: !a.no_fan_out,
                evasion: !a.no_evasion,
                target: target(&a),
            };
            let p = wait("inject", move |p, c| probes::inject(cfg, p, c))?;
            Ok(report_checks(&p.rows))
        }
        Command::Files { base, http } => {
            let headers = headers(&http);
            let p = wait("files", move |p, c| {
                probes::exposed_files(base, headers, p, c)
            })?;
            Ok(report_checks(&p.rows))
        }
        Command::Owasp => {
            for r in owasp::RISKS {
                let check = r
                    .check
                    .map_or("manual review".to_string(), |c| format!("qasec {c}"));
                println!(
                    "{}  {}\n    {}\n    Tested by: {check}\n",
                    r.id, r.name, r.meaning
                );
            }
            Ok(false)
        }
    }
}

/// Run a check on a thread, show its progress on stderr, and return what it found.
fn wait<T: Send + 'static>(
    name: &str,
    work: impl FnOnce(&Arc<Mutex<Progress<T>>>, &AtomicBool) + Send + 'static,
) -> Result<Progress<T>, String> {
    let job = Job::spawn(work);
    let live = std::io::stderr().is_terminal();
    while !job.finished() {
        std::thread::sleep(Duration::from_millis(150));
        if live && let Ok(p) = job.progress.lock() {
            let of = if p.total > 0 {
                format!("/{}", p.total)
            } else {
                String::new()
            };
            eprint!("\r\x1b[2K{name}: {}{of}", p.done_count);
            let _ = std::io::stderr().flush();
        }
    }
    if live {
        eprint!("\r\x1b[2K");
    }
    let mut p = job
        .progress
        .lock()
        .map_err(|_| "the check stopped unexpectedly")?;
    if let Some(e) = p.error.take() {
        return Err(e);
    }
    if let Some(n) = &p.note {
        eprintln!("note: {n}");
    }
    Ok(std::mem::take(&mut *p))
}

/// Print findings worst first, then a count. True when any is at LOW or above.
fn report(findings: &[Finding]) -> bool {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| f.severity);
    for f in &sorted {
        print_finding(f);
    }
    summary(findings)
}

/// Print the checks that found something, then a count. Passed checks are counted, not listed.
fn report_checks(checks: &[Check]) -> bool {
    let found: Vec<Finding> = checks.iter().filter_map(|c| c.finding.clone()).collect();
    let mut failed: Vec<&Check> = checks.iter().filter(|c| c.finding.is_some()).collect();
    failed.sort_by_key(|c| c.finding.as_ref().map(|f| f.severity));
    for c in failed {
        if let Some(f) = &c.finding {
            print_finding(f);
            println!("    sent: {}", c.sent);
        }
    }
    println!("{} checks sent.", checks.len());
    summary(&found)
}

fn print_finding(f: &Finding) {
    println!("[{}] {}", f.severity.label(), f.title);
    print_finding_body(f);
}

fn print_finding_body(f: &Finding) {
    if let Some(file) = &f.file {
        println!("    {}:{}", file.display(), f.line);
    }
    for line in f.detail.lines() {
        println!("    {line}");
    }
    if !f.snippet.is_empty() {
        println!("    > {}", f.snippet.trim());
    }
    println!();
}

/// Print how many findings there are at each severity. True when any is at LOW or above.
fn summary(findings: &[Finding]) -> bool {
    let n = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
    let (high, medium, low, info) = (
        n(Severity::High),
        n(Severity::Medium),
        n(Severity::Low),
        n(Severity::Info),
    );
    println!("{high} high, {medium} medium, {low} low, {info} info.");
    high + medium + low > 0
}

fn counts(f: &Finding) -> bool {
    f.severity != Severity::Info
}

/// Secret keys, tokens and passwords, plus .env files git doesn't ignore.
fn check_secrets(dir: &Path) -> Result<bool, String> {
    let root = folder(dir)?;
    let p = wait("secrets", move |p, c| {
        scan::scan_files(&root, p, c, scan::scan_secrets);
        let files = scan::project_files(&root);
        let env = scan::env_files_not_ignored(&root, &files);
        if let Ok(mut p) = p.lock() {
            p.rows.splice(0..0, env);
        }
    })?;
    Ok(report(&p.rows))
}

/// Code vulnerabilities: injection, unsafe settings and weak crypto.
fn check_code(dir: &Path) -> Result<bool, String> {
    let root = folder(dir)?;
    let p = wait("code", move |p, c| {
        scan::scan_files(&root, p, c, scan::scan_code)
    })?;
    Ok(report(&p.rows))
}

/// Dependencies with known advisories, from the project's lockfiles (asks OSV).
fn check_deps(dir: &Path, osv: &str) -> Result<bool, String> {
    let root = folder(dir)?;
    let osv = osv.to_string();
    let p = wait("deps", move |p, c| deps::check(&root, &osv, p, c))?;
    Ok(report(&p.rows))
}

/// Widely exploited CVEs, and whether the project uses an affected version.
fn check_cves(dir: &Path) -> Result<bool, String> {
    let root = folder(dir)?;
    let p = wait("cves", move |p, c| cves::check(&root, p, c))?;
    let mut affected = false;
    for h in &p.rows {
        let tag = match h.status {
            Status::Affected => "AFFECTED ",
            Status::Unknown => "CHECK    ",
            Status::Clear => "NOT FOUND",
        };
        println!("{tag}  {}", h.cve);
        if h.status != Status::Clear {
            print_finding_body(&h.finding);
        }
        affected |= h.status == Status::Affected;
    }
    if p.rows.is_empty() {
        println!(
            "No package from the {} watched CVEs is used in {} (it reads Maven, Gradle and npm files).",
            cves::CVES.len(),
            dir.display()
        );
    }
    Ok(affected)
}

fn folder(dir: &Path) -> Result<PathBuf, String> {
    if dir.is_dir() {
        Ok(dir.to_path_buf())
    } else {
        Err(format!("{} is not a folder", dir.display()))
    }
}

fn parse(headers: &[String]) -> Vec<(String, String)> {
    scan::parse_headers(&headers.join("\n"))
}

fn headers(http: &Http) -> Vec<(String, String)> {
    parse(&http.headers)
}

fn target(a: &Param) -> ParamTarget {
    let place = match a.place {
        Place::Query => ParamPlace::Query,
        Place::Path => ParamPlace::Path,
        Place::Json => ParamPlace::Json,
        Place::Form => ParamPlace::Form,
        Place::Header => ParamPlace::Header,
        Place::Cookie => ParamPlace::Cookie,
    };
    let value = a.value.clone().unwrap_or_else(|| match a.place {
        Place::Query => scan::query_param(&a.url, &a.param).unwrap_or_else(|| "1".into()),
        _ => "1".into(),
    });
    ParamTarget {
        url: a.url.clone(),
        place,
        param: a.param.clone(),
        value,
        body: a.body.clone(),
    }
}
