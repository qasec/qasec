//! Known vulnerabilities in the project's dependencies: the packages and versions in its
//! lock files, looked up in OSV (osv.dev), the open database that gathers GitHub, RustSec,
//! PyPI, Go and other advisories. Only package names and versions are sent.

use crate::security_scan::{Finding, Progress, SKIP_DIRS, Severity, request};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const OSV: &str = "https://api.osv.dev";

/// One package at one version, as a lock file pins it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Package {
    /// OSV's name for the package registry: crates.io, npm, PyPI, Go, Packagist, RubyGems, Pub.
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub file: PathBuf,
}

const LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Pipfile.lock",
    "poetry.lock",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
    "pubspec.lock",
];

fn is_lockfile(name: &str) -> bool {
    LOCKFILES.contains(&name) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

/// The lock files in the project, outside dependency and build folders.
pub fn find_lockfiles(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() && !kind.is_symlink() && !SKIP_DIRS.contains(&name.as_str()) {
                stack.push(entry.path());
            } else if kind.is_file() && is_lockfile(&name) {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"').trim_matches('\'')
}

/// `name = "value"` lines in TOML blocks of `[[package]]` (Cargo.lock, poetry.lock).
fn toml_packages(
    text: &str,
    ecosystem: &'static str,
    file: &Path,
    registry_only: bool,
) -> Vec<Package> {
    let mut out = Vec::new();
    for block in text.split("[[package]]").skip(1) {
        let mut fields = BTreeMap::new();
        for line in block.lines() {
            if line.starts_with('[') {
                break;
            }
            if let Some((k, v)) = line.split_once('=') {
                fields.insert(k.trim().to_string(), unquote(v).to_string());
            }
        }
        // Cargo.lock: the project's own crates have no source.
        if registry_only
            && !fields
                .get("source")
                .is_some_and(|s| s.starts_with("registry+"))
        {
            continue;
        }
        if let (Some(n), Some(v)) = (fields.get("name"), fields.get("version")) {
            out.push(Package {
                ecosystem,
                name: n.clone(),
                version: v.clone(),
                file: file.to_path_buf(),
            });
        }
    }
    out
}

fn npm_lock(json: &Value, file: &Path) -> Vec<Package> {
    let mut out = Vec::new();
    if let Some(packages) = json["packages"].as_object() {
        for (key, p) in packages {
            let Some(i) = key.rfind("node_modules/") else {
                continue;
            };
            if p["link"].as_bool() == Some(true) {
                continue;
            }
            let name = p["name"]
                .as_str()
                .unwrap_or(&key[i + "node_modules/".len()..]);
            if let Some(v) = p["version"].as_str() {
                out.push(Package {
                    ecosystem: "npm",
                    name: name.into(),
                    version: v.into(),
                    file: file.to_path_buf(),
                });
            }
        }
    } else {
        // Lock file version 1: nested "dependencies".
        fn walk(deps: &Value, file: &Path, out: &mut Vec<Package>) {
            if let Some(map) = deps.as_object() {
                for (name, d) in map {
                    if let Some(v) = d["version"].as_str().filter(|v| !v.contains(':')) {
                        out.push(Package {
                            ecosystem: "npm",
                            name: name.clone(),
                            version: v.into(),
                            file: file.to_path_buf(),
                        });
                    }
                    walk(&d["dependencies"], file, out);
                }
            }
        }
        walk(&json["dependencies"], file, &mut out);
    }
    out
}

/// The package name in a yarn or pnpm spec such as `@babel/core@^7.0.0`.
fn spec_name(spec: &str) -> &str {
    let spec = unquote(spec).trim_start_matches('/');
    match spec[1..].find('@') {
        Some(i) => &spec[..i + 1],
        None => spec,
    }
}

fn yarn_lock(text: &str, file: &Path) -> Vec<Package> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && line.trim_end().ends_with(':') && !line.starts_with('#') {
            let first = line
                .trim_end()
                .trim_end_matches(':')
                .split(',')
                .next()
                .unwrap_or("");
            name = Some(spec_name(first).to_string())
                .filter(|n| !n.is_empty() && !n.starts_with("__"));
        } else if let Some(n) = &name {
            let t = line.trim();
            let v = t
                .strip_prefix("version ")
                .or_else(|| t.strip_prefix("version:"));
            if let Some(v) = v {
                out.push(Package {
                    ecosystem: "npm",
                    name: n.clone(),
                    version: unquote(v).into(),
                    file: file.to_path_buf(),
                });
                name = None;
            }
        }
    }
    out
}

fn pnpm_lock(text: &str, file: &Path) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages || line.starts_with("    ") || !line.trim_end().ends_with(':') {
            continue;
        }
        let key = unquote(line.trim().trim_end_matches(':')).trim_start_matches('/');
        // Versions 6 and 9: name@version(peers); version 5: name/version.
        let key = key.split('(').next().unwrap_or(key);
        let (name, version) = match key[1..].rfind('@') {
            Some(i) => (&key[..i + 1], &key[i + 2..]),
            None => match key.rfind('/') {
                Some(i) => (&key[..i], &key[i + 1..]),
                None => continue,
            },
        };
        if !name.is_empty() && version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            out.push(Package {
                ecosystem: "npm",
                name: name.into(),
                version: version.into(),
                file: file.to_path_buf(),
            });
        }
    }
    out
}

fn requirements(text: &str, file: &Path) -> Vec<Package> {
    text.lines()
        .filter_map(|l| {
            let l = l.split('#').next()?.split(';').next()?.trim();
            let (name, version) = l.split_once("==")?;
            let name = name.split('[').next()?.trim();
            let version = version.split(',').next()?.trim();
            (!name.is_empty() && !version.is_empty()).then(|| Package {
                ecosystem: "PyPI",
                name: name.into(),
                version: version.into(),
                file: file.to_path_buf(),
            })
        })
        .collect()
}

fn go_sum(text: &str, file: &Path) -> Vec<Package> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (m, v) = (it.next()?, it.next()?);
            let v = v.trim_end_matches("/go.mod");
            Some(Package {
                ecosystem: "Go",
                name: m.into(),
                version: v.trim_start_matches('v').into(),
                file: file.to_path_buf(),
            })
        })
        .collect()
}

fn gemfile_lock(text: &str, file: &Path) -> Vec<Package> {
    text.lines()
        .filter(|l| l.starts_with("    ") && !l.starts_with("     "))
        .filter_map(|l| {
            let (name, rest) = l.trim().split_once(" (")?;
            let version = rest.trim_end_matches(')');
            // Platform gems: 1.15.4-x86_64-linux.
            let version = version.split('-').next()?;
            Some(Package {
                ecosystem: "RubyGems",
                name: name.into(),
                version: version.into(),
                file: file.to_path_buf(),
            })
        })
        .collect()
}

fn pubspec_lock(text: &str, file: &Path) -> Vec<Package> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':') {
            name = Some(unquote(line.trim().trim_end_matches(':')).to_string());
        } else if let (Some(n), Some(v)) = (&name, line.trim().strip_prefix("version:")) {
            out.push(Package {
                ecosystem: "Pub",
                name: n.clone(),
                version: unquote(v).into(),
                file: file.to_path_buf(),
            });
            name = None;
        }
    }
    out
}

/// The packages a lock file pins.
pub fn parse(file: &Path, text: &str) -> Vec<Package> {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let json = || serde_json::from_str::<Value>(text).unwrap_or(Value::Null);
    match name.as_str() {
        "Cargo.lock" => toml_packages(text, "crates.io", file, true),
        "poetry.lock" => toml_packages(text, "PyPI", file, false),
        "package-lock.json" | "npm-shrinkwrap.json" => npm_lock(&json(), file),
        "yarn.lock" => yarn_lock(text, file),
        "pnpm-lock.yaml" => pnpm_lock(text, file),
        "go.sum" => go_sum(text, file),
        "Gemfile.lock" => gemfile_lock(text, file),
        "pubspec.lock" => pubspec_lock(text, file),
        "Pipfile.lock" => {
            let j = json();
            ["default", "develop"]
                .iter()
                .filter_map(|s| j[*s].as_object())
                .flat_map(|m| m.iter())
                .filter_map(|(n, p)| {
                    let v = p["version"].as_str()?.trim_start_matches("==");
                    Some(Package {
                        ecosystem: "PyPI",
                        name: n.clone(),
                        version: v.into(),
                        file: file.to_path_buf(),
                    })
                })
                .collect()
        }
        "composer.lock" => {
            let j = json();
            ["packages", "packages-dev"]
                .iter()
                .filter_map(|s| j[*s].as_array())
                .flatten()
                .filter_map(|p| {
                    let v = p["version"].as_str()?.trim_start_matches('v');
                    Some(Package {
                        ecosystem: "Packagist",
                        name: p["name"].as_str()?.into(),
                        version: v.into(),
                        file: file.to_path_buf(),
                    })
                })
                .collect()
        }
        _ if is_lockfile(&name) => requirements(text, file),
        _ => Vec::new(),
    }
}

/// How serious OSV says a vulnerability is.
fn osv_severity(v: &Value) -> Severity {
    let db = &v["database_specific"];
    if db["informational"].is_string() {
        return Severity::Low;
    }
    match db["severity"].as_str().map(|s| s.to_ascii_uppercase()) {
        Some(s) if s == "CRITICAL" || s == "HIGH" => return Severity::High,
        Some(s) if s == "MODERATE" || s == "MEDIUM" => return Severity::Medium,
        Some(s) if s == "LOW" => return Severity::Low,
        _ => {}
    }
    // A CVSS vector: reachable over the network and badly hurting confidentiality or
    // integrity reads as High.
    let vector = v["severity"]
        .as_array()
        .and_then(|a| a.iter().find_map(|s| s["score"].as_str()))
        .unwrap_or("");
    if vector.contains("AV:N") && (vector.contains("/C:H") || vector.contains("/I:H")) {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// The versions that fix it for this package.
fn fixed_in(v: &Value, pkg: &Package) -> Vec<String> {
    let mut fixed = Vec::new();
    for a in v["affected"].as_array().into_iter().flatten() {
        let name = a["package"]["name"].as_str().unwrap_or("");
        if !name.eq_ignore_ascii_case(&pkg.name) {
            continue;
        }
        for r in a["ranges"].as_array().into_iter().flatten() {
            for e in r["events"].as_array().into_iter().flatten() {
                if let Some(f) = e["fixed"].as_str()
                    && !fixed.contains(&f.to_string())
                {
                    fixed.push(f.to_string());
                }
            }
        }
    }
    fixed
}

pub(crate) fn line_of(file: &Path, name: &str) -> usize {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|t| {
            t.lines().position(|l| {
                l.contains(&format!("\"{name}\""))
                    || l.contains(&format!("{name}@"))
                    || l.contains(&format!("{name} "))
                    || l.contains(&format!("{name}=="))
            })
        })
        .map(|i| i + 1)
        .unwrap_or(0)
}

/// Most advisories looked up in one scan, to keep it quick.
const MAX_ADVISORIES: usize = 400;

/// Finds the lock files under `root`, looks every package up in OSV at `osv`, and adds a
/// finding for each known vulnerability.
pub fn check(
    root: &Path,
    osv: &str,
    progress: &Arc<Mutex<Progress<Finding>>>,
    cancel: &AtomicBool,
) {
    let fail = |msg: String| {
        if let Ok(mut p) = progress.lock() {
            p.error = Some(msg);
        }
    };
    let mut packages: Vec<Package> = Vec::new();
    for file in find_lockfiles(root) {
        if let Ok(text) = std::fs::read_to_string(&file) {
            packages.extend(parse(&file, &text));
        }
    }
    let mut seen = HashSet::new();
    packages.retain(|p| seen.insert((p.ecosystem, p.name.clone(), p.version.clone())));
    if packages.is_empty() {
        fail("No lock file with packages was found (Cargo.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, Pipfile.lock, poetry.lock, go.sum, composer.lock, Gemfile.lock, pubspec.lock).".into());
        return;
    }
    if let Ok(mut p) = progress.lock() {
        p.total = packages.len();
    }

    // Which advisories touch which packages.
    let mut hits: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    // (package index, page token) for packages whose advisories span more than one page.
    let mut more: Vec<(usize, String)> = Vec::new();
    let json = [("Content-Type".to_string(), "application/json".to_string())];
    for (chunk_i, chunk) in packages.chunks(500).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let queries: Vec<Value> = chunk
            .iter()
            .map(|p| serde_json::json!({ "package": { "name": p.name, "ecosystem": p.ecosystem }, "version": p.version }))
            .collect();
        let body = serde_json::json!({ "queries": queries }).to_string();
        let reply = match request(
            "POST",
            &format!("{osv}/v1/querybatch"),
            &json,
            Some(&body),
            Duration::from_secs(60),
        ) {
            Ok(r) if r.status == 200 => r,
            Ok(r) => {
                return fail(format!(
                    "osv.dev answered {}: {}",
                    r.status,
                    r.body.chars().take(200).collect::<String>()
                ));
            }
            Err(e) => return fail(e),
        };
        let v: Value = serde_json::from_str(&reply.body).unwrap_or(Value::Null);
        for (i, result) in v["results"].as_array().into_iter().flatten().enumerate() {
            let pkg_idx = chunk_i * 500 + i;
            for vuln in result["vulns"].as_array().into_iter().flatten() {
                if let Some(id) = vuln["id"].as_str() {
                    hits.entry(id.to_string()).or_default().push(pkg_idx);
                }
            }
            // A package with more advisories than fit in one page comes back with a token; the
            // rest would otherwise be missed silently.
            if let Some(tok) = result["next_page_token"].as_str() {
                more.push((pkg_idx, tok.to_string()));
            }
        }
        if let Ok(mut p) = progress.lock() {
            p.done_count = (chunk_i * 500 + chunk.len()).min(p.total);
        }
    }

    // Follow pagination for any package whose advisories spilled past the first page.
    let mut guard = 0usize;
    while let Some((pkg_idx, token)) = more.pop() {
        guard += 1;
        if guard > 500 || cancel.load(Ordering::Relaxed) {
            break;
        }
        let pkg = &packages[pkg_idx];
        let body = serde_json::json!({ "queries": [{
            "package": { "name": pkg.name, "ecosystem": pkg.ecosystem },
            "version": pkg.version,
            "page_token": token,
        }] })
        .to_string();
        let Ok(reply) = request(
            "POST",
            &format!("{osv}/v1/querybatch"),
            &json,
            Some(&body),
            Duration::from_secs(60),
        ) else {
            break;
        };
        if reply.status != 200 {
            break;
        }
        let v: Value = serde_json::from_str(&reply.body).unwrap_or(Value::Null);
        if let Some(result) = v["results"].as_array().and_then(|a| a.first()) {
            for vuln in result["vulns"].as_array().into_iter().flatten() {
                if let Some(id) = vuln["id"].as_str() {
                    hits.entry(id.to_string()).or_default().push(pkg_idx);
                }
            }
            if let Some(tok) = result["next_page_token"].as_str() {
                more.push((pkg_idx, tok.to_string()));
            }
        }
    }

    if let Ok(mut p) = progress.lock() {
        p.total = packages.len() + hits.len().min(MAX_ADVISORIES);
        if hits.len() > MAX_ADVISORIES {
            p.note = Some(format!(
                "Showing the first {MAX_ADVISORIES} of {} advisories found. Fix these and scan again to see the rest.",
                hits.len()
            ));
        }
    }
    // One finding per package and advisory, not again under another id (a GHSA and its CVE).
    let mut reported: HashSet<(usize, String)> = HashSet::new();
    for (n, (id, pkgs)) in hits.iter().take(MAX_ADVISORIES).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let v = request(
            "GET",
            &format!("{osv}/v1/vulns/{id}"),
            &[],
            None,
            Duration::from_secs(30),
        )
        .ok()
        .and_then(|r| serde_json::from_str::<Value>(&r.body).ok())
        .unwrap_or(Value::Null);
        let aliases: Vec<String> = v["aliases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str().map(String::from))
            .collect();
        let mut found = Vec::new();
        for &i in pkgs {
            let pkg = &packages[i];
            if aliases
                .iter()
                .chain(std::iter::once(id))
                .any(|a| reported.contains(&(i, a.clone())))
            {
                continue;
            }
            reported.insert((i, id.clone()));
            let summary = v["summary"].as_str().map(String::from).unwrap_or_else(|| {
                v["details"]
                    .as_str()
                    .unwrap_or("")
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(140)
                    .collect()
            });
            let fixed = fixed_in(&v, pkg);
            let cves: Vec<&String> = aliases.iter().filter(|a| a.starts_with("CVE-")).collect();
            let mut detail = id.clone();
            if !cves.is_empty() {
                detail.push_str(&format!(
                    " ({})",
                    cves.iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            detail.push_str(". ");
            detail.push_str(&if fixed.is_empty() {
                "No fixed version yet: consider another package.".to_string()
            } else {
                format!("Update to {} or later.", fixed.join(" / "))
            });
            detail.push_str(&format!(" https://osv.dev/vulnerability/{id}"));
            let title = if summary.is_empty() {
                format!("{} {}: {id}", pkg.name, pkg.version)
            } else {
                format!("{} {}: {summary}", pkg.name, pkg.version)
            };
            found.push(Finding {
                severity: if v.is_null() {
                    Severity::Medium
                } else {
                    osv_severity(&v)
                },
                title,
                detail,
                line: line_of(&pkg.file, &pkg.name),
                file: Some(pkg.file.clone()),
                snippet: format!("{} {} ({})", pkg.name, pkg.version, pkg.ecosystem),
            });
        }
        if let Ok(mut p) = progress.lock() {
            p.done_count = packages.len() + n + 1;
            p.rows.extend(found);
        }
    }
    if let Ok(mut p) = progress.lock() {
        p.rows
            .sort_by(|a, b| a.severity.cmp(&b.severity).then(a.title.cmp(&b.title)));
    }
}

/// The lock files under `root` and how many packages each pins, for the panel to show
/// before a scan.
pub fn lockfile_counts(root: &Path) -> Vec<(PathBuf, usize)> {
    find_lockfiles(root)
        .into_iter()
        .map(|f| {
            let n = std::fs::read_to_string(&f)
                .map(|t| parse(&f, &t).len())
                .unwrap_or(0);
            (f, n)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_scan::test_server::{Ans, serve};

    fn names(p: &[Package]) -> Vec<(String, String)> {
        p.iter()
            .map(|p| (p.name.clone(), p.version.clone()))
            .collect()
    }

    fn pair(n: &str, v: &str) -> (String, String) {
        (n.into(), v.into())
    }

    #[test]
    fn lock_files_are_read() {
        let f = Path::new("x");
        let cargo = "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.43\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(
            names(&parse(Path::new("Cargo.lock"), cargo)),
            [pair("time", "0.1.43")]
        );

        let npm = r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.15"},"node_modules/a/node_modules/@babel/core":{"version":"7.1.0"},"node_modules/local":{"link":true}}}"#;
        let mut got = names(&parse(Path::new("package-lock.json"), npm));
        got.sort();
        assert_eq!(
            got,
            [pair("@babel/core", "7.1.0"), pair("lodash", "4.17.15")]
        );

        let yarn = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.1.0\"\n  resolved \"x\"\n\nlodash@^4.17.0:\n  version \"4.17.15\"\n";
        assert_eq!(
            names(&parse(Path::new("yarn.lock"), yarn)),
            [pair("@babel/core", "7.1.0"), pair("lodash", "4.17.15")]
        );

        let pnpm = "lockfileVersion: '9.0'\n\npackages:\n\n  '@babel/core@7.1.0':\n    resolution: {integrity: x}\n\n  lodash@4.17.15(peer@1.0.0):\n    resolution: {integrity: y}\n\nsnapshots:\n  other@1.0.0:\n";
        assert_eq!(
            names(&parse(Path::new("pnpm-lock.yaml"), pnpm)),
            [pair("@babel/core", "7.1.0"), pair("lodash", "4.17.15")]
        );

        let req =
            "# deps\nDjango==3.2.1\nrequests[socks]==2.19.0 ; python_version > '3'\nflask>=2\n";
        assert_eq!(
            names(&parse(Path::new("requirements-dev.txt"), req)),
            [pair("Django", "3.2.1"), pair("requests", "2.19.0")]
        );

        let gosum =
            "github.com/gin-gonic/gin v1.6.0 h1:x=\ngithub.com/gin-gonic/gin v1.6.0/go.mod h1:y=\n";
        assert_eq!(
            names(&parse(Path::new("go.sum"), gosum))[0],
            pair("github.com/gin-gonic/gin", "1.6.0")
        );

        let gems = "GEM\n  specs:\n    rails (6.0.0)\n      actionpack (= 6.0.0)\n    nokogiri (1.10.0-x86_64-linux)\n";
        assert_eq!(
            names(&parse(Path::new("Gemfile.lock"), gems)),
            [pair("rails", "6.0.0"), pair("nokogiri", "1.10.0")]
        );

        let pubspec =
            "packages:\n  http:\n    dependency: \"direct main\"\n    version: \"0.13.0\"\n";
        assert_eq!(
            names(&parse(Path::new("pubspec.lock"), pubspec)),
            [pair("http", "0.13.0")]
        );

        let composer = r#"{"packages":[{"name":"guzzlehttp/guzzle","version":"v6.5.0"}]}"#;
        assert_eq!(
            names(&parse(Path::new("composer.lock"), composer)),
            [pair("guzzlehttp/guzzle", "6.5.0")]
        );
        assert!(parse(f, "anything").is_empty());
    }

    /// The lookups go to OSV's two endpoints; here a stand-in on this computer.
    #[test]
    fn vulnerable_packages_are_reported() {
        let dir = std::env::temp_dir().join(format!("alcatrace-deps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("node_modules/x")).unwrap();
        std::fs::write(
            dir.join("requirements.txt"),
            "Django==3.2.1\nrequests==2.31.0\n",
        )
        .unwrap();
        // Lock files inside dependency folders aren't the project's.
        std::fs::write(dir.join("node_modules/x/requirements.txt"), "flask==0.1\n").unwrap();

        let osv = serve(|_, r| {
            let t = r.target();
            if t == "/v1/querybatch" {
                assert!(
                    r.body.contains("Django") && !r.body.contains("flask"),
                    "{}",
                    r.body
                );
                Ans::new(
                    200,
                    r#"{"results":[{"vulns":[{"id":"GHSA-1"},{"id":"PYSEC-1"}]},{}]}"#,
                )
            } else if t == "/v1/vulns/GHSA-1" {
                Ans::new(
                    200,
                    r#"{"id":"GHSA-1","aliases":["CVE-2021-1","PYSEC-1"],"summary":"SQL injection in QuerySet","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"django"},"ranges":[{"events":[{"introduced":"3.2"},{"fixed":"3.2.4"}]}]}]}"#,
                )
            } else {
                Ans::new(
                    200,
                    r#"{"id":"PYSEC-1","aliases":["GHSA-1"],"summary":"same advisory"}"#,
                )
            }
        });
        let progress = Arc::new(Mutex::new(Progress::default()));
        check(&dir, &osv, &progress, &AtomicBool::new(false));
        let p = progress.lock().unwrap();
        assert_eq!(p.error, None);
        assert_eq!(p.rows.len(), 1, "{:?}", p.rows);
        let f = &p.rows[0];
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.title, "Django 3.2.1: SQL injection in QuerySet");
        assert!(
            f.detail
                .starts_with("GHSA-1 (CVE-2021-1). Update to 3.2.4 or later."),
            "{}",
            f.detail
        );
        assert_eq!(f.line, 1);
        assert_eq!(lockfile_counts(&dir), [(dir.join("requirements.txt"), 2)]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// When more advisories are found than the scan details in one pass, the results carry a
    /// visible "incomplete" note instead of dropping the rest silently.
    #[test]
    fn a_capped_run_says_so() {
        let dir = std::env::temp_dir().join(format!("alcatrace-deps-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("requirements.txt"), "Django==3.2.1\n").unwrap();

        let osv = serve(|_, r| {
            if r.target() == "/v1/querybatch" {
                let vulns: Vec<_> = (0..MAX_ADVISORIES + 25)
                    .map(|i| serde_json::json!({ "id": format!("OSV-{i:04}") }))
                    .collect();
                Ans::new(
                    200,
                    serde_json::json!({ "results": [{ "vulns": vulns }] }).to_string(),
                )
            } else {
                Ans::new(200, r#"{"id":"x","summary":"stub"}"#)
            }
        });
        let progress = Arc::new(Mutex::new(Progress::default()));
        check(&dir, &osv, &progress, &AtomicBool::new(false));
        let p = progress.lock().unwrap();
        assert_eq!(p.error, None);
        assert_eq!(p.rows.len(), MAX_ADVISORIES, "capped to MAX_ADVISORIES");
        assert!(
            p.note.as_deref().is_some_and(|n| n.contains("advisories")),
            "a cap note should be set: {:?}",
            p.note
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
