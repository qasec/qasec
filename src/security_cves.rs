//! Widely exploited CVEs, and whether the project uses an affected version. Four are in
//! libraries a project can depend on: those are looked for in its Maven, Gradle and npm files
//! and its jars. The others are in operating systems, Office, network appliances and tools such
//! as Ghostscript, which no project file shows: they carry the steps to check by hand.
//! Everything is read on this
//! computer, and nothing about the project is sent or attacked. More CVEs, listed but not
//! checked, come from CISA's public catalog when asked for.

use crate::security_deps::{find_lockfiles, line_of, parse as parse_lockfile};
use crate::security_scan::{Finding, Progress, SKIP_DIRS, Severity};
use regex::{Captures, Regex};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

/// Versions from the first (included) up to the second (the fix, not included).
type Range = (&'static str, &'static str);

pub struct Cve {
    pub id: &'static str,
    pub name: &'static str,
    pub what: &'static str,
    pub affected: &'static str,
    pub fix: &'static str,
    /// How to check for it by hand.
    pub check: &'static str,
    /// The packages it is in, for the ones a project can depend on: `group:artifact` for
    /// Maven, the package name for npm.
    pub packages: &'static [(&'static str, &'static [Range])],
}

impl Cve {
    /// Whether the project's files can show it.
    pub fn in_projects(&self) -> bool {
        !self.packages.is_empty()
    }

    pub fn url(&self) -> String {
        format!("https://nvd.nist.gov/vuln/detail/{}", self.id)
    }
}

const SPRING: &[Range] = &[("0", "5.2.20"), ("5.3.0", "5.3.18")];
const SPRING_BOOT: &[Range] = &[("0", "2.5.12"), ("2.6.0", "2.6.6")];
const REACT: &[Range] = &[
    ("19.0.0", "19.0.1"),
    ("19.1.0", "19.1.2"),
    ("19.2.0", "19.2.1"),
];
/// Next.js carries its own copy of the affected React package, so its version decides.
const NEXT: &[Range] = &[
    ("14.3.0-canary.77", "15.0.5"),
    ("15.1.0-canary.0", "15.1.9"),
    ("15.2.0-canary.0", "15.2.6"),
    ("15.3.0-canary.0", "15.3.6"),
    ("15.4.0-canary.0", "15.4.8"),
    ("15.5.0-canary.0", "15.5.7"),
    ("15.6.0-canary.0", "15.6.0-canary.58"),
    ("16.0.0-canary.0", "16.0.7"),
    ("16.1.0-canary.0", "16.1.0-canary.12"),
];

pub const CVES: &[Cve] = &[
    Cve {
        id: "CVE-2021-44228",
        name: "Log4Shell: Log4j remote code execution",
        what: "Log4j 2 looks up JNDI addresses written in the text it logs, so an attacker who gets a string logged can load and run their own code.",
        affected: "log4j-core 2.0-beta9 to 2.14.1, except 2.3.1 and 2.12.2 and later 2.12 versions.",
        fix: "Update log4j-core to 2.17.1 or later: 2.15.0 fixed this one, and the versions after it fixed related flaws.",
        check: "Also look inside packaged apps and servers: log4j-core is often bundled in a WAR, a fat jar or a vendor's product.",
        packages: &[(
            "org.apache.logging.log4j:log4j-core",
            &[
                ("2.0-beta9", "2.3.1"),
                ("2.4", "2.12.2"),
                ("2.13.0", "2.15.0"),
            ],
        )],
    },
    Cve {
        id: "CVE-2017-0144",
        name: "EternalBlue: Windows SMBv1 remote code execution",
        what: "Crafted packets to the SMBv1 file sharing server run code on the machine with no sign-in. WannaCry and NotPetya spread with it.",
        affected: "Windows Vista to Windows 10 1607 and Windows Server 2008 to 2016, without the March 2017 update (MS17-010).",
        fix: "Install MS17-010 or any later cumulative update, turn SMBv1 off, and block port 445 from the internet.",
        check: "In PowerShell as administrator: Get-SmbServerConfiguration | Select EnableSMB1Protocol. It should be False.",
        packages: &[],
    },
    Cve {
        id: "CVE-2020-1472",
        name: "Zerologon: Netlogon privilege escalation",
        what: "A flaw in Netlogon's cryptography lets anyone who can reach a domain controller take over the whole Windows domain.",
        affected: "Windows Server domain controllers without the August 2020 update. Samba domain controllers before 4.8 with default settings are affected too.",
        fix: "Install the August 2020 or any later update on every domain controller, and keep Netlogon secure channel enforcement on.",
        check: "On each domain controller, confirm the updates are current, and look in the System log for Netlogon events 5827 to 5831.",
        packages: &[],
    },
    Cve {
        id: "CVE-2017-11882",
        name: "Office Equation Editor memory corruption",
        what: "Opening a crafted document overflows memory in the old Equation Editor and runs code as the person who opened it. It is still common in phishing.",
        affected: "Microsoft Office 2007 SP3, 2010 SP2, 2013 SP1 and 2016 without the November 2017 update.",
        fix: "Update Office. The January 2018 updates remove Equation Editor altogether.",
        check: "Look for EQNEDT32.EXE under Program Files, in Common Files\\Microsoft Shared\\EQUATION. An updated Office doesn't have it.",
        packages: &[],
    },
    Cve {
        id: "CVE-2019-11510",
        name: "Pulse Connect Secure arbitrary file read",
        what: "A crafted address reads any file from the VPN appliance with no sign-in, including saved passwords and sessions.",
        affected: "Pulse Connect Secure 8.2 before 8.2R12.1, 8.3 before 8.3R7.1 and 9.0 before 9.0R3.4.",
        fix: "Update the appliance (now Ivanti Connect Secure) to a supported version, then change every password and certificate it held.",
        check: "Read the version on the appliance's admin console. If it was ever exposed unpatched, treat its passwords as stolen.",
        packages: &[],
    },
    Cve {
        id: "CVE-2017-5638",
        name: "Apache Struts 2 remote code execution",
        what: "The Jakarta file upload parser runs expressions placed in a request's Content-Type header, so one request runs commands. It was used in the Equifax breach.",
        affected: "struts2-core 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1.",
        fix: "Update to a supported Struts version. 2.3.32 and 2.5.10.1 fixed this one, but later flaws affect them.",
        check: "Also look for struts2-core jars in WEB-INF/lib of apps already deployed.",
        packages: &[(
            "org.apache.struts:struts2-core",
            &[("2.3.0", "2.3.32"), ("2.5.0", "2.5.10.1")],
        )],
    },
    Cve {
        id: "CVE-2022-22965",
        name: "Spring4Shell: Spring remote code execution",
        what: "Spring's data binding lets request parameters reach the class loader, which an attacker can use to write and run a file on the server.",
        affected: "Spring Framework before 5.2.20 and 5.3.0 to 5.3.17, on JDK 9 or later. The known attack needs a WAR deployed on Tomcat.",
        fix: "Update Spring Framework to 5.3.18 or 5.2.20 or later, or Spring Boot to 2.6.6 or 2.5.12 or later.",
        check: "Also check how the app runs: a Spring Boot executable jar isn't open to the known attack, but should still be updated.",
        packages: &[
            ("org.springframework:spring-beans", SPRING),
            ("org.springframework:spring-webmvc", SPRING),
            ("org.springframework:spring-webflux", SPRING),
            ("org.springframework:spring-framework-bom", SPRING),
            (
                "org.springframework.boot:spring-boot-starter-web",
                SPRING_BOOT,
            ),
            (
                "org.springframework.boot:spring-boot-starter-webflux",
                SPRING_BOOT,
            ),
            (
                "org.springframework.boot:spring-boot-starter-parent",
                SPRING_BOOT,
            ),
            (
                "org.springframework.boot:spring-boot-dependencies",
                SPRING_BOOT,
            ),
            (BOOT_PLUGIN, SPRING_BOOT),
        ],
    },
    Cve {
        id: "CVE-2022-0847",
        name: "Dirty Pipe: Linux privilege escalation",
        what: "Any local user, or code in a container, can overwrite files they may only read, and so become root.",
        affected: "Linux kernel 5.8 and later, before 5.10.102, 5.15.25 and 5.16.11.",
        fix: "Update the kernel and restart. Containers use the host's kernel, so update the host, not the image.",
        check: "Run uname -r on each server. Distributions also fix older version numbers, so compare with your distribution's advisory.",
        packages: &[],
    },
    Cve {
        id: "CVE-2025-55182",
        name: "React2Shell: React Server Components remote code execution",
        what: "React Server Components unsafely decode what is sent to Server Function endpoints, so one request with no sign-in runs code on the server.",
        affected: "react-server-dom-webpack, -turbopack and -parcel 19.0.0, 19.1.0, 19.1.1 and 19.2.0, and Next.js 15 and 16 with the App Router.",
        fix: "Update React's server packages to 19.0.1, 19.1.2 or 19.2.1 or later, and Next.js to the latest patch of its line (15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7 or 16.0.7 at least). Then deploy again.",
        check: "If the app was online unpatched, change the secrets it could read. Other frameworks that bundle React Server Components need their own update.",
        packages: &[
            ("react-server-dom-webpack", REACT),
            ("react-server-dom-turbopack", REACT),
            ("react-server-dom-parcel", REACT),
            ("next", NEXT),
        ],
    },
    Cve {
        id: "CVE-2025-5777",
        name: "CitrixBleed 2: NetScaler memory overread",
        what: "A malformed request makes the appliance return pieces of its memory, which can hold session tokens that let an attacker in past multi-factor sign-in.",
        affected: "NetScaler ADC and Gateway 14.1 before 14.1-43.56 and 13.1 before 13.1-58.32, set up as a Gateway or AAA server. 12.1 and 13.0 no longer get updates.",
        fix: "Update to a fixed build, then end every active session, since stolen tokens keep working after the update.",
        check: "Run show ns version on the appliance and compare the build.",
        packages: &[],
    },
    Cve {
        id: "CVE-2026-125396",
        name: "Upload2Shell: Ghostscript sandbox escape to remote code execution",
        what: "A crafted image or PDF carrying PostScript reaches Ghostscript through an image or document conversion, escapes its -dSAFER sandbox through a use-after-free in the font loader, and runs a shell command as the rendering user.",
        affected: "Ghostscript before 10.08.0 (8 Sep 2026). Reached by anything that renders uploads with it: WordPress with Imagick (CVE-2026-65640, fixed in 7.0.4 and 6.9.7), CUPS print queues, and ImageMagick, Pillow or pyvips pipelines.",
        fix: "Update Ghostscript to 10.08.0, or a distribution build carrying the fix (Ubuntu USN-8949-1, Debian DSA-6516-1). Update every copy, including ones bundled in containers and app bundles: a host update doesn't touch a bundled one.",
        check: "Run gs --version wherever uploads are rendered, and check containers separately; 10.08.0 or later is fixed. Also check a file's real type before rendering, require sign-in on shared CUPS queues, and limit what the renderer may run.",
        packages: &[],
    },
];

/// The Spring Boot Gradle plugin, which sets the Spring version as Maven's parent does.
const BOOT_PLUGIN: &str = "org.springframework.boot:spring-boot-gradle-plugin";

/// What the project's files say about one package of a CVE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Affected,
    /// It is used, but its version couldn't be told.
    Unknown,
    /// Its version isn't one of the affected ones.
    Clear,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub cve: &'static str,
    pub status: Status,
    pub finding: Finding,
}

// -- Versions ----------------------------------------------------------------------------

/// A version to compare: its numbers, then how far before the release it is (a canary, beta
/// or release candidate comes before the release), then that pre-release's number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Version(Vec<u64>, u8, u64);

const RELEASE: u8 = 9;

fn version(s: &str) -> Option<Version> {
    let s = s.trim().trim_start_matches(['v', '=']);
    if s.ends_with('+')
        || s.contains([
            '[', ']', '(', ')', '^', '~', '*', '<', '>', ',', '$', ' ', '|', ':',
        ])
    {
        return None;
    }
    let s = s.split('+').next()?.to_ascii_lowercase();
    let mut numbers = Vec::new();
    let mut rest = s.as_str();
    loop {
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if end == 0 {
            break;
        }
        numbers.push(rest[..end].parse().ok()?);
        rest = &rest[end..];
        match rest.strip_prefix('.') {
            Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => rest = r,
            _ => break,
        }
    }
    let rest = rest.trim_start_matches(['.', '-', '_']);
    if numbers.is_empty() || rest == "x" {
        return None;
    }
    // 5.3 and 5.3.0 are the same.
    while numbers.last() == Some(&0) {
        numbers.pop();
    }
    let word: String = rest.chars().take_while(char::is_ascii_alphabetic).collect();
    let rank = match word.as_str() {
        "canary" | "experimental" | "dev" | "next" | "pre" => 0,
        "alpha" => 1,
        "beta" => 2,
        "m" | "milestone" => 3,
        "rc" | "cr" | "snapshot" => 4,
        // RELEASE, Final, GA, jre8 and the like.
        _ => RELEASE,
    };
    let n = if rank == RELEASE {
        0
    } else {
        let digits: String = rest[word.len()..]
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().unwrap_or(0)
    };
    Some(Version(numbers, rank, n))
}

fn status(found: Option<&str>, ranges: &[Range]) -> Status {
    let Some(v) = found.and_then(version) else {
        return Status::Unknown;
    };
    let within = |v: &Version| {
        ranges.iter().any(|(from, fixed)| {
            version(from).is_some_and(|f| *v >= f) && version(fixed).is_some_and(|f| *v < f)
        })
    };
    if within(&v) {
        Status::Affected
    } else if v.1 != RELEASE
        && within(&Version(v.0.clone(), RELEASE, 0))
        // Unless the range starts at a pre-release of this same version, and so says.
        && !ranges.iter().any(|(from, _)| version(from).is_some_and(|f| f.0 == v.0 && f.1 != RELEASE))
    {
        // A pre-release of an affected version: the advisories don't say.
        Status::Unknown
    } else {
        Status::Clear
    }
}

// -- The project's files -----------------------------------------------------------------

/// A package a file declares, with its version if the file says.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dep {
    name: String,
    version: Option<String>,
    file: PathBuf,
    line: usize,
}

const NPM_LOCKS: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
];

static JAR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([a-z][a-z0-9\-]*?)-(\d[\w.\-]*)\.jar$").unwrap());

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// The watched Maven package a jar's name says it is, and its version.
fn jar(name: &str) -> Option<(&'static str, String)> {
    let c = JAR.captures(name)?;
    let version = c[2].to_string();
    if ["-sources", "-javadoc", "-tests"]
        .iter()
        .any(|s| version.ends_with(s))
    {
        return None;
    }
    watched()
        .find(|w| w.split_once(':').is_some_and(|(_, a)| a == &c[1]))
        .map(|w| (w, version))
}

fn watched() -> impl Iterator<Item = &'static str> {
    CVES.iter().flat_map(|c| c.packages.iter().map(|(n, _)| *n))
}

fn is_package_file(name: &str) -> bool {
    matches!(
        name,
        "pom.xml" | "gradle.properties" | "gradle.lockfile" | "package.json"
    ) || name.ends_with(".gradle")
        || name.ends_with(".gradle.kts")
        || name.ends_with(".versions.toml")
        || jar(name).is_some()
}

/// The files read: Maven and Gradle builds, package.json, npm lock files, and jars of the
/// watched libraries, outside dependency and build folders.
pub fn find_files(root: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = find_lockfiles(root)
        .into_iter()
        .filter(|f| NPM_LOCKS.contains(&file_name(f).as_str()))
        .collect();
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
            if kind.is_dir() && !SKIP_DIRS.contains(&name.as_str()) {
                stack.push(entry.path());
            } else if kind.is_file() && is_package_file(&name) {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// Blanks out what `re` matches, keeping every line where it is.
fn blank(text: &str, re: &Regex) -> String {
    re.replace_all(text, |c: &Captures| {
        c[0].bytes()
            .map(|b| if b == b'\n' { '\n' } else { ' ' })
            .collect::<String>()
    })
    .into_owned()
}

fn line_at(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

macro_rules! re {
    ($name:ident, $re:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($re).unwrap());
    };
}
re!(XML_COMMENT, r"(?s)<!--.*?-->");
re!(EXCLUSIONS, r"(?s)<exclusions>.*?</exclusions>");
re!(
    POM_DEP,
    r"(?s)<(?:dependency|parent)>(.*?)</(?:dependency|parent)>"
);
re!(POM_GROUP, r"<groupId>\s*([^<]*?)\s*</groupId>");
re!(POM_ARTIFACT, r"<artifactId>\s*([^<]*?)\s*</artifactId>");
re!(POM_VERSION, r"<version>\s*([^<]*?)\s*</version>");
re!(POM_PROPERTIES, r"(?s)<properties>(.*?)</properties>");
re!(POM_PROPERTY, r"<([\w.\-]+)>\s*([^<]*?)\s*</[\w.\-]+>");
re!(GRADLE_COMMENT, r"(?ms)/\*.*?\*/|(?:^|[ \t])//[^\n]*");
re!(TOML_COMMENT, r"(?m)^\s*#[^\n]*");
re!(
    GRADLE_DEP,
    r#"['"]([A-Za-z][\w.\-]*):([\w.\-]+)(?::([^'":@]*))?(?:[:@][^'"]*)?['"]"#
);
re!(
    GRADLE_MAP,
    r#"group\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*name\s*[:=]\s*['"]([^'"]+)['"](?:\s*,\s*version\s*[:=]\s*['"]([^'"]+)['"])?"#
);
re!(
    GRADLE_BOOT,
    r#"['"]org\.springframework\.boot['"]\s*\)?\s*version\s*\(?\s*['"]([^'"]+)['"]"#
);
re!(
    GRADLE_SET,
    r#"([A-Za-z_][\w.\-]*)['"]?\s*\]?\s*=\s*['"]([^'"]+)['"]"#
);
re!(PROPERTIES_SET, r"(?m)^\s*([\w.\-]+)\s*[=:]\s*(\S+)");
re!(GRADLE_LOCK, r"(?m)^([\w.\-]+:[\w.\-]+):([^=\s]+)=");
re!(TOML_MODULE, r#"\bmodule\s*=\s*"([^"]+)""#);
re!(
    TOML_GROUP,
    r#"\bgroup\s*=\s*"([^"]+)"\s*,\s*name\s*=\s*"([^"]+)""#
);
re!(TOML_BOOT, r#"\bid\s*=\s*"org\.springframework\.boot""#);
re!(TOML_REF, r#"\bversion\.ref\s*=\s*"([^"]+)""#);
re!(TOML_VERSION, r#"\bversion\s*=\s*"([^"]+)""#);
re!(REFERENCE, r"\$\{([^}]+)\}|\$([A-Za-z_][\w.]*)");

type Props = HashMap<String, String>;

/// The version variables a build file sets.
fn properties(name: &str, text: &str) -> Props {
    let mut out = Props::new();
    let mut add = |c: Captures| {
        out.insert(c[1].to_string(), c[2].to_string());
        // `ext.log4jVersion` is used as `log4jVersion`.
        if let Some((_, last)) = c[1].rsplit_once('.') {
            out.entry(last.to_string())
                .or_insert_with(|| c[2].to_string());
        }
    };
    if name == "pom.xml" {
        for block in POM_PROPERTIES.captures_iter(text) {
            POM_PROPERTY.captures_iter(&block[1]).for_each(&mut add);
        }
    } else if name == "gradle.properties" {
        PROPERTIES_SET.captures_iter(text).for_each(&mut add);
    } else if name.ends_with(".gradle") || name.ends_with(".kts") || name.ends_with(".toml") {
        GRADLE_SET.captures_iter(text).for_each(&mut add);
    }
    out
}

/// Fills in the variables in a version: from its own file, else from the project's other
/// files. None when one isn't set anywhere.
fn resolve(version: &str, own: &Props, project: &Props) -> Option<String> {
    let mut v = version.trim().to_string();
    for _ in 0..5 {
        if !v.contains('$') {
            break;
        }
        let mut missing = false;
        v = REFERENCE
            .replace_all(&v, |c: &Captures| {
                let key = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
                let short = key.rsplit('.').next().unwrap_or(key);
                let value = [own, project]
                    .iter()
                    .find_map(|p| p.get(key).or_else(|| p.get(short)));
                missing |= value.is_none();
                value.cloned().unwrap_or_default()
            })
            .into_owned();
        if missing {
            return None;
        }
    }
    (!v.is_empty() && !v.contains('$')).then_some(v)
}

/// The watched packages a Maven, Gradle or npm manifest declares.
fn declared(file: &Path, text: &str, project: &Props) -> Vec<Dep> {
    let name = file_name(file);
    let own = properties(&name, text);
    let mut out: Vec<Dep> = Vec::new();
    let mut add = |package: String, version: Option<&str>, line: usize| {
        if watched().any(|w| w == package) {
            out.push(Dep {
                name: package,
                version: version
                    .filter(|v| !v.is_empty())
                    .and_then(|v| resolve(v, &own, project)),
                file: file.to_path_buf(),
                line,
            });
        }
    };
    if name == "pom.xml" {
        for c in POM_DEP.captures_iter(text) {
            if let (Some(g), Some(a)) = (POM_GROUP.captures(&c[1]), POM_ARTIFACT.captures(&c[1])) {
                let v = POM_VERSION.captures(&c[1]);
                add(
                    format!("{}:{}", &g[1], &a[1]),
                    v.as_ref().map(|v| v.get(1).unwrap().as_str()),
                    line_at(text, c.get(0).unwrap().start()),
                );
            }
        }
    } else if name == "gradle.lockfile" {
        for c in GRADLE_LOCK.captures_iter(text) {
            add(
                c[1].to_string(),
                Some(&c[2]),
                line_at(text, c.get(0).unwrap().start()),
            );
        }
    } else if name.ends_with(".versions.toml") {
        for (i, l) in text.lines().enumerate() {
            let package = TOML_MODULE
                .captures(l)
                .map(|c| c[1].to_string())
                .or_else(|| {
                    TOML_GROUP
                        .captures(l)
                        .map(|c| format!("{}:{}", &c[1], &c[2]))
                })
                .or_else(|| TOML_BOOT.is_match(l).then(|| BOOT_PLUGIN.to_string()));
            if let Some(package) = package {
                let v = TOML_REF
                    .captures(l)
                    .map(|c| format!("${{{}}}", &c[1]))
                    .or_else(|| TOML_VERSION.captures(l).map(|c| c[1].to_string()));
                add(package, v.as_deref(), i + 1);
            } else if let Some(c) = GRADLE_DEP.captures(l) {
                add(
                    format!("{}:{}", &c[1], &c[2]),
                    c.get(3).map(|v| v.as_str()),
                    i + 1,
                );
            }
        }
    } else if name == "package.json" {
        let json: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
        for group in ["dependencies", "devDependencies"] {
            for (n, v) in json[group].as_object().into_iter().flatten() {
                add(n.clone(), v.as_str(), line_of(file, n));
            }
        }
    } else if name.ends_with(".gradle") || name.ends_with(".gradle.kts") {
        for c in GRADLE_DEP
            .captures_iter(text)
            .chain(GRADLE_MAP.captures_iter(text))
        {
            add(
                format!("{}:{}", &c[1], &c[2]),
                c.get(3).map(|v| v.as_str()),
                line_at(text, c.get(0).unwrap().start()),
            );
        }
        for c in GRADLE_BOOT.captures_iter(text) {
            add(
                BOOT_PLUGIN.into(),
                Some(&c[1]),
                line_at(text, c.get(0).unwrap().start()),
            );
        }
    }
    out
}

/// A file's text without its comments (and, in a pom, the dependencies it leaves out).
fn read(file: &Path) -> Option<String> {
    let text = String::from_utf8_lossy(&std::fs::read(file).ok()?).into_owned();
    let name = file_name(file);
    Some(if name == "pom.xml" {
        blank(&blank(&text, &XML_COMMENT), &EXCLUSIONS)
    } else if name.ends_with(".gradle") || name.ends_with(".kts") {
        blank(&text, &GRADLE_COMMENT)
    } else if name.ends_with(".toml") || name == "gradle.properties" {
        blank(&text, &TOML_COMMENT)
    } else {
        text
    })
}

/// Looks for the watched packages in the project's files, and says which versions are
/// affected. Reads only; nothing leaves the computer.
pub fn check(root: &Path, progress: &Arc<Mutex<Progress<Hit>>>, cancel: &AtomicBool) {
    let files = find_files(root);
    if let Ok(mut p) = progress.lock() {
        p.total = files.len();
    }
    // Variables are often set in a parent pom or gradle.properties. One set to different
    // values in different files isn't used outside its own.
    let mut project = Props::new();
    let mut unclear = HashSet::new();
    for f in &files {
        let name = file_name(f);
        if name.ends_with(".jar") || name == "package.json" || NPM_LOCKS.contains(&name.as_str()) {
            continue;
        }
        for (k, v) in read(f).map(|t| properties(&name, &t)).unwrap_or_default() {
            if project.get(&k).is_some_and(|old| *old != v) {
                unclear.insert(k.clone());
            }
            project.insert(k, v);
        }
    }
    project.retain(|k, _| !unclear.contains(k));

    let mut deps: Vec<Dep> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let name = file_name(f);
        if let Some((package, version)) = jar(&name) {
            deps.push(Dep {
                name: package.into(),
                version: Some(version),
                file: f.clone(),
                line: 0,
            });
        } else if let Some(text) = read(f) {
            if NPM_LOCKS.contains(&name.as_str()) {
                for p in parse_lockfile(f, &text) {
                    if watched().any(|w| w == p.name) {
                        let line = line_of(f, &p.name);
                        deps.push(Dep {
                            name: p.name,
                            version: Some(p.version),
                            file: f.clone(),
                            line,
                        });
                    }
                }
            } else {
                deps.extend(declared(f, &text, &project));
            }
        }
        if let Ok(mut p) = progress.lock() {
            p.done_count = i + 1;
        }
    }

    // A version left out, or a range, is settled where another file gives the exact one
    // (a lock file, a parent pom), or by Spring Boot, which picks Spring's.
    let known: HashSet<String> = deps
        .iter()
        .filter(|d| d.version.as_deref().and_then(version).is_some())
        .map(|d| d.name.clone())
        .collect();
    let boot = known
        .iter()
        .any(|n| n.starts_with("org.springframework.boot:"));
    deps.retain(|d| {
        d.version.as_deref().and_then(version).is_some()
            || !(known.contains(&d.name) || boot && d.name.starts_with("org.springframework"))
    });

    let mut seen = HashSet::new();
    let mut hits = Vec::new();
    for cve in CVES {
        for (package, ranges) in cve.packages {
            for d in deps.iter().filter(|d| d.name == *package) {
                if !seen.insert((cve.id, d.name.clone(), d.version.clone(), d.file.clone())) {
                    continue;
                }
                let status = status(d.version.as_deref(), ranges);
                hits.push(Hit {
                    cve: cve.id,
                    status,
                    finding: Finding {
                        severity: match status {
                            Status::Affected => Severity::High,
                            Status::Unknown => Severity::Medium,
                            Status::Clear => Severity::Info,
                        },
                        title: match &d.version {
                            Some(v) => format!("{} {v}", d.name),
                            None => d.name.clone(),
                        },
                        file: Some(d.file.clone()),
                        line: d.line,
                        snippet: String::new(),
                        detail: String::new(),
                    },
                });
            }
        }
    }
    hits.sort_by_key(|h| h.status);
    if let Ok(mut p) = progress.lock() {
        p.rows = hits;
    }
}

// -- More CVEs ---------------------------------------------------------------------------

/// CISA's catalog of vulnerabilities known to be exploited (public domain).
pub const KEV: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// How many more CVEs each "View more" shows.
pub const MORE: usize = 10;

/// The catalog is about 2 MB; more than this isn't it.
const MAX_CATALOG: u64 = 20 * 1024 * 1024;

/// One CVE in CISA's catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exploited {
    pub id: String,
    pub name: String,
    /// The vendor and product.
    pub product: String,
    pub what: String,
    pub action: String,
    /// When CISA added it, as 2026-12-23.
    pub added: String,
    /// Known to be used in ransomware attacks.
    pub ransomware: bool,
}

impl Exploited {
    pub fn url(&self) -> String {
        format!("https://nvd.nist.gov/vuln/detail/{}", self.id)
    }
}

/// `CVE-` and digits: the id goes in a link.
fn is_cve_id(id: &str) -> bool {
    id.strip_prefix("CVE-")
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(y, n)| {
            [y, n]
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// The catalog's CVEs, last added first, without the ten in `CVES`.
fn parse_catalog(text: &str) -> Result<Vec<Exploited>, String> {
    let json: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let list = json["vulnerabilities"]
        .as_array()
        .ok_or("no vulnerabilities in it")?;
    let mut out: Vec<Exploited> = list
        .iter()
        .filter_map(|v| {
            let s = |k: &str| v[k].as_str().unwrap_or("").trim().to_string();
            let id = s("cveID");
            (is_cve_id(&id) && !CVES.iter().any(|c| c.id == id)).then(|| Exploited {
                name: s("vulnerabilityName"),
                product: format!("{} {}", s("vendorProject"), s("product"))
                    .trim()
                    .to_string(),
                what: s("shortDescription"),
                action: s("requiredAction"),
                added: s("dateAdded"),
                ransomware: s("knownRansomwareCampaignUse") == "Known",
                id,
            })
        })
        .collect();
    // Dates as 2026-12-23 sort as text. The order within a day is kept.
    out.sort_by(|a, b| b.added.cmp(&a.added));
    Ok(out)
}

/// Downloads the catalog from `url`. Only the download is asked for: nothing about the
/// project goes with it.
pub fn load_more(url: &str, progress: &Arc<Mutex<Progress<Exploited>>>) {
    let get = || -> Result<Vec<Exploited>, String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        let mut reply = agent.get(url).call().map_err(|e| e.to_string())?;
        let text = reply
            .body_mut()
            .with_config()
            .limit(MAX_CATALOG)
            .read_to_string()
            .map_err(|e| e.to_string())?;
        parse_catalog(&text)
    };
    let result = get();
    if let Ok(mut p) = progress.lock() {
        match result {
            Ok(rows) => p.rows = rows,
            Err(e) => p.error = Some(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_scan::test_server::{Ans, serve};

    fn scan(name: &str, files: &[(&str, &str)]) -> Vec<(String, Status, String, usize)> {
        let dir =
            std::env::temp_dir().join(format!("alcatrace-cves-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (f, text) in files {
            let path = dir.join(f);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let progress = Arc::new(Mutex::new(Progress::default()));
        check(&dir, &progress, &AtomicBool::new(false));
        std::fs::remove_dir_all(&dir).unwrap();
        let p = progress.lock().unwrap();
        p.rows
            .iter()
            .map(|h| {
                (
                    h.cve.to_string(),
                    h.status,
                    h.finding.title.clone(),
                    h.finding.line,
                )
            })
            .collect()
    }

    fn hit(cve: &str, s: Status, title: &str, line: usize) -> (String, Status, String, usize) {
        (cve.into(), s, title.into(), line)
    }

    #[test]
    fn the_cves_are_listed_once_with_readable_ranges() {
        assert_eq!(CVES.len(), 11);
        assert_eq!(CVES.iter().map(|c| c.id).collect::<HashSet<_>>().len(), 11);
        assert_eq!(CVES.iter().filter(|c| c.in_projects()).count(), 4);
        for (n, ranges) in CVES.iter().flat_map(|c| c.packages) {
            for (from, fixed) in *ranges {
                assert!(
                    version(from).unwrap() < version(fixed).unwrap(),
                    "{n} {from} {fixed}"
                );
            }
        }
    }

    #[test]
    fn versions_are_told_affected_or_fixed() {
        let of = |package: &str, v: &str| {
            let ranges = CVES
                .iter()
                .flat_map(|c| c.packages)
                .find(|(n, _)| *n == package)
                .unwrap()
                .1;
            status(Some(v), ranges)
        };
        let log4j = "org.apache.logging.log4j:log4j-core";
        for v in ["2.0-beta9", "2.0", "2.3", "2.12.1", "2.13.0", "2.14.1"] {
            assert_eq!(of(log4j, v), Status::Affected, "{v}");
        }
        for v in [
            "2.3.1",
            "2.12.2",
            "2.12.4",
            "2.15.0",
            "2.17.1",
            "3.0.0-beta1",
        ] {
            assert_eq!(of(log4j, v), Status::Clear, "{v}");
        }
        let struts = "org.apache.struts:struts2-core";
        assert_eq!(of(struts, "2.5.10"), Status::Affected);
        assert_eq!(of(struts, "2.5.10.1"), Status::Clear);
        assert_eq!(of(struts, "6.3.0"), Status::Clear);
        let spring = "org.springframework:spring-beans";
        assert_eq!(of(spring, "5.2.19.RELEASE"), Status::Affected);
        assert_eq!(of(spring, "5.2.20.RELEASE"), Status::Clear);
        assert_eq!(of(spring, "4.3.30.RELEASE"), Status::Affected);
        assert_eq!(of(spring, "5.3.17"), Status::Affected);
        assert_eq!(of(spring, "5.3.18"), Status::Clear);
        for v in [
            "14.3.0-canary.77",
            "15.0.4",
            "15.5.6",
            "16.0.6",
            "15.6.0-canary.57",
        ] {
            assert_eq!(of("next", v), Status::Affected, "{v}");
        }
        for v in [
            "14.2.30",
            "14.3.0-canary.76",
            "15.0.5",
            "15.5.7",
            "15.6.0-canary.58",
            "16.0.7",
            "16.1.0",
        ] {
            assert_eq!(of("next", v), Status::Clear, "{v}");
        }
        let react = "react-server-dom-webpack";
        assert_eq!(of(react, "19.2.0"), Status::Affected);
        assert_eq!(of(react, "19.2.1"), Status::Clear);
        // Not said by the advisories, or not one version: never called safe.
        for v in [
            "19.0.0-rc-66855b96-20241106",
            "^19.0.0",
            "latest",
            "19.x",
            "19.+",
            "[19.0,20.0)",
        ] {
            assert_eq!(of(react, v), Status::Unknown, "{v}");
        }
    }

    #[test]
    fn maven_builds_are_read() {
        let parent = "<project>\n<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.6.5</version></parent>\n<properties><log4j.version>2.14.1</log4j.version></properties>\n</project>";
        let child = "<project><dependencies>\n<!-- <dependency><groupId>org.apache.struts</groupId><artifactId>struts2-core</artifactId><version>2.3.1</version></dependency> -->\n<dependency>\n<groupId>org.apache.logging.log4j</groupId>\n<artifactId>log4j-core</artifactId>\n<version>${log4j.version}</version>\n</dependency>\n<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>\n<dependency><groupId>a</groupId><artifactId>b</artifactId><version>1</version><exclusions><exclusion><groupId>org.apache.struts</groupId><artifactId>struts2-core</artifactId></exclusion></exclusions></dependency>\n</dependencies></project>";
        assert_eq!(
            scan(
                "maven",
                &[
                    ("pom.xml", parent),
                    ("app/pom.xml", child),
                    ("target/pom.xml", child)
                ]
            ),
            [
                hit(
                    "CVE-2021-44228",
                    Status::Affected,
                    "org.apache.logging.log4j:log4j-core 2.14.1",
                    3
                ),
                hit(
                    "CVE-2022-22965",
                    Status::Affected,
                    "org.springframework.boot:spring-boot-starter-parent 2.6.5",
                    2
                ),
            ]
        );
        // A version set nowhere in the project isn't guessed.
        assert_eq!(
            scan("maven-unset", &[("pom.xml", child)])[0],
            hit(
                "CVE-2021-44228",
                Status::Unknown,
                "org.apache.logging.log4j:log4j-core",
                3
            )
        );
    }

    #[test]
    fn gradle_builds_and_jars_are_read() {
        let build = "plugins { id 'org.springframework.boot' version '2.7.0' }\next.strutsVersion = '2.5.10'\ndependencies {\n  // implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n  implementation \"org.apache.struts:struts2-core:$strutsVersion\"\n  implementation group: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.17.1'\n}\n";
        assert_eq!(
            scan(
                "gradle",
                &[
                    ("build.gradle", build),
                    ("web/WEB-INF/lib/log4j-core-2.11.0.jar", ""),
                    ("web/WEB-INF/lib/log4j-core-2.11.0-sources.jar", "")
                ]
            ),
            [
                hit(
                    "CVE-2021-44228",
                    Status::Affected,
                    "org.apache.logging.log4j:log4j-core 2.11.0",
                    0
                ),
                hit(
                    "CVE-2017-5638",
                    Status::Affected,
                    "org.apache.struts:struts2-core 2.5.10",
                    5
                ),
                hit(
                    "CVE-2021-44228",
                    Status::Clear,
                    "org.apache.logging.log4j:log4j-core 2.17.1",
                    6
                ),
                hit(
                    "CVE-2022-22965",
                    Status::Clear,
                    "org.springframework.boot:spring-boot-gradle-plugin 2.7.0",
                    1
                ),
            ]
        );
        let catalog = "[versions]\nlog4j = \"2.14.0\"\n[libraries]\nlog4j-core = { module = \"org.apache.logging.log4j:log4j-core\", version.ref = \"log4j\" }\nstruts = \"org.apache.struts:struts2-core:6.4.0\"\n";
        assert_eq!(
            scan("catalog", &[("gradle/libs.versions.toml", catalog)]),
            [
                hit(
                    "CVE-2021-44228",
                    Status::Affected,
                    "org.apache.logging.log4j:log4j-core 2.14.0",
                    4
                ),
                hit(
                    "CVE-2017-5638",
                    Status::Clear,
                    "org.apache.struts:struts2-core 6.4.0",
                    5
                ),
            ]
        );
        assert_eq!(
            scan(
                "gradle-lock",
                &[(
                    "gradle.lockfile",
                    "org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\n"
                )]
            ),
            [hit(
                "CVE-2021-44228",
                Status::Affected,
                "org.apache.logging.log4j:log4j-core 2.14.1",
                1
            )]
        );
    }

    /// Newest first, without the ten already listed or anything that isn't a CVE id.
    #[test]
    fn the_catalog_is_downloaded_and_read() {
        let url = serve(|_, r| match r.target().as_str() {
            "/kev.json" => Ans::new(
                200,
                r#"{"vulnerabilities":[
                    {"cveID":"CVE-2020-1","dateAdded":"2021-11-03","vendorProject":"A","product":"B","vulnerabilityName":"Old","knownRansomwareCampaignUse":"Known"},
                    {"cveID":"CVE-2021-44228","dateAdded":"2021-12-10"},
                    {"cveID":"CVE-2026-1/../x","dateAdded":"2026-12-24"},
                    {"cveID":"CVE-2026-2","dateAdded":"2026-12-23","vulnerabilityName":"New","shortDescription":"What","requiredAction":"Do","knownRansomwareCampaignUse":"Unknown"}
                ]}"#,
            ),
            "/other" => Ans::new(200, "<html>"),
            _ => Ans::new(500, ""),
        });
        let load = |path: &str| {
            let p = Arc::new(Mutex::new(Progress::default()));
            load_more(&format!("{url}{path}"), &p);
            let p = p.lock().unwrap();
            (p.rows.clone(), p.error.is_some())
        };
        let (rows, failed) = load("/kev.json");
        assert!(!failed);
        assert_eq!(
            rows.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            ["CVE-2026-2", "CVE-2020-1"]
        );
        assert_eq!(
            (
                rows[1].product.as_str(),
                rows[1].ransomware,
                rows[0].ransomware
            ),
            ("A B", true, false)
        );
        assert_eq!(load("/other"), (vec![], true));
        assert_eq!(load("/broken"), (vec![], true));
    }

    /// The real catalog. Needs the network: `cargo test -- --ignored the_real_catalog`.
    #[test]
    #[ignore]
    fn the_real_catalog_loads() {
        let p = Arc::new(Mutex::new(Progress::default()));
        load_more(KEV, &p);
        let p = p.lock().unwrap();
        assert_eq!(p.error, None);
        assert!(p.rows.len() > 1000, "{}", p.rows.len());
        assert!(
            p.rows
                .iter()
                .all(|e| !e.name.is_empty() && !e.what.is_empty() && !e.action.is_empty())
        );
        assert!(p.rows.is_sorted_by(|a, b| a.added >= b.added));
    }

    #[test]
    fn npm_projects_are_read() {
        let package = "{\n\"dependencies\": {\n\"next\": \"^15.0.0\"\n}\n}";
        // The lock file has the version really installed.
        let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/next":{"version":"15.0.3"}}}"#;
        let got = scan(
            "npm",
            &[("package.json", package), ("package-lock.json", lock)],
        );
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].1, got[0].2.as_str()),
            (Status::Affected, "next 15.0.3")
        );
        // Without one, a range could be either.
        assert_eq!(
            scan("npm-range", &[("package.json", package)]),
            [hit("CVE-2025-55182", Status::Unknown, "next ^15.0.0", 3)]
        );
        assert!(
            scan(
                "npm-none",
                &[("package.json", "{\"dependencies\":{\"react\":\"19.0.0\"}}")]
            )
            .is_empty()
        );
    }
}
