//! Route discovery: finds a running server's routes from its base URL, the ways people
//! map a site before testing it.
//!
//! - What the site publishes: robots.txt, sitemaps, `.well-known` files and web manifests.
//! - API documentation: OpenAPI and Swagger files at the usual paths (JSON or YAML), and
//!   the files a Swagger UI points at.
//! - Route lists frameworks serve: Spring actuator mappings, Rails' route table, the
//!   WordPress REST index, Next.js build manifests and Django's debug "not found" page.
//! - GraphQL endpoints, and their operations when introspection is on.
//! - Pages: links, forms, `Link` headers and redirects, following links on the same site.
//! - JavaScript: paths and API calls in the site's scripts and their source maps, and
//!   the lazily loaded scripts they name.
//! - Guesses: common paths, and common resource names under the API prefixes found,
//!   told apart from the server's own "not found" page.
//! - Archives, only when asked: URLs the Wayback Machine has seen for the host.
//!
//! Everything is a GET, except the read-only GraphQL introspection query, and nothing is
//! followed off the site. Routes that would sign out or delete are found but never
//! requested.

use crate::security_probes::marker;
use crate::security_scan::{Progress, Reply, clip, is_local, request, similar};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Where a route was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    ApiDocs,
    Framework,
    GraphQl,
    Robots,
    Sitemap,
    WellKnown,
    Crawl,
    Form,
    Script,
    SourceMap,
    Guess,
    Archive,
}

impl Source {
    pub const ALL: [Source; 12] = [
        Source::ApiDocs,
        Source::Framework,
        Source::GraphQl,
        Source::Robots,
        Source::Sitemap,
        Source::WellKnown,
        Source::Crawl,
        Source::Form,
        Source::Script,
        Source::SourceMap,
        Source::Guess,
        Source::Archive,
    ];

    /// Its name (English; pass it through `tr`).
    pub fn label(self) -> &'static str {
        match self {
            Source::ApiDocs => "API docs",
            Source::Framework => "Framework",
            Source::GraphQl => "GraphQL",
            Source::Robots => "robots.txt",
            Source::Sitemap => "Sitemap",
            Source::WellKnown => "Well-known",
            Source::Crawl => "Links",
            Source::Form => "Forms",
            Source::Script => "JavaScript",
            Source::SourceMap => "Source maps",
            Source::Guess => "Guessed",
            Source::Archive => "Web archive",
        }
    }
}

/// A route found on the server.
#[derive(Debug, Clone, PartialEq)]
pub struct FoundRoute {
    /// The path, with ids and parameters as `{name}`: `/api/users/{id}`.
    pub path: String,
    /// A URL to it: a real one when one was seen, else the path on the base URL.
    pub url: String,
    /// The methods it takes, when known; `ANY` when not.
    pub methods: BTreeSet<String>,
    pub sources: BTreeSet<Source>,
    /// What the server answered for it, when it was requested.
    pub status: Option<u16>,
    /// The server answered with its own "not found" page.
    pub missing: bool,
    /// Where it was first seen: a script, a page, a documentation file.
    pub seen_in: String,
    /// The body it expects, with sample values: from its API docs, a form, or the call
    /// in a script. An empty object when nothing says.
    pub body: Value,
    /// The headers it expects (Content-Type, Authorization, API keys). Empty when
    /// nothing says.
    pub headers: Map<String, Value>,
}

/// One request made while looking, and what it gave.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub source: Source,
    /// What was sent: "GET /robots.txt".
    pub sent: String,
    pub status: Option<u16>,
    /// How many new routes it gave.
    pub found: usize,
    pub note: String,
}

/// What discovery reports as it goes: routes (updated in place as they are seen again)
/// and the requests that found them.
#[derive(Debug, Clone, PartialEq)]
pub enum Discovered {
    Route(FoundRoute),
    Step(Step),
}

#[derive(Debug, Clone)]
pub struct RoutesConfig {
    pub base: String,
    pub headers: Vec<(String, String)>,
    /// Pages to read when following links; 0 reads none.
    pub crawl_pages: usize,
    /// Try common paths, and common names under the API prefixes found.
    pub guess: bool,
    /// Request each route found that has no status yet.
    pub check: bool,
    /// Ask the Wayback Machine for the host's archived URLs (not for local servers).
    pub archive: bool,
}

/// The most scripts read, lazily loaded chunks included.
pub const MAX_SCRIPTS: usize = 80;
/// The most routes requested to see what they answer.
pub const MAX_CHECKS: usize = 300;
/// The most sitemap files read.
const MAX_SITEMAPS: usize = 20;
/// The most URLs taken from sitemaps or the archive.
const MAX_LISTED: usize = 5000;
const WORKERS: usize = 8;

const DOC_PATHS: &[&str] = &[
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger.yaml",
    "/api-docs",
    "/api-docs.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/v3/api-docs/swagger-config",
    "/swagger/v1/swagger.json",
    "/swagger/doc.json",
    "/swagger-resources",
    "/api/openapi.json",
    "/api/swagger.json",
    "/api/v1/openapi.json",
    "/api/v1/swagger.json",
    "/api/docs/openapi.json",
    "/docs/openapi.json",
    "/api/schema/",
    "/swagger-ui/index.html",
    "/swagger-ui.html",
    "/swagger",
    "/docs",
    "/redoc",
];

const GRAPHQL_PATHS: &[&str] = &[
    "/graphql",
    "/api/graphql",
    "/graphql/v1",
    "/v1/graphql",
    "/gql",
    "/query",
];

const WELL_KNOWN: &[&str] = &[
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/security.txt",
    "/.well-known/apple-app-site-association",
    "/apple-app-site-association",
    "/manifest.json",
    "/site.webmanifest",
];

const FRAMEWORK_PATHS: &[&str] = &[
    "/actuator",
    "/actuator/mappings",
    "/mappings",
    "/rails/info/routes",
    "/wp-json/",
];

/// Common paths tried at the root.
pub const COMMON: &[&str] = &[
    "admin",
    "administrator",
    "admin/login",
    "dashboard",
    "login",
    "logout",
    "signin",
    "signup",
    "register",
    "auth",
    "auth/login",
    "oauth",
    "oauth/token",
    "oauth/authorize",
    "sso",
    "account",
    "accounts",
    "profile",
    "me",
    "user",
    "users",
    "api",
    "api/v1",
    "api/v2",
    "api/v3",
    "v1",
    "v2",
    "v3",
    "rest",
    "graphiql",
    "playground",
    "health",
    "healthz",
    "healthcheck",
    "status",
    "ping",
    "ready",
    "readyz",
    "livez",
    "metrics",
    "info",
    "version",
    "debug",
    "config",
    "settings",
    "env",
    "actuator/health",
    "actuator/info",
    "upload",
    "uploads",
    "files",
    "download",
    "downloads",
    "static",
    "assets",
    "public",
    "media",
    "images",
    "search",
    "cart",
    "checkout",
    "orders",
    "products",
    "payments",
    "billing",
    "webhook",
    "webhooks",
    "callback",
    "internal",
    "private",
    "test",
    "dev",
    "staging",
    "beta",
    "old",
    "backup",
    "console",
    "phpmyadmin",
    "wp-admin",
    "wp-login.php",
    "xmlrpc.php",
    "server-status",
    "server-info",
    "cgi-bin/",
    "socket.io/",
    "ws",
    "api/users",
    "api/user",
    "api/auth",
    "api/login",
    "api/me",
    "api/health",
    "api/status",
    "api/admin",
    "api/config",
    "api/v1/users",
    "api/v1/health",
    "api/v1/auth",
    "api/docs",
    "admin/api",
    "manage",
    "management",
    "monitoring",
    "jobs",
    "queue",
    "sidekiq",
    "horizon",
    "telescope",
    "_debugbar",
    "silk",
    "__debug__",
    "django-admin",
    "admin/",
    // Metadata, build and framework-info endpoints that quietly leak versions, config,
    // routes or secrets. A plain app often keeps these under /misc or /metadata.
    "metadata",
    "misc",
    "misc/metadata",
    "api/metadata",
    "api/v1/metadata",
    "build-info",
    "buildinfo",
    "app-info",
    "actuator",
    "actuator/env",
    "actuator/beans",
    "actuator/mappings",
    "actuator/configprops",
    "actuator/heapdump",
    "actuator/threaddump",
    "actuator/metrics",
    "debug/vars",
    "debug/pprof/",
    "graphql",
    "api/graphql",
    "openapi.json",
    "swagger.json",
    "api-docs",
    "v2/api-docs",
    ".well-known/openid-configuration",
];

/// Common names tried under each API prefix found (`/api`, `/api/v1`).
pub const RESOURCES: &[&str] = &[
    "users",
    "user",
    "me",
    "auth",
    "login",
    "logout",
    "register",
    "token",
    "refresh",
    "session",
    "sessions",
    "profile",
    "account",
    "accounts",
    "admin",
    "health",
    "status",
    "config",
    "settings",
    "search",
    "files",
    "upload",
    "orders",
    "products",
    "items",
    "posts",
    "comments",
    "payments",
    "notifications",
    "messages",
    "roles",
    "permissions",
    "teams",
    "organizations",
    "projects",
    "reports",
    "export",
    "webhooks",
    "keys",
    "tokens",
    "logs",
    "events",
    "metrics",
    "version",
    "docs",
];

/// Routes that may change something when asked for, so they are listed but never sent.
fn unsafe_to_request(path: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)log-?out|sign-?out|delete|remove|destroy|unsubscribe|revoke|reset|deactivate|/kill|shutdown|restart").unwrap())
        .is_match(path)
}

// ---------------------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------------------

/// `scheme://host[:port]` of a URL, lower case.
pub fn origin_of(url: &str) -> String {
    let url = url.trim();
    let scheme = url
        .split("://")
        .next()
        .unwrap_or("http")
        .to_ascii_lowercase();
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    format!("{scheme}://{}", host.to_ascii_lowercase())
}

fn host_of(url: &str) -> String {
    origin_of(url).split("://").nth(1).unwrap_or("").to_string()
}

/// A link on `page` made absolute: `../a`, `a`, `/a`, `//host/a`, `https://host/a`.
pub fn resolve(page: &str, link: &str) -> Option<String> {
    let link = decode_entities(link.trim());
    let lower = link.to_ascii_lowercase();
    if link.is_empty()
        || link.starts_with('#')
        || [
            "mailto:",
            "javascript:",
            "data:",
            "tel:",
            "blob:",
            "about:",
            "sms:",
        ]
        .iter()
        .any(|s| lower.starts_with(s))
    {
        return None;
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(link);
    }
    let origin = origin_of(page);
    if let Some(rest) = link.strip_prefix("//") {
        return Some(format!(
            "{}://{rest}",
            origin.split("://").next().unwrap_or("http")
        ));
    }
    if link.starts_with('/') {
        return Some(format!("{origin}{link}"));
    }
    if link.contains(':') && !link.contains('/') {
        return None;
    }
    // Relative to the page's folder.
    let path = page_path(page);
    let dir = &path[..path.rfind('/').map(|i| i + 1).unwrap_or(0)];
    let mut parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in link.split('/') {
        match seg {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let trailing = if link.ends_with('/') { "/" } else { "" };
    Some(format!("{origin}/{}{trailing}", parts.join("/")))
}

/// The path of a URL, without its query or fragment.
fn page_path(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let p = rest.find('/').map(|i| &rest[i..]).unwrap_or("/");
    p.split(['?', '#']).next().unwrap_or("/").to_string()
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x2F;", "/")
        .replace("\\/", "/")
}

const STATIC_EXT: &[&str] = &[
    "css", "js", "mjs", "cjs", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif",
    "bmp", "woff", "woff2", "ttf", "eot", "otf", "mp4", "webm", "mp3", "wav", "ogg", "pdf", "zip",
    "gz", "ts", "tsx", "jsx", "scss", "less", "vue", "svelte",
];

/// A path made into a route: parameters written `{name}`, ids made `{id}`, no trailing
/// slash, and nothing for static files or text that isn't a path.
pub fn template(path: &str) -> Option<String> {
    static ID: OnceLock<Regex> = OnceLock::new();
    static PARAM: OnceLock<Regex> = OnceLock::new();
    let id = ID.get_or_init(|| {
        Regex::new(r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24}|[0-9a-fA-F]{32,64})$").unwrap()
    });
    let param = PARAM.get_or_init(|| Regex::new(r"^(?:\$\{\s*([\w.]+)[^}]*\}|:(\w+)\??|<(?:\w+:)?(\w+)>|\[\.{0,3}(\w+)\]|\{(\w+)[^}]*\})$").unwrap());
    // Python-style groups (WordPress, Django `re_path`) hold `?`, so they go first.
    static GROUP: OnceLock<Regex> = OnceLock::new();
    let group = GROUP.get_or_init(|| Regex::new(r"\(\?P<(\w+)>[^/]*?\)").unwrap());
    let path = group.replace_all(path, "{$1}");
    let path = path.split(['?', '#']).next().unwrap_or("");
    if !path.starts_with('/') || path.starts_with("//") || path.len() > 300 {
        return None;
    }
    if path.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | '\\' | '|' | '^' | ',' | ';' | '!' | '*' | '@'
            )
    }) {
        return None;
    }
    let mut out = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if let Some(c) = param.captures(seg) {
            let name = (1..=5)
                .find_map(|i| c.get(i))
                .map(|m| m.as_str())
                .unwrap_or("id");
            out.push(format!("{{{}}}", name.rsplit('.').next().unwrap_or(name)));
        } else if id.is_match(seg) {
            out.push("{id}".to_string());
        } else if seg.contains('{')
            || seg.contains('}')
            || seg.contains('$')
            || seg.contains('<')
            || seg.contains('>')
            || seg.contains('(')
        {
            return None;
        } else {
            out.push(seg.to_string());
        }
    }
    if let Some(last) = out.last()
        && let Some((_, ext)) = last.rsplit_once('.')
        && STATIC_EXT.contains(&ext.to_ascii_lowercase().as_str())
    {
        return None;
    }
    Some(format!("/{}", out.join("/")))
}

/// A route's path with every parameter made the same, to compare routes written for
/// different frameworks (`/users/:id`, `/users/<int:id>`, `/users/{userId}`).
pub fn shape(path: &str) -> String {
    let t = template(path).unwrap_or_else(|| path.to_string());
    t.split('/')
        .map(|s| if s.starts_with('{') { "{}" } else { s })
        .collect::<Vec<_>>()
        .join("/")
        .to_ascii_lowercase()
}

// ---------------------------------------------------------------------------------------
// What pages, scripts and documents name
// ---------------------------------------------------------------------------------------

/// A route as a document, page or script describes it: its method and path, and the
/// body and headers it expects, when they are known.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub method: String,
    pub path: String,
    pub body: Option<Value>,
    pub headers: Map<String, Value>,
}

impl Call {
    fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            body: None,
            headers: Map::new(),
        }
    }
}

/// Fills `into` with what `new` adds: keys it lacks, and values for keys still empty.
pub fn merge(into: &mut Value, new: &Value) {
    match (into, new) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                match a.get_mut(k) {
                    Some(old) if is_blank(old) && !is_blank(v) => *old = v.clone(),
                    Some(old) => merge(old, v),
                    None => {
                        a.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (a, b) if is_blank(a) && !is_blank(b) => *a = b.clone(),
        _ => {}
    }
}

fn is_blank(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

// -- What API documents say a route expects ------------------------------------------------

/// Follows `$ref`s (`#/components/schemas/User`) to what they point at.
fn deref<'a>(v: &'a Value, doc: &'a Value) -> &'a Value {
    let mut v = v;
    for _ in 0..8 {
        match v
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix('#'))
            .and_then(|p| doc.pointer(p))
        {
            Some(t) => v = t,
            None => break,
        }
    }
    v
}

/// A sample value for a JSON schema: its example or default, else an ordinary value of
/// its type, with objects filled in field by field.
pub fn sample(schema: &Value, doc: &Value, depth: usize) -> Value {
    if depth > 6 {
        return Value::Null;
    }
    let s = deref(schema, doc);
    for k in ["example", "default"] {
        if let Some(v) = s.get(k) {
            return v.clone();
        }
    }
    if let Some(v) = s
        .get("examples")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        return v.clone();
    }
    if let Some(v) = s
        .get("enum")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        return v.clone();
    }
    if let Some(all) = s.get("allOf").and_then(Value::as_array) {
        let mut out = json!({});
        for part in all {
            merge(&mut out, &sample(part, doc, depth + 1));
        }
        return out;
    }
    for k in ["oneOf", "anyOf"] {
        if let Some(first) = s.get(k).and_then(Value::as_array).and_then(|a| a.first()) {
            return sample(first, doc, depth + 1);
        }
    }
    let ty = match s.get("type") {
        Some(Value::String(t)) => t.as_str(),
        // OpenAPI 3.1 allows a list: ["string", "null"].
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
            .unwrap_or(""),
        _ if s.get("properties").is_some() => "object",
        _ if s.get("items").is_some() => "array",
        _ => "",
    };
    match ty {
        "object" => {
            let mut out = Map::new();
            if let Some(props) = s.get("properties").and_then(Value::as_object) {
                for (k, v) in props {
                    out.insert(k.clone(), sample(v, doc, depth + 1));
                }
            }
            Value::Object(out)
        }
        "array" => match s.get("items") {
            Some(items) => Value::Array(vec![sample(items, doc, depth + 1)]),
            None => json!([]),
        },
        "integer" | "number" => json!(0),
        "boolean" => json!(false),
        "string" => json!(
            match s.get("format").and_then(Value::as_str).unwrap_or("") {
                "email" => "user@example.com",
                "date-time" => "2024-01-01T00:00:00Z",
                "date" => "2024-01-01",
                "uuid" => "00000000-0000-0000-0000-000000000000",
                "uri" | "url" => "https://example.com",
                "password" => "<password>",
                _ => "",
            }
        ),
        _ => Value::Null,
    }
}

fn as_header_value(v: Value) -> Value {
    match v {
        Value::String(_) => v,
        Value::Null => json!(""),
        other => json!(other.to_string()),
    }
}

/// The headers a security scheme asks for.
fn security_headers(scheme: &Value, headers: &mut Map<String, Value>) {
    let ty = scheme.get("type").and_then(Value::as_str).unwrap_or("");
    let auth = |h: &mut Map<String, Value>, v: &str| {
        h.entry("Authorization").or_insert_with(|| json!(v));
    };
    match ty {
        "http" => match scheme
            .get("scheme")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "basic" => auth(headers, "Basic <base64 user:password>"),
            "bearer" => auth(headers, "Bearer <token>"),
            other => auth(headers, &format!("{other} <credentials>")),
        },
        "basic" => auth(headers, "Basic <base64 user:password>"),
        "oauth2" | "openIdConnect" => auth(headers, "Bearer <token>"),
        "apiKey" => {
            let name = scheme
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("X-API-Key");
            match scheme.get("in").and_then(Value::as_str) {
                Some("header") => {
                    headers.entry(name).or_insert_with(|| json!("<api key>"));
                }
                Some("cookie") => {
                    headers
                        .entry("Cookie")
                        .or_insert_with(|| json!(format!("{name}=<api key>")));
                }
                _ => {}
            }
        }
        _ => {}
    }
}

/// The body and headers an OpenAPI or Swagger operation expects.
fn operation_expects(doc: &Value, item: &Value, op: &Value) -> (Option<Value>, Map<String, Value>) {
    let mut headers = Map::new();
    let mut body: Option<Value> = None;
    let mut form = Map::new();
    let mut cookies: Vec<String> = Vec::new();
    let params = item
        .get("parameters")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            op.get("parameters")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        );
    for p in params {
        let p = deref(p, doc);
        let name = p.get("name").and_then(Value::as_str).unwrap_or("");
        // Swagger 2 puts the type on the parameter; OpenAPI 3 in its schema.
        let schema = p.get("schema").unwrap_or(p);
        match p.get("in").and_then(Value::as_str).unwrap_or("") {
            "header" if !name.is_empty() => {
                headers.insert(name.to_string(), as_header_value(sample(schema, doc, 0)));
            }
            "cookie" if !name.is_empty() => cookies.push(format!("{name}=")),
            "body" => body = Some(sample(schema, doc, 0)),
            "formData" if !name.is_empty() => {
                form.insert(name.to_string(), sample(schema, doc, 0));
            }
            _ => {}
        }
    }
    let consumes = op
        .get("consumes")
        .or_else(|| doc.get("consumes"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .map(String::from);
    if !form.is_empty() {
        body = Some(Value::Object(form));
        headers.insert(
            "Content-Type".into(),
            json!(
                consumes
                    .clone()
                    .unwrap_or_else(|| "application/x-www-form-urlencoded".into())
            ),
        );
    } else if body.is_some() {
        headers.insert(
            "Content-Type".into(),
            json!(
                consumes
                    .clone()
                    .unwrap_or_else(|| "application/json".into())
            ),
        );
    }
    if let Some(rb) = op.get("requestBody").map(|r| deref(r, doc))
        && let Some(content) = rb.get("content").and_then(Value::as_object)
    {
        let kind = [
            "application/json",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
        ]
        .into_iter()
        .find(|k| content.contains_key(*k))
        .map(String::from)
        .or_else(|| content.keys().next().cloned());
        if let Some(kind) = kind {
            let media = &content[&kind];
            let value = media
                .get("example")
                .cloned()
                .or_else(|| media.get("schema").map(|s| sample(s, doc, 0)))
                .unwrap_or_else(|| json!({}));
            body = Some(value);
            headers.insert("Content-Type".into(), json!(kind));
        }
    }
    if !cookies.is_empty() {
        headers.insert("Cookie".into(), json!(cookies.join("; ")));
    }
    // The operation's own security, else the document's; `security: []` means none.
    let schemes = doc
        .pointer("/components/securitySchemes")
        .or_else(|| doc.get("securityDefinitions"));
    let security = op
        .get("security")
        .or_else(|| doc.get("security"))
        .and_then(Value::as_array);
    if let (Some(schemes), Some(security)) = (schemes, security) {
        for requirement in security.iter().filter_map(Value::as_object) {
            for name in requirement.keys() {
                if let Some(scheme) = schemes.get(name) {
                    security_headers(deref(scheme, doc), &mut headers);
                }
            }
        }
    }
    (body, headers)
}

// -- What scripts say a call sends ---------------------------------------------------------

/// The `{ … }` starting at `start` (which must be `{`), quotes and nesting kept whole.
fn balanced(s: &str, start: usize) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < bytes.len() && i - start < 4000 {
        let b = bytes[i];
        match quote {
            Some(_) if b == b'\\' => i += 1,
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'{' | b'[' | b'(' => depth += 1,
                b'}' | b']' | b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(&s[start..=i]);
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Splits at the commas (or `sep`) that aren't inside brackets or quotes.
fn split_top(s: &str, sep: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let (mut depth, mut quote, mut from) = (0i32, None::<u8>, 0);
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(_) if b == b'\\' => i += 1,
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'{' | b'[' | b'(' => depth += 1,
                b'}' | b']' | b')' => depth -= 1,
                _ if b == sep && depth == 0 => {
                    out.push(&s[from..i]);
                    from = i + 1;
                }
                _ => {}
            },
        }
        i += 1;
    }
    out.push(&s[from..]);
    out
}

/// What a value written in a script stands for: a literal as written, an object field by
/// field, and "" for anything worked out at run time.
fn script_value(text: &str) -> Value {
    let t = text.trim();
    let unquoted = |t: &str| -> Option<String> {
        let q = t.chars().next()?;
        (matches!(q, '"' | '\'' | '`') && t.len() >= 2 && t.ends_with(q) && !t.contains("${"))
            .then(|| t[1..t.len() - 1].to_string())
    };
    if let Some(s) = unquoted(t) {
        return json!(s);
    }
    if t.starts_with('{') {
        return Value::Object(object_fields(t));
    }
    if let Some(inner) = t.strip_prefix("JSON.stringify(")
        && inner.trim_start().starts_with('{')
    {
        let inner = inner.trim_start();
        return balanced(inner, 0)
            .map(|o| Value::Object(object_fields(o)))
            .unwrap_or(json!(""));
    }
    if t.starts_with('[') {
        return json!([]);
    }
    match t {
        "true" | "false" => json!(false),
        "null" | "undefined" => json!(""),
        _ if t.parse::<f64>().is_ok() => json!(0),
        _ => json!(""),
    }
}

/// The fields of an object literal: `{ email, password: pw, "X-Id": 1 }`.
pub fn object_fields(obj: &str) -> Map<String, Value> {
    static KEY: OnceLock<Regex> = OnceLock::new();
    let key_re =
        KEY.get_or_init(|| Regex::new(r#"^(?:"([^"]+)"|'([^']+)'|([A-Za-z_$][\w$-]*))$"#).unwrap());
    let mut out = Map::new();
    let inner = obj.trim().trim_start_matches('{').trim_end_matches('}');
    for part in split_top(inner, b',') {
        let part = part.trim();
        if part.is_empty() || part.starts_with("...") {
            continue;
        }
        let pieces = split_top(part, b':');
        let (key, value) = match pieces.as_slice() {
            [k] => (k.trim(), json!("")),
            [k, rest @ ..] => (k.trim(), script_value(&rest.join(":"))),
            [] => continue,
        };
        if let Some(c) = key_re.captures(key) {
            let k = c
                .get(1)
                .or(c.get(2))
                .or(c.get(3))
                .map(|m| m.as_str())
                .unwrap_or("");
            out.insert(k.to_string(), value);
        }
    }
    out
}

/// The next arguments of a call after its first: an object literal's text, or None for
/// anything else (a variable, a function).
fn next_args(rest: &str, n: usize) -> Vec<Option<&str>> {
    let mut out = Vec::new();
    let mut i = 0;
    let bytes = rest.as_bytes();
    while out.len() < n {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b',') {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if let Some(obj) = balanced(rest, i) {
            out.push(Some(obj));
            i += obj.len();
            continue;
        }
        // Not an object: skip to the next top-level comma or the closing bracket.
        let mut depth = 0i32;
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth == 0 => break,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => break,
                _ => {}
            }
            i += 1;
        }
        out.push(None);
    }
    out
}

fn headers_of(options: &Map<String, Value>) -> Map<String, Value> {
    options
        .get("headers")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

/// The links, forms and scripts on an HTML page.
#[derive(Debug, Default, PartialEq)]
pub struct PageLinks {
    pub links: Vec<String>,
    pub forms: Vec<Form>,
    pub scripts: Vec<String>,
    /// The page's inline scripts.
    pub inline: Vec<String>,
}

/// A form: where it goes, how, and the fields it sends.
#[derive(Debug, Default, PartialEq)]
pub struct Form {
    pub method: String,
    pub action: String,
    /// How a POST sends its fields (`application/x-www-form-urlencoded`, `multipart/form-data`).
    pub enctype: String,
    /// Field names with their values as the page sets them (hidden fields, CSRF tokens).
    pub fields: Map<String, Value>,
}

pub fn page_links(html: &str) -> PageLinks {
    static ATTR: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    static SCRIPT: OnceLock<Regex> = OnceLock::new();
    static INLINE: OnceLock<Regex> = OnceLock::new();
    let attr = ATTR.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:href|src|action|formaction|data-url|data-href|data-src|data-action|data-endpoint|poster|content)\s*=\s*["']([^"'<>]+)["']"#).unwrap()
    });
    let form = FORM.get_or_init(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)(?:</form>|$)").unwrap());
    static FIELD: OnceLock<Regex> = OnceLock::new();
    let field =
        FIELD.get_or_init(|| Regex::new(r"(?is)<(input|select|textarea)\b([^>]*)>").unwrap());
    let script = SCRIPT
        .get_or_init(|| Regex::new(r#"(?is)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).unwrap());
    let inline =
        INLINE.get_or_init(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script>").unwrap());
    let get = |tag: &str, name: &str| -> Option<String> {
        let re = Regex::new(&format!(r#"(?i)\b{name}\s*=\s*["']([^"']*)["']"#)).ok()?;
        re.captures(tag).map(|c| c[1].to_string())
    };
    let mut out = PageLinks::default();
    for c in attr.captures_iter(html) {
        let v = c[1].trim();
        // `content` attributes are only links when they look like one (Open Graph URLs).
        if c[0].to_ascii_lowercase().starts_with("content")
            && !(v.starts_with('/') || v.starts_with("http"))
        {
            continue;
        }
        out.links.push(v.to_string());
    }
    for c in form.captures_iter(html) {
        let tag = &c[1];
        let method = get(tag, "method")
            .unwrap_or_else(|| "GET".into())
            .to_ascii_uppercase();
        let action = get(tag, "action").unwrap_or_default();
        let mut fields = Map::new();
        for f in field.captures_iter(&c[2]) {
            let attrs = &f[2];
            let kind = get(attrs, "type").unwrap_or_default().to_ascii_lowercase();
            if matches!(kind.as_str(), "submit" | "button" | "reset" | "image") {
                continue;
            }
            if let Some(name) = get(attrs, "name").filter(|n| !n.is_empty()) {
                let value = get(attrs, "value")
                    .map(|v| decode_entities(&v))
                    .unwrap_or_default();
                fields.insert(name, json!(value));
            }
        }
        let post = method == "POST";
        out.forms.push(Form {
            method: if post { method } else { "GET".into() },
            action,
            enctype: if post {
                get(tag, "enctype").unwrap_or_else(|| "application/x-www-form-urlencoded".into())
            } else {
                String::new()
            },
            fields,
        });
    }
    for c in script.captures_iter(html) {
        out.scripts.push(c[1].trim().to_string());
    }
    for c in inline.captures_iter(html) {
        if !c[1].to_ascii_lowercase().contains("src=") && !c[2].trim().is_empty() {
            out.inline.push(c[2].to_string());
        }
    }
    out
}

/// The routes a script names: (method, path or URL). The method is `ANY` unless the call
/// shows it (`axios.post("/x")`, `fetch("/x", { method: "PUT" })`).
pub fn script_routes(js: &str) -> Vec<(String, String)> {
    script_calls(js)
        .into_iter()
        .map(|c| (c.method, c.path))
        .collect()
}

/// The calls a script makes, with what they send when the call shows it:
/// `axios.post("/x", { email, password }, { headers: { … } })`,
/// `fetch("/x", { method: "PUT", headers: { … }, body: JSON.stringify({ … }) })`.
pub fn script_calls(js: &str) -> Vec<Call> {
    static CALL: OnceLock<Regex> = OnceLock::new();
    static FETCH: OnceLock<Regex> = OnceLock::new();
    static STRING: OnceLock<Regex> = OnceLock::new();
    static URL: OnceLock<Regex> = OnceLock::new();
    let call = CALL.get_or_init(|| {
        Regex::new(
            r#"\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`\s]{1,300})["'`]"#,
        )
        .unwrap()
    });
    let fetch =
        FETCH.get_or_init(|| Regex::new(r#"\bfetch\s*\(\s*["'`]([^"'`\s]{1,300})["'`]"#).unwrap());
    let string = STRING.get_or_init(|| {
        Regex::new(r#"["'`]((?:/|api/|v\d+/|rest/)[A-Za-z0-9_\-./{}:$~%+=&?]{1,300})["'`]"#)
            .unwrap()
    });
    let url = URL.get_or_init(|| {
        Regex::new(r#"["'`](https?://[A-Za-z0-9.\-:\[\]]+(?:/[A-Za-z0-9_\-./{}:$~%+=&?]*)?)["'`]"#)
            .unwrap()
    });
    let json_type = |c: &mut Call| {
        if c.body.as_ref().is_some_and(|b| b.is_object())
            && !c
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            c.headers
                .insert("Content-Type".into(), json!("application/json"));
        }
    };
    let mut out: Vec<Call> = Vec::new();
    for c in call.captures_iter(js) {
        let method = c[1].to_ascii_uppercase();
        let mut call = Call::new(method.clone(), &c[2]);
        let args = next_args(&js[c.get(0).map(|m| m.end()).unwrap_or(0)..], 2);
        let sends = matches!(method.as_str(), "POST" | "PUT" | "PATCH");
        let (data, config) = if sends {
            (
                args.first().copied().flatten(),
                args.get(1).copied().flatten(),
            )
        } else {
            (None, args.first().copied().flatten())
        };
        if let Some(d) = data {
            call.body = Some(Value::Object(object_fields(d)));
        }
        if let Some(cfg) = config {
            call.headers = headers_of(&object_fields(cfg));
        }
        json_type(&mut call);
        out.push(call);
    }
    for c in fetch.captures_iter(js) {
        let options = next_args(&js[c.get(0).map(|m| m.end()).unwrap_or(0)..], 1)
            .first()
            .copied()
            .flatten()
            .map(object_fields)
            .unwrap_or_default();
        let method = options
            .get("method")
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty())
            .map(str::to_ascii_uppercase)
            .unwrap_or_else(|| "GET".into());
        let mut call = Call::new(method, &c[1]);
        call.headers = headers_of(&options);
        if let Some(b) = options.get("body").filter(|b| b.is_object()) {
            call.body = Some(b.clone());
        }
        json_type(&mut call);
        out.push(call);
    }
    for c in string.captures_iter(js) {
        let s = &c[1];
        // Regular expressions, comments and MIME types look like paths too.
        if s.len() < 2
            || s.starts_with("//")
            || s.starts_with("/*")
            || s.contains("//")
            || s.ends_with('/') && s.matches('/').count() > 6
        {
            continue;
        }
        let s = if s.starts_with('/') {
            s.to_string()
        } else {
            format!("/{s}")
        };
        out.push(Call::new("ANY", s));
    }
    for c in url.captures_iter(js) {
        out.push(Call::new("ANY", &c[1]));
    }
    out
}

/// Scripts a script loads later (webpack and Vite chunks).
pub fn script_chunks(js: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"["'`]((?:/|\./|\.\./|static/|assets/|_next/)[A-Za-z0-9_\-./]{1,200}\.m?js)["'`]"#,
        )
        .unwrap()
    })
    .captures_iter(js)
    .map(|c| c[1].to_string())
    .collect()
}

/// The source map a script names, if any.
fn source_map(js: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)[#@]\s*sourceMappingURL\s*=\s*(\S+)").unwrap())
        .captures(js)
        .map(|c| c[1].to_string())
        .filter(|u| !u.starts_with("data:"))
}

/// The routes an OpenAPI or Swagger document lists (JSON or YAML): (method, path).
pub fn api_doc_routes(body: &str) -> Vec<(String, String)> {
    api_doc_calls(body)
        .into_iter()
        .map(|c| (c.method, c.path))
        .collect()
}

/// The operations an OpenAPI or Swagger document lists, with the body and headers each
/// expects (JSON documents only; YAML gives methods and paths).
pub fn api_doc_calls(body: &str) -> Vec<Call> {
    const METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];
    let mut out: Vec<Call> = Vec::new();
    if let Ok(doc) = serde_json::from_str::<Value>(body) {
        let Some(paths) = doc.get("paths").and_then(Value::as_object) else {
            return out;
        };
        // Swagger 2 has `basePath`; OpenAPI 3 has `servers`, whose URL may carry a path.
        let prefix = doc
            .get("basePath")
            .and_then(Value::as_str)
            .map(String::from)
            .or_else(|| {
                let u = doc.get("servers")?.get(0)?.get("url")?.as_str()?;
                Some(if u.starts_with("http") {
                    page_path(u)
                } else {
                    u.to_string()
                })
            })
            .unwrap_or_default();
        let prefix = prefix.trim_end_matches('/');
        for (path, item) in paths {
            let item = deref(item, &doc);
            let full = format!("{prefix}{path}");
            let ops: Vec<(&String, &Value)> = item
                .as_object()
                .map(|o| {
                    o.iter()
                        .filter(|(k, _)| METHODS.contains(&k.as_str()))
                        .collect()
                })
                .unwrap_or_default();
            if ops.is_empty() {
                out.push(Call::new("ANY", full.clone()));
            }
            for (method, op) in ops {
                let (body, headers) = operation_expects(&doc, item, op);
                out.push(Call {
                    method: method.to_ascii_uppercase(),
                    path: full.clone(),
                    body,
                    headers,
                });
            }
        }
        return out;
    }
    // YAML, read by indentation: `paths:`, then path keys, then method keys under them.
    if !(body.contains("openapi:") || body.contains("swagger:")) {
        return out;
    }
    let mut in_paths = false;
    let mut path_indent = None;
    let mut current: Option<String> = None;
    let mut prefix = String::new();
    for line in body.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() || trimmed.trim_start().starts_with('#') {
            continue;
        }
        let indent = trimmed.len() - trimmed.trim_start().len();
        let text = trimmed.trim_start();
        if indent == 0 {
            in_paths = text == "paths:";
            if let Some(b) = text.strip_prefix("basePath:") {
                prefix = b
                    .trim()
                    .trim_matches(['"', '\''])
                    .trim_end_matches('/')
                    .to_string();
            }
            current = None;
            continue;
        }
        if !in_paths {
            continue;
        }
        let key = text.trim_end_matches(':').trim_matches(['"', '\'']);
        if text.ends_with(':') && key.starts_with('/') && path_indent.is_none_or(|p| p == indent) {
            path_indent = Some(indent);
            current = Some(format!("{prefix}{key}"));
            out.push(Call::new("ANY", format!("{prefix}{key}")));
            continue;
        }
        if let (Some(p), Some(pi)) = (&current, path_indent)
            && indent > pi
            && let Some((m, _)) = text.split_once(':')
            && METHODS.contains(&m.trim())
        {
            out.push(Call::new(m.to_ascii_uppercase(), p.clone()));
        }
    }
    out
}

/// The documents a Swagger UI page or swagger-config points at.
fn doc_links(body: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?i)["']?(?:url|configUrl|spec-url|specUrl|location)["']?\s*[:=]\s*["']([^"']*(?:\.json|\.ya?ml|api-docs[^"']*|openapi[^"']*|swagger[^"']*))["']"#).unwrap()
    });
    re.captures_iter(body).map(|c| c[1].to_string()).collect()
}

/// Routes a framework's own route list gives: Spring actuator, Rails, WordPress, Django.
pub fn framework_routes(path: &str, body: &str) -> Vec<(String, String)> {
    framework_calls(path, body)
        .into_iter()
        .map(|c| (c.method, c.path))
        .collect()
}

/// Routes a framework's own route list gives, with the fields WordPress lists for each.
pub fn framework_calls(path: &str, body: &str) -> Vec<Call> {
    let mut out: Vec<Call> = Vec::new();
    if path.contains("actuator") || path == "/mappings" {
        // Boot 2+: "predicate": "{GET [/api/users], produces [...]}"; Boot 1: "{[/users],methods=[GET]}".
        static NEW: OnceLock<Regex> = OnceLock::new();
        static OLD: OnceLock<Regex> = OnceLock::new();
        static HREF: OnceLock<Regex> = OnceLock::new();
        let new =
            NEW.get_or_init(|| Regex::new(r#"\{((?:[A-Z]+(?:, ?)?)*)\s*\[([^\]]+)\]"#).unwrap());
        let old = OLD
            .get_or_init(|| Regex::new(r#"\{\[([^\]]+)\](?:,methods=\[([A-Z,|]+)\])?"#).unwrap());
        let href = HREF.get_or_init(|| Regex::new(r#""href"\s*:\s*"([^"]+)""#).unwrap());
        let boot2 = body.contains("\"predicate\"");
        for c in new.captures_iter(body).filter(|_| boot2) {
            let methods: Vec<String> = c[1]
                .split([',', ' '])
                .filter(|m| !m.is_empty())
                .map(String::from)
                .collect();
            for p in c[2].split([',', ' ', '|']).filter(|p| p.starts_with('/')) {
                if methods.is_empty() {
                    out.push(Call::new("ANY", p));
                }
                for m in &methods {
                    out.push(Call::new(m.clone(), p));
                }
            }
        }
        for c in old.captures_iter(body).filter(|_| !boot2) {
            let methods: Vec<String> = c
                .get(2)
                .map(|m| m.as_str().split([',', '|']).map(String::from).collect())
                .unwrap_or_else(|| vec!["ANY".into()]);
            for p in c[1]
                .split([',', '|'])
                .map(str::trim)
                .filter(|p| p.starts_with('/'))
            {
                for m in &methods {
                    out.push(Call::new(m.clone(), p));
                }
            }
        }
        for c in href.captures_iter(body) {
            out.push(Call::new("GET", &c[1]));
        }
    } else if path.contains("rails") {
        static ROW: OnceLock<Regex> = OnceLock::new();
        static OPT: OnceLock<Regex> = OnceLock::new();
        let row = ROW.get_or_init(|| Regex::new(r#"(?is)<td[^>]*>\s*((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?:\|[A-Z|]+)?)\s*</td>\s*<td[^>]*>\s*(?:<[^>]+>\s*)*([^<\s]+)"#).unwrap());
        let opt = OPT.get_or_init(|| Regex::new(r"\([^()]*\)").unwrap());
        for c in row.captures_iter(body) {
            let p = opt.replace_all(&decode_entities(&c[2]), "").to_string();
            for m in c[1].split('|') {
                out.push(Call::new(m, p.clone()));
            }
        }
    } else if path.contains("wp-json")
        && let Ok(doc) = serde_json::from_str::<Value>(body)
        && let Some(routes) = doc.get("routes").and_then(Value::as_object)
    {
        for (route, info) in routes {
            let p = format!("/wp-json{route}");
            let endpoints = info.get("endpoints").and_then(Value::as_array);
            for e in endpoints.into_iter().flatten() {
                let args = e.get("args").and_then(Value::as_object);
                for m in e
                    .get("methods")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    let mut call = Call::new(m, p.clone());
                    if !matches!(m, "GET" | "HEAD")
                        && let Some(args) = args
                    {
                        let doc = Value::Null;
                        let fields: Map<String, Value> = args
                            .iter()
                            .map(|(k, a)| (k.clone(), sample(a, &doc, 0)))
                            .collect();
                        call.body = Some(Value::Object(fields));
                        call.headers
                            .insert("Content-Type".into(), json!("application/json"));
                    }
                    out.push(call);
                }
            }
            if endpoints.is_none() {
                let methods = info.get("methods").and_then(Value::as_array);
                for m in methods.into_iter().flatten().filter_map(Value::as_str) {
                    out.push(Call::new(m, p.clone()));
                }
                if methods.is_none_or(|m| m.is_empty()) {
                    out.push(Call::new("ANY", p.clone()));
                }
            }
        }
    }
    out
}

/// The URL patterns Django lists on its debug "not found" page.
pub fn django_patterns(body: &str) -> Vec<String> {
    if !body.contains("Using the URLconf defined in") {
        return Vec::new();
    }
    static LI: OnceLock<Regex> = OnceLock::new();
    static TAG: OnceLock<Regex> = OnceLock::new();
    let li = LI.get_or_init(|| Regex::new(r"(?is)<li>(.*?)</li>").unwrap());
    let tag = TAG.get_or_init(|| Regex::new(r"<[^>]+>").unwrap());
    li.captures_iter(body)
        .filter_map(|c| {
            let text = decode_entities(&tag.replace_all(&c[1], " "));
            // Included patterns are shown side by side: "api/ users/<int:pk>/ [name='user']".
            let parts: Vec<&str> = text
                .split_whitespace()
                .take_while(|p| !p.starts_with('['))
                .collect();
            if parts.is_empty() {
                return None;
            }
            let joined: String = parts
                .iter()
                .map(|p| p.trim_start_matches('^').trim_end_matches('$'))
                .collect();
            Some(format!("/{}", joined.trim_start_matches('/')))
        })
        .collect()
}

/// The pages a Next.js build manifest lists.
pub fn next_pages(manifest: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"["'](/[^"']*)["']\s*:\s*\["#).unwrap())
        .captures_iter(manifest)
        .map(|c| c[1].to_string())
        .filter(|p| !p.starts_with("/_") && p != "/404" && p != "/500")
        .collect()
}

/// robots.txt: the paths it names, and the sitemaps it points at.
pub fn robots(body: &str) -> (Vec<String>, Vec<String>) {
    let (mut paths, mut maps) = (Vec::new(), Vec::new());
    for line in body.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "allow" | "disallow" => {
                let p = value.split('*').next().unwrap_or("").trim_end_matches('$');
                if p.starts_with('/') && p.len() > 1 {
                    paths.push(p.to_string());
                }
            }
            "sitemap" => maps.push(value.to_string()),
            _ => {}
        }
    }
    (paths, maps)
}

/// The URLs a sitemap lists.
pub fn sitemap_locs(body: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?is)<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)").unwrap());
    let locs: Vec<String> = re
        .captures_iter(body)
        .map(|c| decode_entities(&c[1]))
        .collect();
    if locs.is_empty() && !body.trim_start().starts_with('<') {
        // A text sitemap: one URL per line.
        return body
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("http"))
            .map(String::from)
            .collect();
    }
    locs
}

/// The site's own URLs in a JSON document (an OpenID configuration, a manifest).
fn json_urls(body: &str) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) if s.starts_with("http") || (s.starts_with('/') && s.len() > 1) => {
                out.push(s.clone())
            }
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            Value::Object(o) => o.values().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        walk(&v, &mut out);
    }
    out
}

/// The API prefixes routes sit under: `/api`, `/api/v1`, `/v2`, `/rest`.
pub fn api_prefixes<'a>(paths: impl Iterator<Item = &'a str>) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(/(?:api|rest|v\d+)(?:/v\d+)?)(?:/|$)").unwrap());
    let mut count: HashMap<String, usize> = HashMap::new();
    for p in paths {
        if let Some(c) = re.captures(p) {
            *count.entry(c[1].to_string()).or_default() += 1;
        }
    }
    let mut v: Vec<(String, usize)> = count.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.into_iter().take(3).map(|(p, _)| p).collect()
}

// ---------------------------------------------------------------------------------------
// Collecting what is found
// ---------------------------------------------------------------------------------------

struct Collector<'a> {
    progress: &'a Arc<Mutex<Progress<Discovered>>>,
    origin: String,
    host: String,
    headers: Vec<(String, String)>,
    /// Route path → its row.
    index: Mutex<HashMap<String, usize>>,
    /// What the server answers for paths that can't exist, at the root and under /api,
    /// with the path asked for.
    missing: Vec<(String, Reply)>,
}

impl<'a> Collector<'a> {
    fn plan(&self, n: usize) {
        if let Ok(mut p) = self.progress.lock() {
            p.total += n;
        }
    }

    fn get(&self, url: &str) -> Result<Reply, String> {
        let r = request("GET", url, &self.headers, None, Duration::from_secs(10));
        if let Ok(mut p) = self.progress.lock() {
            p.done_count += 1;
            p.total = p.total.max(p.done_count);
        }
        r
    }

    /// GET, following redirects on the same site (at most three).
    fn get_following(&self, url: &str) -> (String, Result<Reply, String>) {
        let mut url = url.to_string();
        for _ in 0..3 {
            let r = self.get(&url);
            let next = r
                .as_ref()
                .ok()
                .filter(|r| (300..400).contains(&r.status))
                .and_then(|r| r.header("location"))
                .and_then(|l| resolve(&url, l));
            match next {
                Some(n) if self.same_site(&n) && n != url => {
                    self.add("GET", &url, Source::Crawl, "redirect", r.as_ref().ok());
                    url = n;
                }
                _ => return (url, r),
            }
        }
        let r = self.get(&url);
        (url, r)
    }

    fn same_site(&self, url: &str) -> bool {
        host_of(url) == self.host
    }

    /// Whether a reply is the server's "not found" answer rather than a real page: a 404,
    /// or the same answer as for a path that can't exist (a single-page app's catch-all,
    /// a "Cannot GET /x" page, a redirect of everything to the sign-in page).
    fn is_missing(&self, path: &str, r: &Reply) -> bool {
        if matches!(r.status, 404 | 410) {
            return true;
        }
        // The site's home page is real, even when a single-page app serves it for every path.
        if path == "/" {
            return false;
        }
        let api = path.starts_with("/api");
        let location = |x: &Reply| x.header("location").unwrap_or("").to_string();
        self.missing.iter().enumerate().any(|(i, (mp, m))| {
            (i == 0 || api)
                && m.status == r.status
                && without_path(&location(r), path) == without_path(&location(m), mp)
                && (without_path(&r.body, path) == without_path(&m.body, mp)
                    || (r.body.len() > 1000 && similar(m, r)))
        })
    }

    /// A path or URL on this site as (URL, route path).
    fn key(&self, raw: &str) -> Option<(String, String)> {
        let raw = raw.trim();
        let url = if raw.starts_with("http://") || raw.starts_with("https://") {
            if !self.same_site(raw) {
                return None;
            }
            raw.to_string()
        } else if raw.starts_with('/') && !raw.starts_with("//") {
            format!("{}{raw}", self.origin)
        } else {
            return None;
        };
        let t = template(&decode_path(&page_path(&url)))?;
        Some((url, t))
    }

    /// Notes the body and headers a route expects.
    fn expect(&self, raw: &str, body: Option<&Value>, headers: &Map<String, Value>) {
        if body.is_none() && headers.is_empty() {
            return;
        }
        let Some((_, t)) = self.key(raw) else { return };
        let (Ok(index), Ok(mut p)) = (self.index.lock(), self.progress.lock()) else {
            return;
        };
        if let Some(&i) = index.get(&t)
            && let Some(Discovered::Route(r)) = p.rows.get_mut(i)
        {
            if let Some(b) = body {
                merge(&mut r.body, b);
            }
            for (k, v) in headers {
                let old = r.headers.entry(k.clone()).or_insert_with(|| json!(""));
                if is_blank(old) {
                    *old = v.clone();
                }
            }
        }
    }

    /// Records a route as a document, page or script describes it.
    fn add_call(&self, call: &Call, source: Source, seen_in: &str) -> bool {
        let new = self.add(&call.method, &call.path, source, seen_in, None);
        self.expect(&call.path, call.body.as_ref(), &call.headers);
        new
    }

    /// Records a route (a path or URL); returns whether it is new.
    fn add(
        &self,
        method: &str,
        raw: &str,
        source: Source,
        seen_in: &str,
        reply: Option<&Reply>,
    ) -> bool {
        let Some((url, t)) = self.key(raw) else {
            return false;
        };
        let method = method.to_ascii_uppercase();
        // A 401 says how to sign in.
        let mut auth = Map::new();
        if let Some(r) = reply.filter(|r| r.status == 401) {
            let challenge = r.header("www-authenticate").unwrap_or("");
            let scheme = challenge
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let value = match scheme.as_str() {
                "basic" => "Basic <base64 user:password>".to_string(),
                "bearer" | "" => "Bearer <token>".to_string(),
                other => format!("{other} <credentials>"),
            };
            auth.insert("Authorization".into(), json!(value));
        }
        let status = reply.map(|r| r.status);
        let missing = reply.is_some_and(|r| self.is_missing(&t, r));
        let (Ok(mut index), Ok(mut p)) = (self.index.lock(), self.progress.lock()) else {
            return false;
        };
        if let Some(&i) = index.get(&t) {
            if let Some(Discovered::Route(r)) = p.rows.get_mut(i) {
                if method != "ANY" {
                    r.methods.remove("ANY");
                    r.methods.insert(method);
                }
                r.sources.insert(source);
                if status.is_some() && r.status.is_none() {
                    r.status = status;
                    r.missing = missing;
                }
                // A real URL is a better example than a filled-in template.
                if r.url.contains('{') && !url.contains('{') {
                    r.url = url;
                }
                for (k, v) in auth {
                    r.headers.entry(k).or_insert(v);
                }
            }
            return false;
        }
        index.insert(t.clone(), p.rows.len());
        p.rows.push(Discovered::Route(FoundRoute {
            path: t,
            url,
            methods: BTreeSet::from([method]),
            sources: BTreeSet::from([source]),
            status,
            missing,
            seen_in: seen_in.to_string(),
            body: json!({}),
            headers: auth,
        }));
        true
    }

    /// Records a request: `sent` is "GET /path"; a page that is the server's "not found"
    /// answer is noted as such.
    fn step(
        &self,
        source: Source,
        sent: String,
        reply: &Result<Reply, String>,
        found: usize,
        note: impl Into<String>,
    ) {
        let mut note = note.into();
        let status = reply.as_ref().ok().map(|r| r.status);
        match reply {
            Err(e) => note = e.clone(),
            Ok(r) if note.is_empty() && found == 0 => {
                let path = sent.split_once(' ').map(|(_, p)| p).unwrap_or("/");
                if self.is_missing(path, r) {
                    note = "not there".into();
                }
            }
            _ => {}
        }
        if let Ok(mut p) = self.progress.lock() {
            p.rows.push(Discovered::Step(Step {
                source,
                sent,
                status,
                found,
                note,
            }));
        }
    }

    fn note(&self, source: Source, sent: String, found: usize, note: String) {
        if let Ok(mut p) = self.progress.lock() {
            p.rows.push(Discovered::Step(Step {
                source,
                sent,
                status: None,
                found,
                note,
            }));
        }
    }

    fn paths(&self) -> Vec<String> {
        self.index
            .lock()
            .map(|i| i.keys().cloned().collect())
            .unwrap_or_default()
    }
}

/// A page with the path it was asked for taken out, so "Cannot GET /a" and "Cannot GET
/// /b" read the same.
fn without_path(s: &str, path: &str) -> String {
    let bare = path.trim_start_matches('/');
    if bare.is_empty() {
        return s.to_string();
    }
    s.replace(path, "").replace(bare, "")
}

fn decode_path(p: &str) -> String {
    crate::security_scan::decode(p)
}

fn ok(r: &Result<Reply, String>) -> Option<&Reply> {
    r.as_ref().ok().filter(|r| (200..300).contains(&r.status))
}

/// Runs `f` on every item, `workers` at a time, until done or stopped.
fn in_parallel<T: Sync>(items: &[T], workers: usize, cancel: &AtomicBool, f: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..workers.min(items.len()).max(1) {
            s.spawn(|| {
                while !cancel.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    f(item);
                }
            });
        }
    });
}

// ---------------------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------------------

pub fn discover(
    cfg: RoutesConfig,
    progress: &Arc<Mutex<Progress<Discovered>>>,
    cancel: &AtomicBool,
) {
    let stop = || cancel.load(Ordering::Relaxed);
    let origin = origin_of(&cfg.base);
    let host = host_of(&cfg.base);
    if host.is_empty() {
        if let Ok(mut p) = progress.lock() {
            p.error = Some("Type a base URL, such as http://localhost:3000.".into());
        }
        return;
    }
    // A base URL with a path (http://host/app) starts there.
    let start = {
        let p = page_path(&cfg.base);
        format!("{origin}{p}")
    };
    let mut c = Collector {
        progress,
        origin: origin.clone(),
        host,
        headers: cfg.headers.clone(),
        index: Mutex::new(HashMap::new()),
        missing: Vec::new(),
    };
    c.plan(
        2 + 1
            + 2
            + DOC_PATHS.len()
            + FRAMEWORK_PATHS.len()
            + GRAPHQL_PATHS.len()
            + WELL_KNOWN.len()
            + cfg.crawl_pages,
    );

    // What this server answers for paths that can't exist.
    let m = marker();
    for path in [format!("/{m}"), format!("/api/{m}")] {
        let r = c.get(&format!("{origin}{path}"));
        if let Ok(r) = &r {
            c.missing.push((path.clone(), r.clone()));
            let found = django_patterns(&r.body)
                .iter()
                .filter(|p| c.add("ANY", p, Source::Framework, "Django debug page", None))
                .count();
            if found > 0 {
                c.step(
                    Source::Framework,
                    format!("GET {path}"),
                    &Ok(r.clone()),
                    found,
                    "Django's debug page lists its URL patterns",
                );
            }
        }
    }
    let c = c;
    if stop() {
        return;
    }

    // robots.txt and sitemaps.
    let r = c.get(&format!("{origin}/robots.txt"));
    let mut maps: VecDeque<String> = VecDeque::new();
    if let Some(rr) = ok(&r).filter(|rr| !c.is_missing("/robots.txt", rr)) {
        c.add(
            "GET",
            "/robots.txt",
            Source::Robots,
            "/robots.txt",
            Some(rr),
        );
        let (paths, sitemaps) = robots(&rr.body);
        let found = paths
            .iter()
            .filter(|p| c.add("ANY", p, Source::Robots, "/robots.txt", None))
            .count();
        c.step(
            Source::Robots,
            "GET /robots.txt".into(),
            &r,
            found,
            format!("{} paths, {} sitemaps", paths.len(), sitemaps.len()),
        );
        maps.extend(
            sitemaps
                .iter()
                .filter_map(|m| resolve(&format!("{origin}/robots.txt"), m)),
        );
    } else {
        c.step(Source::Robots, "GET /robots.txt".into(), &r, 0, "");
    }
    for p in ["/sitemap.xml", "/sitemap_index.xml"] {
        let u = format!("{origin}{p}");
        if !maps.contains(&u) {
            maps.push_back(u);
        }
    }
    let mut read_maps = HashSet::new();
    let mut listed = 0;
    let mut pages_from_maps: Vec<String> = Vec::new();
    while let Some(u) = maps.pop_front() {
        if stop() || read_maps.len() >= MAX_SITEMAPS {
            break;
        }
        if !c.same_site(&u) || !read_maps.insert(u.clone()) || u.ends_with(".gz") {
            continue;
        }
        if read_maps.len() > 2 {
            c.plan(1);
        }
        let r = c.get(&u);
        let path = page_path(&u);
        let mut found = 0;
        if let Some(rr) = ok(&r).filter(|rr| !c.is_missing(&path, rr)) {
            c.add("GET", &u, Source::Sitemap, &path, Some(rr));
            for loc in sitemap_locs(&rr.body) {
                if listed >= MAX_LISTED {
                    break;
                }
                let lp = page_path(&loc);
                if lp.ends_with(".xml")
                    || lp.ends_with(".xml.gz")
                    || lp.ends_with(".txt") && lp.contains("sitemap")
                {
                    maps.push_back(loc);
                } else if c.add("GET", &loc, Source::Sitemap, &path, None) {
                    found += 1;
                    listed += 1;
                    if pages_from_maps.len() < 20 {
                        pages_from_maps.push(loc);
                    }
                }
            }
        }
        c.step(Source::Sitemap, format!("GET {path}"), &r, found, "");
    }
    if stop() {
        return;
    }

    // API documentation.
    let mut docs: VecDeque<String> = DOC_PATHS.iter().map(|p| format!("{origin}{p}")).collect();
    let mut read_docs = HashSet::new();
    while let Some(u) = docs.pop_front() {
        if stop() {
            return;
        }
        if !c.same_site(&u)
            || !read_docs.insert(u.clone())
            || read_docs.len() > DOC_PATHS.len() + 10
        {
            continue;
        }
        if read_docs.len() > DOC_PATHS.len() {
            c.plan(1);
        }
        let path = page_path(&u);
        let r = c.get(&u);
        let Some(rr) = ok(&r).filter(|rr| !c.is_missing(&path, rr)) else {
            c.step(Source::ApiDocs, format!("GET {path}"), &r, 0, "");
            continue;
        };
        c.add("GET", &u, Source::ApiDocs, &path, Some(rr));
        let routes = api_doc_calls(&rr.body);
        let found = routes
            .iter()
            .filter(|call| c.add_call(call, Source::ApiDocs, &path))
            .count();
        let note = if routes.is_empty() {
            String::from("no routes in it")
        } else {
            format!("{} operations", routes.len())
        };
        // A Swagger UI page or swagger-config names its documents; follow them.
        for link in doc_links(&rr.body) {
            if let Some(l) = resolve(&u, &link) {
                docs.push_back(l);
            }
        }
        c.step(Source::ApiDocs, format!("GET {path}"), &r, found, note);
    }

    // Route lists frameworks serve.
    for path in FRAMEWORK_PATHS {
        if stop() {
            return;
        }
        let r = c.get(&format!("{origin}{path}"));
        let mut found = 0;
        if let Some(rr) = ok(&r).filter(|rr| !c.is_missing(path, rr)) {
            let routes = framework_calls(path, &rr.body);
            if !routes.is_empty() {
                c.add("GET", path, Source::Framework, path, Some(rr));
            }
            found = routes
                .iter()
                .filter(|call| c.add_call(call, Source::Framework, path))
                .count();
        }
        c.step(Source::Framework, format!("GET {path}"), &r, found, "");
    }

    // GraphQL.
    for path in GRAPHQL_PATHS {
        if stop() {
            return;
        }
        let mut h = c.headers.clone();
        h.push(("Content-Type".into(), "application/json".into()));
        let q = r#"{"query":"{__schema{queryType{fields{name}} mutationType{fields{name}} subscriptionType{fields{name}}}}"}"#;
        let r = request(
            "POST",
            &format!("{origin}{path}"),
            &h,
            Some(q),
            Duration::from_secs(10),
        );
        if let Ok(mut p) = progress.lock() {
            p.done_count += 1;
        }
        let mut found = 0;
        let mut note = String::new();
        if let Ok(rr) = &r
            && let Ok(v) = serde_json::from_str::<Value>(&rr.body)
            && (v.get("data").is_some() || v.get("errors").is_some())
            && !c.is_missing(path, rr)
        {
            found += c.add("POST", path, Source::GraphQl, path, Some(rr)) as usize;
            c.expect(
                path,
                Some(&json!({"query": "", "variables": {}})),
                &Map::from_iter([("Content-Type".to_string(), json!("application/json"))]),
            );
            let names = |kind: &str| -> Vec<String> {
                v.pointer(&format!("/data/__schema/{kind}/fields"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|f| f.get("name").and_then(Value::as_str))
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let (q, m, s) = (
                names("queryType"),
                names("mutationType"),
                names("subscriptionType"),
            );
            note = if q.is_empty() && m.is_empty() {
                "GraphQL answers; introspection is off".into()
            } else {
                clip(
                    &format!(
                        "queries: {} · mutations: {} · subscriptions: {}",
                        q.join(", "),
                        m.join(", "),
                        s.join(", ")
                    ),
                    600,
                )
            };
        }
        c.step(Source::GraphQl, format!("POST {path}"), &r, found, note);
    }

    // Well-known files and web manifests.
    for path in WELL_KNOWN {
        if stop() {
            return;
        }
        let r = c.get(&format!("{origin}{path}"));
        let mut found = 0;
        if let Some(rr) = ok(&r).filter(|rr| !c.is_missing(path, rr)) {
            c.add("GET", path, Source::WellKnown, path, Some(rr));
            let mut urls = json_urls(&rr.body);
            if path.ends_with("security.txt") {
                urls.extend(
                    rr.body
                        .split_whitespace()
                        .filter(|w| w.starts_with("http"))
                        .map(String::from),
                );
            }
            found = urls
                .iter()
                .filter(|u| c.add("ANY", u, Source::WellKnown, path, None))
                .count();
        }
        c.step(Source::WellKnown, format!("GET {path}"), &r, found, "");
    }

    // Pages and their scripts.
    let mut scripts: VecDeque<String> = VecDeque::new();
    let mut inline_js: Vec<(String, String)> = Vec::new();
    let mut next_build: Option<String> = None;
    let next_build_re = Regex::new(
        r#"/_next/static/([A-Za-z0-9_\-]+)/_(?:buildManifest|ssgManifest)\.js|"buildId"\s*:\s*"([A-Za-z0-9_\-]+)""#,
    )
    .unwrap();
    if cfg.crawl_pages > 0 {
        let mut queue: VecDeque<String> = VecDeque::from([start.clone()]);
        queue.extend(pages_from_maps);
        let mut seen: HashSet<String> = HashSet::new();
        let mut read = 0;
        while let Some(page) = queue.pop_front() {
            if stop() {
                return;
            }
            if read >= cfg.crawl_pages {
                break;
            }
            let key = page.split('#').next().unwrap_or("").to_string();
            if !c.same_site(&key)
                || unsafe_to_request(&page_path(&key))
                || !seen.insert(key.clone())
            {
                continue;
            }
            read += 1;
            let (url, r) = c.get_following(&key);
            let path = page_path(&url);
            let Ok(rr) = &r else {
                c.step(Source::Crawl, format!("GET {path}"), &r, 0, "");
                continue;
            };
            let mut found = c.add("GET", &url, Source::Crawl, &page_path(&key), Some(rr)) as usize;
            for l in rr
                .headers
                .iter()
                .filter(|(k, _)| k == "link")
                .flat_map(|(_, v)| v.split(','))
            {
                if let Some(u) = l.split(['<', '>']).nth(1).and_then(|u| resolve(&url, u)) {
                    found += c.add("GET", &u, Source::Crawl, &path, None) as usize;
                }
            }
            let html = rr.header("content-type").is_none_or(|t| t.contains("html"));
            if !html || c.is_missing(&path, rr) {
                c.step(Source::Crawl, format!("GET {path}"), &r, found, "");
                continue;
            }
            let links = page_links(&rr.body);
            for l in &links.links {
                if let Some(u) = resolve(&url, l) {
                    let lp = page_path(&u);
                    if lp.ends_with(".js") || lp.ends_with(".mjs") {
                        scripts.push_back(u);
                        continue;
                    }
                    if c.add("GET", &u, Source::Crawl, &path, None) {
                        found += 1;
                    }
                    if c.same_site(&u) && template(&lp).is_some() {
                        queue.push_back(u);
                    }
                }
            }
            for form in &links.forms {
                let target = if form.action.is_empty() {
                    Some(url.clone())
                } else {
                    resolve(&url, &form.action)
                };
                if let Some(u) = target {
                    let mut call = Call::new(form.method.clone(), u);
                    // A GET form's fields go in the query string, not a body.
                    if form.method == "POST" {
                        call.body = Some(Value::Object(form.fields.clone()));
                        call.headers
                            .insert("Content-Type".into(), json!(form.enctype));
                    }
                    found += c.add_call(&call, Source::Form, &path) as usize;
                }
            }
            scripts.extend(links.scripts.iter().filter_map(|s| resolve(&url, s)));
            inline_js.extend(links.inline.into_iter().map(|j| (path.clone(), j)));
            if next_build.is_none() {
                next_build = next_build_re
                    .captures(&rr.body)
                    .and_then(|c| c.get(1).or(c.get(2)))
                    .map(|m| m.as_str().to_string());
            }
            c.step(
                Source::Crawl,
                format!("GET {path}"),
                &r,
                found,
                format!(
                    "{} links, {} forms, {} scripts",
                    links.links.len(),
                    links.forms.len(),
                    links.scripts.len()
                ),
            );
        }
    }

    // Next.js lists every page in its build manifest.
    if let Some(id) = next_build {
        let path = format!("/_next/static/{id}/_buildManifest.js");
        c.plan(1);
        let r = c.get(&format!("{origin}{path}"));
        let found = ok(&r)
            .map(|rr| {
                next_pages(&rr.body)
                    .iter()
                    .filter(|p| c.add("GET", p, Source::Framework, &path, None))
                    .count()
            })
            .unwrap_or(0);
        c.step(
            Source::Framework,
            format!("GET {path}"),
            &r,
            found,
            "Next.js build manifest",
        );
    }

    // Scripts and their source maps.
    for (page, js) in &inline_js {
        for mut call in script_calls(js) {
            if let Some(u) = resolve(&format!("{origin}{page}"), &call.path) {
                call.path = u;
            }
            c.add_call(&call, Source::Script, &format!("{page} (inline script)"));
        }
    }
    let mut read_scripts: HashSet<String> = HashSet::new();
    while !scripts.is_empty() && !stop() && read_scripts.len() < MAX_SCRIPTS {
        let batch: Vec<String> = scripts
            .drain(..)
            .filter(|s| {
                c.same_site(s)
                    && read_scripts.len() < MAX_SCRIPTS
                    && read_scripts.insert(s.split('?').next().unwrap_or(s).to_string())
            })
            .collect();
        c.plan(batch.len());
        let more: Mutex<Vec<String>> = Mutex::new(Vec::new());
        in_parallel(&batch, WORKERS, cancel, |u| {
            let path = page_path(u);
            let r = c.get(u);
            let mut found = 0;
            if let Some(rr) = ok(&r) {
                for call in script_calls(&rr.body) {
                    found += c.add_call(&call, Source::Script, &path) as usize;
                }
                let mut next: Vec<String> = script_chunks(&rr.body)
                    .iter()
                    .filter_map(|s| resolve(u, s))
                    .collect();
                if let Some(map) = source_map(&rr.body).and_then(|m| resolve(u, &m)) {
                    c.plan(1);
                    let mr = c.get(&map);
                    let mut from_map = 0;
                    if let Some(mrr) = ok(&mr)
                        && let Ok(v) = serde_json::from_str::<Value>(&mrr.body)
                        && let Some(sources) = v.get("sourcesContent").and_then(Value::as_array)
                    {
                        for call in sources
                            .iter()
                            .filter_map(Value::as_str)
                            .flat_map(script_calls)
                        {
                            from_map +=
                                c.add_call(&call, Source::SourceMap, &page_path(&map)) as usize;
                        }
                        c.step(
                            Source::SourceMap,
                            format!("GET {}", page_path(&map)),
                            &mr,
                            from_map,
                            format!("{} source files", sources.len()),
                        );
                    } else {
                        c.step(
                            Source::SourceMap,
                            format!("GET {}", page_path(&map)),
                            &mr,
                            0,
                            "",
                        );
                    }
                }
                if let Ok(mut m) = more.lock() {
                    m.append(&mut next);
                }
            }
            c.step(Source::Script, format!("GET {path}"), &r, found, "");
        });
        scripts.extend(more.into_inner().unwrap_or_default());
    }
    if stop() {
        return;
    }

    // URLs the Wayback Machine has seen. Only the host name is sent, never the headers.
    if cfg.archive && !is_local(&origin) {
        c.plan(1);
        let q = format!(
            "https://web.archive.org/cdx/search/cdx?url={}/*&output=txt&fl=original&collapse=urlkey&limit={MAX_LISTED}",
            c.host
        );
        let r = request("GET", &q, &[], None, Duration::from_secs(40));
        if let Ok(mut p) = progress.lock() {
            p.done_count += 1;
        }
        let mut found = 0;
        if let Some(rr) = ok(&r) {
            for line in rr.body.lines().map(str::trim).filter(|l| !l.is_empty()) {
                // The archive keeps both schemes; the route is the same.
                let path = page_path(line);
                found += c.add("GET", &path, Source::Archive, "web.archive.org", None) as usize;
            }
        }
        c.step(
            Source::Archive,
            format!("GET web.archive.org/cdx?url={}/*", c.host),
            &r,
            found,
            "",
        );
    }

    // Guesses.
    if cfg.guess {
        let mut guesses: Vec<String> = COMMON.iter().map(|p| format!("/{p}")).collect();
        let known = c.paths();
        for prefix in api_prefixes(known.iter().map(String::as_str).chain(["/api"])) {
            guesses.extend(RESOURCES.iter().map(|r| format!("{prefix}/{r}")));
        }
        let known: HashSet<String> = known.into_iter().collect();
        let mut seen = HashSet::new();
        guesses.retain(|g| {
            !known.contains(g.trim_end_matches('/'))
                && seen.insert(g.clone())
                && !unsafe_to_request(g)
        });
        c.plan(guesses.len());
        let hits = AtomicUsize::new(0);
        in_parallel(&guesses, WORKERS, cancel, |g| {
            let r = c.get(&format!("{origin}{g}"));
            if let Ok(rr) = &r
                && !c.is_missing(g, rr)
                && rr.status != 400
                && c.add("ANY", g, Source::Guess, "common paths", Some(rr))
            {
                hits.fetch_add(1, Ordering::Relaxed);
            }
        });
        c.note(
            Source::Guess,
            format!("GET × {}", guesses.len()),
            hits.into_inner(),
            format!(
                "{} common paths and names under the API prefixes",
                guesses.len()
            ),
        );
    }
    if stop() {
        return;
    }

    // What each route answers.
    if cfg.check {
        let todo: Vec<(usize, String)> = progress
            .lock()
            .map(|p| {
                p.rows
                    .iter()
                    .enumerate()
                    .filter_map(|(i, d)| match d {
                        Discovered::Route(r)
                            if r.status.is_none()
                                && !r.url.contains('{')
                                && !unsafe_to_request(&r.path)
                                && (r.methods.contains("GET") || r.methods.contains("ANY")) =>
                        {
                            Some((i, r.url.clone()))
                        }
                        _ => None,
                    })
                    .take(MAX_CHECKS)
                    .collect()
            })
            .unwrap_or_default();
        c.plan(todo.len());
        in_parallel(&todo, WORKERS, cancel, |(i, u)| {
            let r = c.get(u);
            if let Ok(rr) = &r {
                let missing = c.is_missing(&page_path(u), rr);
                if let Ok(mut p) = progress.lock()
                    && let Some(Discovered::Route(route)) = p.rows.get_mut(*i)
                {
                    route.status = Some(rr.status);
                    route.missing = missing;
                }
            }
        });
    }
}

/// What discovery will ask for, before it runs.
pub fn plan_routes(cfg: &RoutesConfig) -> Vec<String> {
    let origin = origin_of(&cfg.base);
    let mut out = vec![format!(
        "GET {origin}/zq…  (the server's \"not found\" page, to tell real routes from it)"
    )];
    out.push(format!(
        "GET {origin}/robots.txt, /sitemap.xml, /sitemap_index.xml and the sitemaps they list"
    ));
    out.extend(
        DOC_PATHS
            .iter()
            .map(|p| format!("GET {origin}{p}   (API docs)")),
    );
    out.extend(
        FRAMEWORK_PATHS
            .iter()
            .map(|p| format!("GET {origin}{p}   (framework route list)")),
    );
    out.extend(
        GRAPHQL_PATHS
            .iter()
            .map(|p| format!("POST {origin}{p}   {{__schema{{…}}}} (read-only)")),
    );
    out.extend(WELL_KNOWN.iter().map(|p| format!("GET {origin}{p}")));
    if cfg.crawl_pages > 0 {
        out.push(format!(
            "GET up to {} pages on {origin}, following links",
            cfg.crawl_pages
        ));
        out.push(format!(
            "GET up to {MAX_SCRIPTS} of the site's scripts and their source maps"
        ));
    }
    if cfg.archive && !is_local(&origin) {
        out.push(format!(
            "GET web.archive.org: archived URLs for {}",
            host_of(&origin)
        ));
    }
    if cfg.guess {
        out.push(format!(
            "GET {} common paths, and {} names under each API prefix found",
            COMMON.len(),
            RESOURCES.len()
        ));
    }
    if cfg.check {
        out.push(format!(
            "GET up to {MAX_CHECKS} of the routes found, to see what they answer"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_scan::test_server::{Ans, serve};

    #[test]
    fn paths_become_routes() {
        assert_eq!(
            template("/api/users/42").as_deref(),
            Some("/api/users/{id}")
        );
        assert_eq!(
            template("/api/users/:userId/posts/").as_deref(),
            Some("/api/users/{userId}/posts")
        );
        assert_eq!(template("/users/<int:pk>").as_deref(), Some("/users/{pk}"));
        assert_eq!(template("/blog/[slug]").as_deref(), Some("/blog/{slug}"));
        assert_eq!(
            template("/api/items/${item.id}?x=1").as_deref(),
            Some("/api/items/{id}")
        );
        assert_eq!(
            template("/o/0f8fad5b-d9cb-469f-a165-70867728950e").as_deref(),
            Some("/o/{id}")
        );
        assert_eq!(template("/static/app.css"), None);
        assert_eq!(template("//cdn.example.com/x"), None);
        assert_eq!(template("/a b"), None);
        assert_eq!(template("/"), Some("/".into()));
        assert_eq!(shape("/users/:id"), shape("/users/{userId}"));
        assert_eq!(
            resolve("http://h/a/b/page", "../c").as_deref(),
            Some("http://h/a/c")
        );
        assert_eq!(
            resolve("http://h/a/b", "c?x=1").as_deref(),
            Some("http://h/a/c?x=1")
        );
        assert_eq!(
            resolve("https://h/a", "//h/x").as_deref(),
            Some("https://h/x")
        );
        assert_eq!(resolve("http://h/", "mailto:a@b"), None);
        assert_eq!(
            api_prefixes(["/api/v1/users", "/api/v1/orders", "/rest/x", "/about"].into_iter()),
            vec!["/api/v1", "/rest"]
        );
    }

    #[test]
    fn metadata_paths_are_guessed_and_safe_to_request() {
        for p in [
            "misc/metadata",
            "metadata",
            "actuator/env",
            "actuator/heapdump",
            "api-docs",
        ] {
            assert!(COMMON.contains(&p), "COMMON should include {p}");
            assert!(
                !unsafe_to_request(&format!("/{p}")),
                "{p} should be safe to GET"
            );
        }
    }

    #[test]
    fn documents_are_read() {
        let swagger = r#"{"swagger":"2.0","basePath":"/v2","paths":{"/pets/{id}":{"get":{},"delete":{}},"/pets":{"post":{}}}}"#;
        let mut r = api_doc_routes(swagger);
        r.sort();
        assert_eq!(
            r,
            vec![
                ("DELETE".into(), "/v2/pets/{id}".into()),
                ("GET".into(), "/v2/pets/{id}".into()),
                ("POST".into(), "/v2/pets".into())
            ]
        );
        let openapi = r#"{"openapi":"3.0.0","servers":[{"url":"https://x.io/api"}],"paths":{"/a":{"get":{}}}}"#;
        assert_eq!(
            api_doc_routes(openapi),
            vec![("GET".into(), "/api/a".into())]
        );
        let yaml = "openapi: 3.0.0\npaths:\n  /users:\n    get:\n      summary: x\n    post:\n      summary: y\n  '/users/{id}':\n    parameters: []\n    get: {}\ncomponents:\n  schemas: {}\n";
        let r: Vec<String> = api_doc_routes(yaml)
            .into_iter()
            .map(|(m, p)| format!("{m} {p}"))
            .collect();
        assert_eq!(
            r,
            [
                "ANY /users",
                "GET /users",
                "POST /users",
                "ANY /users/{id}",
                "GET /users/{id}"
            ]
        );

        let (paths, maps) = robots(
            "User-agent: *\nDisallow: /admin/\nDisallow: /private*.html\nAllow: /\nSitemap: http://h/s.xml # main\n",
        );
        assert_eq!(paths, ["/admin/", "/private"]);
        assert_eq!(maps, ["http://h/s.xml"]);
        assert_eq!(
            sitemap_locs("<urlset><url><loc> http://h/a?x=1&amp;y=2 </loc></url></urlset>"),
            ["http://h/a?x=1&y=2"]
        );

        let spring = r#"{"predicate":"{GET [/api/users/{id}], produces [application/json]}"},{"predicate":"{POST [/api/users]}"},{"predicate":"{[/error]}"}"#;
        assert_eq!(
            framework_routes("/actuator/mappings", spring),
            vec![
                ("GET".into(), "/api/users/{id}".into()),
                ("POST".into(), "/api/users".into()),
                ("ANY".into(), "/error".into())
            ]
        );
        let rails = "<tr><td>users</td><td>GET</td><td>/users(.:format)</td><td>users#index</td></tr><tr><td></td><td>PATCH</td><td>/users/:id(.:format)</td></tr>";
        assert_eq!(
            framework_routes("/rails/info/routes", rails),
            vec![
                ("GET".into(), "/users".into()),
                ("PATCH".into(), "/users/:id".into())
            ]
        );
        let wp = r#"{"routes":{"/wp/v2/posts/(?P<id>[\\d]+)":{"methods":["GET","POST"]}}}"#;
        let r = framework_routes("/wp-json/", wp);
        assert_eq!(
            template(&r[0].1).as_deref(),
            Some("/wp-json/wp/v2/posts/{id}")
        );
        let django = "<p>Using the URLconf defined in <code>site.urls</code>, Django tried these URL patterns:</p><ol><li>admin/</li><li>api/ users/&lt;int:pk&gt;/ [name='user']</li></ol>";
        assert_eq!(django_patterns(django), ["/admin/", "/api/users/<int:pk>/"]);
        assert_eq!(
            next_pages(
                r#"self.__BUILD_MANIFEST={"/":["a.js"],"/blog/[slug]":["b.js"],"/_app":["c.js"]}"#
            ),
            ["/", "/blog/[slug]"]
        );
    }

    #[test]
    fn scripts_and_pages_are_read() {
        let js = r#"axios.post("/api/login",d);fetch(`/api/items/${id}`,{method:"PUT"});const u="/api/v1/me";
            const re="/^\d+$/"; load("https://cdn.x.io/lib.js"); x="api/orders"; import("./chunk-12.js")"#;
        let r: Vec<String> = script_routes(js)
            .into_iter()
            .map(|(m, p)| format!("{m} {p}"))
            .collect();
        assert!(r.contains(&"POST /api/login".to_string()), "{r:?}");
        assert!(r.contains(&"PUT /api/items/${id}".to_string()), "{r:?}");
        assert!(r.contains(&"ANY /api/v1/me".to_string()), "{r:?}");
        assert!(r.contains(&"ANY /api/orders".to_string()), "{r:?}");
        assert_eq!(script_chunks(js), ["./chunk-12.js"]);
        let html = r#"<a href="/about">a</a><form method="post" action="/subscribe"></form><form></form>
            <script src="/static/app.js"></script><script>fetch("/api/feed")</script><a href="mailto:x@y">m</a>"#;
        let p = page_links(html);
        assert!(p.links.contains(&"/about".to_string()));
        let forms: Vec<(&str, &str)> = p
            .forms
            .iter()
            .map(|f| (f.method.as_str(), f.action.as_str()))
            .collect();
        assert_eq!(forms, [("POST", "/subscribe"), ("GET", "")]);
        assert_eq!(p.scripts, ["/static/app.js"]);
        assert_eq!(p.inline, [r#"fetch("/api/feed")"#]);
    }

    /// What a route expects is read from OpenAPI 3 and Swagger 2 documents: the body (with
    /// `$ref`s followed and sample values), header and cookie parameters, and the headers
    /// its security schemes ask for.
    #[test]
    fn api_documents_say_what_a_route_expects() {
        let openapi = r##"{"openapi":"3.0.0",
            "security":[{"bearer":[]}],
            "components":{
                "securitySchemes":{"bearer":{"type":"http","scheme":"bearer"},"key":{"type":"apiKey","in":"header","name":"X-API-Key"}},
                "schemas":{"NewUser":{"type":"object","properties":{"email":{"type":"string","format":"email"},"age":{"type":"integer"},"tags":{"type":"array","items":{"type":"string"}},"role":{"enum":["admin","user"]}}}},
                "requestBodies":{"User":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/NewUser"}}}}}},
            "paths":{
                "/users":{"post":{"requestBody":{"$ref":"#/components/requestBodies/User"},
                                  "parameters":[{"name":"X-Request-Id","in":"header","schema":{"type":"string","example":"abc"}}],
                                  "security":[{"key":[]}]},
                          "get":{}},
                "/health":{"get":{"security":[]}}}}"##;
        let calls = api_doc_calls(openapi);
        let find = |m: &str, p: &str| {
            calls
                .iter()
                .find(|c| c.method == m && c.path == p)
                .unwrap()
                .clone()
        };
        let post = find("POST", "/users");
        assert_eq!(
            post.body,
            Some(json!({"email": "user@example.com", "age": 0, "tags": [""], "role": "admin"}))
        );
        assert_eq!(
            Value::Object(post.headers),
            json!({"Content-Type": "application/json", "X-Request-Id": "abc", "X-API-Key": "<api key>"})
        );
        let get = find("GET", "/users");
        assert_eq!(get.body, None);
        assert_eq!(
            Value::Object(get.headers),
            json!({"Authorization": "Bearer <token>"})
        );
        assert!(find("GET", "/health").headers.is_empty());

        let swagger = r##"{"swagger":"2.0","consumes":["application/json"],
            "securityDefinitions":{"basic":{"type":"basic"}},"security":[{"basic":[]}],
            "definitions":{"Pet":{"properties":{"name":{"type":"string"},"sold":{"type":"boolean"}}}},
            "paths":{"/pets":{"post":{"parameters":[{"in":"body","name":"pet","schema":{"$ref":"#/definitions/Pet"}}]}},
                     "/upload":{"post":{"consumes":["multipart/form-data"],"parameters":[{"in":"formData","name":"file","type":"file"},{"in":"formData","name":"note","type":"string"}]}}}}"##;
        let calls = api_doc_calls(swagger);
        let pets = calls.iter().find(|c| c.path == "/pets").unwrap();
        assert_eq!(pets.body, Some(json!({"name": "", "sold": false})));
        assert_eq!(
            Value::Object(pets.headers.clone()),
            json!({"Content-Type": "application/json", "Authorization": "Basic <base64 user:password>"})
        );
        let upload = calls.iter().find(|c| c.path == "/upload").unwrap();
        assert_eq!(upload.body, Some(json!({"file": null, "note": ""})));
        assert_eq!(upload.headers["Content-Type"], json!("multipart/form-data"));
    }

    /// Scripts and forms say what they send.
    #[test]
    fn scripts_and_forms_say_what_they_send() {
        let js = r#"
            axios.post("/api/login", { email, password: pw, remember: true }, { headers: { "X-Client": "web", Authorization: `Bearer ${t}` } });
            api.get("/api/me", { headers: { Authorization: token } });
            await fetch("/api/items", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: n, qty: 2, tags: [] }) });
            axios.put("/api/items/1", data);
            fetch("/api/feed");"#;
        let calls = script_calls(js);
        let find = |m: &str, p: &str| {
            calls
                .iter()
                .find(|c| c.method == m && c.path == p)
                .unwrap_or_else(|| panic!("{m} {p}: {calls:?}"))
                .clone()
        };
        let login = find("POST", "/api/login");
        assert_eq!(
            login.body,
            Some(json!({"email": "", "password": "", "remember": false}))
        );
        assert_eq!(
            Value::Object(login.headers),
            json!({"X-Client": "web", "Authorization": "", "Content-Type": "application/json"})
        );
        let me = find("GET", "/api/me");
        assert_eq!(
            (me.body, Value::Object(me.headers)),
            (None, json!({"Authorization": ""}))
        );
        let items = find("POST", "/api/items");
        assert_eq!(items.body, Some(json!({"name": "", "qty": 0, "tags": []})));
        assert_eq!(
            Value::Object(items.headers),
            json!({"Content-Type": "application/json"})
        );
        // A variable for the data: nothing is known about it.
        let put = find("PUT", "/api/items/1");
        assert_eq!((put.body, put.headers.is_empty()), (None, true));
        assert_eq!(find("GET", "/api/feed").body, None);

        let html = r#"<form method="POST" action="/signup" enctype="multipart/form-data">
            <input type="hidden" name="csrf" value="t0k&amp;n"><input name="email" type="email">
            <select name="plan"><option>a</option></select><textarea name="bio"></textarea>
            <button type="submit" name="go">Go</button><input type="submit" value="Send"></form>"#;
        let form = &page_links(html).forms[0];
        assert_eq!(form.enctype, "multipart/form-data");
        assert_eq!(
            Value::Object(form.fields.clone()),
            json!({"csrf": "t0k&n", "email": "", "plan": "", "bio": ""})
        );
    }

    /// A site that hides its routes in every place discovery looks, and answers its
    /// "not found" page with 200 for anything else, like a single-page app.
    #[test]
    fn routes_are_found_every_way() {
        let signed_out = Arc::new(AtomicBool::new(false));
        let flag = signed_out.clone();
        let base = serve(move |_, req| {
            let t = req.target();
            let path = t.split('?').next().unwrap_or("").to_string();
            let html = |b: &str| Ans::new(200, b.to_string()).header("Content-Type", "text/html");
            match path.as_str() {
                "/" => html(
                    r#"<a href="/about">About</a><form method="post" action="/contact"><input name="message"><input type="hidden" name="csrf" value="x1"></form>
                    <a href="/logout">out</a><script src="/static/main.js"></script>"#,
                ),
                "/about" => html(r#"<a href="/team/42">Team</a>"#),
                "/team/42" => html("team"),
                "/robots.txt" => Ans::new(
                    200,
                    "User-agent: *\nDisallow: /secret-admin/\nSitemap: /sitemap.xml",
                ),
                "/sitemap.xml" => Ans::new(200, "<urlset><url><loc>/pricing</loc></url></urlset>"),
                "/v3/api-docs" => Ans::new(
                    200,
                    r#"{"openapi":"3.0.0","paths":{"/api/orders/{id}":{"get":{}},"/api/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"properties":{"item":{"type":"string"},"qty":{"type":"integer"}}}}}}}}}}"#,
                ),
                "/static/main.js" => Ans::new(
                    200,
                    "axios.delete(\"/api/orders/\"+id);fetch(\"/api/reports\");//# sourceMappingURL=main.js.map",
                ),
                "/static/main.js.map" => Ans::new(
                    200,
                    r#"{"sourcesContent":["api.get('/api/internal/stats')"]}"#,
                ),
                "/graphql" => Ans::new(
                    200,
                    r#"{"data":{"__schema":{"queryType":{"fields":[{"name":"me"}]},"mutationType":null,"subscriptionType":null}}}"#,
                ),
                "/api/health" | "/admin" => Ans::new(200, "ok"),
                "/api/users" => {
                    Ans::new(401, "sign in").header("WWW-Authenticate", "Basic realm=\"api\"")
                }
                "/logout" => {
                    flag.store(true, Ordering::SeqCst);
                    Ans::new(302, "").header("Location", "/")
                }
                _ => html("<html><div id=root></div></html>"),
            }
        });
        let cfg = RoutesConfig {
            base: base.clone(),
            headers: Vec::new(),
            crawl_pages: 10,
            guess: true,
            check: true,
            archive: true,
        };
        let p = Arc::new(Mutex::new(Progress::default()));
        discover(cfg, &p, &AtomicBool::new(false));
        let p = p.lock().unwrap();
        let routes: HashMap<String, FoundRoute> = p
            .rows
            .iter()
            .filter_map(|d| match d {
                Discovered::Route(r) => Some((r.path.clone(), r.clone())),
                _ => None,
            })
            .collect();
        let has = |path: &str, source: Source| {
            let r = routes
                .get(path)
                .unwrap_or_else(|| panic!("{path} not found: {:?}", routes.keys()));
            assert!(r.sources.contains(&source), "{path}: {:?}", r.sources);
            r.clone()
        };
        // Nothing says what /about takes: empty objects.
        let about = has("/about", Source::Crawl);
        assert_eq!(
            (about.body.clone(), about.headers.is_empty()),
            (json!({}), true)
        );
        let contact = has("/contact", Source::Form);
        assert_eq!(contact.body, json!({"message": "", "csrf": "x1"}));
        assert_eq!(
            contact.headers["Content-Type"],
            json!("application/x-www-form-urlencoded")
        );
        let orders = has("/api/orders", Source::ApiDocs);
        assert_eq!(orders.body, json!({"item": "", "qty": 0}));
        assert_eq!(
            has("/api/users", Source::Guess).headers["Authorization"],
            json!("Basic <base64 user:password>")
        );
        assert_eq!(
            has("/graphql", Source::GraphQl).body,
            json!({"query": "", "variables": {}})
        );
        assert_eq!(
            has("/team/{id}", Source::Crawl).url,
            format!("{base}/team/42")
        );
        assert!(has("/contact", Source::Form).methods.contains("POST"));
        has("/secret-admin", Source::Robots);
        has("/pricing", Source::Sitemap);
        let orders = has("/api/orders/{id}", Source::ApiDocs);
        assert!(orders.methods.contains("GET"));
        has("/api/orders", Source::ApiDocs);
        has("/api/reports", Source::Script);
        has("/api/internal/stats", Source::SourceMap);
        has("/graphql", Source::GraphQl);
        assert_eq!(has("/api/health", Source::Guess).status, Some(200));
        assert_eq!(has("/api/users", Source::Guess).status, Some(401));
        has("/admin", Source::Guess);
        // Found on the page, but never requested.
        assert_eq!(has("/logout", Source::Crawl).status, None);
        assert!(!signed_out.load(Ordering::SeqCst));
        // The single-page app's catch-all isn't taken for routes.
        assert!(
            !routes.contains_key("/wp-admin") && !routes.contains_key("/actuator/health"),
            "{:?}",
            routes.keys()
        );
        // Requested to see what it answers: the app's own "not found" page.
        assert!(has("/secret-admin", Source::Robots).missing);
        // A local server is never looked up in the archive.
        assert!(
            !p.rows
                .iter()
                .any(|d| matches!(d, Discovered::Step(s) if s.source == Source::Archive))
        );
        assert!(p.rows.iter().any(|d| matches!(d, Discovered::Step(s) if s.source == Source::GraphQl && s.note.contains("me"))));
    }

    #[test]
    fn the_preview_lists_each_way() {
        let mut cfg = RoutesConfig {
            base: "https://shop.example".into(),
            headers: Vec::new(),
            crawl_pages: 20,
            guess: true,
            check: false,
            archive: true,
        };
        let plan = plan_routes(&cfg).join("\n");
        for s in [
            "/robots.txt",
            "/v3/api-docs",
            "/actuator/mappings",
            "/graphql",
            "openid-configuration",
            "20 pages",
            "web.archive.org",
            "common paths",
        ] {
            assert!(plan.contains(s), "{s}: {plan}");
        }
        cfg.base = "http://localhost:3000".into();
        assert!(!plan_routes(&cfg).join("\n").contains("archive"));
    }
}
