//! Reads an open project to decide what kind of app it is and, for API
//! projects, which HTTP endpoints it serves.
//!
//! Detection is static: manifests (package.json, Cargo.toml, go.mod, ...) say
//! which frameworks are used, and route declarations in the source give the
//! endpoints. Request bodies are inferred where the handler names a body type
//! (a pydantic model, `Json<T>`, `@Body() dto: T`, `@RequestBody T`, a Go
//! struct passed to a JSON decoder) or reads fields off `req.body`.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProjectKind {
    /// No folder open: the web preview stays.
    #[default]
    Unknown,
    /// A site or web front end.
    Web,
    /// A backend serving HTTP endpoints and no web front end.
    Api,
    /// Both a web front end and HTTP endpoints.
    FullStack,
    /// Neither: a CLI, library, desktop or mobile app, contracts, a worker...
    /// Shown with its run commands instead of a preview.
    Other,
}

impl ProjectKind {
    pub fn shows_web(self) -> bool {
        matches!(
            self,
            ProjectKind::Unknown | ProjectKind::Web | ProjectKind::FullStack
        )
    }
    pub fn shows_run(self) -> bool {
        self == ProjectKind::Other
    }
    pub fn shows_api(self) -> bool {
        matches!(self, ProjectKind::Api | ProjectKind::FullStack)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    /// GET, POST, ... or ANY when the declaration does not say.
    pub method: String,
    /// The path with parameters as `{name}`.
    pub path: String,
    pub file: PathBuf,
    /// 1-based.
    pub line: usize,
    pub framework: &'static str,
    /// The body type's name, when the handler names one.
    pub body_type: Option<String>,
    /// An example JSON body, pretty-printed.
    pub body: Option<String>,
}

impl Endpoint {
    pub fn params(&self) -> Vec<String> {
        PATH_PARAM
            .captures_iter(&self.path)
            .map(|c| c[1].to_string())
            .collect()
    }
    pub fn takes_body(&self) -> bool {
        matches!(self.method.as_str(), "POST" | "PUT" | "PATCH") || self.body.is_some()
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProjectScan {
    pub kind: ProjectKind,
    pub frameworks: Vec<&'static str>,
    pub endpoints: Vec<Endpoint>,
    /// Where the server listens when run locally, e.g. http://localhost:3000.
    pub base_url: String,
    /// What the project is, e.g. "Rust CLI" or "Flutter app".
    pub description: String,
    /// Commands to build, run and test it.
    pub commands: Vec<crate::project_run::RunCommand>,
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "target",
    ".git",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "vendor",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".idea",
    ".vscode",
    "coverage",
    "Pods",
    ".gradle",
    "obj",
    "test",
    "tests",
    "__tests__",
    "spec",
    "e2e",
    "fixtures",
    "examples",
    "docs",
    ".cache",
    "tmp",
];
const SOURCE_EXTS: &[&str] = &[
    "js", "mjs", "cjs", "jsx", "ts", "tsx", "py", "rs", "go", "java", "kt", "php", "rb",
];
const MAX_FILES: usize = 6000;
const MAX_FILE_BYTES: u64 = 400 * 1024;
const MAX_TOTAL_BYTES: usize = 48 << 20;

struct Source {
    path: PathBuf,
    ext: String,
    text: String,
}

/// Scans the folder at `root`. Reads files; run it off the UI thread.
pub fn scan(root: &Path) -> ProjectScan {
    let mut sources = Vec::new();
    let mut manifests = Vec::new();
    let mut has_html = false;
    let mut total = 0usize;
    walk(
        root,
        root,
        0,
        &mut sources,
        &mut manifests,
        &mut has_html,
        &mut total,
    );

    let mut web = has_html;
    let mut frameworks: Vec<&'static str> = Vec::new();
    let mut ports: Vec<u16> = Vec::new();
    for (path, text) in &manifests {
        classify_manifest(path, text, &mut web, &mut frameworks, &mut ports);
    }

    let types = collect_types(&sources);
    let fns = collect_fns(&sources);
    let mut endpoints = Vec::new();
    for s in &sources {
        routes_in(s, root, &types, &fns, &mut endpoints);
        if ports.is_empty() {
            ports.extend(port_in(&s.text));
        }
    }
    apply_prefixes(&sources, &mut endpoints);
    if let Some((manifest, _)) = manifests
        .iter()
        .find(|(_, t)| GRAPHQL_DEPS.iter().any(|d| t.contains(d)))
    {
        let path = sources
            .iter()
            .find_map(|s| GRAPHQL_PATH.captures(&s.text).map(|c| c[1].to_string()))
            .unwrap_or_else(|| "/graphql".into());
        endpoints.push(Endpoint {
            method: "POST".into(),
            path,
            file: manifest.clone(),
            line: 1,
            framework: "GraphQL",
            body_type: None,
            body: Some("{\n  \"query\": \"query { __typename }\",\n  \"variables\": {}\n}".into()),
        });
    }
    let mut seen = HashSet::new();
    endpoints.retain(|e| seen.insert((e.method.clone(), e.path.clone())));
    endpoints.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(method_rank(&a.method).cmp(&method_rank(&b.method)))
    });
    for e in &endpoints {
        if !frameworks.contains(&e.framework) {
            frameworks.push(e.framework);
        }
    }

    let api = !endpoints.is_empty();
    let kind = match (web, api) {
        (true, true) => ProjectKind::FullStack,
        (true, false) => ProjectKind::Web,
        (false, true) => ProjectKind::Api,
        (false, false) => ProjectKind::Other,
    };
    let port = ports
        .first()
        .copied()
        .unwrap_or_else(|| default_port(&frameworks));
    ProjectScan {
        kind,
        frameworks,
        endpoints,
        base_url: format!("http://localhost:{port}"),
        description: crate::project_run::describe(root),
        commands: crate::project_run::commands(root),
    }
}

/// Server-side GraphQL libraries (client libraries such as @apollo/client are left out).
const GRAPHQL_DEPS: &[&str] = &[
    "\"@apollo/server\"",
    "\"apollo-server",
    "\"graphql-yoga\"",
    "\"mercurius\"",
    "\"express-graphql\"",
    "\"@nestjs/graphql\"",
    "\"type-graphql\"",
    "\"graphql-http\"",
    "strawberry-graphql",
    "graphene",
    "ariadne",
    "async-graphql",
    "juniper",
    "99designs/gqlgen",
    "graph-gophers/graphql-go",
];

fn method_rank(m: &str) -> usize {
    ["GET", "POST", "PUT", "PATCH", "DELETE"]
        .iter()
        .position(|x| *x == m)
        .unwrap_or(9)
}

#[allow(clippy::too_many_arguments)]
fn walk(
    root: &Path,
    dir: &Path,
    depth: usize,
    sources: &mut Vec<Source>,
    manifests: &mut Vec<(PathBuf, String)>,
    has_html: &mut bool,
    total: &mut usize,
) {
    if depth > 12 || sources.len() >= MAX_FILES {
        return;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = read.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) && !name.starts_with('.') {
                walk(root, &path, depth + 1, sources, manifests, has_html, total);
            }
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let small = entry
            .metadata()
            .map(|m| m.len() <= MAX_FILE_BYTES)
            .unwrap_or(false);
        if !small {
            continue;
        }
        if depth <= 3 && is_manifest(&name) {
            if let Ok(text) = std::fs::read_to_string(&path) {
                manifests.push((path.clone(), text));
            }
            continue;
        }
        if name == "index.html" && depth <= 2 {
            let parent = path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_string());
            if depth == 0
                || matches!(
                    parent.as_deref(),
                    Some("public" | "src" | "static" | "www" | "web" | "client" | "frontend")
                )
            {
                *has_html = true;
            }
        }
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if !SOURCE_EXTS.contains(&ext.as_str())
            || name.contains(".test.")
            || name.contains(".spec.")
            || name.ends_with(".d.ts")
        {
            continue;
        }
        if *total >= MAX_TOTAL_BYTES || sources.len() >= MAX_FILES {
            return;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            *total += text.len();
            let _ = root;
            sources.push(Source { path, ext, text });
        }
    }
}

fn is_manifest(name: &str) -> bool {
    matches!(
        name,
        "package.json"
            | "Cargo.toml"
            | "go.mod"
            | "requirements.txt"
            | "pyproject.toml"
            | "Pipfile"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "composer.json"
            | "Gemfile"
            | ".env"
            | "application.properties"
            | "application.yml"
            | "application.yaml"
            | "manage.py"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

/// Front-end libraries: any of these makes the project a web app.
const WEB_DEPS: &[&str] = &[
    "\"react\"",
    "\"react-dom\"",
    "\"vue\"",
    "\"svelte\"",
    "\"next\"",
    "\"nuxt\"",
    "\"@angular/core\"",
    "\"vite\"",
    "\"solid-js\"",
    "\"astro\"",
    "\"gatsby\"",
    "\"@remix-run/react\"",
    "\"preact\"",
    "\"lit\"",
    "\"@sveltejs/kit\"",
    "\"ember-source\"",
    "\"alpinejs\"",
    "\"jquery\"",
];

fn classify_manifest(
    path: &Path,
    text: &str,
    web: &mut bool,
    frameworks: &mut Vec<&'static str>,
    ports: &mut Vec<u16>,
) {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut add = |f: &'static str| {
        if !frameworks.contains(&f) {
            frameworks.push(f);
        }
    };
    let dir = path.parent().unwrap_or(Path::new(""));
    match name.as_str() {
        "package.json" => {
            // React Native and Expo apps use React but are mobile apps, not sites.
            let mobile = ["\"react-native\"", "\"expo\""]
                .iter()
                .any(|d| text.contains(d))
                && !["\"next\"", "\"vite\"", "\"react-native-web\""]
                    .iter()
                    .any(|d| text.contains(d));
            if !mobile && WEB_DEPS.iter().any(|d| text.contains(d)) {
                *web = true;
            }
            if text.contains("\"next\"") {
                add("Next.js");
            }
        }
        "Cargo.toml" => {
            if ["leptos", "yew", "dioxus", "sycamore"]
                .iter()
                .any(|d| has_toml_dep(text, d))
            {
                *web = true;
            }
        }
        "manage.py" => {
            if dir.join("templates").is_dir() || has_dir_named(dir, "templates") {
                *web = true;
            }
        }
        "composer.json" => {
            if text.contains("laravel/framework")
                && dir.join("resources/views").is_dir()
                && has_blade_views(&dir.join("resources/views"))
            {
                *web = true;
            }
        }
        "Gemfile" => {
            if dir.join("app/views").is_dir() && has_erb_views(&dir.join("app/views")) {
                *web = true;
            }
        }
        ".env" => {
            if let Some(c) = ENV_PORT.captures(text)
                && let Ok(p) = c[1].parse()
            {
                ports.insert(0, p);
            }
        }
        "application.properties" | "application.yml" | "application.yaml" => {
            if let Some(c) = SPRING_PORT.captures(text)
                && let Some(Ok(p)) = c.get(1).or(c.get(2)).map(|m| m.as_str().parse())
            {
                ports.push(p);
            }
        }
        _ => {}
    }
}

fn has_toml_dep(text: &str, dep: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start();
        l.starts_with(dep) && l[dep.len()..].trim_start().starts_with(['=', '.'])
    })
}

fn has_dir_named(dir: &Path, name: &str) -> bool {
    std::fs::read_dir(dir)
        .map(|r| r.flatten().any(|e| e.path().join(name).is_dir()))
        .unwrap_or(false)
}

fn has_blade_views(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|r| {
            r.flatten().any(|e| {
                e.file_name().to_string_lossy().ends_with(".blade.php")
                    && e.file_name() != "welcome.blade.php"
            })
        })
        .unwrap_or(false)
}

fn has_erb_views(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .any(|e| e.path().is_dir() && e.file_name() != "layouts")
        })
        .unwrap_or(false)
}

fn default_port(frameworks: &[&str]) -> u16 {
    match frameworks.first().copied() {
        Some("FastAPI" | "Django" | "Laravel") => 8000,
        Some("Flask") => 5000,
        Some("Spring" | "Go") => 8080,
        Some("Rocket") => 8000,
        _ => 3000,
    }
}

// ---- Regexes -------------------------------------------------------------

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).unwrap());
    };
}

re!(PATH_PARAM, r"\{(\w+)\}");
re!(GRAPHQL_PATH, r#"['"`](/[\w/-]*graphql[\w/-]*)['"`]"#);
re!(
    ENV_PORT,
    r"(?m)^\s*(?:APP_|SERVER_)?PORT\s*=\s*(\d{2,5})\s*$"
);
re!(
    SPRING_PORT,
    r"(?m)server\.port\s*=\s*(\d{2,5})|^\s+port:\s*(\d{2,5})"
);
re!(
    JS_PORT,
    r"(?:\.listen\(\s*|PORT\s*\|\|\s*|PORT\s*\?\?\s*|port:\s*)(\d{4,5})"
);
re!(PY_PORT, r"\bport\s*=\s*(\d{4,5})");
re!(
    HOST_PORT,
    r#""(?:0\.0\.0\.0|127\.0\.0\.1|localhost|\[::\])?:(\d{2,5})""#
);

re!(
    JS_ROUTE,
    r#"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|options|head|all)\(\s*['"`](/[^'"`]*)['"`]"#
);
re!(
    NEST_CONTROLLER,
    r#"@Controller\(\s*(?:\{\s*path\s*:\s*)?['"`]([^'"`]*)['"`]"#
);
re!(
    NEST_ROUTE,
    r#"@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['"`]([^'"`]*)['"`])?\s*\)"#
);
re!(NEST_BODY, r"@Body\(\)\s*\w+\s*:\s*(\w+)");
re!(REQ_BODY_FIELD, r"req\.body\.(\w+)");
re!(
    REQ_BODY_DESTRUCT,
    r"\{([^}]*)\}\s*(?::\s*\w+\s*)?=\s*(?:await\s+)?req(?:uest)?\.(?:body|json\(\))"
);
re!(
    REQ_BODY_TYPE,
    r"(?:req\.body\s+as\s+(\w+)|:\s*(\w+)\s*=\s*req\.body\b|Request<[^,>]*,\s*[^,>]*,\s*(\w+))"
);
re!(
    JS_IMPORT,
    r#"(?:import\s+(\w+)\s+from\s+|(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*)['"](\.[^'"]+)['"]"#
);
re!(
    JS_USE,
    r#"\.(?:use|register)\(\s*['"](/[^'"]*)['"]\s*,(.*)"#
);
re!(JS_REQUIRE, r#"require\(\s*['"](\.[^'"]+)['"]"#);
re!(
    NEST_GLOBAL_PREFIX,
    r#"setGlobalPrefix\(\s*['"`]([^'"`]+)['"`]"#
);
re!(
    NEXT_METHOD,
    r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
);
re!(
    NEXT_REQ_METHOD,
    r#"(?:req\.method\s*===?\s*|case\s+)['"](GET|POST|PUT|PATCH|DELETE)['"]"#
);

re!(
    PY_ROUTE,
    r#"^\s*@(\w+)\.(get|post|put|patch|delete|route|api_route|api_view)\(\s*(?:path\s*=\s*)?['"]([^'"]*)['"](.*)"#
);
re!(PY_METHODS, r#"methods\s*=\s*[\[(]([^\])]*)[\])]"#);
re!(
    PY_ROUTER_PREFIX,
    r#"(\w+)\s*=\s*(?:APIRouter|Blueprint)\((.*)"#
);
re!(PY_PREFIX_ARG, r#"(?:url_)?prefix\s*=\s*['"]([^'"]*)['"]"#);
re!(PY_PARAM, r"\b(\w+)\s*:\s*([A-Z]\w*)");
re!(
    PY_JSON_FIELD,
    r#"request\.(?:json|get_json\(\)|data)\s*(?:\.get\(\s*|\[\s*)['"](\w+)['"]"#
);
re!(DJANGO_PATH, r#"\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]"#);

re!(RS_AXUM_ROUTE, r#"\.route\(\s*"([^"]*)"\s*,(.*)"#);
re!(
    RS_AXUM_METHOD,
    r"\b(get|post|put|patch|delete|any)\(\s*([\w:]+)?"
);
re!(
    RS_ATTR_ROUTE,
    r#"#\[(get|post|put|patch|delete)\(\s*"([^"]*)""#
);
re!(
    RS_JSON_TYPE,
    r"(?:Json|Form|web::Json|web::Form)<\s*(\w+)\s*>"
);

re!(
    GO_ROUTE,
    r#"\b(\w+)\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*"(/[^"]*)"\s*,\s*([\w.]+)?"#
);
re!(
    GO_HANDLE,
    r#"\bHandle(?:Func)?\(\s*"([^"]*)"\s*,\s*([\w.]+)?(.*)"#
);
re!(GO_METHODS, r#"\.Methods\(\s*"(\w+)""#);
re!(
    GO_VAR_TYPE,
    r"(?:var\s+\w+\s+\*?(\w+)|\w+\s*:=\s*&?(\w+)\{\})"
);

re!(
    SPRING_CLASS_MAP,
    r#"@RequestMapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*"([^"]*)""#
);
re!(
    SPRING_ROUTE,
    r#"@(Get|Post|Put|Patch|Delete|Request)Mapping(?:\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*"([^"]*)"(.*))?"#
);
re!(SPRING_REQ_METHOD, r"RequestMethod\.(\w+)");
re!(
    SPRING_BODY,
    r"@RequestBody\s+(?:@\w+(?:\([^)]*\))?\s+)*(?:final\s+)?(\w+)"
);

re!(
    PHP_ROUTE,
    r#"Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]*)['"]"#
);
re!(
    RB_ROUTE,
    r#"^\s*(get|post|put|patch|delete)\s+['"]([^'"]*)['"]"#
);
re!(RB_RESOURCES, r"^\s*resources?\s+:(\w+)");

re!(PY_CLASS, r"^class\s+(\w+)\s*\(([^)]*)\)\s*:");
re!(PY_FIELD, r"^\s+(\w+)\s*:\s*([^=#]+?)\s*(?:=.*)?$");
re!(
    RS_STRUCT,
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+(\w+)\s*(?:<[^>]*>)?\s*\{"
);
re!(
    RS_FIELD,
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*(.+?),?\s*$"
);
re!(
    TS_TYPE,
    r"^\s*(?:export\s+)?(?:default\s+)?(?:class|interface)\s+(\w+)|^\s*(?:export\s+)?type\s+(\w+)\s*=\s*\{"
);
re!(
    TS_FIELD,
    r"^\s*(?:readonly\s+|public\s+|private\s+)*(\w+)[?!]?\s*:\s*([^;=]+?)\s*;?\s*(?:=.*)?$"
);
re!(JAVA_CLASS, r"\b(?:class|record)\s+(\w+)");
re!(
    JAVA_FIELD,
    r"^\s*(?:private|public|protected)\s+(?:final\s+)?([\w<>, ?\[\]]+?)\s+(\w+)\s*[;=]"
);
re!(JAVA_RECORD, r"\brecord\s+(\w+)\s*\(([^)]*)\)");
re!(KT_DATA, r"\bdata\s+class\s+(\w+)\s*\(([^)]*)\)?");
re!(KT_PARAM, r"(?:val|var)\s+(\w+)\s*:\s*([\w<>?, ]+)");
re!(GO_STRUCT, r"^type\s+(\w+)\s+struct\s*\{");
re!(
    GO_FIELD,
    r"^\s*(\w+)\s+([\w\[\]*.]+)(?:\s+`[^`]*json:\x22([\w-]+)[^`]*`)?"
);
re!(RS_FN, r"\bfn\s+(\w+)\s*(?:<[^>]*>)?\s*\(");
re!(GO_FUNC, r"^func\s+(?:\([^)]*\)\s+)?(\w+)\s*\(");

// ---- Types and functions --------------------------------------------------

type Fields = Vec<(String, String)>;

fn collect_types(sources: &[Source]) -> HashMap<String, Fields> {
    let mut types = HashMap::new();
    for s in sources {
        let lines: Vec<&str> = s.text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            match s.ext.as_str() {
                "py" => {
                    if let Some(c) = PY_CLASS.captures(line) {
                        let fields = lines[i + 1..]
                            .iter()
                            .take_while(|l| {
                                l.trim().is_empty() || l.starts_with(' ') || l.starts_with('\t')
                            })
                            .filter(|l| {
                                !l.trim_start().starts_with(['#', '@'])
                                    && !l.trim_start().starts_with("def ")
                                    && !l.trim_start().starts_with("class ")
                            })
                            .filter(|l| l.len() - l.trim_start().len() <= 4)
                            .filter_map(|l| {
                                PY_FIELD
                                    .captures(l)
                                    .map(|f| (f[1].to_string(), f[2].trim().to_string()))
                            })
                            .filter(|(n, _)| n != "model_config")
                            .collect::<Fields>();
                        if !fields.is_empty() {
                            types.insert(c[1].to_string(), fields);
                        }
                    }
                }
                "rs" => {
                    if let Some(c) = RS_STRUCT.captures(line) {
                        let fields = block_lines(&lines, i)
                            .filter(|l| {
                                !l.trim_start().starts_with("//")
                                    && !l.trim_start().starts_with("#[")
                            })
                            .filter_map(|l| {
                                RS_FIELD.captures(l).map(|f| {
                                    (f[1].to_string(), f[2].trim_end_matches(',').to_string())
                                })
                            })
                            .collect::<Fields>();
                        types.insert(c[1].to_string(), fields);
                    }
                }
                "ts" | "tsx" | "js" => {
                    if let Some(c) = TS_TYPE.captures(line) {
                        let name = c.get(1).or(c.get(2)).unwrap().as_str().to_string();
                        let fields = block_lines(&lines, i)
                            .filter(|l| {
                                !l.contains('(')
                                    && !l.trim_start().starts_with("//")
                                    && !l.trim_start().starts_with('@')
                            })
                            .filter_map(|l| {
                                TS_FIELD
                                    .captures(l)
                                    .map(|f| (f[1].to_string(), f[2].trim().to_string()))
                            })
                            .collect::<Fields>();
                        if !fields.is_empty() {
                            types.insert(name, fields);
                        }
                    }
                }
                "java" | "kt" => {
                    if let Some(c) = JAVA_RECORD.captures(line) {
                        let fields = c[2]
                            .split(',')
                            .filter_map(|p| {
                                let mut w = p
                                    .split_whitespace()
                                    .filter(|w| !w.starts_with('@'))
                                    .collect::<Vec<_>>();
                                let name = w.pop()?;
                                Some((name.to_string(), w.join(" ")))
                            })
                            .collect();
                        types.insert(c[1].to_string(), fields);
                    } else if let Some(c) = KT_DATA.captures(line) {
                        let mut text = c.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
                        if !line.contains(')') {
                            text = lines[i..]
                                .iter()
                                .take(30)
                                .take_while(|l| !l.trim_start().starts_with(')'))
                                .copied()
                                .collect::<Vec<_>>()
                                .join(" ");
                        }
                        let fields = KT_PARAM
                            .captures_iter(&text)
                            .map(|f| (f[1].to_string(), f[2].trim().to_string()))
                            .collect();
                        types.insert(c[1].to_string(), fields);
                    } else if let Some(c) = JAVA_CLASS.captures(line)
                        && (line.contains('{') || lines.get(i + 1).is_some_and(|l| l.trim() == "{"))
                    {
                        {
                            let fields = block_lines(&lines, i)
                                .filter(|l| !l.contains('('))
                                .filter_map(|l| {
                                    JAVA_FIELD
                                        .captures(l)
                                        .map(|f| (f[2].to_string(), f[1].trim().to_string()))
                                })
                                .collect::<Fields>();
                            if !fields.is_empty() {
                                types.insert(c[1].to_string(), fields);
                            }
                        }
                    }
                }
                "go" => {
                    if let Some(c) = GO_STRUCT.captures(line) {
                        let fields = block_lines(&lines, i)
                            .filter_map(|l| {
                                let f = GO_FIELD.captures(l)?;
                                let json = f.get(3).map(|m| m.as_str().to_string());
                                if json.as_deref() == Some("-") {
                                    return None;
                                }
                                Some((json.unwrap_or_else(|| f[1].to_string()), f[2].to_string()))
                            })
                            .collect::<Fields>();
                        types.insert(c[1].to_string(), fields);
                    }
                }
                _ => {}
            }
        }
    }
    types
}

/// The lines inside the `{ ... }` block that opens on line `start`.
fn block_lines<'a>(lines: &'a [&'a str], start: usize) -> impl Iterator<Item = &'a str> + 'a {
    let mut depth = 0i32;
    let mut opened = false;
    let mut out = Vec::new();
    for (k, line) in lines.iter().enumerate().skip(start).take(200) {
        let before = depth;
        for ch in line.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if k > start && before == 1 && opened {
            out.push(*line);
        }
        if opened && depth <= 0 {
            break;
        }
    }
    out.into_iter()
}

/// Rust and Go functions by name: the signature and the first lines of the body.
fn collect_fns(sources: &[Source]) -> HashMap<String, String> {
    let mut fns = HashMap::new();
    for s in sources.iter().filter(|s| s.ext == "rs" || s.ext == "go") {
        let lines: Vec<&str> = s.text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let c = if s.ext == "rs" {
                RS_FN.captures(line)
            } else {
                GO_FUNC.captures(line)
            };
            if let Some(c) = c {
                fns.entry(c[1].to_string()).or_insert_with(|| {
                    lines[i..]
                        .iter()
                        .take(30)
                        .copied()
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
        }
    }
    fns
}

// ---- Example bodies -------------------------------------------------------

fn example_body(ty: &str, types: &HashMap<String, Fields>) -> Option<String> {
    let fields = types.get(ty)?;
    Some(object_json(fields, types, 1))
}

fn object_json(fields: &Fields, types: &HashMap<String, Fields>, depth: usize) -> String {
    if fields.is_empty() {
        return "{}".into();
    }
    let pad = "  ".repeat(depth);
    let body = fields
        .iter()
        .map(|(name, ty)| format!("{pad}\"{name}\": {}", example_value(name, ty, types, depth)))
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{{\n{body}\n{}}}", "  ".repeat(depth - 1))
}

fn names_json(names: &[String]) -> String {
    let fields: Fields = names.iter().map(|n| (n.clone(), String::new())).collect();
    object_json(&fields, &HashMap::new(), 1)
}

fn example_value(name: &str, ty: &str, types: &HashMap<String, Fields>, depth: usize) -> String {
    let mut t = ty
        .trim()
        .trim_end_matches('?')
        .trim_start_matches(['&', '*'])
        .to_string();
    for wrap in ["Option<", "Optional[", "Box<", "Annotated["] {
        if let Some(inner) = t.strip_prefix(wrap) {
            t = inner
                .trim_end_matches(['>', ']'])
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }
    t = t
        .split('|')
        .map(str::trim)
        .find(|p| *p != "None" && *p != "null" && *p != "undefined")
        .unwrap_or("")
        .to_string();
    let lower = t.to_lowercase();
    if depth < 3
        && let Some(fields) = types.get(t.as_str())
    {
        return object_json(fields, types, depth + 1);
    }
    let n = name.to_lowercase();
    if lower.starts_with("vec<")
        || lower.starts_with("list")
        || lower.ends_with("[]")
        || lower.starts_with("[]")
        || lower.starts_with("array")
        || lower.starts_with("set")
        || lower.starts_with("hashset")
    {
        return "[]".into();
    }
    if lower.contains("map")
        || lower.starts_with("dict")
        || lower.starts_with("record")
        || lower == "object"
        || lower == "value"
        || lower == "any"
        || lower.starts_with("json")
    {
        return "{}".into();
    }
    if lower == "bool" || lower == "boolean" {
        return "false".into();
    }
    if [
        "f32",
        "f64",
        "float",
        "double",
        "decimal",
        "float64",
        "float32",
        "bigdecimal",
    ]
    .contains(&lower.as_str())
    {
        return "0.0".into();
    }
    if [
        "i8",
        "i16",
        "i32",
        "i64",
        "u8",
        "u16",
        "u32",
        "u64",
        "usize",
        "isize",
        "int",
        "integer",
        "long",
        "short",
        "number",
        "int32",
        "int64",
        "uint",
        "biginteger",
        "bigint",
    ]
    .contains(&lower.as_str())
    {
        return if n.ends_with("id") {
            "1".into()
        } else {
            "0".into()
        };
    }
    let text = if n.contains("email") {
        "user@example.com"
    } else if n.contains("password") {
        "secret"
    } else if n.contains("url") || n.contains("link") {
        "https://example.com"
    } else if n.ends_with("_at")
        || n.ends_with("at") && n.len() > 2 && n.contains("ed")
        || n.contains("date")
        || n.contains("time")
    {
        "2026-01-01T00:00:00Z"
    } else if n.contains("phone") {
        "+15555550100"
    } else if n.contains("name") || n == "title" {
        "Example"
    } else if lower.contains("uuid") || n.ends_with("id") {
        "1"
    } else {
        "string"
    };
    format!("\"{text}\"")
}

// ---- Routes ---------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn push(
    out: &mut Vec<Endpoint>,
    s: &Source,
    line: usize,
    framework: &'static str,
    method: &str,
    path: &str,
    body_type: Option<String>,
    body: Option<String>,
) {
    out.push(Endpoint {
        method: method.to_uppercase(),
        path: normalize_path(path),
        file: s.path.clone(),
        line: line + 1,
        framework,
        body_type,
        body,
    });
}

fn routes_in(
    s: &Source,
    root: &Path,
    types: &HashMap<String, Fields>,
    fns: &HashMap<String, String>,
    out: &mut Vec<Endpoint>,
) {
    let lines: Vec<&str> = s.text.lines().collect();
    let typed = |ty: Option<String>| -> (Option<String>, Option<String>) {
        let body = ty.as_deref().and_then(|t| example_body(t, types));
        (ty, body)
    };
    match s.ext.as_str() {
        "js" | "mjs" | "cjs" | "ts" | "jsx" | "tsx" => {
            if let Some(found) = next_file_route(&s.path, root, &s.text) {
                for (method, path) in found {
                    let ty = REQ_BODY_TYPE.captures(&s.text).and_then(|c| {
                        c.iter()
                            .skip(1)
                            .flatten()
                            .next()
                            .map(|m| m.as_str().to_string())
                    });
                    let (ty, body) = typed(ty);
                    let body = body.or_else(|| js_body_fields(&lines, 0, lines.len()));
                    push(out, s, 0, "Next.js", &method, &path, ty, body);
                }
                return;
            }
            let prefix = NEST_CONTROLLER.captures(&s.text).map(|c| c[1].to_string());
            for (i, line) in lines.iter().enumerate() {
                if let Some(c) = JS_ROUTE.captures(line) {
                    let recv = c[1].to_lowercase();
                    let server_like = ["app", "server", "fastify", "r", "hono", "api", "routes"]
                        .contains(&recv.as_str())
                        || recv.contains("router")
                        || recv.ends_with("app")
                        || recv.ends_with("routes");
                    let client_like = [
                        "axios",
                        "http",
                        "client",
                        "request",
                        "ky",
                        "superagent",
                        "fetcher",
                        "instance",
                    ]
                    .iter()
                    .any(|c| recv.contains(c));
                    if !server_like
                        || client_like
                        || (recv == "api"
                            && !s.text.contains("express")
                            && !s.text.contains("Router"))
                    {
                        continue;
                    }
                    let fw = if s.text.contains("fastify") {
                        "Fastify"
                    } else if s.text.contains("hono") {
                        "Hono"
                    } else if s.text.contains("koa") {
                        "Koa"
                    } else {
                        "Express"
                    };
                    let end = (i + 1..lines.len().min(i + 40))
                        .find(|&k| JS_ROUTE.is_match(lines[k]))
                        .unwrap_or(lines.len().min(i + 40));
                    let block = lines[i..end].join("\n");
                    let ty = REQ_BODY_TYPE.captures(&block).and_then(|c| {
                        c.iter()
                            .skip(1)
                            .flatten()
                            .next()
                            .map(|m| m.as_str().to_string())
                    });
                    let (ty, body) = typed(ty);
                    let body = body.or_else(|| js_body_fields(&lines, i, end));
                    let method = if &c[2] == "all" { "ANY" } else { &c[2] };
                    push(out, s, i, fw, method, &c[3], ty, body);
                } else if let Some(c) = NEST_ROUTE.captures(line) {
                    if !s.text.contains("@Controller") {
                        continue;
                    }
                    let sub = c.get(2).map(|m| m.as_str()).unwrap_or("");
                    let path = join(prefix.as_deref().unwrap_or(""), sub);
                    let block = lines[i..lines.len().min(i + 8)].join(" ");
                    let ty = NEST_BODY.captures(&block).map(|b| b[1].to_string());
                    let (ty, body) = typed(ty);
                    let method = if &c[1] == "All" { "ANY" } else { &c[1] };
                    push(out, s, i, "NestJS", method, &path, ty, body);
                }
            }
        }
        "py" => {
            let mut prefixes: HashMap<String, String> = HashMap::new();
            for c in PY_ROUTER_PREFIX.captures_iter(&s.text) {
                if let Some(p) = PY_PREFIX_ARG.captures(&c[2]) {
                    prefixes.insert(c[1].to_string(), p[1].to_string());
                }
            }
            let fw = if s.text.contains("fastapi") || s.text.contains("APIRouter") {
                "FastAPI"
            } else if s.text.contains("flask") || s.text.contains("Blueprint") {
                "Flask"
            } else {
                "Python"
            };
            for (i, line) in lines.iter().enumerate() {
                if let Some(c) = PY_ROUTE.captures(line) {
                    let path = join(prefixes.get(&c[1]).map(String::as_str).unwrap_or(""), &c[3]);
                    let methods: Vec<String> = match &c[2] {
                        "route" | "api_route" | "api_view" => PY_METHODS
                            .captures(&c[4])
                            .map(|m| {
                                m[1].split(',')
                                    .map(|x| x.trim().trim_matches(['"', '\'']).to_string())
                                    .filter(|x| !x.is_empty())
                                    .collect()
                            })
                            .unwrap_or_else(|| vec!["GET".into()]),
                        m => vec![m.to_string()],
                    };
                    // The handler's parameters, up to the colon that ends the `def`.
                    let def_at = (i + 1..lines.len().min(i + 8)).find(|&k| {
                        lines[k].trim_start().starts_with("def ")
                            || lines[k].trim_start().starts_with("async def ")
                    });
                    let mut ty = None;
                    let mut body = None;
                    if let Some(d) = def_at {
                        let sig = lines[d..lines.len().min(d + 12)].join(" ");
                        let sig = sig.split("):").next().unwrap_or("");
                        ty = PY_PARAM
                            .captures_iter(sig)
                            .map(|p| p[2].to_string())
                            .find(|t| types.contains_key(t));
                        let (t, b) = typed(ty.clone());
                        ty = t;
                        body = b;
                        if body.is_none() {
                            let end = (d + 1..lines.len().min(d + 40))
                                .find(|&k| PY_ROUTE.is_match(lines[k]))
                                .unwrap_or(lines.len().min(d + 40));
                            let mut names: Vec<String> = Vec::new();
                            for l in &lines[d..end] {
                                for f in PY_JSON_FIELD.captures_iter(l) {
                                    if !names.contains(&f[1].to_string()) {
                                        names.push(f[1].to_string());
                                    }
                                }
                            }
                            if !names.is_empty() {
                                body = Some(names_json(&names));
                            }
                        }
                    }
                    for m in methods {
                        push(out, s, i, fw, &m, &path, ty.clone(), body.clone());
                    }
                }
            }
            if s.path.file_name().is_some_and(|n| n == "urls.py") {
                for (i, line) in lines.iter().enumerate() {
                    if let Some(c) = DJANGO_PATH.captures(line) {
                        if line.contains("include(") || c[1].starts_with("admin") {
                            continue;
                        }
                        let p = c[1].trim_start_matches('^').trim_end_matches('$');
                        push(out, s, i, "Django", "ANY", p, None, None);
                    }
                }
            }
        }
        "rs" => {
            for (i, line) in lines.iter().enumerate() {
                if let Some(c) = RS_AXUM_ROUTE.captures(line) {
                    // The method router may continue on the next lines.
                    let mut rest = c[2].to_string();
                    for l in lines.iter().skip(i + 1).take(4) {
                        if l.contains(".route(") || l.contains(".nest(") {
                            break;
                        }
                        rest.push_str(l);
                    }
                    for m in RS_AXUM_METHOD.captures_iter(&rest) {
                        let handler = m
                            .get(2)
                            .map(|h| h.as_str().rsplit("::").next().unwrap_or("").to_string());
                        let ty = handler.and_then(|h| fns.get(&h)).and_then(|sig| {
                            RS_JSON_TYPE
                                .captures(sig.split('{').next().unwrap_or(sig))
                                .map(|t| t[1].to_string())
                        });
                        let (ty, body) = typed(ty);
                        push(
                            out,
                            s,
                            i,
                            "Axum",
                            &m[1].replace("any", "ANY"),
                            &c[1],
                            ty,
                            body,
                        );
                    }
                } else if let Some(c) = RS_ATTR_ROUTE.captures(line) {
                    let sig = lines[i..lines.len().min(i + 10)].join(" ");
                    let sig = sig.split('{').next().unwrap_or("");
                    let ty = RS_JSON_TYPE.captures(sig).map(|t| t[1].to_string());
                    let (ty, body) = typed(ty);
                    let fw = if s.text.contains("actix") {
                        "Actix"
                    } else {
                        "Rocket"
                    };
                    push(out, s, i, fw, &c[1], &c[2], ty, body);
                }
            }
        }
        "go" => {
            let go_body = |handler: Option<&str>| -> (Option<String>, Option<String>) {
                let name = handler.map(|h| h.rsplit('.').next().unwrap_or(h));
                let text = name.and_then(|n| fns.get(n));
                let ty = text
                    .filter(|t| {
                        t.contains("Bind") || t.contains("Decode(") || t.contains("Unmarshal(")
                    })
                    .and_then(|t| {
                        GO_VAR_TYPE
                            .captures_iter(t)
                            .filter_map(|c| {
                                c.iter()
                                    .skip(1)
                                    .flatten()
                                    .next()
                                    .map(|m| m.as_str().to_string())
                            })
                            .find(|t| types.contains_key(t))
                    });
                typed(ty)
            };
            for (i, line) in lines.iter().enumerate() {
                if let Some(c) = GO_ROUTE.captures(line) {
                    let (ty, body) = go_body(c.get(4).map(|m| m.as_str()));
                    push(out, s, i, "Go", &c[2], &c[3], ty, body);
                } else if let Some(c) = GO_HANDLE.captures(line) {
                    let pattern = &c[1];
                    let (method, path) = match pattern.split_once(' ') {
                        Some((m, p)) if m.chars().all(|ch| ch.is_ascii_uppercase()) => {
                            (m.to_string(), p.to_string())
                        }
                        _ => (
                            GO_METHODS
                                .captures(&c[3])
                                .map(|m| m[1].to_string())
                                .unwrap_or_else(|| "ANY".into()),
                            pattern.to_string(),
                        ),
                    };
                    if !path.starts_with('/') {
                        continue;
                    }
                    let (ty, body) = go_body(c.get(2).map(|m| m.as_str()));
                    push(out, s, i, "Go", &method, &path, ty, body);
                }
            }
        }
        "java" | "kt" => {
            if !s.text.contains("Controller") {
                return;
            }
            let class_at = lines
                .iter()
                .position(|l| JAVA_CLASS.is_match(l) && !l.trim_start().starts_with("//"))
                .unwrap_or(0);
            let prefix = lines[..class_at]
                .iter()
                .rev()
                .take(8)
                .find_map(|l| SPRING_CLASS_MAP.captures(l))
                .map(|c| c[1].to_string())
                .unwrap_or_default();
            for (i, line) in lines.iter().enumerate().skip(class_at + 1) {
                if let Some(c) = SPRING_ROUTE.captures(line) {
                    let method = if &c[1] == "Request" {
                        SPRING_REQ_METHOD
                            .captures(line)
                            .map(|m| m[1].to_string())
                            .unwrap_or_else(|| "ANY".into())
                    } else {
                        c[1].to_string()
                    };
                    let sub = c.get(2).map(|m| m.as_str()).unwrap_or("");
                    let block = lines[i..lines.len().min(i + 8)].join(" ");
                    let ty = SPRING_BODY.captures(&block).map(|b| b[1].to_string());
                    let (ty, body) = typed(ty);
                    push(out, s, i, "Spring", &method, &join(&prefix, sub), ty, body);
                }
            }
        }
        "php" => {
            let api = s.path.ends_with("routes/api.php");
            for (i, line) in lines.iter().enumerate() {
                if let Some(c) = PHP_ROUTE.captures(line) {
                    let path = if api {
                        join("/api", &c[2])
                    } else {
                        c[2].to_string()
                    };
                    push(out, s, i, "Laravel", &c[1], &path, None, None);
                }
            }
        }
        "rb" => {
            let rails = s.path.ends_with("config/routes.rb");
            if !rails && !s.text.contains("sinatra") {
                return;
            }
            let fw = if rails { "Rails" } else { "Sinatra" };
            for (i, line) in lines.iter().enumerate() {
                if let Some(c) = RB_ROUTE.captures(line) {
                    push(out, s, i, fw, &c[1], &c[2], None, None);
                } else if let Some(c) = RB_RESOURCES.captures(line).filter(|_| rails) {
                    let base = format!("/{}", &c[1]);
                    let item = format!("{base}/{{id}}");
                    for (m, p) in [
                        ("GET", &base),
                        ("POST", &base),
                        ("GET", &item),
                        ("PATCH", &item),
                        ("DELETE", &item),
                    ] {
                        push(out, s, i, fw, m, p, None, None);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Express-style routers mounted with `app.use('/prefix', router)`, and
/// NestJS's `setGlobalPrefix`.
fn apply_prefixes(sources: &[Source], endpoints: &mut [Endpoint]) {
    let mut parent: HashMap<PathBuf, (PathBuf, String)> = HashMap::new();
    let mut nest_prefix = None;
    for s in sources
        .iter()
        .filter(|s| matches!(s.ext.as_str(), "js" | "mjs" | "cjs" | "ts"))
    {
        if let Some(c) = NEST_GLOBAL_PREFIX.captures(&s.text) {
            nest_prefix = Some(c[1].to_string());
        }
        let dir = s.path.parent().unwrap_or(Path::new(""));
        let imports: HashMap<String, PathBuf> = JS_IMPORT
            .captures_iter(&s.text)
            .filter_map(|c| {
                let name = c.get(1).or(c.get(2))?.as_str().to_string();
                Some((name, resolve_js(dir, &c[3])?))
            })
            .collect();
        for c in JS_USE.captures_iter(&s.text) {
            let args = c[2]
                .trim_end()
                .trim_end_matches(';')
                .trim_end()
                .trim_end_matches(')');
            let last = args.rsplit(',').next().unwrap_or("").trim();
            let target = if let Some(r) = JS_REQUIRE.captures(last) {
                resolve_js(dir, &r[1])
            } else {
                imports.get(last).cloned()
            };
            if let Some(t) = target.filter(|t| *t != s.path) {
                parent
                    .entry(t)
                    .or_insert_with(|| (s.path.clone(), c[1].to_string()));
            }
        }
    }
    let prefix_of = |file: &Path| -> String {
        let mut parts = Vec::new();
        let mut at = file.to_path_buf();
        for _ in 0..6 {
            let Some((up, p)) = parent.get(&at) else {
                break;
            };
            parts.push(p.clone());
            at = up.clone();
        }
        parts
            .iter()
            .rev()
            .fold(String::new(), |acc, p| join(&acc, p))
    };
    for e in endpoints.iter_mut() {
        let prefix = match e.framework {
            "Express" | "Fastify" | "Koa" | "Hono" => prefix_of(&e.file),
            "NestJS" => nest_prefix.clone().unwrap_or_default(),
            _ => continue,
        };
        if !prefix.is_empty() && prefix != "/" {
            e.path = if e.path == "/" {
                join(&prefix, "")
            } else {
                join(&prefix, &e.path)
            };
        }
    }
}

fn resolve_js(dir: &Path, rel: &str) -> Option<PathBuf> {
    if !rel.starts_with('.') {
        return None;
    }
    let mut p = PathBuf::new();
    for c in dir.join(rel).components() {
        match c {
            std::path::Component::ParentDir => {
                p.pop();
            }
            std::path::Component::CurDir => {}
            c => p.push(c),
        }
    }
    let base = p.to_string_lossy().to_string();
    ["", ".js", ".ts", ".mjs", ".cjs", "/index.js", "/index.ts"]
        .iter()
        .map(|ext| PathBuf::from(format!("{base}{ext}")))
        .find(|c| c.is_file())
}

fn js_body_fields(lines: &[&str], from: usize, to: usize) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    let mut add = |n: &str| {
        let n = n.trim();
        if !n.is_empty()
            && !n.starts_with("...")
            && n.chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
            && !names.iter().any(|x| x == n)
        {
            names.push(n.to_string());
        }
    };
    for l in &lines[from..to] {
        for c in REQ_BODY_FIELD.captures_iter(l) {
            add(&c[1]);
        }
        for c in REQ_BODY_DESTRUCT.captures_iter(l) {
            for part in c[1].split(',') {
                add(part.split([':', '=']).next().unwrap_or(""));
            }
        }
    }
    (!names.is_empty()).then(|| names_json(&names))
}

/// Next.js routes: `app/**/route.ts` and `pages/api/**`.
fn next_file_route(path: &Path, root: &Path, text: &str) -> Option<Vec<(String, String)>> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    let stem = path.file_stem()?.to_string_lossy().to_string();
    if stem == "route" {
        let app = parts.iter().rposition(|p| p == "app")?;
        let segs = &parts[app + 1..parts.len() - 1];
        let p = route_segments(segs);
        let methods: Vec<String> = NEXT_METHOD
            .captures_iter(text)
            .map(|c| c[1].to_string())
            .collect();
        return (!methods.is_empty())
            .then(|| methods.into_iter().map(|m| (m, p.clone())).collect());
    }
    let pages = parts.iter().rposition(|p| p == "pages")?;
    if parts.get(pages + 1).map(String::as_str) != Some("api") {
        return None;
    }
    let mut segs: Vec<String> = parts[pages + 1..parts.len() - 1].to_vec();
    if stem != "index" {
        segs.push(stem);
    }
    let p = route_segments(&segs);
    let mut methods: Vec<String> = Vec::new();
    for c in NEXT_REQ_METHOD.captures_iter(text) {
        if !methods.contains(&c[1].to_string()) {
            methods.push(c[1].to_string());
        }
    }
    if methods.is_empty() {
        methods.push("ANY".into());
    }
    Some(methods.into_iter().map(|m| (m, p.clone())).collect())
}

fn route_segments(segs: &[String]) -> String {
    let kept: Vec<&str> = segs
        .iter()
        .map(String::as_str)
        .filter(|s| !(s.starts_with('(') && s.ends_with(')')) && !s.starts_with('@'))
        .collect();
    format!("/{}", kept.join("/"))
}

re!(NORM_COLON, r":(\w+)(?:\([^)]*\))?\??");
re!(NORM_ANGLE, r"<(?:\w+:)?(\w+)>");
re!(NORM_BRACE, r"\{(\w+)(?::[^}]*)?\}");
re!(NORM_BRACKET, r"\[(?:\[)?(?:\.\.\.)?(\w+)\](?:\])?");
re!(NORM_PY_GROUP, r"\(\?P<(\w+)>[^)]*\)");

/// Rewrites path parameters to `{name}` and makes the path absolute.
pub fn normalize_path(p: &str) -> String {
    let p = NORM_PY_GROUP.replace_all(p, "{$1}");
    let p = NORM_BRACE.replace_all(&p, "{$1}");
    let p = NORM_ANGLE.replace_all(&p, "{$1}");
    let p = NORM_COLON.replace_all(&p, "{$1}");
    let p = NORM_BRACKET.replace_all(&p, "{$1}");
    if p.starts_with('/') {
        p.into_owned()
    } else {
        format!("/{p}")
    }
}

fn join(prefix: &str, sub: &str) -> String {
    let prefix = prefix.trim_end_matches('/');
    let prefix = if prefix.is_empty() || prefix.starts_with('/') {
        prefix.to_string()
    } else {
        format!("/{prefix}")
    };
    match sub {
        "" if !prefix.is_empty() => prefix,
        _ if sub.starts_with('/') => format!("{prefix}{sub}"),
        _ => format!("{prefix}/{sub}"),
    }
}

fn port_in(text: &str) -> Option<u16> {
    for re in [&*JS_PORT, &*PY_PORT, &*HOST_PORT] {
        if let Some(c) = re.captures(text)
            && let Ok(p) = c[1].parse::<u16>()
            && p >= 80
        {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn project(files: &[(&str, &str)]) -> (Dir, ProjectScan) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("golem-api-scan-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (rel, text) in files {
            let p = dir.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let s = scan(&dir);
        (Dir(dir), s)
    }

    fn find<'a>(s: &'a ProjectScan, m: &str, p: &str) -> &'a Endpoint {
        s.endpoints
            .iter()
            .find(|e| e.method == m && e.path == p)
            .unwrap_or_else(|| panic!("no {m} {p} in {:#?}", s.endpoints))
    }

    #[test]
    fn express_api_is_an_api_with_bodies_from_req_body() {
        let (_d, s) = project(&[
            ("package.json", r#"{ "dependencies": { "express": "^4" } }"#),
            (
                "src/server.js",
                "const app = express();\napp.get('/users/:id', (req, res) => res.json({}));\napp.post('/users', (req, res) => {\n  const { name, email } = req.body;\n  res.json(req.body.age);\n});\napp.listen(4000);\n",
            ),
        ]);
        assert_eq!(s.kind, ProjectKind::Api);
        assert_eq!(s.base_url, "http://localhost:4000");
        assert!(find(&s, "GET", "/users/{id}").body.is_none());
        let body = find(&s, "POST", "/users").body.clone().unwrap();
        assert!(
            body.contains("\"name\"")
                && body.contains("\"email\": \"user@example.com\"")
                && body.contains("\"age\""),
            "{body}"
        );
    }

    #[test]
    fn express_router_prefixes_follow_app_use() {
        let (_d, s) = project(&[
            (
                "package.json",
                r#"{ "dependencies": { "express": "^4", "webpack": "5" } }"#,
            ),
            (
                "server.js",
                "const users = require('./routes/users');\napp.use('/api/users', auth, users);\napp.use('/v2', require('./routes/v2'));\n",
            ),
            (
                "routes/users.js",
                "const router = express.Router();\nrouter.get('/', list);\nrouter.get('/:id', one);\nmodule.exports = router;\n",
            ),
            (
                "routes/v2/index.js",
                "import orders from './orders';\nconst router = Router();\nrouter.use('/orders', orders);\n",
            ),
            (
                "routes/v2/orders.ts",
                "const router = Router();\nrouter.post('/', create);\nexport default router;\n",
            ),
            ("src/main.ts", "app.setGlobalPrefix('api');\n"),
        ]);
        assert_eq!(s.kind, ProjectKind::Api);
        find(&s, "GET", "/api/users");
        find(&s, "GET", "/api/users/{id}");
        find(&s, "POST", "/v2/orders");
    }

    #[test]
    fn react_native_app_is_not_a_website() {
        let (_d, s) = project(&[(
            "package.json",
            r#"{ "dependencies": { "react": "18", "react-native": "0.74" }, "scripts": { "ios": "react-native run-ios" } }"#,
        )]);
        assert_eq!(s.kind, ProjectKind::Other);
        assert_eq!(s.description, "React Native mobile app");
    }

    #[test]
    fn react_app_is_web_and_client_calls_are_not_endpoints() {
        let (_d, s) = project(&[
            (
                "package.json",
                r#"{ "dependencies": { "react": "^18", "axios": "1" } }"#,
            ),
            (
                "src/api.ts",
                "export const load = () => axios.get('/api/users');\n",
            ),
            ("index.html", "<div id=root></div>"),
        ]);
        assert_eq!(s.kind, ProjectKind::Web);
        assert!(s.endpoints.is_empty());
    }

    #[test]
    fn fastapi_bodies_come_from_pydantic_models_and_router_prefixes() {
        let (_d, s) = project(&[
            ("requirements.txt", "fastapi\nuvicorn\n"),
            (
                "app/main.py",
                "from fastapi import APIRouter\nfrom pydantic import BaseModel\n\nclass Item(BaseModel):\n    name: str\n    price: float\n    tags: list[str] = []\n\nrouter = APIRouter(prefix=\"/items\")\n\n@router.post(\"/\")\nasync def create(item: Item):\n    return item\n\n@router.get(\"/{item_id}\")\ndef read(item_id: int):\n    pass\n",
            ),
        ]);
        assert_eq!(s.kind, ProjectKind::Api);
        assert_eq!(s.base_url, "http://localhost:8000");
        let e = find(&s, "POST", "/items/");
        assert_eq!(e.body_type.as_deref(), Some("Item"));
        assert_eq!(
            e.body.as_deref(),
            Some("{\n  \"name\": \"Example\",\n  \"price\": 0.0,\n  \"tags\": []\n}")
        );
        assert_eq!(
            find(&s, "GET", "/items/{item_id}").params(),
            vec!["item_id"]
        );
    }

    #[test]
    fn axum_routes_find_json_bodies_through_their_handlers() {
        let (_d, s) = project(&[
            ("Cargo.toml", "[dependencies]\naxum = \"0.7\"\n"),
            (
                "src/main.rs",
                "#[derive(Deserialize)]\nstruct NewUser {\n    name: String,\n    admin: bool,\n}\nasync fn create(Json(u): Json<NewUser>) -> String { String::new() }\nasync fn list() {}\nfn app() -> Router {\n    Router::new()\n        .route(\"/users\", get(list).post(create))\n}\nlet l = TcpListener::bind(\"0.0.0.0:8081\");\n",
            ),
        ]);
        assert_eq!(s.kind, ProjectKind::Api);
        assert_eq!(s.base_url, "http://localhost:8081");
        find(&s, "GET", "/users");
        let post = find(&s, "POST", "/users");
        assert_eq!(
            post.body.as_deref(),
            Some("{\n  \"name\": \"Example\",\n  \"admin\": false\n}")
        );
    }

    #[test]
    fn next_app_with_route_handlers_is_full_stack() {
        let (_d, s) = project(&[
            (
                "package.json",
                r#"{ "dependencies": { "next": "14", "react": "18" } }"#,
            ),
            (
                "app/api/posts/[id]/route.ts",
                "export async function GET() {}\nexport async function DELETE() {}\n",
            ),
            ("app/page.tsx", "export default function Page() {}"),
        ]);
        assert_eq!(s.kind, ProjectKind::FullStack);
        find(&s, "GET", "/api/posts/{id}");
        find(&s, "DELETE", "/api/posts/{id}");
    }

    #[test]
    fn spring_go_and_laravel_routes() {
        let (_d, s) = project(&[
            (
                "src/main/java/UserController.java",
                "@RestController\n@RequestMapping(\"/api/users\")\npublic class UserController {\n  @PostMapping\n  public User create(@Valid @RequestBody CreateUser body) {}\n  @GetMapping(\"/{id}\")\n  public User get(@PathVariable Long id) {}\n}\nclass CreateUser {\n  private String email;\n  private int age;\n}\n",
            ),
            (
                "main.go",
                "func main() {\n  r := gin.Default()\n  r.GET(\"/ping\", ping)\n  http.HandleFunc(\"POST /orders/{id}\", order)\n}\n",
            ),
            (
                "routes/api.php",
                "<?php\nRoute::get('/stats', [StatsController::class, 'index']);\n",
            ),
        ]);
        let create = find(&s, "POST", "/api/users");
        assert_eq!(
            create.body.as_deref(),
            Some("{\n  \"email\": \"user@example.com\",\n  \"age\": 0\n}")
        );
        find(&s, "GET", "/api/users/{id}");
        find(&s, "GET", "/ping");
        find(&s, "POST", "/orders/{id}");
        find(&s, "GET", "/api/stats");
    }

    #[test]
    fn spring_yaml_port_is_read() {
        let (_d, s) = project(&[
            (
                "src/main/resources/application.yml",
                "server:\n  port: 9090\n",
            ),
            (
                "src/main/java/A.java",
                "@RestController\nclass A {\n  @GetMapping(\"/a\")\n  String a() {}\n}\n",
            ),
        ]);
        assert_eq!(s.base_url, "http://localhost:9090");
    }

    #[test]
    fn folder_that_is_neither_web_nor_api_is_other() {
        let (_d, s) = project(&[
            (
                "Cargo.toml",
                "[package]\nname = \"t\"\n[dependencies]\nclap = \"4\"\n",
            ),
            ("src/main.rs", "fn main() {}"),
        ]);
        assert_eq!(s.kind, ProjectKind::Other);
        assert!(s.kind.shows_run() && !s.kind.shows_web() && !s.kind.shows_api());
        assert_eq!(s.description, "Rust CLI");
        assert!(s.commands.iter().any(|c| c.command == "cargo run"));
        assert!(ProjectKind::Unknown.shows_web());
    }

    #[test]
    fn graphql_servers_get_a_graphql_endpoint() {
        let (_d, s) = project(&[
            (
                "package.json",
                r#"{ "dependencies": { "@apollo/server": "4" } }"#,
            ),
            (
                "src/index.ts",
                "app.use('/api/graphql', expressMiddleware(server));\n",
            ),
        ]);
        assert_eq!(s.kind, ProjectKind::Api);
        let e = find(&s, "POST", "/api/graphql");
        assert!(e.body.as_deref().unwrap().contains("__typename"));

        let (_d, s) = project(&[(
            "package.json",
            r#"{ "dependencies": { "@apollo/client": "3", "react": "18" } }"#,
        )]);
        assert_eq!(s.kind, ProjectKind::Web);
    }

    #[test]
    fn paths_normalise() {
        assert_eq!(normalize_path("users/<int:pk>/"), "/users/{pk}/");
        assert_eq!(normalize_path("/a/:id(\\d+)/b/:opt?"), "/a/{id}/b/{opt}");
        assert_eq!(normalize_path("/x/{id:int}"), "/x/{id}");
        assert_eq!(join("/api/", "/x"), "/api/x");
        assert_eq!(join("users", ""), "/users");
    }
}
