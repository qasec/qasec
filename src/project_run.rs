//! For projects that are neither a website nor an HTTP API (CLIs, libraries,
//! desktop and mobile apps, smart contracts, notebooks, workers...): what the
//! project is, and the commands it can be built, run and tested with.

use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCommand {
    /// Where it came from: "npm scripts", "Cargo", "Make", ...
    pub group: &'static str,
    /// The shell command.
    pub command: String,
    /// What it does, e.g. the script's body.
    pub detail: String,
}

fn read(root: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(root.join(name)).ok()
}

fn exists(root: &Path, name: &str) -> bool {
    root.join(name).exists()
}

fn has_ext(root: &Path, ext: &str) -> bool {
    std::fs::read_dir(root)
        .map(|r| {
            r.flatten()
                .any(|e| e.path().extension().is_some_and(|x| x == ext))
        })
        .unwrap_or(false)
}

/// Files with `ext` directly in `dir`, by stem, sorted.
fn stems(dir: &Path, ext: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == ext))
                .filter_map(|e| {
                    e.path()
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn subdirs(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|r| {
            r.flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn any_of(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| text.contains(n))
}

/// A short description of the project, e.g. "Rust CLI" or "Flutter app".
pub fn describe(root: &Path) -> String {
    let pkg = read(root, "package.json").unwrap_or_default();
    let cargo = read(root, "Cargo.toml").unwrap_or_default();
    let gomod = read(root, "go.mod").unwrap_or_default();
    let py = [
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "Pipfile",
        "setup.cfg",
    ]
    .iter()
    .filter_map(|f| read(root, f))
    .collect::<Vec<_>>()
    .join("\n")
    .to_lowercase();
    let gradle = [
        "build.gradle",
        "build.gradle.kts",
        "app/build.gradle",
        "app/build.gradle.kts",
    ]
    .iter()
    .filter_map(|f| read(root, f))
    .collect::<Vec<_>>()
    .join("\n");

    let d = if read(root, "pubspec.yaml").is_some_and(|t| t.contains("flutter")) {
        "Flutter app"
    } else if exists(root, "pubspec.yaml") {
        "Dart package"
    } else if exists(root, "Anchor.toml") {
        "Solana program (Anchor)"
    } else if exists(root, "foundry.toml") {
        "Smart contracts (Foundry)"
    } else if exists(root, "hardhat.config.js") || exists(root, "hardhat.config.ts") {
        "Smart contracts (Hardhat)"
    } else if exists(root, "truffle-config.js") {
        "Smart contracts (Truffle)"
    } else if has_ext(root, "tf") {
        "Terraform infrastructure"
    } else if !pkg.is_empty() {
        if any_of(&pkg, &["\"react-native\"", "\"expo\""]) {
            "React Native mobile app"
        } else if pkg.contains("\"electron\"") {
            "Electron desktop app"
        } else if pkg.contains("\"@tauri-apps/") {
            "Tauri desktop app"
        } else if any_of(&pkg, &["\"@grpc/grpc-js\"", "\"grpc\""]) {
            "Node gRPC service"
        } else if any_of(
            &pkg,
            &[
                "\"bullmq\"",
                "\"bull\"",
                "\"kafkajs\"",
                "\"amqplib\"",
                "\"@nestjs/microservices\"",
            ],
        ) {
            "Node worker / message consumer"
        } else if any_of(&pkg, &["\"discord.js\"", "\"telegraf\"", "\"@slack/bolt\""]) {
            "Node bot"
        } else if pkg.contains("\"bin\"") {
            "Node CLI"
        } else if any_of(&pkg, &["\"main\"", "\"exports\"", "\"module\""]) {
            "Node library"
        } else {
            "Node project"
        }
    } else if !cargo.is_empty() {
        if cargo.contains("tauri") {
            "Tauri desktop app"
        } else if any_of(&cargo, &["bevy", "macroquad", "ggez", "fyrox"]) {
            "Rust game"
        } else if any_of(
            &cargo,
            &["eframe", "egui", "iced", "slint", "gtk", "druid", "winit"],
        ) {
            "Rust desktop app"
        } else if any_of(&cargo, &["tonic"]) {
            "Rust gRPC service"
        } else if any_of(&cargo, &["solana-program", "anchor-lang"]) {
            "Solana program"
        } else if any_of(&cargo, &["cortex-m", "embassy", "esp-hal"]) {
            "Embedded Rust firmware"
        } else if cargo.contains("[workspace]") {
            "Rust workspace"
        } else if cargo.contains("clap") || cargo.contains("structopt") || cargo.contains("argh") {
            "Rust CLI"
        } else if exists(root, "src/main.rs") || cargo.contains("[[bin]]") {
            "Rust program"
        } else {
            "Rust library"
        }
    } else if !gomod.is_empty() {
        if any_of(&gomod, &["google.golang.org/grpc"]) {
            "Go gRPC service"
        } else if any_of(&gomod, &["spf13/cobra", "urfave/cli", "alecthomas/kong"]) {
            "Go CLI"
        } else if exists(root, "main.go") || exists(root, "cmd") {
            "Go program"
        } else {
            "Go module"
        }
    } else if !py.is_empty() || has_ext(root, "py") || has_ext(root, "ipynb") {
        if py.contains("grpcio") {
            "Python gRPC service"
        } else if any_of(&py, &["celery", "rq", "dramatiq", "kafka", "pika"]) {
            "Python worker"
        } else if any_of(&py, &["pyqt", "pyside", "kivy", "tkinter", "wxpython"]) {
            "Python desktop app"
        } else if py.contains("pygame") {
            "Python game"
        } else if any_of(
            &py,
            &[
                "torch",
                "tensorflow",
                "scikit-learn",
                "sklearn",
                "keras",
                "jax",
                "transformers",
            ],
        ) {
            "Python ML project"
        } else if has_ext(root, "ipynb")
            || any_of(&py, &["jupyter", "pandas", "numpy", "matplotlib"])
        {
            "Python data project"
        } else if any_of(&py, &["discord.py", "python-telegram-bot", "aiogram"]) {
            "Python bot"
        } else if any_of(
            &py,
            &["click", "typer", "[project.scripts]", "console_scripts"],
        ) {
            "Python CLI"
        } else if exists(root, "setup.py") || py.contains("[build-system]") {
            "Python package"
        } else {
            "Python project"
        }
    } else if gradle.contains("com.android.application")
        || exists(root, "app/src/main/AndroidManifest.xml")
    {
        "Android app"
    } else if has_ext(root, "xcodeproj") || has_ext(root, "xcworkspace") {
        "Apple platform app (Xcode)"
    } else if exists(root, "Package.swift") {
        "Swift package"
    } else if !gradle.is_empty() || exists(root, "pom.xml") {
        "JVM project"
    } else if has_ext(root, "csproj") || has_ext(root, "sln") || has_ext(root, "fsproj") {
        ".NET project"
    } else if exists(root, "mix.exs") {
        "Elixir project"
    } else if exists(root, "Gemfile") {
        "Ruby project"
    } else if exists(root, "composer.json") {
        "PHP project"
    } else if exists(root, "CMakeLists.txt") {
        "C/C++ project (CMake)"
    } else if exists(root, "meson.build") {
        "C/C++ project (Meson)"
    } else if exists(root, "Makefile") || exists(root, "makefile") {
        "Make project"
    } else if exists(root, "docker-compose.yml")
        || exists(root, "compose.yaml")
        || exists(root, "Dockerfile")
    {
        "Containerised service"
    } else if has_ext(root, "sh") {
        "Shell scripts"
    } else {
        "Project"
    };
    d.to_string()
}

static MAKE_TARGET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z0-9][\w.-]*)\s*:([^=]|$)").unwrap());
static JUST_RECIPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^@?([A-Za-z][\w-]*)[^:=]*:([^=]|$)").unwrap());
static TOML_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*name\s*=\s*"([^"]+)""#).unwrap());
static PY_SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*([\w.-]+)\s*=\s*"[\w.]+:[\w.]+""#).unwrap());

/// Commands to build, run and test the project, from its manifests and task files.
pub fn commands(root: &Path) -> Vec<RunCommand> {
    let mut out = Vec::new();
    let mut add = |group: &'static str, command: String, detail: &str| {
        if !out.iter().any(|c: &RunCommand| c.command == command) {
            out.push(RunCommand {
                group,
                command,
                detail: detail.to_string(),
            });
        }
    };

    // Node: package.json scripts, with the package manager its lockfile names.
    if let Some(pkg) = read(root, "package.json")
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(&pkg)
    {
        let (pm, run) = if exists(root, "pnpm-lock.yaml") {
            ("pnpm", "pnpm")
        } else if exists(root, "yarn.lock") {
            ("yarn", "yarn")
        } else if exists(root, "bun.lockb") || exists(root, "bun.lock") {
            ("bun", "bun run")
        } else {
            ("npm", "npm run")
        };
        if !exists(root, "node_modules") {
            add(
                "npm scripts",
                format!("{pm} install"),
                "Install dependencies (node_modules is missing)",
            );
        }
        if let Some(scripts) = json["scripts"].as_object() {
            for (name, body) in scripts {
                add(
                    "npm scripts",
                    format!("{run} {name}"),
                    body.as_str().unwrap_or(""),
                );
            }
        }
        if let Some(bin) = json["bin"].as_object() {
            for (name, path) in bin {
                add(
                    "npm scripts",
                    format!("node {}", path.as_str().unwrap_or("")),
                    &format!("The `{name}` command"),
                );
            }
        } else if let Some(path) = json["bin"].as_str() {
            add(
                "npm scripts",
                format!("node {path}"),
                "The package's command",
            );
        }
    }
    if let Some(deno) = read(root, "deno.json").or_else(|| read(root, "deno.jsonc"))
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(&deno)
        && let Some(tasks) = json["tasks"].as_object()
    {
        for (name, body) in tasks {
            add(
                "Deno tasks",
                format!("deno task {name}"),
                body.as_str().unwrap_or(""),
            );
        }
    }

    // Rust.
    if let Some(cargo) = read(root, "Cargo.toml") {
        if exists(root, "src/main.rs") {
            add("Cargo", "cargo run".into(), "Build and run the main binary");
        }
        for b in stems(&root.join("src/bin"), "rs") {
            add(
                "Cargo",
                format!("cargo run --bin {b}"),
                "Build and run this binary",
            );
        }
        for b in subdirs(&root.join("src/bin"))
            .into_iter()
            .filter(|d| root.join("src/bin").join(d).join("main.rs").is_file())
        {
            add(
                "Cargo",
                format!("cargo run --bin {b}"),
                "Build and run this binary",
            );
        }
        if cargo.contains("[workspace]") {
            for dir in ["crates", "packages", "apps", "bins"]
                .iter()
                .map(|d| root.join(d))
            {
                for m in subdirs(&dir) {
                    let member = dir.join(&m);
                    if member.join("src/main.rs").is_file()
                        && let Some(name) = std::fs::read_to_string(member.join("Cargo.toml"))
                            .ok()
                            .and_then(|t| TOML_NAME.captures(&t).map(|c| c[1].to_string()))
                    {
                        add(
                            "Cargo",
                            format!("cargo run -p {name}"),
                            "Build and run this workspace member",
                        );
                    }
                }
            }
        }
        for e in stems(&root.join("examples"), "rs") {
            add(
                "Cargo",
                format!("cargo run --example {e}"),
                "Run this example",
            );
        }
        add("Cargo", "cargo build".into(), "Build in debug mode");
        add("Cargo", "cargo test".into(), "Run the tests");
        add(
            "Cargo",
            "cargo build --release".into(),
            "Build optimised binaries",
        );
        add("Cargo", "cargo clippy".into(), "Lint");
    }

    // Go.
    if exists(root, "go.mod") {
        if exists(root, "main.go") {
            add("Go", "go run .".into(), "Build and run the main package");
        }
        for c in subdirs(&root.join("cmd")) {
            add(
                "Go",
                format!("go run ./cmd/{c}"),
                "Build and run this command",
            );
        }
        add("Go", "go build ./...".into(), "Build all packages");
        add("Go", "go test ./...".into(), "Run the tests");
        add("Go", "go vet ./...".into(), "Check for common mistakes");
    }

    // Python.
    let pyproject = read(root, "pyproject.toml").unwrap_or_default();
    let is_python = !pyproject.is_empty()
        || exists(root, "requirements.txt")
        || exists(root, "setup.py")
        || has_ext(root, "py")
        || has_ext(root, "ipynb");
    if is_python {
        let py = if cfg!(windows) { "python" } else { "python3" };
        if exists(root, "requirements.txt") {
            add(
                "Python",
                format!("{py} -m pip install -r requirements.txt"),
                "Install dependencies",
            );
        } else if !pyproject.is_empty() {
            add(
                "Python",
                format!("{py} -m pip install -e ."),
                "Install the project in editable mode",
            );
        }
        for f in [
            "main.py",
            "app.py",
            "run.py",
            "cli.py",
            "bot.py",
            "worker.py",
            "train.py",
            "__main__.py",
        ] {
            if exists(root, f) {
                add("Python", format!("{py} {f}"), "Run this script");
            }
        }
        let mut in_scripts = false;
        for line in pyproject.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                in_scripts = t == "[project.scripts]" || t == "[tool.poetry.scripts]";
                continue;
            }
            if in_scripts && let Some(c) = PY_SCRIPT.captures(line) {
                add(
                    "Python",
                    c[1].to_string(),
                    "Console script (after installing)",
                );
            }
        }
        if exists(root, "tests") || exists(root, "pytest.ini") || pyproject.contains("pytest") {
            add("Python", format!("{py} -m pytest"), "Run the tests");
        }
        if has_ext(root, "ipynb") {
            add("Python", "jupyter lab".into(), "Open the notebooks");
        }
    }

    // Other toolchains.
    if exists(root, "pubspec.yaml") {
        add("Flutter", "flutter pub get".into(), "Install dependencies");
        add(
            "Flutter",
            "flutter run".into(),
            "Run on a connected device or simulator",
        );
        add("Flutter", "flutter test".into(), "Run the tests");
        add(
            "Flutter",
            "flutter build apk".into(),
            "Build an Android package",
        );
    }
    if exists(root, "Anchor.toml") {
        add("Anchor", "anchor build".into(), "Build the program");
        add(
            "Anchor",
            "anchor test".into(),
            "Run the tests on a local validator",
        );
    }
    if exists(root, "foundry.toml") {
        add("Foundry", "forge build".into(), "Compile the contracts");
        add("Foundry", "forge test".into(), "Run the tests");
        add("Foundry", "anvil".into(), "Start a local chain");
    }
    if exists(root, "hardhat.config.js") || exists(root, "hardhat.config.ts") {
        add(
            "Hardhat",
            "npx hardhat compile".into(),
            "Compile the contracts",
        );
        add("Hardhat", "npx hardhat test".into(), "Run the tests");
        add("Hardhat", "npx hardhat node".into(), "Start a local chain");
    }
    let gradlew = if cfg!(windows) {
        "gradlew.bat"
    } else {
        "./gradlew"
    };
    if exists(root, "gradlew") || exists(root, "build.gradle") || exists(root, "build.gradle.kts") {
        let g = if exists(root, "gradlew") {
            gradlew
        } else {
            "gradle"
        };
        add("Gradle", format!("{g} build"), "Build");
        add("Gradle", format!("{g} test"), "Run the tests");
        if read(root, "build.gradle")
            .or_else(|| read(root, "build.gradle.kts"))
            .is_some_and(|t| t.contains("application"))
        {
            add("Gradle", format!("{g} run"), "Run the application");
        }
    }
    if exists(root, "pom.xml") {
        add("Maven", "mvn package".into(), "Build");
        add("Maven", "mvn test".into(), "Run the tests");
    }
    if has_ext(root, "csproj") || has_ext(root, "sln") {
        add(".NET", "dotnet run".into(), "Build and run");
        add(".NET", "dotnet test".into(), "Run the tests");
    }
    if exists(root, "Package.swift") {
        add("Swift", "swift run".into(), "Build and run");
        add("Swift", "swift test".into(), "Run the tests");
    }
    if exists(root, "mix.exs") {
        add("Mix", "mix deps.get".into(), "Install dependencies");
        add("Mix", "mix run".into(), "Run");
        add("Mix", "mix test".into(), "Run the tests");
    }
    if exists(root, "CMakeLists.txt") {
        add(
            "CMake",
            "cmake -S . -B build && cmake --build build".into(),
            "Configure and build into build/",
        );
        add("CMake", "ctest --test-dir build".into(), "Run the tests");
    }
    if exists(root, "Gemfile") {
        add("Ruby", "bundle install".into(), "Install dependencies");
        if exists(root, "Rakefile") {
            add("Ruby", "bundle exec rake".into(), "Run the default task");
        }
    }

    // Task files.
    for name in ["Makefile", "makefile", "GNUmakefile"] {
        if let Some(text) = read(root, name) {
            for line in text.lines() {
                if let Some(c) = MAKE_TARGET.captures(line)
                    && !c[1].starts_with('.')
                    && !c[1].contains('%')
                    && !c[1].contains('/')
                    && !c[1].contains('.')
                {
                    add("Make", format!("make {}", &c[1]), "Make target");
                }
            }
            break;
        }
    }
    if let Some(text) = read(root, "justfile").or_else(|| read(root, "Justfile")) {
        for line in text.lines() {
            if !line.starts_with([' ', '\t', '#'])
                && !line.starts_with("set ")
                && let Some(c) = JUST_RECIPE.captures(line)
            {
                add("just", format!("just {}", &c[1]), "Recipe");
            }
        }
    }
    if exists(root, "docker-compose.yml")
        || exists(root, "docker-compose.yaml")
        || exists(root, "compose.yaml")
        || exists(root, "compose.yml")
    {
        add("Docker", "docker compose up".into(), "Start the services");
        add("Docker", "docker compose down".into(), "Stop the services");
    } else if exists(root, "Dockerfile") {
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase().replace(' ', "-"))
            .unwrap_or_else(|| "app".into());
        add(
            "Docker",
            format!("docker build -t {name} ."),
            "Build the image",
        );
    }
    if has_ext(root, "tf") {
        add("Terraform", "terraform init".into(), "Install providers");
        add("Terraform", "terraform plan".into(), "Preview changes");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(files: &[(&str, &str)]) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("golem-run-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (rel, text) in files {
            let p = d.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        d
    }

    fn cmds(d: &Path) -> Vec<String> {
        commands(d).into_iter().map(|c| c.command).collect()
    }

    #[test]
    fn rust_cli_with_bins_and_examples() {
        let d = dir(&[
            (
                "Cargo.toml",
                "[package]\nname = \"tool\"\n[dependencies]\nclap = \"4\"\n",
            ),
            ("src/main.rs", "fn main() {}"),
            ("src/bin/extra.rs", "fn main() {}"),
            ("examples/demo.rs", "fn main() {}"),
            (
                "Makefile",
                ".PHONY: all\nall: build\nbuild:\n\tcargo build\nout/%.o: src/%.c\nVAR := 1\n",
            ),
        ]);
        assert_eq!(describe(&d), "Rust CLI");
        let c = cmds(&d);
        for want in [
            "cargo run",
            "cargo run --bin extra",
            "cargo run --example demo",
            "cargo test",
            "make all",
            "make build",
        ] {
            assert!(c.contains(&want.to_string()), "{want} missing from {c:?}");
        }
        assert!(
            !c.iter()
                .any(|x| x.contains("PHONY") || x.contains("VAR") || x.contains('%')),
            "{c:?}"
        );
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn node_scripts_use_the_lockfiles_package_manager() {
        let d = dir(&[
            (
                "package.json",
                r#"{ "name": "x", "bin": { "x": "./cli.js" }, "scripts": { "build": "tsc", "test": "vitest" } }"#,
            ),
            ("pnpm-lock.yaml", ""),
            ("node_modules/.keep", ""),
        ]);
        assert_eq!(describe(&d), "Node CLI");
        assert_eq!(cmds(&d), vec!["pnpm build", "pnpm test", "node ./cli.js"]);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn python_ml_and_contracts_and_flutter() {
        let d = dir(&[
            ("requirements.txt", "torch\nnumpy\n"),
            ("train.py", ""),
            ("tests/test_x.py", ""),
        ]);
        assert_eq!(describe(&d), "Python ML project");
        let c = cmds(&d);
        assert!(
            c.iter().any(|x| x.ends_with("train.py")) && c.iter().any(|x| x.ends_with("pytest")),
            "{c:?}"
        );
        let _ = std::fs::remove_dir_all(d);

        let d = dir(&[("foundry.toml", "[profile.default]\n")]);
        assert_eq!(describe(&d), "Smart contracts (Foundry)");
        assert!(cmds(&d).contains(&"forge test".to_string()));
        let _ = std::fs::remove_dir_all(d);

        let d = dir(&[(
            "pubspec.yaml",
            "dependencies:\n  flutter:\n    sdk: flutter\n",
        )]);
        assert_eq!(describe(&d), "Flutter app");
        assert!(cmds(&d).contains(&"flutter run".to_string()));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn empty_folder_has_no_commands() {
        let d = dir(&[("notes.txt", "")]);
        assert_eq!(describe(&d), "Project");
        assert!(commands(&d).is_empty());
        let _ = std::fs::remove_dir_all(d);
    }
}
