<p align="center">
  <img src="assets/logo.svg" alt="qasec" width="320" height="80">
</p>

# qasec

Security tests for a web app or API from the command line. These are the same checks as the
IDE's Security Lab, which uses this crate as a library.

```sh
qasec <command> [arguments]
```

Each command prints what it found, then a count by severity. **The exit code is 1 if anything
high or medium was found, 0 if not, and 2 if the test could not run**, so it can gate CI:

```sh
qasec secrets . && qasec code . && qasec deps .
```

For a complete example against an app you run on your own machine at `http://127.0.0.1:8000`:

```sh
qasec all .                                  # every folder check at once
qasec routes    http://127.0.0.1:8000        # find its routes
qasec files     http://127.0.0.1:8000        # exposed .env, .git, backups
qasec endpoints http://127.0.0.1:8000 /login # missing security headers
qasec rate      http://127.0.0.1:8000/api/login
qasec authn --protected http://127.0.0.1:8000/api/me
qasec sqli "http://127.0.0.1:8000/search?q=1" --param q
```

## Commands

### On a project folder (nothing is sent anywhere, except `deps`)

| Command | What it does |
|---|---|
| `secrets [DIR]` | Secret keys, tokens and passwords in the project's files, and `.env` files that git doesn't ignore. |
| `code [DIR]` | Code vulnerabilities: injection, unsafe settings, weak crypto. |
| `deps [DIR] [--osv URL]` | Dependencies with known advisories, read from the lockfiles. Sends package names and versions to [OSV](https://osv.dev). |
| `cves [DIR]` | Widely exploited CVEs (Log4Shell, Spring4Shell, ...): is an affected version used? Reads Maven, Gradle and npm files. |
| `all [DIR] [--osv URL]` | Runs `secrets`, `code`, `deps` and `cves` in one pass, each under a heading. A check that can't run (e.g. `deps` with no lockfile) is reported but doesn't stop the rest. Exit code: 1 if anything was found, else 2 if a check couldn't run, else 0. |

`DIR` defaults to the current folder.

### On a running server

| Command | What it does |
|---|---|
| `routes <BASE> [--crawl N] [--no-guess] [--no-check] [--archive]` | Finds a server's routes from its base URL: API docs, sitemaps, links, scripts, and common paths — including metadata and framework-info endpoints like `/misc/metadata`, `/actuator/env` and `/api-docs` that leak versions, config or routes. `--archive` also asks the Wayback Machine (skipped for local addresses). |
| `endpoints <BASE> [PATHS]...` | Security headers, CORS, cookies and leaked errors. Paths are `/login`, `POST /api/users/{id}` or full URLs; path parameters get a plain value. Only GETs are sent; other methods are only asked with OPTIONS. |
| `authn --protected URL [--cred H] [--login-url URL --login-body B --account A] [--failed-logins N]` | Authentication: signed-out access, forged tokens, JWT flaws, and, given a login, account enumeration and lockout. |
| `otp <URL> [--body B] [--attempts N]` | One-time codes (OTP, 2FA, confirmation): sends wrong codes and reports if the server never limits them, so a short code could be guessed. `--body` has `{code}` where the code goes (default `{"otp":"{code}"}`). |
| `reset <URL> [--body B] [--account A] [--attempts N]` | Password reset / "forgot": whether the answer reveals which addresses have an account, and whether the mail/text can be sent again and again (flooding). `--body` has `{email}` (default `{"email":"{email}"}`); `--account` is a real address for the enumeration check. |
| `authz <BASE> --user-a H [--user-b H] [--owned P]... [--admin P]... [--no-guess-admin] [--write-methods]` | Authorization: one user reading another's data (IDOR), admin pages, access-check bypasses. User A's and B's credentials are only sent to `BASE`'s origin. |
| `rate <URL> [-X METHOD] [--body B] [--count N] [--workers N] [--rotate-ip]` | Sends a burst of requests and reports when, or whether, the server limits them. |
| `sqli <URL> --param P [--in PLACE] [--value V] [--body B] [--no-fan-out] [--no-evasion]` | SQL injection: quotes, conditions and time delays. A slow reply only counts if it is slow again. |
| `inject <URL> --param P [same options as sqli]` | Command, template, path traversal, SSRF and other injection. |
| `files <BASE>` | Files a server shouldn't serve: `.env`, `.git`, backups, config and debug pages. |

`--in` is where the parameter goes: `query` (the default), `path`, `json`, `form`, `header` or
`cookie`. Every server command takes `-H "Name: value"` (repeatable) for headers to send.

### Reference

| Command | What it does |
|---|---|
| `owasp` | The OWASP API Security Top 10 (2023), each risk with the qasec command that tests for it. |

`qasec help <command>` shows a command's options in full.

## Only test what you may test

The server commands send real attack payloads. Run them only against systems you own or have
written permission to test. `authz --write-methods` sends PATCH, PUT, POST and DELETE, which
can change data.

## Install

On macOS or Linux:

```sh
curl -fsSL https://github.com/qasec/qasec/releases/latest/download/install.sh | sh
```

On Windows (PowerShell):

```powershell
irm https://github.com/qasec/qasec/releases/latest/download/install.ps1 | iex
```

The installer downloads the build for your system, checks its SHA-256, puts `qasec` in
`~/.local/bin` (Windows: `%LOCALAPPDATA%\Programs\qasec`) and adds that folder to your PATH,
so `qasec` works in any new terminal. Settings are environment variables, passed to `sh`:
`QASEC_VERSION` (e.g. `v0.1.0`), `QASEC_BIN_DIR`, `QASEC_BASE_URL`, and `QASEC_NO_MODIFY_PATH=1`
to leave your shell startup file alone.

With Rust: `cargo install --git https://github.com/qasec/qasec`.

### Cutting a release (maintainers)

Bump the version in `Cargo.toml`, then tag it in this repository:

```sh
git tag v0.1.0 && git push origin v0.1.0
```

[`.github/workflows/release.yml`](.github/workflows/release.yml) builds macOS, Linux and
Windows binaries and publishes the release with the installers. The tag must match `Cargo.toml`.
