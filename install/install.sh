#!/bin/sh
# qasec installer for macOS and Linux.
#
#   curl -fsSL https://qasec.github.io/install.sh | sh
#   curl -fsSL https://github.com/qasec/qasec/releases/latest/download/install.sh | sh
#
# Downloads the qasec release for this computer from
# https://github.com/qasec/qasec/releases, checks its SHA-256, and puts the qasec
# program in ~/.local/bin, adding that folder to your shell's PATH if needed.
#
# Settings (environment variables):
#   QASEC_VERSION       release to install, e.g. v0.1.0 (default: the latest)
#   QASEC_BIN_DIR       where the program goes (default: ~/.local/bin)
#   QASEC_BASE_URL      download from this URL instead of the GitHub release
#   QASEC_NO_MODIFY_PATH  set to anything to leave your shell startup file alone
#
# Pass them to sh, not to curl:
#   curl -fsSL .../install.sh | QASEC_VERSION=v0.1.0 sh

set -eu

REPO="qasec/qasec"

say() { printf '%s\n' "$*"; }
err() { printf 'qasec install: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

# ---- this computer ----------------------------------------------------------

case "$(uname -s)" in
  Darwin) os=macos ;;
  Linux)  os=linux ;;
  MINGW*|MSYS*|CYGWIN*)
    err "on Windows, run this in PowerShell instead:
  irm https://qasec.github.io/install.ps1 | iex" ;;
  *) err "there is no qasec build for $(uname -s)" ;;
esac

case "$(uname -m)" in
  x86_64|amd64)  arch=x64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) err "there is no qasec build for $(uname -m) processors" ;;
esac

# An x64 shell under Rosetta on Apple silicon: the native build is better.
if [ "$os" = macos ] && [ "$arch" = x64 ] \
   && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
  arch=arm64
fi

asset="qasec-${os}-${arch}.tar.gz"
version="${QASEC_VERSION:-latest}"

if [ -n "${QASEC_BASE_URL:-}" ]; then
  base="${QASEC_BASE_URL%/}"
elif [ "$version" = latest ]; then
  base="https://github.com/${REPO}/releases/latest/download"
else
  base="https://github.com/${REPO}/releases/download/${version}"
fi

# ---- download ---------------------------------------------------------------

has tar || err "tar is needed"
if has curl; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif has wget; then
  fetch() { wget -q -O "$2" "$1"; }
else
  err "curl or wget is needed"
fi

tmp="$(mktemp -d 2>/dev/null || mktemp -d -t qasec)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading qasec (${version}, ${os}-${arch})..."
fetch "${base}/${asset}" "$tmp/$asset" \
  || err "could not download ${base}/${asset}"
fetch "${base}/${asset}.sha256" "$tmp/$asset.sha256" \
  || err "could not download ${base}/${asset}.sha256 to check the download"

expected="$(awk '{print $1; exit}' "$tmp/$asset.sha256")"
if has sha256sum; then
  actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
elif has shasum; then
  actual="$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')"
else
  err "sha256sum or shasum is needed to check the download"
fi
[ "$actual" = "$expected" ] || err "the download is damaged (SHA-256 doesn't match); nothing was installed"

mkdir "$tmp/x"
tar -xzf "$tmp/$asset" -C "$tmp/x" || err "could not unpack ${asset}"
[ -f "$tmp/x/qasec" ] || err "${asset} has no qasec program in it"

# ---- install ----------------------------------------------------------------

bin_dir="${QASEC_BIN_DIR:-$HOME/.local/bin}"
mkdir -p "$bin_dir" || err "could not create ${bin_dir}"
# Replace in one step, so a qasec running right now is never half-written.
cp "$tmp/x/qasec" "$bin_dir/qasec.new"
chmod 755 "$bin_dir/qasec.new"
mv -f "$bin_dir/qasec.new" "$bin_dir/qasec"
exe="$bin_dir/qasec"
if [ "$os" = macos ]; then
  xattr -d com.apple.quarantine "$exe" 2>/dev/null || :
fi

"$exe" --version >/dev/null 2>&1 || err "the installed program doesn't run: $exe"
say "Installed $("$exe" --version) at $exe"

# ---- next -------------------------------------------------------------------

say ""
case ":${PATH}:" in
  *":${bin_dir}:"*) ;;
  *)
    # Put bin_dir on the PATH of new terminals, in the startup file of the user's shell.
    # This script runs in its own process, so the terminal it was run from can't be changed.
    if [ -n "${QASEC_NO_MODIFY_PATH:-}" ]; then
      say "Add ${bin_dir} to your PATH, or run qasec as ${exe}."
    else
      line="export PATH=\"${bin_dir}:\$PATH\""
      case "$(basename "${SHELL:-sh}")" in
        zsh)  rc="${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash) if [ "$os" = macos ]; then rc="$HOME/.bash_profile"; else rc="$HOME/.bashrc"; fi ;;
        fish) rc="$HOME/.config/fish/conf.d/qasec.fish"; line="fish_add_path -g \"${bin_dir}\"" ;;
        *)    rc="$HOME/.profile" ;;
      esac
      if ! grep -qsF "$line" "$rc"; then
        mkdir -p "$(dirname "$rc")"
        printf '\n# qasec\n%s\n' "$line" >> "$rc"
        say "Added ${bin_dir} to your PATH in ${rc}."
      fi
      say "Open a new terminal, or run this in this one:"
      say "  ${line}"
      say ""
    fi
    ;;
esac
say "Then:"
say "  qasec all .            secrets, risky code, dependencies and CVEs in one pass"
say "  qasec files <url>      exposed files on a server you run, e.g. http://127.0.0.1:8000"
say "  qasec owasp            the OWASP API Top 10 and the qasec command that tests each"
say "  qasec help             every command"
say ""
say "Only run the server checks against systems you own or are allowed to test."
