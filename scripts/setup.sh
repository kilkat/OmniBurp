#!/usr/bin/env bash
# OmniBurp one-shot environment setup (Linux / macOS).
#
# Installs everything OmniBurp needs and builds the extension jar:
#   - Prerequisites: JDK 21, Go, Python 3, Git  (via the system package manager when missing)
#   - External tools into ~/.omniburp/tools:
#       ffuf, nuclei   (go install)
#       sqlmap         (git clone)
#       SSTImap        (git clone + its own isolated .venv -- never touches your Python)
#       ysoserial      (release jar download)
#   - Builds build/libs/omniburp-all.jar
#
# Usage:
#   scripts/setup.sh                 # full setup
#   SKIP_PREREQS=1 scripts/setup.sh  # tools + build only
#   SKIP_BUILD=1   scripts/setup.sh  # skip the gradle build
#
# Re-runnable: existing installs are reused, clones are updated.
set -euo pipefail

TOOLS="$HOME/.omniburp/tools"
BIN="$TOOLS/bin"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$BIN"

info() { printf '\033[36m[setup]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[ ok ]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[warn]\033[0m %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

pkg_install() { # pkg_install <probe> <apt-pkg> <brew-pkg> <dnf-pkg>
  local probe="$1" apt="$2" brew="$3" dnf="$4"
  if have "$probe"; then ok "$probe already present"; return 0; fi
  if   have apt-get; then info "apt-get install $apt"; sudo apt-get update -qq && sudo apt-get install -y -qq $apt
  elif have brew;    then info "brew install $brew";   brew install $brew
  elif have dnf;     then info "dnf install $dnf";     sudo dnf install -y -q $dnf
  else warn "$probe missing and no known package manager -- install it manually"; return 1; fi
  have "$probe" && ok "$probe installed" || warn "$probe still not on PATH"
}

# ---- Prerequisites ----------------------------------------------------------
if [ "${SKIP_PREREQS:-0}" != "1" ]; then
  info 'Checking prerequisites (JDK 21, Go, Python 3, Git)'
  pkg_install java   openjdk-21-jdk  temurin@21     java-21-openjdk-devel || true
  pkg_install go     golang-go       go             golang                || true
  pkg_install python3 "python3 python3-venv" python@3.12 python3           || true
  pkg_install git    git             git            git                   || true
else info 'Skipping prerequisites'; fi

PY="$(command -v python3 || command -v python || true)"

# ---- External tools ---------------------------------------------------------
go_install() { # go_install <module> <exe>
  local module="$1" exe="$2"
  if [ -x "$BIN/$exe" ]; then ok "$exe already in tools/bin"; return; fi
  if ! have go; then warn "Go not available -- skipping $exe"; return; fi
  info "go install $module"; GOBIN="$BIN" go install "$module"
  [ -x "$BIN/$exe" ] && ok "$exe installed" || warn "go install did not produce $exe"
}

clone_or_update() { # clone_or_update <url> <dir>
  local url="$1" dir="$2"
  if [ -d "$dir/.git" ]; then info "updating $(basename "$dir")"; git -C "$dir" pull --ff-only --quiet
  else info "cloning $url"; git clone --depth 1 "$url" "$dir"; fi
}

if [ "${SKIP_TOOLS:-0}" != "1" ]; then
  go_install 'github.com/ffuf/ffuf/v2@latest' 'ffuf'
  go_install 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest' 'nuclei'

  if have git; then
    clone_or_update 'https://github.com/sqlmapproject/sqlmap.git' "$TOOLS/sqlmap"
    ok 'sqlmap ready (no extra dependencies)'

    SSTI="$TOOLS/SSTImap"
    clone_or_update 'https://github.com/vladko312/SSTImap.git' "$SSTI"
    if [ -n "$PY" ]; then
      # Isolated venv so SSTImap's dependencies never change your system/user Python.
      VPY="$SSTI/.venv/bin/python"
      if [ ! -x "$VPY" ]; then
        info 'creating SSTImap venv'
        "$PY" -m venv "$SSTI/.venv" || warn "venv creation failed -- on Debian/Ubuntu run: sudo apt-get install python3-venv"
      fi
      if [ -x "$VPY" ]; then
        [ -f "$SSTI/requirements.txt" ] && { info 'installing SSTImap requirements (isolated venv)'; "$VPY" -m pip install --disable-pip-version-check -q -r "$SSTI/requirements.txt"; }
        ok 'SSTImap ready (isolated venv)'
      else
        warn "SSTImap venv was not created ($PY -m venv failed) -- install python3-venv and re-run"
      fi
    else warn 'Python 3 missing -- SSTImap needs it; install it and re-run'; fi
  else warn 'Git missing -- skipping sqlmap and SSTImap'; fi

  YSO_DIR="$TOOLS/ysoserial"; YSO_JAR="$YSO_DIR/ysoserial-all.jar"; mkdir -p "$YSO_DIR"
  if [ -f "$YSO_JAR" ] && [ "$(wc -c < "$YSO_JAR")" -gt 1000000 ]; then ok 'ysoserial already present'
  else
    info 'downloading ysoserial-all.jar'
    URL='https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar'
    if   have curl; then curl -fsSL "$URL" -o "$YSO_JAR" || warn 'ysoserial download failed'
    elif have wget; then wget -q "$URL" -O "$YSO_JAR"    || warn 'ysoserial download failed'
    else warn 'neither curl nor wget -- cannot fetch ysoserial'; fi
    [ -f "$YSO_JAR" ] && [ "$(wc -c < "$YSO_JAR")" -gt 1000000 ] && ok 'ysoserial installed' || warn 'ysoserial not installed'
  fi
else info 'Skipping tools'; fi

# ---- Build ------------------------------------------------------------------
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  info 'Building omniburp-all.jar'
  ( cd "$REPO_DIR" && ./gradlew shadowJar --console=plain )
  JAR="$REPO_DIR/build/libs/omniburp-all.jar"
  [ -f "$JAR" ] && ok "built $JAR" || warn 'build finished but jar not found'
else info 'Skipping build'; fi

echo
ok 'Done. Load build/libs/omniburp-all.jar in Burp (Extensions -> Add -> Java).'
info "Tools live in $TOOLS . Verify in OmniBurp -> Settings -> Tools."
