#!/usr/bin/env bash
# OmniBurp build (Linux / macOS).
#
# Builds build/libs/omniburp-all.jar via the Gradle wrapper. Requires JDK 21
# (set JAVA_HOME or point gradle at it); no tools are installed -- use
# scripts/setup.sh for a full environment.
#
# Usage:
#   scripts/build.sh            # shadowJar
#   scripts/build.sh test       # pass extra gradle tasks/args
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"

if [ "$#" -gt 0 ]; then tasks=("$@"); else tasks=(shadowJar); fi

./gradlew "${tasks[@]}" --console=plain

JAR="$REPO_DIR/build/libs/omniburp-all.jar"
if [ -f "$JAR" ]; then
  printf '\033[32m[ ok ]\033[0m built %s (%s KiB)\n' "$JAR" "$(( $(wc -c < "$JAR") / 1024 ))"
  printf '\033[36m[info]\033[0m Load it in Burp: Extensions -> Add -> Java -> select the jar.\n'
else
  printf '\033[33m[warn]\033[0m build finished but jar not found (did you run a non-build task?)\n' >&2
fi
