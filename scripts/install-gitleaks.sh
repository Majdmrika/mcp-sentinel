#!/usr/bin/env bash
# Installe Gitleaks pour Linux et Windows dans .tools/, après contrôle des empreintes SHA-256.
set -euo pipefail

readonly VERSION=8.30.1
readonly LINUX_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
readonly WINDOWS_SHA256=d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e
readonly BASE_URL="https://github.com/gitleaks/gitleaks/releases/download/v${VERSION}"

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -r -- "${work:?}"' EXIT
mkdir -p "$root/.tools"

fetch() { # nom_du_fichier empreinte
    curl -fsSL --retry 3 -o "$work/$1" "$BASE_URL/$1"
    echo "$2  $work/$1" | sha256sum --check --quiet
}

fetch "gitleaks_${VERSION}_linux_x64.tar.gz" "$LINUX_SHA256"
tar -xzf "$work/gitleaks_${VERSION}_linux_x64.tar.gz" -C "$work" gitleaks
install -m 0755 "$work/gitleaks" "$root/.tools/gitleaks"

fetch "gitleaks_${VERSION}_windows_x64.zip" "$WINDOWS_SHA256"
python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("gitleaks.exe", sys.argv[2])' \
    "$work/gitleaks_${VERSION}_windows_x64.zip" "$work"
install -m 0755 "$work/gitleaks.exe" "$root/.tools/gitleaks.exe"

"$root/.tools/gitleaks" version
