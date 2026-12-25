#!/usr/bin/env bash
# Prépare Ubuntu 24.04 (WSL2) pour MCP Sentinel : utilisateur, Docker Engine, overlay2.
# Usage, depuis Windows : wsl -d Ubuntu-24.04 -u root -- bash scripts/setup-wsl.sh
# Idempotent.
set -euo pipefail

readonly LINUX_USER="${LINUX_USER:-sentinel}"

fail() { echo "ERREUR : $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "à lancer en root (wsl -u root)."
# shellcheck source=/dev/null
. /etc/os-release
[[ "$ID" == "ubuntu" && "$VERSION_ID" == "24.04" ]] || fail "Ubuntu 24.04 attendu, trouvé : $ID $VERSION_ID."
[[ "$(ps -p 1 -o comm=)" == "systemd" ]] || fail "systemd est requis (/etc/wsl.conf, [boot] systemd=true)."

bash "$(dirname "$0")/install-docker.sh"

echo "== Utilisateur Linux $LINUX_USER (mot de passe verrouillé, pas de sudo)"
id "$LINUX_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$LINUX_USER"
usermod -aG docker "$LINUX_USER"
if ! grep -q '^\[user\]' /etc/wsl.conf 2>/dev/null; then
    printf '\n[user]\ndefault=%s\n' "$LINUX_USER" >> /etc/wsl.conf
fi

echo "== Contrôles"
driver="$(docker info --format '{{.Driver}}')"
[[ "$driver" == "overlay2" ]] || fail "pilote de stockage $driver, overlay2 attendu."
echo "Docker $(docker version --format '{{.Server.Version}}'), $(docker compose version), pilote $driver."
echo "Terminé. Appliquer l'utilisateur par défaut : wsl --terminate Ubuntu-24.04"
