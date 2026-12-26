#!/usr/bin/env bash
# Prépare Ubuntu 24.04 (WSL2) pour MCP Sentinel : utilisateur, Docker Engine, overlay2.
# Usage, depuis Windows : wsl -d Ubuntu-24.04 -u root -- bash scripts/setup-wsl.sh
# Idempotent. Source : https://docs.docker.com/engine/install/ubuntu/
set -euo pipefail

readonly LINUX_USER="${LINUX_USER:-sentinel}"
readonly DOCKER_KEY_FINGERPRINT="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
readonly KEYRING=/etc/apt/keyrings/docker.asc

fail() { echo "ERREUR : $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "à lancer en root (wsl -u root)."
# shellcheck source=/dev/null
. /etc/os-release
[[ "$ID" == "ubuntu" && "$VERSION_ID" == "24.04" ]] || fail "Ubuntu 24.04 attendu, trouvé : $ID $VERSION_ID."
[[ "$(ps -p 1 -o comm=)" == "systemd" ]] || fail "systemd est requis (/etc/wsl.conf, [boot] systemd=true)."

echo "== Paquets de base"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg python3-venv >/dev/null

echo "== Dépôt Docker officiel, clé vérifiée"
install -m 0755 -d /etc/apt/keyrings
candidate="$(mktemp)"
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o "$candidate"
found="$(gpg --show-keys --with-colons "$candidate" | awk -F: '$1 == "fpr" && !n++ {print $10}')"
[[ "$found" == "$DOCKER_KEY_FINGERPRINT" ]] || fail "empreinte de la clé Docker inattendue : $found."
install -m 0644 "$candidate" "$KEYRING"
cat > /etc/apt/sources.list.d/docker.sources <<REPO
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: ${KEYRING}
REPO

echo "== Configuration du démon : overlay2 (exigé par l'image Splunk), journaux bornés"
install -m 0755 -d /etc/docker
readonly DAEMON_JSON=/etc/docker/daemon.json
wanted='{
  "features": { "containerd-snapshotter": false },
  "storage-driver": "overlay2",
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}'
if [[ -f "$DAEMON_JSON" && "$(cat "$DAEMON_JSON")" != "$wanted" ]]; then
    fail "$DAEMON_JSON existe avec un autre contenu ; à fusionner à la main."
fi
echo "$wanted" > "$DAEMON_JSON"

echo "== Docker Engine"
apt-get update -qq
apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
systemctl enable --now docker >/dev/null 2>&1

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
