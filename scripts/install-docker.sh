#!/usr/bin/env bash
# Installe Docker Engine sur Ubuntu 24.04. Appelé par setup-wsl.sh et setup-remote.sh.
# DOCKER_LOOPBACK_ONLY=yes : un port publié sans adresse n'écoute que sur 127.0.0.1.
# Idempotent. Source : https://docs.docker.com/engine/install/ubuntu/
set -euo pipefail

readonly DOCKER_KEY_FINGERPRINT="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
readonly KEYRING=/etc/apt/keyrings/docker.asc

fail() { echo "ERREUR : $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "à lancer en root."
# shellcheck source=/dev/null
. /etc/os-release

echo "== Paquets nécessaires"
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
loopback=""
if [[ "${DOCKER_LOOPBACK_ONLY:-no}" == yes ]]; then
    # « ip » vaut pour le réseau par défaut, l'autre réglage pour ceux de Compose.
    loopback='
  "ip": "127.0.0.1",
  "default-network-opts": { "bridge": { "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1" } },'
fi
wanted='{'"$loopback"'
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
