#!/usr/bin/env bash
# Prépare la machine louée des phases 7 à 9 : SSH par clé, pare-feu, mises à jour, Docker.
# Usage : infrastructure/remote/README.md. Exigences : SECURITY_DESIGN.md, §12.
# Idempotent. À lancer avec sudo, depuis le compte qui se connecte en SSH.
set -euo pipefail

readonly ADMIN_USER="${SUDO_USER:-}"
readonly SSHD_CONF=/etc/ssh/sshd_config.d/00-mcp-sentinel.conf

fail() { echo "ERREUR : $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "à lancer avec sudo."
[[ -n "$ADMIN_USER" && "$ADMIN_USER" != root ]] || fail "à lancer depuis un compte ordinaire, avec sudo."
# shellcheck source=/dev/null
. /etc/os-release
[[ "$ID" == "ubuntu" && "$VERSION_ID" == "24.04" ]] || fail "Ubuntu 24.04 attendu, trouvé : $ID $VERSION_ID."
# Sans clé, fermer les mots de passe fermerait la machine à tout le monde.
home="$(getent passwd "$ADMIN_USER" | cut -d: -f6)"
[[ -s "$home/.ssh/authorized_keys" ]] || fail "aucune clé SSH enregistrée pour $ADMIN_USER."

echo "== Paquets et mises à jour de sécurité automatiques"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get upgrade -y -qq >/dev/null
apt-get install -y -qq ufw unattended-upgrades >/dev/null
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
CONF

echo "== SSH : clé obligatoire, un seul compte, aucun tunnel vers le PC"
# sshd garde la première valeur lue : « 00- » passe avant les réglages de l'hébergeur.
cat > "$SSHD_CONF" <<CONF
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers $ADMIN_USER
MaxAuthTries 3
AllowTcpForwarding local
AllowStreamLocalForwarding no
AllowAgentForwarding no
PermitTunnel no
X11Forwarding no
CONF
if ! /usr/sbin/sshd -t; then
    rm -f "$SSHD_CONF"
    fail "configuration SSH refusée, réglages précédents conservés."
fi
systemctl try-reload-or-restart ssh

echo "== Pare-feu : SSH seulement"
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw --force enable >/dev/null

echo "== Mémoire virtuelle exigée par Elasticsearch et OpenSearch"
echo 'vm.max_map_count = 1048576' > /etc/sysctl.d/90-mcp-sentinel.conf
sysctl -q -p /etc/sysctl.d/90-mcp-sentinel.conf

# Docker contourne ufw : ses ports ne doivent jamais écouter sur l'adresse publique.
DOCKER_LOOPBACK_ONLY=yes bash "$(dirname "$0")/install-docker.sh"
usermod -aG docker "$ADMIN_USER"

echo "== Contrôles"
effective="$(/usr/sbin/sshd -T -C "user=$ADMIN_USER,host=localhost,addr=127.0.0.1")"
for expected in "permitrootlogin no" "passwordauthentication no" "kbdinteractiveauthentication no" \
    "allowtcpforwarding local" "allowusers $ADMIN_USER"; do
    grep -qix "$expected" <<<"$effective" || fail "réglage SSH absent : $expected."
done
grep -q '^Status: active' <<<"$(LC_ALL=C ufw status)" || fail "pare-feu inactif."
# Hors SSH, aucun programme ne doit écouter ailleurs que sur la machine elle-même.
exposed="$(ss -Hltn | awk '{print $4}' | grep -vE '^(127\.|\[::1\]|.*:22$)' || true)"
[[ -z "$exposed" ]] || fail "port ouvert sur l'extérieur : $exposed."
echo "Terminé : SSH par clé, pare-feu actif, $(free -g | awk 'NR == 2 {print $2}') Go de mémoire, $(nproc) cœurs."
