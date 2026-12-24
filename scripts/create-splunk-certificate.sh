#!/usr/bin/env bash
# Crée le certificat de Splunk et l'autorité qui le signe. Usage : create-splunk-certificate.sh DOSSIER
# La clé de l'autorité est détruite aussitôt : personne ne pourra signer un autre certificat avec elle.
# Pour renouveler : supprimer splunk_ca et splunk_server du dossier, relancer, puis redémarrer Splunk.
set -euo pipefail

target="${1:?indiquer le dossier des secrets}"
readonly DAYS=825
if [[ -s "$target/splunk_ca" && -s "$target/splunk_server" ]]; then
    openssl x509 -in "$target/splunk_server" -noout -checkend 2592000 >/dev/null ||
        echo "ATTENTION : le certificat de Splunk expire dans moins de 30 jours." >&2
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -r -- "${work:?}"' EXIT
cd "$work"
openssl req -x509 -newkey rsa:3072 -noenc -keyout ca.key -out ca.pem -days "$DAYS" -sha256 \
    -subj "/CN=MCP Sentinel lab CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey rsa:3072 -noenc -keyout server.key -out server.csr -subj "/CN=splunk" 2>/dev/null
cat > extensions <<'CONF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:splunk,DNS:localhost,IP:127.0.0.1
authorityKeyIdentifier=keyid
CONF
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -days "$DAYS" -sha256 -extfile extensions \
    -out server.pem 2>/dev/null
rm ca.key
# Ordre attendu par Splunk : certificat, clé, autorité.
# 0644 dans un dossier 0700 : illisible pour les autres comptes, lisible dans le conteneur.
umask 022
cat server.pem server.key ca.pem > "$target/splunk_server"
cp ca.pem "$target/splunk_ca"
echo "créés : splunk_ca, splunk_server"
