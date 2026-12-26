#!/usr/bin/env bash
# Recalcule tous les verrouillages Python, avec empreintes. À lancer après un changement de version.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/env.sh

compile() {
    uv pip compile --quiet --generate-hashes --python-version 3.12 --exclude-newer "7 days" "$@"
}
uv lock
compile --universal tools/requirements/uv.in --output-file tools/requirements/uv.txt
compile --python-platform linux tools/requirements/semgrep.in --output-file tools/requirements/semgrep.txt
compile --python-platform linux tools/requirements/nemo.in --output-file tools/requirements/nemo.txt
