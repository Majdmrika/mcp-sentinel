#!/usr/bin/env bash
# Lance en parallèle tous les contrôles côté Linux. Côté interface : npm run check dans frontend/.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
. scripts/env.sh
logs="$(mktemp -d)"
trap 'rm -r -- "${logs:?}"' EXIT

declare -A pids
start() { # nom commande...
    local name="$1"
    shift
    "$@" >"$logs/$name" 2>&1 </dev/null &
    pids[$name]=$!
}

# shellcheck disable=SC2329 # appelée par start
semgrep_scan() {
    "$HOME/.venvs/semgrep/bin/semgrep" scan --error --strict --metrics=off --disable-version-check --verbose --timeout 30 \
        --config p/default --config p/python --config p/typescript --config p/react \
        --config p/dockerfile --config p/docker-compose --config p/github-actions .
}

start ruff uv run --locked ruff check .
start format uv run --locked ruff format --check .
start mypy uv run --locked mypy
start tests uv run --locked pytest tests/unit tests/security --cov --cov-report=term --durations=5
start policies bash scripts/test-policies.sh
start integration bash scripts/test-integration.sh -q
start laboratory uv run --locked pytest tests/end_to_end -q
start gitleaks .tools/gitleaks dir . --config .gitleaks.toml --redact --no-banner
start semgrep semgrep_scan

failed=0
for name in ruff format mypy policies tests integration laboratory gitleaks semgrep; do
    if wait "${pids[$name]}"; then
        echo "OK     $name"
    else
        echo "ÉCHEC  $name"
        cat "$logs/$name"
        failed=1
    fi
done
exit "$failed"
