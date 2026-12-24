#!/usr/bin/env bash
# Mesure la détection : corpus de tests/evaluation et documents réels. Options : --help.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/env.sh
exec uv run --locked python -m tests.evaluation.measure "$@"
