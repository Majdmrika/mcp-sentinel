# Variables communes aux scripts, à charger avec « . scripts/env.sh ».
# Les environnements Python et le programme OPA vivent dans ext4 : /mnt/c est trop lent.
# shellcheck shell=bash
export UV_PROJECT_ENVIRONMENT="${UV_PROJECT_ENVIRONMENT:-$HOME/.venvs/mcp-sentinel}"
export UV_PYTHON_DOWNLOADS=never
export OPA_BINARY="$HOME/.venvs/opa/opa"
export PATH="$HOME/.venvs/uv/bin:$PATH"
