#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
chmod +x "$REPO_ROOT/.githooks/pre-commit"
git config core.hooksPath .githooks
echo "[OK] CryptoRadar AST pre-commit hook enabled (core.hooksPath=.githooks)."
