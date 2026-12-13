#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> [1/6] Rust clippy (strict lints from Cargo.toml)"
cargo clippy --all-targets

echo "==> [2/6] Rust tests (unit + E2E)"
cargo test

echo "==> [3/6] Python lint & compile"
ruff check .
python3 -B -m py_compile python/wire python/wire-mcp scripts/policy-check.py tests/python_opencode_e2e.py

echo "==> [4/6] JS syntax check"
node --check opencode/wire-inbox.js
node --check npm/cli-wrapper.cjs
node --check npm/install.cjs

echo "==> [5/6] Policy guard (/correct structural invariants)"
python3 -B scripts/policy-check.py

echo "==> [6/6] Python CLI / MCP / OpenCode E2E tests"
python3 -B -m unittest tests/python_opencode_e2e.py -v
