#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$ROOT/.toolchain/bin:$HOME/.cargo/bin:$PATH"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
VERIFY_STRICT_SECURITY="${VERIFY_STRICT_SECURITY:-0}"
RUSTSEC_DB_PATH="${RUSTSEC_DB_PATH:-}"

cd "$ROOT"

if [ -e "$ROOT/.github" ]; then
  echo "error: .github/ is forbidden by repository policy (no GitHub Actions)" >&2
  exit 1
fi

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
if cargo check --workspace --all-targets --locked 2>&1 | grep -q '^warning:'; then
  echo "error: workspace emitted Cargo/compiler warnings" >&2
  exit 1
fi
cargo build --bins --locked --release
cargo test --workspace --locked --release

cargo run --locked --release -p wasi-fuel-cli -- adversarial-check --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("all_contained") is True, f"expected all_contained=True, got {d}"
assert d.get("passed") == 15, f"expected passed=15, got {d}"
assert d.get("total") == 15, f"expected total=15, got {d}"
'

cargo bench --bench sandbox_pool --locked -- --test >/dev/null

python3 -c '
import xml.etree.ElementTree as ET
for p in ("assets/wasi-fuel-box-plate.svg", "assets/wasi-fuel-box-plate-dark.svg"):
    ET.parse(p)
'

if command -v cargo-audit >/dev/null 2>&1; then
  audit_args=(audit --file Cargo.lock)
  if [ "$CARGO_NET_OFFLINE" = "true" ] || [ "$CARGO_NET_OFFLINE" = "1" ]; then
    audit_args+=(--no-fetch)
  fi
  if [ -n "$RUSTSEC_DB_PATH" ]; then
    audit_args+=(--db "$RUSTSEC_DB_PATH")
  fi
  cargo-audit "${audit_args[@]}" >/dev/null
elif [ "$VERIFY_STRICT_SECURITY" = "1" ]; then
  echo "error: cargo-audit is required when VERIFY_STRICT_SECURITY=1" >&2
  exit 1
else
  echo "note: cargo-audit not found; skipping local advisory check" >&2
fi

if command -v gitleaks >/dev/null 2>&1; then
  gitleaks dir --redact --exit-code 1 --no-banner . >/dev/null
  if [ -e "$ROOT/.git" ]; then
    gitleaks git --redact --exit-code 1 --no-banner . >/dev/null
  fi
elif [ "$VERIFY_STRICT_SECURITY" = "1" ]; then
  echo "error: gitleaks is required when VERIFY_STRICT_SECURITY=1" >&2
  exit 1
else
  echo "note: gitleaks not found; skipping local secret check" >&2
fi

if command -v cargo-deny >/dev/null 2>&1 && [ -f "$ROOT/deny.toml" ]; then
  if [ "$CARGO_NET_OFFLINE" = "true" ] || [ "$CARGO_NET_OFFLINE" = "1" ]; then
    cargo-deny --offline check >/dev/null
  else
    cargo-deny check >/dev/null
  fi
fi
