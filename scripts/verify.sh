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
cargo clippy --workspace --all-targets --offline --locked -- -D warnings
if cargo check --workspace --all-targets --offline --locked 2>&1 | grep -q '^warning:'; then
  echo "error: workspace emitted Cargo/compiler warnings" >&2
  exit 1
fi
cargo build --bins --offline --locked --release
cargo test --workspace --offline --locked --release

cargo run --offline --locked --release -p wasi-fuel-cli -- adversarial-check --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("all_contained") is True, f"expected all_contained=True, got {d}"
assert d.get("passed") == 15, f"expected passed=15, got {d}"
assert d.get("total") == 15, f"expected total=15, got {d}"
'

VERIFY_TMP="$(mktemp -d)"
trap 'rm -rf "$VERIFY_TMP"' EXIT
chmod 0700 "$VERIFY_TMP"
SMOKE_WAT="$VERIFY_TMP/smoke.wat"
BAD_POLICY="$VERIFY_TMP/bad_policy.json"
printf '(module (func (export "_start")))\n' > "$SMOKE_WAT"
printf '{"schema":"wasi-fuel-box/capability-policy/v1","unknown_field":true}\n' > "$BAD_POLICY"

cargo run --offline --locked --release -p wasi-fuel-cli -- run "$SMOKE_WAT" --receipt-json | python3 -c '
import json, re, sys
d = json.load(sys.stdin)
assert d.get("schema") == "wasi-fuel-box/run-receipt/v2", f"unexpected schema: {d}"
assert d.get("trap_class") == "none", f"unexpected trap_class: {d}"
assert isinstance(d.get("vfs_inodes_written"), int) and d["vfs_inodes_written"] >= 0
out_sha = d.get("output_sha256", "")
assert re.fullmatch(r"[0-9a-f]{64}", out_sha), f"invalid output_sha256: {out_sha}"
for forbidden in ("hostname", "pid", "timestamp", "duration_ns", "wall_time_utc"):
    assert forbidden not in d, f"forbidden host telemetry key `{forbidden}` in receipt"
'

set +e
cargo run --offline --locked --release -p wasi-fuel-cli -- run "$SMOKE_WAT" --policy-json "$BAD_POLICY" >/dev/null 2>&1
bad_policy_rc=$?
set -e
if [ "$bad_policy_rc" -ne 2 ]; then
  echo "error: expected --policy-json with unknown field to exit 2, got $bad_policy_rc" >&2
  exit 1
fi

cargo run --offline --locked --release -p wasi-fuel-cli -- run "$SMOKE_WAT" --disable-wall-timeout >/dev/null

cargo bench --bench sandbox_pool --offline --locked -- --test >/dev/null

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
