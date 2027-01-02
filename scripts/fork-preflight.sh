#!/usr/bin/env bash
set -euo pipefail

# Local preflight for lyousan/prismitm-rustls (mirrors .github/workflows/fork-ci.yml).
# Usage: bash scripts/fork-preflight.sh [--quick]

QUICK=0
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=1 ;;
    -h|--help)
      echo "Usage: bash scripts/fork-preflight.sh [--quick]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

# Enforce strict offline mode across cargo metadata/build/doc/check/test and forbid rustup auto-install.
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

echo "== 1) Workspace members (expect 12 including provider crates) =="
MEMBERS="$(python3 admin/all-workspace-members)"
MEMBER_COUNT="$(printf '%s\n' "$MEMBERS" | sed '/^$/d' | wc -l | tr -d ' ')"
echo "Found $MEMBER_COUNT workspace members"
test "$MEMBER_COUNT" -ge 12 || { echo "FAIL: expected >= 12 workspace members" >&2; exit 1; }
for required in rustls-provider-example rustls-provider-test; do
  printf '%s\n' "$MEMBERS" | grep -qx "$required" || { echo "FAIL: missing member $required" >&2; exit 1; }
done

echo "== 2) no_std build (excluding tokio so std is not re-enabled) =="
if ! command -v cmake >/dev/null 2>&1; then
  for cand in "$HOME"/Library/Android/sdk/cmake/*/bin; do
    if [ -x "$cand/cmake" ]; then
      export PATH="$cand:$PATH"
      break
    fi
  done
fi
if command -v cmake >/dev/null 2>&1; then
  NO_STD_FLAGS="$(python3 admin/all-features-except std,brotli,read_buf,tokio rustls)"
else
  echo "[WARN] cmake not found; falling back to CMake-free no_std check (excluding aws_lc_rs,aws-lc-rs,fips,prefer-post-quantum,std,brotli,read_buf,tokio; note: step 3 cargo doc --all-features still requires cmake)"
  NO_STD_FLAGS="$(python3 admin/all-features-except std,brotli,read_buf,tokio,aws_lc_rs,aws-lc-rs,fips,prefer-post-quantum rustls)"
fi
test -n "$NO_STD_FLAGS"
# shellcheck disable=SC2086
cargo build --locked --lib -p rustls $NO_STD_FLAGS

echo "== 3) rustdoc (-D warnings, --all-features) =="
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features -p rustls

echo "== 4) README.md drift check (non-mutating copy) =="
TMP_README_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_README_DIR"' EXIT
cp README.md "$TMP_README_DIR/README.md"
(
  # Run upstream generator against a scratch copy so the worktree stays untouched.
  mkdir -p "$TMP_README_DIR/rustls/src"
  cp rustls/src/lib.rs "$TMP_README_DIR/rustls/src/lib.rs"
  cd "$TMP_README_DIR"
  sh "$ROOT/admin/pull-readme"
)
if ! diff -u README.md "$TMP_README_DIR/README.md"; then
  echo "FAIL: README.md drifts from admin/pull-readme output" >&2
  exit 1
fi
echo "README.md: zero drift"

echo "== 5) MSRV checks (run installed toolchains, skip missing honestly) =="
run_if_installed() {
  local ver="$1"
  shift
  local ver_re tc
  ver_re="$(printf '%s' "$ver" | sed 's/\./\\./g')"
  tc="$(rustup toolchain list | awk '{print $1}' | grep -E "^${ver_re}(\.|-|$)" | head -n 1 || true)"
  if [[ -n "$tc" ]]; then
    echo "Checking Rust $tc ..."
    rustup run "$tc" cargo "$@"
  else
    echo "[SKIP] toolchain $ver not installed locally"
  fi
}
run_if_installed 1.71 check --manifest-path admin/msrv-check/Cargo.toml --locked --no-default-features --features msrv-1-71
run_if_installed 1.75 check --manifest-path admin/msrv-check/Cargo.toml --locked --no-default-features --features msrv-1-75
run_if_installed 1.88 check --locked --lib --no-default-features --features dfm -p rustls
run_if_installed 1.88 check --locked --lib --no-default-features --features dfm,tokio -p rustls
run_if_installed 1.88 check --locked --lib --all-features -p rustls

if [[ "$QUICK" -eq 0 ]]; then
  echo "== 6) Full dfm+tokio & ring+tokio tests =="
  cargo test --locked -p rustls --no-default-features --features dfm,std,tls12,logging,tokio,brotli,zlib
  cargo test --locked -p rustls --no-default-features --features ring,std,tls12,logging,tokio
else
  echo "== 6) [SKIP] full tests (--quick mode) =="
fi

echo "fork-preflight: PASS"
