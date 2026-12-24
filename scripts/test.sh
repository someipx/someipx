#!/bin/sh
# Validate the current workspace and maintained interfaces.
#   --fast        quick iteration gate (fmt, API/vocabulary, Clippy, docs)
#   --no-release  full debug/integration regression without the release build
#   (no flag)     full regression including release build (CI / pre-commit)
# Set SOMEIPX_TEST_JOBS=N (default min(nproc, 6)) to tune integration parallelism.
set -eu
cd "$(dirname "$0")/.."
mode=full
case "${1:-}" in
  "") ;;
  --fast) mode=fast ;;
  --no-release) mode=no-release ;;
  --help|-h)
    echo "Usage: sh scripts/test.sh [--fast | --no-release]"
    exit 0
    ;;
  *)
    echo "Unknown option: $1 (expected --fast, --no-release, or none)" >&2
    exit 2
    ;;
esac
if [ "$#" -gt 1 ]; then
  echo "Expected at most one option" >&2
  exit 2
fi
if command -v cargo >/dev/null 2>&1; then
  task_cargo=cargo
else
  task_cargo="$HOME/.cargo/bin/cargo"
fi
"$task_cargo" fmt --all --check
python3 scripts/check-current-api.py
python3 scripts/check-protocol-vocabulary.py
# Run Clippy before full builds and test suites so lint errors fail in seconds.
"$task_cargo" clippy --workspace --locked --all-targets -- -D warnings
if [ "$mode" = fast ]; then
  python3 scripts/check-docs.py
  exit 0
fi
python3 -m unittest discover -s tests/packaging -p 'test_*.py'
python3 -m unittest discover -s tests/tc8/server -p 'test_*.py'
python3 -m unittest discover -s tests/tc8/ets -p 'test_*.py'
python3 -m unittest discover -s tests/interop -p 'test_*.py'
python3 -m unittest discover -s tests/performance -p 'test_*.py'
python3 -m unittest discover -s tests/acceptance -p 'test_*.py'
"$task_cargo" build --workspace --all-targets --locked
# The test applications use automatic product logging too. Keep their rotations
# separate from installed services and preserve the files if a regression fails.
test_logs=$(mktemp -d /tmp/sx-test-logs-XXXXXX)
trap 'if [ "$?" = 0 ]; then rm -rf "$test_logs"; else echo "Test logs: $test_logs" >&2; fi' EXIT
export XDG_CONFIG_HOME="$test_logs/config"
mkdir -p "$XDG_CONFIG_HOME/someipx"
printf '[logging]\ndirectory="%s"\n' "$test_logs" >"$XDG_CONFIG_HOME/someipx/logging.toml"
"$task_cargo" test --workspace --locked
python3 tests/tc8/ets/run_ets.py
"$task_cargo" test --locked -p someipx-sdk --example network_acceptance
if [ "$mode" = full ]; then
  "$task_cargo" build --workspace --release --locked
  async_load_daemon=target/release/someipxd
else
  async_load_daemon=target/debug/someipxd
fi
case "$(uname -s)" in
  Darwin)
    if [ -z "${OPENSSL_CLI:-}" ]; then
      if [ -x "$(brew --prefix openssl@3 2>/dev/null)/bin/openssl" ]; then
        OPENSSL_CLI="$(brew --prefix openssl@3)/bin/openssl"
      elif [ -x "$(brew --prefix openssl@4 2>/dev/null)/bin/openssl" ]; then
        OPENSSL_CLI="$(brew --prefix openssl@4)/bin/openssl"
      else
        OPENSSL_CLI=openssl
      fi
      export OPENSSL_CLI
    fi
    ;;
  Linux)
    OPENSSL_CLI="${OPENSSL_CLI:-openssl}"
    export OPENSSL_CLI
    ;;
  *) echo 'Independent daemon integration suite requires Unix IPC.' >&2; exit 1 ;;
esac
python3 scripts/run-integration.py \
  --log-root "$test_logs/integration" \
  --parallel \
    tests/integration/sd_subscription.py \
    tests/integration/sd_conformance.py \
    tests/integration/ipv6_events.py \
    tests/integration/input_defense.py \
    tests/integration/static_events.py \
    tests/integration/tp_timeout.py \
    tests/integration/discovery_minor.py \
    tests/integration/sd_policy.py \
    tests/integration/secure_events.py \
    tests/integration/lifecycle_health.py \
    tests/integration/certificate_matrix.py \
    tests/integration/cli_acceptance.py \
    tests/integration/platform_config_lock.py \
    tests/integration/loopback_business.py \
    tests/integration/sd_identity.py \
    tests/integration/e2e.py \
    tests/integration/tp_conformance.py \
    tests/integration/slow_handshake.py \
    tests/integration/sd_peer_capacity.py \
    tests/integration/discovery_smoke.py \
    tests/integration/remote_smoke.py \
    tests/integration/shared_endpoints.py \
    tests/integration/dynamic_field_capacity.py \
    tests/integration/sd_secure_conditions.py \
    tests/integration/full_sessions.py \
    tests/integration/static_field_capacity.py \
    tests/integration/mixed_events.py \
    tests/integration/app_file_diagnostics.py \
    tests/integration/gateway_errors.py \
    tests/integration/network_smoke.py \
    tests/integration/async_concurrency.py \
    tests/integration/application_races.py \
    tests/integration/file_diagnostics.py \
    tests/integration/connection_health.py \
    tests/integration/sd_ack_resources.py \
    tests/integration/service_tokens.py \
    tests/integration/log_storage_failure.py \
    tests/integration/config_check.py \
    tests/integration/network_generation.py \
    tests/integration/security_production.py \
    tests/integration/domain_control.py \
    tests/integration/multi_domain_concurrency.py \
    tests/integration/tcp_lifecycle.py \
  --serial \
    tests/integration/multicast_fairness.py \
    tests/integration/multicast_isolation.py \
    "tests/integration/direct_rr.py --bin-dir target/debug" \
    "tests/integration/loopback_business.py --network-check --duration 3" \
    "tests/integration/loopback_business.py --burst" \
    "tests/integration/async_load.py --daemon $async_load_daemon --duration 1 --output target/mixed-load.json" \
    crates/platform/tests/verify_secure_daemon.py

SX_SKIP_BUILD=1 CARGO="$task_cargo" sh scripts/test-c-application.sh

python3 scripts/check-docs.py
