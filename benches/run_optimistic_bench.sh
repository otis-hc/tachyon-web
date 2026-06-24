#!/usr/bin/env bash
set -euo pipefail

# Ensure port cleanup on exit
cleanup() {
    echo "Cleaning up ports..."
    fuser -k 8080/tcp 8081/tcp >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "=== BUILDING BENCHMARK SERVERS (BENCH PROFILE) ==="
cargo build --bench tachyon_server --bench axum_server

echo ""
echo "=================================================="
echo "=== STAGE 1: TACHYON-WEB BENCHMARK ==="
echo "=================================================="
cargo bench --bench tachyon_server --no-run
# Run in background
target/release/deps/tachyon_server-* > /dev/null 2>&1 &
TACHYON_PID=$!
sleep 2

echo "Running wrk plaintext benchmark on Tachyon-Web..."
wrk -t12 -c400 -d30s http://127.0.0.1:8080/
echo ""
echo "Running wrk JSON benchmark on Tachyon-Web..."
wrk -t12 -c400 -d30s http://127.0.0.1:8080/json

# Kill Tachyon
kill -9 $TACHYON_PID || true
cleanup
sleep 1

echo ""
echo "=================================================="
echo "=== STAGE 2: AXUM BENCHMARK ==="
echo "=================================================="
cargo bench --bench axum_server --no-run
# Run in background
target/release/deps/axum_server-* > /dev/null 2>&1 &
AXUM_PID=$!
sleep 2

echo "Running wrk plaintext benchmark on Axum..."
wrk -t12 -c400 -d30s http://127.0.0.1:8081/
echo ""
echo "Running wrk JSON benchmark on Axum..."
wrk -t12 -c400 -d30s http://127.0.0.1:8081/json

# Kill Axum
kill -9 $AXUM_PID || true
cleanup

echo "=== BENCHMARK DONE ==="
