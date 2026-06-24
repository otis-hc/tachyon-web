#!/usr/bin/env bash
set -euo pipefail

# Ensure port cleanup on exit
cleanup() {
    echo "Cleaning up ports..."
    fuser -k 8080/tcp 8081/tcp >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "=== BUILDING STATIC BENCHMARK SERVERS (BENCH PROFILE) ==="
cargo build --bench tachyon_static --bench axum_static

echo ""
echo "=================================================="
echo "=== STAGE 1: TACHYON-WEB STATIC BENCHMARK ==="
echo "=================================================="
cargo bench --bench tachyon_static --no-run
# Run in background
target/release/deps/tachyon_static-* > /dev/null 2>&1 &
TACHYON_PID=$!
sleep 2

echo "Running wrk static index.html (5KB + CSP) on Tachyon-Web..."
wrk -t12 -c400 -d30s http://127.0.0.1:8080/public/index.html
echo ""
echo "Running wrk static logo.png (50KB) on Tachyon-Web..."
wrk -t12 -c400 -d30s http://127.0.0.1:8080/public/logo.png

# Kill Tachyon
kill -9 $TACHYON_PID || true
cleanup
sleep 1

echo ""
echo "=================================================="
echo "=== STAGE 2: AXUM STATIC BENCHMARK ==="
echo "=================================================="
cargo bench --bench axum_static --no-run
# Run in background
target/release/deps/axum_static-* > /dev/null 2>&1 &
AXUM_PID=$!
sleep 2

echo "Running wrk static index.html (5KB + CSP) on Axum..."
wrk -t12 -c400 -d30s http://127.0.0.1:8081/public/index.html
echo ""
echo "Running wrk static logo.png (50KB) on Axum..."
wrk -t12 -c400 -d30s http://127.0.0.1:8081/public/logo.png

# Kill Axum
kill -9 $AXUM_PID || true
cleanup

echo "=== BENCHMARK DONE ==="
