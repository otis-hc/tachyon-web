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
cargo build --bench tachyon_api --bench axum_api

echo "=================================================="
echo "=== STAGE 1: TACHYON-WEB API BENCHMARK ==="
echo "=================================================="
cargo bench --bench tachyon_api --no-run
# Locate the precise executable binary (ignoring .d files)
TACHYON_BIN=$(find target/release/deps -type f -executable -name "tachyon_api-*" ! -name "*.d" | head -n 1)
echo "Starting Tachyon API: $TACHYON_BIN"
$TACHYON_BIN > /dev/null 2>&1 &
TACHYON_PID=$!
sleep 2

echo "Running wrk GET user benchmark (Path + Query extraction) on Tachyon-Web..."
wrk -t12 -c400 -d15s "http://127.0.0.1:8080/api/users/12345?fields=all"
echo ""

echo "Running wrk POST user benchmark (JSON deserialization + serialization) on Tachyon-Web..."
wrk -t12 -c400 -d15s -s benches/post.lua http://127.0.0.1:8080/api/users
echo ""

echo "Running wrk PUT status benchmark (Path + Query extraction + coercion) on Tachyon-Web..."
wrk -t12 -c400 -d15s -s benches/put.lua "http://127.0.0.1:8080/api/users/9988/status?active=false"
echo ""

# Kill Tachyon
kill -9 $TACHYON_PID || true
cleanup
sleep 1

echo ""
echo "=================================================="
echo "=== STAGE 2: AXUM API BENCHMARK ==="
echo "=================================================="
cargo bench --bench axum_api --no-run
# Locate the precise executable binary (ignoring .d files)
AXUM_BIN=$(find target/release/deps -type f -executable -name "axum_api-*" ! -name "*.d" | head -n 1)
echo "Starting Axum API: $AXUM_BIN"
$AXUM_BIN > /dev/null 2>&1 &
AXUM_PID=$!
sleep 2

echo "Running wrk GET user benchmark (Path + Query extraction) on Axum..."
wrk -t12 -c400 -d15s "http://127.0.0.1:8081/api/users/12345?fields=all"
echo ""

echo "Running wrk POST user benchmark (JSON deserialization + serialization) on Axum..."
wrk -t12 -c400 -d15s -s benches/post.lua http://127.0.0.1:8081/api/users
echo ""

echo "Running wrk PUT status benchmark (Path + Query extraction + coercion) on Axum..."
wrk -t12 -c400 -d15s -s benches/put.lua "http://127.0.0.1:8081/api/users/9988/status?active=false"
echo ""

# Kill Axum
kill -9 $AXUM_PID || true
cleanup

echo "=== BENCHMARK DONE ==="
