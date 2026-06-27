#!/usr/bin/env bash
# ============================================================
# Tachyon-Web vs Axum — Realistic REST API Benchmark
#
# Simulates real-world API traffic via a weighted Lua script:
#   30% GET user, 15% GET posts, 20% POST create,
#   10% PATCH, 10% DELETE, 10% search, 3% metrics, 2% health
#
# IDs are randomized per request. All JSON routes use proper
# Content-Type headers. Results show p50/p99 latency + RPS.
# ============================================================
set -euo pipefail

THREADS=12
CONNECTIONS=400
DURATION=20s
BASE=http://127.0.0.1
TACHYON_PORT=8080
AXUM_PORT=8081

cleanup() {
    echo "Cleaning up ports..."
    fuser -k ${TACHYON_PORT}/tcp ${AXUM_PORT}/tcp >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

# ── Build ────────────────────────────────────────────────────────────────────
echo "=== BUILDING API BENCHMARK SERVERS (bench profile) ==="
cargo bench --bench tachyon_api --bench axum_api --no-run

TACHYON_BIN=$(ls -t target/release/deps/tachyon_api-* 2>/dev/null | grep -v '\.d$' | head -n1)
AXUM_BIN=$(ls -t target/release/deps/axum_api-* 2>/dev/null | grep -v '\.d$' | head -n1)

# ── Stage 1: Tachyon ─────────────────────────────────────────────────────────
echo ""
echo "=================================================="
echo "=== STAGE 1: TACHYON-WEB API BENCHMARK        ==="
echo "=================================================="
"$TACHYON_BIN" >/dev/null 2>&1 &
TACHYON_PID=$!
sleep 2

echo "→ [1/4] Mixed realistic API traffic (weighted distribution)"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} \
    -s benches/scripts/api_mixed.lua \
    ${BASE}:${TACHYON_PORT} -- 0
echo ""

echo "→ [2/4] Focused: GET /api/v1/users/:id (path param + JSON response)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${TACHYON_PORT}/api/v1/users/42"
echo ""

echo "→ [3/4] Focused: GET /api/v1/search?q=rust&page=1 (query params)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${TACHYON_PORT}/api/v1/search?q=rust&page=1&per_page=20"
echo ""

echo "→ [4/4] Focused: GET /api/v1/metrics (large JSON ~60 data points)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${TACHYON_PORT}/api/v1/metrics"

kill -9 "$TACHYON_PID" 2>/dev/null || true
cleanup
sleep 1

# ── Stage 2: Axum ────────────────────────────────────────────────────────────
echo ""
echo "=================================================="
echo "=== STAGE 2: AXUM API BENCHMARK               ==="
echo "=================================================="
"$AXUM_BIN" >/dev/null 2>&1 &
AXUM_PID=$!
sleep 2

echo "→ [1/4] Mixed realistic API traffic (weighted distribution)"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} \
    -s benches/scripts/api_mixed.lua \
    ${BASE}:${AXUM_PORT} -- 0
echo ""

echo "→ [2/4] Focused: GET /api/v1/users/:id (path param + JSON response)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${AXUM_PORT}/api/v1/users/42"
echo ""

echo "→ [3/4] Focused: GET /api/v1/search?q=rust&page=1 (query params)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${AXUM_PORT}/api/v1/search?q=rust&page=1&per_page=20"
echo ""

echo "→ [4/4] Focused: GET /api/v1/metrics (large JSON ~60 data points)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${AXUM_PORT}/api/v1/metrics"

kill -9 "$AXUM_PID" 2>/dev/null || true
cleanup

echo ""
echo "=== API BENCHMARK DONE ==="
