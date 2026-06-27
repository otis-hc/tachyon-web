#!/usr/bin/env bash
# ============================================================
# Tachyon-Web vs Axum — Optimistic (Simple) Benchmark
#
# "Optimistic" means a single Hello World route with no
# extractors, no state, no JSON — pure routing overhead.
# This is the best-case ceiling for any framework.
# ============================================================
set -euo pipefail

THREADS=12
CONNECTIONS=400
DURATION=15s
BASE=http://127.0.0.1
TACHYON_PORT=8080
AXUM_PORT=8081

cleanup() {
    echo "Cleaning up ports..."
    fuser -k ${TACHYON_PORT}/tcp ${AXUM_PORT}/tcp >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

echo "=== BUILDING BENCHMARK SERVERS (bench profile) ==="
cargo bench --bench tachyon_server --bench axum_server --no-run

TACHYON_BIN=$(ls -t target/release/deps/tachyon_server-* 2>/dev/null | grep -v '\.d$' | head -n1)
AXUM_BIN=$(ls -t target/release/deps/axum_server-* 2>/dev/null | grep -v '\.d$' | head -n1)

# ── Stage 1: Tachyon ─────────────────────────────────────────────────────────
echo ""
echo "=================================================="
echo "=== STAGE 1: TACHYON-WEB BENCHMARK            ==="
echo "=================================================="
"$TACHYON_BIN" >/dev/null 2>&1 &
TACHYON_PID=$!
sleep 2

echo "→ [1/2] Plaintext GET /"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} ${BASE}:${TACHYON_PORT}/
echo ""

echo "→ [2/2] JSON GET /json"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} ${BASE}:${TACHYON_PORT}/json

kill -9 "$TACHYON_PID" 2>/dev/null || true
cleanup
sleep 1

# ── Stage 2: Axum ────────────────────────────────────────────────────────────
echo ""
echo "=================================================="
echo "=== STAGE 2: AXUM BENCHMARK                   ==="
echo "=================================================="
"$AXUM_BIN" >/dev/null 2>&1 &
AXUM_PID=$!
sleep 2

echo "→ [1/2] Plaintext GET /"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} ${BASE}:${AXUM_PORT}/
echo ""

echo "→ [2/2] JSON GET /json"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} ${BASE}:${AXUM_PORT}/json

kill -9 "$AXUM_PID" 2>/dev/null || true
cleanup

echo ""
echo "=== BENCHMARK DONE ==="
