#!/usr/bin/env bash
# ============================================================
# Tachyon-Web vs Axum — Static File Serving Benchmark
#
# Tests both frameworks serving preloaded in-memory files.
# Both use identical zero-I/O memory serving so the only
# difference is framework + routing overhead.
#
# Traffic: mixed HTML/CSS/JS/PNG via benches/scripts/static_mixed.lua
# ============================================================
set -euo pipefail

THREADS=12
CONNECTIONS=400
DURATION=30s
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
echo "=== BUILDING STATIC BENCHMARK SERVERS (bench profile) ==="
cargo bench --bench tachyon_static --bench axum_static --no-run

# Resolve binary paths at build time (avoids glob races at runtime)
TACHYON_BIN=$(ls -t target/release/deps/tachyon_static-* 2>/dev/null | grep -v '\.d$' | head -n1)
AXUM_BIN=$(ls -t target/release/deps/axum_static-* 2>/dev/null | grep -v '\.d$' | head -n1)

# ── Stage 1: Tachyon ─────────────────────────────────────────────────────────
echo ""
echo "=================================================="
echo "=== STAGE 1: TACHYON-WEB STATIC BENCHMARK     ==="
echo "=================================================="
"$TACHYON_BIN" >/dev/null 2>&1 &
TACHYON_PID=$!
sleep 2

echo "→ [1/3] Mixed traffic (HTML 40% / JS 25% / CSS 20% / PNG 15%)"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} \
    -s benches/scripts/static_mixed.lua \
    ${BASE}:${TACHYON_PORT} -- 0
echo ""

echo "→ [2/3] Focused: HTML page (5KB + CSP header)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${TACHYON_PORT}/index.html"
echo ""

echo "→ [3/3] Focused: Binary image (80KB PNG)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${TACHYON_PORT}/logo.png"

kill -9 "$TACHYON_PID" 2>/dev/null || true
cleanup
sleep 1

# ── Stage 2: Axum ────────────────────────────────────────────────────────────
echo ""
echo "=================================================="
echo "=== STAGE 2: AXUM STATIC BENCHMARK            ==="
echo "=================================================="
"$AXUM_BIN" >/dev/null 2>&1 &
AXUM_PID=$!
sleep 2

echo "→ [1/3] Mixed traffic (HTML 40% / JS 25% / CSS 20% / PNG 15%)"
wrk -t${THREADS} -c${CONNECTIONS} -d${DURATION} \
    -s benches/scripts/static_mixed.lua \
    ${BASE}:${AXUM_PORT} -- 0
echo ""

echo "→ [2/3] Focused: HTML page (5KB + CSP header)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${AXUM_PORT}/index.html"
echo ""

echo "→ [3/3] Focused: Binary image (80KB PNG)"
wrk -t${THREADS} -c${CONNECTIONS} -d15s \
    "${BASE}:${AXUM_PORT}/logo.png"

kill -9 "$AXUM_PID" 2>/dev/null || true
cleanup

echo ""
echo "=== STATIC BENCHMARK DONE ==="
