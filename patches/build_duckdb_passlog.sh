#!/usr/bin/env bash
# Standalone build script for the instrumented DuckDB v1.5.6 CLI (`duckdb-passlog`).
# The only modification relative to upstream DuckDB v1.5.6 (commit 069cc9f9b5be802405797faecc284961b07c70ef)
# is the read-only Optimizer::RunOptimizer pass-log probe in patches/duckdb-passlog.patch.
set -euo pipefail

PATCH_DIR="$(cd "$(dirname "$0")" && pwd)"
ART_ROOT="$(cd "$PATCH_DIR/.." && pwd)"
PATCH_FILE="$PATCH_DIR/duckdb-passlog.patch"

TARGET_TAG="v1.5.6"
TARGET_COMMIT="069cc9f9b5be802405797faecc284961b07c70ef"

SRC_DIR="${DUCKDB_SRC_DIR:-$ART_ROOT/out/duckdb-build/src}"
BUILD_DIR="${DUCKDB_BUILD_DIR:-$ART_ROOT/out/duckdb-build/build}"
OUT_BIN="${DUCKDB_OUT_BIN:-$ART_ROOT/out/duckdb-passlog}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 8)}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --src-dir)
      SRC_DIR="$2"; shift 2 ;;
    --build-dir)
      BUILD_DIR="$2"; shift 2 ;;
    --out-bin)
      OUT_BIN="$2"; shift 2 ;;
    --jobs)
      JOBS="$2"; shift 2 ;;
    -h|--help)
      cat <<'EOF'
Usage: build_duckdb_passlog.sh [--src-dir DIR] [--build-dir DIR] [--out-bin PATH] [--jobs N]

Clones (or reuses) upstream DuckDB v1.5.6 (commit 069cc9f9b5be802405797faecc284961b07c70ef),
applies patches/duckdb-passlog.patch idempotently, and builds the duckdb-passlog CLI.
EOF
      exit 0 ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2 ;;
  esac
done

mkdir -p "$(dirname "$SRC_DIR")" "$BUILD_DIR" "$(dirname "$OUT_BIN")"

if [[ ! -d "$SRC_DIR/.git" ]]; then
  echo "[build] cloning DuckDB $TARGET_TAG into $SRC_DIR"
  git clone --depth 1 --branch "$TARGET_TAG" https://github.com/duckdb/duckdb.git "$SRC_DIR"
fi

actual_commit="$(git -C "$SRC_DIR" rev-parse HEAD)"
if [[ "$actual_commit" != "$TARGET_COMMIT" ]]; then
  echo "ERROR: expected DuckDB $TARGET_TAG commit $TARGET_COMMIT, got $actual_commit" >&2
  exit 1
fi

if ! grep -q "struct PassLog" "$SRC_DIR/src/optimizer/optimizer.cpp"; then
  echo "[build] applying $PATCH_FILE"
  git -C "$SRC_DIR" apply "$PATCH_FILE"
else
  echo "[build] patch already applied"
fi

if [[ ! -f "$BUILD_DIR/build.ninja" ]]; then
  echo "[build] configuring CMake (Release)"
  cmake -G Ninja -S "$SRC_DIR" -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_UNITTESTS=OFF \
    -DBUILD_BENCHMARKS=OFF \
    -DBUILD_SHELL=ON \
    -DOVERRIDE_GIT_DESCRIBE="$TARGET_TAG"
fi

echo "[build] compiling duckdb (-j $JOBS)"
cmake --build "$BUILD_DIR" -j "$JOBS" --target duckdb

cp "$BUILD_DIR/duckdb" "$OUT_BIN"
chmod +x "$OUT_BIN"
echo "[build] ok: $OUT_BIN ($("$OUT_BIN" --version))"
