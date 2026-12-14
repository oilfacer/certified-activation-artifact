#!/usr/bin/env bash
# reproduce_tables.sh — PVLDB Vol. 20 EA&B Artifact Driver
# Supports:
#   --from-json   Offline --selftest, JSON->TeX byte-for-byte parity, LaTeX build, zero-LLM & SHA-256 checks
#   --live-smoke  Ephemeral paper-a-smoke-* container checks (0 residual containers/DBs)
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
ART="$(cd "$(dirname "$0")" && pwd)"
PAPER_DIR="$(cd "$ART/.." && pwd)"
STAGE_DIR=""
LIVE_MODE=0

cleanup() {
  if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
  if [[ "$LIVE_MODE" -eq 1 ]] && command -v docker >/dev/null 2>&1; then
    local ids
    ids="$(docker ps -aq --filter name=paper-a-smoke- || true)"
    if [[ -n "$ids" ]]; then
      echo "$ids" | xargs -r docker rm -fv >/dev/null 2>&1 || true
    fi
  fi
}
trap cleanup EXIT INT TERM

usage() {
  cat <<'EOF'
Usage: reproduce_tables.sh [--from-json | --live-smoke]

Modes:
  --from-json   Run all offline --selftest checks, regenerate numbers/figures
                from artifact/data/ into a staging dir, verify byte-for-byte
                parity with parent manuscript (when present), run build.sh --clean,
                audit zero-LLM compliance, and verify SHA256SUMS.
  --live-smoke  Launch ephemeral paper-a-smoke-* Docker containers from pinned
                local images, run CertifyPass live checks (MySQL 9.7.4 +
                MariaDB 12.3.3), Role B-1 (Bug#37308710) & Role B-2
                (Bug#35634714) via eval_bug_recovery.py (--no-write), and
                DuckDB 1.5.6 check, removing all containers/DBs on exit.
EOF
}

run_from_json() {
  echo "=== [1/4] Running --selftest on all artifact scripts ==="
  for s in \
    docker_pins.py \
    certify_pass_v4.py \
    witness_repair_v4.py \
    eval_bug_recovery.py \
    eval_mariadb_lts_bugs.py \
    probe_bugs.py \
    build_real_fuzzer_summary.py \
    audit_dqp_full_switches.py \
    validate_trace_and_overhead.py \
    validate_gcov_heldout.py \
    audit_dqp_multitable_control.py \
    eval_strong_baselines.py \
    freeze_real_workload_corpus.py \
    eval_real_workload_probe.py \
    eval_ci_gating.py \
    gen_numbers_v4.py \
    gen_figures_v4.py \
    audit_zero_llm.py
  do
    echo "-> $s --selftest"
    python3 "$ART/scripts/$s" --selftest
  done

  echo "=== [2/4] Regenerating numbers & figures from artifact/data/ ==="
  STAGE_DIR="$ART/.staging_$$"
  mkdir -p "$STAGE_DIR/figures"
  python3 "$ART/scripts/gen_numbers_v4.py" \
    --data-dir "$ART/data" \
    --integ-dir "$ART/data" \
    --out "$STAGE_DIR/numbers_v4.tex"
  python3 "$ART/scripts/gen_figures_v4.py" \
    --data-dir "$ART/data" \
    --fig-dir "$STAGE_DIR/figures"

  if [[ -f "$PAPER_DIR/numbers_v4.tex" && -d "$PAPER_DIR/figures" ]]; then
    diff -u "$PAPER_DIR/numbers_v4.tex" "$STAGE_DIR/numbers_v4.tex"
    for f in fig_case.tex fig_visibility.tex fig_repair.tex; do
      diff -u "$PAPER_DIR/figures/$f" "$STAGE_DIR/figures/$f"
    done
    echo "Byte-for-byte parity check: PASS (numbers_v4.tex + 3 figures)"
  else
    mkdir -p "$ART/out/figures"
    cp "$STAGE_DIR/numbers_v4.tex" "$ART/out/numbers_v4.tex"
    cp "$STAGE_DIR/figures/"* "$ART/out/figures/"
    echo "Standalone artifact mode (no parent TeX tree): wrote outputs to $ART/out/"
  fi
  rm -rf "$STAGE_DIR"
  STAGE_DIR=""

  echo "=== [3/4] Building manuscript via build.sh --clean ==="
  if [[ -x "$PAPER_DIR/build.sh" && -f "$PAPER_DIR/main.tex" ]]; then
    local build_out
    build_out="$(bash "$PAPER_DIR/build.sh" --clean)"
    echo "$build_out"
    echo "$build_out" | grep -q "Build PASS:"
    echo "$build_out" | grep -q "warnings=0 overfull=0 leaks=0"
    python3 - "$build_out" "$PAPER_DIR/main.blg" <<'PY'
import re, sys
from pathlib import Path
out = sys.argv[1]
blg = Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
m = re.search(r"body_pages=([0-9.]+)", out)
assert m, f"Missing body_pages in: {out}"
bp = float(m.group(1))
assert 11.50 <= bp <= 12.00, f"body_pages={bp} out of [11.50, 12.00]"
assert "warning$ -- 0" in blg, "Expected warning$ -- 0 in main.blg"
print(f"Manuscript build invariants verified: body_pages={bp:.2f}, bibtex_warnings=0")
PY
  else
    echo "Standalone artifact mode: skipping parent build.sh"
  fi

  echo "=== [4/4] Zero-LLM check & SHA256SUMS verification ==="
  python3 "$ART/scripts/audit_zero_llm.py" --check
  if [[ -f "$ART/SHA256SUMS" ]]; then
    (cd "$ART" && sha256sum -c SHA256SUMS >/dev/null)
    echo "SHA256SUMS verification: PASS ($(wc -l < "$ART/SHA256SUMS") files)"
  else
    echo "SHA256SUMS not yet generated; skipping checksum verification."
  fi
  echo "=== --from-json COMPLETE: PASS ==="
}

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

wait_tcp_db() {
  local host="$1" port="$2" pw="$3" label="$4"
  python3 - "$host" "$port" "$pw" "$label" <<'PY'
import pymysql, sys, time
host, port, pw, label = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
deadline = time.time() + 90
last = None
while time.time() < deadline:
    try:
        conn = pymysql.connect(host=host, port=port, user="root", password=pw,
                               charset="utf8mb4", autocommit=True, connect_timeout=3)
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            assert cur.fetchone()[0] == 1
        conn.close()
        print(f"Ready: {label} ({host}:{port})")
        sys.exit(0)
    except Exception as exc:
        last = exc
        time.sleep(0.5)
raise SystemExit(f"Timeout waiting for {label} ({host}:{port}): {last}")
PY
}

run_live_smoke() {
  LIVE_MODE=1
  echo "=== [1/4] Launching ephemeral paper-a-smoke-* containers (pinned @sha256 digests) ==="
  local port_my port_md c_my c_md img_my img_md
  port_my="$(free_port)"
  port_md="$(free_port)"
  c_my="paper-a-smoke-mysql974-$$"
  c_md="paper-a-smoke-mdb1233-$$"
  img_my="$(python3 "$ART/scripts/docker_pins.py" --resolve mysql:9.7.4)"
  img_md="$(python3 "$ART/scripts/docker_pins.py" --resolve mariadb:12.3.3)"
  echo "  MySQL 9.7.4 pinned ref:   $img_my"
  echo "  MariaDB 12.3.3 pinned ref: $img_md"

  docker run -d --name "$c_my" \
    -e MYSQL_ALLOW_EMPTY_PASSWORD=1 \
    -p "127.0.0.1:${port_my}:3306" \
    "$img_my" --innodb-use-native-aio=0 >/dev/null

  docker run -d --name "$c_md" \
    -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1 \
    -p "127.0.0.1:${port_md}:3306" \
    "$img_md" --performance-schema=ON >/dev/null

  wait_tcp_db "127.0.0.1" "$port_my" "" "$c_my"
  wait_tcp_db "127.0.0.1" "$port_md" "" "$c_md"

  echo "=== [2/4] CertifyPass live smoke (MySQL 9.7.4 & MariaDB 12.3.3) ==="
  local out_my out_md
  out_my="$(python3 "$ART/scripts/certify_pass_v4.py" \
    --engines mysql974 --host 127.0.0.1 --port "$port_my" --password "" \
    --container "$c_my" --cells R04:base,R03:order1 --repeats 1 --leak-audit --json)"
  python3 - "$out_my" <<'PY'
import json, sys
p = json.loads(sys.argv[1])
assert p["witness_selfcheck"]["ok"] is True, p["witness_selfcheck"]
c0, c1 = p["cells"]
assert c0["cell_id"].startswith("mysql974-R04-base"), c0
assert c0["verdict"] == "CERTIFIED" and c0["reason_code"] == "DIRECT_WITNESS", c0
assert c1["cell_id"].startswith("mysql974-R03-order1"), c1
assert c1["verdict"] == "REFUTED" and c1["reason_code"] == "BLOCKED", c1
lk = p["leak_audit"]
assert lk["legacy_r04_count"] >= 1 and lk["clean_r04_count"] == 0, lk
assert p["residual_dbs"] == [], p["residual_dbs"]
print(f"MySQL 9.7.4 smoke PASS: R04:base={c0['verdict']}/{c0['reason_code']}, R03:order1={c1['verdict']}/{c1['reason_code']}, leak={lk['legacy_r04_count']}->{lk['clean_r04_count']}, residual_dbs=0")
PY

  out_md="$(python3 "$ART/scripts/certify_pass_v4.py" \
    --engines mariadb1233 --host 127.0.0.1 --port "$port_md" --password "" \
    --container "$c_md" --cells R04:base --repeats 1 --leak-audit --json)"
  python3 - "$out_md" <<'PY'
import json, sys
p = json.loads(sys.argv[1])
assert p["witness_selfcheck"]["ok"] is True, p["witness_selfcheck"]
c0 = p["cells"][0]
assert c0["cell_id"].startswith("mariadb1233-R04-base"), c0
assert c0["verdict"] == "CERTIFIED" and c0["reason_code"] == "DIRECT_WITNESS", c0
lk = p["leak_audit"]
assert lk["clean_r04_count"] == 0, lk
assert p["residual_dbs"] == [], p["residual_dbs"]
print(f"MariaDB 12.3.3 smoke PASS: R04:base={c0['verdict']}/{c0['reason_code']}, clean_leak={lk['clean_r04_count']}, residual_dbs=0")
PY

  docker rm -fv "$c_my" "$c_md" >/dev/null

  echo "=== [3/4] Role B-1 (Bug#37308710) & Role B-2 (Bug#35634714) live smoke ==="
  python3 "$ART/scripts/eval_bug_recovery.py" \
    --role b1 --bug 37308710 --no-write --smoke-prefix paper-a-smoke-

  python3 "$ART/scripts/eval_bug_recovery.py" \
    --verify-b2 --bug 35634714 --smoke-prefix paper-a-smoke-

  echo "=== [4/4] DuckDB 1.5.6 in-memory smoke & container hygiene check ==="
  python3 -c 'import duckdb; assert duckdb.__version__ == "1.5.6"; c = duckdb.connect(":memory:"); assert c.execute("SELECT 42").fetchone() == (42,); print("DuckDB 1.5.6 smoke: PASS")'

  cleanup
  local left
  left="$(docker ps -a --filter name=paper-a- --format '{{.Names}}' || true)"
  if [[ -n "$left" ]]; then
    echo "FAIL: residual paper-a-* containers detected: $left" >&2
    exit 1
  fi
  echo "Container hygiene check: 0 residual paper-a-* containers"
  echo "=== --live-smoke COMPLETE: PASS ==="
}

MODE="${1:---from-json}"
case "$MODE" in
  --from-json)
    run_from_json
    ;;
  --live-smoke)
    run_live_smoke
    ;;
  -h|--help)
    usage
    ;;
  *)
    echo "Unknown option: $MODE" >&2
    usage >&2
    exit 2
    ;;
esac
