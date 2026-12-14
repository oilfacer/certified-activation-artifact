#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deduplicated stratified 25-switch + full-hint SQLancer DQP audit on MySQL 9.7.1.

Audits ALL 25 switches from ``MySQLSetGenerator.getAllOptimizer()`` AND all logged
``/*+ ... */`` optimizer-hint variants across genuinely deduplicated distinct queries
from all 19 archived DQP logs (``raw_inputs/62_rq7_oracle_reach/dqp_logs.tar.gz``) in a
fresh ephemeral ``paper-a-smoke-dqp-*`` container (never touching existing containers).

Sampling 20 genuinely distinct non-hint SELECT queries per log (up to 380 distinct
queries) eliminates the 10x duplicate-query bias caused by SQLancer DQP logging 75
identical query lines per check without recording ``SET optimizer_switch``.

Zero LLM calls and zero forbidden network imports (no ``socket`` / HTTP clients).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import docker_pins

try:
    import pymysql
except Exception:  # pragma: no cover - --selftest runs without pymysql
    pymysql = None

ARTIFACT_ROOT = _SCRIPTS_DIR.parent
REPO_ROOT = ARTIFACT_ROOT.parent.parent
DEFAULT_TAR = ARTIFACT_ROOT / "raw_inputs" / "62_rq7_oracle_reach" / "dqp_logs.tar.gz"
DEFAULT_OUT = ARTIFACT_ROOT / "data" / "dqp_full_switch_audit.json"
DEFAULT_WORK_OUT = REPO_ROOT / "paper_a_v4_work" / "data" / "dqp_full_switch_audit.json"

MYSQL_IMAGE = "mysql:9.7.1"
DB_NAME = "paper_a_rev_dqp"
TRACE_MEM = 1048576
PER_LOG_DISTINCT = 20
MAX_QUERIES = 380

# Exact 25 switches from SQLancer 2.0.0 MySQLSetGenerator.getAllOptimizer()
SUBQUERY_DERIVED_8 = (
    "subquery_to_derived",
    "semijoin",
    "materialization",
    "derived_merge",
    "derived_condition_pushdown",
    "loosescan",
    "firstmatch",
    "duplicateweedout",
)
SUBQUERY_COST_1 = ("subquery_materialization_cost_based",)
SINGLE_BLOCK_16 = (
    "index_merge",
    "index_merge_union",
    "index_merge_sort_union",
    "index_merge_intersection",
    "engine_condition_pushdown",
    "index_condition_pushdown",
    "mrr",
    "mrr_cost_based",
    "block_nested_loop",
    "batched_key_access",
    "use_index_extensions",
    "condition_fanout_filter",
    "use_invisible_indexes",
    "skip_scan",
    "hash_join",
    "prefer_ordering_index",
)
ALL_DQP_SWITCHES_25 = tuple(
    list(SUBQUERY_DERIVED_8) + list(SUBQUERY_COST_1) + list(SINGLE_BLOCK_16)
)

OPT_KINDS = ("SELECT", "UPDATE", "DELETE", "REPLACE", "INSERT", "WITH", "TABLE", "VALUES")
TIME_TAIL = re.compile(r"\s*--\s*-?\d+\s*ms;?\s*$")
SET_GLOBAL = re.compile(r"^\s*SET\s+GLOBAL\s+", re.I)
TREE_COST_RE = re.compile(r"\s*\([^)]*\bcost=[^)]*\)\s*")
HINT_TOKEN_RE = re.compile(r"/\*\+\s*([A-Za-z_][A-Za-z0-9_]*)", re.I)


# ---------------------------------------------------------------------------
# Log parsing, syntax feature checks & plan/result normalization
# ---------------------------------------------------------------------------
def stmt_kind(sql: str) -> str:
    m = re.match(r"\s*(\w+)", sql)
    return m.group(1).upper() if m else ""


def invokes_optimizer(sql: str) -> bool:
    k = stmt_kind(sql)
    if k not in OPT_KINDS:
        return False
    if k in ("INSERT", "REPLACE") and not re.search(r"\bSELECT\b", sql, re.I):
        return False
    if re.search(r"\binformation_schema\b", sql, re.I):
        return False
    return True


def parse_log_text(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("--"):
            continue
        s = TIME_TAIL.sub("", line).strip().rstrip(";").strip()
        if s:
            out.append(s)
    return out


def extract_hint_token(sql: str) -> str:
    m = HINT_TOKEN_RE.search(sql or "")
    return m.group(1).upper() if m else "UNKNOWN"


def has_real_table_subquery(sql: str) -> bool:
    for m in re.finditer(r"\(\s*SELECT\b", sql, re.I):
        depth, i = 0, m.start()
        while i < len(sql):
            if sql[i] == "(":
                depth += 1
            elif sql[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = sql[m.start():i + 1]
        if re.search(r"\bFROM\b", body, re.I):
            return True
    return False


def has_const_exists(sql: str) -> bool:
    return bool(re.search(r"\bEXISTS\s*\(\s*SELECT\b", sql, re.I)) and not has_real_table_subquery(sql)


def norm_traditional_plan(rows: list[tuple[Any, ...]]) -> str:
    norm_lines: list[str] = []
    for r in rows:
        vals = list(r)
        if len(vals) >= 12:
            vals[9] = "_"   # volatile estimated rows
            vals[10] = "_"  # volatile filtered%
        norm_lines.append("|".join("" if v is None else str(v).strip() for v in vals))
    return "\n".join(norm_lines)


def norm_tree_plan(rows: list[tuple[Any, ...]]) -> str:
    text = "\n".join(str(r[0]) for r in rows if r and r[0] is not None)
    lines = []
    for ln in text.splitlines():
        cleaned = TREE_COST_RE.sub(" ", ln).rstrip()
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if cleaned:
            lines.append(cleaned)
    return "\n".join(lines)


def multiset_hash(rows: list[tuple[Any, ...]]) -> str:
    strs = sorted("|".join("NULL" if v is None else str(v) for v in r) for r in rows)
    payload = "\n".join(strs).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Trace signal extraction & 8 calibrated detectors (standalone mirror of E53)
# ---------------------------------------------------------------------------
S2D_PAIRS = {
    ("scalar subquery", "derived table"),
    ("IN (SELECT)", "joined derived table"),
    ("grouped subquery", "subquery over grouped derived table"),
}
SJ_TO = {"semijoin", "antijoin"}
STRATEGY_NAME = {
    "loosescan": ("LooseScan",),
    "firstmatch": ("FirstMatch",),
    "duplicateweedout": ("DuplicatesWeedout", "DuplicateWeedout"),
}
MAT_STRATEGY = (
    "MaterializeLookup",
    "MaterializeScan",
    "SJ-Materialization",
    "SJ-Materialization-Scan",
)


def _walk_dicts(obj: Any, fn) -> None:
    if isinstance(obj, dict):
        fn(obj)
        for v in obj.values():
            _walk_dicts(v, fn)
    elif isinstance(obj, list):
        for v in obj:
            _walk_dicts(v, fn)


def collect_signals(trace: Any) -> dict[str, Any]:
    sig: dict[str, Any] = {
        "transform": [],
        "derived": [],
        "dcp": [],
        "sj_choice": [],
        "sj_final": [],
        "semijoin_obj": 0,
        "mat_decision": [],
    }

    def visit(d: dict[str, Any]) -> None:
        t = d.get("transformation")
        if isinstance(t, dict) and ("from" in t or "to" in t):
            sig["transform"].append({
                "from": t.get("from"),
                "to": t.get("to"),
                "chosen": t.get("chosen"),
                "possible": t.get("possible"),
                "cause": t.get("cause"),
                "converted_to_semi_join": t.get("converted_to_semi_join"),
            })
        if "transformation_to_semi_join" in d:
            sig["semijoin_obj"] += 1
        dv = d.get("derived")
        if isinstance(dv, dict):
            algo = dv.get("algorithm")
            if algo is None:
                algo = (
                    "merged" if dv.get("merged")
                    else ("materialized" if dv.get("materialized") else None)
                )
            sig["derived"].append({"table": dv.get("table"), "algorithm": algo})
        cp = d.get("condition_pushdown_to_derived")
        if isinstance(cp, dict):
            pushed = []
            for qb in cp.get("pushdown_to_query_blocks") or []:
                if isinstance(qb, dict):
                    pushed.append({
                        "where": qb.get("pushed_where_condition"),
                        "having": qb.get("pushed_having_condition"),
                    })
            sig["dcp"].append({
                "condition_to_push": cp.get("condition_to_push"),
                "original_condition": cp.get("original_condition"),
                "remaining_condition": cp.get("remaining_condition"),
                "pushed": pushed,
            })
        sc = d.get("semijoin_strategy_choice")
        if isinstance(sc, list):
            for e in sc:
                if not isinstance(e, dict):
                    continue
                name = e.get("strategy") or e.get("chosen_strategy")
                if name:
                    sig["sj_choice"].append({
                        "strategy": name,
                        "chosen": e.get("chosen"),
                        "cause": e.get("cause"),
                        "choice": e.get("choice"),
                    })
                if e.get("chosen_strategy"):
                    sig["sj_final"].append(e["chosen_strategy"])
        for k in ("final_semijoin_strategy", "semi_join_strategy"):
            v = d.get(k)
            if isinstance(v, str):
                sig["sj_final"].append(v)
        md = d.get("subq_mat_decision")
        if isinstance(md, dict):
            sig["mat_decision"].append({"chosen": md.get("chosen")})

    _walk_dicts(trace, visit)
    return sig


def detect_switch_trace(sw: str, sig: dict[str, Any]) -> str:
    if sw == "subquery_to_derived":
        for t in sig["transform"]:
            if (t["from"], t["to"]) in S2D_PAIRS:
                return "TRACE_APPLIED"
        return "TRACE_ABSENT"
    if sw == "semijoin":
        for t in sig["transform"]:
            if t["to"] in SJ_TO:
                return "TRACE_REJECTED" if t["chosen"] is False else "TRACE_APPLIED"
        if sig["semijoin_obj"]:
            return "TRACE_REJECTED"
        return "TRACE_ABSENT"
    if sw == "materialization":
        considered = False
        for t in sig["transform"]:
            if t["to"] == "materialization":
                considered = True
                if t["possible"] is False:
                    return "TRACE_REJECTED"
                if t["chosen"] is True:
                    return "TRACE_APPLIED"
        if any(s in MAT_STRATEGY for s in sig["sj_final"]):
            return "TRACE_APPLIED"
        if any(m["chosen"] is True for m in sig["mat_decision"]):
            return "TRACE_APPLIED"
        if considered or sig["mat_decision"]:
            return "TRACE_REJECTED"
        return "TRACE_ABSENT"
    if sw == "derived_merge":
        algos = [d["algorithm"] for d in sig["derived"]]
        if "merged" in algos:
            return "TRACE_APPLIED"
        if "materialized" in algos:
            return "TRACE_REJECTED"
        return "TRACE_ABSENT"
    if sw == "derived_condition_pushdown":
        if not sig["dcp"]:
            return "TRACE_ABSENT"
        for c in sig["dcp"]:
            for p in c["pushed"]:
                if p["where"] or p["having"]:
                    return "TRACE_APPLIED"
        return "TRACE_REJECTED"
    if sw in STRATEGY_NAME:
        names = STRATEGY_NAME[sw]
        if any(s in names for s in sig["sj_final"]):
            return "TRACE_APPLIED"
        if any(c["strategy"] in names for c in sig["sj_choice"]):
            return "TRACE_REJECTED"
        return "TRACE_ABSENT"
    return "UNSUPPORTED"


# ---------------------------------------------------------------------------
# Ephemeral MySQL 9.7.1 container management (strictly paper-a-smoke-dqp-*)
# ---------------------------------------------------------------------------
def start_mysql_container(image: str = MYSQL_IMAGE, timeout_s: int = 90) -> tuple[str, int]:
    run_image = docker_pins.resolve_image(image)
    cname = f"paper-a-smoke-dqp-mysql971-{os.getpid()}"
    subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
    res = subprocess.run(
        [
            "docker", "run", "-d", "--name", cname,
            "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=1",
            "-p", "127.0.0.1::3306",
            run_image, "--innodb-use-native-aio=0",
        ],
        capture_output=True, text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Failed to start {cname}: {(res.stderr or res.stdout).strip()}")

    port_res = subprocess.run(
        ["docker", "port", cname, "3306/tcp"], capture_output=True, text=True
    )
    if port_res.returncode != 0 or ":" not in port_res.stdout:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
        raise RuntimeError(f"Failed to get port for {cname}: {port_res.stderr}")
    port = int(port_res.stdout.strip().splitlines()[0].rsplit(":", 1)[1])

    deadline = time.time() + timeout_s
    last_err = ""
    while time.time() < deadline:
        try:
            conn = pymysql.connect(
                host="127.0.0.1", port=port, user="root", password="",
                charset="utf8mb4", autocommit=True, connect_timeout=3,
            )
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                assert cur.fetchone()[0] == 1
            conn.close()
            return cname, port
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.5)

    subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
    raise RuntimeError(f"Timeout waiting for {cname} ({port}): {last_err}")


def stop_mysql_container(cname: str) -> None:
    if cname:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)


# ---------------------------------------------------------------------------
# Live DQP deduplicated 25-switch + full-hint execution
# ---------------------------------------------------------------------------
def parse_optimizer_switch(raw: str) -> dict[str, str]:
    out = {}
    for item in str(raw or "").split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            out[k.strip().lower()] = v.strip().lower()
    return out


def extract_dqp_logs(tar_path: Path, dest_dir: Path) -> list[Path]:
    extracted: list[Path] = []
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            name = member.name
            base = os.path.basename(name)
            if "/DQP/" not in f"/{name}" or not base.endswith("-cur.log") or base.startswith("._"):
                continue
            out_file = dest_dir / base
            fobj = tf.extractfile(member)
            if fobj is not None:
                out_file.write_bytes(fobj.read())
                extracted.append(out_file)
    return sorted(extracted)


def collect_distinct_queries_with_hints(
    stmts: list[str], limit_distinct: int
) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """Return (ddl_dml_setup_stmts, [(distinct_base_select, [hint_variants])]).

    SQLancer DQP writes all DDL/DML setup statements at the start of the log before
    any query-checking block, and then executes each base SELECT followed by its ~32
    ``/*+ ... */`` hint variants and 75 unlogged switch copies.
    """
    setup_stmts: list[str] = []
    seen_queries: set[str] = set()
    query_bundles: list[tuple[str, list[str]]] = []

    i = 0
    n = len(stmts)
    while i < n:
        raw = stmts[i]
        if re.match(r"^\s*(DROP|CREATE)\s+DATABASE\b|^\s*USE\b", raw, re.I):
            i += 1
            continue
        sql = SET_GLOBAL.sub("SET SESSION ", raw) if SET_GLOBAL.match(raw) else raw
        if not invokes_optimizer(sql):
            # Only keep DDL/DML before we've collected all distinct queries
            if len(query_bundles) < limit_distinct:
                setup_stmts.append(sql)
            i += 1
            continue

        if stmt_kind(sql) != "SELECT":
            if len(query_bundles) < limit_distinct:
                setup_stmts.append(sql)
            i += 1
            continue

        if "/*+" in sql:
            i += 1
            continue

        if sql in seen_queries:
            i += 1
            continue

        if len(query_bundles) >= limit_distinct:
            i += 1
            continue

        seen_queries.add(sql)
        hints: list[str] = []
        seen_hints: set[str] = set()
        j = i + 1
        while j < n:
            nxt = stmts[j]
            if re.match(r"^\s*(DROP|CREATE)\s+DATABASE\b|^\s*USE\b", nxt, re.I):
                j += 1
                continue
            if not invokes_optimizer(nxt):
                break
            if "/*+" in nxt and stmt_kind(nxt) == "SELECT":
                if nxt not in seen_hints:
                    seen_hints.add(nxt)
                    hints.append(nxt)
                j += 1
            else:
                break
        query_bundles.append((sql, hints))
        i = j

    return setup_stmts, query_bundles


def run_single_arm(cur, sql: str, want_trace: bool, exec_query: bool = True) -> dict[str, Any]:
    res: dict[str, Any] = {
        "ok": False, "trad": "", "tree": "", "res_hash": "",
        "trace_status": "SKIPPED", "sig": None,
    }
    try:
        cur.execute(f"EXPLAIN FORMAT=TRADITIONAL {sql}")
        res["trad"] = norm_traditional_plan(cur.fetchall())
        cur.execute(f"EXPLAIN FORMAT=TREE {sql}")
        res["tree"] = norm_tree_plan(cur.fetchall())
        if exec_query:
            if want_trace:
                cur.execute(f"SET SESSION optimizer_trace_max_mem_size={TRACE_MEM}")
                cur.execute("SET SESSION optimizer_trace='enabled=on'")
            else:
                cur.execute("SET SESSION optimizer_trace='enabled=off'")
            cur.execute(sql)
            rows = cur.fetchall()
            res["res_hash"] = multiset_hash(rows)
            if want_trace:
                cur.execute(
                    "SELECT trace, MISSING_BYTES_BEYOND_MAX_MEM_SIZE "
                    "FROM information_schema.OPTIMIZER_TRACE"
                )
                trows = cur.fetchall()
                if not trows or not trows[0][0]:
                    res["trace_status"] = "TRACE_EMPTY"
                elif int(trows[0][1] or 0) > 0:
                    res["trace_status"] = "TRACE_TRUNCATED"
                else:
                    res["sig"] = collect_signals(json.loads(trows[0][0]))
                    res["trace_status"] = "OK"
        res["ok"] = True
    except Exception as exc:
        res["error"] = str(exc)[:180]
    return res


def stratum_summary(
    switches: list[str], per_switch: dict[str, dict[str, Any]], include_trace: bool = False
) -> dict[str, Any]:
    pairs_valid = sum(per_switch[s]["pairs_valid"] for s in switches)
    plan_changed = sum(per_switch[s]["any_plan_changed"] for s in switches)
    trad_changed = sum(per_switch[s]["trad_plan_changed"] for s in switches)
    tree_changed = sum(per_switch[s]["tree_plan_changed"] for s in switches)
    plan_unchanged = pairs_valid - plan_changed
    res_diffs = sum(per_switch[s]["result_diffs"] for s in switches)
    out: dict[str, Any] = {
        "switches_count": len(switches),
        "switches": switches,
        "pairs_valid": pairs_valid,
        "plan_changed": plan_changed,
        "plan_unchanged": plan_unchanged,
        "trad_plan_changed": trad_changed,
        "tree_plan_changed": tree_changed,
        "plan_changed_rate": round(plan_changed / pairs_valid, 4) if pairs_valid else 0.0,
        "plan_unchanged_rate": round(plan_unchanged / pairs_valid, 4) if pairs_valid else 0.0,
        "result_diffs": res_diffs,
        "switches_100pct_plan_unchanged": sum(
            1 for s in switches if per_switch[s]["pairs_valid"] > 0 and per_switch[s]["any_plan_changed"] == 0
        ),
        "active_switches_count": sum(1 for s in switches if per_switch[s]["any_plan_changed"] > 0),
    }
    if include_trace:
        tvac = sum(per_switch[s]["trace_vacuous"] for s in switches)
        tact = sum(per_switch[s]["trace_activated"] for s in switches)
        tcons = sum(per_switch[s]["trace_considered_only"] for s in switches)
        tvalid = tvac + tact + tcons
        out["trace_pairs_valid"] = tvalid
        out["trace_vacuous"] = tvac
        out["trace_activated"] = tact
        out["trace_considered_only"] = tcons
        out["trace_vacuity_rate"] = round(tvac / tvalid, 4) if tvalid else 0.0
        out["switches_100pct_trace_vacuous"] = sum(
            1 for s in switches
            if per_switch[s]["trace_pairs_valid"] > 0 and per_switch[s]["trace_vacuous"] == per_switch[s]["trace_pairs_valid"]
        )
    return out


def run_live_audit(tar_path: Path) -> dict[str, Any]:
    if pymysql is None:
        raise RuntimeError("pymysql is required for --run")
    assert len(ALL_DQP_SWITCHES_25) == 25 and len(set(ALL_DQP_SWITCHES_25)) == 25

    t0 = time.perf_counter()
    cname = ""
    with tempfile.TemporaryDirectory() as tmpdir:
        logs = extract_dqp_logs(tar_path, Path(tmpdir))
        if not logs:
            raise RuntimeError(f"No DQP logs found in {tar_path}")

        cname, port = start_mysql_container()
        try:
            conn = pymysql.connect(
                host="127.0.0.1", port=port, user="root", password="",
                charset="utf8mb4", autocommit=True,
            )
            with conn.cursor() as cur:
                cur.execute("SELECT VERSION(), @@optimizer_switch")
                ver, raw_defaults = cur.fetchone()
                defaults = parse_optimizer_switch(raw_defaults)

                supported_switches = [s for s in ALL_DQP_SWITCHES_25 if s in defaults]
                unsupported_switches = [s for s in ALL_DQP_SWITCHES_25 if s not in defaults]

                per_switch: dict[str, dict[str, Any]] = {}
                for sw in ALL_DQP_SWITCHES_25:
                    stratum = (
                        "subquery_derived_8" if sw in SUBQUERY_DERIVED_8
                        else ("subquery_cost_1" if sw in SUBQUERY_COST_1 else "single_block_16")
                    )
                    per_switch[sw] = {
                        "switch": sw,
                        "stratum": stratum,
                        "supported": sw in defaults,
                        "default_val": defaults.get(sw),
                        "flipped_val": ("off" if defaults.get(sw) == "on" else "on") if sw in defaults else None,
                        "pairs_attempted": 0,
                        "pairs_excluded": 0,
                        "pairs_valid": 0,
                        "trad_plan_changed": 0,
                        "tree_plan_changed": 0,
                        "any_plan_changed": 0,
                        "plan_unchanged": 0,
                        "result_diffs": 0,
                        "trace_pairs_valid": 0,
                        "trace_vacuous": 0,
                        "trace_activated": 0,
                        "trace_considered_only": 0,
                    }

                per_hint: dict[str, dict[str, int]] = {}
                hint_totals = {
                    "pairs_attempted": 0,
                    "pairs_excluded": 0,
                    "pairs_valid": 0,
                    "plan_changed": 0,
                    "plan_unchanged": 0,
                    "trad_plan_changed": 0,
                    "tree_plan_changed": 0,
                    "result_diffs": 0,
                }

                queries_sampled = 0
                queries_valid = 0
                queries_excluded = 0
                queries_with_real_subq = 0
                queries_with_const_exists = 0
                queries_with_join = 0
                global_downgraded = 0
                multi_table_dbs = 0

                for lp_idx, lp in enumerate(logs, 1):
                    if queries_sampled >= MAX_QUERIES:
                        break
                    stmts = parse_log_text(lp.read_text(encoding="utf-8", errors="replace"))
                    setup_stmts, bundles = collect_distinct_queries_with_hints(stmts, PER_LOG_DISTINCT)
                    if not bundles:
                        continue

                    cur.execute(f"DROP DATABASE IF EXISTS {DB_NAME}")
                    cur.execute(f"CREATE DATABASE {DB_NAME}")
                    cur.execute(f"USE {DB_NAME}")
                    cur.execute("SET SESSION optimizer_switch='default'")

                    for raw_s in setup_stmts:
                        if SET_GLOBAL.match(raw_s):
                            raw_s = SET_GLOBAL.sub("SET SESSION ", raw_s)
                            global_downgraded += 1
                        try:
                            cur.execute(raw_s)
                        except Exception:
                            pass

                    cur.execute(
                        "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = %s",
                        (DB_NAME,),
                    )
                    n_tbl = int(cur.fetchone()[0] or 0)
                    if n_tbl >= 2:
                        multi_table_dbs += 1

                    for sql, hints in bundles:
                        if queries_sampled >= MAX_QUERIES:
                            break
                        queries_sampled += 1

                        cur.execute("SET SESSION optimizer_switch='default'")
                        base = run_single_arm(cur, sql, want_trace=True, exec_query=True)
                        if not base["ok"] or base["trace_status"] != "OK":
                            queries_excluded += 1
                            continue
                        queries_valid += 1
                        if has_real_table_subquery(sql):
                            queries_with_real_subq += 1
                        if has_const_exists(sql):
                            queries_with_const_exists += 1
                        if re.search(r"\bJOIN\b", sql, re.I):
                            queries_with_join += 1

                        # 1. All 25 optimizer_switch flags
                        for sw in supported_switches:
                            ps = per_switch[sw]
                            ps["pairs_attempted"] += 1
                            flipped = ps["flipped_val"]
                            cur.execute("SET SESSION optimizer_switch='default'")
                            cur.execute(f"SET SESSION optimizer_switch='{sw}={flipped}'")
                            cur.execute("SELECT @@optimizer_switch")
                            rb = parse_optimizer_switch(cur.fetchone()[0])
                            if rb.get(sw) != flipped:
                                ps["pairs_excluded"] += 1
                                continue

                            need_trace = sw in SUBQUERY_DERIVED_8
                            arm = run_single_arm(cur, sql, want_trace=need_trace, exec_query=True)
                            cur.execute("SET SESSION optimizer_switch='default'")

                            if not arm["ok"] or (need_trace and arm["trace_status"] != "OK"):
                                ps["pairs_excluded"] += 1
                                continue

                            ps["pairs_valid"] += 1
                            trad_chg = arm["trad"] != base["trad"]
                            tree_chg = arm["tree"] != base["tree"]
                            any_chg = trad_chg or tree_chg
                            if trad_chg:
                                ps["trad_plan_changed"] += 1
                            if tree_chg:
                                ps["tree_plan_changed"] += 1
                            if any_chg:
                                ps["any_plan_changed"] += 1
                            else:
                                ps["plan_unchanged"] += 1
                            if arm["res_hash"] != base["res_hash"]:
                                ps["result_diffs"] += 1

                            if need_trace:
                                v_base = detect_switch_trace(sw, base["sig"])
                                v_flip = detect_switch_trace(sw, arm["sig"])
                                ps["trace_pairs_valid"] += 1
                                if "TRACE_APPLIED" in (v_base, v_flip):
                                    ps["trace_activated"] += 1
                                elif "TRACE_REJECTED" in (v_base, v_flip):
                                    ps["trace_considered_only"] += 1
                                else:
                                    ps["trace_vacuous"] += 1

                        # 2. All logged optimizer-hint variants attached to this distinct query
                        cur.execute("SET SESSION optimizer_switch='default'")
                        for hsql in hints:
                            htok = extract_hint_token(hsql)
                            ph = per_hint.setdefault(
                                htok,
                                {
                                    "pairs_attempted": 0, "pairs_excluded": 0, "pairs_valid": 0,
                                    "plan_changed": 0, "plan_unchanged": 0,
                                    "trad_plan_changed": 0, "tree_plan_changed": 0,
                                    "result_diffs": 0,
                                },
                            )
                            hint_totals["pairs_attempted"] += 1
                            ph["pairs_attempted"] += 1
                            harm = run_single_arm(cur, hsql, want_trace=False, exec_query=False)
                            if not harm["ok"]:
                                hint_totals["pairs_excluded"] += 1
                                ph["pairs_excluded"] += 1
                                continue
                            hint_totals["pairs_valid"] += 1
                            ph["pairs_valid"] += 1
                            trad_chg = harm["trad"] != base["trad"]
                            tree_chg = harm["tree"] != base["tree"]
                            any_chg = trad_chg or tree_chg
                            if trad_chg:
                                hint_totals["trad_plan_changed"] += 1
                                ph["trad_plan_changed"] += 1
                            if tree_chg:
                                hint_totals["tree_plan_changed"] += 1
                                ph["tree_plan_changed"] += 1
                            if any_chg:
                                hint_totals["plan_changed"] += 1
                                ph["plan_changed"] += 1
                                # Verify result parity when plan actually shifted
                                try:
                                    cur.execute(hsql)
                                    hrows = cur.fetchall()
                                    if multiset_hash(hrows) != base["res_hash"]:
                                        hint_totals["result_diffs"] += 1
                                        ph["result_diffs"] += 1
                                except Exception:
                                    pass
                            else:
                                hint_totals["plan_unchanged"] += 1
                                ph["plan_unchanged"] += 1

                    print(
                        f"[{lp_idx}/{len(logs)}] {lp.name}: tbls={n_tbl} sampled={queries_sampled} "
                        f"valid={queries_valid} excl={queries_excluded} hints_valid={hint_totals['pairs_valid']}",
                        flush=True,
                    )

                cur.execute(f"DROP DATABASE IF EXISTS {DB_NAME}")
            conn.close()
        finally:
            stop_mysql_container(cname)

    subq_supp = [s for s in SUBQUERY_DERIVED_8 if per_switch[s]["supported"]]
    cost_supp = [s for s in SUBQUERY_COST_1 if per_switch[s]["supported"]]
    single_supp = [s for s in SINGLE_BLOCK_16 if per_switch[s]["supported"]]

    for ps in per_switch.values():
        pv = ps["pairs_valid"]
        ps["plan_changed_rate"] = round(ps["any_plan_changed"] / pv, 4) if pv else 0.0
        ps["plan_unchanged_rate"] = round(ps["plan_unchanged"] / pv, 4) if pv else 0.0

    top_single = sorted(
        (
            {
                "switch": s,
                "pairs_valid": per_switch[s]["pairs_valid"],
                "plan_changed": per_switch[s]["any_plan_changed"],
                "plan_changed_rate": per_switch[s]["plan_changed_rate"],
                "trad_plan_changed": per_switch[s]["trad_plan_changed"],
                "tree_plan_changed": per_switch[s]["tree_plan_changed"],
            }
            for s in single_supp
        ),
        key=lambda x: (-x["plan_changed"], x["switch"]),
    )

    top_hints = sorted(
        (
            {
                "hint": h,
                "pairs_valid": v["pairs_valid"],
                "plan_changed": v["plan_changed"],
                "plan_changed_rate": round(v["plan_changed"] / v["pairs_valid"], 4) if v["pairs_valid"] else 0.0,
            }
            for h, v in per_hint.items()
        ),
        key=lambda x: (-x["plan_changed"], x["hint"]),
    )
    hpv = hint_totals["pairs_valid"]
    hints_summary = dict(hint_totals)
    hints_summary["plan_changed_rate"] = round(hint_totals["plan_changed"] / hpv, 4) if hpv else 0.0
    hints_summary["plan_unchanged_rate"] = round(hint_totals["plan_unchanged"] / hpv, 4) if hpv else 0.0
    hints_summary["distinct_hint_types"] = len(per_hint)
    hints_summary["active_hint_types"] = sum(1 for v in per_hint.values() if v["plan_changed"] > 0)
    hints_summary["top_active_hints"] = top_hints
    hints_summary["per_hint"] = per_hint

    elapsed_s = round(time.perf_counter() - t0, 2)
    return {
        "schema_version": "2.0",
        "zero_llm": True,
        "deduplicated": True,
        "engine": {
            "family": "mysql",
            "version": str(ver),
            "image": MYSQL_IMAGE,
            "image_digest": docker_pins.pinned_digest_for(MYSQL_IMAGE),
        },
        "source_corpus": "raw_inputs/62_rq7_oracle_reach/dqp_logs.tar.gz (logs/DQP/*-cur.log)",
        "switches_source": "SQLancer 2.0.0 MySQLSetGenerator.getAllOptimizer() (25 switches)",
        "databases": len(logs),
        "multi_table_databases": multi_table_dbs,
        "switches_total": len(ALL_DQP_SWITCHES_25),
        "switches_supported": len(supported_switches),
        "switches_unsupported": unsupported_switches,
        "switches_unsupported_count": len(unsupported_switches),
        "queries_distinct_sampled": queries_sampled,
        "queries_valid": queries_valid,
        "queries_excluded": queries_excluded,
        "queries_with_real_subquery": queries_with_real_subq,
        "queries_with_const_exists": queries_with_const_exists,
        "queries_with_join": queries_with_join,
        "global_downgraded": global_downgraded,
        "runtime_seconds": elapsed_s,
        "overall_supported": stratum_summary(supported_switches, per_switch, include_trace=False),
        "strata": {
            "subquery_derived_8": stratum_summary(subq_supp, per_switch, include_trace=True),
            "subquery_cost_1": stratum_summary(cost_supp, per_switch, include_trace=False),
            "single_block_supported": stratum_summary(single_supp, per_switch, include_trace=False),
        },
        "top_active_single_block": top_single,
        "hints": hints_summary,
        "per_switch": per_switch,
    }


def run_selftest() -> None:
    assert len(ALL_DQP_SWITCHES_25) == 25 and len(set(ALL_DQP_SWITCHES_25)) == 25
    assert len(SUBQUERY_DERIVED_8) == 8
    assert len(SUBQUERY_COST_1) == 1
    assert len(SINGLE_BLOCK_16) == 16

    sample_stmts = [
        "DROP DATABASE IF EXISTS d1",
        "CREATE DATABASE d1",
        "USE d1",
        "CREATE TABLE t0 (c0 INT)",
        "INSERT INTO t0 VALUES (1)",
        "SELECT t0.c0 FROM t0",
        "SELECT /*+ BKA(t0)*/ t0.c0 FROM t0",
        "SELECT /*+ NO_BKA(t0)*/ t0.c0 FROM t0",
        "SELECT t0.c0 FROM t0",  # duplicate switch-copy of base query
        "SELECT t0.c0 FROM t0 WHERE EXISTS (SELECT 1)",
        "SELECT /*+ HASH_JOIN(t0)*/ t0.c0 FROM t0 WHERE EXISTS (SELECT 1)",
    ]
    setup, bundles = collect_distinct_queries_with_hints(sample_stmts, limit_distinct=20)
    assert len(setup) == 2 and len(bundles) == 2, (setup, bundles)
    assert len(bundles[0][1]) == 2 and len(bundles[1][1]) == 1, bundles
    assert extract_hint_token("SELECT /*+ NO_BKA(t0)*/ t0.c0 FROM t0") == "NO_BKA"
    assert has_const_exists("SELECT t0.c0 FROM t0 WHERE EXISTS (SELECT 1)")
    assert not has_real_table_subquery("SELECT t0.c0 FROM t0 WHERE EXISTS (SELECT 1)")
    assert has_real_table_subquery("SELECT t0.c0 FROM t0 WHERE EXISTS (SELECT 1 FROM t0)")

    p1 = norm_traditional_plan([(1, "SIMPLE", "t0", None, "ALL", None, None, None, None, 123, 100.0, "Using where")])
    p2 = norm_traditional_plan([(1, "SIMPLE", "t0", None, "ALL", None, None, None, None, 999, 12.5, "Using where")])
    assert p1 == p2
    t1 = norm_tree_plan([("-> Table scan on t0  (cost=1.25 rows=10)\n",)])
    t2 = norm_tree_plan([("-> Table scan on t0  (cost=9.99 rows=99)\n",)])
    assert t1 == t2
    sig_s2d = collect_signals({
        "steps": [{"transformation": {"from": "scalar subquery", "to": "derived table"}}]
    })
    assert detect_switch_trace("subquery_to_derived", sig_s2d) == "TRACE_APPLIED"

    assert DEFAULT_TAR.is_file(), f"Missing bundled DQP log tarball: {DEFAULT_TAR}"
    with tempfile.TemporaryDirectory(prefix="dqp_selftest_") as td:
        logs = extract_dqp_logs(DEFAULT_TAR, Path(td))
        assert len(logs) == 19, f"Expected 19 DQP logs in {DEFAULT_TAR}, got {len(logs)}"
        total_distinct = 0
        for lp in logs:
            stmts = parse_log_text(lp.read_text(encoding="utf-8", errors="replace"))
            _setup, q_bundles = collect_distinct_queries_with_hints(stmts, PER_LOG_DISTINCT)
            total_distinct += len(q_bundles)
        assert total_distinct >= 300, f"Unexpectedly few distinct DQP queries: {total_distinct}"
    print(f"audit_dqp_full_switches.py --selftest: PASS (19 DQP logs, {total_distinct} distinct queries)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Deduplicated 25-switch + full-hint SQLancer DQP audit.")
    parser.add_argument("--selftest", action="store_true", help="Run offline unit checks")
    parser.add_argument("--run", action="store_true", help="Run live MySQL 9.7.1 audit")
    parser.add_argument("--tar", type=Path, default=DEFAULT_TAR, help="Path to logs.tar.gz")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Primary JSON output path")
    parser.add_argument("--work-out", type=Path, default=DEFAULT_WORK_OUT, help="Mirror JSON output path")
    args = parser.parse_args()

    if args.selftest:
        run_selftest()
        return

    if not args.run:
        parser.print_help()
        return

    report = run_live_audit(args.tar)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    for dest in (args.out, args.work_out):
        if dest is not None:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            print(f"Wrote {dest}")
    ov = report["overall_supported"]
    s8 = report["strata"]["subquery_derived_8"]
    s16 = report["strata"]["single_block_supported"]
    hn = report["hints"]
    print(
        f"DQP Deduplicated 25-Switch + Hint Audit DONE: "
        f"distinct_valid={report['queries_valid']}/{report['queries_distinct_sampled']}, "
        f"overall_sw plan_chg={ov['plan_changed']}/{ov['pairs_valid']} ({ov['plan_changed_rate']:.1%}), "
        f"subq8 trace_vac={s8['trace_vacuous']}/{s8['trace_pairs_valid']} ({s8['trace_vacuity_rate']:.2%}), "
        f"single_block plan_chg={s16['plan_changed']}/{s16['pairs_valid']} ({s16['plan_changed_rate']:.1%}), "
        f"hints plan_chg={hn['plan_changed']}/{hn['pairs_valid']} ({hn['plan_changed_rate']:.1%})"
    )


if __name__ == "__main__":
    main()
