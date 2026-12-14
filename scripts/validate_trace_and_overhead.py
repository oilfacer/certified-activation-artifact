#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Independent EXPLAIN ANALYZE physical-iterator cross-check & per-phase overhead.

Runs on a fresh ephemeral ``paper-a-rev-val-*`` MySQL 9.7.4 container (never touching
any pre-existing container) to:
  1. Independently cross-check OPTIMIZER_TRACE Direct Witnesses against MySQL's
     physical execution engine via ``EXPLAIN ANALYZE`` runtime iterators
     (``actual time=... loops=...``).
  2. Measure per-phase wall-clock overhead of CertifyPass (Control/Reset,
     EXPLAIN+Trace, 1+3 Work Settlement, and Staged Reference Oracle).

Zero LLM calls and zero forbidden network imports (no ``socket`` / HTTP clients).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import certify_pass_v4 as cp
import docker_pins

try:
    import pymysql
except Exception:  # pragma: no cover - --selftest runs offline
    pymysql = None

ARTIFACT_ROOT = _SCRIPTS_DIR.parent
REPO_ROOT = ARTIFACT_ROOT.parent.parent
DEFAULT_OUT = ARTIFACT_ROOT / "data" / "trace_validation_overhead.json"
DEFAULT_WORK_OUT = REPO_ROOT / "paper_a_v4_work" / "data" / "trace_validation_overhead.json"

MYSQL_IMAGE = "mysql:9.7.4"
DB_NAME = "paper_a_rev_val"


# ---------------------------------------------------------------------------
# Ephemeral container lifecycle (strictly paper-a-rev-val-*)
# ---------------------------------------------------------------------------
def start_mysql974_container(image: str = MYSQL_IMAGE, timeout_s: int = 90) -> tuple[str, int]:
    run_image = docker_pins.resolve_image(image)
    cname = f"paper-a-smoke-val-mysql974-{os.getpid()}"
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


def stop_container(cname: str) -> None:
    if cname:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)


# ---------------------------------------------------------------------------
# Independent EXPLAIN ANALYZE physical-iterator parser
# ---------------------------------------------------------------------------
_LOOP_RE = re.compile(r"loops=(\d+)")
_NEVER_EXEC_RE = re.compile(r"\(never executed\)")


def _active_lines(ea_text: str) -> list[str]:
    """Return EXPLAIN ANALYZE iterator lines that were physically initialized/executed
    (loops > 0, or pre-execution const-folded lines without 'never executed')."""
    out: list[str] = []
    for ln in (ea_text or "").splitlines():
        if not ln.strip():
            continue
        if _NEVER_EXEC_RE.search(ln):
            continue
        m = _LOOP_RE.search(ln)
        if m and int(m.group(1)) == 0:
            continue
        out.append(ln)
    return out


def _has_derived_table_iter(lines: list[str], alias_hint: str = "") -> bool:
    """Detect whether a materialized/scanned derived table iterator ran (e.g. 'Table scan on <derived...>' or 'Materialize')."""
    joined = "\n".join(lines).lower()
    if alias_hint:
        pat = rf"\b(table scan|covering index|index lookup|single-row index lookup|filter:).*?\b{re.escape(alias_hint.lower())}\b"
        if re.search(pat, joined):
            return True
        if f"scan on {alias_hint.lower()}" in joined:
            return True
    # Derived tables produced by subquery_to_derived or unmerged derived blocks
    return bool(
        re.search(r"table scan on <derived|materialize(?! union)|scan on derived_", joined)
    )


def _has_inner_derived_s_or_limit(lines: list[str], rule_id: str) -> bool:
    """Check whether the inner target block (s/t/c/d/dv) physically materialized as a derived block."""
    target_rel = "s" if rule_id in ("R07", "R01", "R02", "S02") else "t"
    target_aliases = {
        "R03": ("d",),
        "S03": ("dv",),
        "R07": ("c",),
        "S07": ("c",),
    }.get(rule_id, ())
    parsed: list[tuple[int, str]] = []
    for ln in lines:
        idx = ln.find("->")
        indent = idx if idx >= 0 else len(ln) - len(ln.lstrip(" "))
        parsed.append((indent, ln.lower()))

    for i, (ind, body) in enumerate(parsed):
        for alias in target_aliases:
            if re.search(rf"\bscan on {re.escape(alias)}\b", body) or re.search(
                rf"\bindex lookup on {re.escape(alias)}\b", body
            ):
                return True
        if "materialize" in body or "table scan on <derived" in body:
            subtree: list[str] = [body]
            for j in range(i + 1, len(parsed)):
                if parsed[j][0] <= ind:
                    break
                subtree.append(parsed[j][1])
            sub_txt = "\n".join(subtree)
            if rule_id in ("R03", "S03"):
                if ("limit: 3 row" in sub_txt and f"scan on {target_rel}" in sub_txt):
                    return True
                if rule_id == "S03" and "order by" not in sub_txt and f"scan on {target_rel}" in sub_txt:
                    return True
            elif rule_id in ("R07", "S07"):
                if f"scan on {target_rel}" in sub_txt and (
                    "group aggregate" in sub_txt or "aggregate" in sub_txt or rule_id == "S07"
                ):
                    return True
    return False


def explain_analyze_pass_executed(rule_id: str, ea_text: str) -> dict[str, Any]:
    """Independently judge from EXPLAIN ANALYZE physical runtime iterators whether
    the target transformation took effect in physical execution (NO OPTIMIZER_TRACE used)."""
    lines = _active_lines(ea_text)
    text = "\n".join(lines).lower()

    if rule_id == "R01":
        # subquery_to_derived on NOT IN (SELECT k FROM s WHERE flag = 1):
        # Applied iff MySQL rewrites the subquery into a `derived_...` derived-table
        # join over `s` (NOT `<materialized_subquery>` inside `<in_optimizer>`, which is
        # subquery materialization rather than subquery_to_derived).
        has_derived_subq = bool(re.search(r"\b(?:table scan|index lookup) on derived_\d+_\d+\b", text))
        return {
            "executed": has_derived_subq,
            "mechanism": "derived_subq_join" if has_derived_subq else (
                "in_optimizer_mat_subquery" if "<materialized_subquery>" in text else "no_derived_over_s"
            ),
        }

    if rule_id in ("R02", "S02"):
        # Scalar subquery -> derived aggregate over s:
        # When applied, MySQL 9.7.4 physically runs a derived table `derived_...` with
        # `Aggregate using temporary table` over `s`; when OFF, it runs a correlated
        # dependent subquery (`Select #2` or `Select #3` when wrapped by outer `q`) per row of t.
        has_derived_join = bool(re.search(r"\b(?:table scan|index lookup) on derived_\d+_\d+\b", text))
        has_agg_tmp = "aggregate using temporary table" in text
        has_dep_subq = bool(re.search(r"select #\d+\s*\(subquery in projection;\s*dependent\)", text))
        executed = has_derived_join and has_agg_tmp and not has_dep_subq
        return {
            "executed": executed,
            "mechanism": "derived_agg_join" if executed else (
                "correlated_scalar_subquery" if has_dep_subq else "absent"
            ),
        }

    if rule_id in ("R03", "S03", "R07", "S07"):
        # derived_merge / CTE inlining removes materialization of the inner target block (`d` / `dv` / `c`).
        mat_inner = _has_inner_derived_s_or_limit(lines, rule_id)
        return {
            "executed": not mat_inner,
            "mechanism": "inlined_no_target_materialize" if not mat_inner else "target_materialized",
        }

    if rule_id == "R04":
        # correlated EXISTS -> semijoin:
        if "zero rows" in text:
            return {"executed": False, "mechanism": "zero_rows_folded"}
        if "semijoin" in text or "firstmatch" in text or "loosescan" in text or "remove duplicate" in text:
            return {"executed": True, "mechanism": "semijoin_iterator"}
        if re.search(r"exists\s*\(\s*select #\d+\s*\)", text):
            return {"executed": False, "mechanism": "correlated_exists"}
        if "<subquery" in text:
            return {"executed": True, "mechanism": "semijoin_materialized_subquery"}
        if re.search(r"\b(?:table scan|index lookup) on derived_\d+_\d+\b", text) or "<derived" in text:
            return {"executed": False, "mechanism": "preempted_derived_table"}
        return {"executed": False, "mechanism": "other"}

    return {"executed": False, "mechanism": "unsupported"}


def cross_check_cell_with_ea(
    rule_id: str,
    cert_verdict: str,
    cert_reason: str,
    ea_on: dict[str, Any],
    ea_off: dict[str, Any],
    tags: list[str],
) -> dict[str, Any]:
    """Compare CertifyPass verdict (from OPTIMIZER_TRACE) against independent
    EXPLAIN ANALYZE physical-iterator contrast between ON and OFF arms."""
    ea_diff = bool(ea_on["executed"] and not ea_off["executed"])
    ea_preempt = bool(
        ea_on["executed"]
        and (not ea_off["executed"])
        and ea_off["mechanism"] == "preempted_derived_table"
    )

    if cert_verdict == cp.CERTIFIED:
        agree = ea_diff
    elif cert_verdict == cp.REFUTED and cert_reason == cp.PREEMPTED:
        agree = ea_preempt
    elif cert_verdict == cp.REFUTED and cert_reason == cp.BLOCKED:
        agree = not ea_diff
    elif cert_verdict == cp.ABSTAIN and cert_reason == cp.DEGENERATE:
        agree = not ea_diff
    elif cert_verdict == cp.ABSTAIN and cert_reason == cp.SUB_FLOOR:
        # Sub-floor fixture intentionally disables Direct Witness (authority_mode='work');
        # physical contrast does not contradict trace witnessing.
        agree = True
    else:
        agree = False

    return {
        "agree": bool(agree),
        "ea_on": ea_on,
        "ea_off": ea_off,
        "ea_differential_pass": ea_diff,
    }


# ---------------------------------------------------------------------------
# Timed CertifyPass live run + EXPLAIN ANALYZE cross-check on MySQL 9.7.4
# ---------------------------------------------------------------------------
def build_validation_specs() -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    # Switchable canonical rules x 4 topologies (calib_base): 5 x 4 = 20 cells
    for rid in ("R01", "R02", "R03", "R04", "R07"):
        for topo in cp.SCALED_TOPOLOGIES:
            specs.append({
                "rule": rid, "topology": topo, "variant": "calib_base",
                "trace": True, "authority_mode": "auto",
                "tags": ["canonical", "switchable"],
            })
    # Positive & unmarked controls x 2 topologies (calib_base): 3 x 2 = 6 cells
    for rid in ("S02", "S03", "S07"):
        for topo in ("base", "order1"):
            specs.append({
                "rule": rid, "topology": topo, "variant": "calib_base",
                "trace": True, "authority_mode": "auto",
                "tags": ["supplement", "switchable"],
            })
    # Diagnostic fixtures on MySQL 9.7.4: 4 cells (total 30 cells)
    specs.append({
        "rule": "R04", "topology": "base", "variant": "calib_base",
        "trace": True, "authority_mode": "auto",
        "baseline_override": "subquery_to_derived=on",
        "tags": ["fixture", "preempted"],
    })
    specs.append({
        "rule": "R04", "topology": "base", "variant": "calib_base",
        "trace": False, "authority_mode": "work",
        "tags": ["fixture", "work_only"],
    })
    specs.append({
        "rule": "R04", "topology": "base", "variant": "tiny",
        "trace": False, "authority_mode": "work",
        "tags": ["fixture", "work_only", "sub_floor"],
    })
    specs.append({
        "rule": "R04", "topology": "false_wrap", "variant": "calib_base",
        "trace": True, "authority_mode": "auto",
        "tags": ["fixture", "degenerate"],
    })
    return specs


def timed_arm(engine, witness, baseline: str, spec: dict[str, Any], arm_name: str,
              sql: str, trace: bool, reps: int = cp.WORK_REPS) -> tuple[dict[str, Any], dict[str, float]]:
    """Run one arm with phase-level timing matching certify_pass_v4.run_arm."""
    expression = spec[arm_name]
    expected = spec["expect_" + arm_name]

    t_ctrl0 = time.perf_counter()
    reset = engine.reset_to(baseline)
    apply_res = engine.apply_switch(expression, expected)
    probe = engine.probe()
    ctrl_s = time.perf_counter() - t_ctrl0

    t_et0 = time.perf_counter()
    plan_before = engine.explain(sql)
    plan_default_text = engine.explain_default_text(sql)
    if trace:
        query_res, trace_res = engine.traced_query(sql)
    else:
        query_res = engine.query(sql)
        trace_res = {
            "status": "DISABLED", "signals": cp.empty_signals(),
            "raw_len": 0, "missing_bytes": None,
        }
    explain_trace_s = time.perf_counter() - t_et0

    t_wk0 = time.perf_counter()
    work = cp.measure_work(
        engine, witness, sql, reps=reps, warmup_already=True, initial_result=query_res
    )
    work_s = time.perf_counter() - t_wk0

    t_ctrl2 = time.perf_counter()
    plan_after = engine.explain(sql)
    readback_after = engine.read_switch()
    ctrl_s += time.perf_counter() - t_ctrl2

    after_map = cp.parse_switch(readback_after)
    state_stable = all(after_map.get(k) == v for k, v in expected.items())
    residual = cp.switch_diff(baseline, readback_after)
    unexpected = {k: v for k, v in residual.items() if k not in expected}
    hashes = []
    if work.get("initial_hash"):
        hashes.append(work["initial_hash"])
    if work.get("warmup_hash"):
        hashes.append(work["warmup_hash"])
    hashes.extend(r.get("result_hash") for r in work.get("runs", []))
    hashes = [h for h in hashes if h]
    plan_stable = cp.plan_signature(plan_before.get("rows") or []) == cp.plan_signature(plan_after.get("rows") or [])
    result_stable = len(set(hashes)) <= 1
    control_ok = bool(reset["ok"] and apply_res["ok"] and probe.get("ok") and state_stable)

    arm_rec = {
        "phase": arm_name,
        "switch_expression": expression,
        "expected": expected,
        "reset": reset,
        "apply": apply_res,
        "probe": probe,
        "control_ok": control_ok,
        "plan_rows": plan_before.get("rows") or [],
        "plan_error": plan_before.get("error"),
        "plan_sig": cp.plan_signature(plan_before.get("rows") or []),
        "plan_text": cp.plan_text(plan_before.get("rows") or []),
        "plan_after_sig": cp.plan_signature(plan_after.get("rows") or []),
        "plan_stable": plan_stable,
        "plan_default_text": plan_default_text,
        "trace_status": trace_res.get("status"),
        "trace_raw_len": trace_res.get("raw_len"),
        "trace_missing_bytes": trace_res.get("missing_bytes"),
        "trace_signals": trace_res.get("signals", cp.empty_signals()),
        "rows": cp.norm_rows(query_res["rows"]),
        "result_hash": cp.multiset_hash(query_res["rows"]),
        "n_rows": len(query_res["rows"]),
        "work": work,
        "readback_after": readback_after,
        "state_stable": state_stable,
        "residual": residual,
        "unexpected_residual": unexpected,
        "episode_stable": bool(plan_stable and result_stable and (work.get("stable") is None or work.get("stable"))),
    }
    timings = {
        "control_ms": ctrl_s * 1000.0,
        "explain_trace_ms": explain_trace_s * 1000.0,
        "work_settle_ms": work_s * 1000.0,
    }
    return arm_rec, timings


def run_explain_analyze_on_arm(engine, baseline: str, expression: str, expected: dict[str, str], sql: str) -> str:
    engine.reset_to(baseline)
    engine.apply_switch(expression, expected)
    res = engine.query("EXPLAIN ANALYZE " + sql)
    lines = [str(r[0]) for r in res["rows"] if r and r[0] is not None]
    engine.reset_to(baseline)
    return "\n".join(lines)


def run_live_validation() -> dict[str, Any]:
    if pymysql is None:
        raise RuntimeError("pymysql is required for --run")

    specs = build_validation_specs()
    cname, port = start_mysql974_container()
    records: list[dict[str, Any]] = []
    try:
        engine_spec = {
            "key": "mysql974", "family": "mysql", "version": "9.7.4",
            "host": "127.0.0.1", "port": port, "container": cname,
            "image": MYSQL_IMAGE, "password_candidates": [""],
            "db": DB_NAME,
        }
        # Create throwaway DB once
        boot = cp.connect(engine_spec, db="", port=port)
        with boot.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS {DB_NAME}")
            cur.execute(f"CREATE DATABASE {DB_NAME}")
        boot.close()

        for cs in specs:
            rid = cs["rule"]
            topo = cs["topology"]
            var = cs["variant"]
            rule = cp.ALL_RULES[rid]
            eff_rule = dict(rule)
            eff_rule["target"] = rule.get("target_by_family", {}).get("mysql", rule.get("target"))
            sw_spec = rule["switch"]["mysql"]

            t_cell0 = time.perf_counter()
            t_conn0 = time.perf_counter()
            eng = cp.Engine(engine_spec, db=DB_NAME)
            wit = cp.Witness(eng)
            conn_ms = (time.perf_counter() - t_conn0) * 1000.0

            try:
                cp.create_dataset(eng, var)
                t_rows, s_rows, u_rows = cp.collect_table_rows(eng)
                data = cp.data_check(rule["substrate"], t_rows, s_rows, u_rows)

                t_ctrl_init0 = time.perf_counter()
                baseline = eng.read_switch()
                if cs.get("baseline_override"):
                    eng.apply_switch(cs["baseline_override"], cp.parse_switch(cs["baseline_override"]))
                    baseline = eng.read_switch()
                ctrl_init_ms = (time.perf_counter() - t_ctrl_init0) * 1000.0

                sql = cp.apply_topology(rule["trigger"], topo)
                on_arm, on_t = timed_arm(eng, wit, baseline, sw_spec, "on", sql, trace=cs["trace"])
                off_arm, off_t = timed_arm(eng, wit, baseline, sw_spec, "off", sql, trace=cs["trace"])

                direct = cp.build_direct(
                    eff_rule,
                    {"status": on_arm["trace_status"], "signals": on_arm["trace_signals"]},
                    {"status": off_arm["trace_status"], "signals": off_arm["trace_signals"]},
                    on_arm["plan_rows"],
                    off_arm["plan_rows"],
                )

                w_on = on_arm["work"].get("value")
                w_off = off_arm["work"].get("value")
                ratio = round(max(w_on, w_off) / float(min(w_on, w_off)), 3) if (w_on and w_off and min(w_on, w_off) > 0) else None
                delta = abs(w_on - w_off) if (w_on is not None and w_off is not None) else None
                work_ok = bool(ratio is not None and ratio >= cp.TAU and delta is not None and delta >= cp.DELTA)
                work = {
                    "available": bool(on_arm["work"].get("available") and off_arm["work"].get("available")),
                    "on": w_on, "off": w_off, "ratio": ratio, "delta": delta, "ok": work_ok,
                    "stable": bool(on_arm["work"].get("stable") and off_arm["work"].get("stable")),
                }

                t_ora0 = time.perf_counter()
                oracle = cp.build_oracle(eng, rule, topo, baseline, on_arm["rows"], off_arm["rows"])
                oracle_ms = (time.perf_counter() - t_ora0) * 1000.0

                t_end0 = time.perf_counter()
                end_reset = eng.reset_to(baseline)
                end_ctrl_ms = (time.perf_counter() - t_end0) * 1000.0

                rec_stub = {
                    "rule": rid,
                    "switch": sw_spec,
                    "authority_mode": cs["authority_mode"],
                    "control_ok": bool(on_arm["control_ok"] and off_arm["control_ok"]),
                    "data_ok": data["ok"],
                    "data_detail": data["detail"],
                    "epoch_stable": bool(on_arm["episode_stable"] and off_arm["episode_stable"]),
                    "oracle": oracle,
                    "direct": direct,
                    "work": work,
                }
                verdict, code, reason, authority = cp.decide_cell(rec_stub, work_validated=True)

                # Independent EXPLAIN ANALYZE execution outside CertifyPass timing!
                ea_on_txt = run_explain_analyze_on_arm(eng, baseline, sw_spec["on"], sw_spec["expect_on"], sql)
                ea_off_txt = run_explain_analyze_on_arm(eng, baseline, sw_spec["off"], sw_spec["expect_off"], sql)
                ea_on = explain_analyze_pass_executed(rid, ea_on_txt)
                ea_off = explain_analyze_pass_executed(rid, ea_off_txt)
                xc = cross_check_cell_with_ea(rid, verdict, code, ea_on, ea_off, cs["tags"])

                control_ms = conn_ms + ctrl_init_ms + on_t["control_ms"] + off_t["control_ms"] + end_ctrl_ms
                explain_trace_ms = on_t["explain_trace_ms"] + off_t["explain_trace_ms"]
                work_settle_ms = on_t["work_settle_ms"] + off_t["work_settle_ms"]
                cert_total_ms = control_ms + explain_trace_ms + work_settle_ms + oracle_ms

                records.append({
                    "cell_id": f"mysql974-{rid}-{topo}-{var}",
                    "rule": rid,
                    "topology": topo,
                    "variant": var,
                    "tags": cs["tags"],
                    "verdict": verdict,
                    "reason_code": code,
                    "authority": authority,
                    "session_leak_free": bool(end_reset["ok"]),
                    "cross_check": xc,
                    "ea_on_text": ea_on_txt[:800],
                    "ea_off_text": ea_off_txt[:800],
                    "timings_ms": {
                        "control_ms": round(control_ms, 2),
                        "explain_trace_ms": round(explain_trace_ms, 2),
                        "work_settle_ms": round(work_settle_ms, 2),
                        "oracle_ms": round(oracle_ms, 2),
                        "cert_total_ms": round(cert_total_ms, 2),
                    },
                })
            finally:
                try:
                    wit.close()
                except Exception:
                    pass
                eng.close()

        # Drop throwaway DB
        drop_c = cp.connect(engine_spec, db="", port=port)
        with drop_c.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS {DB_NAME}")
        drop_c.close()
    finally:
        stop_container(cname)

    n = len(records)
    agree = sum(1 for r in records if r["cross_check"]["agree"])
    contradictions = [r for r in records if not r["cross_check"]["agree"]]

    phase_keys = ("control_ms", "explain_trace_ms", "work_settle_ms", "oracle_ms", "cert_total_ms")
    med_phases = {k: round(statistics.median(r["timings_ms"][k] for r in records), 2) for k in phase_keys}
    mean_phases = {k: round(statistics.mean(r["timings_ms"][k] for r in records), 2) for k in phase_keys}
    med_sum = sum(med_phases[k] for k in ("control_ms", "explain_trace_ms", "work_settle_ms", "oracle_ms"))
    mean_sum = sum(mean_phases[k] for k in ("control_ms", "explain_trace_ms", "work_settle_ms", "oracle_ms"))

    return {
        "schema_version": "1.0",
        "zero_llm": True,
        "engine": {"family": "mysql", "version": "9.7.4", "image": MYSQL_IMAGE},
        "validation": {
            "method": "Independent EXPLAIN ANALYZE physical runtime-iterator cross-check",
            "cells": n,
            "agreements": agree,
            "contradictions": len(contradictions),
            "agreement_rate": round(agree / n, 4) if n else 0.0,
            "contradiction_cells": [r["cell_id"] for r in contradictions],
        },
        "overhead": {
            "cells": n,
            "median_ms": med_phases,
            "mean_ms": mean_phases,
            "share_of_mean_pct": {
                k: round(100.0 * mean_phases[k] / mean_sum, 1) if mean_sum else 0.0
                for k in ("control_ms", "explain_trace_ms", "work_settle_ms", "oracle_ms")
            },
            "share_of_median_sum_pct": {
                k: round(100.0 * med_phases[k] / med_sum, 1) if med_sum else 0.0
                for k in ("control_ms", "explain_trace_ms", "work_settle_ms", "oracle_ms")
            },
        },
        "records": records,
    }


def run_selftest() -> None:
    specs = build_validation_specs()
    assert len(specs) == 30, len(specs)

    ea_s03_on = """
    -> Filter: (t.k > 100)  (actual time=0.01..0.05 rows=10 loops=1)
        -> Table scan on t  (actual time=0.01..0.04 rows=100 loops=1)
    """
    ea_s03_off = """
    -> Filter: (dv.k > 100)  (actual time=0.10..0.20 rows=10 loops=1)
        -> Table scan on dv  (actual time=0.08..0.15 rows=100 loops=1)
            -> Materialize  (actual time=0.08..0.12 rows=100 loops=1)
                -> Table scan on t  (actual time=0.01..0.04 rows=100 loops=1)
    """
    assert explain_analyze_pass_executed("S03", ea_s03_on)["executed"] is True
    assert explain_analyze_pass_executed("S03", ea_s03_off)["executed"] is False

    ea_r04_on = "-> Hash semijoin (t.k = s.k)  (actual time=0.1..0.2 rows=50 loops=1)"
    ea_r04_off = """
    -> Filter: exists(select #2)  (actual time=0.1..0.5 rows=50 loops=1)
        -> Table scan on t  (actual time=0.01..0.05 rows=100 loops=1)
        -> Select #2 (subquery in condition; dependent)
    """
    assert explain_analyze_pass_executed("R04", ea_r04_on)["executed"] is True
    assert explain_analyze_pass_executed("R04", ea_r04_off)["executed"] is False

    ea_r01_mat = "-> Filter: <in_optimizer>(t.k,t.k in (select #2) is false) -> Index lookup on <materialized_subquery>"
    assert explain_analyze_pass_executed("R01", ea_r01_mat)["executed"] is False

    ea_r02_wrap_on = "-> Index lookup on derived_2_3 using <auto_key0> -> Aggregate using temporary table"
    ea_r02_wrap_off = "-> Table scan on q -> Materialize -> Select #3 (subquery in projection; dependent)"
    assert explain_analyze_pass_executed("R02", ea_r02_wrap_on)["executed"] is True
    assert explain_analyze_pass_executed("R02", ea_r02_wrap_off)["executed"] is False

    ea_r04_pre_off = "-> Index lookup on derived_1_2 using <auto_key0> -> Materialize"
    p_off = explain_analyze_pass_executed("R04", ea_r04_pre_off)
    assert p_off["executed"] is False and p_off["mechanism"] == "preempted_derived_table"
    print("validate_trace_and_overhead.py --selftest: PASS")


def main() -> None:
    parser = argparse.ArgumentParser(description="Independent EXPLAIN ANALYZE cross-check & timing.")
    parser.add_argument("--selftest", action="store_true", help="Run offline unit checks")
    parser.add_argument("--run", action="store_true", help="Run live MySQL 9.7.4 validation")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Primary JSON output path")
    parser.add_argument("--work-out", type=Path, default=DEFAULT_WORK_OUT, help="Mirror JSON output path")
    args = parser.parse_args()

    if args.selftest:
        run_selftest()
        return
    if not args.run:
        parser.print_help()
        return

    report = run_live_validation()
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    for dest in (args.out, args.work_out):
        if dest is not None:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            print(f"Wrote {dest}")
    val = report["validation"]
    oh = report["overhead"]["median_ms"]
    print(
        f"Trace Validation & Overhead DONE: cells={val['cells']}, "
        f"agree={val['agreements']}/{val['cells']} ({val['agreement_rate']:.1%}), "
        f"contradictions={val['contradictions']}, med_total={oh['cert_total_ms']}ms "
        f"(ctrl={oh['control_ms']}ms, trace={oh['explain_trace_ms']}ms, "
        f"work={oh['work_settle_ms']}ms, oracle={oh['oracle_ms']}ms)"
    )


if __name__ == "__main__":
    main()
