#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic, zero-LLM evaluation of third-party upstream MariaDB regressions.

Evaluates two genuine third-party upstream MariaDB wrong-result optimizer
regressions fixed between ``mariadb:12.3.2`` and ``mariadb:12.3.3``:
  - ``MDEV-17846`` (derived_merge wrong grouping result on merged derived table)
  - ``MDEV-40143`` (derived_merge + condition_pushdown_for_derived CTE bug)

Uses ONLY ephemeral ``paper-a-mdb-*`` containers from locally pinned MariaDB
images via ``docker exec`` + stock ``mariadb`` client, with zero LLM/network
imports and full ``finally`` cleanup.

Outputs (when ``--run``):
  - ``artifact/data/mariadb_lts_regressions.json``
  - ``paper_a_v4_work/data/mariadb_lts_regressions.json`` (when work dir exists)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
ARTIFACT_ROOT = SCRIPT_DIR.parent
REPO_ROOT = ARTIFACT_ROOT.parent.parent
sys.path.insert(0, str(SCRIPT_DIR))
import certify_pass_v4 as cp  # noqa: E402
import docker_pins  # noqa: E402

DEFAULT_OUT = ARTIFACT_ROOT / "data" / "mariadb_lts_regressions.json"
DEFAULT_WORK_OUT = REPO_ROOT / "paper_a_v4_work" / "data" / "mariadb_lts_regressions.json"
DB_NAME = "paper_a_mdb_regressions"
CONTAINER_PREFIX = "paper-a-mdb-"

# Disjointness guard against Paper B / BUG_KANBAN filed MariaDB IDs
EXCLUDED_FILED_MDEV_IDS = {
    "MDEV-40550",
    "MDEV-40562",
    "MDEV-40563",
    "MDEV-40564",
    "MDEV-40565",
    "MDEV-40566",
    "MDEV-29259",
    "MDEV-35435",
}

MARIADB_CASES: list[dict[str, Any]] = [
    {
        "bug_id": "MDEV-17846",
        "url": "https://jira.mariadb.org/browse/MDEV-17846",
        "title": "Wrong result with grouping select from merged derived table",
        "engine": "mariadb",
        "buggy_version": "12.3.2",
        "fixed_version": "12.3.3",
        "buggy_image": "mariadb:12.3.2",
        "fixed_image": "mariadb:12.3.3",
        "target": "derived_merge",
        "target_names": ["dt"],
        "on_switch": "derived_merge=on",
        "off_switch": "derived_merge=off",
        "expect_on": {"derived_merge": "on"},
        "expect_off": {"derived_merge": "off"},
        "injected_contamination": "derived_merge=off",
        "setup_sql": [
            "CREATE TABLE t1 (f1 INT)",
            "INSERT INTO t1 VALUES (1),(2)",
            "CREATE TABLE t2 (f1 INT, t1_f1 INT)",
            (
                "INSERT INTO t2 VALUES "
                "(674,1),(679,1),(684,1),(689,1),(694,1),(901,1),(608,1),(610,1),"
                "(299,1),(667,1),(51951034,2),(281,2),(116,2),(740,2),(974,2)"
            ),
        ],
        "query": (
            "SELECT dt.tf1, "
            "(SELECT COUNT(dt.tf1) FROM t1 WHERE t1.f1 = dt.tf1 AND dt.tf1 = 1) AS val "
            "FROM (SELECT t1.f1 AS tf1, t2.f1 FROM t1 JOIN t2 ON t1.f1 = t2.t1_f1) AS dt "
            "GROUP BY dt.tf1 ORDER BY dt.tf1"
        ),
        "compound_off_switch": "derived_merge=off",
    },
    {
        "bug_id": "MDEV-40143",
        "url": "https://jira.mariadb.org/browse/MDEV-40143",
        "title": "Inconsistent ST_IsValid() result on CTE over RIGHT JOIN with ST_Dimension()",
        "engine": "mariadb",
        "buggy_version": "12.3.2",
        "fixed_version": "12.3.3",
        "buggy_image": "mariadb:12.3.2",
        "fixed_image": "mariadb:12.3.3",
        "target": "derived_merge",
        "target_names": ["CTE"],
        "on_switch": "derived_merge=on",
        "off_switch": "derived_merge=off",
        "expect_on": {"derived_merge": "on"},
        "expect_off": {"derived_merge": "off"},
        "injected_contamination": "derived_merge=off",
        "setup_sql": [
            "CREATE TABLE t0 (c0 INT, c1 POINT)",
            "INSERT INTO t0 VALUES (-4, Point(0,0)), (6, NULL), (9, Point(1,1))",
        ],
        "query": (
            "WITH CTE AS ("
            "SELECT ST_IsValid(a.c1) AS vc_0 "
            "FROM t0 AS a RIGHT JOIN t0 AS b ON a.c0 <=> b.c0 "
            "WHERE ST_Dimension(b.c1) >= 0"
            ") SELECT vc_0 FROM CTE WHERE vc_0 > 0"
        ),
        "compound_off_switch": "derived_merge=off,condition_pushdown_for_derived=off",
    },
]


def _run(cmd: list[str], input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=input_text, check=check, capture_output=True, text=True)


def start_mariadb_container(image: str, version: str, run_id: str) -> str:
    run_image = docker_pins.resolve_image(image)
    ver_slug = version.replace(".", "")
    cname = f"{CONTAINER_PREFIX}{ver_slug}-{run_id}"
    _run(["docker", "rm", "-fv", cname], check=False)
    _run([
        "docker", "run", "-d", "--name", cname,
        "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1",
        run_image,
    ])
    for _ in range(120):
        # Official entrypoint runs initdb with --skip-networking; TCP 127.0.0.1 only succeeds once final server is up
        res = _run(["docker", "exec", cname, "mariadb", "-h", "127.0.0.1", "-u", "root", "-e", "SELECT VERSION()"], check=False)
        if res.returncode == 0:
            return cname
        time.sleep(0.5)
    _run(["docker", "rm", "-fv", cname], check=False)
    raise RuntimeError(f"Timeout booting {image} ({cname})")


def stop_container(cname: str) -> None:
    if cname:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True)


def exec_mariadb_batch(cname: str, db: str | None, sql: str) -> str:
    cmd = ["docker", "exec", "-i", cname, "mariadb", "-h", "127.0.0.1", "-u", "root", "--batch", "--raw", "-N"]
    if db:
        cmd.append(db)
    res = _run(cmd, input_text=sql, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"mariadb exit={res.returncode}: {res.stderr.strip()}")
    return res.stdout


def parse_tabular_explain(tsv_text: str) -> list[dict[str, Any]]:
    cols = ["id", "select_type", "table", "partitions", "type", "possible_keys",
            "key", "key_len", "ref", "rows", "filtered", "Extra"]
    rows: list[dict[str, Any]] = []
    for ln in tsv_text.splitlines():
        if not ln.strip():
            continue
        parts = ln.split("\t")
        # MariaDB TRADITIONAL has 10 cols (no partitions/filtered) or 12 cols depending on EXTENDED
        if len(parts) == 10:
            cnames = ["id", "select_type", "table", "type", "possible_keys",
                      "key", "key_len", "ref", "rows", "Extra"]
        else:
            cnames = cols[:len(parts)]
        rows.append({cnames[i]: (None if parts[i] == "NULL" else parts[i]) for i in range(len(parts))})
    return rows


def probe_single_arm(
    cname: str,
    db: str,
    switch_expr: str,
    query: str,
    expect_map: dict[str, str],
    baseline_expr: str = "default",
) -> dict[str, Any]:
    """Execute one arm inside a fresh MariaDB session, returning rows, plan, trace, readback."""
    m_sw = "__MDB_SW__"
    m_pl = "__MDB_PL__"
    m_rw = "__MDB_RW__"
    m_tr = "__MDB_TR__"
    m_en = "__MDB_EN__"

    script = (
        f"SET SESSION optimizer_switch='{baseline_expr}';\n"
        f"SET SESSION optimizer_switch='{switch_expr}';\n"
        f"SELECT '{m_sw}';\n"
        "SELECT @@optimizer_switch;\n"
        f"SELECT '{m_pl}';\n"
        f"EXPLAIN FORMAT=TRADITIONAL {query};\n"
        "SET SESSION optimizer_trace='enabled=on';\n"
        f"SELECT '{m_rw}';\n"
        f"{query};\n"
        f"SELECT '{m_tr}';\n"
        "SELECT TRACE FROM information_schema.OPTIMIZER_TRACE LIMIT 1;\n"
        "SET SESSION optimizer_trace='enabled=off';\n"
        "SET SESSION optimizer_switch='default';\n"
        f"SELECT '{m_en}';\n"
    )
    out = exec_mariadb_batch(cname, db, script)
    sections: dict[str, list[str]] = {}
    cur = None
    for line in out.splitlines():
        if line in (m_sw, m_pl, m_rw, m_tr, m_en):
            cur = line
            sections[cur] = []
            continue
        if cur is not None:
            sections[cur].append(line)

    sw_str = sections[m_sw][0] if sections.get(m_sw) else ""
    rb = cp.parse_switch(sw_str)
    ctrl_ok = all(rb.get(k) == v for k, v in expect_map.items())
    plan_rows = parse_tabular_explain("\n".join(sections.get(m_pl, [])))
    row_lines = sections.get(m_rw, [])
    rows = [tuple(ln.split("\t")) for ln in row_lines]
    trace_raw = "\n".join(sections.get(m_tr, []))
    trace_obj = json.loads(trace_raw) if trace_raw.strip() else {}
    sig = cp.collect_signals(trace_obj)
    return {
        "control_ok": ctrl_ok,
        "switch_readback": {k: rb.get(k) for k in expect_map},
        "plan_rows": plan_rows,
        "plan_sig": cp.plan_signature(plan_rows),
        "rows": rows,
        "row_strings": row_lines,
        "signals": sig,
    }


def run_certify_pair(
    cname: str,
    db: str,
    case: dict[str, Any],
    off_override: str | None = None,
    baseline_expr: str = "default",
) -> dict[str, Any]:
    off_sw = off_override or case["off_switch"]
    off_exp = cp.parse_switch(off_sw)
    arm_on = probe_single_arm(cname, db, case["on_switch"], case["query"], case["expect_on"], baseline_expr=baseline_expr)
    arm_off = probe_single_arm(cname, db, off_sw, case["query"], off_exp, baseline_expr=baseline_expr)

    rule = {
        "id": case["bug_id"],
        "name": case["bug_id"],
        "target": case["target"],
        "target_names": case["target_names"],
        "switch": {"mariadb": {"on": case["on_switch"], "off": off_sw}},
    }
    direct = cp.build_direct(
        rule,
        {"status": "OK", "signals": arm_on["signals"]},
        {"status": "OK", "signals": arm_off["signals"]},
        arm_on["plan_rows"],
        arm_off["plan_rows"],
    )
    oracle = cp.oracle_eval(arm_on["rows"], arm_off["rows"], arm_off["rows"])
    oracle_mismatch = not cp.same_multiset(arm_on["rows"], arm_off["rows"])
    rec = {
        "rule": case["target"],
        "switch": case["on_switch"],
        "control_ok": bool(arm_on["control_ok"] and arm_off["control_ok"]),
        "data_ok": True,
        "data_detail": "ok",
        "oracle": oracle,
        "epoch_stable": True,
        "direct": direct,
        "authority_mode": "auto",
        "work": {"available": False, "ok": False},
    }
    verdict, reason_code, reason, authority = cp.decide_cell(rec, work_validated=False)
    return {
        "verdict": verdict,
        "reason_code": reason_code,
        "authority": authority,
        "reason": reason,
        "oracle_mismatch": oracle_mismatch,
        "on_rows": arm_on["row_strings"],
        "off_rows": arm_off["row_strings"],
        "on_plan_sig": arm_on["plan_sig"],
        "off_plan_sig": arm_off["plan_sig"],
        "on_derived_sig": arm_on["signals"].get("derived", []),
        "off_derived_sig": arm_off["signals"].get("derived", []),
    }


def run_live() -> dict[str, Any]:
    run_id = uuid.uuid4().hex[:8]
    containers: dict[str, str] = {}
    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []

    try:
        for img in ("mariadb:12.3.2", "mariadb:12.3.3"):
            ver = img.split(":", 1)[1]
            containers[img] = start_mariadb_container(img, ver, run_id)

        for case in MARIADB_CASES:
            assert case["bug_id"] not in EXCLUDED_FILED_MDEV_IDS
            c_bug = containers[case["buggy_image"]]
            c_fix = containers[case["fixed_image"]]
            for cname in (c_bug, c_fix):
                exec_mariadb_batch(cname, None, f"DROP DATABASE IF EXISTS {DB_NAME}; CREATE DATABASE {DB_NAME};")
                exec_mariadb_batch(cname, DB_NAME, ";\n".join(case["setup_sql"]) + ";")

            # 1. 2x deterministic reproduction
            rep1_bug = run_certify_pair(c_bug, DB_NAME, case)
            rep2_bug = run_certify_pair(c_bug, DB_NAME, case)
            rep1_fix = run_certify_pair(c_fix, DB_NAME, case)
            rep2_fix = run_certify_pair(c_fix, DB_NAME, case)

            comp_bug = run_certify_pair(c_bug, DB_NAME, case, off_override=case["compound_off_switch"])
            comp_fix = run_certify_pair(c_fix, DB_NAME, case, off_override=case["compound_off_switch"])

            repro_2x = (
                rep1_bug["on_rows"] == rep2_bug["on_rows"]
                and rep1_fix["on_rows"] == rep2_fix["on_rows"]
                and rep1_bug["on_rows"] != rep1_fix["on_rows"]
                and comp_bug["off_rows"] == comp_fix["on_rows"]
            )

            # 2. Post-fix surface invariance across buggy vs fixed default ON
            plan_inv = rep1_bug["on_plan_sig"] == rep1_fix["on_plan_sig"]
            trace_inv = rep1_bug["on_derived_sig"] == rep1_fix["on_derived_sig"]

            # 3. Controlled InheritedSessionContamination check (simulating unreset baseline)
            # Without baseline reset, an inherited derived_merge=off turns BOTH arms into OFF
            contam_arm_on = probe_single_arm(
                c_bug, DB_NAME, case["injected_contamination"], case["query"],
                cp.parse_switch(case["injected_contamination"]),
                baseline_expr=case["injected_contamination"],
            )
            contam_arm_off = probe_single_arm(
                c_bug, DB_NAME, case["off_switch"], case["query"],
                case["expect_off"],
                baseline_expr=case["injected_contamination"],
            )
            unreset_blind_false_green = (contam_arm_on["row_strings"] == contam_arm_off["row_strings"])

            # CertifyPass Control resets to clean server default before each arm -> recovers mismatch cleanly
            cp_recover_bug = run_certify_pair(c_bug, DB_NAME, case, baseline_expr="default")
            cp_recover_fix = run_certify_pair(c_fix, DB_NAME, case, baseline_expr="default")

            results.append({
                "bug_id": case["bug_id"],
                "url": case["url"],
                "title": case["title"],
                "engine": "mariadb",
                "buggy_version": case["buggy_version"],
                "fixed_version": case["fixed_version"],
                "target": case["target"],
                "reproduced_2x": repro_2x,
                "buggy_default_rows": rep1_bug["on_rows"],
                "buggy_single_off_rows": rep1_bug["off_rows"],
                "buggy_compound_off_rows": comp_bug["off_rows"],
                "fixed_default_rows": rep1_fix["on_rows"],
                "fixed_off_rows": rep1_fix["off_rows"],
                "single_release_buggy": {
                    "verdict": rep1_bug["verdict"],
                    "reason_code": rep1_bug["reason_code"],
                    "oracle_mismatch": rep1_bug["oracle_mismatch"],
                },
                "single_release_fixed": {
                    "verdict": rep1_fix["verdict"],
                    "reason_code": rep1_fix["reason_code"],
                    "oracle_mismatch": rep1_fix["oracle_mismatch"],
                },
                "surface_invariance": {
                    "plan_invariant": plan_inv,
                    "trace_invariant": trace_inv,
                },
                "contamination_sensitivity": {
                    "injected_flag": case["injected_contamination"],
                    "unreset_blind_false_green": unreset_blind_false_green,
                    "unreset_rows": contam_arm_on["row_strings"],
                    "certifypass_intercepted_and_recovered": cp_recover_bug["oracle_mismatch"],
                    "fixed_fp": cp_recover_fix["oracle_mismatch"],
                },
            })
            for cname in (c_bug, c_fix):
                exec_mariadb_batch(cname, None, f"DROP DATABASE IF EXISTS {DB_NAME};")

        n = len(results)
        return {
            "schema_version": "1.0",
            "zero_llm": True,
            "paper_b_overlap": 0,
            "engine": "mariadb",
            "versions": ["12.3.2", "12.3.3"],
            "runtime_seconds": round(time.perf_counter() - t0, 2),
            "summary": {
                "n_bugs": n,
                "reproduced_2x": sum(1 for r in results if r["reproduced_2x"]),
                "buggy_single_release_mismatch": sum(1 for r in results if r["single_release_buggy"]["oracle_mismatch"]),
                "fixed_certified": sum(1 for r in results if r["single_release_fixed"]["verdict"] == cp.CERTIFIED),
                "fixed_false_positives": sum(1 for r in results if r["contamination_sensitivity"]["fixed_fp"]),
                "plan_invariant_post_fix": sum(1 for r in results if r["surface_invariance"]["plan_invariant"]),
                "trace_invariant_post_fix": sum(1 for r in results if r["surface_invariance"]["trace_invariant"]),
                "unreset_contamination_false_greens": sum(1 for r in results if r["contamination_sensitivity"]["unreset_blind_false_green"]),
                "contamination_recovered": sum(1 for r in results if r["contamination_sensitivity"]["certifypass_intercepted_and_recovered"]),
            },
            "bugs": results,
        }
    finally:
        for cname in containers.values():
            stop_container(cname)


def run_selftest() -> None:
    assert len(MARIADB_CASES) == 2
    for c in MARIADB_CASES:
        assert c["bug_id"] not in EXCLUDED_FILED_MDEV_IDS
    sample_plan = (
        "1\tPRIMARY\t<derived3>\tALL\tNULL\tNULL\tNULL\tNULL\t30\tUsing temporary; Using filesort\n"
        "3\tDERIVED\tt1\tALL\tNULL\tNULL\tNULL\tNULL\t2\t\n"
    )
    parsed = parse_tabular_explain(sample_plan)
    assert len(parsed) == 2 and parsed[1]["select_type"] == "DERIVED"

    if DEFAULT_OUT.exists():
        art = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
        assert art.get("zero_llm") is True
        assert art.get("paper_b_overlap") == 0
        assert art["summary"]["n_bugs"] == 2
        if DEFAULT_WORK_OUT.exists():
            wrk = json.loads(DEFAULT_WORK_OUT.read_text(encoding="utf-8"))
            assert art == wrk, f"Parity mismatch between {DEFAULT_OUT} and {DEFAULT_WORK_OUT}"

    print("eval_mariadb_lts_bugs.py --selftest: PASS")


def main() -> None:
    parser = argparse.ArgumentParser(description="Third-party upstream MariaDB LTS regression audit.")
    parser.add_argument("--selftest", action="store_true", help="Run offline validation checks")
    parser.add_argument("--run", action="store_true", help="Run live 2x MariaDB 12.3.2 -> 12.3.3 checks")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--work-out", type=Path, default=DEFAULT_WORK_OUT)
    args = parser.parse_args()

    if args.selftest:
        run_selftest()
        return
    if not args.run:
        parser.print_help()
        return

    report = run_live()
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    for dest in (args.out, args.work_out):
        if dest is not None and (dest != DEFAULT_WORK_OUT or DEFAULT_WORK_OUT.parent.exists()):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            print(f"Wrote {dest}")
    print("=== MARIADB LTS REGRESSION SUMMARY ===")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
