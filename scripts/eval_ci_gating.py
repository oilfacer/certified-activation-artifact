#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Clean CI Gating Comparison Experiment across all 22 distinct upstream DBMS regressions.

Evaluates pure admission-time CI gating (NO manual config edits, NO manual SQL
rewrites, NO automated repair/unblocking) across all 22 distinct third-party
upstream buggy/fixed regression pairs (20 MySQL from ``eval_bug_recovery.py`` +
2 MariaDB LTS from ``eval_mariadb_lts_bugs.py`` = 44 build evaluations), keeping
two panels and two original oracles strictly separate:

Panels (never pooled into a single denominator):
  - Panel A: Natural Unmodified Upstream Regressions (all 22 distinct pairs = 44 builds).
             Each bug runs its exact unmodified upstream SQL, schema, data, and
             clean server-default environment (resolving the 3 cross-role overlaps
             #32424884, #36448705, #38191248 once each without double-counting).
  - Panel B: Harness-Fault / Session-Contamination CI Stream (11 pairs = 22 builds:
             9 Role B-2 injected blockers + 2 MariaDB ``derived_merge=off``
             contamination cases). Runs exact injected-blocker/contaminated CI
             configurations with ZERO automated repair/unblocking.

Oracles (strictly separate sub-tables per panel):
  - Oracle 1 (Differential ON/OFF): no golden answer; fails iff rows(ON) != rows(OFF).
  - Oracle 2 (Fixed Upstream Expected-Result Assertion): golden regression assertion
             (rows_equal / row_count) on the CI execution arm.

Gating Policies per (panel, oracle, build):
  1. OrigOracle:                 no activation gate.
  2. SimpleTraceGate_Raw:        query-block-scoped positive trace only (no 0=0,
                                 no preemption/control-leak/wrapper-isolation checks).
  3. SimpleTraceGate_With0eq0:   SimpleTraceGate_Raw + conservative 0=0 abstention.
  4. SimpleTraceGate_Matched:    matched-interception control calibrated to match
                                 CertifyPass's exact fixed-build interception count
                                 (both deterministic non-peeking tiebreak AND exact
                                 analytical uniform-abstention expectation reported).
  5. CertifyPass:                3-pillar CertifyPass gate (Control readback +
                                 Observability 0=0/mismatch + Direct Witness with
                                 scoped trace, preemption, and structural wrapper
                                 isolation).

Zero LLM calls and zero forbidden network imports (verified by audit_zero_llm.py).
Uses only ephemeral ``paper-a-cig-*`` containers from pinned @sha256: digests in
``docker_pins.json``, with ``--innodb-use-native-aio=0`` for MySQL and mandatory
``try/finally`` ``docker rm -fv`` cleanup leaving 0 residual containers.
"""
from __future__ import annotations

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any
import uuid

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import certify_pass_v4 as cp  # noqa: E402
import eval_bug_recovery as ebr  # noqa: E402
import eval_mariadb_lts_bugs as emdb  # noqa: E402
import witness_repair_v4 as wr  # noqa: E402

ARTIFACT_ROOT = _SCRIPTS_DIR.parent
DATA_DIR = ARTIFACT_ROOT / "data"
PINS_PATH = ARTIFACT_ROOT / "docker_pins.json"
DEFAULT_OUT = DATA_DIR / "ci_gating_comparison.json"

DB_NAME = "paper_a_cig_eval"
CONTAINER_PREFIX = "paper-a-cig-"

# Markers for single-session docker exec batch parsing
GLOBAL_SW_MARK = "__CIG_GLOBAL_SW__"
SESSION_SW_MARK = "__CIG_SESSION_SW__"
ROWS_MARK = "__CIG_ROWS__"
TRACE_MARK = "__CIG_TRACE__"
TREE_MARK = "__CIG_TREE__"
JSON_MARK = "__CIG_JSON__"
TRAD_MARK = "__CIG_TRAD__"

# Paper-B disjointness guard (MariaDB + MySQL filed IDs must never appear here)
EXCLUDED_PAPER_B_IDS = set(emdb.EXCLUDED_FILED_MDEV_IDS)

# Deterministic order of the 5 evaluated policies
POLICY_ORDER = (
    "OrigOracle",
    "SimpleTraceGate_Raw",
    "SimpleTraceGate_With0eq0",
    "SimpleTraceGate_Matched",
    "CertifyPass",
)


# ---------------------------------------------------------------------------
# Docker image digest resolution (strictly from docker_pins.json)
# ---------------------------------------------------------------------------
def load_docker_pins(pins_path: Path = PINS_PATH) -> dict[str, dict[str, Any]]:
    raw = json.loads(pins_path.read_text(encoding="utf-8"))
    by_tag: dict[str, dict[str, Any]] = {}
    for section in (
        "core_study_images",
        "historical_regression_images",
        "reference_abstain_and_base_images",
    ):
        for entry in raw.get(section, []):
            tag = entry.get("tag")
            if tag:
                by_tag[tag] = dict(entry)
    return by_tag


def resolve_pinned_image(
    engine: str,
    version: str,
    pins: dict[str, dict[str, Any]],
    inspect_fn=None,
) -> dict[str, Any]:
    """Resolve (engine, version) to pinned @sha256: repo_digest when locally present."""
    tag = ebr.image_for(engine, version)
    pin = pins.get(tag) or {}
    repo_digest = pin.get("repo_digest")
    expected_id = pin.get("image_id")

    def _default_inspect(ref: str) -> tuple[int, str]:
        p = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", ref],
            capture_output=True,
            text=True,
        )
        return p.returncode, (p.stdout or "").strip()

    inspector = inspect_fn or _default_inspect
    used_ref = tag
    used_digest = False
    actual_id = ""
    if repo_digest:
        rc, img_id = inspector(repo_digest)
        if rc == 0 and img_id:
            used_ref = repo_digest
            used_digest = True
            actual_id = img_id
    if not actual_id:
        rc, img_id = inspector(tag)
        actual_id = img_id if rc == 0 else ""

    return {
        "engine": engine,
        "version": version,
        "tag": tag,
        "repo_digest": repo_digest,
        "resolved_ref": used_ref,
        "pinned_by_digest": used_digest,
        "expected_image_id": expected_id,
        "actual_image_id": actual_id,
        "image_id_matches_pin": (actual_id == expected_id) if (actual_id and expected_id) else None,
    }


# ---------------------------------------------------------------------------
# Canonical 22 distinct regressions (Panel A) & 11 fault-injected cases (Panel B)
# ---------------------------------------------------------------------------
def build_panel_a_specs() -> list[dict[str, Any]]:
    """Build the exact 22 distinct canonical natural upstream regression pairs.

    Sources:
      - 20 distinct MySQL pairs from eval_bug_recovery.py (Role A 8, Role B-1 6,
        Role B-2 9; 3 overlaps #32424884, #36448705, #38191248 resolved cleanly
        to one canonical natural fixture each with zero double-counting).
      - 2 MariaDB LTS pairs from eval_mariadb_lts_bugs.py (MDEV-17846, MDEV-40143).
    """
    ra_map = {s["bug_id"]: s for s in ebr.ROLE_A_SPECS}
    b1_map = {s["bug_id"]: s for s in ebr.ROLE_B1_SPECS}
    b2_map = {s["bug_id"]: s for s in ebr.ROLE_B2_SPECS}
    new_map = {b["bug_id"]: b for b in ebr.NEW_BUGS}

    specs: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(entry: dict[str, Any]) -> None:
        bid = entry["bug_id"]
        assert bid not in seen, f"Duplicate bug_id in Panel A: {bid}"
        assert bid not in EXCLUDED_PAPER_B_IDS, f"Paper-B overlap detected: {bid}"
        seen.add(bid)
        specs.append(entry)

    # 1. Role A specs (8 bugs; includes overlaps #36448705 [A+B1], #32424884 [A+B1], #38191248 [A+B2])
    for s in ebr.ROLE_A_SPECS:
        bid = s["bug_id"]
        roles = ["Role A"]
        overlap_note = ""
        if bid in b1_map:
            roles.append("Role B-1")
        if bid in b2_map:
            roles.append("Role B-2")

        if bid == "Bug#36448705":
            # Canonical natural unmodified schema is UNIQUE_36448705 (eval_bug_recovery.natural_setup),
            # BEFORE manual SchemaDePreempt ALTER TABLE. Role A's ALTER variant is also
            # recorded separately in auxiliary sensitivity metadata without double-counting.
            setup_sql = ebr.natural_setup(bid)
            overlap_note = (
                "Overlaps Role A & Role B-1; Panel A uses canonical unmodified UNIQUE KEY "
                "schema (eval_bug_recovery.natural_setup, no manual ALTER TABLE). "
                "Role A non-unique ALTER schema is logged separately in sensitivity metadata."
            )
        elif bid == "Bug#32424884":
            setup_sql = ebr.natural_setup(bid)
            overlap_note = (
                "Overlaps Role A & Role B-1; both share identical unmodified SQL/schema/data "
                "and default environment (no manual mrr_cost_based=off)."
            )
        elif bid == "Bug#38191248":
            setup_sql = ebr.natural_setup(bid)
            overlap_note = (
                "Overlaps Role A & Role B-2; Panel A uses unmodified clean default environment "
                "(no injected derived_merge=off contamination; injected case is in Panel B)."
            )
        else:
            setup_sql = ebr.natural_setup(bid)

        _add({
            "bug_id": bid,
            "engine": s.get("engine", "mysql"),
            "buggy_version": s["buggy"],
            "fixed_version": s["fixed"],
            "source_roles": roles,
            "overlap_note": overlap_note,
            "target_switch": s.get("switch"),  # None for Bug#32383712
            "target_names": [],
            "setup_sql": setup_sql,
            "query_sql": ebr.natural_query(bid),
            "expected": ebr.norm_rows(ebr.natural_expected(bid)),
            "expected_mode": "rows_equal",
            "expected_row_count": None,
            "ci_env_switch": "",
            "natural_note": s.get("note", ""),
        })

    # 2. Remaining Role B-1 specs (4 additional distinct bugs: #33767814, #37161583, #37308710, #34554755)
    for s in ebr.ROLE_B1_SPECS:
        bid = s["bug_id"]
        if bid in seen:
            continue
        # Only Bug#33767814 has an optimizer_switch surface (index_merge);
        # #37161583 (join_buffer_size spill), #37308710 (tmp_table_size/memory overflow),
        # and #34554755 (SQL_BIG_RESULT filesort) are guarded by non-switch controls.
        target_sw = new_map[bid]["target_switch"] if bid in new_map else None
        _add({
            "bug_id": bid,
            "engine": s.get("engine", "mysql"),
            "buggy_version": s["buggy"],
            "fixed_version": s["fixed"],
            "source_roles": ["Role B-1"],
            "overlap_note": "",
            "target_switch": target_sw,
            "target_names": [],
            "setup_sql": s["setup"],
            "query_sql": s["query"],
            "expected": ebr.norm_rows(s["expected"]),
            "expected_mode": s.get("expected_mode", "rows_equal"),
            "expected_row_count": s.get("expected_row_count"),
            "ci_env_switch": "",
            "natural_note": s.get("mechanism", ""),
        })

    # 3. Remaining Role B-2 specs (8 additional distinct bugs; #38191248 already added above)
    for s in ebr.ROLE_B2_SPECS:
        bid = s["bug_id"]
        if bid in seen:
            continue
        _add({
            "bug_id": bid,
            "engine": s.get("engine", "mysql"),
            "buggy_version": s["buggy"],
            "fixed_version": s["fixed"],
            "source_roles": ["Role B-2"],
            "overlap_note": (
                f"Uninjected original upstream fixture (Panel B injects {s['blocker_family']})."
            ),
            "target_switch": s.get("target_switch"),
            "target_names": [],
            "setup_sql": s["setup"],
            "query_sql": s["query"],
            "expected": ebr.norm_rows(s["expected"]),
            "expected_mode": "rows_equal",
            "expected_row_count": None,
            "ci_env_switch": "",
            "natural_note": f"Natural uninjected upstream fixture (Role B-2 family={s['blocker_family']})",
        })

    # 4. MariaDB LTS specs (2 distinct bugs: MDEV-17846, MDEV-40143)
    mdb_expected = {
        "MDEV-17846": ebr.norm_rows([["1", "10"], ["2", "NULL"]]),
        "MDEV-40143": ebr.norm_rows([["1"], ["1"]]),
    }
    for s in emdb.MARIADB_CASES:
        bid = s["bug_id"]
        _add({
            "bug_id": bid,
            "engine": "mariadb",
            "buggy_version": s["buggy_version"],
            "fixed_version": s["fixed_version"],
            "source_roles": ["MariaDB LTS"],
            "overlap_note": (
                "Uninjected clean default environment (Panel B injects derived_merge=off contamination)."
            ),
            "target_switch": s["target"],
            "target_names": list(s.get("target_names") or []),
            "setup_sql": ";\n".join(s["setup_sql"]) + ";",
            "query_sql": s["query"],
            "expected": mdb_expected[bid],
            "expected_mode": "rows_equal",
            "expected_row_count": None,
            "ci_env_switch": "",
            "natural_note": s["title"],
        })

    assert len(specs) == 22, f"Expected 22 distinct Panel A specs, got {len(specs)}"
    assert sum(1 for x in specs if x["engine"] == "mysql") == 20
    assert sum(1 for x in specs if x["engine"] == "mariadb") == 2
    return specs


def build_panel_b_specs() -> list[dict[str, Any]]:
    """Build the exact 11 Panel B harness-fault / session-contamination CI stream specs.

    Includes:
      - 9 Role B-2 injected blockers from eval_bug_recovery.py
      - 2 MariaDB derived_merge=off contamination cases from eval_mariadb_lts_bugs.py
    Pure CI admission-time gating ONLY (NO automated repair/unblocking).
    """
    specs: list[dict[str, Any]] = []
    seen: set[str] = set()

    for s in ebr.ROLE_B2_SPECS:
        bid = s["bug_id"]
        assert bid not in seen and bid not in EXCLUDED_PAPER_B_IDS
        seen.add(bid)
        family = s["blocker_family"]
        if family == "tiny_substrate":
            setup_sql = s["setup_tiny"]
            query_sql = s["query"]
            expected = ebr.norm_rows(s["expected_tiny"])
        elif family == "outer_cte_wrapper":
            setup_sql = s["setup"]
            query_sql = "WITH w AS (%s) SELECT * FROM w;" % ebr._q(s["query"])
            expected = ebr.norm_rows(s["expected"])
        else:
            setup_sql = s["setup"]
            query_sql = s["query"]
            expected = ebr.norm_rows(s["expected"])

        specs.append({
            "bug_id": bid,
            "engine": s.get("engine", "mysql"),
            "buggy_version": s["buggy"],
            "fixed_version": s["fixed"],
            "source_roles": ["Role B-2"],
            "blocker_family": family,
            "blocker_desc": s["blocker_desc"],
            "target_switch": s["target_switch"],
            "target_names": [],
            "setup_sql": setup_sql,
            "query_sql": query_sql,
            "expected": expected,
            "expected_mode": "rows_equal",
            "expected_row_count": None,
            "ci_env_switch": s.get("baseline_switch", ""),
        })

    mdb_expected = {
        "MDEV-17846": ebr.norm_rows([["1", "10"], ["2", "NULL"]]),
        "MDEV-40143": ebr.norm_rows([["1"], ["1"]]),
    }
    for s in emdb.MARIADB_CASES:
        bid = s["bug_id"]
        assert bid not in seen and bid not in EXCLUDED_PAPER_B_IDS
        seen.add(bid)
        specs.append({
            "bug_id": bid,
            "engine": "mariadb",
            "buggy_version": s["buggy_version"],
            "fixed_version": s["fixed_version"],
            "source_roles": ["MariaDB LTS"],
            "blocker_family": "inherited_session_contamination",
            "blocker_desc": f"Inherited unreset session switch {s['injected_contamination']} disables target derived_merge",
            "target_switch": s["target"],
            "target_names": list(s.get("target_names") or []),
            "setup_sql": ";\n".join(s["setup_sql"]) + ";",
            "query_sql": s["query"],
            "expected": mdb_expected[bid],
            "expected_mode": "rows_equal",
            "expected_row_count": None,
            "ci_env_switch": s["injected_contamination"],
        })

    assert len(specs) == 11, f"Expected 11 Panel B specs, got {len(specs)}"
    return specs


# ---------------------------------------------------------------------------
# Ephemeral container lifecycle (paper-a-cig-*, pinned digests, strict cleanup)
# ---------------------------------------------------------------------------
def container_name(engine: str, version: str, run_id: str) -> str:
    eng_slug = "mdb" if engine == "mariadb" else re.sub(r"[^a-zA-Z0-9]", "", engine)
    ver_slug = re.sub(r"[^a-zA-Z0-9]", "", version)
    return f"{CONTAINER_PREFIX}{eng_slug}-{ver_slug}-{run_id}"


def start_container(
    engine: str,
    version: str,
    resolved_ref: str,
    run_id: str,
    timeout_s: int = 120,
) -> str:
    cname = container_name(engine, version, run_id)
    subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
    if engine == "mariadb":
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1",
            resolved_ref,
        ]
        client = "mariadb"
    else:
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=1",
            resolved_ref, "--innodb-use-native-aio=0",
        ]
        client = "mysql"

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to start {cname} ({resolved_ref}): {(res.stderr or res.stdout).strip()[:300]}")

    deadline = time.time() + timeout_s
    ok_streak = 0
    last_err = ""
    while time.time() < deadline:
        probe = subprocess.run(
            [
                "docker", "exec", cname, client, "-uroot", "--protocol=tcp",
                "-h127.0.0.1", "--batch", "--skip-column-names", "-e", "SELECT 1;",
            ],
            capture_output=True,
            text=True,
        )
        if probe.returncode == 0 and probe.stdout.strip() == "1":
            ok_streak += 1
            if ok_streak >= 2:
                return cname
        else:
            ok_streak = 0
            last_err = (probe.stderr or probe.stdout).strip()
        time.sleep(0.5)

    subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
    raise RuntimeError(f"Container {cname} ({resolved_ref}) not ready within {timeout_s}s: {last_err[:300]}")


def cleanup_all_containers(containers: dict[tuple[str, str], str], run_id: str) -> dict[str, Any]:
    removed: dict[str, str] = {}
    targets = list(set(containers.values()))
    ps = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name={CONTAINER_PREFIX}", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
    )
    for ln in (ps.stdout or "").splitlines():
        nm = ln.strip()
        if nm and nm.endswith("-" + run_id) and nm not in targets:
            targets.append(nm)

    def _rm_one(cname: str) -> tuple[str, str]:
        r = subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
        return cname, "removed" if r.returncode == 0 else (r.stderr or r.stdout).strip()[:200]

    if targets:
        with ThreadPoolExecutor(max_workers=min(16, len(targets))) as ex:
            for cname, status in ex.map(_rm_one, targets):
                removed[cname] = status
    containers.clear()

    ps_after = subprocess.run(
        ["docker", "ps", "-a", "--filter", f"name={CONTAINER_PREFIX}", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
    )
    residual_run = [
        ln.strip() for ln in (ps_after.stdout or "").splitlines()
        if ln.strip() and ln.strip().endswith("-" + run_id)
    ]
    residual_any = [
        ln.strip() for ln in (ps_after.stdout or "").splitlines()
        if ln.strip()
    ]
    return {
        "removed_count": len(removed),
        "removed": removed,
        "residual_run_containers": residual_run,
        "residual_prefix_containers": residual_any,
        "zero_residual": len(residual_any) == 0,
    }


# ---------------------------------------------------------------------------
# Single-arm live execution & trace/plan signal extraction (MySQL + MariaDB)
# ---------------------------------------------------------------------------
def _parse_switch_map(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in (text or "").split(","):
        tok = tok.strip()
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip().lower()] = v.strip().lower()
    return out


def _fmt_switch_map(sw: dict[str, str]) -> str:
    return ",".join(f"{k}={sw[k]}" for k in sorted(sw))


def _build_arm_sql(
    engine: str,
    setup_sql: str,
    query_sql: str,
    switch_expr: str,
) -> str:
    q = ebr._q(query_sql)
    setup = (setup_sql or "").strip()
    parts = [
        f"DROP DATABASE IF EXISTS {DB_NAME};",
        f"CREATE DATABASE {DB_NAME};",
        f"USE {DB_NAME};",
        setup,
        f"SELECT '{GLOBAL_SW_MARK}', @@GLOBAL.optimizer_switch;",
    ]
    if switch_expr:
        safe_sw = switch_expr.replace("'", "''")
        parts.append(f"SET SESSION optimizer_switch='{safe_sw}';")
    parts.append(f"SELECT '{SESSION_SW_MARK}', @@SESSION.optimizer_switch;")
    parts.append("SET SESSION optimizer_trace='enabled=on';")
    parts.append(f"SELECT '{ROWS_MARK}';")
    parts.append(q + ";")
    parts.append(f"SELECT '{TRACE_MARK}', TRACE FROM information_schema.OPTIMIZER_TRACE LIMIT 1;")
    parts.append("SET SESSION optimizer_trace='enabled=off';")
    if engine == "mariadb":
        parts.append(f"SELECT '{TRAD_MARK}';")
        parts.append(f"EXPLAIN FORMAT=TRADITIONAL {q};")
        parts.append(f"SELECT '{JSON_MARK}';")
        parts.append(f"EXPLAIN FORMAT=JSON {q};")
    else:
        parts.append(f"SELECT '{TREE_MARK}';")
        parts.append(f"EXPLAIN FORMAT=TREE {q};")
        parts.append(f"SELECT '{JSON_MARK}';")
        parts.append(f"EXPLAIN FORMAT=JSON {q};")
    parts.append(f"DROP DATABASE IF EXISTS {DB_NAME};")
    return "\n".join(p for p in parts if p)


def _exec_arm(
    cname: str,
    engine: str,
    version: str,
    setup_sql: str,
    query_sql: str,
    switch_expr: str,
    target_switch: str | None,
    target_names: list[str] | None = None,
    timeout_s: int = 120,
) -> dict[str, Any]:
    sql = _build_arm_sql(engine, setup_sql, query_sql, switch_expr)
    client = "mariadb" if engine == "mariadb" else "mysql"
    cmd = [
        "docker", "exec", "-i", cname, client, "-uroot", "--protocol=tcp",
        "-h127.0.0.1", "--batch", "--raw", "--force", "--skip-column-names",
    ]
    p = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=timeout_s)
    stderr = "\n".join(
        ln for ln in p.stderr.splitlines()
        if "Using a password" not in ln and "Warning" not in ln
    )
    lines = p.stdout.splitlines()

    global_sw_raw = ebr._section_prefixed(lines, GLOBAL_SW_MARK, SESSION_SW_MARK) or ""
    session_sw_raw = ebr._section_prefixed(lines, SESSION_SW_MARK, ROWS_MARK) or ""
    global_sw_line = global_sw_raw.splitlines()[0].strip() if global_sw_raw else ""
    session_sw_line = session_sw_raw.splitlines()[0].strip() if session_sw_raw else ""

    rows_sec = ebr._section(lines, ROWS_MARK, TRACE_MARK)
    rows: list[tuple[Any, ...]] = []
    if rows_sec:
        for ln in rows_sec:
            if ln.strip() == "":
                continue
            rows.append(tuple(ln.split("\t")))
    norm_r = ebr.norm_rows(rows)

    next_after_trace = TRAD_MARK if engine == "mariadb" else TREE_MARK
    trace_text = ebr._section_prefixed(lines, TRACE_MARK, next_after_trace) or ""
    trad_sec = ebr._section(lines, TRAD_MARK, JSON_MARK) if engine == "mariadb" else []
    tree_sec = ebr._section(lines, TREE_MARK, JSON_MARK) if engine != "mariadb" else []
    json_sec = ebr._section(lines, JSON_MARK, None) or []

    trad_text = "\n".join(trad_sec).strip() if trad_sec else ""
    tree_text = "\n".join(tree_sec).strip() if tree_sec else ""
    json_text = "\n".join(json_sec).strip() if json_sec else ""
    plan_rows = emdb.parse_tabular_explain(trad_text) if (engine == "mariadb" and trad_text) else []

    switch_unavailable = bool(re.search(
        r"ERROR 1231|Unknown system variable|ERROR 3999|does not yet support|"
        r"Variable '.*' is not available", stderr, re.I
    ))
    fatal = bool(re.search(r"ERROR (1049|1050|1051|1054|1064|1146|1305)\b", stderr))
    usable = (rows_sec is not None) and (not switch_unavailable) and (not fatal)

    global_map = _parse_switch_map(global_sw_line)
    session_map = _parse_switch_map(session_sw_line)
    requested_map = _parse_switch_map(switch_expr)
    switch_readback_ok = all(session_map.get(k) == v for k, v in requested_map.items())
    if not switch_readback_ok and not switch_unavailable:
        switch_unavailable = True
        usable = False

    cell: dict[str, Any] = {
        "engine": engine,
        "version": version,
        "container": cname,
        "switch_expr": switch_expr,
        "target_switch": target_switch or "",
        "target_names": list(target_names or []),
        "query": query_sql,
        "rows": norm_r,
        "row_count": len(norm_r),
        "usable": usable,
        "switch_unavailable": switch_unavailable,
        "switch_readback_ok": switch_readback_ok,
        "error": stderr[:500],
        "effective_switch": session_sw_line,
        "global_switch_map": global_map,
        "session_switch_map": session_map,
        "plan_tree": tree_text,
        "plan_json": json_text,
        "plan_rows": plan_rows,
        "trace": trace_text,
        "trace_available": bool(trace_text.strip()),
        "trace_hash": ebr._hash(ebr.norm_trace(trace_text)),
        "plan_tree_hash": ebr._hash(ebr.norm_plan_tree(tree_text or trad_text)),
        "plan_json_hash": ebr._hash(ebr.norm_plan_json(json_text)),
    }
    cell["signals"] = analyze_arm_signals(cell, target_switch=target_switch, target_names=target_names)
    return cell


def detect_passthrough_outer_cte_wrapper(query_sql: str, engine: str = "mysql") -> bool:
    """Generic AST check: True iff query is wrapped in a pure pass-through outer CTE shell.

    Uses witness_repair_v4._isolate_sql(query, 'mysql') and requires semantic equivalence
    (iso_sem=True) + 'cte_strip', so legitimate CTEs with outer WHERE/JOIN/GROUP clauses
    (like MDEV-40143) return False while pure pass-through wrappers like
    ``WITH w AS (<inner>) SELECT * FROM w`` return True.
    """
    if not (query_sql or "").strip():
        return False
    _unwrapped, iso_changed, iso_notes, iso_sem = wr._isolate_sql(query_sql, "mysql")
    return bool(iso_changed and "cte_strip" in iso_notes and iso_sem)


def analyze_arm_signals(
    cell: dict[str, Any],
    target_switch: str | None,
    target_names: list[str] | None = None,
) -> dict[str, Any]:
    """Unified query-block-scoped trace/plan signal analyzer for MySQL & MariaDB."""
    target = (target_switch or "").strip()
    if not target:
        return {
            "target": "",
            "status": "ABSENT",
            "target_seen": False,
            "target_applied": False,
            "target_rejected": False,
            "competing": [],
            "isolated": True,
            "wrapper_hijack": False,
            "evidence": "no target optimizer switch",
        }

    engine = cell.get("engine", "mysql")
    if engine == "mariadb":
        trace_obj = ebr._parse_json_obj(cell.get("trace") or "")
        cp_sig = cp.collect_signals(trace_obj) if trace_obj else cp.empty_signals()
        rule = {
            "id": target,
            "target": target,
            "target_names": list(target_names or []),
        }
        ver = cp.detect_target(rule, cp_sig, cell.get("plan_rows"))
        st = ver.get("status", "ABSENT")
        _blk, others = cp.blocked_by(rule, cp_sig)
        wrapper_hijack = detect_passthrough_outer_cte_wrapper(cell.get("query") or "", "mariadb")
        return {
            "target": target,
            "status": st,
            "target_seen": st in ("APPLIED", "REJECTED"),
            "target_applied": st == "APPLIED",
            "target_rejected": st == "REJECTED",
            "competing": list(others),
            "isolated": not wrapper_hijack,
            "wrapper_hijack": wrapper_hijack,
            "evidence": ver.get("evidence") or ver.get("cause") or "",
        }

    # MySQL: reuse eval_bug_recovery.analyze_signals + generic pass-through CTE wrapper check
    sig = ebr.analyze_signals(cell, target_switch=target)
    if target in ("derived_merge", "derived_condition_pushdown", "semijoin"):
        if detect_passthrough_outer_cte_wrapper(cell.get("query") or "", "mysql"):
            sig["wrapper_hijack"] = True
            sig["isolated"] = False
            if sig.get("evidence"):
                sig["evidence"] += "; pass-through outer CTE wrapper hijack"
            else:
                sig["evidence"] = "pass-through outer CTE wrapper hijack"
    return sig


# ---------------------------------------------------------------------------
# Pure Admission-Time CI Gating Evaluators (Offline-testable, zero peeking!)
# ---------------------------------------------------------------------------
def check_control_hygiene(
    cell_on: dict[str, Any],
    cell_off: dict[str, Any] | None,
    target_switch: str | None,
    is_diff_mode: bool,
    allowed_non_default_switches: set[str] | None = None,
) -> dict[str, Any]:
    """CertifyPass Control Pillar audit (readback + unexpected session-switch leaks).

    Compares @@SESSION.optimizer_switch against @@GLOBAL.optimizer_switch and
    verifies that the target switch actually matches the intended ON/OFF state
    and no unexpected non-target switches leaked from a contaminated session.
    """
    target = (target_switch or "").strip().lower()
    allowed = set(allowed_non_default_switches or ())
    if target:
        allowed.add(target)

    if not target:
        return {"control_ok": True, "reason_code": None, "detail": "no switch surface", "leaks": {}}

    # Check readback & availability first
    if cell_on.get("switch_unavailable") or (cell_off and cell_off.get("switch_unavailable")):
        return {
            "control_ok": False,
            "reason_code": "SWITCH_UNAVAILABLE",
            "detail": "target switch unavailable/rejected on this build",
            "leaks": {},
        }
    if not cell_on.get("switch_readback_ok", True) or (cell_off and not cell_off.get("switch_readback_ok", True)):
        return {
            "control_ok": False,
            "reason_code": "EPOCH_DRIFT",
            "detail": "switch readback mismatch on executed arm(s)",
            "leaks": {},
        }
    if not cell_on.get("usable") or (cell_off and not cell_off.get("usable")):
        return {
            "control_ok": False,
            "reason_code": "EPOCH_DRIFT",
            "detail": "one arm produced no usable query result",
            "leaks": {},
        }

    on_g = cell_on.get("global_switch_map") or {}
    on_s = cell_on.get("session_switch_map") or {}
    off_g = (cell_off.get("global_switch_map") or {}) if cell_off else {}
    off_s = (cell_off.get("session_switch_map") or {}) if cell_off else {}

    # 1. Detect unexpected non-target session overrides (inherited contamination / cross-switch leak)
    leaks: dict[str, dict[str, str | None]] = {}
    for k, gv in on_g.items():
        sv = on_s.get(k)
        if sv is not None and sv != gv and k not in allowed:
            leaks[k] = {"global": gv, "session_on": sv}
    if cell_off:
        for k, gv in off_g.items():
            sv = off_s.get(k)
            if sv is not None and sv != gv and k not in allowed:
                leaks.setdefault(k, {"global": gv})["session_off"] = sv

    if leaks:
        return {
            "control_ok": False,
            "reason_code": "CONTROL_CONTAMINATION",
            "detail": f"unexpected non-target session switch override(s): {sorted(leaks.keys())}",
            "leaks": leaks,
        }

    # 2. In differential ON/OFF mode, verify ON arm actually has target=on and OFF arm has target=off.
    #    In single-arm fixed-assertion mode (is_diff_mode=False), flag target=off ONLY when server
    #    global default is 'on' (inherited session contamination disabling the target switch);
    #    when server global default is already 'off' (e.g., hypergraph_optimizer / batched_key_access),
    #    control is clean and Direct Witness handles unactivated target honestly.
    if is_diff_mode and cell_off is not None:
        on_val = on_s.get(target)
        off_val = off_s.get(target)
        if on_val is not None and on_val != "on":
            return {
                "control_ok": False,
                "reason_code": "CONTROL_CONTAMINATION",
                "detail": f"ON arm inherited {target}={on_val} instead of on",
                "leaks": {target: {"expected": "on", "actual": on_val}},
            }
        if off_val is not None and off_val != "off":
            return {
                "control_ok": False,
                "reason_code": "CONTROL_CONTAMINATION",
                "detail": f"OFF arm had {target}={off_val} instead of off",
                "leaks": {target: {"expected": "off", "actual": off_val}},
            }
    else:
        g_val = on_g.get(target)
        s_val = on_s.get(target)
        if g_val == "on" and s_val is not None and s_val != "on":
            return {
                "control_ok": False,
                "reason_code": "CONTROL_CONTAMINATION",
                "detail": f"CI session inherited {target}={s_val} overriding server default {target}=on",
                "leaks": {target: {"global": g_val, "session_exec": s_val}},
            }

    return {"control_ok": True, "reason_code": None, "detail": "clean session control", "leaks": {}}


def certify_pass_gate(
    cell_on: dict[str, Any],
    cell_off: dict[str, Any],
    target_switch: str | None,
    control: dict[str, Any],
    check_row_diff: bool = True,
) -> dict[str, Any]:
    """Authentic single-release Algorithm 1 (CertifyPass) verdict with Control + Observability + Direct.

    When ``check_row_diff=False`` (used under Oracle 2 so the fixed expected-result
    oracle is held strictly constant without smuggling a differential ON/OFF result
    oracle into CertifyPass), Observability still refuses vacuous 0-row executions
    on ``cell_on`` while Effect checks Direct activation, structural wrapper
    isolation, and trace-only OFF-arm preemption without inspecting ``cell_off['rows']``.
    """
    target = (target_switch or "").strip()
    if not target:
        return {
            "verdict": "ABSTAIN",
            "reason_code": "NO_SURFACE",
            "detail": "no optimizer switch exists for this regression",
            "vacuous_zero_eq_zero": False,
            "oracle_mismatch": False,
            "wrapper_hijack": False,
            "preempted": False,
            "control_ok": True,
        }

    if not control.get("control_ok", True):
        return {
            "verdict": "ABSTAIN",
            "reason_code": control.get("reason_code") or "CONTROL_CONTAMINATION",
            "detail": control.get("detail") or "control check failed",
            "vacuous_zero_eq_zero": False,
            "oracle_mismatch": False,
            "wrapper_hijack": False,
            "preempted": False,
            "control_ok": False,
        }

    rows_on = cell_on.get("rows") or []
    rows_off = cell_off.get("rows") or []
    if check_row_diff:
        if len(rows_on) == 0 and len(rows_off) == 0:
            return {
                "verdict": "ABSTAIN",
                "reason_code": "DEGENERATE_0EQ0",
                "detail": "0==0 vacuous: both ON and OFF arms returned 0 rows",
                "vacuous_zero_eq_zero": True,
                "oracle_mismatch": False,
                "wrapper_hijack": False,
                "preempted": False,
                "control_ok": True,
            }
        if not ebr.rows_equal(rows_on, rows_off):
            v = "REFUTED" if (len(rows_on) == 0 or len(rows_off) == 0) else "ABSTAIN"
            return {
                "verdict": v,
                "reason_code": "DEGENERATE_MISMATCH",
                "detail": "counterfactual ON/OFF arms disagree on query result",
                "vacuous_zero_eq_zero": False,
                "oracle_mismatch": True,
                "wrapper_hijack": False,
                "preempted": False,
                "control_ok": True,
            }
    else:
        # Strict fixed-oracle mode: check vacuous empty output on cell_on ONLY (no OFF-arm row diff)
        if len(rows_on) == 0:
            return {
                "verdict": "ABSTAIN",
                "reason_code": "DEGENERATE_0EQ0",
                "detail": "0-row vacuous execution on CI arm (fixed-oracle activation gate)",
                "vacuous_zero_eq_zero": True,
                "oracle_mismatch": False,
                "wrapper_hijack": False,
                "preempted": False,
                "control_ok": True,
            }

    if not (cell_on.get("trace_available") and cell_off.get("trace_available")):
        return {
            "verdict": "ABSTAIN",
            "reason_code": "NO_SURFACE",
            "detail": "optimizer trace unavailable on one or both arms",
            "vacuous_zero_eq_zero": False,
            "oracle_mismatch": False,
            "wrapper_hijack": False,
            "preempted": False,
            "control_ok": True,
        }

    sig_on = cell_on.get("signals") or {}
    sig_off = cell_off.get("signals") or {}
    on_st = sig_on.get("status", "ABSENT")
    off_st = sig_off.get("status", "ABSENT")
    wrapper_hijack = bool(sig_on.get("wrapper_hijack", False))
    isolated = bool(sig_on.get("isolated", True)) and not wrapper_hijack
    comp_on = set(sig_on.get("competing") or [])
    comp_off = set(sig_off.get("competing") or [])
    pre_set = wr.G_PRE.get(target, set())
    preempted = (
        (on_st == "APPLIED" and off_st != "APPLIED" and bool(comp_off & pre_set))
        or (on_st != "APPLIED" and bool((comp_on | comp_off) & pre_set))
    )

    if wrapper_hijack:
        return {
            "verdict": "REFUTED",
            "reason_code": "WRAPPER_HIJACK",
            "detail": f"structural wrapper isolation failed: {sig_on.get('evidence', 'outer wrapper')}",
            "vacuous_zero_eq_zero": False,
            "oracle_mismatch": False,
            "wrapper_hijack": True,
            "preempted": False,
            "control_ok": True,
        }

    if on_st == "APPLIED" and off_st != "APPLIED" and isolated and not preempted:
        return {
            "verdict": "CERTIFIED",
            "reason_code": "DIRECT_WITNESS",
            "detail": "target pass APPLIED on ON, inactive on OFF, clean control, non-vacuous observability",
            "vacuous_zero_eq_zero": False,
            "oracle_mismatch": False,
            "wrapper_hijack": False,
            "preempted": False,
            "control_ok": True,
        }

    if preempted or (
        on_st != "APPLIED"
        and (comp_on or comp_off)
        and cell_on.get("trace_hash") != cell_off.get("trace_hash")
    ):
        return {
            "verdict": "REFUTED",
            "reason_code": "PREEMPTED",
            "detail": f"competing pass captures query or OFF arm: {sorted(comp_on | comp_off)}",
            "vacuous_zero_eq_zero": False,
            "oracle_mismatch": False,
            "wrapper_hijack": False,
            "preempted": True,
            "control_ok": True,
        }

    if on_st == "APPLIED" and off_st == "APPLIED":
        return {
            "verdict": "REFUTED",
            "reason_code": "BLOCKED",
            "detail": "switch-inert: target pass applied in both ON and OFF arms",
            "vacuous_zero_eq_zero": False,
            "oracle_mismatch": False,
            "wrapper_hijack": False,
            "preempted": False,
            "control_ok": True,
        }

    return {
        "verdict": "REFUTED",
        "reason_code": "BLOCKED",
        "detail": f"target pass guarded off/absent in both arms (on={on_st}, off={off_st})",
        "vacuous_zero_eq_zero": False,
        "oracle_mismatch": False,
        "wrapper_hijack": False,
        "preempted": False,
        "control_ok": True,
    }


def fixed_assertion_passes(cell: dict[str, Any], spec: dict[str, Any]) -> bool:
    """Evaluate Oracle 2 (Fixed Upstream Expected-Result Assertion) on one executed arm."""
    if not cell.get("usable"):
        return False
    rows = cell.get("rows") or []
    if spec.get("expected_mode") == "row_count":
        n_exp = int(spec["expected_row_count"])
        if len(rows) != n_exp:
            return False
    return ebr.rows_equal(rows, spec["expected"])


def _policy_outcome(decision: str, reason: str) -> dict[str, str]:
    """Normalize CI decision into {GREEN, FAIL, INVALID_REFUTED, ABSTAIN}."""
    assert decision in ("GREEN", "FAIL", "INVALID_REFUTED", "ABSTAIN")
    return {"decision": decision, "reason": reason}


def evaluate_oracle1_policies(
    cell_on: dict[str, Any],
    cell_off: dict[str, Any],
    spec: dict[str, Any],
    panel: str,
    control: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate Oracle 1 (Differential ON/OFF) + all base gating policies on one build."""
    target = spec.get("target_switch")
    rows_on = cell_on.get("rows") or []
    rows_off = cell_off.get("rows") or []
    oracle_pass = bool(cell_on.get("usable") and cell_off.get("usable") and ebr.rows_equal(rows_on, rows_off))

    sig_on = cell_on.get("signals") or {}
    sig_off = cell_off.get("signals") or {}
    on_app = bool(sig_on.get("target_applied"))
    off_app = bool(sig_off.get("target_applied"))
    is_zero_eq_zero = (len(rows_on) == 0 and len(rows_off) == 0)

    # Control pillar check (CertifyPass) — reuses precomputed independent readback if passed
    if control is None:
        control = check_control_hygiene(cell_on, cell_off, target, is_diff_mode=True)
    cp_res = certify_pass_gate(cell_on, cell_off, target, control)

    # Policy 1: OrigOracle
    if not oracle_pass:
        p_orig = _policy_outcome("FAIL", "ORACLE_DIFF_MISMATCH")
        p_st_raw = _policy_outcome("FAIL", "ORACLE_DIFF_MISMATCH")
        p_st_0 = _policy_outcome("FAIL", "ORACLE_DIFF_MISMATCH")
        p_cp = _policy_outcome("FAIL", "ORACLE_DIFF_MISMATCH")
    else:
        p_orig = _policy_outcome("GREEN", "ORACLE_PASS")

        # Policy 2: SimpleTraceGate_Raw (scoped positive trace only: no 0=0, no preemption/control/wrapper)
        if not target:
            p_st_raw = _policy_outcome("ABSTAIN", "NO_SURFACE")
        elif not (cell_on.get("trace_available") and cell_off.get("trace_available")):
            p_st_raw = _policy_outcome("ABSTAIN", "NO_TRACE")
        elif on_app and (not off_app):
            p_st_raw = _policy_outcome("GREEN", "SCOPED_TRACE_ON_NOT_OFF")
        else:
            p_st_raw = _policy_outcome("INVALID_REFUTED", f"TRACE_NOT_TOGGLED(on={sig_on.get('status')},off={sig_off.get('status')})")

        # Policy 3: SimpleTraceGate_With0eq0 (only applies 0=0 abstention when SimpleTraceGate_Raw
        # would otherwise pass GREEN; preserves INVALID_REFUTED when trace already proved non-execution)
        if p_st_raw["decision"] == "GREEN" and is_zero_eq_zero:
            p_st_0 = _policy_outcome("ABSTAIN", "DEGENERATE_0EQ0")
        else:
            p_st_0 = dict(p_st_raw)

        # Policy 5: CertifyPass
        if cp_res["verdict"] == "CERTIFIED":
            p_cp = _policy_outcome("GREEN", cp_res["reason_code"])
        elif cp_res["verdict"] == "REFUTED":
            p_cp = _policy_outcome("INVALID_REFUTED", cp_res["reason_code"])
        else:
            p_cp = _policy_outcome("ABSTAIN", cp_res["reason_code"])

    # Non-peeking tiebreak features for SimpleTraceGate_Matched
    comp_count = len(set(sig_on.get("competing") or []) | set(sig_off.get("competing") or []))

    return {
        "oracle_pass": oracle_pass,
        "is_zero_eq_zero": is_zero_eq_zero,
        "on_applied": on_app,
        "off_applied": off_app,
        "on_status": sig_on.get("status", "ABSENT"),
        "off_status": sig_off.get("status", "ABSENT"),
        "competing_on": list(sig_on.get("competing") or []),
        "competing_off": list(sig_off.get("competing") or []),
        "competing_union_count": comp_count,
        "wrapper_hijack": bool(sig_on.get("wrapper_hijack", False)),
        "control": control,
        "certify_pass_raw": cp_res,
        "policies": {
            "OrigOracle": p_orig,
            "SimpleTraceGate_Raw": p_st_raw,
            "SimpleTraceGate_With0eq0": p_st_0,
            "CertifyPass": p_cp,
        },
    }


def evaluate_oracle2_policies(
    cell_exec: dict[str, Any],
    cell_cp_off: dict[str, Any],
    spec: dict[str, Any],
    panel: str,
    control: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate Oracle 2 (Fixed Expected Assertion) + all base gating policies on one build.

    Holds the Fixed Expected-Result Assertion strictly constant across ALL policies:
    - OrigOracle: passes iff fixed upstream expected-result assertion passes on cell_exec.
    - SimpleTraceGate_Raw: fails if assertion fails; else GREEN iff scoped positive trace
      on cell_exec shows target pass APPLIED (no 0=0, no preemption/control/wrapper checks).
    - SimpleTraceGate_With0eq0: same, plus abstains on 0-row cell_exec ONLY when
      SimpleTraceGate_Raw would otherwise return GREEN (preserving INVALID_REFUTED when
      trace already proves non-execution).
    - CertifyPass: fails if assertion fails; else evaluates 3-pillar activation gating
      directly on cell_exec (Control hygiene on cell_exec + 0-row Observability on cell_exec
      + Direct activation, structural wrapper isolation, and trace-only OFF-arm preemption
      via cell_cp_off). Does NOT silently flip target=on or compare rows(ON) != rows(OFF),
      so Oracle 2 never smuggles Oracle 1's differential oracle into CertifyPass.
    """
    target = spec.get("target_switch")
    oracle_pass = fixed_assertion_passes(cell_exec, spec)

    sig_exec = cell_exec.get("signals") or {}
    exec_app = bool(sig_exec.get("target_applied"))
    exec_zero = (len(cell_exec.get("rows") or []) == 0)

    # Strict fixed-oracle CertifyPass: Control & Observability operate directly on cell_exec
    # (NO silent flip to target=on, NO rows(ON) != rows(OFF) differential smuggling).
    if control is None:
        control = check_control_hygiene(cell_exec, None, target, is_diff_mode=False)
    cp_res = certify_pass_gate(cell_exec, cell_cp_off, target, control, check_row_diff=False)

    if not oracle_pass:
        p_orig = _policy_outcome("FAIL", "ORACLE_ASSERTION_FAIL")
        p_st_raw = _policy_outcome("FAIL", "ORACLE_ASSERTION_FAIL")
        p_st_0 = _policy_outcome("FAIL", "ORACLE_ASSERTION_FAIL")
        p_cp = _policy_outcome("FAIL", "ORACLE_ASSERTION_FAIL")
    else:
        p_orig = _policy_outcome("GREEN", "ORACLE_PASS")

        if not target:
            p_st_raw = _policy_outcome("ABSTAIN", "NO_SURFACE")
        elif not cell_exec.get("trace_available"):
            p_st_raw = _policy_outcome("ABSTAIN", "NO_TRACE")
        elif exec_app:
            p_st_raw = _policy_outcome("GREEN", "SCOPED_TRACE_EXEC_APPLIED")
        else:
            p_st_raw = _policy_outcome("INVALID_REFUTED", f"TRACE_NOT_APPLIED({sig_exec.get('status')})")

        if p_st_raw["decision"] == "GREEN" and exec_zero:
            p_st_0 = _policy_outcome("ABSTAIN", "DEGENERATE_0EQ0")
        else:
            p_st_0 = dict(p_st_raw)

        if cp_res["verdict"] == "CERTIFIED":
            p_cp = _policy_outcome("GREEN", cp_res["reason_code"])
        elif cp_res["verdict"] == "REFUTED":
            p_cp = _policy_outcome("INVALID_REFUTED", cp_res["reason_code"])
        else:
            p_cp = _policy_outcome("ABSTAIN", cp_res["reason_code"])

    sig_off = cell_cp_off.get("signals") or {}
    comp_count = len(set(sig_exec.get("competing") or []) | set(sig_off.get("competing") or []))

    # Transparent auxiliary note (not used in main Oracle 2 policies): whether adding
    # a counterfactual OFF-arm result comparison would have exposed an OFF-arm bug.
    counterfactual_off_row_mismatch = bool(
        target
        and control.get("control_ok")
        and cell_exec.get("usable")
        and cell_cp_off.get("usable")
        and not ebr.rows_equal(cell_exec.get("rows") or [], cell_cp_off.get("rows") or [])
    )

    return {
        "oracle_pass": oracle_pass,
        "exec_zero_rows": exec_zero,
        "exec_applied": exec_app,
        "exec_status": sig_exec.get("status", "ABSENT"),
        "cp_off_applied": bool(sig_off.get("target_applied")),
        "competing_union_count": comp_count,
        "wrapper_hijack": bool(sig_exec.get("wrapper_hijack", False)),
        "control": control,
        "certify_pass_raw": cp_res,
        "diagnostic_counterfactual_off_row_mismatch": counterfactual_off_row_mismatch,
        "policies": {
            "OrigOracle": p_orig,
            "SimpleTraceGate_Raw": p_st_raw,
            "SimpleTraceGate_With0eq0": p_st_0,
            "CertifyPass": p_cp,
        },
    }


# ---------------------------------------------------------------------------
# Policy-Independent Fixed-Fixture Ground Truth, Orthogonal Root-Cause
# Diagnostic Attribution (DiagExact), and Matched-Interception Calibration
# ---------------------------------------------------------------------------
GT_ROOT_CAUSE_TAXONOMY = (
    "control_contamination",
    "wrapper_hijack",
    "pass_not_executed",
    "off_arm_preempted",
    "tiny_substrate_degenerate",
)


def assign_fixed_fixture_ground_truth(
    spec: dict[str, Any],
    panel: str,
    oracle_key: str,
    fixed_arms: dict[str, Any],
    fixed_control: dict[str, Any],
) -> dict[str, Any]:
    """Assign a strictly policy-independent ground-truth fixed-fixture label ONCE per (panel, oracle, bug_id).

    NEVER reads any policy verdict or reason code (structurally absent from signature).
    Uses ONLY independent fixture metadata, @@SESSION vs @@GLOBAL switch readback,
    structural pass-through CTE wrapper detection, and actual target-pass trace
    execution on the fixed build's executed arm(s).

    Shared binary partition (applied identically to EVERY policy):
      - BROKEN_FIXTURE:
          1. Session control contamination / unavailable switch / readback mismatch
             (gt_root_cause='control_contamination'), OR
          2. Pass-through outer CTE wrapper hijack
             (gt_root_cause='wrapper_hijack'), OR
          3. Target pass genuinely did NOT execute cleanly on the fixed build's
             execution arm(s) (gt_root_cause='pass_not_executed'), OR
          4. Panel B explicitly injected tiny_substrate blocker even when trace
             shows the target pass applied on non-empty rows
             (gt_root_cause='tiny_substrate_degenerate').
      - VALID_FIXTURE (transparently sub-bucketed):
          * 'unverifiable_no_surface': target_switch is None (no DBMS switch surface),
          * 'valid_exec_empty_0eq0':   no blocker, pass ran cleanly, legitimate 0-row output,
          * 'valid_exec_nonempty':     no blocker, pass ran cleanly, non-empty output.
    """
    target = (spec.get("target_switch") or "").strip()
    fam = (spec.get("blocker_family") or "").strip()

    if not target:
        return {
            "gt_label": "VALID_FIXTURE",
            "gt_sub_label": "unverifiable_no_surface",
            "gt_root_cause": None,
            "gt_rationale": "no_surface",
            "pass_ran_on_fixed": False,
            "control_clean_on_fixed": True,
            "wrapper_hijack_on_fixed": False,
            "empty_output_on_fixed": False,
            "injected_blocker_family": fam,
        }

    if oracle_key == "oracle1_diff_on_off":
        arm_on = fixed_arms["o1_on"]
        arm_off = fixed_arms["o1_off"]
        pass_ran = bool(arm_on.get("target_applied")) and not bool(arm_off.get("target_applied"))
        is_empty = (int(arm_on.get("row_count", 0)) == 0 and int(arm_off.get("row_count", 0)) == 0)
        wh = bool(arm_on.get("wrapper_hijack", False))
    else:
        arm_ex = fixed_arms["o2_exec"]
        pass_ran = bool(arm_ex.get("target_applied"))
        is_empty = (int(arm_ex.get("row_count", 0)) == 0)
        wh = bool(arm_ex.get("wrapper_hijack", False))

    ctrl_clean = bool(fixed_control.get("control_ok", True))

    base = {
        "pass_ran_on_fixed": pass_ran,
        "control_clean_on_fixed": ctrl_clean,
        "wrapper_hijack_on_fixed": wh,
        "empty_output_on_fixed": is_empty,
        "injected_blocker_family": fam,
    }

    if not ctrl_clean:
        return {
            **base,
            "gt_label": "BROKEN_FIXTURE",
            "gt_sub_label": "injected_control_contamination",
            "gt_root_cause": "control_contamination",
            "gt_rationale": "injected_blocker",
        }

    if wh or fam == "outer_cte_wrapper":
        return {
            **base,
            "gt_label": "BROKEN_FIXTURE",
            "gt_sub_label": "injected_wrapper_hijack",
            "gt_root_cause": "wrapper_hijack",
            "gt_rationale": "injected_blocker",
        }

    if not pass_ran:
        is_injected_tiny = (panel == "panel_b_harness_faults" and fam == "tiny_substrate")
        return {
            **base,
            "gt_label": "BROKEN_FIXTURE",
            "gt_sub_label": "tiny_substrate_pass_not_executed" if is_injected_tiny else "pass_not_executed",
            "gt_root_cause": "pass_not_executed",
            "gt_rationale": "injected_blocker" if is_injected_tiny else "target_pass_not_executed_on_fixed",
        }

    if panel == "panel_b_harness_faults" and fam == "tiny_substrate":
        return {
            **base,
            "gt_label": "BROKEN_FIXTURE",
            "gt_sub_label": "injected_tiny_substrate",
            "gt_root_cause": "tiny_substrate_degenerate",
            "gt_rationale": "injected_blocker",
        }

    if is_empty:
        return {
            **base,
            "gt_label": "VALID_FIXTURE",
            "gt_sub_label": "valid_exec_empty_0eq0",
            "gt_root_cause": None,
            "gt_rationale": "valid_pass_executed",
        }

    return {
        **base,
        "gt_label": "VALID_FIXTURE",
        "gt_sub_label": "valid_exec_nonempty",
        "gt_root_cause": None,
        "gt_rationale": "valid_pass_executed",
    }


def score_fixed_admission(decision: str, gt: dict[str, Any]) -> str:
    """Dimension 1 (Admission Outcome & Cost): depends ONLY on (decision, shared gt_label).

    Deliberately does NOT accept any policy reason code, making it structurally
    impossible for diagnostic reason strings to shift BrkInt vs ValidBlk counts.
    """
    if decision == "GREEN":
        return "fixed_true_green"
    if decision == "FAIL":
        return "fixed_oracle_fail"
    if gt["gt_label"] == "BROKEN_FIXTURE":
        return "fixed_broken_intercepted"
    return "fixed_valid_blocked"


def score_fixed_root_cause_diag(
    decision: str,
    reason: str,
    gt: dict[str, Any],
) -> bool | None:
    """Dimension 2 (Root-Cause Diagnostic Attribution): orthogonal to admission cost.

    Returns None on VALID_FIXTURE builds; on BROKEN_FIXTURE builds, returns True iff
    the policy intercepted the build AND emitted a specific, accurate root-cause
    diagnosis matching the independent gt_root_cause.
    """
    if gt["gt_label"] != "BROKEN_FIXTURE":
        return None
    gt_rc = gt.get("gt_root_cause")
    if not gt_rc or decision in ("GREEN", "FAIL"):
        return False
    r = (reason or "").strip()
    if r == "MATCHED_CALIBRATION_ABSTAIN":
        return False
    if gt_rc == "control_contamination":
        return r in ("CONTROL_CONTAMINATION", "EPOCH_DRIFT", "SWITCH_UNAVAILABLE")
    if gt_rc == "wrapper_hijack":
        return r == "WRAPPER_HIJACK"
    if gt_rc == "pass_not_executed":
        return (
            r in ("BLOCKED", "PREEMPTED")
            or r.startswith("TRACE_NOT_TOGGLED")
            or r.startswith("TRACE_NOT_APPLIED")
        )
    if gt_rc == "off_arm_preempted":
        return r == "PREEMPTED"
    if gt_rc == "tiny_substrate_degenerate":
        return r in ("SUB_FLOOR", "TINY_SUBSTRATE")
    return False


def _valid_block_policy_trigger(reason: str) -> str:
    """Diagnostic label explaining why a policy blocked a VALID_FIXTURE build."""
    r = (reason or "").strip()
    if r in ("NO_SURFACE", "NO_TRACE"):
        return "no_surface"
    if r == "MATCHED_CALIBRATION_ABSTAIN":
        return "matched_calibration"
    if r == "DEGENERATE_0EQ0":
        return "zero_eq_zero"
    if r == "PREEMPTED":
        return "off_arm_preempt"
    if r == "DEGENERATE_MISMATCH":
        return "counterfactual_mismatch"
    return "other_valid_block"


def attach_matched_interception_policy(
    records: list[dict[str, Any]],
    panel: str,
    oracle_key: str,
) -> dict[str, Any]:
    """Attach SimpleTraceGate_Matched to every per-bug record for one (panel, oracle).

    Calibrates SimpleTraceGate_With0eq0 to match CertifyPass's exact fixed-build
    interception count (K_cp) using a strictly blind deterministic tiebreak
    (lexicographic bug_id order over SimpleTraceGate_With0eq0-GREEN fixed builds,
    using zero GT/trace/preemption/buggy features), AND computes BOTH exact analytical
    uniform-abstention expectations under the unified shared GT labels:
      1. Matched total fixed interceptions (E[FixInt] == FixInt_cp)
      2. Matched unified valid-fixture nuisance cost (E[ValidBlk] == ValidBlk_cp)
    """
    k_cp = sum(
        1 for r in records
        if r[oracle_key]["fixed"]["policies"]["CertifyPass"]["decision"] != "GREEN"
    )
    k_st0 = sum(
        1 for r in records
        if r[oracle_key]["fixed"]["policies"]["SimpleTraceGate_With0eq0"]["decision"] != "GREEN"
    )
    delta = max(0, k_cp - k_st0)

    def _admission_counts(pol_name: str) -> tuple[int, int]:
        brk = 0
        val = 0
        for r in records:
            gt = r[oracle_key]["fixed_fixture_gt"]
            p_dec = r[oracle_key]["fixed"]["policies"][pol_name]["decision"]
            bkt = score_fixed_admission(p_dec, gt)
            if bkt == "fixed_broken_intercepted":
                brk += 1
            elif bkt == "fixed_valid_blocked":
                val += 1
        return brk, val

    _brk_cp, val_cp = _admission_counts("CertifyPass")
    brk_st0, val_st0 = _admission_counts("SimpleTraceGate_With0eq0")
    delta_valid_blk = max(0, val_cp - val_st0)

    # Identify builds where SimpleTraceGate_With0eq0 returned GREEN
    st0_green_fixed_recs = [
        r for r in records
        if r[oracle_key]["fixed"]["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "GREEN"
    ]
    st0_green_buggy_recs = [
        r for r in records
        if r[oracle_key]["buggy"]["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "GREEN"
    ]

    # Strictly blind deterministic tiebreak over fixed-GREEN candidates (bug_id order only)
    ranked_fixed = sorted(st0_green_fixed_recs, key=lambda r: r["bug_id"])
    extra_abstain_ids = {r["bug_id"] for r in ranked_fixed[:delta]}

    for r in records:
        bid = r["bug_id"]
        for btag in ("buggy", "fixed"):
            pols = r[oracle_key][btag]["policies"]
            base = pols["SimpleTraceGate_With0eq0"]
            if base["decision"] == "GREEN" and bid in extra_abstain_ids:
                pols["SimpleTraceGate_Matched"] = _policy_outcome(
                    "ABSTAIN", "MATCHED_CALIBRATION_ABSTAIN"
                )
            else:
                pols["SimpleTraceGate_Matched"] = _policy_outcome(base["decision"], base["reason"])

    g_fixed = len(st0_green_fixed_recs)
    g_fixed_valid = sum(
        1 for r in st0_green_fixed_recs
        if r[oracle_key]["fixed_fixture_gt"]["gt_label"] == "VALID_FIXTURE"
    )
    g_fixed_broken = sum(
        1 for r in st0_green_fixed_recs
        if r[oracle_key]["fixed_fixture_gt"]["gt_label"] == "BROKEN_FIXTURE"
    )
    assert g_fixed_valid + g_fixed_broken == g_fixed

    g_buggy = len(st0_green_buggy_recs)
    p_total = (delta / g_fixed) if (delta > 0 and g_fixed > 0) else 0.0
    p_valid_blk = (
        min(1.0, delta_valid_blk / g_fixed_valid)
        if (delta_valid_blk > 0 and g_fixed_valid > 0)
        else 0.0
    )

    exp_tot_brk = round(brk_st0 + p_total * g_fixed_broken, 3)
    exp_tot_val = round(val_st0 + p_total * g_fixed_valid, 3)
    exp_vb_bugfg = round(g_buggy * (1.0 - p_valid_blk), 3)
    exp_vb_fixint = round(k_st0 + p_valid_blk * g_fixed, 3)
    exp_vb_brk = round(brk_st0 + p_valid_blk * g_fixed_broken, 3)
    exp_vb_val = round(val_st0 + p_valid_blk * g_fixed_valid, 3)

    return {
        "k_certifypass_fixed_intercepted": k_cp,
        "k_simple_trace_with0eq0_fixed_intercepted": k_st0,
        "delta_extra_fixed_interceptions": delta,
        "calibration_mode": (
            "already_matched_or_lower_cp_cost" if delta == 0 else "calibrated_to_cp_fixed_interceptions"
        ),
        "extra_abstained_bug_ids_deterministic": sorted(extra_abstain_ids),
        "st0_green_fixed_total": g_fixed,
        "st0_green_fixed_valid_count": g_fixed_valid,
        "st0_green_fixed_broken_count": g_fixed_broken,
        "uniform_abstention_rate_p": round(p_total, 4),
        "analytical_expected_buggy_false_greens": round(g_buggy * (1.0 - p_total), 3),
        "analytical_expected_fixed_true_greens": round(g_fixed - delta, 3),
        "analytical_expected_fixed_intercepted_total": round(k_st0 + delta, 3),
        "analytical_expected_fixed_broken_intercepted": exp_tot_brk,
        "analytical_expected_fixed_valid_blocked": exp_tot_val,
        "analytical_expected_fixed_false_block_or_0eq0": exp_tot_val,
        "valid_blocked_matched_cp_valid_blk": val_cp,
        "valid_blocked_matched_st0_valid_blk": val_st0,
        "valid_blocked_matched_delta": delta_valid_blk,
        "valid_blocked_matched_p": round(p_valid_blk, 4),
        "valid_blocked_matched_expected_buggy_false_greens": exp_vb_bugfg,
        "valid_blocked_matched_expected_fixed_intercepted_total": exp_vb_fixint,
        "valid_blocked_matched_expected_fixed_broken_intercepted": exp_vb_brk,
        "valid_blocked_matched_expected_fixed_valid_blocked": exp_vb_val,
        "nuisance_matched_cp_fblk": val_cp,
        "nuisance_matched_st0_fblk": val_st0,
        "nuisance_matched_delta": delta_valid_blk,
        "nuisance_matched_p": round(p_valid_blk, 4),
        "nuisance_matched_expected_buggy_false_greens": exp_vb_bugfg,
    }


def summarize_panel_oracle(
    records: list[dict[str, Any]],
    panel: str,
    oracle_key: str,
    matched_meta: dict[str, Any],
) -> dict[str, Any]:
    """Compute orthogonal Dimension 1 (Admission Cost) & Dimension 2 (DiagExact) summaries.

    Uses the SINGLE shared policy-independent ``fixed_fixture_gt`` per record across
    ALL 5 policies so admission metrics (BrkInt, ValidBlk) never depend on policy
    reason strings, while root-cause diagnostic accuracy (DiagExact) is scored
    orthogonally on BROKEN_FIXTURE builds.
    """
    n = len(records)

    # Summarize the shared policy-independent GT fixture partition once
    gt_broken_total = 0
    gt_valid_total = 0
    gt_sub_counts: dict[str, int] = {}
    gt_rc_counts: dict[str, int] = {}
    gt_rat_counts: dict[str, int] = {}
    per_bug_gt_table: list[dict[str, Any]] = []
    for r in records:
        gt = r[oracle_key]["fixed_fixture_gt"]
        if gt["gt_label"] == "BROKEN_FIXTURE":
            gt_broken_total += 1
            rc = gt["gt_root_cause"]
            gt_rc_counts[rc] = gt_rc_counts.get(rc, 0) + 1
        else:
            gt_valid_total += 1
        sub = gt["gt_sub_label"]
        gt_sub_counts[sub] = gt_sub_counts.get(sub, 0) + 1
        rat = gt["gt_rationale"]
        gt_rat_counts[rat] = gt_rat_counts.get(rat, 0) + 1
        per_bug_gt_table.append({
            "bug_id": r["bug_id"],
            "target_switch": r.get("target_switch"),
            "blocker_family": r.get("blocker_family", ""),
            "gt_label": gt["gt_label"],
            "gt_sub_label": gt["gt_sub_label"],
            "gt_root_cause": gt["gt_root_cause"],
            "gt_rationale": gt["gt_rationale"],
            "pass_ran_on_fixed": gt["pass_ran_on_fixed"],
            "control_clean_on_fixed": gt["control_clean_on_fixed"],
            "wrapper_hijack_on_fixed": gt["wrapper_hijack_on_fixed"],
            "empty_output_on_fixed": gt["empty_output_on_fixed"],
        })
    assert gt_broken_total + gt_valid_total == n

    policies_out: dict[str, Any] = {}

    for pol in POLICY_ORDER:
        buggy_fg = 0
        buggy_fail = 0
        buggy_ref = 0
        buggy_abs = 0

        fixed_tg = 0
        fixed_fail = 0
        fixed_int_tot = 0
        fixed_brk_int = 0
        fixed_val_blk = 0
        fixed_val_sub: dict[str, int] = {}
        fixed_val_trig: dict[str, int] = {}
        fixed_brk_rc: dict[str, int] = {}
        fixed_sub: dict[str, int] = {}

        diag_exact_cnt = 0
        diag_miss_details: list[dict[str, Any]] = []

        for r in records:
            b_dec = r[oracle_key]["buggy"]["policies"][pol]["decision"]
            if b_dec == "GREEN":
                buggy_fg += 1
            elif b_dec == "FAIL":
                buggy_fail += 1
            elif b_dec == "INVALID_REFUTED":
                buggy_ref += 1
            elif b_dec == "ABSTAIN":
                buggy_abs += 1

            gt = r[oracle_key]["fixed_fixture_gt"]
            f_out = r[oracle_key]["fixed"]["policies"][pol]
            f_dec = f_out["decision"]
            f_rsn = f_out["reason"]

            bkt = score_fixed_admission(f_dec, gt)
            d_ok = score_fixed_root_cause_diag(f_dec, f_rsn, gt)
            f_out["admission_bucket"] = bkt
            f_out["diag_exact"] = d_ok

            if bkt == "fixed_true_green":
                fixed_tg += 1
            elif bkt == "fixed_oracle_fail":
                fixed_fail += 1
            elif bkt == "fixed_broken_intercepted":
                fixed_int_tot += 1
                fixed_brk_int += 1
                rc_key = gt["gt_root_cause"] or "other_broken"
                fixed_brk_rc[rc_key] = fixed_brk_rc.get(rc_key, 0) + 1
                fixed_sub[rc_key] = fixed_sub.get(rc_key, 0) + 1
            else:
                assert bkt == "fixed_valid_blocked"
                fixed_int_tot += 1
                fixed_val_blk += 1
                vsub = gt["gt_sub_label"]
                fixed_val_sub[vsub] = fixed_val_sub.get(vsub, 0) + 1
                trig = _valid_block_policy_trigger(f_rsn)
                fixed_val_trig[trig] = fixed_val_trig.get(trig, 0) + 1
                fixed_sub[trig] = fixed_sub.get(trig, 0) + 1

            if gt["gt_label"] == "BROKEN_FIXTURE":
                if d_ok:
                    diag_exact_cnt += 1
                else:
                    diag_miss_details.append({
                        "bug_id": r["bug_id"],
                        "gt_root_cause": gt["gt_root_cause"],
                        "intercepted": (bkt == "fixed_broken_intercepted"),
                        "decision": f_dec,
                        "reason": f_rsn,
                    })

        # Sanity invariants
        assert buggy_fg + buggy_fail + buggy_ref + buggy_abs == n
        assert fixed_tg + fixed_fail + fixed_int_tot == n
        assert fixed_brk_int + fixed_val_blk == fixed_int_tot
        assert fixed_brk_int <= gt_broken_total
        assert fixed_val_blk <= gt_valid_total
        assert diag_exact_cnt <= fixed_brk_int

        diag_over_tot = round(diag_exact_cnt / gt_broken_total, 4) if gt_broken_total > 0 else None
        diag_over_int = round(diag_exact_cnt / fixed_brk_int, 4) if fixed_brk_int > 0 else None

        entry: dict[str, Any] = {
            "n_pairs": n,
            "buggy_false_greens": buggy_fg,
            "buggy_caught_oracle_fail": buggy_fail,
            "buggy_intercepted_refuted": buggy_ref,
            "buggy_intercepted_abstained": buggy_abs,
            "buggy_not_green_total": buggy_fail + buggy_ref + buggy_abs,
            "fixed_true_greens": fixed_tg,
            "fixed_oracle_fails": fixed_fail,
            "fixed_intercepted_total": fixed_int_tot,
            # Dimension 1 (Unified policy-independent admission counts)
            "fixed_broken_intercepted": fixed_brk_int,
            "fixed_broken_total": gt_broken_total,
            "fixed_valid_blocked": fixed_val_blk,
            "fixed_valid_total": gt_valid_total,
            "fixed_valid_blocked_sub_breakdown": dict(sorted(fixed_val_sub.items())),
            "fixed_valid_blocked_trigger_breakdown": dict(sorted(fixed_val_trig.items())),
            "fixed_broken_intercepted_gt_root_cause_breakdown": dict(sorted(fixed_brk_rc.items())),
            # Backward-compatible aliases (identical to unified policy-independent counts)
            "fixed_broken_fixture": fixed_brk_int,
            "fixed_false_block_or_0eq0": fixed_val_blk,
            "fixed_interception_sub_breakdown": dict(sorted(fixed_sub.items())),
            # Dimension 2 (Orthogonal root-cause diagnostic attribution)
            "fixed_broken_diag_exact": diag_exact_cnt,
            "fixed_broken_diag_exact_over_total_broken": diag_over_tot,
            "fixed_broken_diag_exact_over_intercepted_broken": diag_over_int,
            "fixed_broken_diag_exact_ratio_total": f"{diag_exact_cnt}/{gt_broken_total}",
            "fixed_broken_diag_exact_ratio_intercepted": f"{diag_exact_cnt}/{fixed_brk_int}",
            "fixed_broken_diag_miss_details": diag_miss_details,
        }
        if pol == "SimpleTraceGate_Matched":
            entry["matched_calibration"] = matched_meta
        policies_out[pol] = entry

    return {
        "panel": panel,
        "oracle": oracle_key,
        "n_pairs": n,
        "n_build_evaluations": 2 * n,
        "fixed_fixture_gt_summary": {
            "policy_independent": True,
            "total_fixed_builds": n,
            "broken_fixture_total": gt_broken_total,
            "valid_fixture_total": gt_valid_total,
            "gt_sub_label_counts": dict(sorted(gt_sub_counts.items())),
            "gt_root_cause_counts": dict(sorted(gt_rc_counts.items())),
            "gt_rationale_counts": dict(sorted(gt_rat_counts.items())),
            "per_bug_gt_table": per_bug_gt_table,
        },
        "policies": policies_out,
    }


# ---------------------------------------------------------------------------
# Live benchmark driver
# ---------------------------------------------------------------------------
def _arms_for_panel_a(spec: dict[str, Any]) -> tuple[str, str, str]:
    """Return (o1_on_sw, o1_off_sw, o2_exec_sw) for Panel A (clean natural env)."""
    t = spec.get("target_switch")
    if t:
        return f"{t}=on", f"{t}=off", ""
    return "", "", ""


def _arms_for_panel_b(spec: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Return (o1_on_sw, o1_off_sw, o2_exec_sw, cp_o2_on_sw, cp_o2_off_sw) for Panel B.

    Pure admission-time gating on the exact injected-blocker / contaminated CI stream:
    - inherited_session_contamination: unreset session inherits ci_env_switch (target=off),
      so unreset ON arm runs with ci_env_switch (target stays off!) and OFF arm adds target=off.
    - cross_switch_preemption: ci_env_switch sets a DIFFERENT switch (e.g., derived_merge=off),
      while target switch toggles ON/OFF on top of ci_env_switch.
    - outer_cte_wrapper / tiny_substrate / active_pass_preemption: ci_env_switch applies to
      Oracle 2 execution arm, while target switch toggles ON/OFF cleanly on Oracle 1 / CertifyPass.
    """
    t = (spec.get("target_switch") or "").strip()
    fam = spec["blocker_family"]
    env_sw = (spec.get("ci_env_switch") or "").strip()
    env_map = _parse_switch_map(env_sw)

    if fam == "inherited_session_contamination":
        # Unreset CI harness: ON arm stays contaminated (target remains off in env_map!)
        on_sw = _fmt_switch_map(env_map)
        off_map = dict(env_map)
        off_map[t] = "off"
        off_sw = _fmt_switch_map(off_map)
        exec_sw = on_sw
        return on_sw, off_sw, exec_sw, on_sw, off_sw

    if fam == "cross_switch_preemption":
        # Non-target switch (e.g. derived_merge=off) persists in CI environment
        on_map = dict(env_map)
        on_map[t] = "on"
        off_map = dict(env_map)
        off_map[t] = "off"
        on_sw = _fmt_switch_map(on_map)
        off_sw = _fmt_switch_map(off_map)
        exec_sw = _fmt_switch_map(env_map)
        return on_sw, off_sw, exec_sw, on_sw, off_sw

    # active_pass_preemption, outer_cte_wrapper, tiny_substrate
    on_sw = f"{t}=on" if t else ""
    off_sw = f"{t}=off" if t else ""
    exec_sw = env_sw
    return on_sw, off_sw, exec_sw, on_sw, off_sw


def _brief_arm(cell: dict[str, Any]) -> dict[str, Any]:
    sig = cell.get("signals") or {}
    return {
        "switch_expr": cell.get("switch_expr", ""),
        "rows": [list(r) for r in (cell.get("rows") or [])],
        "row_count": cell.get("row_count", 0),
        "usable": cell.get("usable", False),
        "error": cell.get("error", ""),
        "target_status": sig.get("status", "ABSENT"),
        "target_applied": bool(sig.get("target_applied")),
        "competing": list(sig.get("competing") or []),
        "wrapper_hijack": bool(sig.get("wrapper_hijack", False)),
        "evidence": sig.get("evidence", ""),
        "trace_hash": cell.get("trace_hash", ""),
        "plan_tree_hash": cell.get("plan_tree_hash", ""),
    }


def evaluate_panel_pair(
    spec: dict[str, Any],
    panel: str,
    containers: dict[tuple[str, str], str],
) -> dict[str, Any]:
    engine = spec["engine"]
    target = spec.get("target_switch")
    tnames = spec.get("target_names") or []

    if panel == "panel_a_natural":
        o1_on_sw, o1_off_sw, o2_exec_sw = _arms_for_panel_a(spec)
        cp_o2_on_sw, cp_o2_off_sw = o1_on_sw, o1_off_sw
    else:
        o1_on_sw, o1_off_sw, o2_exec_sw, cp_o2_on_sw, cp_o2_off_sw = _arms_for_panel_b(spec)

    def _run_build(
        ver: str,
        assign_gt: bool = False,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
        cname = containers[(engine, ver)]
        cache: dict[str, dict[str, Any]] = {}

        def _get(sw: str) -> dict[str, Any]:
            if sw not in cache:
                cache[sw] = _exec_arm(
                    cname, engine, ver, spec["setup_sql"], spec["query_sql"],
                    sw, target, target_names=tnames,
                )
            return cache[sw]

        c_o1_on = _get(o1_on_sw)
        c_o1_off = _get(o1_off_sw)
        c_o2_exec = _get(o2_exec_sw)
        c_cp_off = _get(cp_o2_off_sw)

        arms_info = {
            "o1_on": _brief_arm(c_o1_on),
            "o1_off": _brief_arm(c_o1_off),
            "o2_exec": _brief_arm(c_o2_exec),
        }

        # Independent session/global control readback (computed before any policy)
        o1_ctrl = check_control_hygiene(c_o1_on, c_o1_off, target, is_diff_mode=True)
        o2_ctrl = check_control_hygiene(c_o2_exec, None, target, is_diff_mode=False)

        # Assign policy-independent fixed-fixture GT labels strictly BEFORE scoring any policy
        gt_o1 = (
            assign_fixed_fixture_ground_truth(spec, panel, "oracle1_diff_on_off", arms_info, o1_ctrl)
            if assign_gt
            else None
        )
        gt_o2 = (
            assign_fixed_fixture_ground_truth(spec, panel, "oracle2_fixed_expected", arms_info, o2_ctrl)
            if assign_gt
            else None
        )

        o1_eval = evaluate_oracle1_policies(c_o1_on, c_o1_off, spec, panel, control=o1_ctrl)
        o2_eval = evaluate_oracle2_policies(c_o2_exec, c_cp_off, spec, panel, control=o2_ctrl)
        return o1_eval, o2_eval, arms_info, gt_o1, gt_o2

    bug_o1, bug_o2, bug_arms, _, _ = _run_build(spec["buggy_version"], assign_gt=False)
    fix_o1, fix_o2, fix_arms, fix_gt_o1, fix_gt_o2 = _run_build(spec["fixed_version"], assign_gt=True)

    rec: dict[str, Any] = {
        "bug_id": spec["bug_id"],
        "engine": engine,
        "buggy_version": spec["buggy_version"],
        "fixed_version": spec["fixed_version"],
        "source_roles": list(spec.get("source_roles") or []),
        "target_switch": target,
        "ci_env_switch": spec.get("ci_env_switch", ""),
        "expected": [list(r) for r in spec["expected"]],
        "expected_mode": spec.get("expected_mode", "rows_equal"),
        "oracle1_diff_on_off": {"fixed_fixture_gt": fix_gt_o1, "buggy": bug_o1, "fixed": fix_o1},
        "oracle2_fixed_expected": {"fixed_fixture_gt": fix_gt_o2, "buggy": bug_o2, "fixed": fix_o2},
        "arms": {"buggy": bug_arms, "fixed": fix_arms},
    }
    if spec.get("overlap_note"):
        rec["overlap_note"] = spec["overlap_note"]
    if spec.get("blocker_family"):
        rec["blocker_family"] = spec["blocker_family"]
        rec["blocker_desc"] = spec.get("blocker_desc", "")
    return rec


def run_live() -> dict[str, Any]:
    t0 = time.perf_counter()
    run_id = uuid.uuid4().hex[:8]
    pins = load_docker_pins()
    panel_a_specs = build_panel_a_specs()
    panel_b_specs = build_panel_b_specs()

    # Collect unique (engine, version) pairs across both panels
    needed: set[tuple[str, str]] = set()
    for s in panel_a_specs + panel_b_specs:
        needed.add((s["engine"], s["buggy_version"]))
        needed.add((s["engine"], s["fixed_version"]))

    resolved_images = {
        (eng, ver): resolve_pinned_image(eng, ver, pins)
        for eng, ver in sorted(needed)
    }

    containers: dict[tuple[str, str], str] = {}
    cleanup_report: dict[str, Any] = {}

    try:
        # Start all required pinned containers in parallel
        def _boot(item: tuple[tuple[str, str], dict[str, Any]]) -> tuple[tuple[str, str], str]:
            (eng, ver), info = item
            cname = start_container(eng, ver, info["resolved_ref"], run_id)
            return (eng, ver), cname

        with ThreadPoolExecutor(max_workers=min(12, len(resolved_images))) as ex:
            for key, cname in ex.map(_boot, sorted(resolved_images.items())):
                containers[key] = cname

        # Evaluate Panel A (22 distinct natural pairs)
        panel_a_records: list[dict[str, Any]] = []
        for s in panel_a_specs:
            panel_a_records.append(evaluate_panel_pair(s, "panel_a_natural", containers))

        # Auxiliary sensitivity check for Bug#36448705 under Role A's ALTER non-unique schema
        # (strictly outside the 22-pair Panel A denominator — logged transparently for review)
        spec_364_alter = dict(next(x for x in panel_a_specs if x["bug_id"] == "Bug#36448705"))
        spec_364_alter["setup_sql"] = ebr.depreempt_setup("Bug#36448705")
        spec_364_alter["overlap_note"] = "Auxiliary sensitivity only: Role A non-unique ALTER schema (not pooled in Panel A)."
        sens_364_alter = evaluate_panel_pair(spec_364_alter, "panel_a_natural", containers)

        # Evaluate Panel B (11 injected-blocker / contaminated CI stream pairs)
        panel_b_records: list[dict[str, Any]] = []
        for s in panel_b_specs:
            panel_b_records.append(evaluate_panel_pair(s, "panel_b_harness_faults", containers))

        # Attach matched-interception calibration & compute summaries per (panel, oracle)
        pa_o1_match = attach_matched_interception_policy(panel_a_records, "panel_a_natural", "oracle1_diff_on_off")
        pa_o2_match = attach_matched_interception_policy(panel_a_records, "panel_a_natural", "oracle2_fixed_expected")
        pb_o1_match = attach_matched_interception_policy(panel_b_records, "panel_b_harness_faults", "oracle1_diff_on_off")
        pb_o2_match = attach_matched_interception_policy(panel_b_records, "panel_b_harness_faults", "oracle2_fixed_expected")

        pa_o1_sum = summarize_panel_oracle(panel_a_records, "panel_a_natural", "oracle1_diff_on_off", pa_o1_match)
        pa_o2_sum = summarize_panel_oracle(panel_a_records, "panel_a_natural", "oracle2_fixed_expected", pa_o2_match)
        pb_o1_sum = summarize_panel_oracle(panel_b_records, "panel_b_harness_faults", "oracle1_diff_on_off", pb_o1_match)
        pb_o2_sum = summarize_panel_oracle(panel_b_records, "panel_b_harness_faults", "oracle2_fixed_expected", pb_o2_match)

    finally:
        cleanup_report = cleanup_all_containers(containers, run_id)

    elapsed = round(time.perf_counter() - t0, 2)
    return {
        "schema_version": "2.0",
        "experiment": "Clean CI Gating Comparison Experiment (Pure Admission-Time Gating)",
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "zero_llm": True,
        "paper_b_overlap": 0,
        "runtime_seconds": elapsed,
        "container_prefix": CONTAINER_PREFIX,
        "docker_images_used": [resolved_images[k] for k in sorted(resolved_images)],
        "cleanup": cleanup_report,
        "design_invariants": {
            "panel_a_distinct_pairs": len(panel_a_records),
            "panel_a_build_evaluations": 2 * len(panel_a_records),
            "panel_a_mysql_pairs": sum(1 for r in panel_a_records if r["engine"] == "mysql"),
            "panel_a_mariadb_pairs": sum(1 for r in panel_a_records if r["engine"] == "mariadb"),
            "panel_b_pairs": len(panel_b_records),
            "panel_b_build_evaluations": 2 * len(panel_b_records),
            "cross_role_overlaps_deduplicated": ["Bug#32424884", "Bug#36448705", "Bug#38191248"],
            "panels_strictly_separated": True,
            "manual_edits_or_repairs_applied": False,
            "policy_independent_fixed_gt_labels": True,
            "orthogonal_diag_exact_scoring": True,
        },
        "panel_a_natural": {
            "description": (
                "Natural unmodified upstream regressions (all 22 distinct pairs = 44 builds). "
                "Exact original SQL, schema, data, and clean server-default environment."
            ),
            "oracle1_diff_on_off_summary": pa_o1_sum,
            "oracle2_fixed_expected_summary": pa_o2_sum,
            "records": panel_a_records,
            "sensitivity_36448705_role_a_alter": sens_364_alter,
        },
        "panel_b_harness_faults": {
            "description": (
                "Harness-fault / session-contamination CI stream (11 pairs = 22 builds: "
                "9 Role B-2 cases + 2 MariaDB derived_merge=off contamination cases). "
                "Note: matching eval_bug_recovery.py Role B-2, the 2 active_pass_preemption "
                "specs (Bug#32113029, Bug#36918913) keep default derived_merge=on / semijoin=on, "
                "while the other 9 inject session-contamination, cross-switch-preemption, "
                "outer-CTE-wrapper, or tiny-substrate blockers. Pure admission-time CI gating "
                "with ZERO automated repair/unblocking."
            ),
            "oracle1_diff_on_off_summary": pb_o1_sum,
            "oracle2_fixed_expected_summary": pb_o2_sum,
            "records": panel_b_records,
        },
    }


# ---------------------------------------------------------------------------
# Offline Selftest (zero Docker, zero network, zero disk writes)
# ---------------------------------------------------------------------------
def _static_zero_llm_check() -> list[str]:
    src = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden_roots = {
        "requests", "httpx", "aiohttp", "urllib", "http", "socket",
        "openai", "anthropic", "litellm", "boto3", "google", "langchain",
        "transformers", "torch", "cohere", "mistralai", "ollama", "vllm",
    }
    bad: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0].lower() in forbidden_roots:
                    bad.append(a.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0].lower() in forbidden_roots:
                bad.append(node.module)
    return sorted(set(bad))


def run_selftest(verbose: bool = False) -> int:
    checks: list[tuple[str, bool, str]] = []

    def chk(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, bool(ok), detail))
        if verbose:
            print(f"[{'PASS' if ok else 'FAIL'}] {name}{(': ' + detail) if detail else ''}")

    # 1. Zero-LLM / zero-network AST audit
    bad_imp = _static_zero_llm_check()
    chk("zero_llm_zero_network_ast", bad_imp == [], f"bad={bad_imp}")

    # 2. Exact 22 Panel A + 11 Panel B counts, deduplication, zero Paper-B overlap
    pa = build_panel_a_specs()
    pb = build_panel_b_specs()
    pa_ids = [s["bug_id"] for s in pa]
    pb_ids = [s["bug_id"] for s in pb]
    counts_ok = (
        len(pa) == 22
        and len(set(pa_ids)) == 22
        and sum(1 for s in pa if s["engine"] == "mysql") == 20
        and sum(1 for s in pa if s["engine"] == "mariadb") == 2
        and len(pb) == 11
        and len(set(pb_ids)) == 11
        and set(pb_ids).issubset(set(pa_ids))
        and set(pa_ids).isdisjoint(EXCLUDED_PAPER_B_IDS)
        and container_name("mysql", "8.0.23", "abcd1234") == "paper-a-cig-mysql-8023-abcd1234"
        and container_name("mariadb", "12.3.2", "abcd1234") == "paper-a-cig-mdb-1232-abcd1234"
    )
    chk("spec_counts_dedup_and_disjointness", counts_ok, f"pa={len(pa)} pb={len(pb)}")

    # 3. Docker pins resolution (offline mock inspector)
    pins = load_docker_pins()
    r_pin = resolve_pinned_image(
        "mysql", "8.0.23", pins,
        inspect_fn=lambda ref: (0, pins["mysql:8.0.23"]["image_id"]) if "@sha256:" in ref else (1, ""),
    )
    r_fall = resolve_pinned_image(
        "mysql", "8.0.23", pins,
        inspect_fn=lambda ref: (1, "") if "@sha256:" in ref else (0, pins["mysql:8.0.23"]["image_id"]),
    )
    pins_ok = (
        r_pin["pinned_by_digest"] is True
        and "@sha256:" in r_pin["resolved_ref"]
        and r_pin["image_id_matches_pin"] is True
        and r_fall["pinned_by_digest"] is False
        and r_fall["resolved_ref"] == "mysql:8.0.23"
    )
    chk("docker_pins_digest_resolution_and_fallback", pins_ok)

    # 4. Generic pass-through CTE wrapper detector: catches Bug#34060289 wrapped, 0 FPs on all 22 natural queries
    nat_wrap_hits = [s["bug_id"] for s in pa if detect_passthrough_outer_cte_wrapper(s["query_sql"], s["engine"])]
    b340_wrap = next(s for s in pb if s["bug_id"] == "Bug#34060289")
    wrap_ok = (nat_wrap_hits == []) and detect_passthrough_outer_cte_wrapper(b340_wrap["query_sql"], "mysql")
    chk("passthrough_outer_cte_wrapper_detection", wrap_ok, f"natural_fps={nat_wrap_hits}")

    # 5. Control pillar hygiene + 4-policy differentiation (0=0, wrapper hijack, preemption, contamination)
    def _mk_cell(rows, status, applied, comp=None, wh=False, gmap=None, smap=None, target="derived_merge"):
        return {
            "usable": True, "switch_unavailable": False, "switch_readback_ok": True,
            "trace_available": True, "trace_hash": "t_on" if applied else "t_off",
            "rows": rows, "row_count": len(rows),
            "global_switch_map": gmap or {"derived_merge": "on", "firstmatch": "on"},
            "session_switch_map": smap or {"derived_merge": "on" if applied else "off", "firstmatch": "on"},
            "signals": {
                "target": target, "status": status, "target_applied": applied,
                "competing": list(comp or []), "isolated": not wh, "wrapper_hijack": wh,
            },
        }

    # Case A: 0=0 vacuous (SimpleTraceGate_Raw -> GREEN, SimpleTraceGate_With0eq0 & CertifyPass -> ABSTAIN)
    sp_dm = {"bug_id": "T1", "target_switch": "derived_merge", "expected": [], "expected_mode": "rows_equal"}
    c_on_0 = _mk_cell([], "APPLIED", True)
    c_off_0 = _mk_cell([], "REJECTED", False)
    ev_0 = evaluate_oracle1_policies(c_on_0, c_off_0, sp_dm, "panel_a_natural")
    ok_0 = (
        ev_0["policies"]["OrigOracle"]["decision"] == "GREEN"
        and ev_0["policies"]["SimpleTraceGate_Raw"]["decision"] == "GREEN"
        and ev_0["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "ABSTAIN"
        and ev_0["policies"]["CertifyPass"]["decision"] == "ABSTAIN"
    )

    # Case B: Outer CTE wrapper hijack with non-empty rows (SimpleTraceGate_Raw & With0eq0 -> GREEN, CertifyPass -> INVALID_REFUTED)
    c_on_wh = _mk_cell([("1",)], "APPLIED", True, wh=True)
    c_off_wh = _mk_cell([("1",)], "REJECTED", False, wh=False)
    ev_wh = evaluate_oracle1_policies(c_on_wh, c_off_wh, sp_dm, "panel_b_harness_faults")
    ok_wh = (
        ev_wh["policies"]["SimpleTraceGate_Raw"]["decision"] == "GREEN"
        and ev_wh["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "GREEN"
        and ev_wh["policies"]["CertifyPass"]["decision"] == "INVALID_REFUTED"
        and ev_wh["policies"]["CertifyPass"]["reason"] == "WRAPPER_HIJACK"
    )

    # Case C: Cross-switch contamination (derived_merge=off while target=dcp, non-empty rows):
    # SimpleTraceGate_Raw & With0eq0 -> GREEN; CertifyPass Control -> ABSTAIN CONTROL_CONTAMINATION
    sp_dcp = {"bug_id": "T2", "target_switch": "derived_condition_pushdown", "expected": [("1",)], "expected_mode": "rows_equal"}
    g_dcp = {"derived_merge": "on", "derived_condition_pushdown": "on"}
    s_dcp_on = {"derived_merge": "off", "derived_condition_pushdown": "on"}
    s_dcp_off = {"derived_merge": "off", "derived_condition_pushdown": "off"}
    ev_cs = evaluate_oracle1_policies(
        _mk_cell([("1",)], "APPLIED", True, gmap=g_dcp, smap=s_dcp_on, target="derived_condition_pushdown"),
        _mk_cell([("1",)], "ABSENT", False, gmap=g_dcp, smap=s_dcp_off, target="derived_condition_pushdown"),
        sp_dcp, "panel_b_harness_faults",
    )
    ok_cs = (
        ev_cs["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "GREEN"
        and ev_cs["policies"]["CertifyPass"]["decision"] == "ABSTAIN"
        and ev_cs["policies"]["CertifyPass"]["reason"] == "CONTROL_CONTAMINATION"
    )

    # Case D: Matched-interception calibration & summary invariants (with policy-independent GT)
    sp_sj = {"bug_id": "T3", "target_switch": "semijoin", "expected": [("2",)], "expected_mode": "rows_equal"}
    g_sj = {"semijoin": "on"}
    c_sj_on = _mk_cell([("2",)], "APPLIED", True, comp=["firstmatch"], gmap=g_sj, smap={"semijoin": "on"}, target="semijoin")
    c_sj_off = _mk_cell([("2",)], "ABSENT", False, comp=["materialization"], gmap=g_sj, smap={"semijoin": "off"}, target="semijoin")
    ev_sj_fix = evaluate_oracle1_policies(c_sj_on, c_sj_off, sp_sj, "panel_a_natural")
    ev_sj_bug = evaluate_oracle1_policies(
        c_sj_on,
        _mk_cell([("1",), ("2",)], "ABSENT", False, comp=["materialization"], gmap=g_sj, smap={"semijoin": "off"}, target="semijoin"),
        sp_sj, "panel_a_natural",
    )
    gt_t3 = assign_fixed_fixture_ground_truth(
        sp_sj, "panel_a_natural", "oracle1_diff_on_off",
        {"o1_on": _brief_arm(c_sj_on), "o1_off": _brief_arm(c_sj_off), "o2_exec": _brief_arm(c_sj_on)},
        ev_sj_fix["control"],
    )
    sp_t4 = {"bug_id": "T4", "target_switch": "derived_merge", "blocker_family": "outer_cte_wrapper"}
    gt_t4 = assign_fixed_fixture_ground_truth(
        sp_t4, "panel_b_harness_faults", "oracle1_diff_on_off",
        {"o1_on": _brief_arm(c_on_wh), "o1_off": _brief_arm(c_off_wh), "o2_exec": _brief_arm(c_on_wh)},
        ev_wh["control"],
    )
    mock_recs = [
        {"bug_id": "T3", "target_switch": "semijoin", "oracle1_diff_on_off": {"fixed_fixture_gt": gt_t3, "buggy": ev_sj_bug, "fixed": ev_sj_fix}},
        {"bug_id": "T4", "target_switch": "derived_merge", "blocker_family": "outer_cte_wrapper", "oracle1_diff_on_off": {"fixed_fixture_gt": gt_t4, "buggy": ev_wh, "fixed": ev_wh}},
    ]
    m_meta = attach_matched_interception_policy(mock_recs, "panel_a_natural", "oracle1_diff_on_off")
    m_sum = summarize_panel_oracle(mock_recs, "panel_a_natural", "oracle1_diff_on_off", m_meta)
    ok_match = (
        ev_sj_fix["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "GREEN"
        and ev_sj_fix["policies"]["CertifyPass"]["decision"] == "INVALID_REFUTED"
        and gt_t3["gt_label"] == "VALID_FIXTURE"
        and gt_t4["gt_label"] == "BROKEN_FIXTURE"
        and gt_t4["gt_root_cause"] == "wrapper_hijack"
        and m_sum["policies"]["SimpleTraceGate_Matched"]["fixed_intercepted_total"]
        == m_sum["policies"]["CertifyPass"]["fixed_intercepted_total"]
        and m_sum["policies"]["CertifyPass"]["fixed_valid_blocked"] == 1
        and m_sum["policies"]["CertifyPass"]["fixed_broken_intercepted"] == 1
        and m_sum["policies"]["CertifyPass"]["fixed_broken_diag_exact"] == 1
        and m_sum["policies"]["SimpleTraceGate_Matched"]["fixed_broken_diag_exact"] == 0
    )

    # Case E: Oracle 2 strict fixed-oracle symmetry (NO OFF-arm row-diff smuggling!)
    # Bug#32113029-like: exec arm passes expected [('1',)] cleanly with derived_merge=APPLIED,
    # while OFF arm returns different rows [('2',)] with derived_merge=REJECTED.
    # Under strict Oracle 2, CertifyPass MUST NOT smuggle rows(ON)!=rows(OFF) to reject.
    sp_o2 = {"bug_id": "T5", "target_switch": "derived_merge", "expected": [("1",)], "expected_mode": "rows_equal"}
    c_o2_exec = _mk_cell([("1",)], "APPLIED", True)
    c_o2_off_diff = _mk_cell([("2",)], "REJECTED", False)
    ev_o2_sym = evaluate_oracle2_policies(c_o2_exec, c_o2_off_diff, sp_o2, "panel_a_natural")
    ok_o2_sym = (
        ev_o2_sym["policies"]["OrigOracle"]["decision"] == "GREEN"
        and ev_o2_sym["policies"]["SimpleTraceGate_Raw"]["decision"] == "GREEN"
        and ev_o2_sym["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "GREEN"
        and ev_o2_sym["policies"]["CertifyPass"]["decision"] == "GREEN"
        and ev_o2_sym["diagnostic_counterfactual_off_row_mismatch"] is True
    )

    # Case F: Panel A non-executing 0=0 fixture (Bug#35634714 Panel A-like):
    # GT is BROKEN_FIXTURE (pass_not_executed); BOTH SimpleTraceGate_With0eq0 and CertifyPass
    # get BrkInt (fixed_broken_intercepted), while DiagExact credits SimpleTraceGate_With0eq0
    # (TRACE_NOT_TOGGLED) and honestly penalizes CertifyPass (DEGENERATE_0EQ0 short-circuit)!
    c_nonexec_0 = _mk_cell([], "REJECTED", False, target="derived_condition_pushdown",
                           gmap={"derived_condition_pushdown": "on"},
                           smap={"derived_condition_pushdown": "on"})
    c_nonexec_off = _mk_cell([], "ABSENT", False, target="derived_condition_pushdown",
                             gmap={"derived_condition_pushdown": "on"},
                             smap={"derived_condition_pushdown": "off"})
    sp_nonexec = {"bug_id": "T6", "target_switch": "derived_condition_pushdown", "expected": [], "expected_mode": "rows_equal"}
    ev_ne1 = evaluate_oracle1_policies(c_nonexec_0, c_nonexec_off, sp_nonexec, "panel_a_natural")
    ev_ne2 = evaluate_oracle2_policies(c_nonexec_0, c_nonexec_off, sp_nonexec, "panel_a_natural")
    gt_ne1 = assign_fixed_fixture_ground_truth(
        sp_nonexec, "panel_a_natural", "oracle1_diff_on_off",
        {"o1_on": _brief_arm(c_nonexec_0), "o1_off": _brief_arm(c_nonexec_off), "o2_exec": _brief_arm(c_nonexec_0)},
        ev_ne1["control"],
    )
    bkt_st0 = score_fixed_admission(ev_ne1["policies"]["SimpleTraceGate_With0eq0"]["decision"], gt_ne1)
    bkt_cp = score_fixed_admission(ev_ne1["policies"]["CertifyPass"]["decision"], gt_ne1)
    diag_st0 = score_fixed_root_cause_diag(
        ev_ne1["policies"]["SimpleTraceGate_With0eq0"]["decision"],
        ev_ne1["policies"]["SimpleTraceGate_With0eq0"]["reason"],
        gt_ne1,
    )
    diag_cp = score_fixed_root_cause_diag(
        ev_ne1["policies"]["CertifyPass"]["decision"],
        ev_ne1["policies"]["CertifyPass"]["reason"],
        gt_ne1,
    )
    ok_ne = (
        ev_ne1["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "INVALID_REFUTED"
        and ev_ne2["policies"]["SimpleTraceGate_With0eq0"]["decision"] == "INVALID_REFUTED"
        and gt_ne1["gt_label"] == "BROKEN_FIXTURE"
        and gt_ne1["gt_root_cause"] == "pass_not_executed"
        and bkt_st0 == "fixed_broken_intercepted"
        and bkt_cp == "fixed_broken_intercepted"
        and diag_st0 is True
        and diag_cp is False
    )

    chk("policy_differentiation_and_matched_calibration",
        ok_0 and ok_wh and ok_cs and ok_match and ok_o2_sym and ok_ne,
        f"0eq0={ok_0} wh={ok_wh} cs={ok_cs} match={ok_match} o2_sym={ok_o2_sym} ne0={ok_ne}")

    # 6. Strict Policy-Independence & Reason-Mutation Invariance Proof (Reviewer Critique Fix)
    # Construct Panel B Bug#35634714-like (cross-switch derived_merge=off + 0 rows: ST_With0eq0
    # emits DEGENERATE_0EQ0, CertifyPass emits CONTROL_CONTAMINATION), plus legitimate 0=0 VALID,
    # outer CTE wrapper BROKEN, tiny_substrate BROKEN, and NO_SURFACE VALID.
    sp_pb356 = {
        "bug_id": "Bug#35634714", "target_switch": "derived_condition_pushdown",
        "blocker_family": "cross_switch_preemption", "expected": [], "expected_mode": "rows_equal",
    }
    c_pb356_on = _mk_cell([], "APPLIED", True, gmap=g_dcp, smap=s_dcp_on, target="derived_condition_pushdown")
    c_pb356_off = _mk_cell([], "ABSENT", False, gmap=g_dcp, smap=s_dcp_off, target="derived_condition_pushdown")
    ctrl_pb356 = check_control_hygiene(c_pb356_on, c_pb356_off, "derived_condition_pushdown", is_diff_mode=True)
    gt_pb356 = assign_fixed_fixture_ground_truth(
        sp_pb356, "panel_b_harness_faults", "oracle1_diff_on_off",
        {"o1_on": _brief_arm(c_pb356_on), "o1_off": _brief_arm(c_pb356_off), "o2_exec": _brief_arm(c_pb356_on)},
        ctrl_pb356,
    )
    ev_pb356 = evaluate_oracle1_policies(c_pb356_on, c_pb356_off, sp_pb356, "panel_b_harness_faults", control=ctrl_pb356)

    sp_tiny = {
        "bug_id": "Bug#33952115", "target_switch": "semijoin",
        "blocker_family": "tiny_substrate", "expected": [("1",)], "expected_mode": "rows_equal",
    }
    c_tiny_on = _mk_cell([("1",)], "APPLIED", True, gmap=g_sj, smap={"semijoin": "on"}, target="semijoin")
    c_tiny_off = _mk_cell([("1",)], "ABSENT", False, gmap=g_sj, smap={"semijoin": "off"}, target="semijoin")
    ctrl_tiny = check_control_hygiene(c_tiny_on, c_tiny_off, "semijoin", is_diff_mode=True)
    gt_tiny = assign_fixed_fixture_ground_truth(
        sp_tiny, "panel_b_harness_faults", "oracle1_diff_on_off",
        {"o1_on": _brief_arm(c_tiny_on), "o1_off": _brief_arm(c_tiny_off), "o2_exec": _brief_arm(c_tiny_on)},
        ctrl_tiny,
    )
    ev_tiny = evaluate_oracle1_policies(c_tiny_on, c_tiny_off, sp_tiny, "panel_b_harness_faults", control=ctrl_tiny)

    sp_nosurf = {"bug_id": "Bug#32383712", "target_switch": None, "expected": [("1",)], "expected_mode": "rows_equal"}
    c_ns = _mk_cell([("1",)], "ABSENT", False, target="")
    ctrl_ns = check_control_hygiene(c_ns, c_ns, None, is_diff_mode=True)
    gt_ns = assign_fixed_fixture_ground_truth(
        sp_nosurf, "panel_a_natural", "oracle1_diff_on_off",
        {"o1_on": _brief_arm(c_ns), "o1_off": _brief_arm(c_ns), "o2_exec": _brief_arm(c_ns)},
        ctrl_ns,
    )
    ev_ns = evaluate_oracle1_policies(c_ns, c_ns, sp_nosurf, "panel_a_natural", control=ctrl_ns)

    gt_0_valid = assign_fixed_fixture_ground_truth(
        sp_dm, "panel_a_natural", "oracle1_diff_on_off",
        {"o1_on": _brief_arm(c_on_0), "o1_off": _brief_arm(c_off_0), "o2_exec": _brief_arm(c_on_0)},
        ev_0["control"],
    )

    inv_recs = [
        {"bug_id": "Bug#35634714", "target_switch": "derived_condition_pushdown", "blocker_family": "cross_switch_preemption",
         "oracle1_diff_on_off": {"fixed_fixture_gt": gt_pb356, "buggy": ev_pb356, "fixed": ev_pb356}},
        {"bug_id": "Bug#34060289", "target_switch": "derived_merge", "blocker_family": "outer_cte_wrapper",
         "oracle1_diff_on_off": {"fixed_fixture_gt": gt_t4, "buggy": ev_wh, "fixed": ev_wh}},
        {"bug_id": "Bug#33952115", "target_switch": "semijoin", "blocker_family": "tiny_substrate",
         "oracle1_diff_on_off": {"fixed_fixture_gt": gt_tiny, "buggy": ev_tiny, "fixed": ev_tiny}},
        {"bug_id": "Bug#37804715", "target_switch": "derived_merge",
         "oracle1_diff_on_off": {"fixed_fixture_gt": gt_0_valid, "buggy": ev_0, "fixed": ev_0}},
        {"bug_id": "Bug#32383712", "target_switch": None,
         "oracle1_diff_on_off": {"fixed_fixture_gt": gt_ns, "buggy": ev_ns, "fixed": ev_ns}},
    ]
    inv_meta = attach_matched_interception_policy(inv_recs, "panel_b_harness_faults", "oracle1_diff_on_off")
    inv_sum_base = summarize_panel_oracle(inv_recs, "panel_b_harness_faults", "oracle1_diff_on_off", inv_meta)

    # Check Bug#35634714 Panel B exact semantics: BOTH With0eq0 & CertifyPass get BrkInt, ONLY CertifyPass gets DiagExact!
    pb356_st0 = inv_recs[0]["oracle1_diff_on_off"]["fixed"]["policies"]["SimpleTraceGate_With0eq0"]
    pb356_cp = inv_recs[0]["oracle1_diff_on_off"]["fixed"]["policies"]["CertifyPass"]
    tiny_mat = inv_recs[2]["oracle1_diff_on_off"]["fixed"]["policies"]["SimpleTraceGate_Matched"]
    ok_356_split = (
        gt_pb356["gt_label"] == "BROKEN_FIXTURE"
        and gt_pb356["gt_root_cause"] == "control_contamination"
        and pb356_st0["reason"] == "DEGENERATE_0EQ0"
        and pb356_cp["reason"] == "CONTROL_CONTAMINATION"
        and pb356_st0["admission_bucket"] == "fixed_broken_intercepted"
        and pb356_cp["admission_bucket"] == "fixed_broken_intercepted"
        and pb356_st0["diag_exact"] is False
        and pb356_cp["diag_exact"] is True
        # Matched random drop on Bug#33952115 (BROKEN tiny_substrate) MUST NEVER get DiagExact=True!
        and tiny_mat["reason"] == "MATCHED_CALIBRATION_ABSTAIN"
        and tiny_mat["admission_bucket"] == "fixed_broken_intercepted"
        and tiny_mat["diag_exact"] is False
        # Legitimate 0=0 and NO_SURFACE are VALID_FIXTURE
        and gt_0_valid["gt_label"] == "VALID_FIXTURE"
        and gt_0_valid["gt_sub_label"] == "valid_exec_empty_0eq0"
        and gt_ns["gt_label"] == "VALID_FIXTURE"
        and gt_ns["gt_sub_label"] == "unverifiable_no_surface"
    )

    # Adversarial Reason-Mutation Invariance Test:
    # Overwrite EVERY intercepted policy's reason string with arbitrary adversarial labels and prove
    # fixed_broken_intercepted, fixed_valid_blocked, fixed_true_greens, fixed_intercepted_total NEVER change!
    mut_reasons = [
        "DEGENERATE_0EQ0", "CONTROL_CONTAMINATION", "WRAPPER_HIJACK",
        "NO_SURFACE", "MATCHED_CALIBRATION_ABSTAIN", "ARBITRARY_BOGUS_CODE",
    ]
    invariance_ok = True
    diag_responded = False
    for adv_reason in mut_reasons:
        mut_recs = json.loads(json.dumps(inv_recs))
        for r in mut_recs:
            for pol in POLICY_ORDER:
                po = r["oracle1_diff_on_off"]["fixed"]["policies"][pol]
                if po["decision"] not in ("GREEN", "FAIL"):
                    po["reason"] = adv_reason
        mut_sum = summarize_panel_oracle(mut_recs, "panel_b_harness_faults", "oracle1_diff_on_off", inv_meta)
        for pol in POLICY_ORDER:
            b_p = inv_sum_base["policies"][pol]
            m_p = mut_sum["policies"][pol]
            for k in ("fixed_true_greens", "fixed_intercepted_total", "fixed_broken_intercepted", "fixed_valid_blocked"):
                if b_p[k] != m_p[k]:
                    invariance_ok = False
        if (
            adv_reason == "ARBITRARY_BOGUS_CODE"
            and mut_sum["policies"]["CertifyPass"]["fixed_broken_diag_exact"] == 0
            and inv_sum_base["policies"]["CertifyPass"]["fixed_broken_diag_exact"] == 2
        ):
            diag_responded = True

    chk(
        "policy_independent_gt_and_reason_invariance",
        ok_356_split and invariance_ok and diag_responded,
        f"split356={ok_356_split} inv={invariance_ok} diag_resp={diag_responded}",
    )

    # 7. Bug#34554755 row_count assertion check & BKA mrr_cost_based preemption via effective_switch
    sp_rc = next(s for s in pa if s["bug_id"] == "Bug#34554755")
    c_rc_ok = {"usable": True, "rows": [("-2007570000",)] * 3 + [("2007570000",)] * 3}
    c_rc_bad = {"usable": True, "rows": [("-2007570000",)] * 5 + [("2007570000",)] * 5}
    sig_bka = analyze_arm_signals(
        {
            "engine": "mysql", "query": "", "plan_tree": "-> Nested loop", "plan_json": "",
            "trace": "{}", "effective_switch": "batched_key_access=on,mrr_cost_based=on",
        },
        target_switch="batched_key_access",
    )
    rc_ok = (
        fixed_assertion_passes(c_rc_ok, sp_rc)
        and (not fixed_assertion_passes(c_rc_bad, sp_rc))
        and ("mrr_cost_based" in sig_bka["competing"])
    )
    chk("bug34554755_row_count_and_bka_preemption", rc_ok)

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print(f"eval_ci_gating.py --selftest: {'PASS' if passed == total else 'FAIL'} ({passed}/{total} checks)")
    return 0 if passed == total else 1


# ---------------------------------------------------------------------------
# Console summary printer (Unified GT Label Audit + 2-Dimension Policy Tables)
# ---------------------------------------------------------------------------
def _print_gt_audit(title: str, summ: dict[str, Any]) -> None:
    gts = summ["fixed_fixture_gt_summary"]
    print("=" * 124)
    print(
        f"GT FIXED-FIXTURE AUDIT: {title} "
        f"(BROKEN={gts['broken_fixture_total']}, VALID={gts['valid_fixture_total']}, "
        f"policy_independent={gts['policy_independent']})"
    )
    print("-" * 124)
    print(
        f"{'BugID':14s} | {'TargetSwitch':26s} | {'GT_Label':14s} | "
        f"{'GT_SubLabel':32s} | {'GT_RootCause':25s} | Rationale"
    )
    print("-" * 124)
    for row in gts["per_bug_gt_table"]:
        print(
            f"{row['bug_id']:14s} | {str(row['target_switch'] or 'None'):26s} | "
            f"{row['gt_label']:14s} | {row['gt_sub_label']:32s} | "
            f"{str(row['gt_root_cause'] or '-'):25s} | {row['gt_rationale']}"
        )


def _print_table(title: str, summ: dict[str, Any]) -> None:
    gts = summ["fixed_fixture_gt_summary"]
    n_brk = gts["broken_fixture_total"]
    n_val = gts["valid_fixture_total"]
    print("=" * 132)
    print(
        f"{title} (n={summ['n_pairs']} pairs / {summ['n_build_evaluations']} builds | "
        f"Shared GT: BROKEN={n_brk}, VALID={n_val})"
    )
    print("-" * 132)
    hdr = (
        f"{'Policy':26s} | {'BugFG':>5s} {'BugFail':>7s} {'BugRef':>6s} {'BugAbs':>6s} | "
        f"{'FixTG':>5s} {'FixInt':>6s} {'BrkInt':>7s} {'ValidBlk':>8s} | {'DiagExact':>11s} | Notes"
    )
    print(hdr)
    print("-" * 132)
    for pol in POLICY_ORDER:
        p = summ["policies"][pol]
        note = ""
        if pol == "SimpleTraceGate_Matched":
            mc = p["matched_calibration"]
            note = (
                f"tot: p={mc['uniform_abstention_rate_p']}, E[BugFG]={mc['analytical_expected_buggy_false_greens']}, "
                f"E[Brk/Val]={mc['analytical_expected_fixed_broken_intercepted']}/{mc['analytical_expected_fixed_valid_blocked']} | "
                f"vb: p={mc['valid_blocked_matched_p']}, E[BugFG]={mc['valid_blocked_matched_expected_buggy_false_greens']}"
            )
        elif p["fixed_valid_blocked_sub_breakdown"] or p["fixed_broken_intercepted_gt_root_cause_breakdown"]:
            parts = []
            if p["fixed_broken_intercepted_gt_root_cause_breakdown"]:
                parts.append(
                    "brk(" + ",".join(
                        f"{k}={v}" for k, v in p["fixed_broken_intercepted_gt_root_cause_breakdown"].items()
                    ) + ")"
                )
            if p["fixed_valid_blocked_sub_breakdown"]:
                parts.append(
                    "val(" + ",".join(
                        f"{k}={v}" for k, v in p["fixed_valid_blocked_sub_breakdown"].items()
                    ) + ")"
                )
            note = "; ".join(parts)
        brk_str = f"{p['fixed_broken_intercepted']}/{n_brk}"
        val_str = f"{p['fixed_valid_blocked']}/{n_val}"
        diag_str = f"{p['fixed_broken_diag_exact']}/{n_brk} ({p['fixed_broken_diag_exact']}/{p['fixed_broken_intercepted']})"
        print(
            f"{pol:26s} | {p['buggy_false_greens']:5d} {p['buggy_caught_oracle_fail']:7d} "
            f"{p['buggy_intercepted_refuted']:6d} {p['buggy_intercepted_abstained']:6d} | "
            f"{p['fixed_true_greens']:5d} {p['fixed_intercepted_total']:6d} "
            f"{brk_str:>7s} {val_str:>8s} | {diag_str:>11s} | {note}"
        )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true", help="Run offline deterministic selftests (no Docker)")
    ap.add_argument("--verbose", action="store_true", help="Verbose selftest output")
    ap.add_argument("--run", action="store_true", help="Run live 22-pair Panel A + 11-pair Panel B CI gating comparison")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output JSON path")
    args = ap.parse_args(argv)

    if args.selftest:
        return run_selftest(verbose=args.verbose)
    if not args.run:
        ap.print_help()
        return 0

    report = run_live()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    _print_gt_audit("PANEL A — Oracle 1 (Differential ON/OFF)",
                    report["panel_a_natural"]["oracle1_diff_on_off_summary"])
    _print_gt_audit("PANEL A — Oracle 2 (Fixed Expected Assertion)",
                    report["panel_a_natural"]["oracle2_fixed_expected_summary"])
    _print_gt_audit("PANEL B — Oracle 1 (Differential ON/OFF)",
                    report["panel_b_harness_faults"]["oracle1_diff_on_off_summary"])
    _print_gt_audit("PANEL B — Oracle 2 (Fixed Expected Assertion)",
                    report["panel_b_harness_faults"]["oracle2_fixed_expected_summary"])

    _print_table("PANEL A (Natural Unmodified) — Oracle 1: Differential ON/OFF",
                 report["panel_a_natural"]["oracle1_diff_on_off_summary"])
    _print_table("PANEL A (Natural Unmodified) — Oracle 2: Fixed Expected Assertion",
                 report["panel_a_natural"]["oracle2_fixed_expected_summary"])
    _print_table("PANEL B (Harness Faults / Contamination) — Oracle 1: Differential ON/OFF",
                 report["panel_b_harness_faults"]["oracle1_diff_on_off_summary"])
    _print_table("PANEL B (Harness Faults / Contamination) — Oracle 2: Fixed Expected Assertion",
                 report["panel_b_harness_faults"]["oracle2_fixed_expected_summary"])
    print("=" * 132)
    print(f"Wrote {args.out} in {report['runtime_seconds']}s | zero_residual={report['cleanup']['zero_residual']}")
    return 0 if report["cleanup"]["zero_residual"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
