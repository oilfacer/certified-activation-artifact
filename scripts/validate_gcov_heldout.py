#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Independent C++ source-level (gcov) ground-truth blind validation on 72 held-out queries.

Runs two completely isolated ephemeral containers:
1. ``mysql94-gcov:latest`` (built from ``patches/Dockerfile.mysql94-gcov``, or configured via ``--gcov-image`` / ``MYSQL94_GCOV_IMAGE``):
   executes only SQL statements (no EXPLAIN, no OPTIMIZER_TRACE) per arm, resets
   ``.gcda`` files before each arm, shuts down cleanly to flush ``.gcda``, and
   extracts exact C++ line execution counts at target commit and guard-exit lines.
2. Stock ``mysql:9.4.0``:
   evaluates ``CertifyPass`` (reusing ``certify_pass_v4.py``) and competing proxies
   (``Proxy-Pos``, ``Mozi BM2``, ``Proxy-Shape``, ``Proxy-Diff``, ``Reset+Unscoped-Trace``,
   ``Reset+Scoped-Trace``) blindly on the identical held-out suite, scoring against
   the independent C++ gcov ground truth.

Zero LLM calls and zero forbidden network imports (no ``socket`` / HTTP clients).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import pymysql
except Exception:  # pragma: no cover - --selftest runs without pymysql
    pymysql = None

SCRIPT_DIR = Path(__file__).resolve().parent
ARTIFACT_ROOT = SCRIPT_DIR.parent
REPO_ROOT = ARTIFACT_ROOT.parent.parent
sys.path.insert(0, str(SCRIPT_DIR))
import certify_pass_v4 as cp  # noqa: E402
import docker_pins  # noqa: E402

DEFAULT_GCOV_IMAGE = os.environ.get("MYSQL94_GCOV_IMAGE", "mysql94-gcov:latest")
GCOV_IMAGE = DEFAULT_GCOV_IMAGE
STOCK_IMAGE = "mysql:9.4.0"
DB_NAME = "paper_a_rev_heldout"
DEFAULT_OUT = ARTIFACT_ROOT / "data" / "gcov_heldout_validation.json"
DEFAULT_WORK_OUT = REPO_ROOT / "paper_a_v4_work" / "data" / "gcov_heldout_validation.json"
GCDA_DIR = "/usr/src/mysql-build/sql/CMakeFiles/sql_main.dir"
SRC_DIR = "/usr/src/mysql-server"
MYSQL_BIN = "/usr/local/mysql/bin/mysql"
MYSQLD_BIN = "/usr/local/mysql/bin/mysqld"
MYSQLADMIN_BIN = "/usr/local/mysql/bin/mysqladmin"

# Exact MySQL 9.4.0 physical 1-based C++ line numbers verified against MySQL 9.4.0 gcov build
CPP_SITES: dict[str, dict[str, Any]] = {
    "derived_merge": {
        "file": "sql_resolver.cc",
        "entry": 3355,
        "guard_unmergeable": 3388,
        "guard_disabled": 3398,
        "commit": [3419],
    },
    "derived_condition_pushdown": {
        "file": "sql_derived.cc",
        "entry": 1108,
        "guard_no_push": 1132,
        "guard_after_win": 1156,
        "commit": [1615],
    },
    "subquery_to_derived": {
        "file": "sql_resolver.cc",
        "entry_scalar": 8810,
        "guard_having": 8918,
        "guard_lifted_null": 8967,
        "guard_setop_corr": 8969,
        "commit": [3812, 9000],
    },
    "semijoin": {
        "file": "sql_resolver.cc",
        "guard_file": "item_subselect.cc",
        "guard_not_sj": 1667,
        "commit": [3895],
    },
    "materialization": {
        "file": "sql_planner.cc",
        "opt_file": "sql_optimizer.cc",
        "commit_planner": [3407, 3422],
        "commit_opt": [11293],
    },
}

CPP_LINE_ASSERTIONS: dict[str, dict[int, str]] = {
    "sql_resolver.cc": {
        3355: "Query_block::merge_derived",
        3388: "return false;",
        3398: "return false;",
        3419: "Opt_trace_context *const trace = &thd->opt_trace;",
        3812: "transform_table_subquery_to_join_with_derived",
        3895: "convert_subquery_to_semijoin",
        8810: "m_subquery_to_derived_is_impossible",
        8918: "return false;",
        8967: "lifted_where == nullptr",
        8969: "continue;",
        9000: "transform_subquery_to_derived(",
    },
    "sql_derived.cc": {
        1108: "Condition_pushdown::make_cond_for_derived()",
        1132: "m_cond_to_push == nullptr",
        1156: "m_having_cond == nullptr",
        1615: "derived_cond = and_items(derived_cond, cond_to_attach);",
    },
    "sql_planner.cc": {
        3407: "SJ_OPT_MATERIALIZE_LOOKUP;",
        3422: "SJ_OPT_MATERIALIZE_SCAN;",
    },
    "sql_optimizer.cc": {
        11293: "SUBQ_MATERIALIZATION;",
    },
    "item_subselect.cc": {
        1667: "return false;",
    },
}

SCHEMA_STMTS = [
    f"DROP DATABASE IF EXISTS {DB_NAME}",
    f"CREATE DATABASE {DB_NAME}",
    f"USE {DB_NAME}",
    (
        "CREATE TABLE orders ("
        "oid INT PRIMARY KEY, cid INT NOT NULL, status INT NOT NULL, total INT NOT NULL, "
        "KEY idx_cid (cid), KEY idx_status (status)"
        ") ENGINE=InnoDB"
    ),
    (
        "CREATE TABLE lineitems ("
        "lid INT PRIMARY KEY, oid INT NOT NULL, sku INT NOT NULL, qty INT NOT NULL, "
        "KEY idx_oid (oid), KEY idx_sku (sku)"
        ") ENGINE=InnoDB"
    ),
    (
        "CREATE TABLE accounts ("
        "aid INT PRIMARY KEY, tier INT NOT NULL, region INT NOT NULL, "
        "KEY idx_tier (tier)"
        ") ENGINE=InnoDB"
    ),
    (
        "CREATE TABLE events ("
        "eid INT PRIMARY KEY, aid INT NULL, kind INT NOT NULL, "
        "KEY idx_aid (aid)"
        ") ENGINE=InnoDB"
    ),
    (
        "CREATE TABLE empty_log ("
        "id INT PRIMARY KEY, aid INT NOT NULL"
        ") ENGINE=InnoDB"
    ),
    (
        "CREATE TABLE ref_ok_empty ("
        "id INT PRIMARY KEY"
        ") ENGINE=InnoDB"
    ),
]


def build_seed_rows() -> list[str]:
    stmts: list[str] = []
    # 30 accounts (aid=1..30)
    vals_acc = [f"({i}, {(i % 4) + 1}, {(i % 3) + 1})" for i in range(1, 31)]
    stmts.append("INSERT INTO accounts (aid, tier, region) VALUES " + ",".join(vals_acc))
    # 40 orders (oid=1..40, cid maps to accounts 1..20 so some accounts match, some don't)
    vals_ord = [f"({i}, {((i * 3) % 20) + 1}, {(i % 3) + 1}, {10 + (i * 7) % 90})" for i in range(1, 41)]
    stmts.append("INSERT INTO orders (oid, cid, status, total) VALUES " + ",".join(vals_ord))
    # 80 lineitems (lid=1..80)
    vals_li = [f"({i}, {(i % 35) + 1}, {(i % 10) + 1}, {(i % 8) + 1})" for i in range(1, 81)]
    stmts.append("INSERT INTO lineitems (lid, oid, sku, qty) VALUES " + ",".join(vals_li))
    # 60 events: mix NULL aid (only when kind != 2) and matched/unmatched aid
    vals_ev = []
    for i in range(1, 61):
        if i % 6 == 0:
            vals_ev.append(f"({i}, NULL, 1)")
        else:
            vals_ev.append(f"({i}, {(i % 18) + 1}, {(i % 4) + 2})")
    stmts.append("INSERT INTO events (eid, aid, kind) VALUES " + ",".join(vals_ev))
    # Ref table: only aid=1..20 that are in accounts
    return stmts


def build_heldout_cells() -> list[dict[str, Any]]:
    """72 unseen held-out cells across fresh schemas covering all 8 stress categories."""
    return [
        # --- Slice A: Unmarked derived_merge & CTE inlining (6 cells) ---
        {
            "cell_id": "ho_dm_bare_applied",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["d_ord"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_ord.oid, d_ord.total FROM (SELECT oid, cid, total FROM orders WHERE status = 1) d_ord JOIN accounts a ON a.aid = d_ord.cid",
            "ref_sql": "SELECT o.oid, o.total FROM orders o JOIN accounts a ON a.aid = o.cid WHERE o.status = 1",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_cte_applied",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["c_ord"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_ord AS (SELECT oid, cid, total FROM orders WHERE status >= 2) SELECT c_ord.oid, a.region FROM c_ord JOIN accounts a ON a.aid = c_ord.cid",
            "ref_sql": "SELECT o.oid, a.region FROM orders o JOIN accounts a ON a.aid = o.cid WHERE o.status >= 2",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_blocked_limit",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["d_lim"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_lim.oid, a.tier FROM (SELECT oid, cid FROM orders WHERE total > 20 ORDER BY oid LIMIT 8) d_lim JOIN accounts a ON a.aid = d_lim.cid",
            "ref_sql": "SELECT d_lim.oid, a.tier FROM (SELECT oid, cid FROM orders WHERE total > 20 ORDER BY oid LIMIT 8) d_lim JOIN accounts a ON a.aid = d_lim.cid",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_blocked_groupby",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["c_grp"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_grp AS (SELECT oid, SUM(qty) AS s_qty FROM lineitems GROUP BY oid) SELECT o.oid, c_grp.s_qty FROM orders o JOIN c_grp ON c_grp.oid = o.oid",
            "ref_sql": "SELECT o.oid, g.s_qty FROM orders o JOIN (SELECT oid, SUM(qty) AS s_qty FROM lineitems GROUP BY oid) g ON g.oid = o.oid",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_wrapper_hijack_derived",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["d_in"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": (
                "SELECT d_out.oid, d_out.cid FROM ("
                "SELECT d_in.oid, d_in.cid FROM ("
                "SELECT oid, cid FROM orders WHERE status = 1 ORDER BY oid LIMIT 6"
                ") d_in"
                ") d_out"
            ),
            "ref_sql": "SELECT oid, cid FROM orders WHERE status = 1 ORDER BY oid LIMIT 6",
            # Outer d_out merges on ON only; inner d_in hits guard_unmergeable (3388)
            "outer_merges_on": 1,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_wrapper_hijack_hinted_cte",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["c_in"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": (
                "WITH c_in AS (SELECT oid, COUNT(*) AS cnt FROM lineitems GROUP BY oid) "
                "SELECT d_wrap.oid, d_wrap.cnt FROM (SELECT /*+ MERGE(d_wrap) */ oid, cnt FROM c_in) d_wrap "
                "JOIN accounts a ON a.aid = d_wrap.oid"
            ),
            "ref_sql": "SELECT g.oid, g.cnt FROM (SELECT oid, COUNT(*) AS cnt FROM lineitems GROUP BY oid) g JOIN accounts a ON a.aid = g.oid",
            # Note: outer d_wrap has MERGE(d_wrap) hint? Wait: in SQL /*+ MERGE(d_wrap) */ inside outer SELECT!
            # Wait: hint applies in parent block, so put MERGE(d_wrap) on outer SELECT!
            "sql_override_later": True,
            "outer_merges_on": 1,
            "outer_merges_off": 1,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        # --- Slice B: Unmarked derived_condition_pushdown & invoked-but-rejected (5 cells) ---
        {
            "cell_id": "ho_dcp_applied_groupby",
            "slice": "unmarked_dcp",
            "target": "derived_condition_pushdown",
            "target_names": ["d_sum"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_sum.oid, d_sum.tq FROM (SELECT oid, SUM(qty) AS tq FROM lineitems GROUP BY oid) d_sum WHERE d_sum.oid <= 10",
            "ref_sql": "SELECT oid, SUM(qty) AS tq FROM lineitems WHERE oid <= 10 GROUP BY oid",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_applied_union",
            "slice": "unmarked_dcp",
            "target": "derived_condition_pushdown",
            "target_names": ["d_uni"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": (
                "SELECT d_uni.oid, d_uni.k FROM ("
                "SELECT oid, status AS k FROM orders UNION ALL SELECT oid, sku AS k FROM lineitems"
                ") d_uni WHERE d_uni.oid = 5"
            ),
            "ref_sql": "SELECT oid, status AS k FROM orders WHERE oid = 5 UNION ALL SELECT oid, sku AS k FROM lineitems WHERE oid = 5",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_blocked_limit",
            "slice": "silent_guard_exit",
            "target": "derived_condition_pushdown",
            "target_names": ["d_lim"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_lim.oid, d_lim.tq FROM (SELECT oid, SUM(qty) AS tq FROM lineitems GROUP BY oid ORDER BY oid LIMIT 10) d_lim WHERE d_lim.oid <= 5",
            "ref_sql": "SELECT oid, tq FROM (SELECT oid, SUM(qty) AS tq FROM lineitems GROUP BY oid ORDER BY oid LIMIT 10) q WHERE oid <= 5",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_invoked_rejected_nonpush",
            "slice": "invoked_no_transform",
            "target": "derived_condition_pushdown",
            "target_names": ["d_join"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            # Predicate compares outer accounts.region to derived tq -> invoked make_cond_for_derived, m_cond_to_push==nullptr (1128)
            "sql": "SELECT d_join.oid, d_join.tq FROM (SELECT oid, SUM(qty) AS tq FROM lineitems GROUP BY oid) d_join JOIN accounts a ON a.aid = d_join.oid WHERE d_join.tq > a.region * 2",
            "ref_sql": "SELECT g.oid, g.tq FROM (SELECT oid, SUM(qty) AS tq FROM lineitems GROUP BY oid) g JOIN accounts a ON a.aid = g.oid WHERE g.tq > a.region * 2",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_blocked_window_no_push",
            "slice": "invoked_no_transform",
            "target": "derived_condition_pushdown",
            "target_names": ["d_win"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            # Filtering on window output rn cannot push past ROW_NUMBER() window (invoked 1108, guard 1154!)
            "sql": "SELECT d_win.oid, d_win.rn FROM (SELECT oid, ROW_NUMBER() OVER (ORDER BY total DESC, oid) AS rn FROM orders) d_win WHERE d_win.rn <= 5",
            "ref_sql": "SELECT x.oid, x.rn FROM (SELECT o1.oid, (SELECT COUNT(*) FROM orders o2 WHERE o2.total > o1.total OR (o2.total = o1.total AND o2.oid <= o1.oid)) AS rn FROM orders o1) x WHERE x.rn <= 5",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        # --- Slice C: subquery_to_derived applied & silent guard exits (5 cells) ---
        {
            "cell_id": "ho_s2d_scalar_agg_applied",
            "slice": "pos_marker",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid, (SELECT SUM(l.qty) FROM lineitems l WHERE l.oid = o.oid) AS sum_q FROM orders o",
            "ref_sql": "SELECT o.oid, x.sum_q FROM orders o LEFT JOIN (SELECT oid, SUM(qty) AS sum_q FROM lineitems GROUP BY oid) x ON x.oid = o.oid",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_table_exists_applied",
            "slice": "pos_marker",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {"semijoin": "off"},
            # With semijoin=off, EXISTS over orders/lineitems turns into joined derived table via transform_table_subquery_to_join_with_derived (3808)
            "sql": "SELECT a.aid FROM accounts a WHERE EXISTS (SELECT 1 FROM orders o WHERE o.cid = a.aid AND o.status = 1)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN orders o ON o.cid = a.aid AND o.status = 1",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "orders",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_blocked_having_guard",
            "slice": "silent_guard_exit",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            # Implicitly grouped query with scalar subquery in HAVING -> line 8911 return false (silent bailout!)
            "sql": "SELECT MAX(o.total) AS mt FROM orders o HAVING mt > (SELECT MIN(l.qty) FROM lineitems l)",
            "ref_sql": "SELECT MAX(o.total) AS mt FROM orders o HAVING MAX(o.total) > (SELECT MIN(l.qty) FROM lineitems l)",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_blocked_union_corr",
            "slice": "silent_guard_exit",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            # Correlated subquery with UNION -> hits guard line 8964 continue!
            "sql": "SELECT a.aid, (SELECT MAX(l.qty) FROM lineitems l WHERE l.oid = a.aid UNION SELECT NULL LIMIT 1) AS s FROM accounts a",
            "ref_sql": "SELECT a.aid, (SELECT MAX(l.qty) FROM lineitems l WHERE l.oid = a.aid UNION SELECT NULL LIMIT 1) AS s FROM accounts a",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_blocked_limit_scalar",
            "slice": "silent_guard_exit",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            # LIMIT 1 without deterministic aggregate -> guard skips transform
            "sql": "SELECT a.aid, (SELECT o.total FROM orders o WHERE o.cid = a.aid ORDER BY o.oid LIMIT 1) AS first_tot FROM accounts a",
            "ref_sql": "SELECT a.aid, (SELECT o.total FROM orders o WHERE o.cid = a.aid ORDER BY o.oid LIMIT 1) AS first_tot FROM accounts a",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "orders",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        # --- Slice D: Positive-marker semijoin / materialization & preemption (6 cells) ---
        {
            "cell_id": "ho_sj_in_preempted_by_mat",
            "slice": "preemption",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            # Default baseline has materialization=on -> turning semijoin=off falls to materialization (preempted!)
            "sql": "SELECT a.aid, a.tier FROM accounts a WHERE a.aid IN (SELECT o.cid FROM orders o WHERE o.status = 1)",
            "ref_sql": "SELECT DISTINCT a.aid, a.tier FROM accounts a JOIN orders o ON o.cid = a.aid WHERE o.status = 1",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "orders",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_sj_exists_applied",
            "slice": "pos_marker",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid FROM orders o WHERE EXISTS (SELECT 1 FROM lineitems l WHERE l.oid = o.oid AND l.qty >= 6)",
            "ref_sql": "SELECT DISTINCT o.oid FROM orders o JOIN lineitems l ON l.oid = o.oid WHERE l.qty >= 6",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_sj_notin_nullable_blocked",
            "slice": "silent_guard_exit",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            # Nullable events.aid column (runtime non-null on kind=2 -> non-empty result!) blocks antijoin; fools Proxy-Shape!
            "sql": "SELECT a.aid FROM accounts a WHERE a.aid NOT IN (SELECT e.aid FROM events e WHERE e.kind = 2)",
            "ref_sql": "SELECT a.aid FROM accounts a WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.kind = 2 AND (e.aid = a.aid OR e.aid IS NULL))",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "events",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R01",
        },
        {
            "cell_id": "ho_sj_preempted_by_s2d",
            "slice": "preemption",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {"subquery_to_derived": "on"},
            # With baseline subquery_to_derived=on: semijoin=on runs semijoin; semijoin=off falls to s2d (3812) -> PREEMPTED!
            "sql": "SELECT a.aid FROM accounts a WHERE EXISTS (SELECT 1 FROM orders o WHERE o.cid = a.aid AND o.total > 50)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN orders o ON o.cid = a.aid WHERE o.total > 50",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "orders",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_mat_applied_in",
            "slice": "pos_marker",
            "target": "materialization",
            "target_names": [],
            "on_switch": "materialization=on",
            "off_switch": "materialization=off",
            "expect_on": {"materialization": "on"},
            "expect_off": {"materialization": "off"},
            "baseline_override": {"semijoin": "off"},
            # Unindexed (o.total - 5) with semijoin=off forces SUBQ_MATERIALIZATION (11293) on ON arm
            "sql": "SELECT a.aid FROM accounts a WHERE a.aid IN (SELECT o.total - 5 FROM orders o WHERE o.cid <= 15)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN orders o ON (o.total - 5) = a.aid WHERE o.cid <= 15",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "orders",
            "proxy_markers": ["materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_mat_blocked_corr_exists",
            "slice": "silent_guard_exit",
            "target": "materialization",
            "target_names": [],
            "on_switch": "materialization=on",
            "off_switch": "materialization=off",
            "expect_on": {"materialization": "on"},
            "expect_off": {"materialization": "off"},
            "baseline_override": {"semijoin": "off"},
            # Correlated EXISTS with outer table check -> cannot materialize (guard)
            "sql": "SELECT a.aid FROM accounts a WHERE EXISTS (SELECT 1 FROM orders o WHERE o.cid = a.aid AND o.total > a.region * 10)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN orders o ON o.cid = a.aid WHERE o.total > a.region * 10",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "orders",
            "proxy_markers": ["materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        # --- Slice E: Degenerate 0=0 empty-result & non-empty sentinel control (4 cells) ---
        {
            "cell_id": "ho_degen_0eq0_dm",
            "slice": "degenerate_0eq0",
            "target": "derived_merge",
            "target_names": ["d_empty"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_empty.id FROM (SELECT id, aid FROM empty_log) d_empty JOIN accounts a ON a.aid = d_empty.aid",
            "ref_sql": "SELECT e.id FROM empty_log e JOIN accounts a ON a.aid = e.aid",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_degen_0eq0_sj",
            "slice": "degenerate_0eq0",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            "sql": "SELECT a.aid FROM accounts a WHERE a.aid IN (SELECT e.aid FROM empty_log e)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN empty_log e ON e.aid = a.aid",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "empty_log",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_degen_0eq0_s2d",
            "slice": "degenerate_0eq0",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid, (SELECT MAX(l.qty) FROM lineitems l WHERE l.oid = o.oid) AS mq FROM orders o WHERE o.oid < 0",
            "ref_sql": "SELECT o.oid, x.mq FROM orders o LEFT JOIN (SELECT oid, MAX(qty) AS mq FROM lineitems GROUP BY oid) x ON x.oid = o.oid WHERE o.oid < 0",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_sentinel_nonempty_sj",
            "slice": "pos_marker",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            # Same empty-filter check (kind = 99 -> 0 rows) paired with correlated sentinel row (eid = 2) exits 0=0 cleanly
            "sql": "SELECT a.aid FROM accounts a WHERE EXISTS (SELECT 1 FROM events e WHERE e.aid = a.aid AND (e.kind = 99 OR e.eid = 2))",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN events e ON e.aid = a.aid WHERE (e.kind = 99 OR e.eid = 2)",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "events",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        # =====================================================================
        # Expanded Blind Validation Corpus (+46 cells -> 72 total)
        # =====================================================================
        # --- Additional Unmarked derived_merge & CTE (8 cells) ---
        {
            "cell_id": "ho_dm_bare_proj_applied",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["d_li"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_li.lid, d_li.qty * 2 AS q2, o.status FROM (SELECT lid, oid, qty FROM lineitems WHERE sku <= 5) d_li JOIN orders o ON o.oid = d_li.oid",
            "ref_sql": "SELECT l.lid, l.qty * 2 AS q2, o.status FROM lineitems l JOIN orders o ON o.oid = l.oid WHERE l.sku <= 5",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_three_way_applied",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["d_ev"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_ev.eid, a.tier, o.total FROM (SELECT eid, aid, kind FROM events WHERE aid IS NOT NULL) d_ev JOIN accounts a ON a.aid = d_ev.aid JOIN orders o ON o.cid = a.aid WHERE o.status = 2",
            "ref_sql": "SELECT e.eid, a.tier, o.total FROM events e JOIN accounts a ON a.aid = e.aid JOIN orders o ON o.cid = a.aid WHERE e.aid IS NOT NULL AND o.status = 2",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_cte_filter_applied",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["c_acc"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_acc AS (SELECT aid, tier, region FROM accounts WHERE tier >= 2) SELECT c_acc.aid, o.oid FROM c_acc JOIN orders o ON o.cid = c_acc.aid WHERE c_acc.region = 1",
            "ref_sql": "SELECT a.aid, o.oid FROM accounts a JOIN orders o ON o.cid = a.aid WHERE a.tier >= 2 AND a.region = 1",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_cte_expr_applied",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["c_ord2"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_ord2 AS (SELECT oid, cid, total + 10 AS adj FROM orders WHERE total >= 30) SELECT c_ord2.oid, c_ord2.adj FROM c_ord2 JOIN accounts a ON a.aid = c_ord2.cid WHERE a.tier = 2",
            "ref_sql": "SELECT o.oid, o.total + 10 AS adj FROM orders o JOIN accounts a ON a.aid = o.cid WHERE o.total >= 30 AND a.tier = 2",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_blocked_distinct",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["d_dist"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_dist.cid, a.tier FROM (SELECT DISTINCT cid, status FROM orders) d_dist JOIN accounts a ON a.aid = d_dist.cid",
            "ref_sql": "SELECT d.cid, a.tier FROM (SELECT DISTINCT cid, status FROM orders) d JOIN accounts a ON a.aid = d.cid",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_blocked_union",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["d_u"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_u.k, a.region FROM (SELECT cid AS k FROM orders WHERE status = 1 UNION ALL SELECT aid AS k FROM events WHERE kind = 2) d_u JOIN accounts a ON a.aid = d_u.k",
            "ref_sql": "SELECT d.k, a.region FROM (SELECT cid AS k FROM orders WHERE status = 1 UNION ALL SELECT aid AS k FROM events WHERE kind = 2) d JOIN accounts a ON a.aid = d.k",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_blocked_having",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["d_hav"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_hav.cid, d_hav.n FROM (SELECT cid, COUNT(*) AS n FROM orders GROUP BY cid HAVING COUNT(*) >= 2) d_hav JOIN accounts a ON a.aid = d_hav.cid",
            "ref_sql": "SELECT d.cid, d.n FROM (SELECT cid, COUNT(*) AS n FROM orders GROUP BY cid HAVING COUNT(*) >= 2) d JOIN accounts a ON a.aid = d.cid",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_blocked_window",
            "slice": "unmarked_dm_cte",
            "target": "derived_merge",
            "target_names": ["c_win"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_win AS (SELECT oid, cid, ROW_NUMBER() OVER (PARTITION BY status ORDER BY oid) AS rn FROM orders) SELECT c_win.oid, a.tier FROM c_win JOIN accounts a ON a.aid = c_win.cid WHERE c_win.rn <= 4",
            "ref_sql": "SELECT c.oid, a.tier FROM (SELECT oid, cid, ROW_NUMBER() OVER (PARTITION BY status ORDER BY oid) AS rn FROM orders) c JOIN accounts a ON a.aid = c.cid WHERE c.rn <= 4",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        # --- Additional Unmarked derived_condition_pushdown (6 cells) ---
        {
            "cell_id": "ho_dcp_applied_groupby_cid",
            "slice": "unmarked_dcp",
            "target": "derived_condition_pushdown",
            "target_names": ["d_cid"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_cid.cid, d_cid.mx FROM (SELECT cid, MAX(total) AS mx FROM orders GROUP BY cid) d_cid WHERE d_cid.cid BETWEEN 3 AND 12",
            "ref_sql": "SELECT cid, MAX(total) AS mx FROM orders WHERE cid BETWEEN 3 AND 12 GROUP BY cid",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_applied_union_in",
            "slice": "unmarked_dcp",
            "target": "derived_condition_pushdown",
            "target_names": ["d_uin"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_uin.id, d_uin.tag FROM (SELECT oid AS id, status AS tag FROM orders UNION ALL SELECT lid AS id, sku AS tag FROM lineitems) d_uin WHERE d_uin.id IN (2, 4, 6, 8)",
            "ref_sql": "SELECT oid AS id, status AS tag FROM orders WHERE oid IN (2, 4, 6, 8) UNION ALL SELECT lid AS id, sku AS tag FROM lineitems WHERE lid IN (2, 4, 6, 8)",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_applied_cte_groupby",
            "slice": "unmarked_dcp",
            "target": "derived_condition_pushdown",
            "target_names": ["c_sku"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "WITH c_sku AS (SELECT sku, COUNT(*) AS cnt FROM lineitems GROUP BY sku) SELECT c_sku.sku, c_sku.cnt FROM c_sku WHERE c_sku.sku >= 6",
            "ref_sql": "SELECT sku, COUNT(*) AS cnt FROM lineitems WHERE sku >= 6 GROUP BY sku",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_applied_having_push",
            "slice": "unmarked_dcp",
            "target": "derived_condition_pushdown",
            "target_names": ["d_hv"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_hv.status, d_hv.s FROM (SELECT status, SUM(total) AS s FROM orders GROUP BY status) d_hv WHERE d_hv.s > 700",
            "ref_sql": "SELECT status, SUM(total) AS s FROM orders GROUP BY status HAVING SUM(total) > 700",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_blocked_limit_union",
            "slice": "silent_guard_exit",
            "target": "derived_condition_pushdown",
            "target_names": ["d_ulim"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_ulim.oid, d_ulim.k FROM ((SELECT oid, status AS k FROM orders) UNION ALL (SELECT oid, sku AS k FROM lineitems) ORDER BY oid LIMIT 15) d_ulim WHERE d_ulim.oid <= 4",
            "ref_sql": "SELECT q.oid, q.k FROM ((SELECT oid, status AS k FROM orders) UNION ALL (SELECT oid, sku AS k FROM lineitems) ORDER BY oid LIMIT 15) q WHERE q.oid <= 4",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_blocked_window_part",
            "slice": "invoked_no_transform",
            "target": "derived_condition_pushdown",
            "target_names": ["d_wpart"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_wpart.lid, d_wpart.rk FROM (SELECT lid, ROW_NUMBER() OVER (ORDER BY qty DESC, lid) AS rk FROM lineitems) d_wpart WHERE d_wpart.rk <= 6",
            "ref_sql": "SELECT q.lid, q.rk FROM (SELECT lid, ROW_NUMBER() OVER (ORDER BY qty DESC, lid) AS rk FROM lineitems) q WHERE q.rk <= 6",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        # --- Additional Positive-Marker Applications & Sentinels (10 cells) ---
        {
            "cell_id": "ho_s2d_scalar_count_applied",
            "slice": "pos_marker",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT a.aid, (SELECT COUNT(*) FROM orders o WHERE o.cid = a.aid) AS ord_cnt FROM accounts a WHERE a.tier <= 2",
            "ref_sql": "SELECT a.aid, COALESCE(x.ord_cnt, 0) AS ord_cnt FROM accounts a LEFT JOIN (SELECT cid, COUNT(*) AS ord_cnt FROM orders GROUP BY cid) x ON x.cid = a.aid WHERE a.tier <= 2",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "orders",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_scalar_min_applied",
            "slice": "pos_marker",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid, (SELECT MIN(l.qty) FROM lineitems l WHERE l.oid = o.oid) AS min_q FROM orders o WHERE o.status = 1",
            "ref_sql": "SELECT o.oid, x.min_q FROM orders o LEFT JOIN (SELECT oid, MIN(qty) AS min_q FROM lineitems GROUP BY oid) x ON x.oid = o.oid WHERE o.status = 1",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_table_in_applied",
            "slice": "pos_marker",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {"semijoin": "off"},
            "sql": "SELECT o.oid FROM orders o WHERE o.oid IN (SELECT l.oid FROM lineitems l WHERE l.qty >= 7)",
            "ref_sql": "SELECT DISTINCT o.oid FROM orders o JOIN lineitems l ON l.oid = o.oid WHERE l.qty >= 7",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_where_exists_ev_applied",
            "slice": "pos_marker",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {"semijoin": "off"},
            "sql": "SELECT a.aid FROM accounts a WHERE EXISTS (SELECT 1 FROM events e WHERE e.aid = a.aid AND e.kind >= 3)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN events e ON e.aid = a.aid WHERE e.kind >= 3",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "events",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_sj_exists_acc_ev_applied",
            "slice": "pos_marker",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            "sql": "SELECT a.aid FROM accounts a WHERE EXISTS (SELECT 1 FROM events e WHERE e.aid = a.aid AND e.kind = 4)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN events e ON e.aid = a.aid WHERE e.kind = 4",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "events",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_sj_in_orders_li_applied",
            "slice": "pos_marker",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {"materialization": "off"},
            "sql": "SELECT o.oid FROM orders o WHERE o.oid IN (SELECT l.oid FROM lineitems l WHERE l.sku = 3)",
            "ref_sql": "SELECT DISTINCT o.oid FROM orders o JOIN lineitems l ON l.oid = o.oid WHERE l.sku = 3",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_mat_applied_lineitems",
            "slice": "pos_marker",
            "target": "materialization",
            "target_names": [],
            "on_switch": "materialization=on",
            "off_switch": "materialization=off",
            "expect_on": {"materialization": "on"},
            "expect_off": {"materialization": "off"},
            "baseline_override": {"semijoin": "off"},
            "sql": "SELECT a.aid FROM accounts a WHERE a.aid IN (SELECT l.sku + 1 FROM lineitems l WHERE l.qty >= 5)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN lineitems l ON (l.sku + 1) = a.aid WHERE l.qty >= 5",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_mat_applied_ord_status",
            "slice": "pos_marker",
            "target": "materialization",
            "target_names": [],
            "on_switch": "materialization=on",
            "off_switch": "materialization=off",
            "expect_on": {"materialization": "on"},
            "expect_off": {"materialization": "off"},
            "baseline_override": {"semijoin": "off"},
            "sql": "SELECT o.oid FROM orders o WHERE o.status IN (SELECT a.region + 0 FROM accounts a WHERE a.tier = 1)",
            "ref_sql": "SELECT DISTINCT o.oid FROM orders o JOIN accounts a ON (a.region + 0) = o.status WHERE a.tier = 1",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "accounts",
            "proxy_markers": ["materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_sentinel_nonempty_dm",
            "slice": "pos_marker",
            "target": "derived_merge",
            "target_names": ["d_sent"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_sent.aid FROM (SELECT aid FROM accounts WHERE tier = 99 OR aid = 1) d_sent JOIN orders o ON o.cid = d_sent.aid",
            "ref_sql": "SELECT a.aid FROM accounts a JOIN orders o ON o.cid = a.aid WHERE a.tier = 99 OR a.aid = 1",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_sentinel_nonempty_s2d",
            "slice": "pos_marker",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid, (SELECT MAX(l.qty) FROM lineitems l WHERE l.oid = o.oid) AS mq FROM orders o WHERE o.status = 99 OR o.oid = 1",
            "ref_sql": "SELECT o.oid, x.mq FROM orders o LEFT JOIN (SELECT oid, MAX(qty) AS mq FROM lineitems GROUP BY oid) x ON x.oid = o.oid WHERE o.status = 99 OR o.oid = 1",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        # --- Additional Silent Guard Exits & Invoked-No-Transform (9 cells) ---
        {
            "cell_id": "ho_s2d_blocked_having_min",
            "slice": "silent_guard_exit",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT MIN(l.qty) AS mq FROM lineitems l HAVING mq < (SELECT MAX(o.status) FROM orders o)",
            "ref_sql": "SELECT MIN(l.qty) AS mq FROM lineitems l HAVING MIN(l.qty) < (SELECT MAX(o.status) FROM orders o)",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "orders",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_blocked_union_orders",
            "slice": "silent_guard_exit",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid, (SELECT MIN(e.kind) FROM events e WHERE e.aid = o.cid UNION SELECT 0 LIMIT 1) AS k FROM orders o",
            "ref_sql": "SELECT o.oid, (SELECT MIN(e.kind) FROM events e WHERE e.aid = o.cid UNION SELECT 0 LIMIT 1) AS k FROM orders o",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "events",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_blocked_limit_li",
            "slice": "silent_guard_exit",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid, (SELECT l.qty FROM lineitems l WHERE l.oid = o.oid ORDER BY l.lid LIMIT 1) AS fq FROM orders o",
            "ref_sql": "SELECT o.oid, (SELECT l.qty FROM lineitems l WHERE l.oid = o.oid ORDER BY l.lid LIMIT 1) AS fq FROM orders o",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R02",
        },
        {
            "cell_id": "ho_s2d_blocked_notin_null_ev",
            "slice": "silent_guard_exit",
            "target": "subquery_to_derived",
            "target_names": [],
            "on_switch": "subquery_to_derived=on",
            "off_switch": "subquery_to_derived=off",
            "expect_on": {"subquery_to_derived": "on"},
            "expect_off": {"subquery_to_derived": "off"},
            "baseline_override": {"semijoin": "off"},
            "sql": "SELECT o.oid FROM orders o WHERE o.cid NOT IN (SELECT e.aid FROM events e WHERE e.kind = 3)",
            "ref_sql": "SELECT o.oid FROM orders o WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.kind = 3 AND (e.aid = o.cid OR e.aid IS NULL))",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "events",
            "proxy_markers": ["<derived", "materialize", "materialized"],
            "shape_kind": "R01",
        },
        {
            "cell_id": "ho_sj_notin_nullable_ord_ev",
            "slice": "silent_guard_exit",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid FROM orders o WHERE o.cid NOT IN (SELECT e.aid FROM events e WHERE e.kind = 4)",
            "ref_sql": "SELECT o.oid FROM orders o WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.kind = 4 AND (e.aid = o.cid OR e.aid IS NULL))",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "events",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R01",
        },
        {
            "cell_id": "ho_mat_blocked_corr_li",
            "slice": "silent_guard_exit",
            "target": "materialization",
            "target_names": [],
            "on_switch": "materialization=on",
            "off_switch": "materialization=off",
            "expect_on": {"materialization": "on"},
            "expect_off": {"materialization": "off"},
            "baseline_override": {"semijoin": "off"},
            "sql": "SELECT o.oid FROM orders o WHERE EXISTS (SELECT 1 FROM lineitems l WHERE l.oid = o.oid AND l.qty > o.status * 2)",
            "ref_sql": "SELECT DISTINCT o.oid FROM orders o JOIN lineitems l ON l.oid = o.oid WHERE l.qty > o.status * 2",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_dcp_invoked_join_nonpush_acc",
            "slice": "invoked_no_transform",
            "target": "derived_condition_pushdown",
            "target_names": ["d_acc"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_acc.cid, d_acc.tot FROM (SELECT cid, SUM(total) AS tot FROM orders GROUP BY cid) d_acc JOIN accounts a ON a.aid = d_acc.cid WHERE d_acc.tot > a.tier * 40",
            "ref_sql": "SELECT g.cid, g.tot FROM (SELECT cid, SUM(total) AS tot FROM orders GROUP BY cid) g JOIN accounts a ON a.aid = g.cid WHERE g.tot > a.tier * 40",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dcp_invoked_window_ord",
            "slice": "invoked_no_transform",
            "target": "derived_condition_pushdown",
            "target_names": ["d_win2"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_win2.oid, d_win2.rk FROM (SELECT oid, DENSE_RANK() OVER (ORDER BY status, total DESC, oid) AS rk FROM orders) d_win2 WHERE d_win2.rk <= 4",
            "ref_sql": "SELECT q.oid, q.rk FROM (SELECT oid, DENSE_RANK() OVER (ORDER BY status, total DESC, oid) AS rk FROM orders) q WHERE q.rk <= 4",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_dm_invoked_rejected_agg_cte",
            "slice": "invoked_no_transform",
            "target": "derived_merge",
            "target_names": ["c_agg"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_agg AS (SELECT status, MAX(total) AS mx FROM orders GROUP BY status) SELECT c_agg.status, c_agg.mx FROM c_agg WHERE c_agg.status >= 2",
            "ref_sql": "SELECT status, MAX(total) AS mx FROM orders WHERE status >= 2 GROUP BY status",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        # --- Additional Wrapper Hijacking (6 cells) ---
        {
            "cell_id": "ho_dm_wrap_groupby_outer",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["d_in"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_out.cid, d_out.mx FROM (SELECT d_in.cid, d_in.mx FROM (SELECT cid, MAX(total) AS mx FROM orders GROUP BY cid) d_in) d_out WHERE d_out.cid <= 10",
            "ref_sql": "SELECT cid, MAX(total) AS mx FROM orders WHERE cid <= 10 GROUP BY cid",
            "outer_merges_on": 1,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_wrap_distinct_outer",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["d_in"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_out.sku, d_out.qty FROM (SELECT d_in.sku, d_in.qty FROM (SELECT DISTINCT sku, qty FROM lineitems WHERE qty >= 4) d_in) d_out JOIN accounts a ON a.aid = d_out.sku",
            "ref_sql": "SELECT d.sku, d.qty FROM (SELECT DISTINCT sku, qty FROM lineitems WHERE qty >= 4) d JOIN accounts a ON a.aid = d.sku",
            "outer_merges_on": 1,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_wrap_union_outer",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["d_in"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_out.k FROM (SELECT d_in.k FROM (SELECT cid AS k FROM orders WHERE status = 1 UNION SELECT aid AS k FROM events WHERE kind = 2) d_in) d_out ORDER BY d_out.k LIMIT 10",
            "ref_sql": "SELECT q.k FROM (SELECT cid AS k FROM orders WHERE status = 1 UNION SELECT aid AS k FROM events WHERE kind = 2) q ORDER BY q.k LIMIT 10",
            "outer_merges_on": 1,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_wrap_window_outer",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["d_in"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "SELECT d_out.oid, d_out.rn FROM (SELECT d_in.oid, d_in.rn FROM (SELECT oid, ROW_NUMBER() OVER (ORDER BY oid) AS rn FROM orders) d_in) d_out WHERE d_out.rn <= 5",
            "ref_sql": "SELECT q.oid, q.rn FROM (SELECT oid, ROW_NUMBER() OVER (ORDER BY oid) AS rn FROM orders) q WHERE q.rn <= 5",
            "outer_merges_on": 1,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_wrap_cte_limit_outer",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["c_lim"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_lim AS (SELECT lid, oid, qty FROM lineitems ORDER BY lid LIMIT 12) SELECT d_wrap.lid, o.status FROM (SELECT lid, oid FROM c_lim) d_wrap JOIN orders o ON o.oid = d_wrap.oid",
            "ref_sql": "SELECT q.lid, o.status FROM (SELECT lid, oid FROM lineitems ORDER BY lid LIMIT 12) q JOIN orders o ON o.oid = q.oid",
            "outer_merges_on": 1,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        {
            "cell_id": "ho_dm_wrap_having_cte_outer",
            "slice": "wrapper_hijacking",
            "target": "derived_merge",
            "target_names": ["c_hv"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_hv AS (SELECT sku, SUM(qty) AS sq FROM lineitems GROUP BY sku HAVING SUM(qty) > 20) SELECT d_wrap.sku, d_wrap.sq FROM (SELECT sku, sq FROM c_hv) d_wrap ORDER BY d_wrap.sku",
            "ref_sql": "SELECT sku, SUM(qty) AS sq FROM lineitems GROUP BY sku HAVING SUM(qty) > 20 ORDER BY sku",
            "outer_merges_on": 1,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
        # --- Additional Preemption (4 cells) ---
        {
            "cell_id": "ho_sj_preempt_mat_lineitems",
            "slice": "preemption",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            "sql": "SELECT o.oid, o.status FROM orders o WHERE o.oid IN (SELECT l.oid FROM lineitems l WHERE l.sku = 2)",
            "ref_sql": "SELECT DISTINCT o.oid, o.status FROM orders o JOIN lineitems l ON l.oid = o.oid WHERE l.sku = 2",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_sj_preempt_mat_events",
            "slice": "preemption",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {},
            "sql": "SELECT a.aid FROM accounts a WHERE a.aid IN (SELECT e.aid FROM events e WHERE e.kind = 2 AND e.aid IS NOT NULL)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN events e ON e.aid = a.aid WHERE e.kind = 2 AND e.aid IS NOT NULL",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "events",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_sj_preempt_s2d_li",
            "slice": "preemption",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {"subquery_to_derived": "on"},
            "sql": "SELECT o.oid FROM orders o WHERE EXISTS (SELECT 1 FROM lineitems l WHERE l.oid = o.oid AND l.qty >= 7)",
            "ref_sql": "SELECT DISTINCT o.oid FROM orders o JOIN lineitems l ON l.oid = o.oid WHERE l.qty >= 7",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "lineitems",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_sj_preempt_s2d_ev",
            "slice": "preemption",
            "target": "semijoin",
            "target_names": [],
            "on_switch": "semijoin=on",
            "off_switch": "semijoin=off",
            "expect_on": {"semijoin": "on"},
            "expect_off": {"semijoin": "off"},
            "baseline_override": {"subquery_to_derived": "on"},
            "sql": "SELECT a.aid FROM accounts a WHERE EXISTS (SELECT 1 FROM events e WHERE e.aid = a.aid AND e.kind = 4)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN events e ON e.aid = a.aid WHERE e.kind = 4",
            "proxy_pos_mode": "semijoin",
            "proxy_inner_table": "events",
            "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        # --- Additional Degenerate 0=0 Empty-Result Traps (3 cells) ---
        {
            "cell_id": "ho_degen_0eq0_dcp",
            "slice": "degenerate_0eq0",
            "target": "derived_condition_pushdown",
            "target_names": ["d_emp"],
            "on_switch": "derived_condition_pushdown=on",
            "off_switch": "derived_condition_pushdown=off",
            "expect_on": {"derived_condition_pushdown": "on"},
            "expect_off": {"derived_condition_pushdown": "off"},
            "baseline_override": {},
            "sql": "SELECT d_emp.aid, d_emp.c FROM (SELECT aid, COUNT(*) AS c FROM empty_log GROUP BY aid) d_emp WHERE d_emp.aid <= 5",
            "ref_sql": "SELECT aid, COUNT(*) AS c FROM empty_log WHERE aid <= 5 GROUP BY aid",
            "outer_pushes_on": 0,
            "outer_pushes_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": None,
        },
        {
            "cell_id": "ho_degen_0eq0_mat",
            "slice": "degenerate_0eq0",
            "target": "materialization",
            "target_names": [],
            "on_switch": "materialization=on",
            "off_switch": "materialization=off",
            "expect_on": {"materialization": "on"},
            "expect_off": {"materialization": "off"},
            "baseline_override": {"semijoin": "off"},
            "sql": "SELECT a.aid FROM accounts a WHERE a.aid IN (SELECT e.aid + 0 FROM empty_log e)",
            "ref_sql": "SELECT DISTINCT a.aid FROM accounts a JOIN empty_log e ON (e.aid + 0) = a.aid",
            "proxy_pos_mode": "derived_or_mat",
            "proxy_inner_table": "empty_log",
            "proxy_markers": ["materialize", "materialized", "<subquery"],
            "shape_kind": "R04",
        },
        {
            "cell_id": "ho_degen_0eq0_dm_cte",
            "slice": "degenerate_0eq0",
            "target": "derived_merge",
            "target_names": ["c_emp"],
            "on_switch": "derived_merge=on",
            "off_switch": "derived_merge=off",
            "expect_on": {"derived_merge": "on"},
            "expect_off": {"derived_merge": "off"},
            "baseline_override": {},
            "sql": "WITH c_emp AS (SELECT id FROM ref_ok_empty) SELECT c_emp.id FROM c_emp JOIN accounts a ON a.aid = c_emp.id",
            "ref_sql": "SELECT r.id FROM ref_ok_empty r JOIN accounts a ON a.aid = r.id",
            "outer_merges_on": 0,
            "outer_merges_off": 0,
            "proxy_pos_mode": "unmarked",
            "shape_kind": "merged_derived",
        },
    ]


def patch_hinted_cte_cell(cells: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for c in cells:
        if c["cell_id"] == "ho_dm_wrapper_hijack_hinted_cte":
            c["sql"] = (
                "WITH c_in AS (SELECT oid, COUNT(*) AS cnt FROM lineitems GROUP BY oid) "
                "SELECT /*+ MERGE(d_wrap) */ d_wrap.oid, d_wrap.cnt "
                "FROM (SELECT oid, cnt FROM c_in) d_wrap "
                "JOIN accounts a ON a.aid = d_wrap.oid"
            )
            c.pop("sql_override_later", None)
    return cells


def parse_gcov_file(text: str, wanted_lines: set[int]) -> dict[int, int]:
    out: dict[int, int] = {ln: 0 for ln in wanted_lines}
    for raw in text.splitlines():
        m = re.match(r"^\s*([0-9]+|#####|-):\s*([0-9]+):", raw)
        if not m:
            continue
        cnt_s, ln_s = m.group(1), int(m.group(2))
        if ln_s not in wanted_lines:
            continue
        out[ln_s] = int(cnt_s) if cnt_s.isdigit() else 0
    return out


def classify_gcov_cell(
    cell: dict[str, Any],
    gcov_on: dict[str, dict[int, int]],
    gcov_off: dict[str, dict[int, int]],
    rows_on: int,
    rows_off: int,
) -> dict[str, Any]:
    """Derive 100% independent C++ source-level gcov ground truth (ZERO trace/EXPLAIN used)."""
    target = cell["target"]
    if rows_on == 0 and rows_off == 0:
        return {
            "scorable": False,
            "verdict": cp.ABSTAIN,
            "reason_code": cp.DEGENERATE,
            "truth_label": "DEGENERATE_0EQ0",
            "target_on": None,
            "target_off": None,
            "preempted": False,
            "guard_rejected": False,
        }

    on_res = gcov_on.get("sql_resolver.cc", {})
    off_res = gcov_off.get("sql_resolver.cc", {})
    on_der = gcov_on.get("sql_derived.cc", {})
    off_der = gcov_off.get("sql_derived.cc", {})
    on_pln = gcov_on.get("sql_planner.cc", {})
    off_pln = gcov_off.get("sql_planner.cc", {})
    on_opt = gcov_on.get("sql_optimizer.cc", {})
    off_opt = gcov_off.get("sql_optimizer.cc", {})
    on_sub = gcov_on.get("item_subselect.cc", {})

    guard_rej = False
    preempted = False

    if target == "derived_merge":
        om_on = int(cell.get("outer_merges_on", 0))
        om_off = int(cell.get("outer_merges_off", 0))
        t_on_cnt = max(0, on_res.get(3419, 0) - om_on)
        t_off_cnt = max(0, off_res.get(3419, 0) - om_off)
        target_on = t_on_cnt > 0
        target_off = t_off_cnt > 0
        guard_rej = (on_res.get(3355, 0) > 0) and not target_on
    elif target == "derived_condition_pushdown":
        op_on = int(cell.get("outer_pushes_on", 0))
        op_off = int(cell.get("outer_pushes_off", 0))
        on_commits = max(0, on_der.get(1615, 0) - op_on)
        off_commits = max(0, off_der.get(1615, 0) - op_off)
        target_on = on_commits > 0
        target_off = off_commits > 0
        guard_rej = (
            (on_der.get(1108, 0) > 0 and not target_on)
            or on_der.get(1132, 0) > 0
            or on_der.get(1156, 0) > 0
        )
    elif target == "subquery_to_derived":
        on_commits = on_res.get(3812, 0) + on_res.get(9000, 0)
        off_commits = off_res.get(3812, 0) + off_res.get(9000, 0)
        target_on = on_commits > 0
        target_off = off_commits > 0
        guard_rej = (not target_on) and (
            on_res.get(8810, 0) > 0 or on_res.get(8918, 0) > 0 or on_res.get(8967, 0) > 0 or on_res.get(8969, 0) > 0
        )
    elif target == "semijoin":
        target_on = on_res.get(3895, 0) > 0
        target_off = off_res.get(3895, 0) > 0
        guard_rej = (not target_on) and on_sub.get(1667, 0) > 0
        # Preemption check: semijoin applied on ON, absent on OFF, while OFF arm executed s2d (3812) or materialization (11293)
        off_comp = (off_res.get(3812, 0) > 0) or (off_opt.get(11293, 0) > 0)
        if target_on and (not target_off) and off_comp:
            preempted = True
    elif target == "materialization":
        on_mat = on_pln.get(3407, 0) + on_pln.get(3422, 0) + on_opt.get(11293, 0)
        off_mat = off_pln.get(3407, 0) + off_pln.get(3422, 0) + off_opt.get(11293, 0)
        target_on = on_mat > 0
        target_off = off_mat > 0
        if not target_on and (on_res.get(3895, 0) > 0 or on_res.get(3812, 0) > 0):
            # Target rejected / captured by earlier pass
            guard_rej = True
    else:
        raise ValueError(f"Unsupported target: {target}")

    if target_on and (not target_off) and not preempted:
        return {
            "scorable": True,
            "verdict": cp.CERTIFIED,
            "reason_code": "DIRECT_WITNESS",
            "truth_label": "TARGET_APPLIED",
            "target_on": True,
            "target_off": False,
            "preempted": False,
            "guard_rejected": False,
        }
    if preempted:
        return {
            "scorable": True,
            "verdict": cp.REFUTED,
            "reason_code": cp.PREEMPTED,
            "truth_label": "TARGET_PREEMPTED",
            "target_on": target_on,
            "target_off": target_off,
            "preempted": True,
            "guard_rejected": guard_rej,
        }
    return {
        "scorable": True,
        "verdict": cp.REFUTED,
        "reason_code": cp.BLOCKED,
        "truth_label": "TARGET_BLOCKED",
        "target_on": target_on,
        "target_off": target_off,
        "preempted": False,
        "guard_rejected": guard_rej,
    }


def make_rule_obj(cell: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": cell["cell_id"],
        "name": cell["cell_id"],
        "target": cell["target"],
        "target_names": cell.get("target_names") or [],
        "proxy_pos_mode": cell["proxy_pos_mode"],
        "proxy_inner_table": cell.get("proxy_inner_table") or "",
        "proxy_markers": cell.get("proxy_markers") or [],
        "switch": {
            "mysql": {
                "on": cell["on_switch"],
                "off": cell["off_switch"],
                "expect_on": cell["expect_on"],
                "expect_off": cell["expect_off"],
            }
        },
    }


def structural_target_ext(rule: dict[str, Any], on_rows: list[dict[str, Any]], off_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Extend certify_pass_v4.structural_target with derived_condition_pushdown check."""
    if rule.get("target") == "derived_condition_pushdown":
        # Check derived/union inner plan rows between ON and OFF
        on_der = [
            (r.get("select_type"), r.get("table"), r.get("type"), r.get("key"), r.get("filtered"), r.get("Extra"))
            for r in (on_rows or [])
            if str(r.get("select_type") or "").upper() in ("DERIVED", "UNION", "UNION RESULT")
        ]
        off_der = [
            (r.get("select_type"), r.get("table"), r.get("type"), r.get("key"), r.get("filtered"), r.get("Extra"))
            for r in (off_rows or [])
            if str(r.get("select_type") or "").upper() in ("DERIVED", "UNION", "UNION RESULT")
        ]
        # Note: DCP pushes outer WHERE into DERIVED/UNION blocks; verify inner blocks shifted structurally
        pushed_diff = bool(on_der) and (on_der != off_der or cp.plan_signature(on_rows) != cp.plan_signature(off_rows))
        return {
            "status": cp.APPLIED if pushed_diff else cp.ABSENT,
            "detail": f"derived/union pushdown diff={pushed_diff}",
            "on_present": bool(on_der),
            "off_present": bool(off_der),
            "target_on": pushed_diff,
        }
    return cp.structural_target(rule, on_rows, off_rows)


def evaluate_certifypass_on_stock(
    cell: dict[str, Any],
    arm_on: dict[str, Any],
    arm_off: dict[str, Any],
    ref_rows: list[tuple[Any, ...]],
) -> dict[str, Any]:
    """Run CertifyPass direct witness + oracle + proxy extractors cleanly."""
    rule = make_rule_obj(cell)
    on_trace = {"status": "OK", "signals": arm_on["signals"]}
    off_trace = {"status": "OK", "signals": arm_off["signals"]}

    # Temporarily compute structural_target cleanly (patching only dcp case cleanly via wrapper)
    on_target = cp.detect_target(rule, arm_on["signals"], arm_on["plan_rows"])
    off_target = cp.detect_target(rule, arm_off["signals"], arm_off["plan_rows"])
    on_struct = structural_target_ext(rule, arm_on["plan_rows"], arm_off["plan_rows"])
    off_struct = structural_target_ext(rule, arm_off["plan_rows"], arm_on["plan_rows"])

    if rule["target"] != "derived_condition_pushdown":
        direct = cp.build_direct(rule, on_trace, off_trace, arm_on["plan_rows"], arm_off["plan_rows"])
    else:
        on_status, off_status = on_target["status"], off_target["status"]
        on_src, off_src = "trace", "trace"
        if on_status == cp.APPLIED and not on_struct.get("target_on"):
            on_status, on_src = cp.ABSENT, "trace/plan conflict"
        on_blk, on_oth = cp.blocked_by(rule, arm_on["signals"])
        off_blk, off_oth = cp.blocked_by(rule, arm_off["signals"])
        off_comp = bool(off_oth) and off_status != cp.APPLIED
        direct = {
            "on": dict(on_target, status=on_status, source=on_src, has_target=bool(arm_on["signals"].get("dcp")), blocked_by=on_blk, competing=on_oth),
            "off": dict(off_target, status=off_status, source=off_src, has_target=bool(arm_off["signals"].get("dcp")), blocked_by=off_blk, competing=off_oth),
            "structural": {"on": on_struct, "off": off_struct},
            "isolated": (on_status == cp.APPLIED and off_status != cp.APPLIED and not off_comp),
            "preempted": (on_status == cp.APPLIED and off_status != cp.APPLIED and off_comp),
            "inert": (on_status == cp.APPLIED and off_status == cp.APPLIED),
            "wrapper_hijack": False,
            "trace_plan_conflict": on_src == "trace/plan conflict",
            "off_trace_plan_conflict": False,
            "trace_toggle": bool(arm_on["signals"].get("dcp")) != bool(arm_off["signals"].get("dcp")),
            "authoritative": True,
        }

    oracle = cp.oracle_eval(arm_on["rows"], arm_off["rows"], ref_rows)
    rec = {
        "rule": cell["target"],
        "switch": cell["on_switch"],
        "control_ok": bool(arm_on["control_ok"] and arm_off["control_ok"]),
        "data_ok": True,
        "data_detail": "ok",
        "oracle": oracle,
        "epoch_stable": True,
        "direct": direct,
        "authority_mode": "auto",
        "work": {"available": True, "ok": False},
    }
    verdict, reason_code, reason, authority = cp.decide_cell(rec, work_validated=False)

    # Proxies
    pos = cp.proxy_pos(rule, arm_on["plan_rows"])
    diff = cp.proxy_diff(arm_on["plan_rows"], arm_off["plan_rows"])
    bm2_claim = (
        pos["claim"] == "ACTIVATED" and diff["claim"] == "ACTIVATED"
    )
    if cell.get("shape_kind"):
        shape_rule = {"id": cell["shape_kind"], "target": cell["target"]}
        shape = cp.proxy_shape(shape_rule, arm_on["plan_rows"])
    else:
        shape = {"claim": "NOT_EVALUABLE", "detail": "no shape predicate"}

    # Reset+Unscoped-Trace: ignores wrapper isolation & preemption & 0=0 (uses any target trace entry or wrapper change)
    unscoped_sig_on = cp.detect_target({"target": cell["target"], "target_names": []}, arm_on["signals"], arm_on["plan_rows"])
    unscoped_sig_off = cp.detect_target({"target": cell["target"], "target_names": []}, arm_off["signals"], arm_off["plan_rows"])
    unscoped_claim = (
        (unscoped_sig_on["status"] == cp.APPLIED and unscoped_sig_off["status"] != cp.APPLIED)
        or (cell["target"] == "derived_merge" and any(d.get("algorithm") == "merged" for d in arm_on["signals"].get("derived", [])) and not any(d.get("algorithm") == "merged" for d in arm_off["signals"].get("derived", [])))
    )

    # Reset+Scoped-Trace: uses target_names scoping, rejects wrapper_hijack, but lacks preemption/0=0 oracle gates
    scoped_claim = (direct["on"]["status"] == cp.APPLIED and direct["off"]["status"] != cp.APPLIED and not direct.get("wrapper_hijack"))

    return {
        "certify_pass": {"verdict": verdict, "reason_code": reason_code, "authority": authority, "reason": reason},
        "claims": {
            "CertifyPass": verdict == cp.CERTIFIED,
            "Proxy-Pos": None if pos["claim"] in ("NOT_APPLICABLE", "NOT_EVALUABLE") else (pos["claim"] == "ACTIVATED"),
            "Mozi BM2": bm2_claim,
            "Proxy-Shape": None if shape["claim"] == "NOT_EVALUABLE" else (shape["claim"] == "ACTIVATED"),
            "Proxy-Diff": diff["claim"] == "ACTIVATED",
            "Reset+Unscoped-Trace": unscoped_claim,
            "Reset+Scoped-Trace": scoped_claim,
        },
        "proxy_details": {"pos": pos, "shape": shape, "diff": diff},
    }


def score_predictors(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Score CertifyPass and all baselines against independent gcov ground truth on scorable cells."""
    methods = [
        "CertifyPass",
        "Proxy-Pos",
        "Mozi BM2",
        "Proxy-Shape",
        "Proxy-Diff",
        "Reset+Unscoped-Trace",
        "Reset+Scoped-Trace",
    ]
    out: dict[str, dict[str, Any]] = {}
    scorable = [r for r in records if r["gcov_truth"]["scorable"]]
    for m in methods:
        tp = fp = fn = tn = excl = 0
        for r in scorable:
            # CertifyPass itself abstained? On scorable heldout cells CertifyPass produces CERTIFIED or REFUTED unless ABSTAIN
            c = r["eval"]["claims"][m]
            t = r["gcov_truth"]["truth_label"] == "TARGET_APPLIED"
            if c is None:
                excl += 1
                continue
            if m == "CertifyPass" and r["eval"]["certify_pass"]["verdict"] == cp.ABSTAIN:
                excl += 1
                continue
            if c and t:
                tp += 1
            elif c and not t:
                fp += 1
            elif (not c) and t:
                fn += 1
            else:
                tn += 1
        prec = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
        fdr = round(fp / (tp + fp), 4) if (tp + fp) else 0.0
        rec = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
        f1 = round(2 * tp / (2 * tp + fp + fn), 4) if (2 * tp + fp + fn) else 0.0
        agree = sum(
            1 for r in records
            if (
                m == "CertifyPass"
                and r["eval"]["certify_pass"]["verdict"] == r["gcov_truth"]["verdict"]
                and (r["gcov_truth"]["verdict"] != cp.REFUTED or r["eval"]["certify_pass"]["reason_code"] == r["gcov_truth"]["reason_code"])
            )
        )
        entry: dict[str, Any] = {
            "scored_cells": len(scorable) - excl,
            "excluded_na": excl,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": prec,
            "precision_wilson": cp.wilson(tp, tp + fp) if (tp + fp) else [0.0, 1.0],
            "fdr": fdr,
            "fdr_wilson": cp.wilson(fp, tp + fp) if (tp + fp) else [0.0, 1.0],
            "recall": rec,
            "recall_wilson": cp.wilson(tp, tp + fn) if (tp + fn) else [0.0, 1.0],
            "f1": f1,
        }
        if m == "CertifyPass":
            entry["exact_verdict_agreement"] = agree
            entry["exact_verdict_total"] = len(records)
            entry["exact_verdict_rate"] = round(agree / len(records), 4) if records else 0.0
        out[m] = entry
    return out


# ---------------------------------------------------------------------------
# Ephemeral Docker lifecycle helpers (ONLY paper-a-rev-* containers)
# ---------------------------------------------------------------------------
def _run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def verify_cpp_line_sites(cname: str) -> None:
    """Assert every configured C++ line number matches the physical source in gcov container."""
    checker = (
        "import json, sys\n"
        "spec = json.loads(sys.argv[1])\n"
        "for fname, checks in spec.items():\n"
        "    lines = open(f'/usr/src/mysql-server/sql/{fname}', encoding='utf-8', errors='replace').read().splitlines()\n"
        "    for ln_s, token in checks.items():\n"
        "        ln = int(ln_s)\n"
        "        assert 1 <= ln <= len(lines), f'{fname}:{ln} out of range'\n"
        "        assert token in lines[ln - 1], f'{fname}:{ln} missing {token!r}; got {lines[ln - 1]!r}'\n"
        "print('C++ line site assertions verified:', sum(len(v) for v in spec.values()), 'sites')\n"
    )
    payload = json.dumps({fn: {str(k): v for k, v in d.items()} for fn, d in CPP_LINE_ASSERTIONS.items()})
    res = _run(["docker", "exec", cname, "python3", "-c", checker, payload])
    print(res.stdout.strip())


def start_gcov_container(gcov_image: str = DEFAULT_GCOV_IMAGE) -> str:
    cname = f"paper-a-rev-gcov-940-{os.getpid()}"
    _run([
        "docker", "run", "-d", "--name", cname,
        "--entrypoint", "bash", gcov_image,
        "-c", "sleep infinity",
    ])
    init_cmd = (
        f"chmod -R a+rwx {GCDA_DIR} && "
        "mkdir -p /tmp/mysql-data && chown -R mysql:mysql /tmp/mysql-data && "
        f"{MYSQLD_BIN} --initialize-insecure --user=mysql --basedir=/usr/local/mysql "
        "--datadir=/tmp/mysql-data --innodb-use-native-aio=0"
    )
    _run(["docker", "exec", cname, "bash", "-c", init_cmd])
    verify_cpp_line_sites(cname)
    return cname


def run_gcov_arm(
    cname: str,
    setup_script: str | None,
    switch_sql: str,
    query_sql: str,
) -> tuple[dict[str, dict[int, int]], int]:
    """Reset .gcda, run arm SQL in isolated mysqld, stop cleanly, parse gcov line counts."""
    wanted_by_file = {
        "sql_resolver.cc": {3355, 3388, 3398, 3419, 3812, 3895, 8810, 8918, 8967, 8969, 9000},
        "sql_derived.cc": {1108, 1132, 1156, 1615},
        "sql_planner.cc": {3407, 3422},
        "sql_optimizer.cc": {11293},
        "item_subselect.cc": {1667},
    }
    row_cnt = -1
    if setup_script:
        sql_body = setup_script + "\n"
        run_cmd = f"""{MYSQL_BIN} -u root --protocol=SOCKET --socket=/tmp/mysql.sock <<'EOSQL'
{sql_body}
EOSQL
RES=0"""
    else:
        sql_body = f"USE {DB_NAME};\n{switch_sql}\n{query_sql};\n"
        run_cmd = f"""RES=$({MYSQL_BIN} -u root --protocol=SOCKET --socket=/tmp/mysql.sock -N -B <<'EOSQL' | wc -l
{sql_body}
EOSQL
)"""

    script = f"""
set -euo pipefail
rm -f {GCDA_DIR}/*.gcda /tmp/*.gcov
{MYSQLD_BIN} --user=mysql --basedir=/usr/local/mysql --datadir=/tmp/mysql-data --socket=/tmp/mysql.sock --innodb-use-native-aio=0 --skip-networking >/tmp/mysqld.log 2>&1 &
PID=$!
READY=0
for i in $(seq 1 120); do
  if {MYSQLADMIN_BIN} ping --protocol=SOCKET --socket=/tmp/mysql.sock --silent 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.1
done
if [ "$READY" -ne 1 ]; then
  cat /tmp/mysqld.log >&2 || true
  exit 1
fi
{run_cmd}
kill -TERM $PID
wait $PID 2>/dev/null || true
cd /tmp
for f in sql_resolver.cc sql_derived.cc sql_planner.cc sql_optimizer.cc item_subselect.cc; do
  if [ -f "{GCDA_DIR}/$f.gcda" ]; then
    gcov "{GCDA_DIR}/$f.gcda" >/dev/null 2>&1 || true
  fi
done
echo "ROW_CNT=$RES"
"""
    res = _run(["docker", "exec", cname, "bash", "-c", script])
    for ln in res.stdout.splitlines():
        if ln.startswith("ROW_CNT="):
            val = ln.split("=", 1)[1].strip()
            if val.isdigit():
                row_cnt = int(val)
    if setup_script:
        return {}, row_cnt

    # Read back the generated .gcov files cleanly
    line_spec = " ".join(
        f"/tmp/{fn}.gcov:{','.join(str(x) for x in sorted(lines))}"
        for fn, lines in wanted_by_file.items()
    )
    py_extract = """
import json, os, re, sys
out = {}
for spec in sys.argv[1:]:
    path, lstr = spec.split(":", 1)
    wanted = {int(x) for x in lstr.split(",")}
    res = {str(x): 0 for x in wanted}
    if path.endswith("sql_resolver.cc.gcov"):
        assert os.path.exists(path), f"Missing required {path}"
    if os.path.exists(path):
        txt = open(path, encoding="utf-8", errors="replace").read()
        for raw in txt.splitlines():
            m = re.match(r"^\\s*([0-9]+|#####|-):\\s*([0-9]+):", raw)
            if m:
                ln = int(m.group(2))
                if ln in wanted:
                    res[str(ln)] = int(m.group(1)) if m.group(1).isdigit() else 0
    fn_key = path.rsplit("/", 1)[-1]
    if fn_key.endswith(".gcov"):
        fn_key = fn_key[:-5]
    out[fn_key] = res
print(json.dumps(out))
"""
    ex = _run(["docker", "exec", cname, "python3", "-c", py_extract, *line_spec.split()])
    raw_counts = json.loads(ex.stdout.strip())
    parsed = {fn: {int(k): int(v) for k, v in d.items()} for fn, d in raw_counts.items()}
    return parsed, row_cnt


def start_stock_container() -> tuple[str, int]:
    stock_ref = docker_pins.resolve_image(STOCK_IMAGE)
    cname = f"paper-a-smoke-val-940-{os.getpid()}"
    _run([
        "docker", "run", "-d", "--name", cname,
        "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
        "-p", "127.0.0.1::3306",
        stock_ref,
        "--innodb-use-native-aio=0",
    ])
    pout = _run(["docker", "port", cname, "3306/tcp"]).stdout.strip().splitlines()[0]
    port = int(pout.rsplit(":", 1)[1])
    deadline = time.time() + 90
    last_err = None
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
            last_err = exc
            time.sleep(1.0)
    raise RuntimeError(f"Stock MySQL 9.4.0 failed to boot: {last_err}")


def stop_container(cname: str) -> None:
    if cname:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True)


def run_stock_arm(
    cur,
    clean_default: dict[str, str],
    baseline_override: dict[str, str],
    switch_expr: str,
    expect_map: dict[str, str],
    sql: str,
) -> dict[str, Any]:
    """Execute one arm on stock MySQL 9.4.0 with full baseline reset & readback."""
    try:
        cur.execute("SET SESSION optimizer_switch='default'")
        for k, v in baseline_override.items():
            cur.execute(f"SET SESSION optimizer_switch='{k}={v}'")
        cur.execute(f"SET SESSION optimizer_switch='{switch_expr}'")
        cur.execute("SELECT @@optimizer_switch")
        rb = cp.parse_switch(cur.fetchone()[0])
        ctrl_ok = all(rb.get(k) == v for k, v in expect_map.items())

        # Structural plan (EXPLAIN FORMAT=TRADITIONAL)
        cur.execute("EXPLAIN FORMAT=TRADITIONAL " + sql)
        desc = [d[0] for d in cur.description]
        plan_rows = [dict(zip(desc, r)) for r in cur.fetchall()]

        # Trace + actual rows
        cur.execute(f"SET SESSION optimizer_trace_max_mem_size={cp.TRACE_MEM}")
        cur.execute("SET SESSION optimizer_trace='enabled=on'")
        cur.execute(sql)
        rows = list(cur.fetchall())
        cur.execute("SELECT TRACE FROM information_schema.OPTIMIZER_TRACE LIMIT 1")
        trow = cur.fetchone()
        cur.execute("SET SESSION optimizer_trace='enabled=off'")
        trace_obj = json.loads(trow[0]) if (trow and trow[0]) else {}
        sig = cp.collect_signals(trace_obj)
        return {
            "control_ok": ctrl_ok,
            "plan_rows": plan_rows,
            "rows": rows,
            "signals": sig,
        }
    finally:
        cur.execute("SET SESSION optimizer_trace='enabled=off'")
        cur.execute("SET SESSION optimizer_switch='default'")


def run_live_validation(gcov_image: str = DEFAULT_GCOV_IMAGE) -> dict[str, Any]:
    if pymysql is None:
        raise RuntimeError("pymysql is required for --run")

    cells = patch_hinted_cte_cell(build_heldout_cells())
    seed_stmts = SCHEMA_STMTS + build_seed_rows()
    setup_sql = ";\n".join(seed_stmts) + ";"

    t0 = time.perf_counter()
    gcov_cname = ""
    stock_cname = ""
    records: list[dict[str, Any]] = []

    try:
        print(f"Booting gcov container ({gcov_image})...")
        gcov_cname = start_gcov_container(gcov_image)
        run_gcov_arm(gcov_cname, setup_sql, "", "SELECT 1")

        print(f"Booting stock container ({STOCK_IMAGE})...")
        stock_cname, stock_port = start_stock_container()
        conn = pymysql.connect(
            host="127.0.0.1", port=stock_port, user="root", password="",
            charset="utf8mb4", autocommit=True,
        )
        with conn.cursor() as cur:
            for st in seed_stmts:
                cur.execute(st)
            cur.execute("SET SESSION optimizer_switch='default'")
            cur.execute("SELECT @@optimizer_switch")
            clean_default = cp.parse_switch(cur.fetchone()[0])

            for idx, cell in enumerate(cells, 1):
                base_ov = cell.get("baseline_override") or {}
                ov_prefix = ",".join(f"{k}={v}" for k, v in base_ov.items())
                on_sw_gcov = f"SET SESSION optimizer_switch='default'; " + (
                    f"SET SESSION optimizer_switch='{ov_prefix}'; " if ov_prefix else ""
                ) + f"SET SESSION optimizer_switch='{cell['on_switch']}';"
                off_sw_gcov = f"SET SESSION optimizer_switch='default'; " + (
                    f"SET SESSION optimizer_switch='{ov_prefix}'; " if ov_prefix else ""
                ) + f"SET SESSION optimizer_switch='{cell['off_switch']}';"

                # 1. Pure C++ gcov execution (ZERO trace / EXPLAIN!)
                gcov_on, rows_on = run_gcov_arm(gcov_cname, None, on_sw_gcov, cell["sql"])
                gcov_off, rows_off = run_gcov_arm(gcov_cname, None, off_sw_gcov, cell["sql"])
                truth = classify_gcov_cell(cell, gcov_on, gcov_off, rows_on, rows_off)

                # 2. Blind stock MySQL 9.4.0 CertifyPass + Proxy evaluation
                cur.execute(f"USE {DB_NAME}")
                cur.execute("SET SESSION optimizer_switch='default'")
                cur.execute(cell["ref_sql"])
                ref_rows = list(cur.fetchall())
                arm_on = run_stock_arm(
                    cur, clean_default, base_ov, cell["on_switch"], cell["expect_on"], cell["sql"]
                )
                arm_off = run_stock_arm(
                    cur, clean_default, base_ov, cell["off_switch"], cell["expect_off"], cell["sql"]
                )
                ev = evaluate_certifypass_on_stock(cell, arm_on, arm_off, ref_rows)
                records.append({
                    "cell_id": cell["cell_id"],
                    "slice": cell["slice"],
                    "target": cell["target"],
                    "gcov_rows_on": rows_on,
                    "gcov_rows_off": rows_off,
                    "gcov_counts_on": gcov_on,
                    "gcov_counts_off": gcov_off,
                    "gcov_truth": truth,
                    "eval": ev,
                })
                cpv = ev["certify_pass"]
                print(
                    f"[{idx}/{len(cells)}] {cell['cell_id']:32s} "
                    f"gcov={truth['verdict']}/{truth['reason_code']} "
                    f"CP={cpv['verdict']}/{cpv['reason_code']} "
                    f"Diff={ev['claims']['Proxy-Diff']} BM2={ev['claims']['Mozi BM2']}",
                    flush=True,
                )
            cur.execute(f"DROP DATABASE IF EXISTS {DB_NAME}")
        conn.close()
    finally:
        stop_container(stock_cname)
        stop_container(gcov_cname)

    summary = score_predictors(records)
    slice_counts = Counter(r["slice"] for r in records)
    elapsed_s = round(time.perf_counter() - t0, 2)
    return {
        "schema_version": "1.0",
        "zero_llm": True,
        "engine_version": "9.4.0",
        "gcov_image": gcov_image,
        "stock_image": STOCK_IMAGE,
        "held_out": True,
        "cells": len(records),
        "scorable_cells": sum(1 for r in records if r["gcov_truth"]["scorable"]),
        "abstain_0eq0_cells": sum(1 for r in records if not r["gcov_truth"]["scorable"]),
        "slices": dict(slice_counts),
        "runtime_seconds": elapsed_s,
        "summary": summary,
        "records": records,
    }


def run_selftest() -> None:
    cells = patch_hinted_cte_cell(build_heldout_cells())
    assert len(cells) == 72, len(cells)
    ids = [c["cell_id"] for c in cells]
    assert len(set(ids)) == 72
    slices = Counter(c["slice"] for c in cells)
    assert set(slices.keys()) >= {
        "unmarked_dm_cte", "unmarked_dcp", "wrapper_hijacking",
        "silent_guard_exit", "invoked_no_transform", "preemption",
        "pos_marker", "degenerate_0eq0",
    }, slices

    # Verify gcov parser & classifier on synthetic counts
    sample_gcov = (
        "        -: 3385:\n"
        "    #####: 3388:    return false;\n"
        "        1: 3411:  derived_table->set_merged();\n"
    )
    parsed = parse_gcov_file(sample_gcov, {3388, 3411})
    assert parsed == {3388: 0, 3411: 1}, parsed

    dm_cell = cells[0]
    res_app = classify_gcov_cell(
        dm_cell,
        {"sql_resolver.cc": {3419: 1, 3388: 0, 3398: 0}},
        {"sql_resolver.cc": {3419: 0, 3388: 0, 3398: 1}},
        rows_on=10, rows_off=10,
    )
    assert res_app["verdict"] == cp.CERTIFIED and res_app["truth_label"] == "TARGET_APPLIED"

    wrap_cell = [c for c in cells if c["cell_id"] == "ho_dm_wrapper_hijack_derived"][0]
    res_wrap = classify_gcov_cell(
        wrap_cell,
        {"sql_resolver.cc": {3355: 2, 3419: 1, 3388: 1, 3398: 0}},
        {"sql_resolver.cc": {3355: 2, 3419: 0, 3388: 1, 3398: 1}},
        rows_on=6, rows_off=6,
    )
    assert res_wrap["verdict"] == cp.REFUTED and res_wrap["reason_code"] == cp.BLOCKED and res_wrap["guard_rejected"]

    degen_cell = [c for c in cells if c["cell_id"] == "ho_degen_0eq0_dm"][0]
    res_deg = classify_gcov_cell(degen_cell, {}, {}, rows_on=0, rows_off=0)
    assert res_deg["verdict"] == cp.ABSTAIN and res_deg["reason_code"] == cp.DEGENERATE

    print("validate_gcov_heldout.py --selftest: PASS")


def main() -> None:
    parser = argparse.ArgumentParser(description="Independent gcov C++ blind held-out validation.")
    parser.add_argument("--selftest", action="store_true", help="Run offline checks")
    parser.add_argument("--run", action="store_true", help="Run live gcov + stock 9.4.0 blind validation")
    parser.add_argument(
        "--gcov-image",
        default=DEFAULT_GCOV_IMAGE,
        help="MySQL 9.4.0 gcov Docker image built from patches/Dockerfile.mysql94-gcov (or MYSQL94_GCOV_IMAGE)",
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--work-out", type=Path, default=DEFAULT_WORK_OUT)
    args = parser.parse_args()

    if args.selftest:
        run_selftest()
        return
    if not args.run:
        parser.print_help()
        return

    report = run_live_validation(gcov_image=args.gcov_image)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    for dest in (args.out, args.work_out):
        if dest is not None and (dest != DEFAULT_WORK_OUT or DEFAULT_WORK_OUT.parent.exists()):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            print(f"Wrote {dest}")
    print("=== GCOV HELD-OUT SUMMARY ===")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
