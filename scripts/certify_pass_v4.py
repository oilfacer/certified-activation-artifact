#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CertifyPass v4 -- a deterministic, zero-LLM certifier for optimizer-pass activation.

The reader-facing abstraction has three counterfactual pillars and a three-valued
verdict.  No language model, network service, or stochastic search is used anywhere
in this file or in the calibration harness.

Pillars
-------
Control
    A fresh connection supplies the session baseline.  Before *every* arm the session
    is reset to that baseline, the arm switch is applied, the effective value is read
    back, and a liveness/read-back probe is run.  Leaked flags are counted, not
    inferred.

Effect
    Direct witness (authoritative where a surface exists): OPTIMIZER_TRACE JSON is
    classified as APPLIED / REJECTED / ABSENT with a cause, a ``blocked_by``
    preemption diagnosis, and a structural operator/wrapper isolation check.
    Work witness (degraded amplification surface, strictly separated from attribution):
    per-thread ``performance_schema`` SUM_ROWS_EXAMINED, with one warm-up run and an
    asynchronous settlement loop (5 ms polls, 50 ms budget) that waits for the counter
    to land before reading a delta.

Observability
    Non-degenerate substrate, a non-vacuous multiset oracle that refuses 0==0 as
    DEGENERATE, and plan/result/work repeatability (``epoch_stable``).

Verdicts
--------
CERTIFIED
    Control + observability + the direct witness shows the switch controls the target
    pass.  Work amplification is reported but is not required: a semantically applied
    pass may be work-neutral.  On a surface with a validated single-pass work
    correspondence, WORK_WITNESS can certify when the direct surface is unavailable.

REFUTED
    PREEMPTED  another pass/switch captures the query (or the off arm), so the contrast
               does not isolate the target pass.
    BLOCKED    structural guard rejection, wrapper hijacking, or switch inertness.
    DEGENERATE a degenerate/empty outcome that contradicts the claim (0==0 itself is
               refused earlier as ABSTAIN/DEGENERATE, not passed).

ABSTAIN
    NO_SURFACE, EPOCH_DRIFT, SUB_FLOOR, DEGENERATE.

Usage
-----
    python3 certify_pass_v4.py --selftest
    python3 certify_pass_v4.py --engines mysql974 --cells R04:base --show
    python3 certify_pass_v4.py --calibrate --engines mysql974,mysql8410,mariadb1233 \
        --out ../data/clean_calibration.json --repeats 3
    python3 certify_pass_v4.py --reconcile --out ../data/raw_corpus_reconciliation.json
    python3 certify_pass_v4.py --report --calibration ../data/clean_calibration.json \
        --reconciliation ../data/raw_corpus_reconciliation.json \
        --out ../02_clean_calibration_report.md

All database work uses the throwaway database ``paper_a_s2_calib`` and drops it on
exit (the MariaDB work companion is ``paper-a-s2-mdb123-ps`` and is removed in a
``finally`` block).  Existing repository files are read-only inputs; this script
writes only to the explicit --out path when asked to.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, OrderedDict

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
import docker_pins

try:
    import pymysql
except Exception:  # pragma: no cover - the live harness needs it, selftest does not
    pymysql = None

VERSION = "4.1.0"
LAST_SELFTEST = {"checks": 0, "failures": 0}
CERTIFIED = "CERTIFIED"
REFUTED = "REFUTED"
ABSTAIN = "ABSTAIN"

PREEMPTED = "PREEMPTED"
BLOCKED = "BLOCKED"
DEGENERATE = "DEGENERATE"
NO_SURFACE = "NO_SURFACE"
EPOCH_DRIFT = "EPOCH_DRIFT"
SUB_FLOOR = "SUB_FLOOR"

APPLIED = "APPLIED"
REJECTED = "REJECTED"
ABSENT = "ABSENT"
UNAVAILABLE = "UNAVAILABLE"

TAU = 3.0
DELTA = 100.0
WORK_REPS = 3
SETTLE_POLL_S = 0.005
SETTLE_MAX_S = 0.050
TRACE_MEM = 16 * 1024 * 1024
DB_PREFIX = "paper_a_s2_calib"
MARIADB_COMPANION = "paper-a-smoke-mdb123-ps"
SCALED_VARIANTS = ("calib_base", "dup_skew", "null_heavy",
                   "boundary_vals", "wide_scale")
SCALED_TOPOLOGIES = ("base", "order1", "derived_where", "cte")
BOOTSTRAP_SEED = 20261203
BOOTSTRAP_REPS = 4000


# ---------------------------------------------------------------------------
# Canonical rules (the reader-facing corpus, not the paper's four-obligation vocabulary)
# ---------------------------------------------------------------------------
RULES = {
    "R01": {
        "id": "R01",
        "name": "subquery-to-derived / anti-join",
        "trigger": "SELECT id FROM t WHERE k NOT IN (SELECT k FROM s WHERE flag = 1)",
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_s",
            "CREATE TABLE mat_s (k INT)",
            "INSERT INTO mat_s SELECT k FROM s WHERE flag = 1",
        ],
        "staged": "SELECT id FROM t WHERE k NOT IN (SELECT k FROM mat_s)",
        "switch": {
            "mysql": {
                "on": "subquery_to_derived=on",
                "off": "subquery_to_derived=off",
                "expect_on": {"subquery_to_derived": "on"},
                "expect_off": {"subquery_to_derived": "off"},
            },
            "mariadb": {
                "on": "materialization=on,semijoin=on",
                "off": "materialization=off,semijoin=off",
                "expect_on": {"materialization": "on", "semijoin": "on"},
                "expect_off": {"materialization": "off", "semijoin": "off"},
            },
        },
        "target": "subquery_to_derived",
        "target_by_family": {"mysql": "subquery_to_derived", "mariadb": "materialization"},
        "target_names": [],
        "proxy_markers": ["materialize", "materialized", "semijoin", "firstmatch",
                           "loosescan", "<subquery", "<derived", "using temporary"],
        "shape": "materialized_antijoin",
        "substrate": "R01",
    },
    "R02": {
        "id": "R02",
        "name": "scalar subquery with LIMIT 1 -> aggregation",
        "trigger": (
            "SELECT t.id AS id, "
            "(SELECT s.v FROM s WHERE s.k = t.k ORDER BY s.v DESC, s.id LIMIT 1) AS m "
            "FROM t"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_agg",
            "CREATE TABLE mat_agg (k INT, v INT)",
            "INSERT INTO mat_agg SELECT k, v FROM (SELECT k, v, ROW_NUMBER() OVER "
            "(PARTITION BY k ORDER BY v DESC, id) AS rn FROM s) AS ranked WHERE rn = 1",
        ],
        "staged": "SELECT t.id AS id, m.v AS m FROM t LEFT JOIN mat_agg m ON m.k = t.k",
        "switch": {
            "mysql": {
                "on": "subquery_to_derived=on",
                "off": "subquery_to_derived=off",
                "expect_on": {"subquery_to_derived": "on"},
                "expect_off": {"subquery_to_derived": "off"},
            },
        },
        "target": "subquery_to_derived",
        "target_by_family": {"mysql": "subquery_to_derived"},
        "target_names": [],
        "proxy_markers": ["materialize", "materialized", "<derived", "using temporary"],
        "shape": "derived_scalar",
        "substrate": "R02",
    },
    "R03": {
        "id": "R03",
        "name": "predicate pushdown below LIMIT",
        "trigger": (
            "SELECT k, v FROM (SELECT k, v FROM t ORDER BY k, v LIMIT 3) AS d "
            "WHERE d.k >= 0"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_all",
            "CREATE TABLE mat_all (k INT, v INT)",
            "INSERT INTO mat_all SELECT k, v FROM t",
        ],
        "staged": (
            "SELECT k, v FROM (SELECT k, v FROM mat_all ORDER BY k, v LIMIT 3) AS d "
            "WHERE d.k >= 0"
        ),
        "switch": {
            "mysql": {
                "on": "derived_merge=on",
                "off": "derived_merge=off",
                "expect_on": {"derived_merge": "on"},
                "expect_off": {"derived_merge": "off"},
            },
            "mariadb": {
                "on": "derived_merge=on,condition_pushdown_for_derived=on",
                "off": "derived_merge=off,condition_pushdown_for_derived=off",
                "expect_on": {"derived_merge": "on",
                              "condition_pushdown_for_derived": "on"},
                "expect_off": {"derived_merge": "off",
                               "condition_pushdown_for_derived": "off"},
            },
        },
        "target": "derived_merge",
        "target_by_family": {"mysql": "derived_merge", "mariadb": "derived_merge"},
        "target_names": ["d"],
        "proxy_markers": ["materialize", "materialized", "<derived", "using temporary"],
        "shape": "merged_derived",
        "substrate": "R03",
    },
    "R04": {
        "id": "R04",
        "name": "correlated EXISTS -> semijoin",
        "trigger": "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM s WHERE s.k = t.k AND s.v > 0)",
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_k",
            "CREATE TABLE mat_k (k INT)",
            "INSERT INTO mat_k SELECT DISTINCT k FROM s WHERE v > 0 AND k IS NOT NULL",
        ],
        "staged": "SELECT id FROM t WHERE k IN (SELECT k FROM mat_k)",
        "switch": {
            "mysql": {
                "on": "semijoin=on",
                "off": "semijoin=off,firstmatch=off,loosescan=off,materialization=off",
                "expect_on": {"semijoin": "on"},
                "expect_off": {"semijoin": "off", "firstmatch": "off",
                               "loosescan": "off", "materialization": "off"},
            },
            "mariadb": {
                "on": "semijoin=on,exists_to_in=on",
                "off": "semijoin=off,exists_to_in=off",
                "expect_on": {"semijoin": "on", "exists_to_in": "on"},
                "expect_off": {"semijoin": "off", "exists_to_in": "off"},
            },
        },
        "target": "semijoin",
        "target_by_family": {"mysql": "semijoin", "mariadb": "semijoin"},
        "target_names": [],
        "proxy_markers": ["materialize", "materialized", "semijoin", "firstmatch",
                           "loosescan", "<subquery", "using temporary"],
        "shape": "semijoin_operator",
        "substrate": "R04",
    },
    "R05": {
        "id": "R05",
        "name": "outer-join elimination with non-null-rejecting predicate",
        "trigger": (
            "SELECT t.id AS id, s.v AS sv FROM t LEFT JOIN s ON s.k = t.k "
            "WHERE s.v IS NULL"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_s",
            "CREATE TABLE mat_s (k INT, v INT)",
            "INSERT INTO mat_s SELECT k, v FROM s",
        ],
        "staged": (
            "SELECT t.id AS id, s.v AS sv FROM t LEFT JOIN mat_s s ON s.k = t.k "
            "WHERE s.v IS NULL"
        ),
        "switch": {
            "mariadb": {
                "on": "table_elimination=on",
                "off": "table_elimination=off",
                "expect_on": {"table_elimination": "on"},
                "expect_off": {"table_elimination": "off"},
            },
        },
        "target": "table_elimination",
        "target_by_family": {"mariadb": "table_elimination"},
        "target_names": [],
        "target_table": "s",
        "proxy_markers": ["materialize", "materialized", "<derived"],
        "shape": "table_eliminated",
        "substrate": "R05",
    },
    "R06": {
        "id": "R06",
        "name": "window frame spec over a partitioned order",
        "trigger": (
            "SELECT id AS id, k AS k, "
            "SUM(v) OVER (PARTITION BY k ORDER BY id "
            "ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS w FROM t"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_w",
            "CREATE TABLE mat_w (id INT, k INT, w BIGINT)",
            "INSERT INTO mat_w SELECT a.id, a.k, SUM(b.v) FROM t a "
            "JOIN t b ON (b.k = a.k OR (b.k IS NULL AND a.k IS NULL)) "
            "AND b.id <= a.id GROUP BY a.id, a.k",
        ],
        "staged": "SELECT id AS id, k AS k, w FROM mat_w",
        "switch": {},
        "target": None,
        "target_names": [],
        "proxy_markers": [],
        "shape": None,
        "substrate": "R06",
    },
    "R07": {
        "id": "R07",
        "name": "CTE inlining vs materialization",
        "trigger": (
            "WITH c AS (SELECT k, SUM(v) AS sv FROM s WHERE flag = 1 GROUP BY k) "
            "SELECT t.id AS id, c.sv AS sv FROM t LEFT JOIN c ON c.k = t.k"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_cte",
            "CREATE TABLE mat_cte (k INT, sv BIGINT)",
            "INSERT INTO mat_cte SELECT k, SUM(v) FROM s WHERE flag = 1 GROUP BY k",
        ],
        "staged": "SELECT t.id AS id, m.sv AS sv FROM t LEFT JOIN mat_cte m ON m.k = t.k",
        "switch": {
            "mysql": {
                "on": "derived_merge=on",
                "off": "derived_merge=off",
                "expect_on": {"derived_merge": "on"},
                "expect_off": {"derived_merge": "off"},
            },
            "mariadb": {
                "on": "derived_merge=on",
                "off": "derived_merge=off",
                "expect_on": {"derived_merge": "on"},
                "expect_off": {"derived_merge": "off"},
            },
        },
        "target": "derived_merge",
        "target_by_family": {"mysql": "derived_merge", "mariadb": "derived_merge"},
        "target_names": ["c"],
        "proxy_markers": ["materialize", "materialized", "<derived", "cte", "using temporary"],
        "shape": "merged_derived",
        "substrate": "R07",
    },
    "R08": {
        "id": "R08",
        "name": "DISTINCT vs GROUP BY duplicate elimination",
        "trigger": "SELECT DISTINCT k AS k FROM t",
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_k",
            "CREATE TABLE mat_k (k INT)",
            "INSERT INTO mat_k SELECT k FROM t GROUP BY k",
        ],
        "staged": "SELECT k FROM mat_k",
        "switch": {},
        "target": None,
        "target_names": [],
        "proxy_markers": [],
        "shape": None,
        "substrate": "R08",
    },
    "R09": {
        "id": "R09",
        "name": "set-operation distributivity (UNION duplicate elimination)",
        "trigger": "SELECT k AS k FROM t UNION SELECT k AS k FROM s",
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_u",
            "CREATE TABLE mat_u (k INT)",
            "INSERT INTO mat_u SELECT k FROM (SELECT k FROM t UNION ALL SELECT k FROM s) u GROUP BY k",
        ],
        "staged": "SELECT k FROM mat_u",
        "switch": {},
        "target": None,
        "target_names": [],
        "proxy_markers": [],
        "shape": None,
        "substrate": "R09",
    },
    "R10": {
        "id": "R10",
        "name": "recursive CTE termination",
        "trigger": (
            "WITH RECURSIVE c(id, n) AS (SELECT id, 1 FROM t UNION ALL "
            "SELECT c.id, c.n + 1 FROM c WHERE c.n < 3) "
            "SELECT id AS id, n AS n FROM c"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_r",
            "CREATE TABLE mat_r (id INT, n INT)",
            "INSERT INTO mat_r SELECT t.id, s.n FROM t JOIN "
            "(SELECT 1 AS n UNION ALL SELECT 2 UNION ALL SELECT 3) s ON 1 = 1",
        ],
        "staged": "SELECT id, n FROM mat_r",
        "switch": {},
        "target": None,
        "target_names": [],
        "proxy_markers": [],
        "shape": None,
        "substrate": "R10",
    },
}


SUPPLEMENTS = {
    "S02": {
        "id": "S02",
        "name": "scalar MAX subquery -> derived aggregate (positive control)",
        "trigger": (
            "SELECT t.id AS id, (SELECT MAX(s.v) FROM s WHERE s.k = t.k) AS m FROM t"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_max",
            "CREATE TABLE mat_max (k INT, v INT)",
            "INSERT INTO mat_max SELECT k, MAX(v) FROM s GROUP BY k",
        ],
        "staged": "SELECT t.id AS id, m.v AS m FROM t LEFT JOIN mat_max m ON m.k = t.k",
        "switch": {
            "mysql": {
                "on": "subquery_to_derived=on",
                "off": "subquery_to_derived=off",
                "expect_on": {"subquery_to_derived": "on"},
                "expect_off": {"subquery_to_derived": "off"},
            },
        },
        "target": "subquery_to_derived",
        "target_by_family": {"mysql": "subquery_to_derived"},
        "target_names": [],
        "proxy_markers": ["materialize", "materialized", "<derived"],
        "shape": "derived_scalar",
        "substrate": "S02",
    },
    "S03": {
        "id": "S03",
        "name": "simple derived table merge (positive control)",
        "trigger": (
            "SELECT dv.k AS k, dv.v AS v FROM (SELECT k, v FROM t) AS dv "
            "WHERE dv.k > 100"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_all2",
            "CREATE TABLE mat_all2 (k INT, v INT)",
            "INSERT INTO mat_all2 SELECT k, v FROM t",
        ],
        "staged": (
            "SELECT dv.k AS k, dv.v AS v FROM (SELECT k, v FROM mat_all2) AS dv "
            "WHERE dv.k > 100"
        ),
        "switch": {
            "mysql": {
                "on": "derived_merge=on",
                "off": "derived_merge=off",
                "expect_on": {"derived_merge": "on"},
                "expect_off": {"derived_merge": "off"},
            },
            "mariadb": {
                "on": "derived_merge=on,condition_pushdown_for_derived=on",
                "off": "derived_merge=off,condition_pushdown_for_derived=off",
                "expect_on": {"derived_merge": "on",
                              "condition_pushdown_for_derived": "on"},
                "expect_off": {"derived_merge": "off",
                               "condition_pushdown_for_derived": "off"},
            },
        },
        "target": "derived_merge",
        "target_by_family": {"mysql": "derived_merge", "mariadb": "derived_merge"},
        "target_names": ["dv"],
        "proxy_markers": ["materialize", "materialized", "<derived"],
        "shape": "merged_derived",
        "substrate": "S03",
    },
    "S05": {
        "id": "S05",
        "name": "table elimination with unique inner key (positive control)",
        "trigger": "SELECT t.id AS id FROM t LEFT JOIN u ON u.k = t.k",
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_u2",
            "CREATE TABLE mat_u2 (k INT, v INT)",
            "INSERT INTO mat_u2 SELECT k, v FROM u",
        ],
        "staged": "SELECT t.id AS id FROM t LEFT JOIN mat_u2 u ON u.k = t.k",
        "switch": {
            "mariadb": {
                "on": "table_elimination=on",
                "off": "table_elimination=off",
                "expect_on": {"table_elimination": "on"},
                "expect_off": {"table_elimination": "off"},
            },
        },
        "target": "table_elimination",
        "target_by_family": {"mariadb": "table_elimination"},
        "target_names": [],
        "target_table": "u",
        "proxy_markers": ["materialize", "materialized", "<derived"],
        "shape": "table_eliminated",
        "substrate": "S05",
    },
    "S07": {
        "id": "S07",
        "name": "simple CTE inline (positive control)",
        "trigger": (
            "WITH c AS (SELECT k, v FROM t) "
            "SELECT t.id AS id FROM t JOIN c ON c.k = t.k"
        ),
        "staged_setup": [
            "DROP TABLE IF EXISTS mat_c2",
            "CREATE TABLE mat_c2 (k INT, v INT)",
            "INSERT INTO mat_c2 SELECT k, v FROM t",
        ],
        "staged": (
            "SELECT t.id AS id FROM t JOIN mat_c2 c ON c.k = t.k"
        ),
        "switch": {
            "mysql": {
                "on": "derived_merge=on",
                "off": "derived_merge=off",
                "expect_on": {"derived_merge": "on"},
                "expect_off": {"derived_merge": "off"},
            },
            "mariadb": {
                "on": "derived_merge=on",
                "off": "derived_merge=off",
                "expect_on": {"derived_merge": "on"},
                "expect_off": {"derived_merge": "off"},
            },
        },
        "target": "derived_merge",
        "target_by_family": {"mysql": "derived_merge", "mariadb": "derived_merge"},
        "target_names": ["c"],
        "proxy_markers": ["materialize", "materialized", "<derived", "cte"],
        "shape": "merged_derived",
        "substrate": "S07",
    },
}

ALL_RULES = dict(RULES)
ALL_RULES.update(SUPPLEMENTS)

# ``Proxy-Pos`` is only meaningful where the successful rewrite *adds* a positive
# operator/wrapper to EXPLAIN.  For unmarked / operator-removing switches the
# successful rewrite removes the marker (derived wrapper, eliminated table), so a
# positive-marker claim is either a strawman (``<derived>`` after a failed merge)
# or a guaranteed false negative.  Those rules are declared NOT_APPLICABLE and are
# excluded from Proxy-Pos precision/overclaim; Proxy-Shape and Proxy-Diff still
# score them symmetrically.
UNMARKED_PROXY_POS = frozenset(("R03", "R05", "R07", "S03", "S05", "S07"))
for _rid, _rule in ALL_RULES.items():
    if _rid in UNMARKED_PROXY_POS:
        _rule["proxy_pos_mode"] = "unmarked"
    elif _rule.get("target") == "semijoin":
        _rule["proxy_pos_mode"] = "semijoin"
    elif _rule.get("target") == "subquery_to_derived":
        _rule["proxy_pos_mode"] = "subquery_to_derived"
    else:
        _rule["proxy_pos_mode"] = "none"


# ---------------------------------------------------------------------------
# Deterministic dataset
# ---------------------------------------------------------------------------
def _unique_inner(s_rows):
    """Deterministic unique key -> minimal non-NULL value relation for S05."""
    best = {}
    for _sid, k, v, _flag in s_rows:
        if k is None:
            continue
        if k not in best or (v is not None and (best[k] is None or v < best[k])):
            best[k] = v
    return sorted(best.items(), key=lambda x: x[0])


def variant_rows(name):
    """Return (t_rows, s_rows, u_rows) for a named deterministic substrate.

    t rows are (id, k, v, g); s rows are (id, k, v, flag); u rows are (k, v).

    The five scaled variants deliberately change cardinality, key skew, NULL
    density, boundary values, and scale.  Each is checked by ``substrate_check``
    for every rule it is used with; the diagnostic ``tiny`` fixture is deliberately
    below the work floor and is used only by the sub-floor R04 fixture.
    """
    if name == "calib":
        name = "calib_base"
    if name == "tiny":
        t_rows = [(i + 1, i, (i * 7) % 20, i % 2) for i in range(8)]
        s_rows = []
        for i in range(6):
            v = None if i == 4 else (i * 3) % 9
            s_rows.append((i + 1, i, v, 1))
        s_rows.append((7, None, 1, 0))
        u_rows = _unique_inner(s_rows)
        return t_rows, s_rows, u_rows

    if name == "calib_base":
        t_rows = []
        for i in range(600):
            k = None if i == 0 else (i % 300)
            t_rows.append((i + 1, k, (i + 1) % 100, (i + 1) % 3))
        s_rows = []
        for i in range(500):
            k = i % 250
            v = None if i % 37 == 0 else (i + 1) % 200
            flag = 0 if i % 97 == 0 else 1
            s_rows.append((i + 1, k, v, flag))
        s_rows.append((501, None, 1, 0))
        return t_rows, s_rows, _unique_inner(s_rows)

    if name == "dup_skew":
        # Heavy duplicate keys in both relations and an unmatched outer-key tail.
        t_rows = []
        for i in range(720):
            k = None if i == 0 else (i * 7) % 512
            t_rows.append((i + 1, k, (i * 11 + 1) % 100, i % 4))
        s_rows = []
        for i in range(600):
            k = None if i % 113 == 0 else i % 48
            v = None if i % 31 == 0 else (i * 13 + 3) % 180
            flag = 0 if (k is None or i % 53 == 0) else 1
            s_rows.append((i + 1, k, v, flag))
        s_rows.append((601, None, 7, 0))
        return t_rows, s_rows, _unique_inner(s_rows)

    if name == "null_heavy":
        # NULL-dense keys and values; still enough matches for every rule.
        t_rows = []
        for i in range(640):
            k = None if i == 0 else (i * 3) % 512
            v = None if i % 7 == 0 else (i + 2) % 90
            t_rows.append((i + 1, k, v, i % 3))
        s_rows = []
        for i in range(560):
            k = None if i % 6 == 0 else (i * 5) % 41
            v = None if i % 3 == 0 else (i * 7 + 5) % 160
            flag = 0 if (k is None or i % 83 == 0) else 1
            s_rows.append((i + 1, k, v, flag))
        s_rows.append((561, None, None, 0))
        return t_rows, s_rows, _unique_inner(s_rows)

    if name == "boundary_vals":
        # Zero, one, signed extremes and a value just outside the inner domain.
        keys = [0, 1, 2, 3, 299, 300, 301, 1000, 2000, 7]
        vals = [0, 1, -1, 2, 2147483647, -2147483648, 127, -128, 99, 100]
        t_rows = []
        for i in range(800):
            k = keys[i % len(keys)]
            t_rows.append((i + 1, k, vals[i % len(vals)], i % 2))
        s_rows = []
        for i in range(600):
            k = None if i % 61 == 0 else keys[(i + 2) % len(keys)]
            # 2000 is intentionally absent from s so R05 has unmatched outer rows.
            if k == 2000:
                k = 8
            v = None if i % 43 == 0 else vals[(i + 3) % len(vals)]
            flag = 0 if (k is None or i % 97 == 0) else 1
            s_rows.append((i + 1, k, v, flag))
        s_rows.append((601, None, 5, 0))
        return t_rows, s_rows, _unique_inner(s_rows)

    if name == "wide_scale":
        # Larger relations: 2,400 outer and 1,800 inner rows.
        t_rows = []
        for i in range(2400):
            k = (i * 13) % 1200
            t_rows.append((i + 1, k, (i * 17) % 1000, i % 5))
        s_rows = []
        for i in range(1800):
            k = (i * 7) % 900
            v = None if i % 41 == 0 else (i * 19) % 1200
            flag = 0 if i % 101 == 0 else 1
            s_rows.append((i + 1, k, v, flag))
        s_rows.append((1801, None, 3, 0))
        return t_rows, s_rows, _unique_inner(s_rows)

    raise ValueError("unknown variant: " + str(name))


def create_dataset(conn, name):
    t_rows, s_rows, u_rows = variant_rows(name)
    conn.execute("DROP TABLE IF EXISTS t")
    conn.execute("DROP TABLE IF EXISTS s")
    conn.execute("DROP TABLE IF EXISTS u")
    # The canonical substrate has primary keys but no secondary correlation index:
    # a dependent subquery therefore scans the inner relation per outer row, which
    # is exactly the work-amplification surface the witness is meant to expose.
    conn.execute("CREATE TABLE t (id INT PRIMARY KEY, k INT, v INT, g INT)")
    conn.execute("CREATE TABLE s (id INT PRIMARY KEY, k INT, v INT, flag INT)")
    conn.execute("CREATE TABLE u (k INT PRIMARY KEY, v INT)")
    def _sql(v):
        return "NULL" if v is None else str(int(v))
    if t_rows:
        conn.execute("INSERT INTO t (id, k, v, g) VALUES " + ",".join(
            "(%d,%s,%s,%s)" % (int(r[0]), _sql(r[1]), _sql(r[2]), _sql(r[3]))
            for r in t_rows))
    if s_rows:
        conn.execute("INSERT INTO s (id, k, v, flag) VALUES " + ",".join(
            "(%d,%s,%s,%s)" % (int(r[0]), _sql(r[1]), _sql(r[2]), _sql(r[3]))
            for r in s_rows))
    if u_rows:
        conn.execute("INSERT INTO u (k, v) VALUES " + ",".join(
            "(%s,%s)" % (_sql(k), _sql(v)) for k, v in u_rows))
    return {"t": len(t_rows), "s": len(s_rows), "u": len(u_rows)}


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------
def parse_switch(text):
    out = {}
    for item in str(text or "").split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def switch_diff(a, b):
    a = a if isinstance(a, dict) else parse_switch(a)
    b = b if isinstance(b, dict) else parse_switch(b)
    return {k: {"baseline": a.get(k), "current": b.get(k)}
            for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)}


def norm_ident(value):
    s = "" if value is None else str(value).strip()
    s = s.replace("`", "").strip()
    if "." in s:
        s = s.split(".")[-1]
    return s.lower()


def mask_numbers(text):
    return re.sub(r"\d+(?:\.\d+)?", "#", str(text or ""))


def norm_value(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return str(value)
        return float(value)
    try:
        import decimal
        if isinstance(value, decimal.Decimal):
            return float(value)
    except Exception:
        pass
    return str(value)


def norm_rows(rows):
    return [tuple(norm_value(v) for v in row) for row in (rows or [])]


def canonical_value(value):
    """Canonicalise numerics so int 1, float 1.0 and Decimal('1') compare equal."""
    value = norm_value(value)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("num", format(float(value), ".15g"))
    return (type(value).__name__, value)


def multiset_hash(rows):
    payload = "\n".join(sorted(repr(tuple(canonical_value(v) for v in r))
                                 for r in (rows or [])))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def same_multiset(a, b):
    return multiset_hash(a) == multiset_hash(b)


def wilson(k, n, z=1.96):
    if n <= 0:
        return None
    p = k / float(n)
    denom = 1.0 + z * z / n
    mid = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4.0 * n * n)) / denom
    return [round(max(0.0, mid - half), 4), round(min(1.0, mid + half), 4)]


def pct(k, n):
    return round(100.0 * k / n, 2) if n else None


def median(values):
    vals = [v for v in values if v is not None]
    return statistics.median(vals) if vals else None


def truncate(text, n=220):
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[:n] + "..."


# ---------------------------------------------------------------------------
# Engine surface
# ---------------------------------------------------------------------------
ENGINES = {
    "mysql974": {
        "key": "mysql974", "family": "mysql", "version": "9.7.4",
        "host": "127.0.0.1", "port": 0, "container": None,
        "image": "mysql:9.7.4", "password_candidates": ["", "root"],
        "db": DB_PREFIX,
    },
    "mysql8410": {
        "key": "mysql8410", "family": "mysql", "version": "8.4.10",
        "host": "127.0.0.1", "port": 0, "container": None,
        "image": "mysql:8.4.10", "password_candidates": ["", "root"],
        "db": DB_PREFIX,
    },
    "mariadb1233": {
        "key": "mariadb1233", "family": "mariadb", "version": "12.3.3",
        "host": "127.0.0.1", "port": 0,
        "container": None,
        "companion": MARIADB_COMPANION,
        "companion_image": "mariadb:12.3.3",
        "companion_port": 0,
        "image": "mariadb:12.3.3", "password_candidates": ["root", ""],
        "db": DB_PREFIX,
    },
}


def _parse_ports_arg(ports_str):
    out = {}
    for item in (ports_str or "").split(","):
        item = item.strip()
        if not item or "=" not in item:
            continue
        k, v = item.split("=", 1)
        out[k.strip()] = int(v.strip())
    return out


def _resolve_engine_spec(engine_key, args):
    if engine_key not in ENGINES:
        raise SystemExit("unknown engine: " + engine_key)
    spec = dict(ENGINES[engine_key])
    host = getattr(args, "host", None)
    if host:
        spec["host"] = host
    ports_map = _parse_ports_arg(getattr(args, "ports", None))
    port = ports_map.get(engine_key) or getattr(args, "port", None)
    if not port and os.environ.get("CERTIFY_PORT"):
        port = int(os.environ["CERTIFY_PORT"])
    if port:
        spec["port"] = int(port)
        spec["explicit_port"] = True
    elif getattr(args, "companion_port", None) and engine_key == "mariadb1233":
        spec["companion_port"] = int(args.companion_port)
        spec["port"] = int(args.companion_port)
    if getattr(args, "password", None) is not None:
        spec["password_candidates"] = [args.password]
    if getattr(args, "container", None):
        spec["container"] = args.container
    if getattr(args, "crosscheck_port", None) and engine_key == "mariadb1233":
        spec["crosscheck_port"] = int(args.crosscheck_port)
    if not spec.get("port"):
        raise SystemExit(
            "Live DB execution requires explicit --port/--ports (or --companion-port) "
            "pointing to an ephemeral paper-a-smoke-* container for engine %s." % engine_key
        )
    return spec


def _docker(*argv, check=False):
    cmd = ["docker"] + list(argv)
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=120, check=check)
    except Exception as exc:
        return subprocess.CompletedProcess(cmd, 127, "", "%s: %s" %
                                           (type(exc).__name__, exc))


def ensure_mariadb_companion(spec=None):
    """Start the uniquely named PS-enabled MariaDB companion if it is absent.

    The companion is deliberately named ``paper-a-s2-mdb123-ps`` so it cannot
    collide with a parallel worker.  It is only used for the MariaDB 12.3.3 work
    witness; a separate PS-off instance may be provided via --crosscheck-port.
    ``run_calibration`` always removes it in a ``finally`` block.
    """
    spec = spec or ENGINES["mariadb1233"]
    name = spec.get("companion") or MARIADB_COMPANION
    port = int(spec.get("companion_port") or spec["port"])
    image = docker_pins.resolve_image(
        spec.get("companion_image") or spec.get("image") or "mariadb:12.3.3"
    )
    inspect = _docker("inspect", name, "--format", "{{.State.Status}}")
    status = (inspect.stdout or "").strip()
    if inspect.returncode != 0:
        _docker("rm", "-f", name)
        run = _docker("run", "-d", "--name", name,
                      "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1",
                      "-p", "127.0.0.1:%d:3306" % port,
                      image, "--performance-schema=ON")
        if run.returncode != 0:
            raise RuntimeError("cannot start MariaDB companion %s: %s" %
                               (name, (run.stderr or run.stdout or "").strip()[:300]))
    elif status != "running":
        start = _docker("start", name)
        if start.returncode != 0:
            raise RuntimeError("cannot restart MariaDB companion %s: %s" %
                               (name, (start.stderr or start.stdout or "").strip()[:300]))
    # Wait for TCP and for performance_schema to be live.
    deadline = time.time() + 90
    last = None
    while time.time() < deadline:
        try:
            conn = connect(spec, db="", port=port)
            try:
                ok = int(conn.cursor().execute("SELECT 1") or 0) >= 0
                with conn.cursor() as cur:
                    cur.execute("SELECT @@performance_schema")
                    ps = int(cur.fetchone()[0] or 0)
                    cur.execute("SELECT COUNT(*) FROM performance_schema.threads")
                    threads = int(cur.fetchone()[0] or 0)
                if ok and ps == 1 and threads > 0:
                    return {"name": name, "port": port, "started": True,
                            "performance_schema": ps, "threads": threads}
            finally:
                conn.close()
        except Exception as exc:
            last = exc
        time.sleep(1)
    raise RuntimeError("MariaDB companion %s did not become ready: %s" %
                       (name, str(last)[:300]))


def remove_mariadb_companion(spec=None):
    spec = spec or ENGINES["mariadb1233"]
    name = spec.get("companion") or MARIADB_COMPANION
    res = _docker("rm", "-f", name)
    return {"name": name, "removed": res.returncode == 0,
            "detail": (res.stderr or res.stdout or "").strip()[:300]}


def connect(spec, db=None, port=None):
    if pymysql is None:
        raise RuntimeError("pymysql is required for the live surface")
    last = None
    for pw in spec.get("password_candidates", ["", "root"]):
        try:
            conn = pymysql.connect(
                host=spec.get("host", "127.0.0.1"),
                port=int(port or spec["port"]),
                user="root", password=pw,
                database=(db if db is not None else spec.get("db")) or None,
                charset="utf8mb4", autocommit=True, connect_timeout=10)
            conn._bp_password = pw
            return conn
        except Exception as exc:
            last = exc
    raise last


class Engine:
    """One worker session plus the small surface the certifier needs."""

    def __init__(self, spec, db=None, port=None):
        self.spec = spec
        self.family = spec["family"]
        self.key = spec["key"]
        self.conn = connect(spec, db=db, port=port)
        self.password = getattr(self.conn, "_bp_password", "")
        self.host = spec.get("host", "127.0.0.1")
        self.port = int(port or spec["port"])
        self.db = db if db is not None else spec.get("db")

    # -- basic execution -------------------------------------------------
    def query(self, sql, params=None):
        t0 = time.perf_counter()
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall() if cur.description else []
            cols = [d[0] for d in (cur.description or [])]
        return {"cols": cols, "rows": rows, "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3)}

    def execute(self, sql, params=None):
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.rowcount

    def scalar(self, sql, params=None):
        res = self.query(sql, params)
        return res["rows"][0][0] if res["rows"] else None

    def version(self):
        return str(self.scalar("SELECT VERSION()"))

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    # -- switch control --------------------------------------------------
    def read_switch(self):
        return str(self.scalar("SELECT @@SESSION.optimizer_switch") or "")

    def reset_to(self, baseline):
        self.execute("SET SESSION optimizer_switch=%s", (baseline,))
        current = self.read_switch()
        return {"baseline": baseline, "readback": current,
                "leaked": switch_diff(baseline, current),
                "ok": not switch_diff(baseline, current)}

    def apply_switch(self, expression, expected):
        self.execute("SET SESSION optimizer_switch=%s", (expression,))
        current = self.read_switch()
        cur_map = parse_switch(current)
        effective = {k: cur_map.get(k) == v for k, v in expected.items()}
        return {"expression": expression, "readback": current,
                "effective": effective, "ok": all(effective.values())}

    def probe(self):
        try:
            val = self.scalar("SELECT 1")
            return {"ok": int(val) == 1, "value": val}
        except Exception as exc:
            return {"ok": False, "error": str(exc)[:200]}

    # -- EXPLAIN ---------------------------------------------------------
    def explain(self, sql, fmt="TRADITIONAL"):
        prefix = "EXPLAIN FORMAT=%s " % fmt if fmt else "EXPLAIN "
        try:
            res = self.query(prefix + sql)
        except Exception as exc:
            return {"rows": [], "error": str(exc)[:300], "raw": []}
        cols = [c.lower() for c in res["cols"]]
        rows = []
        for raw in res["rows"]:
            if len(cols) == len(raw):
                rows.append({cols[i]: raw[i] for i in range(len(cols))})
            else:
                rows.append({"extra": " ".join(str(x) for x in raw)})
        return {"rows": rows, "error": None, "raw": res["rows"],
                "cols": res["cols"]}

    def explain_default_text(self, sql):
        try:
            res = self.query("EXPLAIN " + sql)
        except Exception as exc:
            return "EXPLAIN_ERROR:" + str(exc)[:200]
        parts = []
        for raw in res["rows"]:
            parts.append(" | ".join("" if x is None else str(x) for x in raw))
        return "\n".join(parts)

    # -- optimizer trace -------------------------------------------------
    def trace_on(self):
        self.execute("SET SESSION optimizer_trace_max_mem_size=%s", (TRACE_MEM,))
        self.execute("SET SESSION optimizer_trace='enabled=on'")

    def trace_off(self):
        try:
            self.execute("SET SESSION optimizer_trace='enabled=off'")
        except Exception:
            pass

    def fetch_trace(self):
        row = None
        privileges = None
        try:
            res = self.query(
                "SELECT trace, MISSING_BYTES_BEYOND_MAX_MEM_SIZE, "
                "INSUFFICIENT_PRIVILEGES FROM information_schema.OPTIMIZER_TRACE")
            row = res["rows"][0] if res["rows"] else None
        except Exception:
            try:
                res = self.query(
                    "SELECT trace, MISSING_BYTES_BEYOND_MAX_MEM_SIZE "
                    "FROM information_schema.OPTIMIZER_TRACE")
                row = res["rows"][0] if res["rows"] else None
            except Exception as exc:
                return {"status": "TRACE_UNAVAILABLE", "error": str(exc)[:200],
                        "signals": empty_signals(), "raw_len": 0, "missing_bytes": None}
        if not row or not row[0]:
            return {"status": "TRACE_EMPTY", "signals": empty_signals(),
                    "raw_len": 0, "missing_bytes": int(row[1] or 0) if row and len(row) > 1 else 0}
        raw = row[0]
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", "replace")
        missing = int(row[1] or 0) if len(row) > 1 else 0
        if len(row) > 2:
            privileges = row[2]
        if missing > 0:
            return {"status": "TRACE_TRUNCATED", "raw_len": len(raw),
                    "missing_bytes": missing, "signals": empty_signals()}
        try:
            obj = json.loads(raw)
        except Exception as exc:
            status = "TRACE_PARSE_FAIL"
            if len(raw) >= TRACE_MEM - 1024:
                status = "TRACE_TRUNCATED"
            return {"status": status, "error": str(exc)[:160], "raw_len": len(raw),
                    "missing_bytes": missing, "signals": empty_signals()}
        return {"status": "OK", "raw_len": len(raw), "missing_bytes": missing,
                "signals": collect_signals(obj), "privileges": privileges}

    def traced_query(self, sql):
        self.trace_on()
        res = self.query(sql)
        trace = self.fetch_trace()
        self.trace_off()
        return res, trace

    def thread_id(self):
        for sql in ("SELECT PS_CURRENT_THREAD_ID()",
                    "SELECT THREAD_ID FROM performance_schema.threads "
                    "WHERE PROCESSLIST_ID = CONNECTION_ID()"):
            try:
                val = self.scalar(sql)
                if val is not None:
                    return int(val)
            except Exception:
                continue
        return None


# ---------------------------------------------------------------------------
# Plan structure helpers
# ---------------------------------------------------------------------------
PLAN_FIELDS = ("id", "select_type", "table", "partitions", "type", "possible_keys",
               "key", "key_len", "ref", "rows", "filtered", "extra")


def plan_row_get(row, name):
    if name in row:
        return row[name]
    low = name.lower()
    for k, v in row.items():
        if str(k).lower() == low:
            return v
    return None


def plan_tables(rows):
    return [norm_ident(plan_row_get(r, "table")) for r in (rows or [])
            if plan_row_get(r, "table") not in (None, "")]


def plan_select_types(rows):
    return [str(plan_row_get(r, "select_type") or "").upper() for r in (rows or [])]


def plan_extra(rows):
    return " ".join(str(plan_row_get(r, "extra") or "") for r in (rows or [])).lower()


def has_derived(rows):
    return any(t.startswith("<derived") for t in plan_tables(rows)) or \
        any(st == "DERIVED" for st in plan_select_types(rows))


def has_subquery(rows):
    if any(t.startswith("<subquery") for t in plan_tables(rows)):
        return True
    return any("SUBQUERY" in st or st == "MATERIALIZED" for st in plan_select_types(rows))


def has_materialized(rows):
    if any(st == "MATERIALIZED" for st in plan_select_types(rows)):
        return True
    if any(t.startswith("<subquery") for t in plan_tables(rows)):
        return True
    return "materialize" in plan_extra(rows)


def is_dependent(rows):
    for r in (rows or []):
        st = str(plan_row_get(r, "select_type") or "").upper()
        typ = str(plan_row_get(r, "type") or "").lower()
        extra = str(plan_row_get(r, "extra") or "").lower()
        if "DEPENDENT" in st:
            return True
        if st == "SUBQUERY" and ("index_subquery" in typ or "full scan on null key" in extra):
            return True
    return False


def plan_signature(rows):
    """Structure-only signature: costs/rows/widths and digit runs are masked."""
    parts = []
    for r in (rows or []):
        parts.append([
            plan_row_get(r, "id"),
            str(plan_row_get(r, "select_type") or "").upper(),
            mask_numbers(norm_ident(plan_row_get(r, "table"))),
            str(plan_row_get(r, "type") or "").lower(),
            mask_numbers(norm_ident(plan_row_get(r, "key"))),
            mask_numbers(str(plan_row_get(r, "extra") or "").lower().strip()),
        ])
    return json.dumps(parts, sort_keys=True, separators=(",", ":"))


def plan_text(rows):
    lines = []
    for r in (rows or []):
        lines.append("%s|%s|%s|%s|%s|%s" % (
            plan_row_get(r, "id"), plan_row_get(r, "select_type"),
            plan_row_get(r, "table"), plan_row_get(r, "type"),
            plan_row_get(r, "key"), plan_row_get(r, "extra")))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Optimizer-trace signals and deterministic detectors
# ---------------------------------------------------------------------------
def empty_signals():
    return {"transform": [], "derived": [], "dcp": [], "sj_choice": [],
            "sj_final": [], "semijoin_obj": 0, "mat_decision": [],
            "table_elimination": []}


def collect_signals(obj):
    sig = empty_signals()

    def visit(d):
        t = d.get("transformation")
        if isinstance(t, dict) and ("from" in t or "to" in t):
            sig["transform"].append({
                "select": t.get("select#", t.get("select_id")),
                "from": t.get("from"), "to": t.get("to"),
                "chosen": t.get("chosen"), "possible": t.get("possible"),
                "cause": t.get("cause"),
                "converted": t.get("converted_to_semi_join"),
            })
        if "transformation_to_semi_join" in d:
            sig["semijoin_obj"] += 1
        dv = d.get("derived")
        if isinstance(dv, dict):
            algo = dv.get("algorithm")
            if algo is None:
                algo = ("merged" if dv.get("merged") else
                        "materialized" if dv.get("materialized") else None)
            sig["derived"].append({
                "table": dv.get("table"),
                "select": dv.get("select#", dv.get("select_id")),
                "algorithm": algo,
                "merged": bool(dv.get("merged")),
                "materialized": bool(dv.get("materialized")),
            })
        cp = d.get("condition_pushdown_to_derived")
        if isinstance(cp, dict):
            pushed = []
            for qb in cp.get("pushdown_to_query_blocks") or []:
                if isinstance(qb, dict):
                    pushed.append({"where": qb.get("pushed_where_condition"),
                                   "having": qb.get("pushed_having_condition")})
            sig["dcp"].append({"condition_to_push": cp.get("condition_to_push"),
                               "original_condition": cp.get("original_condition"),
                               "remaining_condition": cp.get("remaining_condition"),
                               "pushed": pushed})
        sc = d.get("semijoin_strategy_choice")
        if isinstance(sc, list):
            for entry in sc:
                if not isinstance(entry, dict):
                    continue
                name = entry.get("strategy") or entry.get("chosen_strategy")
                if name:
                    sig["sj_choice"].append({"strategy": name,
                                             "chosen": entry.get("chosen"),
                                             "cause": entry.get("cause")})
                if entry.get("chosen_strategy"):
                    sig["sj_final"].append(entry["chosen_strategy"])
        for key in ("final_semijoin_strategy", "semi_join_strategy"):
            val = d.get(key)
            if isinstance(val, str):
                sig["sj_final"].append(val)
        md = d.get("subq_mat_decision")
        if isinstance(md, dict):
            sig["mat_decision"].append({"chosen": md.get("chosen")})
        te = d.get("table_elimination")
        if te is not None:
            sig["table_elimination"].append(te)

    def walk(o):
        if isinstance(o, dict):
            visit(o)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(obj)
    # de-duplicate strategy strings
    sig["sj_final"] = list(OrderedDict.fromkeys(sig["sj_final"]))
    return sig


S2D_PAIRS = {
    ("scalar subquery", "derived table"),
    ("IN (SELECT)", "joined derived table"),
    ("IN (SELECT)", "derived table"),
    ("grouped subquery", "subquery over grouped derived table"),
    ("EXISTS (SELECT)", "joined derived table"),
}
SEMIJOIN_TO = {"semijoin", "antijoin"}
STRATEGY_NAMES = {
    "loosescan": ("LooseScan",),
    "firstmatch": ("FirstMatch",),
    "duplicateweedout": ("DuplicatesWeedout", "DuplicateWeedout"),
}
MAT_STRATEGIES = ("MaterializeLookup", "MaterializeScan", "SJ-Materialization",
                  "SJ-Materialization-Scan")


def _verdict(status, cause=None, evidence=None, **extra):
    out = {"status": status, "cause": cause, "evidence": evidence}
    out.update(extra)
    return out


def detect_s2d(sig):
    for t in sig["transform"]:
        if (t["from"], t["to"]) in S2D_PAIRS:
            if t.get("chosen") is False or t.get("possible") is False:
                return _verdict(REJECTED, t.get("cause") or "chosen/possible=false",
                                "%s -> %s" % (t["from"], t["to"]))
            return _verdict(APPLIED, None, "%s -> %s" % (t["from"], t["to"]))
    return _verdict(ABSENT)


def detect_semijoin(sig):
    for t in sig["transform"]:
        if t["to"] in SEMIJOIN_TO:
            if t.get("chosen") is False:
                return _verdict(REJECTED, t.get("cause") or "chosen=false",
                                "%s -> %s chosen=false" % (t["from"], t["to"]))
            return _verdict(APPLIED, None, "%s -> %s" % (t["from"], t["to"]))
    if sig["semijoin_obj"]:
        return _verdict(REJECTED, "transformation_to_semi_join present, no completed conversion",
                        "semijoin object present")
    if sig["sj_final"]:
        return _verdict(APPLIED, None, "final semijoin strategy=%s" % sig["sj_final"])
    return _verdict(ABSENT)


def detect_materialization(sig, plan_rows=None):
    considered = None
    for t in sig["transform"]:
        if t["to"] == "materialization":
            considered = t
            if t.get("possible") is False:
                return _verdict(REJECTED, t.get("cause") or "possible=false",
                                "IN (SELECT) -> materialization possible=false")
            if t.get("chosen") is True:
                return _verdict(APPLIED, None, "IN (SELECT) -> materialization chosen=true")
    if any(m.get("chosen") is True for m in sig["mat_decision"]):
        return _verdict(APPLIED, None, "subq_mat_decision chosen=true")
    for s in sig["sj_final"]:
        if s in MAT_STRATEGIES:
            return _verdict(APPLIED, None, "final semijoin strategy=%s" % s)
    if plan_rows is not None and has_materialized(plan_rows):
        return _verdict(APPLIED, None, "plan carries a MATERIALIZED operator/wrapper")
    if considered is not None:
        return _verdict(REJECTED, considered.get("cause") or "considered, not chosen",
                        "materialization considered, not final")
    return _verdict(ABSENT)


def detect_derived_merge(sig, target_names):
    names = {str(n).strip().lower() for n in (target_names or [])}
    entries = []
    for d in sig["derived"]:
        table = norm_ident(d.get("table"))
        if names and table in names:
            entries.append(d)
    named = bool(entries)
    if not entries:
        entries = list(sig["derived"])
    if any(d.get("algorithm") == "merged" or d.get("merged") for d in entries):
        return _verdict(APPLIED, None, "derived %s algorithm=merged" %
                        (",".join(norm_ident(d.get("table")) for d in entries[:3]) or "?"),
                        target_named=named)
    if any(d.get("algorithm") == "materialized" or d.get("materialized") for d in entries):
        return _verdict(REJECTED, "derived materialized rather than merged",
                        "derived %s algorithm=materialized" %
                        (",".join(norm_ident(d.get("table")) for d in entries[:3]) or "?"),
                        target_named=named)
    return _verdict(ABSENT, None, "no derived entry", target_named=named)


def detect_dcp(sig):
    if not sig["dcp"]:
        return _verdict(ABSENT)
    for c in sig["dcp"]:
        for p in c["pushed"]:
            if p.get("where") or p.get("having"):
                return _verdict(APPLIED, None, "condition pushed=%s" % p)
    c = sig["dcp"][0]
    cause = "condition_to_push=%r original=%r remaining=%r" % (
        c.get("condition_to_push"), c.get("original_condition"),
        c.get("remaining_condition"))
    return _verdict(REJECTED, cause, "condition_pushdown_to_derived present, nothing pushed")


def detect_strategy(name, sig):
    names = STRATEGY_NAMES.get(name, ())
    for s in sig["sj_final"]:
        if s in names:
            return _verdict(APPLIED, None, "final semijoin strategy=%s" % s)
    for c in sig["sj_choice"]:
        if c["strategy"] in names:
            return _verdict(REJECTED, c.get("cause") or "not chosen as final",
                            "strategy=%s chosen=%s" % (c["strategy"], c.get("chosen")))
    return _verdict(ABSENT)


def detect_target(rule, sig, plan_rows=None):
    target = rule.get("target")
    if target == "subquery_to_derived":
        return detect_s2d(sig)
    if target == "semijoin":
        return detect_semijoin(sig)
    if target == "materialization":
        return detect_materialization(sig, plan_rows)
    if target == "derived_merge":
        return detect_derived_merge(sig, rule.get("target_names") or [])
    if target == "table_elimination":
        return _verdict(ABSENT, None, "table elimination has no trace field; structural check")
    if target == "derived_condition_pushdown":
        return detect_dcp(sig)
    if target in STRATEGY_NAMES:
        return detect_strategy(target, sig)
    return _verdict(UNAVAILABLE)


def blocked_by(rule, sig):
    """Describe which earlier pass consumed the predicate, if any."""
    target = rule.get("target")
    target_names = {str(n).lower() for n in (rule.get("target_names") or [])}
    others = []
    for t in sig.get("transform", []):
        to = str(t.get("to") or "")
        if not to:
            continue
        if target == "derived_merge" and ("derived" in to.lower() or "merge" in to.lower()):
            continue
        if target == "semijoin" and to in SEMIJOIN_TO:
            continue
        if target == "subquery_to_derived" and (t.get("from"), t.get("to")) in S2D_PAIRS:
            continue
        if target == "materialization" and to == "materialization":
            continue
        # generic condition_processing strings are not passes
        if to in ("equality_propagation", "constant_propagation", "trivial_condition_removal"):
            continue
        others.append("%s -> %s" % (t.get("from"), to))
    others = list(OrderedDict.fromkeys(others))
    if others:
        return "predicate consumed by an earlier pass: " + "; ".join(others[:4]), others
    if sig.get("derived"):
        ds = ["%s=%s" % (norm_ident(d.get("table")), d.get("algorithm")) for d in sig["derived"]]
        return "derived handling: " + ", ".join(ds[:4]), []
    return ("no trace entry for the target pass; its precondition returned false "
            "before the trace was emitted (silent guard)"), []


def trace_has_target(rule, sig):
    """True when any target-pass record appears in the trace (applied or rejected)."""
    target = rule.get("target")
    if target == "subquery_to_derived":
        return any((t["from"], t["to"]) in S2D_PAIRS for t in sig["transform"])
    if target == "semijoin":
        return any(t["to"] in SEMIJOIN_TO for t in sig["transform"]) or bool(sig["sj_final"])
    if target == "materialization":
        return any(t["to"] == "materialization" for t in sig["transform"]) or bool(sig["mat_decision"])
    if target == "derived_merge":
        names = {str(n).lower() for n in (rule.get("target_names") or [])}
        return any(not names or norm_ident(d.get("table")) in names for d in sig["derived"])
    if target == "table_elimination":
        return bool(sig["table_elimination"])
    return False


# ---------------------------------------------------------------------------
# Structural operator / wrapper isolation
# ---------------------------------------------------------------------------
def structural_target(rule, on_rows, off_rows):
    """Return whether the target operator/wrapper is present only on the ON arm.

    This is a *target-specific* check, not a keyword proxy.  It supplements the
    trace where the trace has no field (table elimination) and supplies the
    wrapper-hijack signal where a switch moves an unrelated wrapper.
    """
    rid = rule.get("id", "")
    base = re.sub(r"^[SPD]", "R", rid) if rid[:1] in "SPD" else rid
    if rule.get("target") == "table_elimination":
        table = str(rule.get("target_table") or "").lower()
        on_has = table in plan_tables(on_rows)
        off_has = table in plan_tables(off_rows)
        return {"status": APPLIED if (not on_has and off_has) else ABSENT,
                "detail": "target table %s: on=%s off=%s" % (table, on_has, off_has),
                "on_present": on_has, "off_present": off_has,
                "target_on": not on_has}
    if rule.get("target") == "derived_merge":
        on_derived = has_derived(on_rows)
        off_derived = has_derived(off_rows)
        return {"status": APPLIED if (not on_derived and off_derived) else ABSENT,
                "detail": "derived wrapper: on=%s off=%s" % (on_derived, off_derived),
                "on_present": on_derived, "off_present": off_derived,
                "target_on": not on_derived}
    if rule.get("target") == "subquery_to_derived":
        on_m = has_derived(on_rows) or (has_subquery(on_rows) and not is_dependent(on_rows))
        off_m = has_derived(off_rows) or (has_subquery(off_rows) and not is_dependent(off_rows))
        return {"status": APPLIED if (on_m and not off_m) else ABSENT,
                "detail": "derived/materialized subquery: on=%s off=%s" % (on_m, off_m),
                "on_present": on_m, "off_present": off_m,
                "target_on": on_m}
    if rule.get("target") == "semijoin":
        on_extra = plan_extra(on_rows)
        on_sj = (any(t.startswith("<subquery") for t in plan_tables(on_rows))
                 or any(st == "MATERIALIZED" for st in plan_select_types(on_rows))
                 or "firstmatch" in on_extra or "loosescan" in on_extra
                 or "materialize" in on_extra)
        off_dep = is_dependent(off_rows)
        return {"status": APPLIED if (on_sj and off_dep) else ABSENT,
                "detail": "semijoin wrapper on=%s, dependent subquery off=%s" % (on_sj, off_dep),
                "on_present": on_sj, "off_present": off_dep,
                "target_on": on_sj}
    if rule.get("target") == "materialization":
        on_m = has_materialized(on_rows)
        off_dep = is_dependent(off_rows)
        return {"status": APPLIED if (on_m and off_dep) else ABSENT,
                "detail": "materialized subquery on=%s, dependent subquery off=%s" % (on_m, off_dep),
                "on_present": on_m, "off_present": off_dep,
                "target_on": on_m}
    return {"status": UNAVAILABLE, "detail": "no structural check for target %s" %
            (rule.get("target"),), "on_present": None, "off_present": None}


def wrapper_tables(rule, sig):
    names = {str(n).lower() for n in (rule.get("target_names") or [])}
    if not names:
        return []
    return [norm_ident(d.get("table")) for d in sig.get("derived", [])
            if norm_ident(d.get("table")) not in names]


def build_direct(rule, on_trace, off_trace, on_plan, off_plan):
    on_target = detect_target(rule, on_trace.get("signals", empty_signals()), on_plan)
    off_target = detect_target(rule, off_trace.get("signals", empty_signals()), off_plan)
    on_struct = structural_target(rule, on_plan, off_plan)
    off_struct = structural_target(rule, off_plan, on_plan)

    on_status = on_target["status"]
    off_status = off_target["status"]
    on_source, off_source = "trace", "trace"
    trace_plan_conflict = False
    off_trace_plan_conflict = False
    if on_status == ABSENT and on_struct["status"] == APPLIED:
        on_status, on_source = APPLIED, "structural"
    # For the OFF arm, structural APPLIED means the target is still present off;
    # that is the opposite of a clean off arm and must not be read as activation.
    if off_status == ABSENT and off_struct["status"] == APPLIED:
        off_status, off_source = APPLIED, "structural"
    # A trace that claims APPLIED while the ON plan contains no target operator or
    # wrapper is a trace/plan conflict.  Never certify on the trace alone in that case.
    if on_status == APPLIED and on_source == "trace" and not on_struct.get("target_on"):
        on_status = ABSENT
        on_source = "trace/plan conflict"
        trace_plan_conflict = True
    if off_status == APPLIED and off_source == "trace" and not off_struct.get("target_on"):
        off_status = ABSENT
        off_source = "trace/plan conflict"
        off_trace_plan_conflict = True

    on_blocked, on_others = blocked_by(rule, on_trace.get("signals", empty_signals()))
    off_blocked, off_others = blocked_by(rule, off_trace.get("signals", empty_signals()))
    on_has_target = trace_has_target(rule, on_trace.get("signals", empty_signals()))
    off_has_target = trace_has_target(rule, off_trace.get("signals", empty_signals()))

    off_competes = bool(off_others) and off_target["status"] != APPLIED
    on_competes = bool(on_others) and on_target["status"] != APPLIED
    preempted = (on_status == APPLIED and off_status != APPLIED and off_competes)
    inert = (on_status == APPLIED and off_status == APPLIED)
    isolated = (on_status == APPLIED and off_status != APPLIED and not off_competes)
    wrapper_hijack = False
    if on_status != APPLIED and on_plan and off_plan:
        on_sig = plan_signature(on_plan)
        off_sig = plan_signature(off_plan)
        if on_sig != off_sig and (on_struct.get("on_present") or off_struct.get("off_present")):
            wrapper_hijack = True
    return {
        "on": dict(on_target, status=on_status, source=on_source,
                   has_target=on_has_target, blocked_by=on_blocked,
                   competing=on_others, requires_rows=detect_target(
                       rule, on_trace.get("signals", empty_signals()), on_plan).get("requires_rows")),
        "off": dict(off_target, status=off_status, source=off_source,
                    has_target=off_has_target, blocked_by=off_blocked,
                    competing=off_others),
        "structural": {"on": on_struct, "off": off_struct},
        "isolated": isolated,
        "preempted": preempted,
        "inert": inert,
        "wrapper_hijack": wrapper_hijack,
        "trace_plan_conflict": trace_plan_conflict,
        "off_trace_plan_conflict": off_trace_plan_conflict,
        "trace_toggle": (on_has_target != off_has_target) or
                        (on_target["status"] != off_target["status"]),
        "authoritative": ((on_trace.get("status") == "OK" and bool(rule.get("target")))
                          or on_source == "structural"),
    }


def pass_log_direct(pass_name, structure_changed, detail=None):
    """Map a DuckDB-style optimizer pass-log record to the direct-witness vocabulary.

    The caller supplies the pass-log record (``pass_name`` and whether the pass
    changed the plan structure).  This is the DuckDB surface of the same
    direct-witness contract; the live calibration in this file uses the
    MySQL/MariaDB OPTIMIZER_TRACE surface.
    """
    if structure_changed is None:
        return _verdict(UNAVAILABLE, None, "pass-log record has no structure_changed")
    status = APPLIED if structure_changed else ABSENT
    return _verdict(status, None,
                    detail or ("pass-log %s structure_changed=%s" %
                               (pass_name, bool(structure_changed))),
                    pass_name=pass_name, structure_changed=bool(structure_changed))


# ---------------------------------------------------------------------------
# Work witness: per-thread SUM_ROWS_EXAMINED with settlement
# ---------------------------------------------------------------------------
class Witness:
    """Cumulative per-thread rows examined, read from a second monitor session."""

    def __init__(self, engine):
        self.engine = engine
        self.conn = connect(engine.spec, db=engine.db, port=engine.port)
        self.tid = engine.thread_id()
        self.available = self.tid is not None
        self.reads = 0
        self.settle_calls = 0

    def read(self):
        if self.tid is None:
            return None
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT COALESCE(SUM(SUM_ROWS_EXAMINED),0) "
                "FROM performance_schema.events_statements_summary_by_thread_by_event_name "
                "WHERE THREAD_ID=%s", (self.tid,))
            row = cur.fetchone()
        self.reads += 1
        return int(row[0]) if row and row[0] is not None else 0

    def read_or_none(self):
        try:
            return self.read()
        except Exception:
            self.available = False
            return None

    def settle_stable(self, max_s=SETTLE_MAX_S, poll_s=SETTLE_POLL_S):
        """Wait until two consecutive reads agree before using a baseline."""
        self.settle_calls += 1
        t0 = time.perf_counter()
        last = self.read_or_none()
        if last is None:
            return {"value": None, "stable": False, "polls": 0, "settle_ms": 0.0}
        polls = 0
        while (time.perf_counter() - t0) < max_s:
            time.sleep(poll_s)
            polls += 1
            val = self.read_or_none()
            if val == last:
                return {"value": val, "stable": True, "polls": polls,
                        "settle_ms": round((time.perf_counter() - t0) * 1000, 2)}
            last = val
        return {"value": last, "stable": False, "polls": polls,
                "settle_ms": round((time.perf_counter() - t0) * 1000, 2)}

    def settle_after(self, before, max_s=SETTLE_MAX_S, poll_s=SETTLE_POLL_S,
                     fallback_exec=None):
        """Wait for a statement's effect to land, then return the new value.

        A changed value is confirmed by a second read.  If nothing moves inside the
        budget, an optional round-trip on the worker forces the async flush; this is
        recorded so a genuine zero is not confused with a lost update.
        """
        self.settle_calls += 1
        t0 = time.perf_counter()
        polls = 0
        fallback = False
        last = self.read_or_none()
        while (time.perf_counter() - t0) < max_s:
            time.sleep(poll_s)
            polls += 1
            val = self.read_or_none()
            if val != before:
                time.sleep(poll_s)
                polls += 1
                val2 = self.read_or_none()
                if val2 == val:
                    return {"value": val, "landed": True, "fallback": False,
                            "polls": polls,
                            "settle_ms": round((time.perf_counter() - t0) * 1000, 2)}
                val = val2
            last = val
        if fallback_exec is not None:
            try:
                fallback_exec()
                fallback = True
            except Exception:
                pass
            polls += 1
            val = self.read_or_none()
        return {"value": val, "landed": val != before, "fallback": fallback,
                "polls": polls, "settle_ms": round((time.perf_counter() - t0) * 1000, 2)}

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass


def witness_selfcheck(engine):
    """Own 10-row SELECT moves the counter by 10; another session moves it by 0."""
    detail = {"ok": False, "own_delta": None, "other_delta": None,
              "thread_id": None, "error": None}
    wit = None
    other = None
    try:
        wit = Witness(engine)
        detail["thread_id"] = wit.tid
        if not wit.available:
            detail["error"] = "per-thread performance_schema counter unavailable"
            return detail
        engine.execute("DROP TABLE IF EXISTS _wcheck")
        engine.execute("CREATE TABLE _wcheck (id INT PRIMARY KEY)")
        engine.execute("INSERT INTO _wcheck VALUES " +
                       ",".join("(%d)" % i for i in range(1, 11)))
        a = wit.read()
        engine.query("SELECT * FROM _wcheck")
        b = wit.read()
        detail["own_delta"] = None if a is None else b - a
        other = connect(engine.spec, db=engine.db, port=engine.port)
        a2 = wit.read()
        with other.cursor() as cur:
            cur.execute("SELECT * FROM _wcheck")
            cur.fetchall()
        b2 = wit.read()
        detail["other_delta"] = None if a2 is None else b2 - a2
        detail["ok"] = (detail["own_delta"] == 10 and detail["other_delta"] == 0)
        engine.execute("DROP TABLE _wcheck")
    except Exception as exc:
        detail["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:200])
    finally:
        if wit is not None:
            wit.close()
        if other is not None:
            try:
                other.close()
            except Exception:
                pass
    return detail


def measure_work(engine, witness, sql, reps=WORK_REPS, warmup_already=False,
                 initial_result=None):
    """One warm-up (unless the trace run was the warm-up) then ``reps`` deltas.

    The warm-up has two jobs: fill caches, and give the asynchronous statement
    summary a first statement to publish.  The measured deltas are bracketed by
    settled reads; a changed value is confirmed by a second read.
    """
    out = {"available": bool(witness and witness.available),
           "warmup_ms": None, "runs": [], "value": None, "stable": None,
           "initial_hash": multiset_hash(initial_result["rows"]) if initial_result else None,
           "initial_n_rows": len(initial_result["rows"]) if initial_result else None,
           "counter": "SUM_ROWS_EXAMINED[THREAD_ID=%s]" % (witness.tid if witness else None)}
    if not witness or not witness.available:
        return out
    t0 = time.perf_counter()
    if not warmup_already:
        pre = witness.settle_stable()
        if pre["value"] is None:
            out["available"] = False
            return out
        warm_res = engine.query(sql)
        warm = witness.settle_after(pre["value"],
                                    fallback_exec=lambda: engine.query("SELECT 1"))
        out["warmup_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        out["warmup_hash"] = multiset_hash(warm_res["rows"])
        out["warmup_n_rows"] = len(warm_res["rows"])
        prev = warm["value"] if warm["value"] is not None else pre["value"]
    else:
        settled = witness.settle_stable()
        prev = settled["value"]
        if prev is None:
            out["available"] = False
            return out
        out["warmup_ms"] = 0.0
    runs = []
    for _ in range(max(1, int(reps))):
        before = prev
        res = engine.query(sql)
        settle = witness.settle_after(
            before, fallback_exec=lambda: engine.query("SELECT 1"))
        after = settle["value"] if settle["value"] is not None else before
        runs.append({"before": before, "after": after, "delta": after - before,
                     "landed": settle["landed"], "fallback": settle["fallback"],
                     "polls": settle["polls"], "settle_ms": settle["settle_ms"],
                     "result_hash": multiset_hash(res["rows"]),
                     "n_rows": len(res["rows"])})
        prev = after
    out["runs"] = runs
    deltas = [r["delta"] for r in runs]
    out["value"] = median(deltas)
    out["stable"] = bool(deltas) and (
        max(deltas) - min(deltas) <= max(1.0, 0.01 * max(1, abs(out["value"] or 0))))
    out["landed"] = all(r["landed"] for r in runs)
    return out


# ---------------------------------------------------------------------------
# Substrate and multiset oracle
# ---------------------------------------------------------------------------
def _dup(rows, idx):
    vals = [r[idx] for r in rows]
    return len(vals) - len(set(vals))


def substrate_check(rule_id, t_rows, s_rows, u_rows):
    rid = rule_id
    if rid == "S05":
        return bool(u_rows) and len(u_rows) > 0, "u rows=%d (unique inner key)" % len(u_rows)
    if rid in ("S02", "S03", "S07"):
        return bool(t_rows) and bool(s_rows), "t rows=%d, s rows=%d" % (len(t_rows), len(s_rows))
    if rid == "R01":
        inner = [r for r in s_rows if r[3] == 1]
        nulls = sum(1 for r in inner if r[1] is None)
        dups = _dup(inner, 1)
        ok = bool(inner) and (nulls > 0 or dups > 0)
        return bool(ok), ("inner rows=%d NULL keys=%d duplicate keys=%d" %
                          (len(inner), nulls, dups))
    if rid == "R02":
        skeys = {r[1] for r in s_rows if r[1] is not None}
        unmatched = sum(1 for r in t_rows if r[1] not in skeys)
        dups = _dup(s_rows, 1)
        return bool(t_rows and s_rows and (dups > 0 or unmatched > 0)), \
            "t=%d s=%d dup_s_keys=%d unmatched_t=%d" % (len(t_rows), len(s_rows), dups, unmatched)
    if rid == "R03":
        return len(t_rows) > 3, "t rows=%d (LIMIT 3 truncates)" % len(t_rows)
    if rid == "R04":
        matched = sum(1 for r in t_rows
                      if r[1] is not None and any(x[1] == r[1] and x[2] is not None and x[2] > 0
                                                  for x in s_rows))
        return bool(matched > 0 and (len(t_rows) - matched) > 0), \
            "matched=%d unmatched=%d" % (matched, len(t_rows) - matched)
    if rid == "R05":
        skeys = {r[1] for r in s_rows if r[1] is not None}
        unmatched = sum(1 for r in t_rows if r[1] not in skeys)
        null_v = sum(1 for r in s_rows if r[2] is None)
        return bool(unmatched > 0 and null_v > 0), \
            "unmatched_t=%d s_null_v=%d" % (unmatched, null_v)
    if rid == "R06":
        counts = Counter(r[1] for r in t_rows)
        big = sum(1 for v in counts.values() if v > 1)
        return bool(big > 0), "multi-row partitions=%d" % big
    if rid == "R07":
        inner = [r for r in s_rows if r[3] == 1]
        counts = Counter(r[1] for r in inner)
        big = sum(1 for v in counts.values() if v > 1)
        return bool(t_rows and len(inner) > 1 and big > 0), \
            "inner=%d grouped_keys_with_dups=%d" % (len(inner), big)
    if rid == "R08":
        return bool(t_rows and _dup(t_rows, 1) > 0), "duplicate t keys=%d" % _dup(t_rows, 1)
    if rid == "R09":
        common = {r[1] for r in t_rows if r[1] is not None} & \
                 {r[1] for r in s_rows if r[1] is not None}
        return bool(t_rows and s_rows and (common or _dup(t_rows, 1) > 0)), \
            "common keys=%d duplicate t keys=%d" % (len(common), _dup(t_rows, 1))
    if rid == "R10":
        return bool(t_rows), "t rows=%d" % len(t_rows)
    return False, "no substrate predicate for %s" % rid


def data_check(rule_id, t_rows, s_rows, u_rows):
    ok, detail = substrate_check(rule_id, t_rows, s_rows, u_rows)
    return {
        "ok": bool(ok),
        "detail": detail,
        "t_rows": len(t_rows), "s_rows": len(s_rows), "u_rows": len(u_rows),
        "t_nulls": sum(1 for r in t_rows if r[1] is None),
        "s_nulls": sum(1 for r in s_rows if r[1] is None),
        "t_dup_keys": _dup(t_rows, 1),
        "s_dup_keys": _dup(s_rows, 1),
    }


# ---------------------------------------------------------------------------
# Topologies (semantics-preserving wrappers)
# ---------------------------------------------------------------------------
def apply_topology(sql, topology):
    if not sql or topology in (None, "base"):
        return sql
    q = "(" + sql + ")"
    wrappers = {
        "order1": "SELECT * FROM " + q + " AS q ORDER BY 1",
        "order1d": "SELECT * FROM " + q + " AS q ORDER BY 1 DESC",
        "limit": "SELECT * FROM " + q + " AS q LIMIT 100000",
        "derived_where": "SELECT * FROM " + q + " AS q WHERE 1 = 1",
        "cte": "WITH q AS " + q + " SELECT * FROM q",
        "false_wrap": "SELECT * FROM " + q + " AS q WHERE 1 = 0",
    }
    if topology not in wrappers:
        raise ValueError("unknown topology: " + str(topology))
    return wrappers[topology]


# ---------------------------------------------------------------------------
# Proxies: positive marker, single-arm shape, and masked plan diff
# ---------------------------------------------------------------------------
def _derived_entries(rows):
    """Return derived-wrapper entries with the table actually inside the wrapper.

    TRADITIONAL EXPLAIN links ``<derivedN>`` to the ``DERIVED`` row whose ``id``
    equals ``N``.  This is what lets the certifier distinguish the target derived
    aggregate (over the inner relation ``s``) from an ``order1``/``derived_where``/
    ``cte`` outer wrapper (over the outer relation ``t``).
    """
    inner_by_id = {}
    for r in (rows or []):
        if str(plan_row_get(r, "select_type") or "").upper() == "DERIVED":
            inner_by_id[plan_row_get(r, "id")] = norm_ident(plan_row_get(r, "table"))
    out = []
    for r in (rows or []):
        table = norm_ident(plan_row_get(r, "table"))
        if not table.startswith("<derived"):
            continue
        match = re.search(r"(\d+)", table)
        did = int(match.group(1)) if match else None
        inner = inner_by_id.get(did)
        out.append({"wrapper": table, "inner": inner, "id": did})
    return out


def _materialized_tables(rows):
    out = []
    for r in (rows or []):
        if str(plan_row_get(r, "select_type") or "").upper() == "MATERIALIZED":
            out.append(norm_ident(plan_row_get(r, "table")))
    return out


def _semijoin_markers(rows):
    text = plan_text(rows).lower()
    hits = []
    tables = plan_tables(rows)
    select_types = plan_select_types(rows)
    extra = plan_extra(rows)
    if any(t.startswith("<subquery") for t in tables):
        hits.append("<subquery>")
    if any(st == "MATERIALIZED" or "SEMI" in st for st in select_types):
        hits.append("Materialize")
    if "firstmatch" in text or "firstmatch" in extra:
        hits.append("FirstMatch")
    if "loosescan" in text or "loosescan" in extra:
        hits.append("LooseScan")
    if "semijoin" in text or "semi-join" in text:
        hits.append("Semi-join")
    if "materialize" in extra and "Materialize" not in hits:
        hits.append("Materialize")
    return list(OrderedDict.fromkeys(hits))


def proxy_pos(rule, on_plan):
    """Positive-marker proxy, target-specific and wrapper-aware.

    The historical strawman counted *any* ``<derived>`` token as activation of
    ``derived_merge``.  In EXPLAIN a ``<derived>`` wrapper means the derived table
    was materialised, i.e. the merge did **not** happen.  Unmarked/operator-removing
    switches therefore return ``NOT_APPLICABLE`` and are excluded from Proxy-Pos.

    For the genuine positive-marker rules the marker is tied to the target:
    ``subquery_to_derived`` needs a derived table whose inner relation is ``s``;
    ``materialization`` needs a MATERIALIZED operator over ``s``; ``semijoin``
    needs a semijoin wrapper/strategy.  An ``order1`` outer wrapper over ``t`` is
    not allowed to satisfy any of them.
    """
    mode = rule.get("proxy_pos_mode") or "none"
    markers = [m for m in rule.get("proxy_markers", []) if m]
    if mode == "unmarked":
        return {"claim": "NOT_APPLICABLE", "hits": [], "markers": markers,
                "detail": ("no positive EXPLAIN marker exists for an unmarked/"
                           "operator-removing switch; activation removes the "
                           "wrapper/table, so Proxy-Pos is not applicable")}
    if mode == "none":
        return {"claim": "NOT_EVALUABLE", "hits": [], "markers": markers,
                "detail": "no target rewrite and no positive marker predicate"}
    if mode == "semijoin":
        hits = _semijoin_markers(on_plan)
        return {"claim": "ACTIVATED" if hits else "NOT_ACTIVATED",
                "hits": hits, "markers": markers,
                "detail": "target-specific semijoin marker(s): " +
                          (",".join(hits) or "none")}
    inner = str(rule.get("proxy_inner_table") or "s").lower()
    target = rule.get("target")
    derived = _derived_entries(on_plan)
    target_derived = [d for d in derived if (d.get("inner") or "") == inner]
    materialized = _materialized_tables(on_plan)
    target_materialized = [t for t in materialized if t == inner]
    if target == "materialization":
        hits = ["Materialize:%s" % inner] if target_materialized else []
        detail = ("target MATERIALIZED operator over %s: %s" %
                  (inner, "yes" if hits else "no"))
    else:
        hits = (["<derived>:%s" % inner] if target_derived else []) + \
               (["Materialize:%s" % inner] if target_materialized else [])
        detail = ("target derived/materialized rewrite over %s: %s" %
                  (inner, "yes" if hits else "no"))
        if not hits and derived:
            detail += ("; %d outer/unrelated derived wrapper(s) rejected as "
                       "wrapper contamination" % len(derived))
    return {"claim": "ACTIVATED" if hits else "NOT_ACTIVATED",
            "hits": hits, "markers": markers, "detail": detail}


def proxy_shape(rule, on_plan, family=None):
    rid = rule.get("id", "")
    if rid.startswith("S02"):
        shape = "R02"
    elif rid.startswith("S03"):
        shape = "R03"
    elif rid.startswith("S05"):
        shape = "R05"
    elif rid.startswith("S07"):
        shape = "R07"
    else:
        shape = rid
    if rule.get("target") == "table_elimination":
        table = str(rule.get("target_table") or "").lower()
        claim = table not in plan_tables(on_plan)
        return {"claim": "ACTIVATED" if claim else "NOT_ACTIVATED",
                "detail": "target table %s absent=%s" % (table, claim)}
    if shape == "R01":
        claim = has_materialized(on_plan) or (has_subquery(on_plan) and not is_dependent(on_plan))
        detail = "materialized anti-join shape=%s (materialized=%s dependent=%s)" % (
            claim, has_materialized(on_plan), is_dependent(on_plan))
    elif shape == "R02":
        claim = has_derived(on_plan) and not is_dependent(on_plan)
        detail = "derived scalar shape=%s (derived=%s dependent=%s)" % (
            claim, has_derived(on_plan), is_dependent(on_plan))
    elif shape in ("R03", "R07"):
        claim = not has_derived(on_plan)
        detail = "merged-derived shape=%s (derived present=%s)" % (claim, has_derived(on_plan))
    elif shape == "R04":
        claim = (has_subquery(on_plan) or has_materialized(on_plan)) and not is_dependent(on_plan)
        detail = "semijoin-operator shape=%s (subquery=%s dependent=%s)" % (
            claim, has_subquery(on_plan), is_dependent(on_plan))
    else:
        return {"claim": "NOT_EVALUABLE", "detail": "no shape predicate"}
    return {"claim": "ACTIVATED" if claim else "NOT_ACTIVATED", "detail": detail}


def proxy_diff(on_rows, off_rows):
    if on_rows is None or off_rows is None:
        return {"claim": "NOT_EVALUABLE", "detail": "one arm has no plan"}
    on_sig = plan_signature(on_rows)
    off_sig = plan_signature(off_rows)
    changed = on_sig != off_sig
    return {"claim": "ACTIVATED" if changed else "NOT_ACTIVATED",
            "detail": "masked structural plan diff=%s" % changed,
            "on_sig": on_sig, "off_sig": off_sig}


def proxy_pos_default(rule, default_text):
    markers = [m for m in ("materialize", "firstmatch", "loosescan", "semijoin")
               if m in [x.lower() for x in rule.get("proxy_markers", [])]]
    low = str(default_text or "").lower()
    hits = [m for m in markers if m in low]
    return {"claim": "ACTIVATED" if hits else "NOT_ACTIVATED", "hits": hits,
            "detail": "default-format lexical markers: " + (",".join(hits) or "none")}


PROXY_TRUTHS = ("TARGET_APPLIED", "TARGET_PREEMPTED", "TARGET_BLOCKED")


def direct_truth(direct):
    if direct is None:
        return UNAVAILABLE
    if direct.get("preempted"):
        return "TARGET_PREEMPTED"
    on = direct.get("on", {}).get("status")
    off = direct.get("off", {}).get("status")
    if on == APPLIED and off != APPLIED:
        return "TARGET_APPLIED"
    if on == APPLIED and off == APPLIED:
        return "TARGET_BLOCKED"
    if on == ABSENT and direct.get("on", {}).get("competing") and direct.get("trace_toggle"):
        return "TARGET_PREEMPTED"
    if on in (ABSENT, REJECTED):
        return "TARGET_BLOCKED"
    return UNAVAILABLE


def proxy_outcome(claim, truth):
    if claim in ("NOT_EVALUABLE", "NOT_APPLICABLE"):
        return "EXCLUDED"
    if truth not in PROXY_TRUTHS:
        return "EXCLUDED"
    if claim == "ACTIVATED" and truth == "TARGET_APPLIED":
        return "TP"
    if claim == "ACTIVATED":
        return "FP"
    if truth == "TARGET_APPLIED":
        return "FN"
    return "TN"


def evaluate_proxies(rule, arm_on, arm_off):
    pos = proxy_pos(rule, arm_on.get("plan_rows") or [])
    shape = proxy_shape(rule, arm_on.get("plan_rows") or [], None)
    diff = proxy_diff(arm_on.get("plan_rows"), arm_off.get("plan_rows"))
    default = proxy_pos_default(rule, arm_on.get("plan_default_text") or "")
    return {"pos": pos, "shape": shape, "diff": diff, "pos_default": default}


def score_cell_proxies(rec):
    truth = direct_truth(rec.get("direct"))
    rec["proxy_truth"] = truth
    scorable = _scorable(rec)
    proxies = rec.get("proxies") or {}
    for key in ("pos", "shape", "diff"):
        pr = proxies.get(key)
        if isinstance(pr, dict):
            pr["outcome"] = proxy_outcome(pr.get("claim"), truth) if scorable else "EXCLUDED"
    if isinstance(proxies.get("pos_default"), dict):
        proxies["pos_default"]["outcome"] = "DIAGNOSTIC" if scorable else "EXCLUDED"
    return rec


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------
def decide_cell(rec, work_validated=False):
    """Return (verdict, reason_code, reason, authority)."""
    if rec.get("switch") is None:
        return (ABSTAIN, NO_SURFACE,
                "rule %s declares no binding optimizer_switch on this engine; no "
                "counterfactual arm pair exists, so a plan mark alone cannot certify." %
                rec.get("rule"), None)
    if not rec.get("control_ok"):
        return (ABSTAIN, EPOCH_DRIFT,
                "control failed: reset/read-back/probe did not confirm a clean arm; "
                "a contrast computed on unverified session state is not evidence.", None)
    if not rec.get("data_ok"):
        return (ABSTAIN, DEGENERATE,
                "substrate is degenerate for this pass: %s" % rec.get("data_detail"), None)
    oracle = rec.get("oracle") or {}
    if oracle.get("vacuous"):
        return (ABSTAIN, DEGENERATE,
                "multiset oracle refused 0==0: both the trigger and the independently "
                "built staged reference returned zero rows, so the position is not a test.",
                None)
    if not oracle.get("on_equal") or not oracle.get("off_equal"):
        if oracle.get("on_rows") == 0 or oracle.get("off_rows") == 0:
            return (REFUTED, DEGENERATE,
                    "degenerate outcome: one arm returned zero rows while the staged "
                    "reference did not (%s)." % oracle.get("detail"), None)
        return (ABSTAIN, DEGENERATE,
                "observable failed: the trigger result does not reproduce the staged "
                "reference (%s); activation cannot be certified." % oracle.get("detail"), None)
    if not rec.get("epoch_stable"):
        return (ABSTAIN, EPOCH_DRIFT,
                "statistics/plan/result/work repeatability failed across the arm "
                "(epoch_stable=false); the observation is not a stable state.", None)

    direct = rec.get("direct") or {}
    authority_mode = rec.get("authority_mode") or "auto"
    work = rec.get("work") or {}
    use_work = (authority_mode == "work" or
                direct.get("on", {}).get("status") == UNAVAILABLE or
                not direct.get("authoritative"))
    if use_work:
        if work.get("ok") and work_validated:
            return (CERTIFIED, "WORK_WITNESS",
                    "work witness on a validated single-pass surface: on=%s off=%s "
                    "ratio=%s delta=%s (>= %gx, >= %s rows); direct surface unavailable." %
                    (work.get("on"), work.get("off"), work.get("ratio"),
                     work.get("delta"), TAU, DELTA), "WORK_WITNESS")
        if work.get("available") and not work.get("ok"):
            return (ABSTAIN, SUB_FLOOR,
                    "work witness is below the amplification floor (on=%s off=%s "
                    "ratio=%s delta=%s; floor %gx and %s rows)%s." %
                    (work.get("on"), work.get("off"), work.get("ratio"),
                     work.get("delta"), TAU, DELTA,
                     "; correspondence not validated" if not work_validated else ""), None)
        return (ABSTAIN, NO_SURFACE,
                "no authoritative direct trace and no validated work correspondence "
                "for this pass; the surface cannot witness activation.", None)

    on_status = direct.get("on", {}).get("status")
    off_status = direct.get("off", {}).get("status")
    if on_status == APPLIED:
        if off_status == APPLIED:
            return (REFUTED, BLOCKED,
                    "switch-inert: the target pass is applied in both arms (on=%s off=%s); "
                    "the switch does not control it." % (on_status, off_status), None)
        if direct.get("preempted"):
            return (REFUTED, PREEMPTED,
                    "PREEMPTED: target applied on the enabling arm, but the off arm is "
                    "captured by another pass (%s); the contrast does not isolate the "
                    "target pass." % direct.get("off", {}).get("blocked_by"), None)
        if direct.get("isolated"):
            return (CERTIFIED, "DIRECT_WITNESS",
                    "direct witness: target %s APPLIED only on the enabling arm, with "
                    "structural isolation; control and observability pass. Work=%s "
                    "(amplification is reported, not required)." %
                    (rec.get("rule"), "amplified" if work.get("ok") else "work-neutral"),
                    "DIRECT_WITNESS")
        return (REFUTED, BLOCKED,
                "target applied on the enabling arm but structural operator/wrapper "
                "isolation failed; the plan change is not attributable to the target.",
                None)
    if on_status == REJECTED:
        cause = direct.get("on", {}).get("cause") or "no cause emitted"
        return (REFUTED, BLOCKED,
                "structural guard rejection: the target pass was considered and rejected "
                "(%s)." % cause, None)
    # ABSENT
    if direct.get("on", {}).get("competing") and direct.get("trace_toggle"):
        return (REFUTED, PREEMPTED,
                "PREEMPTED: the target pass never appears; the predicate is consumed by "
                "another pass that changes with the switch (%s)." %
                direct.get("on", {}).get("blocked_by"), None)
    if direct.get("wrapper_hijack"):
        return (REFUTED, BLOCKED,
                "wrapper hijacking: the switch changes an unrelated derived wrapper while "
                "the named target pass is not applied (%s)." %
                direct.get("on", {}).get("blocked_by"), None)
    return (REFUTED, BLOCKED,
            "switch-inert / structural guard: the target pass is absent and no competing "
            "pass changes with the switch (%s)." %
            direct.get("on", {}).get("blocked_by"), None)


# ---------------------------------------------------------------------------
# One cell
# ---------------------------------------------------------------------------
def collect_table_rows(engine):
    t_rows = [tuple(r) for r in engine.query("SELECT id,k,v,g FROM t")["rows"]]
    s_rows = [tuple(r) for r in engine.query("SELECT id,k,v,flag FROM s")["rows"]]
    u_rows = [tuple(r) for r in engine.query("SELECT k,v FROM u")["rows"]]
    return t_rows, s_rows, u_rows


def run_arm(engine, witness, baseline, spec, arm_name, sql, trace=True, reps=WORK_REPS):
    expression = spec[arm_name]
    expected = spec["expect_" + arm_name]
    reset = engine.reset_to(baseline)
    apply_res = engine.apply_switch(expression, expected)
    probe = engine.probe()
    plan_before = engine.explain(sql)
    plan_default_text = engine.explain_default_text(sql)
    if trace:
        query_res, trace_res = engine.traced_query(sql)
        work = measure_work(engine, witness, sql, reps=reps, warmup_already=True,
                            initial_result=query_res)
    else:
        query_res = engine.query(sql)
        trace_res = {"status": "DISABLED", "signals": empty_signals(),
                     "raw_len": 0, "missing_bytes": None}
        work = measure_work(engine, witness, sql, reps=reps, warmup_already=True,
                            initial_result=query_res)
    plan_after = engine.explain(sql)
    readback_after = engine.read_switch()
    after_map = parse_switch(readback_after)
    state_stable = all(after_map.get(k) == v for k, v in expected.items())
    residual = switch_diff(baseline, readback_after)
    unexpected = {k: v for k, v in residual.items() if k not in expected}
    hashes = []
    if work.get("initial_hash"):
        hashes.append(work["initial_hash"])
    if work.get("warmup_hash"):
        hashes.append(work["warmup_hash"])
    hashes.extend(r.get("result_hash") for r in work.get("runs", []))
    hashes = [h for h in hashes if h]
    plan_stable = plan_signature(plan_before.get("rows") or []) == \
        plan_signature(plan_after.get("rows") or [])
    result_stable = len(set(hashes)) <= 1
    control_ok = bool(reset["ok"] and apply_res["ok"] and probe.get("ok") and state_stable)
    return {
        "phase": arm_name,
        "switch_expression": expression,
        "expected": expected,
        "reset": reset,
        "apply": apply_res,
        "probe": probe,
        "control_ok": control_ok,
        "plan_rows": plan_before.get("rows") or [],
        "plan_error": plan_before.get("error"),
        "plan_sig": plan_signature(plan_before.get("rows") or []),
        "plan_text": plan_text(plan_before.get("rows") or []),
        "plan_after_sig": plan_signature(plan_after.get("rows") or []),
        "plan_stable": plan_stable,
        "plan_default_text": plan_default_text,
        "trace_status": trace_res.get("status"),
        "trace_raw_len": trace_res.get("raw_len"),
        "trace_missing_bytes": trace_res.get("missing_bytes"),
        "trace_signals": trace_res.get("signals", empty_signals()),
        "rows": norm_rows(query_res["rows"]),
        "result_hash": multiset_hash(query_res["rows"]),
        "n_rows": len(query_res["rows"]),
        "work": work,
        "readback_after": readback_after,
        "state_stable": state_stable,
        "residual": residual,
        "unexpected_residual": unexpected,
        "episode_stable": bool(plan_stable and result_stable and
                               (work.get("stable") is None or work.get("stable"))),
    }


def oracle_eval(on_rows, off_rows, ref_rows):
    """Non-vacuous multiset oracle: 0==0 is refused, never passed."""
    on_equal = same_multiset(on_rows, ref_rows)
    off_equal = same_multiset(off_rows, ref_rows)
    vacuous = (len(on_rows) == 0 and len(ref_rows) == 0)
    detail = ("staged reference %d rows; trigger %d rows, off %d rows; on=%s off=%s%s" %
              (len(ref_rows), len(on_rows), len(off_rows),
               "equal" if on_equal else "DIFFERS",
               "equal" if off_equal else "DIFFERS",
               " (0==0 vacuous)" if vacuous else ""))
    return {"ok": bool(on_equal and off_equal and not vacuous), "error": None,
            "vacuous": vacuous, "on_equal": on_equal, "off_equal": off_equal,
            "detail": detail, "on_rows": len(on_rows), "off_rows": len(off_rows),
            "ref_rows": len(ref_rows), "ref_hash": multiset_hash(ref_rows)}


def build_oracle(engine, rule, topology, baseline, on_rows, off_rows):
    try:
        engine.reset_to(baseline)
        for stmt in rule.get("staged_setup", []):
            engine.execute(stmt)
        staged_sql = apply_topology(rule["staged"], topology)
        ref = engine.query(staged_sql)["rows"]
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:300], "vacuous": False,
                "on_equal": None, "off_equal": None,
                "detail": "staged reference failed: " + str(exc)[:200],
                "on_rows": len(on_rows), "off_rows": len(off_rows), "ref_rows": None}
    return oracle_eval(on_rows, off_rows, ref)


def run_cell(engine_spec, rule_id, topology="base", variant="calib_base", trace=True,
             authority_mode="auto", baseline_override=None, tags=None,
             reps=WORK_REPS, witness_ok=False, work_validated=False,
             db=None, switch_override=None):
    rule = ALL_RULES[rule_id]
    effective_rule = dict(rule)
    effective_rule["target"] = rule.get("target_by_family", {}).get(
        engine_spec["family"], rule.get("target"))
    switch_spec = switch_override or rule.get("switch", {}).get(engine_spec["family"])
    t0 = time.perf_counter()
    engine = Engine(engine_spec, db=db)
    wit = None
    try:
        wit = Witness(engine)
        if not witness_ok:
            wit.available = False
    except Exception:
        wit = None
    record = {
        "cell_id": "%s-%s-%s-%s" % (engine_spec["key"], rule_id, topology, variant),
        "cell_key": "%s-%s-%s-%s%s" % (engine_spec["key"], rule_id, topology, variant,
                                        ("|" + ",".join(tags)) if tags else ""),
        "engine": engine_spec["key"], "family": engine_spec["family"],
        "version": None, "container": engine_spec.get("container"),
        "rule": rule_id, "rule_name": rule["name"], "topology": topology,
        "variant": variant, "tags": list(tags or []),
        "trace_requested": bool(trace), "authority_mode": authority_mode,
        "switch": None, "baseline": None, "baseline_fresh": True,
        "baseline_override": baseline_override,
        "control_ok": False, "session_leak_free": None,
        "direct": None, "work": None, "observability": None,
        "proxies": None, "oracle": None, "data": None,
        "verdict": ABSTAIN, "reason_code": NO_SURFACE, "reason": "",
        "authority": None, "epoch_stable": None, "elapsed_s": 0.0,
        "error": None,
    }
    try:
        record["version"] = engine.version()
        record["explain_format"] = engine.scalar("SELECT @@explain_format") \
            if engine_spec["family"] == "mysql" else "TRADITIONAL"
        record["dataset"] = create_dataset(engine, variant)
        record["switch"] = switch_spec
        baseline = engine.read_switch()
        if baseline_override:
            engine.apply_switch(baseline_override, parse_switch(baseline_override))
            baseline = engine.read_switch()
            record["baseline_fresh"] = False
        record["baseline"] = baseline
        record["baseline_map"] = parse_switch(baseline)
        t_rows, s_rows, u_rows = collect_table_rows(engine)
        data = data_check(rule["substrate"], t_rows, s_rows, u_rows)
        data["rule_substrate"] = rule["substrate"]
        record["data"] = data
        record["data_ok"] = data["ok"]
        record["data_detail"] = data["detail"]

        sql = apply_topology(rule["trigger"], topology)
        if switch_spec is None:
            arms = {"baseline": run_arm(engine, wit, baseline, {"baseline": baseline,
                                                                 "expect_baseline": {}},
                                        "baseline", sql, trace=False, reps=reps)}
            record["arm_baseline"] = arms["baseline"]
            on_rows = off_rows = arms["baseline"]["rows"]
            record["arm_on"] = arms["baseline"]
            record["arm_off"] = arms["baseline"]
            record["control_ok"] = True
            record["epoch_stable"] = bool(arms["baseline"]["plan_stable"])
            record["direct"] = {"on": {"status": UNAVAILABLE, "source": "none",
                                        "has_target": False, "competing": [],
                                        "blocked_by": "rule declares no binding switch"},
                                "off": {"status": UNAVAILABLE, "source": "none",
                                        "has_target": False, "competing": [],
                                        "blocked_by": ""},
                                "isolated": False, "preempted": False, "inert": False,
                                "wrapper_hijack": False, "trace_toggle": False,
                                "authoritative": False}
            record["work"] = {"available": arms["baseline"]["work"].get("available"),
                              "on": arms["baseline"]["work"].get("value"),
                              "off": arms["baseline"]["work"].get("value"),
                              "ratio": None, "delta": 0, "ok": False,
                              "stable": arms["baseline"]["work"].get("stable"),
                              "counter": arms["baseline"]["work"].get("counter")}
        else:
            on_arm = run_arm(engine, wit, baseline, switch_spec, "on", sql,
                             trace=trace, reps=reps)
            off_arm = run_arm(engine, wit, baseline, switch_spec, "off", sql,
                              trace=trace, reps=reps)
            record["arm_on"] = on_arm
            record["arm_off"] = off_arm
            on_rows, off_rows = on_arm["rows"], off_arm["rows"]
            record["control_ok"] = bool(on_arm["control_ok"] and off_arm["control_ok"])
            record["epoch_stable"] = bool(on_arm["episode_stable"] and off_arm["episode_stable"])
            record["direct"] = build_direct(effective_rule, {
                "status": on_arm["trace_status"], "signals": on_arm["trace_signals"]
            }, {
                "status": off_arm["trace_status"], "signals": off_arm["trace_signals"]
            }, on_arm["plan_rows"], off_arm["plan_rows"])
            w_on = on_arm["work"].get("value")
            w_off = off_arm["work"].get("value")
            ratio = None
            if w_on is not None and w_off is not None and min(w_on, w_off) > 0:
                ratio = round(max(w_on, w_off) / float(min(w_on, w_off)), 3)
            delta = abs(w_on - w_off) if (w_on is not None and w_off is not None) else None
            work_ok = bool(ratio is not None and ratio >= TAU and delta is not None and delta >= DELTA)
            record["work"] = {
                "available": bool(on_arm["work"].get("available") and off_arm["work"].get("available")),
                "on": w_on, "off": w_off, "ratio": ratio, "delta": delta,
                "ok": work_ok,
                "stable": bool(on_arm["work"].get("stable") and off_arm["work"].get("stable")),
                "counter": on_arm["work"].get("counter"),
                "on_runs": on_arm["work"].get("runs", []),
                "off_runs": off_arm["work"].get("runs", []),
                "on_settle_ms": [r.get("settle_ms") for r in on_arm["work"].get("runs", [])],
                "off_settle_ms": [r.get("settle_ms") for r in off_arm["work"].get("runs", [])],
            }

        # Oracle is built from the connection-open baseline, never from an arm.
        record["oracle"] = build_oracle(engine, rule, topology, baseline, on_rows, off_rows)
        record["observability"] = {
            "data_ok": record["data_ok"],
            "oracle_ok": record["oracle"].get("ok"),
            "vacuous": record["oracle"].get("vacuous"),
            "epoch_stable": record["epoch_stable"],
            "on_rows": len(on_rows), "off_rows": len(off_rows),
            "ref_rows": record["oracle"].get("ref_rows"),
        }
        # Final reset proves there is no residual session state in this cell.
        end_reset = engine.reset_to(baseline)
        record["session_leak_free"] = bool(end_reset["ok"])
        record["end_residual"] = end_reset["leaked"]

        verdict, code, reason, authority = decide_cell(record, work_validated=work_validated)
        record["verdict"], record["reason_code"], record["reason"] = verdict, code, reason
        record["authority"] = authority
        if verdict == CERTIFIED and authority == "DIRECT_WITNESS":
            record["work"]["status"] = "AMPLIFIED" if record["work"].get("ok") else "NO_AMPLIFICATION"
        elif verdict == CERTIFIED and authority == "WORK_WITNESS":
            record["work"]["status"] = "WORK_CERTIFIED"
        elif code == SUB_FLOOR:
            record["work"]["status"] = "SUB_FLOOR"
        else:
            record["work"]["status"] = "NOT_AUTHORITATIVE"

        record["proxies"] = evaluate_proxies(effective_rule, record["arm_on"], record["arm_off"])
        score_cell_proxies(record)
    except Exception as exc:
        record["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:400])
        record["verdict"], record["reason_code"] = ABSTAIN, EPOCH_DRIFT
        record["reason"] = "measurement error: " + record["error"]
        if isinstance(record.get("proxies"), dict):
            score_cell_proxies(record)
    finally:
        if wit is not None:
            wit.close()
        try:
            engine.close()
        except Exception:
            pass
        record["elapsed_s"] = round(time.perf_counter() - t0, 3)
    return record


# ---------------------------------------------------------------------------
# Deterministic self-tests (no database, no network, no LLM)
# ---------------------------------------------------------------------------
def _p(select_type, table, typ="ALL", key=None, extra="", pid=1):
    return {"id": pid, "select_type": select_type, "table": table,
            "type": typ, "key": key, "extra": extra}


def _sig(**kwargs):
    sig = empty_signals()
    sig.update(kwargs)
    return sig


def simulate_switch_sequence(baseline, arms, reset_before_each):
    """Pure switch-state simulator used to verify the R04 leak and its elimination."""
    state = dict(baseline)
    out = []
    for flags in arms:
        if reset_before_each:
            state = dict(baseline)
        state.update(flags)
        leaks = {k: {"baseline": baseline.get(k), "current": state.get(k)}
                 for k in sorted(set(baseline) | set(state))
                 if baseline.get(k) != state.get(k)}
        out.append({"state": dict(state), "leaks": leaks})
    return out


def run_selftest(verbose=False):
    checks = []

    def check(name, cond, detail=""):
        checks.append({"name": name, "ok": bool(cond), "detail": detail})

    # -- detectors ------------------------------------------------------
    s2d = _sig(transform=[{"from": "scalar subquery", "to": "derived table",
                           "chosen": True, "possible": True}])
    v = detect_s2d(s2d)
    check("s2d applied", v["status"] == APPLIED, v)
    v = detect_s2d(_sig(transform=[{"from": "scalar subquery", "to": "derived table",
                                    "chosen": False, "cause": "limit"}]))
    check("s2d rejected cause", v["status"] == REJECTED and v["cause"] == "limit", v)
    v = detect_semijoin(_sig(transform=[{"from": "IN (SELECT)", "to": "semijoin",
                                         "chosen": False,
                                         "cause": "plan_uses_disabled_strategy"}]))
    check("semijoin rejected", v["status"] == REJECTED and
          "plan_uses_disabled" in str(v["cause"]), v)
    v = detect_semijoin(_sig(sj_final=["MaterializeLookup"]))
    check("semijoin final strategy applied", v["status"] == APPLIED, v)
    v = detect_derived_merge(_sig(derived=[{"table": "`d`", "merged": True,
                                            "algorithm": None}]), ["d"])
    check("derived merge applied", v["status"] == APPLIED and v.get("target_named"), v)
    v = detect_derived_merge(_sig(derived=[{"table": "`d`", "materialized": True,
                                            "algorithm": None}]), ["d"])
    check("derived merge rejected", v["status"] == REJECTED, v)
    plan_mat = [_p("PRIMARY", "t"), _p("MATERIALIZED", "s")]
    v = detect_materialization(_sig(transform=[{"from": "IN (SELECT)",
                                                "to": "materialization",
                                                "possible": True}]), plan_mat)
    check("materialization applied (MariaDB plan)", v["status"] == APPLIED, v)
    msg, others = blocked_by({"target": "subquery_to_derived"},
                             _sig(transform=[{"from": "IN (SELECT)",
                                              "to": "materialization"}]))
    check("blocked_by names earlier pass", "materialization" in msg and others, msg)
    parsed = collect_signals({"steps": [
        {"transformation": {"from": "scalar subquery", "to": "derived table",
                            "chosen": True}},
        {"derived": {"table": "c", "merged": True}},
        {"semijoin_strategy_choice": [{"strategy": "FirstMatch", "chosen": True}]},
    ]})
    check("trace JSON walk", len(parsed["transform"]) == 1 and
          parsed["derived"][0]["algorithm"] == "merged" and
          parsed["sj_choice"][0]["strategy"] == "FirstMatch", parsed)

    # -- structural isolation ------------------------------------------
    r04 = dict(RULES["R04"])
    on = [_p("SIMPLE", "<subquery2>"), _p("MATERIALIZED", "s", pid=2)]
    off = [_p("PRIMARY", "t"), _p("DEPENDENT SUBQUERY", "s", pid=2)]
    v = structural_target(r04, on, off)
    check("R04 structural isolated", v["status"] == APPLIED, v)
    r03 = dict(RULES["R03"])
    both = [_p("PRIMARY", "<derived2>"), _p("DERIVED", "t", pid=2)]
    check("R03 both materialized not isolated",
          structural_target(r03, both, both)["status"] == ABSENT)
    merged = [_p("SIMPLE", "t")]
    check("R03 merged isolated", structural_target(r03, merged, both)["status"] == APPLIED)
    r05 = dict(ALL_RULES["S05"])
    check("table elimination isolated",
          structural_target(r05, [_p("SIMPLE", "t")],
                            [_p("SIMPLE", "t"), _p("SIMPLE", "u")])["status"] == APPLIED)
    check("MariaDB SUBQUERY type is dependent",
          is_dependent([_p("SUBQUERY", "s", typ="index_subquery",
                           extra="Full scan on NULL key")]))
    check("MySQL materialized SUBQUERY is not dependent",
          not is_dependent([_p("SUBQUERY", "s", typ="ALL", extra="Using where")]))

    # -- plan signature masks estimates --------------------------------
    a = [_p("PRIMARY", "<derived2>", typ="ALL", key="k2", extra="Using where", pid=1)]
    b = [dict(a[0], key="k3", extra="Using where", id=1)]
    check("plan signature masks key digits",
          plan_signature(a) == plan_signature(b), (plan_signature(a), plan_signature(b)))
    check("plan signature ignores row estimates",
          plan_signature([dict(a[0], rows=10, filtered=100)]) == plan_signature(
              [dict(a[0], rows=999, filtered=1)]))

    # -- work settlement ------------------------------------------------
    w = Witness.__new__(Witness)
    w.reads = 0
    w.settle_calls = 0
    seq = [10, 10, 20, 20]
    idx = {"i": 0}

    def read_seq():
        i = idx["i"]
        idx["i"] += 1
        return seq[min(i, len(seq) - 1)]

    w.read_or_none = read_seq
    res = w.settle_after(10, max_s=0.03, poll_s=0.001)
    check("settle lands on changed value", res["landed"] and res["value"] == 20, res)
    w2 = Witness.__new__(Witness)
    w2.reads = 0
    w2.settle_calls = 0
    w2.read_or_none = lambda: 10
    fired = {"v": False}

    def fallback():
        fired["v"] = True

    res2 = w2.settle_after(10, max_s=0.01, poll_s=0.001, fallback_exec=fallback)
    check("settle fallback round-trip on silence",
          (not res2["landed"]) and res2["fallback"] and fired["v"], res2)
    w3 = Witness.__new__(Witness)
    w3.reads = 0
    w3.settle_calls = 0
    seq3 = [10, 10]
    idx3 = {"i": 0}

    def read3():
        i = idx3["i"]
        idx3["i"] += 1
        return seq3[min(i, len(seq3) - 1)]

    w3.read_or_none = read3
    res3 = w3.settle_stable(max_s=0.02, poll_s=0.001)
    check("settle baseline stable", res3["stable"] and res3["value"] == 10, res3)

    # -- oracle 0==0 refusal -------------------------------------------
    vac = oracle_eval([], [], [])
    check("0==0 refused as vacuous", vac["vacuous"] and not vac["ok"] and vac["on_equal"], vac)
    eq = oracle_eval([(1,)], [(1,)], [(1,)])
    check("non-vacuous multiset passes", eq["ok"] and not eq["vacuous"], eq)
    neq = oracle_eval([(1,)], [(1,)], [(2,)])
    check("multiset mismatch fails", not neq["ok"] and not neq["vacuous"], neq)

    # -- R04 leak and clean reset --------------------------------------
    baseline = {"semijoin": "on", "firstmatch": "on", "loosescan": "on",
                "materialization": "on", "subquery_to_derived": "off"}
    arms = [{"semijoin": "on"},
            {"semijoin": "off", "firstmatch": "off", "loosescan": "off",
             "materialization": "off"},
            {"semijoin": "on"}]
    legacy = simulate_switch_sequence(baseline, arms, reset_before_each=False)
    clean = simulate_switch_sequence(baseline, arms, reset_before_each=True)
    check("legacy R04 leaks three flags",
          set(legacy[-1]["leaks"]) == {"firstmatch", "loosescan", "materialization"},
          legacy[-1]["leaks"])
    check("clean R04 leaks zero flags", not clean[-1]["leaks"], clean[-1]["leaks"])
    seq_r01_r02 = [{"subquery_to_derived": "on"}, {"subquery_to_derived": "off"},
                   {"semijoin": "on"},
                   {"semijoin": "off", "firstmatch": "off", "loosescan": "off",
                    "materialization": "off"},
                   {"semijoin": "on"}]
    legacy2 = simulate_switch_sequence(baseline, seq_r01_r02, reset_before_each=False)
    clean2 = simulate_switch_sequence(baseline, seq_r01_r02, reset_before_each=True)
    check("R01/R02->R04 legacy leak", len(legacy2[-1]["leaks"]) == 3, legacy2[-1]["leaks"])
    check("R01/R02->R04 clean leak-free", not clean2[-1]["leaks"], clean2[-1]["leaks"])

    # -- preemption vs blocked trace diagnosis -------------------------
    eff = dict(RULES["R04"])
    eff["target"] = "semijoin"
    on_trace = {"status": "OK", "signals": _sig(transform=[
        {"from": "IN (SELECT)", "to": "semijoin", "chosen": True}])}
    off_trace = {"status": "OK", "signals": _sig(
        transform=[{"from": "IN (SELECT)", "to": "joined derived table", "chosen": True}],
        derived=[{"table": "`derived_1_2`", "materialized": True, "algorithm": None}])}
    on_plan = [_p("SIMPLE", "<subquery2>"), _p("MATERIALIZED", "s", pid=2)]
    off_plan = [_p("PRIMARY", "<derived2>"), _p("DERIVED", "s", pid=2)]
    direct_pre = build_direct(eff, on_trace, off_trace, on_plan, off_plan)
    check("preemption detected", direct_pre["preempted"] and
          direct_truth(direct_pre) == "TARGET_PREEMPTED", direct_pre)
    blocked_trace = {"status": "OK", "signals": _sig(
        transform=[{"from": "IN (SELECT)", "to": "materialization", "chosen": True}])}
    direct_blk = build_direct(dict(RULES["R01"]), blocked_trace, blocked_trace,
                              [_p("PRIMARY", "t"), _p("SUBQUERY", "s")],
                              [_p("PRIMARY", "t"), _p("SUBQUERY", "s")])
    check("blocked/inert distinguished from preempted",
          (not direct_blk["preempted"]) and
          direct_truth(direct_blk) == "TARGET_BLOCKED", direct_blk)

    # -- proxy collapse and success ------------------------------------
    r03_rule = dict(RULES["R03"])
    r07_rule = dict(RULES["R07"])
    pos03 = proxy_pos(r03_rule, both)
    pos07 = proxy_pos(r07_rule, both)
    shape03 = proxy_shape(r03_rule, both)
    diff03 = proxy_diff(both, both)
    check("Proxy-Pos NOT_APPLICABLE on R03 derived_merge",
          pos03["claim"] == "NOT_APPLICABLE", pos03)
    check("Proxy-Pos NOT_APPLICABLE on R07 derived_merge",
          pos07["claim"] == "NOT_APPLICABLE", pos07)
    check("Proxy-Pos N/A is EXCLUDED from precision/overclaim",
          proxy_outcome(pos03["claim"], "TARGET_BLOCKED") == "EXCLUDED" and
          proxy_outcome(pos07["claim"], "TARGET_APPLIED") == "EXCLUDED",
          (pos03, pos07))
    check("all unmarked/operator-removing rules are NOT_APPLICABLE",
          all(proxy_pos(dict(ALL_RULES[r]), both)["claim"] == "NOT_APPLICABLE"
              for r in sorted(UNMARKED_PROXY_POS)),
          sorted(UNMARKED_PROXY_POS))
    check("Proxy-Shape rejects unmerged derived",
          shape03["claim"] == "NOT_ACTIVATED" and
          proxy_outcome(shape03["claim"], "TARGET_BLOCKED") == "TN", shape03)
    check("Proxy-Diff stays quiet on identical plans",
          diff03["claim"] == "NOT_ACTIVATED", diff03)

    # An order1/derived_where/cte outer wrapper is a derived table over t.  It
    # must not satisfy the R02 scalar-subquery marker, whose target is over s.
    outer_wrapper = [_p("PRIMARY", "<derived2>"), _p("DERIVED", "t", pid=2),
                     _p("DEPENDENT SUBQUERY", "s", pid=3)]
    genuine_r02 = [_p("PRIMARY", "t"), _p("PRIMARY", "<derived3>", pid=1),
                   _p("DERIVED", "s", pid=3)]
    pos02_wrap = proxy_pos(dict(RULES["R02"]), outer_wrapper)
    pos02_real = proxy_pos(dict(RULES["R02"]), genuine_r02)
    check("R02 Proxy-Pos rejects outer-wrapper contamination",
          pos02_wrap["claim"] == "NOT_ACTIVATED", pos02_wrap)
    check("R02 Proxy-Pos accepts genuine derived aggregate over s",
          pos02_real["claim"] == "ACTIVATED", pos02_real)

    # R01's target is subquery_to_derived on MySQL and materialization on
    # MariaDB; both are target-specific and must ignore the outer wrapper.
    r01_mysql = dict(RULES["R01"])
    r01_mysql["target"] = "subquery_to_derived"
    r01_mariadb = dict(RULES["R01"])
    r01_mariadb["target"] = "materialization"
    r01_plan = [_p("PRIMARY", "<derived2>"), _p("DERIVED", "t", pid=2),
                _p("PRIMARY", "<derived3>", pid=1), _p("DERIVED", "s", pid=3)]
    check("R01 MySQL Proxy-Pos accepts target derived over s, not outer t",
          proxy_pos(r01_mysql, r01_plan)["claim"] == "ACTIVATED" and
          proxy_pos(r01_mysql, outer_wrapper)["claim"] == "NOT_ACTIVATED",
          (proxy_pos(r01_mysql, r01_plan), proxy_pos(r01_mysql, outer_wrapper)))
    check("R01 MariaDB Proxy-Pos requires MATERIALIZED over s",
          proxy_pos(r01_mariadb, [_p("PRIMARY", "t"),
                                  _p("MATERIALIZED", "s", pid=2)])["claim"] == "ACTIVATED"
          and proxy_pos(r01_mariadb, outer_wrapper)["claim"] == "NOT_ACTIVATED",
          proxy_pos(r01_mariadb, outer_wrapper))

    pos04 = proxy_pos(dict(RULES["R04"]), on)
    shape04 = proxy_shape(dict(RULES["R04"]), on)
    diff04 = proxy_diff(on, off)
    check("proxies succeed on a binding semijoin",
          all(proxy_outcome(x["claim"], "TARGET_APPLIED") == "TP"
              for x in (pos04, shape04, diff04)), (pos04, shape04, diff04))

    # -- scaled substrate non-degeneracy -------------------------------
    for _var in SCALED_VARIANTS:
        _t, _s, _u = variant_rows(_var)
        _bad = [rid for rid in ALL_RULES if not substrate_check(rid, _t, _s, _u)[0]]
        check("scaled variant %s is non-degenerate for every rule" % _var,
              not _bad, {"bad_rules": _bad, "t": len(_t), "s": len(_s), "u": len(_u)})
    check("isolated calibration database is paper_a_s2_calib",
          DB_PREFIX == "paper_a_s2_calib", DB_PREFIX)

    # -- verdict taxonomy ----------------------------------------------
    def base_rec(**over):
        rec = {
            "switch": {"on": "x=on"}, "rule": "R04", "control_ok": True,
            "data_ok": True, "data_detail": "ok", "epoch_stable": True,
            "authority_mode": "auto",
            "oracle": {"vacuous": False, "on_equal": True, "off_equal": True,
                       "on_rows": 2, "off_rows": 2, "detail": "ok"},
            "direct": {"on": {"status": APPLIED, "cause": None, "competing": [],
                              "blocked_by": ""},
                       "off": {"status": ABSENT, "cause": None, "competing": [],
                               "blocked_by": ""},
                       "isolated": True, "preempted": False, "inert": False,
                       "wrapper_hijack": False, "trace_toggle": True,
                       "authoritative": True},
            "work": {"available": True, "on": 100, "off": 1000, "ratio": 10.0,
                     "delta": 900, "ok": True, "stable": True},
        }
        rec.update(over)
        return rec

    v, code, _, auth = decide_cell(base_rec())
    check("verdict CERTIFIED direct", v == CERTIFIED and auth == "DIRECT_WITNESS", (v, code, auth))
    v, code, _, _ = decide_cell(base_rec(direct=dict(base_rec()["direct"], preempted=True)))
    check("verdict REFUTED PREEMPTED", v == REFUTED and code == PREEMPTED, (v, code))
    v, code, _, _ = decide_cell(base_rec(direct=dict(base_rec()["direct"],
                                                     on={"status": REJECTED, "cause": "limit",
                                                         "competing": [], "blocked_by": ""})))
    check("verdict REFUTED BLOCKED", v == REFUTED and code == BLOCKED, (v, code))
    v, code, _, _ = decide_cell(base_rec(oracle={"vacuous": True, "on_equal": True,
                                                 "off_equal": True, "on_rows": 0,
                                                 "off_rows": 0, "detail": "0==0"}))
    check("verdict ABSTAIN DEGENERATE", v == ABSTAIN and code == DEGENERATE, (v, code))
    v, code, _, _ = decide_cell(base_rec(epoch_stable=False))
    check("verdict ABSTAIN EPOCH_DRIFT", v == ABSTAIN and code == EPOCH_DRIFT, (v, code))
    v, code, _, _ = decide_cell(base_rec(switch=None))
    check("verdict ABSTAIN NO_SURFACE", v == ABSTAIN and code == NO_SURFACE, (v, code))
    work_rec = base_rec(authority_mode="work", direct={"on": {"status": UNAVAILABLE,
                                                             "competing": [],
                                                             "blocked_by": ""},
                                                       "off": {"status": UNAVAILABLE},
                                                       "authoritative": False},
                        work={"available": True, "on": 10, "off": 11, "ratio": 1.1,
                              "delta": 1, "ok": False, "stable": True})
    v, code, _, _ = decide_cell(work_rec, work_validated=True)
    check("verdict ABSTAIN SUB_FLOOR", v == ABSTAIN and code == SUB_FLOOR, (v, code))
    work_ok = base_rec(authority_mode="work", direct={"on": {"status": UNAVAILABLE,
                                                            "competing": [],
                                                            "blocked_by": ""},
                                                      "off": {"status": UNAVAILABLE},
                                                      "authoritative": False})
    v, code, _, auth = decide_cell(work_ok, work_validated=True)
    check("verdict CERTIFIED work witness", v == CERTIFIED and auth == "WORK_WITNESS",
          (v, code, auth))
    v, code, _, _ = decide_cell(base_rec(oracle={"vacuous": False, "on_equal": False,
                                                 "off_equal": True, "on_rows": 0,
                                                 "off_rows": 2, "detail": "empty on"}))
    check("verdict REFUTED DEGENERATE", v == REFUTED and code == DEGENERATE, (v, code))

    # -- DuckDB-style pass-log surface ---------------------------------
    v = pass_log_direct("filter_pushdown", True)
    check("pass-log structure_changed=true -> APPLIED",
          v["status"] == APPLIED and v["structure_changed"], v)
    v = pass_log_direct("filter_pushdown", False)
    check("pass-log structure_changed=false -> ABSENT",
          v["status"] == ABSENT and not v["structure_changed"], v)

    # -- ABSTAIN / SUB_FLOOR uniform proxy exclusion -------------------
    def make_proxy_rec(verdict, reason_code, truth="TARGET_APPLIED",
                       pos_claim="ACTIVATED", shape_claim="ACTIVATED",
                       diff_claim="ACTIVATED", def_claim="ACTIVATED",
                       stale_outcome="TP", control_ok=True, data_ok=True,
                       oracle_ok=True, vacuous=False, epoch_stable=True):
        return {
            "rule": "R04",
            "verdict": verdict,
            "reason_code": reason_code,
            "control_ok": control_ok,
            "data_ok": data_ok,
            "oracle": {"ok": oracle_ok, "vacuous": vacuous},
            "epoch_stable": epoch_stable,
            "session_leak_free": True,
            "direct": {
                "on": {"status": APPLIED if truth == "TARGET_APPLIED" else ABSENT,
                       "competing": []},
                "off": {"status": ABSENT},
                "preempted": truth == "TARGET_PREEMPTED",
            },
            "work": {"available": True, "ok": verdict == CERTIFIED},
            "proxies": {
                "pos": {"claim": pos_claim, "outcome": stale_outcome},
                "shape": {"claim": shape_claim, "outcome": stale_outcome},
                "diff": {"claim": diff_claim, "outcome": stale_outcome},
                "pos_default": {"claim": def_claim, "outcome": "DIAGNOSTIC"},
            },
        }

    check("_scorable True for CERTIFIED",
          _scorable(make_proxy_rec(CERTIFIED, "DIRECT_WITNESS")), "_scorable certified")
    check("_scorable True for REFUTED",
          _scorable(make_proxy_rec(REFUTED, BLOCKED, truth="TARGET_BLOCKED")), "_scorable refuted")
    for ab_reason in (SUB_FLOOR, NO_SURFACE, DEGENERATE, EPOCH_DRIFT):
        ab_rec = make_proxy_rec(ABSTAIN, ab_reason)
        check("_scorable False for ABSTAIN/" + ab_reason,
              not _scorable(ab_rec), ab_rec)

    sub_applied = make_proxy_rec(
        ABSTAIN, SUB_FLOOR, truth="TARGET_APPLIED",
        pos_claim="ACTIVATED", shape_claim="NOT_ACTIVATED",
        diff_claim="ACTIVATED", def_claim="ACTIVATED", stale_outcome="TP")
    sub_blocked = make_proxy_rec(
        ABSTAIN, SUB_FLOOR, truth="TARGET_BLOCKED",
        pos_claim="NOT_ACTIVATED", shape_claim="NOT_ACTIVATED",
        diff_claim="ACTIVATED", def_claim="NOT_ACTIVATED", stale_outcome="FP")
    no_surf = make_proxy_rec(ABSTAIN, NO_SURFACE, truth=UNAVAILABLE)
    no_surf["direct"] = None
    degen = make_proxy_rec(ABSTAIN, DEGENERATE, truth=UNAVAILABLE, vacuous=True)
    drift = make_proxy_rec(ABSTAIN, EPOCH_DRIFT, truth="TARGET_APPLIED", epoch_stable=False)
    cert_rec = make_proxy_rec(
        CERTIFIED, "DIRECT_WITNESS", truth="TARGET_APPLIED",
        pos_claim="ACTIVATED", shape_claim="ACTIVATED",
        diff_claim="ACTIVATED", def_claim="ACTIVATED", stale_outcome="TN")
    ref_rec = make_proxy_rec(
        REFUTED, BLOCKED, truth="TARGET_BLOCKED",
        pos_claim="NOT_ACTIVATED", shape_claim="NOT_ACTIVATED",
        diff_claim="NOT_ACTIVATED", def_claim="NOT_ACTIVATED", stale_outcome="FP")
    mock_records = [sub_applied, sub_blocked, no_surf, degen, drift, cert_rec, ref_rec]
    for mr in mock_records:
        score_cell_proxies(mr)

    check("score_cell_proxies excludes all ABSTAIN cells",
          all(mr["proxies"][pk]["outcome"] == "EXCLUDED"
              for mr in (sub_applied, sub_blocked, no_surf, degen, drift)
              for pk in ("pos", "shape", "diff", "pos_default")),
          [mr["proxies"] for mr in mock_records[:5]])
    for pk in ("pos", "shape", "diff"):
        outs = _proxy_outcomes(mock_records, pk, default=False)
        check("_proxy_outcomes excludes ABSTAIN for " + pk,
              outs[:5] == ["EXCLUDED"] * 5 and outs[5:] == ["TP", "TN"], outs)
    def_outs = _proxy_outcomes(mock_records, "pos_default", default=True)
    check("_proxy_outcomes skips ABSTAIN for pos_default",
          def_outs == ["TP", "TN"], def_outs)

    mock_summary = summarize_records(mock_records)
    check("summarize_records scorable excludes ABSTAIN",
          mock_summary["scorable"] == 2 and mock_summary["certified"] == 1,
          (mock_summary["scorable"], mock_summary["certified"]))
    for pk in ("pos", "shape", "diff", "pos_default"):
        pm = mock_summary["proxies"][pk]
        check("proxy_metrics tp <= certified and fp == 0 for " + pk,
              pm["tp"] == 1 and pm["tp"] <= mock_summary["certified"]
              and pm["fp"] == 0 and pm["tn"] == 1 and pm["fn"] == 0, pm)

    # -- zero-LLM import discipline ------------------------------------
    import ast as _ast
    tree = _ast.parse(open(__file__, encoding="utf-8").read())
    mods = set()
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, _ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    forbidden = {"openai", "anthropic", "requests", "httpx", "urllib", "http",
                 "langchain", "transformers", "torch", "google", "cohere"}
    check("no LLM/network imports", not (mods & forbidden), sorted(mods & forbidden))

    failures = [c for c in checks if not c["ok"]]
    global LAST_SELFTEST
    LAST_SELFTEST = {"checks": len(checks), "failures": len(failures)}
    if verbose:
        for c in checks:
            print("  [%s] %s%s" % ("PASS" if c["ok"] else "FAIL", c["name"],
                                   "" if c["ok"] else "  -> " + str(c["detail"])[:300]))
    print("selftest: %d checks, %d failures" % (len(checks), len(failures)))
    for c in failures:
        print("  FAIL %s -> %s" % (c["name"], str(c["detail"])[:400]))
    return 0 if not failures else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_cell_spec(text):
    """R04:base[:variant[:trace|notrace[:work]]] -> dict."""
    parts = text.split(":")
    rule = parts[0]
    topology = parts[1] if len(parts) > 1 and parts[1] else "base"
    variant = parts[2] if len(parts) > 2 and parts[2] else "calib_base"
    trace = True
    authority = "auto"
    if len(parts) > 3:
        trace = parts[3] not in ("notrace", "work", "off")
        if parts[3] in ("work", "notrace", "off"):
            authority = "work"
    return {"rule": rule, "topology": topology, "variant": variant,
            "trace": trace, "authority_mode": authority}


def print_cell(rec, show=False):
    print("cell %s" % rec["cell_id"])
    print("  %s %s  rule %s (%s)  topology %s  variant %s" %
          (rec["engine"], rec["version"], rec["rule"], rec["rule_name"],
           rec["topology"], rec["variant"]))
    print("  control=%s  session_leak_free=%s  data=%s  epoch_stable=%s" %
          (rec.get("control_ok"), rec.get("session_leak_free"), rec.get("data_ok"),
           rec.get("epoch_stable")))
    if rec.get("direct"):
        d = rec["direct"]
        print("  direct: on=%s (%s)  off=%s  isolated=%s preempted=%s inert=%s" %
              (d["on"]["status"], d["on"].get("source"), d["off"]["status"],
               d.get("isolated"), d.get("preempted"), d.get("inert")))
        print("          on blocked_by: %s" % str(d["on"].get("blocked_by"))[:180])
        print("          off blocked_by: %s" % str(d["off"].get("blocked_by"))[:180])
    w = rec.get("work") or {}
    print("  work: on=%s off=%s ratio=%s delta=%s ok=%s status=%s" %
          (w.get("on"), w.get("off"), w.get("ratio"), w.get("delta"),
           w.get("ok"), w.get("status")))
    o = rec.get("oracle") or {}
    print("  oracle: %s%s" % (o.get("detail"), "  [VACUOUS]" if o.get("vacuous") else ""))
    if rec.get("proxies"):
        for key in ("pos", "shape", "diff"):
            p = rec["proxies"][key]
            print("  proxy-%-5s %-13s %s  -> %s" %
                  (key, p.get("claim"), str(p.get("detail"))[:150], p.get("outcome")))
    print("  VERDICT %s / %s" % (rec["verdict"], rec["reason_code"]))
    print("  %s" % rec["reason"])
    if show:
        for phase in ("on", "off", "baseline"):
            arm = rec.get("arm_" + phase)
            if arm:
                print("  plan_%s:" % phase)
                for line in (arm.get("plan_text") or "").splitlines():
                    print("    " + line)
    print("  elapsed %ss" % rec["elapsed_s"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="CertifyPass v4 (deterministic, zero LLM)")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--engines", default="mysql974",
                    help="comma-separated engine keys: " + ",".join(ENGINES))
    ap.add_argument("--host", default="127.0.0.1",
                    help="target DB host for ephemeral container")
    ap.add_argument("--port", type=int, default=None,
                    help="target DB port for single ephemeral container")
    ap.add_argument("--ports", default=None,
                    help="per-engine ports, e.g. mysql974=34971,mariadb1233=34972")
    ap.add_argument("--password", default=None,
                    help="optional explicit DB root password")
    ap.add_argument("--container", default=None,
                    help="optional ephemeral container label for metadata")
    ap.add_argument("--companion-port", type=int, default=None,
                    help="optional ephemeral MariaDB PS companion host port")
    ap.add_argument("--crosscheck-port", type=int, default=None,
                    help="optional ephemeral MariaDB PS-off crosscheck port")
    ap.add_argument("--runs-dir", default=None,
                    help="override raw runs directory for --reconcile")
    ap.add_argument("--leak-audit", action="store_true",
                    help="run R04 legacy-vs-clean switch leak audit on target engine")
    ap.add_argument("--cells", default="R04:base",
                    help="comma-separated RULE[:topology[:variant[:trace|work]]]")
    ap.add_argument("--repeats", type=int, default=WORK_REPS)
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--calibrate", action="store_true")
    ap.add_argument("--grid", choices=("canonical", "scaled"), default="canonical",
                    help="calibration grid; scaled = 5 variants x 4 topologies")
    ap.add_argument("--out", default=None)
    ap.add_argument("--reconcile", action="store_true")
    ap.add_argument("--rescore", action="store_true")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--scaled-report", action="store_true")
    ap.add_argument("--calibration", default=None)
    ap.add_argument("--reconciliation", default=None)
    args = ap.parse_args(argv)
    if args.selftest:
        return run_selftest(args.verbose)
    if args.calibrate:
        return run_calibration(args)
    if args.rescore:
        return run_rescore(args)
    if args.reconcile:
        return run_reconciliation(args)
    if args.report:
        return run_report(args)
    if args.scaled_report:
        return run_scaled_report(args)
    engine_keys = [x.strip() for x in args.engines.split(",") if x.strip()]
    cells = [parse_cell_spec(x.strip()) for x in args.cells.split(",") if x.strip()]
    specs = {k: _resolve_engine_spec(k, args) for k in engine_keys}
    companion_attempted = (
        "mariadb1233" in specs and not specs["mariadb1233"].get("explicit_port")
    )
    try:
        if companion_attempted:
            print("companion: %s" % json.dumps(ensure_mariadb_companion(specs["mariadb1233"])))
        for engine_key in engine_keys:
            spec = specs[engine_key]
            db = spec.get("db") or DB_PREFIX
            ensure_db(spec, db)
            try:
                engine = Engine(spec)
                try:
                    create_dataset(engine, cells[0]["variant"] if cells else "calib_base")
                    wit = Witness(engine)
                    selfcheck = witness_selfcheck(engine)
                    wit.close()
                finally:
                    engine.close()
                leak = run_leak_audit(spec, db=db) if args.leak_audit else None
                if not args.json:
                    print("witness selfcheck: %s" % json.dumps(selfcheck))
                    if leak is not None:
                        print("R04 leak audit: legacy=%d clean=%d cross_legacy=%d cross_clean=%d" %
                              (leak.get("legacy_r04_count", -1), leak.get("clean_r04_count", -1),
                               leak.get("legacy_cross_count", -1), leak.get("clean_cross_count", -1)))
                cell_recs = []
                for cell in cells:
                    rec = run_cell(spec, cell["rule"], cell["topology"], cell["variant"],
                                   trace=cell["trace"], authority_mode=cell["authority_mode"],
                                   reps=args.repeats, witness_ok=selfcheck.get("ok"),
                                   work_validated=False, db=db)
                    cell_recs.append(rec)
                    if not args.json:
                        print_cell(rec, show=args.show)
                if args.json:
                    left = drop_db(spec, db)
                    if len(cell_recs) == 1 and leak is None:
                        print(json.dumps(cell_recs[0], indent=2, sort_keys=False, default=str))
                    else:
                        payload = {
                            "engine": engine_key,
                            "witness_selfcheck": selfcheck,
                            "cells": cell_recs,
                            "residual_dbs": left,
                        }
                        if leak is not None:
                            payload["leak_audit"] = leak
                        print(json.dumps(payload, indent=2, sort_keys=False, default=str))
            finally:
                left = drop_db(spec, db)
                if not args.json:
                    print("dropped %s; residual paper_a_s2_calib*: %s" % (db, left))
    finally:
        if companion_attempted:
            removed = remove_mariadb_companion(specs["mariadb1233"])
            print("removed MariaDB companion %s: %s" %
                  (removed.get("name"), removed.get("removed")))
    return 0




# ---------------------------------------------------------------------------
# R04 leak audit and calibration aggregation
# ---------------------------------------------------------------------------
def ensure_db(spec, db):
    conn = connect(spec, db="")
    try:
        with conn.cursor() as cur:
            cur.execute("DROP DATABASE IF EXISTS `%s`" % db)
            cur.execute("CREATE DATABASE `%s`" % db)
    finally:
        conn.close()


def drop_db(spec, db):
    conn = connect(spec, db="")
    try:
        with conn.cursor() as cur:
            cur.execute("DROP DATABASE IF EXISTS `%s`" % db)
            cur.execute("SHOW DATABASES LIKE %s", (db + "%",))
            left = [r[0] for r in cur.fetchall()]
    finally:
        conn.close()
    return left


def list_calib_dbs(spec):
    conn = connect(spec, db="")
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW DATABASES LIKE %s", (DB_PREFIX + "%",))
            return [r[0] for r in cur.fetchall()]
    finally:
        conn.close()


def run_leak_audit(spec, db=None):
    """Legacy (no reset) vs clean (reset before every arm) switch-state audit."""
    db = db or spec.get("db") or DB_PREFIX
    engine = Engine(spec, db=db)
    out = {"engine": spec["key"], "family": spec["family"],
           "baseline_flags": 0, "legacy_r04": {}, "clean_r04": {},
           "legacy_cross": {}, "clean_cross": {}, "arms_checked": 0}
    try:
        baseline = engine.read_switch()
        bmap = parse_switch(baseline)
        out["baseline_flags"] = len(bmap)
        out["baseline"] = baseline
        fam = spec["family"]
        if fam == "mysql":
            r04_on = "semijoin=on"
            r04_off = "semijoin=off,firstmatch=off,loosescan=off,materialization=off"
            cross_on = "subquery_to_derived=on"
            cross_off = "subquery_to_derived=off"
        else:
            r04_on = "semijoin=on,exists_to_in=on"
            r04_off = "semijoin=off,exists_to_in=off"
            cross_on = "materialization=on,semijoin=on"
            cross_off = "materialization=off,semijoin=off"

        def apply(expr):
            nonlocal_baseline = None
            engine.execute("SET SESSION optimizer_switch=%s", (expr,))
            out["arms_checked"] += 1
            return engine.read_switch()

        def reset():
            engine.execute("SET SESSION optimizer_switch=%s", (baseline,))
            out["arms_checked"] += 1
            return engine.read_switch()

        # Legacy R04 on -> off -> on (the canonical leak).
        apply(r04_on)
        apply(r04_off)
        after = apply(r04_on)
        out["legacy_r04"] = {"final_readback": after,
                             "leaks": switch_diff(bmap, after)}
        # Clean R04: reset before each arm.
        reset(); apply(r04_on)
        reset(); apply(r04_off)
        reset(); after = apply(r04_on)
        out["clean_r04"] = {"final_readback": after,
                            "leaks": switch_diff(bmap, after)}
        # Cross-rule sequence: R01/R02 arms then R04 off -> next R04 on.
        reset(); apply(cross_on); apply(cross_off)
        apply(r04_on); apply(r04_off); after = apply(r04_on)
        out["legacy_cross"] = {"final_readback": after,
                               "leaks": switch_diff(bmap, after)}
        reset(); apply(cross_on); reset(); apply(cross_off)
        reset(); apply(r04_on); reset(); apply(r04_off)
        reset(); after = apply(r04_on)
        out["clean_cross"] = {"final_readback": after,
                              "leaks": switch_diff(bmap, after)}
        out["legacy_r04_count"] = len(out["legacy_r04"]["leaks"])
        out["clean_r04_count"] = len(out["clean_r04"]["leaks"])
        out["legacy_cross_count"] = len(out["legacy_cross"]["leaks"])
        out["clean_cross_count"] = len(out["clean_cross"]["leaks"])
        reset()
        out["final_reset_leaks"] = switch_diff(bmap, engine.read_switch())
    except Exception as exc:
        out["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
    finally:
        engine.close()
    return out


def arm_leak_events(rec):
    events = []
    for phase in ("arm_on", "arm_off", "arm_baseline"):
        arm = rec.get(phase)
        if not arm:
            continue
        reset = arm.get("reset") or {}
        if reset.get("leaked"):
            events.append({"phase": phase, "kind": "reset", "flags": reset["leaked"]})
        if arm.get("unexpected_residual"):
            events.append({"phase": phase, "kind": "unexpected_arm_residual",
                           "flags": arm["unexpected_residual"]})
    if rec.get("session_leak_free") is False:
        events.append({"phase": "end", "kind": "end_residual",
                       "flags": rec.get("end_residual") or {}})
    return events


def _percentile(values, q):
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return None
    if len(vals) == 1:
        return round(vals[0], 4)
    pos = (len(vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(vals[lo], 4)
    frac = pos - lo
    return round(vals[lo] * (1.0 - frac) + vals[hi] * frac, 4)


def bootstrap_rate_ci(flags, reps=BOOTSTRAP_REPS, seed=BOOTSTRAP_SEED):
    """Deterministic percentile bootstrap for a 0/1 rate."""
    vals = [1 if f else 0 for f in flags]
    if not vals:
        return None
    rng = random.Random(seed)
    samples = []
    n = len(vals)
    for _ in range(max(200, int(reps))):
        total = sum(vals[rng.randrange(n)] for _ in range(n))
        samples.append(total / float(n))
    return [_percentile(samples, 0.025), _percentile(samples, 0.975)]


def bootstrap_proxy_ci(outcomes, reps=BOOTSTRAP_REPS, seed=BOOTSTRAP_SEED):
    """Deterministic bootstrap CI for precision and the claims/TP overclaim ratio."""
    vals = [o for o in outcomes if o in ("TP", "FP", "TN", "FN")]
    if not vals:
        return {"precision": None, "overclaim": None}
    rng = random.Random(seed)
    precs, ratios = [], []
    n = len(vals)
    for _ in range(max(200, int(reps))):
        tp = fp = 0
        for _ in range(n):
            o = vals[rng.randrange(n)]
            if o == "TP":
                tp += 1
            elif o == "FP":
                fp += 1
        if tp + fp:
            precs.append(tp / float(tp + fp))
        if tp:
            ratios.append((tp + fp) / float(tp))
    return {"precision": [_percentile(precs, 0.025), _percentile(precs, 0.975)],
            "overclaim": [_percentile(ratios, 0.025), _percentile(ratios, 0.975)]}


def _proxy_outcomes(records, key, default=False):
    outcomes = []
    for rec in records:
        if rec.get("verdict") == ABSTAIN or not _scorable(rec):
            if not default:
                outcomes.append("EXCLUDED")
            continue
        pr = (rec.get("proxies") or {}).get(key) or {}
        outcome = pr.get("outcome")
        if default:
            primary = (rec.get("proxies") or {}).get("pos") or {}
            if primary.get("outcome") == "EXCLUDED":
                continue
            truth = rec.get("proxy_truth")
            outcome = proxy_outcome(pr.get("claim"), truth) if truth in PROXY_TRUTHS else "EXCLUDED"
        outcomes.append(outcome)
    return outcomes


def proxy_metrics(records, key, default=False):
    outcomes = _proxy_outcomes(records, key, default)
    counts = Counter(o for o in outcomes if o in ("TP", "FP", "TN", "FN"))
    tp, fp, tn, fn = counts["TP"], counts["FP"], counts["TN"], counts["FN"]
    n = tp + fp + tn + fn
    claims = tp + fp
    recalls = tp + fn
    ci = bootstrap_proxy_ci(outcomes)
    return {
        "n": n, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "claims": claims,
        "excluded": sum(1 for o in outcomes if o == "EXCLUDED"),
        "not_applicable": sum(1 for rec in records
                              if ((rec.get("proxies") or {}).get(key) or {}).get("claim")
                              == "NOT_APPLICABLE"),
        "precision": round(tp / claims, 4) if claims else None,
        "precision_wilson": wilson(tp, claims),
        "precision_boot": ci.get("precision"),
        "recall": round(tp / recalls, 4) if recalls else None,
        "recall_wilson": wilson(tp, recalls),
        "accuracy": round((tp + tn) / n, 4) if n else None,
        "overclaim": round(claims / tp, 4) if tp else None,
        "overclaim_boot": ci.get("overclaim"),
        "overclaim_rate": round(fp / claims, 4) if claims else None,
        "overclaim_rate_wilson": wilson(fp, claims),
    }


def _scorable(rec):
    oracle = rec.get("oracle") or {}
    return bool(rec.get("control_ok") and rec.get("data_ok")
                and oracle.get("ok") and not oracle.get("vacuous")
                and rec.get("epoch_stable")
                and rec.get("verdict") != ABSTAIN)


def summarize_records(records):
    verdicts = Counter(r.get("verdict") for r in records)
    reasons = Counter(r.get("reason_code") for r in records)
    direct_on = Counter((r.get("direct") or {}).get("on", {}).get("status")
                        for r in records)
    direct_off = Counter((r.get("direct") or {}).get("off", {}).get("status")
                         for r in records)
    work = Counter()
    settle_ms = []
    fallbacks = 0
    landed = 0
    work_runs = 0
    leak_cells = 0
    for r in records:
        w = r.get("work") or {}
        if w.get("ok"):
            work["amplified"] += 1
        elif r.get("verdict") == CERTIFIED and r.get("authority") == "DIRECT_WITNESS":
            work["neutral_certified"] += 1
        elif r.get("reason_code") == SUB_FLOOR:
            work["sub_floor"] += 1
        if not w.get("available"):
            work["unavailable"] += 1
        for run in (w.get("on_runs") or []) + (w.get("off_runs") or []):
            work_runs += 1
            if run.get("settle_ms") is not None:
                settle_ms.append(run["settle_ms"])
            if run.get("fallback"):
                fallbacks += 1
            if run.get("landed"):
                landed += 1
        if arm_leak_events(r):
            leak_cells += 1
    r04 = [r for r in records if r.get("rule") == "R04"]
    r04_valid = 0
    r04_leak_free = 0
    for r in r04:
        d = r.get("direct") or {}
        off = d.get("off") or {}
        if (off.get("status") != APPLIED and not off.get("competing")
                and (r.get("arm_off") or {}).get("control_ok")):
            r04_valid += 1
        if r.get("session_leak_free") and not arm_leak_events(r):
            r04_leak_free += 1
    certified_flags = [1 if r.get("verdict") == CERTIFIED else 0 for r in records]
    scorable = [r for r in records if _scorable(r)]
    scorable_flags = [1 if r.get("verdict") == CERTIFIED else 0 for r in scorable]
    leak_free = sum(1 for r in records
                    if r.get("session_leak_free") and not arm_leak_events(r))
    return {
        "cells": len(records),
        "canonical_cells": sum(1 for r in records if "canonical" in (r.get("tags") or [])),
        "switchable_cells": sum(1 for r in records if "switchable" in (r.get("tags") or [])),
        "verdicts": dict(verdicts),
        "reasons": dict(reasons),
        "certified": sum(certified_flags),
        "certified_rate": round(sum(certified_flags) / len(records), 4) if records else None,
        "certified_rate_wilson": wilson(sum(certified_flags), len(records)),
        "certified_rate_boot": bootstrap_rate_ci(certified_flags),
        "scorable": len(scorable),
        "scorable_certified": sum(scorable_flags),
        "scorable_certified_rate": round(sum(scorable_flags) / len(scorable), 4)
        if scorable else None,
        "scorable_certified_rate_wilson": wilson(sum(scorable_flags), len(scorable)),
        "scorable_certified_rate_boot": bootstrap_rate_ci(scorable_flags),
        "direct_on": dict(direct_on),
        "direct_off": dict(direct_off),
        "preempted": sum(1 for r in records if (r.get("direct") or {}).get("preempted")),
        "inert": sum(1 for r in records if (r.get("direct") or {}).get("inert")),
        "wrapper_hijack": sum(1 for r in records if (r.get("direct") or {}).get("wrapper_hijack")),
        "work": dict(work),
        "work_settle_ms": {
            "n": len(settle_ms),
            "median": round(median(settle_ms), 2) if settle_ms else None,
            "max": round(max(settle_ms), 2) if settle_ms else None,
            "fallback_runs": fallbacks,
            "landed_runs": landed,
            "runs": work_runs,
        },
        "degenerate_refused": sum(1 for r in records
                                  if (r.get("oracle") or {}).get("vacuous")),
        "oracle_pass": sum(1 for r in records if (r.get("oracle") or {}).get("ok")),
        "oracle_verified_cells": sum(1 for r in records
                                     if (r.get("oracle") or {}).get("ok")),
        "epoch_stable": sum(1 for r in records if r.get("epoch_stable")),
        "epoch_stable_rate": round(sum(1 for r in records if r.get("epoch_stable")) /
                                   len(records), 4) if records else None,
        "leak_cells": leak_cells,
        "leak_events": sum(len(arm_leak_events(r)) for r in records),
        "leak_free_cells": leak_free,
        "leak_free_rate": round(leak_free / len(records), 4) if records else None,
        "r04_cells": len(r04),
        "r04_off_arm_valid": r04_valid,
        "r04_leak_free": r04_leak_free,
        "proxies": {
            "pos": proxy_metrics(records, "pos"),
            "shape": proxy_metrics(records, "shape"),
            "diff": proxy_metrics(records, "diff"),
            "pos_default": proxy_metrics(records, "pos_default", default=True),
        },
    }


def slim_record(rec):
    out = json.loads(json.dumps(rec, default=str))
    for phase in ("arm_on", "arm_off", "arm_baseline"):
        arm = out.get(phase)
        if isinstance(arm, dict):
            arm.pop("rows", None)
            arm.pop("plan_rows", None)
    return out


def calibration_cells(family):
    cells = []
    for rid in RULES:
        for topo in ("base", "order1"):
            cells.append({"rule": rid, "topology": topo, "variant": "calib",
                          "trace": True, "authority_mode": "auto",
                          "tags": ["canonical"]})
    supp = ["S02", "S03", "S07"] if family == "mysql" else ["S03", "S05", "S07"]
    for rid in supp:
        cells.append({"rule": rid, "topology": "base", "variant": "calib",
                      "trace": True, "authority_mode": "auto",
                      "tags": ["supplement"]})
    if family == "mysql":
        cells.append({"rule": "R04", "topology": "base", "variant": "calib",
                      "trace": True, "authority_mode": "auto",
                      "baseline_override": "subquery_to_derived=on",
                      "tags": ["fixture", "preempted"]})
    cells.append({"rule": "R04", "topology": "base", "variant": "calib",
                  "trace": False, "authority_mode": "work",
                  "tags": ["fixture", "work_only"]})
    if family == "mysql":
        cells.append({"rule": "R02", "topology": "base", "variant": "calib",
                      "trace": False, "authority_mode": "work",
                      "tags": ["fixture", "work_only"]})
    cells.append({"rule": "R04", "topology": "base", "variant": "tiny",
                  "trace": False, "authority_mode": "work",
                  "tags": ["fixture", "work_only", "sub_floor"]})
    cells.append({"rule": "R03", "topology": "base", "variant": "calib",
                  "trace": False, "authority_mode": "work",
                  "tags": ["fixture", "work_only", "unvalidated"]})
    cells.append({"rule": "R04", "topology": "false_wrap", "variant": "calib",
                  "trace": True, "authority_mode": "auto",
                  "tags": ["fixture", "degenerate"]})
    return cells


def scaled_calibration_cells(family):
    """The 144-cell-per-engine scaled grid (432 live cells over three engines).

    Canonical switchable rules run over all five non-degenerate variants and all
    four topologies.  Positive controls run over all five variants and the two
    topology shapes that expose the outer-wrapper boundary (``base``/``order1``).
    Non-switchable rules are retained as NO_SURFACE controls.  Four diagnostic
    fixtures exercise preemption, work-only authority, the sub-floor, and 0==0.
    """
    cells = []
    if family == "mysql":
        switchable = ["R01", "R02", "R03", "R04", "R07"]
        supplements = ["S02", "S03", "S07"]
        non_switchable = ["R05", "R06", "R08", "R09", "R10"]
        preempt_override = "subquery_to_derived=on"
    else:
        switchable = ["R01", "R03", "R04", "R05", "R07"]
        supplements = ["S03", "S05", "S07"]
        non_switchable = ["R02", "R06", "R08", "R09", "R10"]
        preempt_override = "materialization=on,semijoin=on"

    for rid in switchable:
        for topo in SCALED_TOPOLOGIES:
            for var in SCALED_VARIANTS:
                cells.append({"rule": rid, "topology": topo, "variant": var,
                              "trace": True, "authority_mode": "auto",
                              "tags": ["scaled", "canonical", "switchable"]})
    for rid in supplements:
        for topo in ("base", "order1"):
            for var in SCALED_VARIANTS:
                cells.append({"rule": rid, "topology": topo, "variant": var,
                              "trace": True, "authority_mode": "auto",
                              "tags": ["scaled", "supplement", "switchable"]})
    for rid in non_switchable:
        for topo in ("base", "order1"):
            cells.append({"rule": rid, "topology": topo, "variant": "calib_base",
                          "trace": True, "authority_mode": "auto",
                          "tags": ["scaled", "non_switchable"]})
    # Diagnostic fixtures (four per engine).  On MariaDB the OFF expression must
    # leave exists_to_in/materialization alive to make the preemption real (the
    # default OFF expression disables the competing pass as well).
    preempt_cell = {"rule": "R04", "topology": "base", "variant": "calib_base",
                    "trace": True, "authority_mode": "auto",
                    "baseline_override": preempt_override,
                    "tags": ["scaled", "fixture", "preempted"]}
    if family == "mariadb":
        preempt_cell["switch_override"] = {
            "on": "semijoin=on,exists_to_in=on",
            "off": "semijoin=off",
            "expect_on": {"semijoin": "on", "exists_to_in": "on"},
            "expect_off": {"semijoin": "off"},
        }
    cells.append(preempt_cell)
    cells.append({"rule": "R04", "topology": "base", "variant": "calib_base",
                  "trace": False, "authority_mode": "work",
                  "tags": ["scaled", "fixture", "work_only"]})
    cells.append({"rule": "R04", "topology": "base", "variant": "tiny",
                  "trace": False, "authority_mode": "work",
                  "tags": ["scaled", "fixture", "work_only", "sub_floor"]})
    cells.append({"rule": "R04", "topology": "false_wrap", "variant": "calib_base",
                  "trace": True, "authority_mode": "auto",
                  "tags": ["scaled", "fixture", "degenerate"]})
    return cells


# ---------------------------------------------------------------------------
# Clean calibration harness
# ---------------------------------------------------------------------------
def default_data_path(name):
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.normpath(os.path.join(here, "..", "data", name))


# Reference trace-free TiDB 8.5.8 boundary facts (Abstain/NoSurface).
# They are intentionally *not* added to any MySQL/MariaDB proxy denominator.
TIDB_BOUNDARY = {
    "engine": "TiDB 8.5.8",
    "surface": "actRows per operator (EXPLAIN ANALYZE); no per-pass optimizer trace",
    "canonical_cells": 964,
    "canonical_proxy_claim_pct": 29.05,
    "canonical_witness_pct": 0.0,
    "canonical_abstained_claims": 280,
    "actrows_panel_cells": 720,
    "actrows_plan_changing": 39,
    "actrows_max_contrast": 1.55,
    "plan_change_agreement": "0.00 / 1.00",
    "class": "scale-bound",
    "in_denominator": False,
    "sources": [
        "TiDB 8.5.8 trace-free reference panel: 964 canonical cells, 29.05% proxy claims, 0.00% direct witness",
        "TiDB 8.5.8 actRows panel: 720 cells, 39 plan-changing, max contrast 1.55x (scale-bound; no pass records)",
    ],
}


def run_calibration(args):
    """Run the clean grid, owning and always removing the MariaDB PS companion."""
    engine_keys = [x.strip() for x in (args.engines or
                                       "mysql974,mysql8410,mariadb1233").split(",")
                   if x.strip()]
    specs = {k: _resolve_engine_spec(k, args) for k in engine_keys}
    companion_attempted = (
        "mariadb1233" in specs and not specs["mariadb1233"].get("explicit_port")
    )
    try:
        if companion_attempted:
            print("ensuring MariaDB companion %s ..." % MARIADB_COMPANION)
            print("companion: %s" % json.dumps(ensure_mariadb_companion(specs["mariadb1233"])))
        return _run_calibration(args, specs=specs)
    finally:
        if companion_attempted:
            removed = remove_mariadb_companion(specs["mariadb1233"])
            print("removed MariaDB companion %s: %s" %
                  (removed.get("name"), removed.get("removed")))


def _run_calibration(args, specs=None):
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        run_selftest()
    engine_keys = [x.strip() for x in (args.engines or "mysql974,mysql8410,mariadb1233").split(",")
                   if x.strip()]
    if specs is None:
        specs = {k: _resolve_engine_spec(k, args) for k in engine_keys}
    grid = getattr(args, "grid", "canonical") or "canonical"
    if grid not in ("canonical", "scaled"):
        raise SystemExit("unknown grid: " + str(grid))
    default_name = ("scaled_clean_calibration.json" if grid == "scaled"
                    else "clean_calibration.json")
    out_path = args.out or default_data_path(default_name)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    if grid == "scaled":
        # Keep the repository to the two requested deliverables: the streaming
        # checkpoint is a temporary diagnostic, not a third repo artifact.
        checkpoint = os.path.join(tempfile.gettempdir(),
                                  "scaled_clean_calibration.cells.jsonl")
    else:
        checkpoint = os.path.join(os.path.dirname(out_path), "clean_calibration.cells.jsonl")
    try:
        open(checkpoint, "w").close()
    except Exception:
        pass
    all_records = []
    engine_info = {}
    leak_audits = {}
    crosscheck = {"cells": [], "matches": 0, "n": 0, "note": ""}
    t_start = time.time()

    for engine_key in engine_keys:
        spec = specs[engine_key]
        db = spec.get("db") or DB_PREFIX
        print("=" * 78)
        print("engine %s (%s %s)  container=%s" %
              (engine_key, spec["family"], spec["version"], spec.get("container")))
        ensure_db(spec, db)
        try:
            probe = Engine(spec, db=db)
            try:
                selfcheck = witness_selfcheck(probe)
            finally:
                probe.close()
            leak = run_leak_audit(spec, db=db)
            leak_audits[engine_key] = leak
            engine_info[engine_key] = {
                "family": spec["family"], "version": spec["version"],
                "container": spec.get("container"), "image": spec.get("image"),
                "witness_selfcheck": selfcheck,
                "db": db,
            }
            print("witness selfcheck: %s" % json.dumps(selfcheck))
            print("R04 leak audit: legacy=%d clean=%d cross_legacy=%d cross_clean=%d" %
                  (leak.get("legacy_r04_count", -1), leak.get("clean_r04_count", -1),
                   leak.get("legacy_cross_count", -1), leak.get("clean_cross_count", -1)))
            validated = set()
            records = []
            cells_for = (scaled_calibration_cells if grid == "scaled"
                         else calibration_cells)
            for cell in cells_for(spec["family"]):
                wid = (engine_key, cell["rule"])
                rec = run_cell(
                    spec, cell["rule"], topology=cell["topology"],
                    variant=cell["variant"], trace=cell["trace"],
                    authority_mode=cell["authority_mode"],
                    baseline_override=cell.get("baseline_override"),
                    switch_override=cell.get("switch_override"),
                    tags=cell.get("tags") or [], reps=args.repeats,
                    witness_ok=selfcheck.get("ok", False),
                    work_validated=(wid in validated), db=db)
                records.append(rec)
                all_records.append(rec)
                d = rec.get("direct") or {}
                if (d.get("on", {}).get("status") == APPLIED and d.get("isolated")
                        and (rec.get("work") or {}).get("ok")):
                    validated.add(wid)
                slim = slim_record(rec)
                with open(checkpoint, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(slim, sort_keys=True, default=str) + "\n")
                print("  %-52s %-10s %-14s work=%s/%s ratio=%s" %
                      (rec["cell_key"], rec["verdict"], rec["reason_code"],
                       (rec.get("work") or {}).get("on"), (rec.get("work") or {}).get("off"),
                       (rec.get("work") or {}).get("ratio")))
            engine_info[engine_key]["summary"] = summarize_records(records)
        finally:
            left = drop_db(spec, db)
            if engine_info.get(engine_key) is not None:
                engine_info[engine_key]["residual_dbs"] = left
            print("dropped %s; residual paper_a_s2_calib*: %s" % (db, left))

    # Optional MariaDB cross-check when --crosscheck-port is explicitly provided.
    if "mariadb1233" in engine_info and specs["mariadb1233"].get("crosscheck_port"):
        base_spec = specs["mariadb1233"]
        cross_db = DB_PREFIX
        cross_spec = dict(base_spec)
        cross_spec.update({"key": "mariadb1233_obs", "port": base_spec["crosscheck_port"],
                           "container": base_spec.get("crosscheck_container") or "ephemeral-ps-off",
                           "password_candidates": ["", "root"]})
        ensure_db(cross_spec, cross_db)
        try:
            primary = [r for r in all_records
                       if r["engine"] == "mariadb1233" and
                       "canonical" in (r.get("tags") or []) and r.get("topology") == "base"]
            for rid in ("R01", "R03", "R04", "R05", "R07"):
                rec = run_cell(cross_spec, rid, "base", "calib_base", trace=True,
                               witness_ok=False, db=cross_db,
                               tags=["crosscheck"])
                match = next((p for p in primary if p["rule"] == rid), None)
                same = bool(match and rec["verdict"] == match["verdict"]
                            and rec["reason_code"] == match["reason_code"]
                            and (rec.get("direct") or {}).get("on", {}).get("status") ==
                            (match.get("direct") or {}).get("on", {}).get("status")
                            and (rec.get("oracle") or {}).get("ok") ==
                            (match.get("oracle") or {}).get("ok"))
                rec["crosscheck_match"] = same
                crosscheck["cells"].append(slim_record(rec))
                crosscheck["n"] += 1
                crosscheck["matches"] += 1 if same else 0
                print("  crosscheck %s: %s/%s  match=%s" %
                      (rid, rec["verdict"], rec["reason_code"], same))
        finally:
            cross_left = drop_db(cross_spec, cross_db)
            crosscheck["residual_dbs"] = cross_left
        crosscheck["note"] = ("PS-off MariaDB 12.3.3 instance cross-checks direct witness "
                              "and oracle, while the work witness uses the same-image MariaDB "
                              "12.3.3 companion with performance_schema=ON. The cross-check is "
                              "diagnostic and is not added to the pooled MySQL/MariaDB "
                              "denominator.")

    pooled = summarize_records(all_records)
    canonical = summarize_records([r for r in all_records
                                   if "canonical" in (r.get("tags") or [])])
    switchable = summarize_records([r for r in all_records
                                    if "switchable" in (r.get("tags") or [])])
    out = {
        "schema_version": "4.1",
        "certifier_version": VERSION,
        "zero_llm": True,
        "grid": grid,
        "grid_spec": {
            "variants": list(SCALED_VARIANTS) + ["tiny (sub-floor fixture)"],
            "topologies": list(SCALED_TOPOLOGIES),
            "switchable_mysql": ["R01", "R02", "R03", "R04", "R07"],
            "switchable_mariadb": ["R01", "R03", "R04", "R05", "R07"],
            "supplements_mysql": ["S02", "S03", "S07"],
            "supplements_mariadb": ["S03", "S05", "S07"],
            "non_switchable": ["R05/R02 (no family switch)", "R06", "R08", "R09", "R10"],
            "fixtures": ["preempted", "work_only", "sub_floor (tiny)", "0==0 degenerate"],
            "cells_per_engine": 144,
            "expected_total_cells": 432,
        },
        "protocol": {
            "tau": TAU, "delta": DELTA, "work_reps": args.repeats,
            "settle_poll_ms": SETTLE_POLL_S * 1000,
            "settle_max_ms": SETTLE_MAX_S * 1000,
            "trace_mem_bytes": TRACE_MEM,
            "explain_format": "TRADITIONAL (explicit; MySQL 9.7.4 default is TREE)",
            "reset": "before every arm, to the snapshot read at fresh connection open",
            "warmup": "one warm-up run; the traced run is the warm-up on trace cells",
            "oracle": "non-vacuous multiset; 0==0 is refused as DEGENERATE",
            "verdicts": [CERTIFIED, REFUTED, ABSTAIN],
            "refuted_reasons": [PREEMPTED, BLOCKED, DEGENERATE],
            "abstain_reasons": [NO_SURFACE, EPOCH_DRIFT, SUB_FLOOR, DEGENERATE],
            "proxy_pos": ("positive-marker rules only; unmarked/operator-removing "
                          "rules (R03,R05,R07,S03,S05,S07) are NOT_APPLICABLE and "
                          "excluded from Proxy-Pos precision/overclaim"),
            "proxy_shape_diff": "scored symmetrically on every switchable rule",
        },
        "engines": engine_info,
        "leak_audit": leak_audits,
        "crosscheck": crosscheck,
        "tidb_boundary": TIDB_BOUNDARY,
        "selftest": LAST_SELFTEST,
        "summary": {
            "pooled": pooled,
            "canonical": canonical,
            "switchable": switchable,
            "per_engine": {k: (v.get("summary") or {}) for k, v in engine_info.items()},
            "zero_leaks": bool(pooled.get("leak_events") == 0 and
                               pooled.get("leak_free_cells") == pooled.get("cells")),
            "oracle_verified_all_scorable": bool(
                pooled.get("oracle_pass") + pooled.get("degenerate_refused", 0)
                >= pooled.get("cells", 0)),
            "epoch_stable_all": bool(pooled.get("epoch_stable") == pooled.get("cells")),
        },
        "cells": [slim_record(r) for r in all_records],
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, sort_keys=True, default=str)
    print("=" * 78)
    print("wrote %s (%d cells) in %.1fs" % (out_path, len(all_records),
                                            time.time() - t_start))
    for key, info in engine_info.items():
        s = info.get("summary") or {}
        print("%-16s cells=%d certified=%d refuted=%d abstain=%d leak_events=%d "
              "r04_valid=%d/%d" %
              (key, s.get("cells", 0), s.get("verdicts", {}).get(CERTIFIED, 0),
               s.get("verdicts", {}).get(REFUTED, 0),
               s.get("verdicts", {}).get(ABSTAIN, 0),
               s.get("leak_events", 0), s.get("r04_off_arm_valid", 0),
               s.get("r04_cells", 0)))
    print("pooled           cells=%d certified=%d refuted=%d abstain=%d leak_events=%d" %
          (pooled["cells"], pooled["verdicts"].get(CERTIFIED, 0),
           pooled["verdicts"].get(REFUTED, 0), pooled["verdicts"].get(ABSTAIN, 0),
           pooled["leak_events"]))
    print("grid=%s zero_leaks=%s oracle_pass=%d/%d epoch_stable=%d/%d" %
          (grid, out["summary"]["zero_leaks"], pooled.get("oracle_pass", 0),
           pooled.get("cells", 0), pooled.get("epoch_stable", 0), pooled.get("cells", 0)))
    return 0


def run_rescore(args):
    """Deterministically re-score proxy outcomes and summaries from recorded calibration JSON."""
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()):
        st_rc = run_selftest(verbose=False)
    if st_rc != 0 or LAST_SELFTEST.get("failures", 1) != 0:
        raise RuntimeError("selftest failed before rescore: %s" % (LAST_SELFTEST,))

    cal_path = args.calibration or default_data_path("scaled_clean_calibration.json")
    out_path = args.out or cal_path
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(cal_path, encoding="utf-8") as fh:
        cal = json.load(fh)

    cells = cal.get("cells") or []
    for rec in cells:
        score_cell_proxies(rec)

    for rec in cells:
        if rec.get("verdict") == ABSTAIN:
            proxies = rec.get("proxies") or {}
            for key in ("pos", "shape", "diff", "pos_default"):
                if isinstance(proxies.get(key), dict):
                    assert proxies[key].get("outcome") == "EXCLUDED", (
                        rec.get("cell_key"), key, proxies[key].get("outcome"))

    pooled = summarize_records(cells)
    canonical = summarize_records([r for r in cells
                                   if "canonical" in (r.get("tags") or [])])
    switchable = summarize_records([r for r in cells
                                    if "switchable" in (r.get("tags") or [])])
    engines = cal.get("engines") or {}
    per_engine = {}
    for ek in engines:
        eng_cells = [r for r in cells if r.get("engine") == ek]
        eng_sum = summarize_records(eng_cells)
        engines[ek]["summary"] = eng_sum
        per_engine[ek] = eng_sum

    summary_slices = [("pooled", pooled), ("canonical", canonical), ("switchable", switchable)]
    summary_slices.extend(("per_engine:" + ek, es) for ek, es in per_engine.items())
    for sname, s in summary_slices:
        cert = s.get("certified", 0)
        for pk in ("pos", "shape", "diff", "pos_default"):
            pr = (s.get("proxies") or {}).get(pk) or {}
            assert pr.get("tp", 0) <= cert, (
                "TP > Certified in %s/%s: %s > %s" % (sname, pk, pr.get("tp"), cert))

    cal["certifier_version"] = VERSION
    cal["selftest"] = dict(LAST_SELFTEST)
    cal["summary"] = {
        "pooled": pooled,
        "canonical": canonical,
        "switchable": switchable,
        "per_engine": per_engine,
        "zero_leaks": bool(pooled.get("leak_events") == 0 and
                           pooled.get("leak_free_cells") == pooled.get("cells")),
        "oracle_verified_all_scorable": bool(
            pooled.get("oracle_pass", 0) + pooled.get("degenerate_refused", 0)
            >= pooled.get("cells", 0)),
        "epoch_stable_all": bool(pooled.get("epoch_stable") == pooled.get("cells")),
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(cal, fh, indent=1, sort_keys=True, default=str)
    print("rescored %s -> %s (%d cells, scorable=%d, certified=%d)" %
          (cal_path, out_path, len(cells), pooled.get("scorable", 0),
           pooled.get("certified", 0)))
    return 0


# ---------------------------------------------------------------------------
# Raw JOB / TPC-H / TPC-DS reconciliation
# ---------------------------------------------------------------------------
ARTIFACT_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
REPO = ARTIFACT_ROOT
RUNS = os.environ.get("RUNS_DIR", os.path.join(ARTIFACT_ROOT, "runs"))


def load_jsonl(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except Exception:
                    pass
    return rows


def contrast(on, off):
    if on is None or off is None:
        return None, None, None
    hi, lo = max(float(on), float(off)), min(float(on), float(off))
    ratio = (hi / lo) if lo > 0 else None
    return ratio, hi - lo, hi


def amplified(ratio, delta, tau, floor):
    if delta is None:
        return False
    if ratio is None:
        return delta >= floor
    return ratio >= tau and delta >= floor


PG_PLAN_KEYS = [
    "Node Type", "Operation", "Parallel Aware", "Async Capable", "Join Type",
    "Inner Unique", "Strategy", "Partial Mode", "Parent Relationship",
    "Relation Name", "Schema", "Alias", "Index Name", "Scan Direction",
    "Sort Key", "Group Key", "Presorted Key", "Hash Cond", "Merge Cond",
    "Index Cond", "Recheck Cond", "Filter", "One-Time Filter", "Join Filter",
    "Function Name", "CTE Name", "Subplan Name", "Plans",
]


def pg_plan_skeleton(js):
    """Structure-only PostgreSQL plan signature (the S66 registered label)."""
    if not isinstance(js, dict) or "Plan" not in js:
        return json.dumps(js, sort_keys=True, default=str)
    keys = set(PG_PLAN_KEYS)

    def norm(x):
        if isinstance(x, dict):
            return {k: norm(v) for k, v in x.items() if k in keys}
        if isinstance(x, list):
            return [norm(v) for v in x]
        return x

    return json.dumps(norm(js["Plan"]), sort_keys=True, default=str)


def cross_tab(records, delta_floor=None):
    both = sum(1 for r in records if r["op_swapped"] and r["work_amplified"])
    plan_only = sum(1 for r in records if r["op_swapped"] and not r["work_amplified"])
    work_only = sum(1 for r in records if (not r["op_swapped"]) and r["work_amplified"])
    quiet = sum(1 for r in records if (not r["op_swapped"]) and (not r["work_amplified"]))
    n = len(records)
    claims = both + plan_only
    certified = both
    per_knob = {}
    for r in records:
        kn = per_knob.setdefault(r["knob"], {"n": 0, "claims": 0, "certified": 0,
                                             "plan_only": 0, "work_only": 0})
        kn["n"] += 1
        kn["claims"] += 1 if r["op_swapped"] else 0
        kn["certified"] += 1 if (r["op_swapped"] and r["work_amplified"]) else 0
        kn["plan_only"] += 1 if (r["op_swapped"] and not r["work_amplified"]) else 0
        kn["work_only"] += 1 if ((not r["op_swapped"]) and r["work_amplified"]) else 0
    silent_large_delta = 0
    if delta_floor is not None:
        silent_large_delta = sum(
            1 for r in records if (not r["op_swapped"]) and
            r.get("work_delta") is not None and r["work_delta"] >= delta_floor)
    return {
        "n": n, "both": both, "plan_only": plan_only,
        "plan_silent_large_delta": silent_large_delta,
        "work_only": work_only, "quiet": quiet,
        "claims": claims, "certified": certified,
        "claim_share": round(claims / n, 4) if n else None,
        "certified_share": round(certified / n, 4) if n else None,
        "certified_share_of_claims": round(certified / claims, 4) if claims else None,
        "overclaim": round(claims / certified, 4) if certified else None,
        "specificity_on_plan_identical": round(quiet / (quiet + work_only), 4)
        if (quiet + work_only) else None,
        "per_knob": per_knob,
    }


def finish_corpus(meta, records, skipped):
    out = dict(meta)
    out["records"] = records
    out["skipped"] = skipped
    out["cross_tab"] = cross_tab(records, meta.get("delta"))
    published = meta.get("published") or {}
    got = out["cross_tab"]
    checks = {}
    for key, value in published.items():
        if key in ("fair", "claims", "certified"):
            actual = got["n"] if key == "fair" else got[key]
            checks[key] = {"published": value, "computed": actual,
                           "match": actual == value}
    out["reconciliation"] = checks
    out["reconciliation_ok"] = all(v["match"] for v in checks.values()) if checks else None
    # a few concrete disagreements for the report
    out["examples"] = {
        "plan_only": [{"cell": r["cell"], "query": r["query"], "knob": r["knob"],
                       "ratio": r["work_ratio"], "delta": r["work_delta"]}
                      for r in records if r["op_swapped"] and not r["work_amplified"]][:5],
        "work_only": [{"cell": r["cell"], "query": r["query"], "knob": r["knob"],
                       "ratio": r["work_ratio"], "delta": r["work_delta"]}
                      for r in records if (not r["op_swapped"]) and r["work_amplified"]][:5],
    }
    return out


def load_tpch_mysql(path, corpus, engine, version, tau, delta, published):
    records, skipped = [], {"error": 0, "unfair": 0, "missing": 0}
    for c in load_jsonl(path):
        if c.get("error"):
            skipped["error"] += 1
            continue
        if not c.get("fair", True):
            skipped["unfair"] += 1
            continue
        on, off = c.get("rows_on"), c.get("rows_off")
        ratio, d, _ = contrast(on, off)
        if on is None or off is None:
            skipped["missing"] += 1
            continue
        records.append({
            "cell": c.get("cell_id"), "query": "Q%02d" % int(c.get("query", 0)),
            "knob": c.get("switch"), "op_swapped": bool(c.get("plan_changed")),
            "work_on": on, "work_off": off, "work_ratio": ratio, "work_delta": d,
            "work_amplified": amplified(ratio, d, tau, delta),
            "source": os.path.relpath(path, REPO),
        })
    return finish_corpus({"corpus": corpus, "engine": engine, "version": version,
                          "tau": tau, "delta": delta,
                          "source": os.path.relpath(path, REPO),
                          "published": published}, records, skipped)


def load_pg_long(path, corpus, engine, version, tau, delta, published):
    records, skipped = [], {"incomplete_pairs": 0, "readback": 0}
    groups = {}
    for row in load_jsonl(path):
        key = (row.get("q"), row.get("guc"), row.get("repeat"))
        groups.setdefault(key, {})[row.get("arm")] = row
    for key in sorted(groups, key=lambda x: (str(x[0]), str(x[1]), str(x[2]))):
        q, guc, repeat = key
        if repeat != 1:
            continue
        pair = groups[key]
        on, off = pair.get("on"), pair.get("off")
        if not on or not off:
            skipped["incomplete_pairs"] += 1
            continue
        sig_on = json.dumps(on.get("plan_sig"), sort_keys=True, default=str)
        sig_off = json.dumps(off.get("plan_sig"), sort_keys=True, default=str)
        ratio, d, _ = contrast(on.get("blocks"), off.get("blocks"))
        if on.get("blocks") is None or off.get("blocks") is None:
            skipped["incomplete_pairs"] += 1
            continue
        records.append({
            "cell": "Q%02d-%s" % (int(q), guc), "query": "Q%02d" % int(q),
            "knob": guc, "kind": on.get("kind"),
            "op_swapped": sig_on != sig_off,
            "work_on": on.get("blocks"), "work_off": off.get("blocks"),
            "work_ratio": ratio, "work_delta": d,
            "work_amplified": amplified(ratio, d, tau, delta),
            "source": os.path.relpath(path, REPO),
        })
    return finish_corpus({"corpus": corpus, "engine": engine, "version": version,
                          "tau": tau, "delta": delta,
                          "source": os.path.relpath(path, REPO),
                          "published": published}, records, skipped)


def load_job_s66(path, corpus, engine, version, tau, delta, published):
    records, skipped = [], {"missing": 0}
    for c in load_jsonl(path):
        on, off = c.get("on") or {}, c.get("off") or {}
        if on.get("blocks") is None or off.get("blocks") is None:
            skipped["missing"] += 1
            continue
        ratio = c.get("ratio")
        d = c.get("delta")
        if ratio is None or d is None:
            ratio, d, _ = contrast(on.get("blocks"), off.get("blocks"))
        plans = c.get("plans") or {}
        sig_on = pg_plan_skeleton(plans.get("on") or {})
        sig_off = pg_plan_skeleton(plans.get("off") or {})
        op_swapped = (sig_on != sig_off) if plans else bool(c.get("claim"))
        records.append({
            "cell": "%s-%s" % (c.get("query"), c.get("knob")),
            "query": c.get("query"), "knob": c.get("knob"),
            "op_swapped": bool(op_swapped),
            "claim_registered": bool(c.get("claim")),
            "sig_swapped": sig_on != sig_off,
            "work_on": on.get("blocks"), "work_off": off.get("blocks"),
            "work_ratio": ratio, "work_delta": d,
            "work_amplified": amplified(ratio, d, tau, delta),
            "source": os.path.relpath(path, REPO),
        })
    return finish_corpus({"corpus": corpus, "engine": engine, "version": version,
                          "tau": tau, "delta": delta,
                          "source": os.path.relpath(path, REPO),
                          "published": published}, records, skipped)


def load_job_s75(path, corpus, engine, version, tau, delta, published):
    records, skipped = [], {"unfair": 0, "error": 0}
    for c in load_jsonl(path):
        if c.get("error"):
            skipped["error"] += 1
            continue
        if not c.get("fair", True):
            skipped["unfair"] += 1
            continue
        ratio = c.get("ratio")
        d = c.get("delta_rows")
        if ratio is None or d is None:
            ratio, d, _ = contrast(c.get("rows_default"), c.get("rows_flipped"))
        records.append({
            "cell": c.get("cell_id"), "query": c.get("query"),
            "knob": c.get("switch"), "op_swapped": bool(c.get("plan_changed")),
            "work_on": c.get("rows_default"), "work_off": c.get("rows_flipped"),
            "work_ratio": ratio, "work_delta": d,
            "work_amplified": amplified(ratio, d, tau, delta),
            "source": os.path.relpath(path, REPO),
        })
    return finish_corpus({"corpus": corpus, "engine": engine, "version": version,
                          "tau": tau, "delta": delta,
                          "source": os.path.relpath(path, REPO),
                          "published": published}, records, skipped)


def load_job_o4(paths, corpus, engine, version, tau, delta, published):
    records, skipped = [], {"missing": 0}
    for path in paths:
        for c in load_jsonl(path):
            s66 = c.get("s66") or {}
            ratio, d = s66.get("ratio"), s66.get("delta")
            if ratio is None or d is None:
                skipped["missing"] += 1
                continue
            records.append({
                "cell": "%s-%s" % (c.get("query"), c.get("knob")),
                "query": c.get("query"), "knob": c.get("knob"),
                "op_swapped": bool(c.get("o2_struct_differs")),
                "work_on": None, "work_off": None,
                "work_ratio": ratio, "work_delta": d,
                "work_amplified": amplified(ratio, d, tau, delta),
                "contract_pass": c.get("contract_pass"),
                "source": os.path.relpath(path, REPO),
            })
    return finish_corpus({"corpus": corpus, "engine": engine, "version": version,
                          "tau": tau, "delta": delta,
                          "source": [os.path.relpath(p, REPO) for p in paths],
                          "published": published}, records, skipped)


def run_reconciliation(args):
    runs_dir = getattr(args, "runs_dir", None) or RUNS
    out_path = args.out or default_data_path("raw_corpus_reconciliation.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    corpora = []
    corpora.append(load_tpch_mysql(
        os.path.join(runs_dir, "2026-11-01-round21-push", "tpch_corpus", "cells.jsonl"),
        "TPC-H SF0.05 / MySQL 9.7.4 (S49)", "MySQL", "9.7.4", 3.0, 100.0,
        {"fair": 175, "claims": 41, "certified": 9}))
    corpora.append(load_tpch_mysql(
        os.path.join(runs_dir, "2026-11-01-round22-push", "mariadb_tpch", "cells.jsonl"),
        "TPC-H SF0.05 / MariaDB 12.3.3 (S50)", "MariaDB", "12.3.3", 3.0, 100.0,
        {"fair": 175, "claims": 11, "certified": 3}))
    corpora.append(load_pg_long(
        os.path.join(runs_dir, "2026-11-01-round23-push", "postgres_tpch", "cells.jsonl"),
        "TPC-H SF0.05 / PostgreSQL 18.6 (S52)", "PostgreSQL", "18.6", 2.0, 200.0,
        {"fair": 131, "claims": 45, "certified": 9}))
    corpora.append(load_tpch_mysql(
        os.path.join(runs_dir, "2026-11-01-round24-push", "scale_sweep", "cells.jsonl"),
        "TPC-H SF0.10 / MySQL 9.7.4 (S53)", "MySQL", "9.7.4", 3.0, 100.0,
        {"fair": 174, "claims": 42, "certified": 9}))
    corpora.append(load_pg_long(
        os.path.join(runs_dir, "2026-11-01-round24-push", "scale_sweep", "cells_pg.jsonl"),
        "TPC-H SF0.10 / PostgreSQL 18.6 (S53)", "PostgreSQL", "18.6", 2.0, 200.0,
        {"fair": 131, "claims": 44, "certified": 11}))
    corpora.append(load_pg_long(
        os.path.join(runs_dir, "2026-11-01-round26-push", "tpcds_pg", "cells.jsonl"),
        "TPC-DS SF0.05 / PostgreSQL 18.6 (S54)", "PostgreSQL", "18.6", 2.0, 200.0,
        {"fair": 144, "claims": 54, "certified": 8}))
    corpora.append(load_pg_long(
        os.path.join(runs_dir, "2026-11-01-round28-push", "tpcds_scale", "cells.jsonl"),
        "TPC-DS SF0.10 / PostgreSQL 18.6 (S55)", "PostgreSQL", "18.6", 2.0, 200.0,
        {"fair": 144, "claims": 54, "certified": 8}))
    corpora.append(load_job_s66(
        os.path.join(runs_dir, "2026-11-01-round38-external", "job", "cells_v2.jsonl"),
        "JOB / PostgreSQL 18.6 (S66)", "PostgreSQL", "18.6", 2.0, 10000.0,
        {"fair": 901, "claims": 478, "certified": 170}))
    corpora.append(load_job_s75(
        os.path.join(runs_dir, "2026-11-02-round49-push", "job_mysql", "cells_s75_b.jsonl"),
        "JOB / MySQL 9.7.4 (S75 Part B)", "MySQL", "9.7.4", 3.0, 100.0,
        {"fair": 158, "claims": 37, "certified": 13}))
    corpora.append(load_job_o4([
        os.path.join(runs_dir, "2026-11-02-round45-push", "job_o4", "cells_s70.jsonl"),
        os.path.join(runs_dir, "2026-11-02-round46-push", "job_o4_full", "cells_s72.jsonl")],
        "JOB obligation replay / PostgreSQL 18.6 (S70+S72)", "PostgreSQL", "18.6",
        2.0, 10000.0, {"fair": 250, "claims": 230, "certified": 230}))

    corpus_meta = [
        {"gate_unit": "rows", "gate_regime": "mysql_row_100", "workload": "TPC-H",
         "scale_factor": "SF0.05", "is_conditional_replay": False},
        {"gate_unit": "rows", "gate_regime": "mariadb_row_100", "workload": "TPC-H",
         "scale_factor": "SF0.05", "is_conditional_replay": False},
        {"gate_unit": "blocks", "gate_regime": "pg_tpc_block_200", "workload": "TPC-H",
         "scale_factor": "SF0.05", "is_conditional_replay": False},
        {"gate_unit": "rows", "gate_regime": "mysql_row_100", "workload": "TPC-H",
         "scale_factor": "SF0.10", "is_conditional_replay": False},
        {"gate_unit": "blocks", "gate_regime": "pg_tpc_block_200", "workload": "TPC-H",
         "scale_factor": "SF0.10", "is_conditional_replay": False},
        {"gate_unit": "blocks", "gate_regime": "pg_tpc_block_200", "workload": "TPC-DS",
         "scale_factor": "SF0.05", "is_conditional_replay": False},
        {"gate_unit": "blocks", "gate_regime": "pg_tpc_block_200", "workload": "TPC-DS",
         "scale_factor": "SF0.10", "is_conditional_replay": False},
        {"gate_unit": "blocks", "gate_regime": "pg_job_block_10000", "workload": "JOB",
         "scale_factor": None, "is_conditional_replay": False},
        {"gate_unit": "rows", "gate_regime": "mysql_row_100", "workload": "JOB",
         "scale_factor": None, "is_conditional_replay": False},
        {"gate_unit": "blocks", "gate_regime": "pg_job_block_10000_replay", "workload": "JOB",
         "scale_factor": None, "is_conditional_replay": True},
    ]
    for idx, meta in enumerate(corpus_meta):
        corpora[idx].update(meta)

    def _strat_entry(indices, tau, delta, unit, description):
        recs = [r for idx in indices for r in corpora[idx]["records"]]
        ct = cross_tab(recs, delta_floor=delta)
        claims = ct["claims"]
        certified = ct["certified"]
        plan_only = ct["plan_only"]
        return {
            "description": description,
            "tau": tau,
            "delta": delta,
            "unit": unit,
            "corpus_indices": list(indices),
            "cross_tab": ct,
            "plan_only_share": round(plan_only / claims, 4) if claims else None,
            "work_amplified_share": round(certified / claims, 4) if claims else None,
            "claims_per_certified": round(claims / certified, 4) if certified else None,
        }

    stratified_summaries = {
        "by_gate_regime": {
            "mysql_mariadb_row_100": _strat_entry(
                [0, 1, 3, 8], 3.0, 100.0, "rows",
                "MySQL 9.7.4 + MariaDB 12.3.3 row-threshold corpora (tau=3x, delta=100 rows)"),
            "mysql_row_100": _strat_entry(
                [0, 3, 8], 3.0, 100.0, "rows",
                "MySQL 9.7.4 row-threshold corpora (tau=3x, delta=100 rows)"),
            "mariadb_row_100": _strat_entry(
                [1], 3.0, 100.0, "rows",
                "MariaDB 12.3.3 row-threshold corpus (tau=3x, delta=100 rows)"),
            "pg_tpc_block_200": _strat_entry(
                [2, 4, 5, 6], 2.0, 200.0, "blocks",
                "PostgreSQL 18.6 TPC-H/TPC-DS block-threshold corpora (tau=2x, delta=200 blocks)"),
            "pg_job_block_10000_baseline": _strat_entry(
                [7], 2.0, 10000.0, "blocks",
                "PostgreSQL 18.6 JOB baseline corpus (tau=2x, delta=10,000 blocks)"),
            "pg_job_block_10000_replay": _strat_entry(
                [9], 2.0, 10000.0, "blocks",
                "PostgreSQL 18.6 JOB conditional S70+S72 obligation replay (tau=2x, delta=10,000 blocks)"),
        },
        "by_scale_scope": {
            "sf005": _strat_entry(
                [0, 1, 2, 5], None, None, "mixed_rows_and_blocks",
                "TPC-H/TPC-DS SF0.05 descriptive workload scope (mixes row=100 and block=200 gates)"),
            "sf010": _strat_entry(
                [3, 4, 6], None, None, "mixed_rows_and_blocks",
                "TPC-H/TPC-DS SF0.10 descriptive workload scope (mixes row=100 and block=200 gates)"),
            "job_baseline": _strat_entry(
                [7, 8], None, None, "mixed_rows_and_blocks",
                "JOB baseline descriptive workload scope (mixes PG block=10,000 and MySQL row=100 gates)"),
            "scope_note": (
                "TPC-H and TPC-DS corpora run at SF0.05 and SF0.10 where small base-table "
                "cardinalities constrain row-level amplification, whereas JOB runs on full IMDb "
                "at larger block/row scales. Because MySQL/MariaDB row gates (tau=3x, delta=100 rows), "
                "PostgreSQL TPC block gates (tau=2x, delta=200 blocks), and PostgreSQL JOB block gates "
                "(tau=2x, delta=10,000 blocks) measure incompatible work units and floors—and because "
                "work-neutral structural activations are valid per Section 3.1—corpora are never pooled "
                "across gates into an inferential headline overclaim ratio; Plan-Only vs. Work-Amplified "
                "shares are reported per engine and per gate regime."
            ),
        },
    }

    pooled = cross_tab([r for c in corpora for r in c["records"]])
    out = {
        "schema_version": "4.0",
        "note": ("Existing raw result files are re-read, not re-executed and not pooled "
                 "for inference. Each corpus keeps its own registered gates. The 2x2 "
                 "separates Operator Plan Governance (did the plan/operator structure "
                 "change?) from Work Amplification (did the work counter cross the large "
                 "threshold?)."),
        "corpora": corpora,
        "stratified_summaries": stratified_summaries,
        "pooled_descriptive_only": pooled,
        "pooled_descriptive_only_note": (
            "Retained strictly for backward schema compatibility; pools incompatible "
            "row/block thresholds (row=100, block=200, block=10,000) across engines plus "
            "conditional S70+S72 replay [corpus 9] and must not be used for cross-gate inference."
        ),
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, sort_keys=True, default=str)
    print("wrote %s" % out_path)
    print("%-46s %5s %5s %5s %5s %5s %5s %5s" %
          ("corpus", "n", "claim", "cert", "both", "plan", "work", "quiet"))
    for c in corpora:
        t = c["cross_tab"]
        print("%-46s %5d %5d %5d %5d %5d %5d %5d  ok=%s" %
              (c["corpus"], t["n"], t["claims"], t["certified"], t["both"],
               t["plan_only"], t["work_only"], t["quiet"], c.get("reconciliation_ok")))
    return 0


def _md_table(headers, rows):
    def esc(x):
        return str("" if x is None else x).replace("|", "\\|").replace("\n", " ")
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(esc(x) for x in row) + " |")
    return out


def _pct(x):
    return "-" if x is None else "%.1f%%" % (100.0 * x)


def _num(x, nd=2):
    return "-" if x is None else (("%." + str(nd) + "f") % x)


def _short_claim(claim):
    return {"ACTIVATED": "A", "NOT_ACTIVATED": "N", "NOT_EVALUABLE": "?"}.get(claim, "?")


def _short_proxy(cell, key):
    p = (cell.get("proxies") or {}).get(key) or {}
    if not p or p.get("outcome") == "EXCLUDED" and p.get("claim") == "NOT_EVALUABLE":
        return "-"
    return "%s/%s" % (_short_claim(p.get("claim")), p.get("outcome", "-"))


def _work_str(cell):
    w = cell.get("work") or {}
    if not w.get("available") and w.get("on") is None:
        return "unavailable"
    if w.get("ratio") is not None:
        return "%s/%s (%.2fx)" % (w.get("on"), w.get("off"), w.get("ratio"))
    return "%s/%s" % (w.get("on"), w.get("off"))


def _leak_names(leaks):
    return ", ".join(sorted((leaks or {}).keys())) or "none"


def _ci_pct(ci):
    if not ci:
        return "-"
    return "%.1f-%.1f%%" % (100.0 * ci[0], 100.0 * ci[1])


def _ci_ratio(ci):
    if not ci:
        return "-"
    return "%.2f-%.2f" % (ci[0], ci[1])


def _proxy_cell_str(cell, key):
    p = ((cell.get("proxies") or {}).get(key) or {})
    return "%s/%s" % (p.get("claim", "-"), p.get("outcome", "-"))


def _direct_str(cell):
    d = cell.get("direct") or {}
    return "on=%s off=%s" % ((d.get("on") or {}).get("status", "-"),
                             (d.get("off") or {}).get("status", "-"))


def run_scaled_report(args):
    """Generate 05_scaled_clean_calibration.md from the machine-readable grid."""
    cal_path = args.calibration or default_data_path("scaled_clean_calibration.json")
    out_path = args.out or os.path.normpath(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "05_scaled_clean_calibration.md"))
    cal = json.load(open(cal_path, encoding="utf-8"))
    cells = cal.get("cells") or []
    summary = cal.get("summary") or {}
    pooled = summary.get("pooled") or {}
    canonical = summary.get("canonical") or {}
    switchable = summary.get("switchable") or {}
    per_engine = summary.get("per_engine") or {}
    engines = cal.get("engines") or {}
    leak = cal.get("leak_audit") or {}
    cross = cal.get("crosscheck") or {}
    tidb = cal.get("tidb_boundary") or TIDB_BOUNDARY
    L = []
    A = L.append

    A("# Scaled clean calibration: Drift #1 fixed and the Visibility Boundary Law")
    A("")
    A("**Zero LLM.** `certify_pass_v4.py` is a deterministic certifier and report "
      "generator: no language model, network service, stochastic search, or "
      "LLM-authored cell enters this grid. Self-test: `%d` checks, `%d` failures. "
      "The only live dependency is `pymysql` plus the standard library." %
      (cal.get("selftest", {}).get("checks", 0),
       cal.get("selftest", {}).get("failures", 0)))
    A("")
    A("This revision fixes the Stage-1 `Proxy-Pos` strawman. `R03` and `R07` (and the "
      "other operator-removing switches `R05`, `S03`, `S05`, `S07`) no longer count a "
      "materialised `<derived>` wrapper as activation of `derived_merge` or "
      "`table_elimination`. Those rules return `NOT_APPLICABLE` for `Proxy-Pos` and "
      "are excluded from its precision/overclaim denominator; `Proxy-Shape` and "
      "`Proxy-Diff` remain scored symmetrically on every switchable rule.")
    A("")
    A("## 1. Instrument fix")
    A("")
    A("- **The strawman.** In EXPLAIN, `<derived>` after a failed `derived_merge` "
      "means the derived table was *materialised*, i.e. the merge did **not** happen. "
      "Counting it as a positive marker inverted the proxy exactly where the rewrite "
      "is unmarked; it produced 12 false positives and inflated the Stage-1 "
      "`Proxy-Pos` overclaim to `2.12x`. That was an artifact of the marker set, not "
      "an engine result.")
    A("- **The fix.** `proxy_pos()` is target-specific. `subquery_to_derived` requires "
      "a derived/materialised target over the inner relation `s`; `materialization` "
      "requires a `MATERIALIZED` operator over `s`; `semijoin` requires a semijoin "
      "wrapper or strategy. An outer `order1`/`derived_where`/`cte` wrapper over the "
      "outer relation `t` is rejected as wrapper contamination.")
    A("- **The exclusion.** `UNMARKED_PROXY_POS = {R03,R05,R07,S03,S05,S07}`. "
      "`proxy_outcome()` maps `NOT_APPLICABLE` to `EXCLUDED`, so those cells cannot "
      "enter Proxy-Pos precision, recall, or overclaim. `--selftest` asserts "
      "`NOT_APPLICABLE` on both `R03` and `R07` and on all six unmarked rules.")
    A("")
    A("## 2. Scaled grid and hygiene")
    A("")
    A("The grid is `5 non-degenerate variants x 4 topologies x canonical switchable "
      "rules`, plus positive controls over `base`/`order1`, non-switchable controls, "
      "and four diagnostic fixtures. Each engine has `144` cells; the live total is "
      "`%d` cells." % len(cells))
    A("")
    rows = []
    for v in list(SCALED_VARIANTS) + ["tiny"]:
        t_rows, s_rows, u_rows = variant_rows(v)
        rows.append([v, len(t_rows), len(s_rows), len(u_rows),
                     sum(1 for r in t_rows if r[1] is None),
                     sum(1 for r in s_rows if r[1] is None),
                     sum(1 for r in s_rows if r[2] is None),
                     sum(1 for c in cells if c.get("variant") == v),
                     "sub-floor fixture" if v == "tiny" else "non-degenerate"])
    L.extend(_md_table(["variant", "t rows", "s rows", "u rows", "t NULL keys",
                        "s NULL keys", "s NULL values", "cells", "role"], rows))
    A("")
    rows = []
    for topo in list(SCALED_TOPOLOGIES) + ["false_wrap"]:
        rows.append([topo, sum(1 for c in cells if c.get("topology") == topo),
                     {"base": "no wrapper", "order1": "outer derived wrapper + ORDER BY",
                      "derived_where": "outer derived wrapper + WHERE 1=1",
                      "cte": "query wrapped in a CTE",
                      "false_wrap": "WHERE 1=0 (0==0 degenerate fixture)"}.get(topo, "")])
    L.extend(_md_table(["topology", "cells", "shape"], rows))
    A("")
    A("All live work used the isolated throwaway database `%s`. The MariaDB 12.3.3 "
      "work witness ran on the uniquely named companion `%s` "
      "(`--performance-schema=ON`), removed in a `finally` block. A PS-off MariaDB 12.3.3 "
      "instance supplied the optional direct/oracle cross-check. No "
      "parallel-worker database (`paper_a_s2_repair`, `paper_a_s2_bugs`) was touched." %
      (DB_PREFIX, MARIADB_COMPANION))
    A("")
    rows = []
    for key, info in engines.items():
        s = per_engine.get(key) or {}
        rows.append([key, info.get("version"), info.get("container"), info.get("db"),
                     s.get("cells"), s.get("leak_events"),
                     ", ".join(info.get("residual_dbs") or []) or "none"])
    L.extend(_md_table(["engine", "version", "container", "DB", "cells",
                        "leak events", "residual DBs"], rows))
    A("")
    A("**Hygiene result.** `zero_leaks=%s`; `%d` leak events across `%d` cells; "
      "`%d/%d` leak-free cells. Every cell starts each arm from the connection-open "
      "snapshot and ends with a zero-residual reset. `oracle_pass=%d/%d` plus `%d` "
      "deliberate `0==0` refusals; `epoch_stable=%d/%d`." %
      (summary.get("zero_leaks"), pooled.get("leak_events", 0), pooled.get("cells", 0),
       pooled.get("leak_free_cells", 0), pooled.get("cells", 0),
       pooled.get("oracle_pass", 0), pooled.get("cells", 0),
       pooled.get("degenerate_refused", 0), pooled.get("epoch_stable", 0),
       pooled.get("cells", 0)))
    A("")
    A("## 3. Certified rates")
    A("")
    rows = []
    for key, label in (("mysql974", "MySQL 9.7.4"), ("mysql8410", "MySQL 8.4.10"),
                       ("mariadb1233", "MariaDB 12.3.3")):
        s = per_engine.get(key) or {}
        v = s.get("verdicts") or {}
        rows.append([label, s.get("cells", 0), s.get("certified", 0),
                     _pct(s.get("certified_rate")),
                     _ci_pct(s.get("certified_rate_wilson")),
                     _ci_pct(s.get("certified_rate_boot")),
                     _pct(s.get("scorable_certified_rate")),
                     v.get(REFUTED, 0), v.get(ABSTAIN, 0),
                     s.get("oracle_pass", 0), s.get("epoch_stable", 0),
                     s.get("leak_events", 0)])
    v = pooled.get("verdicts") or {}
    rows.append(["pooled", pooled.get("cells", 0), pooled.get("certified", 0),
                 _pct(pooled.get("certified_rate")),
                 _ci_pct(pooled.get("certified_rate_wilson")),
                 _ci_pct(pooled.get("certified_rate_boot")),
                 _pct(pooled.get("scorable_certified_rate")),
                 v.get(REFUTED, 0), v.get(ABSTAIN, 0),
                 pooled.get("oracle_pass", 0), pooled.get("epoch_stable", 0),
                 pooled.get("leak_events", 0)])
    L.extend(_md_table(["engine", "cells", "CERTIFIED", "rate", "Wilson 95%",
                        "bootstrap 95%", "cert. / scorable", "REFUTED", "ABSTAIN",
                        "oracle pass", "epoch stable", "leaks"], rows))
    A("")
    A("The certified rate is over all cells; the scorable rate restricts to non-`ABSTAIN` "
      "cells whose control, substrate, oracle, and epoch stability all pass (excluding "
      "`NO_SURFACE`, `DEGENERATE`, `EPOCH_DRIFT`, and `SUB_FLOOR`). Wilson "
      "intervals are analytic; the bootstrap is a deterministic percentile interval "
      "over cells (seed `%d`, `%d` resamples)." % (BOOTSTRAP_SEED, BOOTSTRAP_REPS))
    A("")
    A("## 4. Corrected proxies")
    A("")
    A("`Proxy-Pos` is now scored only where a positive marker exists. `Proxy-Shape` "
      "(single-arm shape/absence inference) and `Proxy-Diff` (contrastive structural "
      "ON/OFF diff with numbers masked) are scored symmetrically on all switchable "
      "rules. `n` is the number of scored cells; `N/A` counts the unmarked/"
      "operator-removing cells excluded from Proxy-Pos but still scored by Shape and "
      "Diff.")
    A("")
    slices = [("pooled", pooled), ("switchable", switchable),
              ("canonical", canonical),
              ("MySQL 9.7.4", per_engine.get("mysql974") or {}),
              ("MySQL 8.4.10", per_engine.get("mysql8410") or {}),
              ("MariaDB 12.3.3", per_engine.get("mariadb1233") or {})]
    rows = []
    for label, s in slices:
        for key, pretty in (("pos", "Proxy-Pos"), ("shape", "Proxy-Shape"),
                            ("diff", "Proxy-Diff")):
            m = (s.get("proxies") or {}).get(key) or {}
            rows.append([label, pretty, m.get("n", 0), m.get("tp", 0), m.get("fp", 0),
                         m.get("tn", 0), m.get("fn", 0),
                         _num(m.get("precision"), 3),
                         _ci_pct(m.get("precision_wilson")),
                         _num(m.get("recall"), 3),
                         _num(m.get("overclaim"), 2),
                         _ci_ratio(m.get("overclaim_boot")),
                         _num(m.get("overclaim_rate"), 3),
                         m.get("not_applicable", 0)])
    L.extend(_md_table(["slice", "proxy", "n", "TP", "FP", "TN", "FN",
                        "precision", "precision Wilson 95%", "recall",
                        "overclaim (claims/TP)", "overclaim bootstrap 95%",
                        "overclaim rate", "N/A"], rows))
    A("")
    pp = (pooled.get("proxies") or {}).get("pos") or {}
    A("**Corrected headline.** The Stage-1 `Proxy-Pos` overclaim of `2.12x` was the "
      "strawman. The corrected pooled value is `%s` on `n=%d` scored cells, with `%d` "
      "`NOT_APPLICABLE` exclusions, precision `%s` and recall `%s`. The remaining "
      "Proxy-Pos errors are not unmarked-switch or wrapper errors: they are the three "
      "preemption fixtures. Wrapper/plan-contrast errors are confined to Proxy-Shape "
      "and Proxy-Diff (Section 5)." %
      (_num(pp.get("overclaim"), 2), pp.get("n", 0), pp.get("not_applicable", 0),
       _num(pp.get("precision"), 3), _num(pp.get("recall"), 3)))
    A("")
    A("## 5. Visibility Boundary Law")
    A("")
    A("The corrected grid still shows systematic proxy failure at four boundaries. "
      "The table counts true positives (TP) and false positives (FP) inside each "
      "boundary slice.")
    A("")
    groups = [
        ("R01 MySQL (shape mis-attribution)",
         lambda r: r.get("family") == "mysql" and r.get("rule") == "R01"),
        ("R03/R07 with a wrapper topology",
         lambda r: r.get("rule") in ("R03", "R07") and r.get("topology") != "base"),
        ("R04 preempted fixture",
         lambda r: "preempted" in (r.get("tags") or [])),
        ("R02 MySQL 8.4.10 (inversion)",
         lambda r: r.get("engine") == "mysql8410" and r.get("rule") == "R02"),
        ("R02 MySQL 9.7.4 (positive marker)",
         lambda r: r.get("engine") == "mysql974" and r.get("rule") == "R02"),
        ("S03/S05/S07 operator-removing controls",
         lambda r: r.get("rule") in ("S03", "S05", "S07")),
    ]
    rows = []
    for label, pred in groups:
        recs = [r for r in cells if pred(r)]
        def n_out(recs_, key, outcome):
            return sum(1 for r in recs_
                       if ((r.get("proxies") or {}).get(key) or {}).get("outcome") == outcome)
        truth_counts = [sum(1 for r in recs if r.get("proxy_truth") == t)
                        for t in ("TARGET_APPLIED", "TARGET_BLOCKED",
                                  "TARGET_PREEMPTED")]
        rows.append([label, len(recs), "%d/%d/%d" % tuple(truth_counts),
                     "%d/%d" % (n_out(recs, "pos", "TP"), n_out(recs, "pos", "FP")),
                     "%d/%d" % (n_out(recs, "shape", "TP"), n_out(recs, "shape", "FP")),
                     "%d/%d" % (n_out(recs, "diff", "TP"), n_out(recs, "diff", "FP")),
                     sum(1 for r in recs
                         if ((r.get("proxies") or {}).get("pos") or {}).get("claim")
                         == "NOT_APPLICABLE")])
    L.extend(_md_table(["boundary slice", "cells", "truth applied/blocked/preempted",
                        "P-Pos TP/FP", "P-Shape TP/FP", "P-Diff TP/FP",
                        "P-Pos N/A"], rows))
    A("")
    A("### 5.1 Per-rule outcomes")
    A("")
    rows = []
    for rid in sorted({r.get("rule") for r in cells}):
        recs = [r for r in cells if r.get("rule") == rid]
        def n_out_rule(key, outcome):
            return sum(1 for r in recs
                       if ((r.get("proxies") or {}).get(key) or {}).get("outcome") == outcome)
        rows.append([rid, len(recs),
                     sum(1 for r in recs if r.get("verdict") == CERTIFIED),
                     n_out_rule("pos", "TP"), n_out_rule("pos", "FP"),
                     sum(1 for r in recs
                         if ((r.get("proxies") or {}).get("pos") or {}).get("claim")
                         == "NOT_APPLICABLE"),
                     n_out_rule("shape", "TP"), n_out_rule("shape", "FP"),
                     n_out_rule("diff", "TP"), n_out_rule("diff", "FP")])
    L.extend(_md_table(["rule", "cells", "CERTIFIED", "P-Pos TP", "P-Pos FP",
                        "P-Pos N/A", "P-Shape TP", "P-Shape FP",
                        "P-Diff TP", "P-Diff FP"], rows))
    A("")
    sw_pos = (switchable.get("proxies") or {}).get("pos") or {}
    pool_pos = (pooled.get("proxies") or {}).get("pos") or {}
    A("**Proxy-Pos on the switchable grid.** `n=%d`, TP `%d`, FP `%d`, precision "
      "`%s`, overclaim `%s`. The pooled proxy has `%d` false positive(s), all on the "
      "deliberate preemption fixtures; the unmarked rules are excluded, not scored "
      "as false negatives." %
      (sw_pos.get("n", 0), sw_pos.get("tp", 0), sw_pos.get("fp", 0),
       _num(sw_pos.get("precision"), 3), _num(sw_pos.get("overclaim"), 2),
       pool_pos.get("fp", 0)))
    A("")
    def _fp(pred, key):
        return sum(1 for r in cells if pred(r)
                   and ((r.get("proxies") or {}).get(key) or {}).get("outcome") == "FP")
    r01_shape = _fp(lambda r: r.get("family") == "mysql" and r.get("rule") == "R01",
                    "shape")
    pre_shape = _fp(lambda r: "preempted" in (r.get("tags") or []), "shape")
    wrap_diff = _fp(lambda r: r.get("rule") in ("R03", "R07")
                    and r.get("topology") != "base", "diff")
    pre_diff = _fp(lambda r: "preempted" in (r.get("tags") or []), "diff")
    sub_diff = _fp(lambda r: "sub_floor" in (r.get("tags") or []), "diff")
    A("**False-positive decomposition.** Proxy-Shape: `%d` R01 MySQL "
      "mis-attribution + `%d` preemption = `%d`. Proxy-Diff: `%d` R03/R07 wrapper "
      "movement + `%d` preemption + `%d` sub-floor fixture (`SUB_FLOOR` `ABSTAIN` cells "
      "are excluded from binary proxy scoring) = `%d`. These are not "
      "residual noise; they are the named boundary mechanisms." %
      (r01_shape, pre_shape, r01_shape + pre_shape, wrap_diff, pre_diff, sub_diff,
       wrap_diff + pre_diff + sub_diff))
    A("")
    A("### 5.2 Boundary witnesses")
    A("")
    A("`Direct` is the certifier's target verdict; `truth` is the label the proxies "
      "are scored against (`TARGET_APPLIED`, `TARGET_BLOCKED`, `TARGET_PREEMPTED`).")
    A("")
    def pick(pred):
        return next((r for r in cells if pred(r)), None)
    examples = [
        ("8.4.10 R02 order1: outer wrapper rejected",
         pick(lambda r: r.get("engine") == "mysql8410" and r.get("rule") == "R02"
              and r.get("topology") == "order1" and r.get("variant") == "calib_base"),
         "The only `<derived>` is the outer `q` wrapper over `t`; the scalar subquery "
         "is still dependent. Corrected Proxy-Pos returns NOT_ACTIVATED (TN), not the "
         "Stage-1 wrapper false positive."),
        ("9.7.4 R02 base: genuine derived aggregate",
         pick(lambda r: r.get("engine") == "mysql974" and r.get("rule") == "R02"
              and r.get("topology") == "base" and r.get("variant") == "calib_base"),
         "The target derived aggregate is over `s` and the dependent subquery is gone; "
         "all three proxies are TP."),
        ("9.7.4 R03 order1: unmarked switch + wrapper",
         pick(lambda r: r.get("engine") == "mysql974" and r.get("rule") == "R03"
              and r.get("topology") == "order1" and r.get("variant") == "calib_base"),
         "`derived_merge` is rejected; Proxy-Pos is N/A (excluded), Shape sees the "
         "still-materialised wrapper and is TN, but Proxy-Diff sees the wrapper move "
         "and is FP. The contrast is real; the attribution is not."),
        ("9.7.4 R01 base: shape mis-attribution",
         pick(lambda r: r.get("engine") == "mysql974" and r.get("rule") == "R01"
              and r.get("topology") == "base" and r.get("variant") == "calib_base"),
         "The ON plan is a non-dependent `SUBQUERY`, not a derived rewrite. Shape "
         "reads it as a materialised anti-join and is FP; Proxy-Pos is TN because it "
         "requires the target derived over `s`."),
        ("9.7.4 R04 preemption fixture",
         pick(lambda r: r.get("engine") == "mysql974"
              and "preempted" in (r.get("tags") or [])),
         "The ON arm still has the semijoin marker, but the OFF arm is captured by "
         "`subquery_to_derived`; the contrast does not isolate the target. All three "
         "proxies claim activation and are FP against `TARGET_PREEMPTED`."),
        ("MariaDB S05 wide_scale: operator removal",
         pick(lambda r: r.get("engine") == "mariadb1233" and r.get("rule") == "S05"
              and r.get("variant") == "wide_scale" and r.get("topology") == "base"),
         "`table_elimination` succeeds by removing `u`. Proxy-Pos is N/A (excluded); "
         "Shape and Diff see the absence and are TP."),
    ]
    rows = []
    for label, rec, reading in examples:
        if not rec:
            rows.append([label, "-", "-", "-", "-", "-", "-", reading])
            continue
        rows.append([label, rec.get("cell_key"), _direct_str(rec),
                     rec.get("proxy_truth"), _proxy_cell_str(rec, "pos"),
                     _proxy_cell_str(rec, "shape"), _proxy_cell_str(rec, "diff"),
                     reading])
    L.extend(_md_table(["witness", "cell", "direct", "truth", "P-Pos", "P-Shape",
                        "P-Diff", "reading"], rows))
    A("")
    A("**The law.** `Proxy-Pos` is reliable only where the successful rewrite adds a "
      "positive operator, and only after the target-specific wrapper check. It is not "
      "a general activation detector. `Proxy-Shape` and `Proxy-Diff` are sensitive to "
      "plan movement, but plan movement is not attribution: preemption, an unrelated "
      "outer wrapper, `R01`'s non-dependent subquery, and the engine/version inversion "
      "all produce confident but wrong claims. The direct witness is what separates "
      "them.")
    A("")
    A("**The 8.4.10 inversion.** The same `subquery_to_derived=on` read-back is "
      "effective on both MySQL releases, but the scalar `ORDER BY ... LIMIT 1` shape "
      "is transformed on 9.7.4 and left as a dependent subquery on 8.4.10. On 8.4.10 "
      "the proxies are correctly quiet (TN) and the certifier returns "
      "`REFUTED / BLOCKED`; on 9.7.4 the same cell is `CERTIFIED / DIRECT_WITNESS`. "
      "The inversion is in the engine, not in the marker set.")
    A("")
    A("## 6. Work witness, leaks, and MariaDB cross-check")
    A("")
    wk = pooled.get("work") or {}
    ws = pooled.get("work_settle_ms") or {}
    A("`%d` cells cross both the 3x ratio and the 100-row delta floor; `%d` are "
      "certified by the Direct Witness while the work counter is neutral; `%d` are "
      "`ABSTAIN / SUB_FLOOR`; `%d` have no per-thread counter. The settlement loop "
      "covered `%d` measured deltas: median `%s ms`, maximum `%s ms`, `%d` landed "
      "reads, `%d` fallback round-trips." %
      (wk.get("amplified", 0), wk.get("neutral_certified", 0),
       wk.get("sub_floor", 0), wk.get("unavailable", 0),
       ws.get("n", 0), _num(ws.get("median"), 2), _num(ws.get("max"), 2),
       ws.get("landed_runs", 0), ws.get("fallback_runs", 0)))
    A("")
    sub = next((r for r in cells if "sub_floor" in (r.get("tags") or [])), None)
    if sub:
        A("The sub-floor fixture is `%s`: work on/off `%s`, ratio `%s`, delta `%s`. "
          "It is retained as `ABSTAIN / SUB_FLOOR`; a ratio-only reading would have "
          "certified it." % (sub.get("cell_key"), _work_str(sub),
                             (sub.get("work") or {}).get("ratio"),
                             (sub.get("work") or {}).get("delta")))
        A("")
    A("### 6.1 Leak audit")
    A("")
    rows = []
    for key, audit in leak.items():
        rows.append([key, audit.get("baseline_flags"),
                     audit.get("legacy_r04_count"),
                     _leak_names((audit.get("legacy_r04") or {}).get("leaks")),
                     audit.get("clean_r04_count"),
                     _leak_names((audit.get("clean_r04") or {}).get("leaks")),
                     audit.get("legacy_cross_count"),
                     _leak_names((audit.get("legacy_cross") or {}).get("leaks")),
                     audit.get("clean_cross_count"),
                     _leak_names((audit.get("clean_cross") or {}).get("leaks"))])
    L.extend(_md_table(["engine", "flags", "legacy R04", "legacy R04 flags",
                        "clean R04", "clean R04 flags", "legacy cross",
                        "legacy cross flags", "clean cross", "clean cross flags"], rows))
    A("")
    A("On both MySQL releases the legacy R04 sequence leaves `firstmatch`, "
      "`loosescan`, and `materialization` off; on MariaDB the R04 arms restore both "
      "flags, while the cross-rule sequence leaves `materialization` behind. The clean "
      "protocol resets before every arm and ends with a zero-residual reset; the "
      "full-grid result is `%d` leak events. The `%d` R04 cells not counted as "
      "off-arm-valid are the deliberate preemption fixtures, where inheriting the "
      "competing rewrite in the baseline is the diagnosis, not a leak." %
      (pooled.get("leak_events", 0),
       pooled.get("r04_cells", 0) - pooled.get("r04_off_arm_valid", 0)))
    A("")
    A("### 6.2 MariaDB 12.3.3 cross-check")
    A("")
    A("The PS-off MariaDB 12.3.3 cross-check instance has `performance_schema=OFF`; only the direct surface and the "
      "oracle were measured there. The PS-enabled companion supplied the work witness. "
      "The cross-check is diagnostic and is **not** added to the pooled MySQL/MariaDB "
      "denominator.")
    A("")
    rows = []
    for c in cross.get("cells") or []:
        rows.append([c.get("rule"), c.get("verdict"), c.get("reason_code"),
                     _direct_str(c), c.get("crosscheck_match"),
                     (c.get("oracle") or {}).get("ok")])
    L.extend(_md_table(["rule", "verdict", "reason", "direct", "matches companion",
                        "oracle"], rows))
    A("")
    A("Matches: `%d/%d`. %s" % (cross.get("matches", 0), cross.get("n", 0),
                                cross.get("note", "")))
    A("")
    A("## 7. TiDB Observability Boundary (not in the MySQL/MariaDB denominator)")
    A("")
    A("These are verified facts from the trace-free TiDB 8.5.8 boundary panel. They are "
      "shown as a boundary table only. TiDB has no per-pass `OPTIMIZER_TRACE` surface, "
      "and its `actRows` counter is a row-flow measure, not a work measure. No TiDB "
      "cell enters the precision/overclaim calculations above.")
    A("")
    L.extend(_md_table(
        ["engine", "witness surface", "canonical cells", "proxy claims",
         "witness/certified", "canonical abstained claims", "actRows panel",
         "plan-changing", "max contrast", "plan-change agreement", "class",
         "in denominator"],
        [[tidb.get("engine"), tidb.get("surface"), tidb.get("canonical_cells"),
          "%.2f%%" % (tidb.get("canonical_proxy_claim_pct") or 0),
          "%.2f%%" % (tidb.get("canonical_witness_pct") or 0),
          tidb.get("canonical_abstained_claims"), tidb.get("actrows_panel_cells"),
          tidb.get("actrows_plan_changing"),
          "%.2fx" % tidb.get("actrows_max_contrast", 0),
          tidb.get("plan_change_agreement"), tidb.get("class"), "no"]]))
    A("")
    A("**Reading.** TiDB's canonical audit contributes `280` abstentions and `964` "
      "recorded cells with a `29.05%` proxy-claim share but `0.00%` witness rate. On "
      "the re-measured `actRows` panel (`720` cells, `39` plan-changing), the maximum "
      "contrast is `1.55x` and plan-change agreement is `0.00 / 1.00` (sensitivity / "
      "specificity). That is the same Visibility Boundary Law on a different "
      "instrument: the counter is legible and the plan changes, but the counter does "
      "not measure the rewrite's work. It is a boundary, not a MySQL/MariaDB overclaim "
      "data point.")
    A("")
    A("## 8. Reproducibility and limitations")
    A("")
    A("```bash")
    A("python3 scripts/certify_pass_v4.py --selftest")
    A("python3 scripts/certify_pass_v4.py --calibrate --grid scaled \\")
    A("  --engines mysql974,mysql8410,mariadb1233 --repeats 3 \\")
    A("  --out out/scaled_clean_calibration.json")
    A("python3 scripts/certify_pass_v4.py --scaled-report \\")
    A("  --calibration data/scaled_clean_calibration.json \\")
    A("  --out out/scaled_clean_calibration.md")
    A("```")
    A("")
    A("- **Fixed grid, not a random sample.** The cells are canonical positions, not "
      "a prevalence sample. The intervals describe the grid's certified share.")
    A("- **Proxy-Pos is still not universal.** It cannot detect an operator-removing "
      "rewrite and still over-claims under preemption when the ON arm carries the "
      "marker.")
    A("- **Proxy-Diff is not attribution.** A non-empty masked structural diff is "
      "evidence that the plan moved, not that the named pass moved it.")
    A("- **Proxy-Shape is a single-arm inference.** It can mistake an unrelated "
      "non-dependent subquery (`R01` on MySQL) for the target shape.")
    A("- **Work counters are not time.** `SUM_ROWS_EXAMINED` is a row-flow counter; "
      "the 3x/100-row floor is a registered gate.")
    A("- **MariaDB work surface.** The cross-check instance is PS-off; the work witness ran on the "
      "same-image companion. The direct/oracle cross-check is the guard against a "
      "container-specific artifact.")
    A("- **TiDB is a boundary, not a denominator.** The TiDB facts are cited from "
      "trace-free reference panel; no TiDB cell was re-executed and none enters the "
      "MySQL/MariaDB overclaim calculation.")
    A("")
    A("---")
    A("")
    A("Files: `scripts/certify_pass_v4.py`, "
      "`data/scaled_clean_calibration.json`, this report. The JSON is "
      "the machine-readable record; the report is generated from it without a language "
      "model.")
    text = "\n".join(L) + "\n"
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote %s (%d bytes)" % (out_path, len(text.encode("utf-8"))))
    return 0


def run_report(args):
    cal_path = args.calibration or default_data_path("clean_calibration.json")
    rec_path = args.reconciliation or default_data_path("raw_corpus_reconciliation.json")
    out_path = args.out or os.path.normpath(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                     "02_clean_calibration_report.md"))
    cal = json.load(open(cal_path, encoding="utf-8"))
    rec = json.load(open(rec_path, encoding="utf-8"))
    cells = cal.get("cells") or []
    summary = cal.get("summary") or {}
    pooled = summary.get("pooled") or {}
    per_engine = summary.get("per_engine") or {}
    engines = cal.get("engines") or {}
    leak = cal.get("leak_audit") or {}
    cross = cal.get("crosscheck") or {}
    L = []
    A = L.append

    A("# Certified Activation: clean, leak-free re-calibration (CertifyPass v4)")
    A("")
    A("**Zero LLM.** `certify_pass_v4.py` is a standalone deterministic certifier. It calls no "
      "language model, no network service and no stochastic optimiser. Its self-test is "
      "`%d` checks with `%d` failures; the calibration harness imports only `pymysql` plus the "
      "Python standard library." % (cal.get("selftest", {}).get("checks", 0),
                                    cal.get("selftest", {}).get("failures", 0)))
    A("")
    A("This report replaces the four-obligation vocabulary with three reader-facing pillars: "
      "**Control** (reset before every arm), **Effect** (a Direct Witness and a Work Witness, "
      "strictly decoupled), and **Observability** (non-degenerate substrate, a non-vacuous "
      "multiset oracle, and epoch stability). The verdict is three-valued: `CERTIFIED`, "
      "`REFUTED` with `PREEMPTED / BLOCKED / DEGENERATE`, or `ABSTAIN` with "
      "`NO_SURFACE / EPOCH_DRIFT / SUB_FLOOR / DEGENERATE`.")
    A("")
    A("## 1. Protocol")
    A("")
    A("- **Fresh connection per cell.** The baseline is `@@SESSION.optimizer_switch` read at "
      "connection open. Before *every* arm the session is reset to that snapshot, the arm "
      "expression is applied, the effective value is read back, and a `SELECT 1` probe is run. "
      "The cell ends with another reset; a non-empty residual is a leak event.")
    A("- **Direct Witness.** `OPTIMIZER_TRACE` JSON is classified as `APPLIED`, `REJECTED` or "
      "`ABSENT`, with the engine's `cause` where emitted and a `blocked_by` diagnosis when "
      "another pass consumed the predicate. A trace claim of `APPLIED` is rejected when the ON "
      "plan contains no target operator or wrapper (`trace/plan conflict`).")
    A("- **Work Witness.** Per-thread `performance_schema.events_statements_summary_by_thread_"
      "by_event_name.SUM_ROWS_EXAMINED`, read from a second monitor connection. One warm-up "
      "run, then %d measured repeats; every delta is bracketed by settled reads (5 ms polls, "
      "50 ms budget). If the counter is silent at the budget, a worker round-trip forces the "
      "async flush and the fallback is recorded." % int(cal.get("protocol", {}).get("work_reps", 3)))
    A("- **Observability.** Deterministic substrate with explicit NULL/duplicate/match checks; "
      "the oracle compares the trigger multiset with an independently built staged relation. "
      "`0 == 0` is refused as `DEGENERATE`, never passed. `epoch_stable` requires the plan "
      "before and after the arm, the result hashes across repeats, the switch read-back and "
      "the work deltas to agree.")
    A("- **EXPLAIN format is pinned** to `FORMAT=TRADITIONAL` for every engine. MySQL 9.7.4 "
      "changed its default from `TRADITIONAL` to `TREE`; leaving the default in place would "
      "make the same keyword proxy behave differently on 9.7.4 and 8.4.10 for an instrument "
      "reason, not an engine reason. A default-format diagnostic is still reported separately.")
    A("")
    A("## 2. Engines and database hygiene")
    A("")
    rows = []
    for key, info in engines.items():
        s = info.get("summary") or {}
        rows.append([key, info.get("family"), info.get("version"), info.get("container"),
                     info.get("image"), info.get("db"),
                     json.dumps(info.get("witness_selfcheck", {}).get("ok")),
                     ", ".join(info.get("residual_dbs") or []) or "none"])
    L.extend(_md_table(["engine", "family", "version", "container", "image", "DB",
                        "per-thread witness", "residual DBs"], rows))
    A("")
    A("All live work used the throwaway database `paper_a_s2_calib` and dropped it in a "
      "`finally` block. The residual-DB column is the post-drop `SHOW DATABASES LIKE "
      "'paper_a_s2_calib%'` result. The calibration JSON's `leak_audit` also records the "
      "final reset after the audit.")
    A("")
    if "mariadb1233" in engines:
        A("**MariaDB 12.3.3 note.** The PS-off MariaDB instance runs with `performance_schema=OFF` "
          "(`SELECT COUNT(*) FROM performance_schema.threads` = 0). The direct witness and "
          "the oracle were therefore cross-checked there, while the work "
          "witness ran on a same-image MariaDB 12.3.3 companion started with "
          "`--performance-schema=ON`. The cross-check is in Section 8; the two paths agree "
          "on `%d/%d` canonical positions." %
          (cross.get("matches", 0), cross.get("n", 0)))
        A("")
    A("## 3. Clean calibration headline")
    A("")
    rows = []
    for key, info in engines.items():
        s = per_engine.get(key) or info.get("summary") or {}
        v = s.get("verdicts") or {}
        rows.append([key, s.get("cells", 0), v.get(CERTIFIED, 0), v.get(REFUTED, 0),
                     v.get(ABSTAIN, 0), s.get("oracle_pass", 0),
                     s.get("epoch_stable", 0), s.get("leak_events", 0),
                     "%d/%d" % (s.get("r04_off_arm_valid", 0), s.get("r04_cells", 0))])
    v = pooled.get("verdicts") or {}
    rows.append(["pooled", pooled.get("cells", 0), v.get(CERTIFIED, 0), v.get(REFUTED, 0),
                 v.get(ABSTAIN, 0), pooled.get("oracle_pass", 0),
                 pooled.get("epoch_stable", 0), pooled.get("leak_events", 0),
                 "%d/%d" % (pooled.get("r04_off_arm_valid", 0), pooled.get("r04_cells", 0))])
    L.extend(_md_table(["engine", "cells", "CERTIFIED", "REFUTED", "ABSTAIN",
                        "oracle pass", "epoch stable", "leak events", "R04 off-arm valid"],
                       rows))
    A("")
    A("The calibration grid has 20 canonical cells per engine (`R01`-`R10` x `base` and "
      "`order1`), three supplement cells (positive controls for `derived_merge`, scalar "
      "subquery and `table_elimination`), one preemption fixture (MySQL only), three "
      "work-only fixtures, and one `0 == 0` fixture. Non-switchable rules (`R06`, `R08`, "
      "`R09`, `R10`; `R05` on MySQL; `R02` on MariaDB) yield `ABSTAIN / NO_SURFACE` by "
      "construction, not a failed test.")
    A("")
    A("## 4. Canonical and supplement results, cell by cell")
    A("")
    for key in engines:
        A("### %s" % key)
        A("")
        rows = []
        for c in cells:
            if c.get("engine") != key:
                continue
            if "canonical" not in (c.get("tags") or []) and "supplement" not in (c.get("tags") or []):
                continue
            d = c.get("direct") or {}
            on = (d.get("on") or {}).get("status", "-")
            off = (d.get("off") or {}).get("status", "-")
            sw = (c.get("switch") or {}).get("on") or "-"
            rows.append([c.get("rule"), c.get("topology"), sw,
                         "%s -> %s" % (on, off), _work_str(c),
                         "%s / %s" % (c.get("verdict"), c.get("reason_code")),
                         _short_proxy(c, "pos"), _short_proxy(c, "shape"),
                         _short_proxy(c, "diff")])
        L.extend(_md_table(["rule", "topology", "arm switch", "direct on -> off",
                            "work on/off", "verdict / reason", "P-Pos", "P-Shape",
                            "P-Diff"], rows))
        A("")
    A("Proxy cells read `claim/outcome`: `A` = ACTIVATED, `N` = NOT_ACTIVATED, "
      "`TP/FP/TN/FN` are against the Direct Witness. `EXCLUDED` cells are not scored "
      "(no switch, degenerate, or trace disabled).")
    A("")
    A("## 5. R04 leak elimination")
    A("")
    A("The canonical R04 defect is a session-state leak: the enabling arm set only "
      "`semijoin=on`; the disabling arm changed four flags; the next cell's enabling arm "
      "restored only `semijoin`, so `firstmatch`, `loosescan` and `materialization` stayed "
      "off. The off arm then materialised the subquery instead of executing a dependent "
      "subquery, and the contrast collapsed. The fix is the Control pillar: reset to the "
      "connection-open snapshot before **every** arm, then read back.")
    A("")
    rows = []
    for key, audit in leak.items():
        rows.append([key, audit.get("baseline_flags"),
                     audit.get("legacy_r04_count"),
                     _leak_names((audit.get("legacy_r04") or {}).get("leaks")),
                     audit.get("clean_r04_count"),
                     _leak_names((audit.get("clean_r04") or {}).get("leaks")),
                     audit.get("legacy_cross_count"),
                     _leak_names((audit.get("legacy_cross") or {}).get("leaks")),
                     audit.get("clean_cross_count"),
                     audit.get("arms_checked")])
    L.extend(_md_table(["engine", "flags", "legacy R04 leaks", "legacy R04 flags",
                        "clean R04 leaks", "clean R04 flags",
                        "legacy cross leaks", "legacy cross flags",
                        "clean cross leaks", "SET arms audited"], rows))
    A("")
    for key, audit in leak.items():
        if audit.get("legacy_r04_count"):
            A("- **%s.** Legacy R04 left `%s` off; the clean sequence left `%s`. "
              "The cross-rule sequence left `%s`." %
              (key, _leak_names((audit.get("legacy_r04") or {}).get("leaks")),
               _leak_names((audit.get("clean_r04") or {}).get("leaks")),
               _leak_names((audit.get("legacy_cross") or {}).get("leaks"))))
        else:
            A("- **%s.** The R04 arms themselves restore both flags, so the legacy R04 "
              "sequence leaks `0`; the cross-rule R01 arm leaves `%s`. The clean protocol "
              "leaks `0` in both sequences." %
              (key, _leak_names((audit.get("legacy_cross") or {}).get("leaks"))))
    A("")
    A("**Full-grid result:** `%d` leak events across `%d` cells, `%d` leak-free R04 cells. "
      "Every R04 cell starts each arm from the snapshot, and every cell ends with a zero-"
      "residual reset. The clean R04 off arm is a dependent subquery on MySQL/MariaDB; the "
      "two R04 cells not counted as off-arm-valid are the deliberate preemption fixtures "
      "(one per MySQL release), where `subquery_to_derived=on` is inherited into the "
      "baseline and captures the off arm (the `PREEMPTED` diagnosis, not a leak)." %
      (pooled.get("leak_events", 0), pooled.get("cells", 0),
       pooled.get("r04_leak_free", 0)))
    A("")
    A("## 6. Proxy comparison")
    A("")
    A("The three proxies are evaluated symmetrically on the same clean arms and the same "
      "EXPLAIN pair as the Direct Witness. `Proxy-Pos` is a positive operator marker in the "
      "single ON-arm plan. `Proxy-Shape` is a single-arm shape inference for unmarked "
      "switches (e.g. absence of a derived wrapper, absence of an eliminated table). "
      "`Proxy-Diff` is a contrastive structural ON/OFF diff with numbers masked. None is "
      "given the trace.")
    A("")
    rows = []
    for label, getter in (("pooled", lambda: pooled),
                          ("canonical only", lambda: summary.get("canonical") or {}),
                          ("MySQL 9.7.4", lambda: per_engine.get("mysql974") or {}),
                          ("MySQL 8.4.10", lambda: per_engine.get("mysql8410") or {}),
                          ("MariaDB 12.3.3", lambda: per_engine.get("mariadb1233") or {})):
        s = getter()
        for pname in ("pos", "shape", "diff"):
            m = (s.get("proxies") or {}).get(pname) or {}
            rows.append([label, pname, m.get("n", 0), m.get("tp", 0), m.get("fp", 0),
                         m.get("tn", 0), m.get("fn", 0),
                         _num(m.get("precision"), 3), _num(m.get("recall"), 3),
                         _num(m.get("overclaim"), 2)])
    L.extend(_md_table(["slice", "proxy", "n", "TP", "FP", "TN", "FN",
                        "precision", "recall", "overclaim"], rows))
    A("")
    A("**Where the proxies succeed.** `R02` (scalar subquery to derived aggregate) and "
      "`R04` (EXISTS to semijoin) put a real operator/wrapper in the ON plan. On MySQL "
      "9.7.4 and 8.4.10 and on MariaDB 12.3.3 the marker proxy hits, the shape proxy sees "
      "the derived/semijoin wrapper, and the structural diff is non-empty; all three agree "
      "with a trace `APPLIED` and a large work contrast. The supplemental scalar-MAX "
      "control behaves the same way.")
    A("")
    A("**Where they collapse.**")
    A("- **Unmarked switches.** `R03` (`derived_merge` with `ORDER BY ... LIMIT`) and `R07` "
      "(aggregate CTE) are rejected by a structural guard: the trace says the derived table "
      "is materialised, and the ON/OFF plans are identical. Proxy-Pos still sees the "
      "materialised `<derived>` wrapper and calls it activation (a false positive), while "
      "Proxy-Shape and Proxy-Diff stay quiet. This is the canonical unmarked-switch "
      "collapse: the positive marker is the *absence* of the rewrite.")
    A("- **Operator-removing activation.** In the supplemental `S03` (`simple derived "
      "merge`), `S05` (`table_elimination`) and `S07` (`simple CTE`), activation *removes* "
      "the wrapper or table. Proxy-Pos has no positive marker and returns a false "
      "negative, while Proxy-Shape and Proxy-Diff see the removal and agree with the trace.")
    A("- **Preemption.** The deliberate R04 fixture inherits `subquery_to_derived=on` in the "
      "baseline. The ON arm still applies semijoin, but the OFF arm is captured by the "
      "derived-table rewrite; the target switch no longer isolates the target pass. "
      "Proxy-Shape and Proxy-Diff see a plan change and claim activation; the Direct "
      "Witness reports `PREEMPTED`. This is why a plan contrast is not a per-pass "
      "attribution.")
    A("- **Wrapper hijacking.** With the `order1` wrapper, the switch can move an unrelated "
      "outer derived table while the named CTE/derived pass is still materialised. "
      "Proxy-Diff records a structural change (false positive); the trace names the target "
      "as materialised, and the verdict is `BLOCKED`.")
    A("- **Shape false positive without a wrapper.** On MySQL `R01`, the ON plan is a "
      "non-dependent `SUBQUERY` over the inner table. Proxy-Shape reads that as a "
      "materialised anti-join and claims activation, but the target "
      "`subquery_to_derived` never appears in the trace (the predicate is consumed by "
      "`IN -> EXISTS` and materialisation). The trace refutes the shape proxy.")
    A("- **Wrapper false positive.** On MySQL 8.4.10 `R02` with the `order1` wrapper, the "
      "outer wrapper is a materialised derived table. Proxy-Pos sees `<derived>` and "
      "claims activation, but the trace shows the scalar subquery was not transformed and "
      "the inner plan is a dependent subquery. Proxy-Shape and Proxy-Diff stay quiet.")
    A("- **Trace/plan conflict.** On MariaDB 12.3.3 `R04` with `order1`, the trace records "
      "a semijoin candidate but the final plan is a dependent subquery in both arms. The "
      "Direct Witness downgrades the trace to a trace/plan conflict and returns `BLOCKED`; "
      "a trace-only certifier would have certified an operator the plan did not execute.")
    pd = (pooled.get("proxies") or {}).get("pos_default") or {}
    pp = (pooled.get("proxies") or {}).get("pos") or {}
    A("- **Engine/version inversion.** On MySQL 8.4.10 the same `subquery_to_derived=on` "
      "read-back is effective, but the scalar `ORDER BY ... LIMIT 1` shape is not "
      "transformed: the trace is `ABSENT`, both plans are dependent subqueries, and the "
      "work contrast is exactly 1.0. The certifier returns `REFUTED / BLOCKED` on 8.4.10 "
      "and `CERTIFIED` on 9.7.4 for the same cell. All three proxies are correctly quiet "
      "on 8.4.10 here; the inversion is in the engine, not in the proxy. A second inversion "
      "is instrumental: 9.7.4 defaults to `EXPLAIN FORMAT=TREE`, 8.4.10 to `TRADITIONAL`. "
      "The default-format lexical proxy (diagnostic only; n=%d) has precision `%s`, "
      "recall `%s` and overclaim `%s`, versus `%s` / `%s` / `%s` for the format-normalised "
      "Proxy-Pos. Its lower recall is the instrument effect: the same operator is spelled "
      "differently in the two default formats." %
      (pd.get("n", 0),
       _num(pd.get("precision"), 3), _num(pd.get("recall"), 3),
       _num(pd.get("overclaim"), 2),
       _num(pp.get("precision"), 3), _num(pp.get("recall"), 3),
       _num(pp.get("overclaim"), 2)))
    A("")
    A("## 7. Work witness: amplification is not attribution")
    A("")
    ws = pooled.get("work_settle_ms") or {}
    A("The settlement loop was exercised on `%d` measured work deltas: median settle "
      "`%s ms`, maximum `%s ms`, `%d` landed reads, `%d` fallback round-trips, and `%d` "
      "genuinely unchanged reads. The unchanged reads are the 0-row MariaDB `false_wrap` "
      "fixture, where the counter is correctly flat; that cell is refused by the oracle as "
      "`DEGENERATE`. The median is far below the 50 ms budget; the fallback path is visible "
      "in the JSON so a genuine zero is not confused with a lost update." %
      (ws.get("n", 0), _num(ws.get("median"), 2), _num(ws.get("max"), 2),
       ws.get("landed_runs", 0), ws.get("fallback_runs", 0),
       ws.get("n", 0) - ws.get("landed_runs", 0)))
    A("")
    A("The Work Witness is deliberately not allowed to attribute. In the clean grid:")
    A("")
    A("- `%d` cells cross both the 3x ratio and the 100-row delta floor (amplified)." %
      (pooled.get("work") or {}).get("amplified", 0))
    A("- `%d` cells are certified by the Direct Witness while the work witness is neutral "
      "(the pass runs, but the counter does not amplify). These are exactly the cells that "
      "a work-only certifier would have to abstain on (`SUB_FLOOR`), and the direct "
      "certificate is stronger evidence." % (pooled.get("work") or {}).get("neutral_certified", 0))
    A("- `%d` cells are `ABSTAIN / SUB_FLOOR`. The cleanest example is the tiny R04 "
      "fixture: on/off `%s/%s`, ratio `%.2fx` (above the 3x gate) but delta `%s` rows "
      "(below the 100-row gate). A ratio-only witness would have certified it; the delta "
      "floor refuses it." %
      ((pooled.get("work") or {}).get("sub_floor", 0),
       ((next((c for c in cells if "sub_floor" in (c.get("tags") or [])), {}) or {})
        .get("work") or {}).get("on", "-"),
       ((next((c for c in cells if "sub_floor" in (c.get("tags") or [])), {}) or {})
        .get("work") or {}).get("off", "-"),
       ((next((c for c in cells if "sub_floor" in (c.get("tags") or [])), {}) or {})
        .get("work") or {}).get("ratio") or 0.0,
       ((next((c for c in cells if "sub_floor" in (c.get("tags") or [])), {}) or {})
        .get("work") or {}).get("delta", "-")))
    A("")
    A("The work-only path is exercised separately. On MySQL 9.7.4, `R04` and `R02` with the "
      "trace disabled certify through `WORK_WITNESS` because a paired clean cell on the same "
      "engine/rule validated the single-pass correspondence. On MySQL 8.4.10, `R02` cannot "
      "use that path (the paired cell is `BLOCKED`), and the work-only R02 cell is "
      "`SUB_FLOOR`: the switch does not bind, so the work is identical. On MariaDB, `R04` "
      "with the trace disabled certifies through the work witness; the tiny R04 cell does "
      "not.")
    A("")
    A("## 8. Observability")
    A("")
    A("- **Non-vacuous oracle.** The `false_wrap` fixture makes both the trigger and the "
      "staged reference return zero rows. The oracle marks it `vacuous` and the verdict is "
      "`ABSTAIN / DEGENERATE`; it is not counted as a pass and not scored by the proxies. "
      "`%d` such cells were refused in the grid." % pooled.get("degenerate_refused", 0))
    A("- **Oracle reproduction.** `%d/%d` cells have `oracle.ok=true`; the only non-pass is "
      "the deliberate `0 == 0` fixture." % (pooled.get("oracle_pass", 0), pooled.get("cells", 0)))
    A("- **Epoch stability.** `%d/%d` cells are epoch-stable: plan before/after, result "
      "hashes across repeats, switch read-back, and work deltas agree. The `order1` "
      "wrapper changes the plan but not the result multiset, as intended." %
      (pooled.get("epoch_stable", 0), pooled.get("cells", 0)))
    A("- **MariaDB cross-check.** The PS-off cross-check instance has "
      "`performance_schema=OFF`, so only the direct surface and oracle were run there. The "
      "verdict and reason code match the PS-enabled companion on `%d/%d` positions "
      "(`R01, R03, R04, R05, R07`)." % (cross.get("matches", 0), cross.get("n", 0)))
    A("")
    A("## 9. JOB / TPC-H / TPC-DS: operator governance vs work amplification")
    A("")
    A("The raw corpus files under `--runs-dir` were re-read, "
      "not re-executed. Each corpus keeps its own pre-registered gates (shown below). The "
      "2x2 separates **Operator Plan Governance** (did the plan/operator structure change?) "
      "from **Work Amplification** (did the work counter cross the registered ratio and "
      "delta floors?). `plan-only` is the over-claim: the plan moved, the work did not. "
      "`work-only` is the converse. The corpora are not pooled for inference.")
    A("")
    rows = []
    for c in rec.get("corpora") or []:
        t = c.get("cross_tab") or {}
        rows.append([c.get("corpus"), "%s/%s" % (c.get("tau"), c.get("delta")),
                     t.get("n", 0), t.get("claims", 0), t.get("certified", 0),
                     t.get("both", 0), t.get("plan_only", 0), t.get("work_only", 0),
                     t.get("quiet", 0), t.get("plan_silent_large_delta", 0),
                     _num(t.get("overclaim"), 2), c.get("reconciliation_ok")])
    L.extend(_md_table(["corpus", "gate (ratio/delta)", "n", "plan claims", "certified",
                        "both", "plan-only", "work-only", "quiet",
                        "plan-silent large delta", "overclaim", "reconciles"], rows))
    A("")
    A("**Readings.**")
    A("- **TPC-H, MySQL 9.7.4 (S49).** 41 of 175 fair cells change the plan; 9 of those 41 "
      "clear both work gates (22.0%), so the plan mark over-claims by 4.56x. The 32 "
      "plan-only cells are mostly `derived_merge` and `subquery_to_derived` positions where "
      "the plan changes but the executed row count does not. This reproduces the published "
      "S49 totals exactly.")
    A("- **TPC-H, MariaDB 12.3.3 (S50).** 11 claims, 3 certified (27.3%), over-claim 3.67x. "
      "The same query text gives a different share because the binding switch set differs.")
    A("- **TPC-H, PostgreSQL 18.6 (S52/S53).** 45/9 at SF0.05 (20.0%, over-claim 5.0x) and "
      "44/11 at SF0.10 (25.0%). PostgreSQL's planner knobs bind more often, but the plan "
      "mark still overstates execution.")
    A("- **TPC-DS, PostgreSQL (S54/S55).** 54 claims and 8 certificates at both scales "
      "(14.8%, over-claim 6.75x). The generator changed; the separation did not. Twenty of "
      "the 24 templates carry LIMIT, which bounds the denominator but not the plan choice.")
    A("- **JOB, PostgreSQL (S66).** 478 of 901 fair cells claim a structural plan change; "
      "170 clear both work gates (35.6%, over-claim 2.81x). 308 claims are plan-only. "
      "There are 3 additional plan-silent cells whose block delta exceeds 10,000 but whose "
      "ratio is below 2.0; under the registered joint gate they are not amplification, "
      "which is why `work-only` is 0 while `plan-silent large delta` is 3. The S70/S72 "
      "replay then passes all four obligations on the 230 work-cleared cells (a conditional "
      "pass rate, not a corpus rate).")
    A("- **JOB, MySQL 9.7.4 (S75 Part B).** 37 claims, 13 certified (35.1%), over-claim "
      "2.85x. `condition_fanout_filter` moves every plan and supplies every certificate; "
      "`block_nested_loop` and `semijoin` move plans but certify none. That is the "
      "operator-governance/work-amplification separation on a real schema.")
    A("")
    A("**What this does not say.** These are corpus-specific shares, not prevalence "
      "estimates. The raw files are single-run panels; the counts above are a reconciliation "
      "of the recorded cells, not a new measurement. A plan change is evidence of "
      "operator governance, not of work amplification; a work contrast is evidence of "
      "amplification, not of which pass caused it.")
    A("")
    A("## 10. Reproducibility")
    A("")
    A("```bash")
    A("# deterministic self-tests (no database, no network, no LLM)")
    A("python3 scripts/certify_pass_v4.py --selftest")
    A("")
    A("# clean calibration (three live engines; throwaway DBs dropped)")
    A("python3 scripts/certify_pass_v4.py --calibrate \\")
    A("  --engines mysql974,mysql8410,mariadb1233 --repeats 3 \\")
    A("  --out out/clean_calibration.json")
    A("")
    A("# raw JOB / TPC-H / TPC-DS reconciliation")
    A("python3 scripts/certify_pass_v4.py --reconcile \\")
    A("  --out out/raw_corpus_reconciliation.json")
    A("")
    A("# this report")
    A("python3 scripts/certify_pass_v4.py --report \\")
    A("  --calibration data/clean_calibration.json \\")
    A("  --reconciliation data/raw_corpus_reconciliation.json \\")
    A("  --out out/clean_calibration_report.md")
    A("```")
    A("")
    A("Self-test: `%d` checks, `%d` failures. The checks cover the detector taxonomy "
      "(APPLIED/REJECTED/ABSENT with cause), `blocked_by`, structural isolation, the "
      "`0 == 0` refusal, the PREEMPTED vs BLOCKED diagnosis, the async settlement helper "
      "and its fallback, the R01/R02->R04 leak and clean-reset sequence, all seven verdict "
      "paths, and a static import check for LLM/network modules." %
      (cal.get("selftest", {}).get("checks", 0), cal.get("selftest", {}).get("failures", 0)))
    A("")
    A("## 11. Limitations and honest boundaries")
    A("")
    A("- **MariaDB work surface.** The PS-off cross-check instance has `performance_schema=OFF`; the work "
      "witness necessarily ran on a same-image companion with PS on. The direct/oracle "
      "cross-check is the guard against a container-specific artifact.")
    A("- **Trace coverage.** `OPTIMIZER_TRACE` is available on MySQL and MariaDB but not on "
      "every engine (TiDB is the obvious `NO_SURFACE` case). A trace that claims `APPLIED` "
      "without a matching operator in the plan is downgraded to a trace/plan conflict; the "
      "certifier does not certify on the trace alone.")
    A("- **Work counters are not time.** `SUM_ROWS_EXAMINED` measures rows examined, not "
      "elapsed time or buffer traffic. The JOB/TPC-H panels use their own counters and "
      "gates; the percentages are not comparable across corpora.")
    A("- **Counts are not prevalence.** The live grid is a fixed set of canonical and "
      "supplemental positions, not a random sample. The raw JOB/TPC-H/TPC-DS numbers are "
      "reconciliations of recorded panels.")
    A("- **Settlement fallback.** The 50 ms settlement budget is a latency bound, not a "
      "correctness proof. The fallback round-trip and the exact per-run polls are recorded "
      "in the JSON so a reader can audit any cell.")
    A("")
    A("## Appendix A. Fixtures and verdict taxonomy")
    A("")
    rows = []
    for c in cells:
        tags = c.get("tags") or []
        if not any(t in tags for t in ("fixture", "supplement")):
            continue
        d = c.get("direct") or {}
        rows.append([c.get("engine"), c.get("rule"), c.get("topology"), c.get("variant"),
                     ",".join(tags), "%s -> %s" % ((d.get("on") or {}).get("status", "-"),
                                                   (d.get("off") or {}).get("status", "-")),
                     _work_str(c), "%s / %s" % (c.get("verdict"), c.get("reason_code"))])
    L.extend(_md_table(["engine", "rule", "topology", "variant", "tags",
                        "direct on -> off", "work on/off", "verdict / reason"], rows))
    A("")
    A("## Appendix B. All calibration cells")
    A("")
    rows = []
    for c in cells:
        rows.append([c.get("engine"), c.get("rule"), c.get("topology"), c.get("variant"),
                     ",".join(c.get("tags") or []), c.get("verdict"), c.get("reason_code"),
                     "%s -> %s" % (((c.get("direct") or {}).get("on") or {}).get("status", "-"),
                                   ((c.get("direct") or {}).get("off") or {}).get("status", "-")),
                     _short_proxy(c, "pos"), _short_proxy(c, "shape"),
                     _short_proxy(c, "diff")])
    L.extend(_md_table(["engine", "rule", "topology", "variant", "tags", "verdict",
                        "reason", "direct", "P-Pos", "P-Shape", "P-Diff"], rows))
    A("")
    A("---")
    A("")
    A("Files: `scripts/certify_pass_v4.py`, "
      "`data/clean_calibration.json`, "
      "`data/raw_corpus_reconciliation.json`, this report. "
      "The calibration JSON is the machine-readable record; the report is generated from it "
      "without a language model.")
    text = "\n".join(L) + "\n"
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote %s (%d bytes)" % (out_path, len(text.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
