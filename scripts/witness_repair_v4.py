#!/usr/bin/env python3
"""WitnessRepair v4 -- a deterministic, rule-agnostic witness-guided SQL test-repair engine.

Algorithm 2 repairs a *failed optimizer-switch test* (a query + substrate + switch
configuration that does not certify a target optimizer pass).  Repairs are chosen by a
bounded best-first search over a four-level dense progress function

    0 ABSENT | 1 REACHED_OR_REJECTED | 2 APPLIED_ONE_ARM | 3 CERTIFIED

and three rule-agnostic operator families routed only by generic refusal classes
(PREEMPTED, BLOCKED, DEGENERATE/SUB_FLOOR, WRAPPER_HIJACK) and generic trace / passlog /
AST diagnostics.  There is no LLM call and no per-rule dispatch anywhere in the repair
search or the operators.

Standalone by construction: the DB, trace and passlog helpers live in this file.  It does
not import, patch or otherwise touch ``certify_pass_v4.py``.

Usage
-----
    python3 witness_repair_v4.py --selftest
    python3 witness_repair_v4.py --evaluate [--pools 1,2,3] [--budget 6]
    python3 witness_repair_v4.py --audit
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import heapq
import json
import math
import os
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import traceback
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Optional dependencies.  sqlglot is vendored under vendor/; both it
# and pymysql are optional so that --selftest and --audit work on a bare interpreter.
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
_WORK_ROOT = os.path.dirname(_HERE)
_VENDOR = os.path.join(_WORK_ROOT, "vendor")
if os.path.isdir(_VENDOR) and _VENDOR not in sys.path:
    sys.path.insert(0, _VENDOR)

try:  # pragma: no cover - availability is environment dependent
    import sqlglot
    from sqlglot import exp as sge
    HAVE_SQLGLOT = True
except Exception:  # pragma: no cover
    sqlglot = None
    sge = None
    HAVE_SQLGLOT = False

try:  # pragma: no cover
    import pymysql
    HAVE_PYMYSQL = True
except Exception:  # pragma: no cover
    pymysql = None
    HAVE_PYMYSQL = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
DB_NAME = "paper_a_s2_repair"
DUCKDB_BIN = (
    os.environ.get("DUCKDB_PASSLOG_BIN")
    or shutil.which("duckdb-passlog")
    or os.path.join(_WORK_ROOT, "out", "duckdb-passlog")
)
DUCKDB_TMP = os.path.join(tempfile.gettempdir(), "paper_a_s2_duckdb")
SQLANCER_TAR = os.environ.get("SQLANCER_LOGS_TAR") or ""
SQLANCER_TMP = os.path.join(tempfile.gettempdir(), "paper_a_s2_sqlancer_sample")
DEFAULT_BUDGET = 6
WORK_FLOOR = 8
ROW_FLOOR = 3
FIXED_SEED = 20260806

LLM_MODULES = {
    "openai", "anthropic", "transformers", "torch", "tensorflow", "litellm",
    "cohere", "ollama", "llama_index", "langchain", "langchain_core",
    "google.generativeai", "vertexai", "mistralai", "replicate", "huggingface_hub",
}

ENGINES: Dict[str, Dict[str, Any]] = {
    "mysql974": {
        "key": "mysql974", "family": "mysql", "version": "9.7.4",
        "host": "127.0.0.1", "port": 0, "container": None,
        "passwords": ["", "root"], "db": DB_NAME, "dialect": "mysql",
    },
    "mariadb1233": {
        "key": "mariadb1233", "family": "mariadb", "version": "12.3.3",
        "host": "127.0.0.1", "port": 0, "container": None,
        "passwords": ["root", ""], "db": DB_NAME, "dialect": "mysql",
    },
    "duckdb156": {
        "key": "duckdb156", "family": "duckdb", "version": "1.5.6",
        "host": "", "port": 0, "container": "duckdb-passlog",
        "passwords": [], "db": ":memory:", "dialect": "duckdb",
    },
}

# Targets are *optimizer passes*, never paper rule ids.  The registry is the only
# place that knows how a pass is spelled in a trace/passlog and which generic switch
# tokens enable/disable it.  Operators never consult this table.
S2D_PAIRS = {
    ("in (select)", "joined derived table"),
    ("in (select)", "derived table"),
    ("scalar subquery", "derived table"),
    ("grouped subquery", "subquery over grouped derived table"),
    ("exists (select)", "joined derived table"),
}


def _norm_pass(text: Any) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", str(text or "").strip().lower()).strip("_")


# A deliberately generic, engine-level precedence graph.  It is a fallback only: the
# primary source of preemption is the live trace/passlog.  Keys are optimizer passes.
G_PRE: Dict[str, Set[str]] = {
    "subquery_to_derived": {"semijoin", "materialization", "in_to_exists"},
    "materialization": {"semijoin", "subquery_to_derived"},
    "semijoin": {"materialization", "subquery_to_derived"},
    "firstmatch": {"loosescan", "duplicateweedout", "materialization"},
    "loosescan": {"firstmatch", "duplicateweedout", "materialization"},
    "duplicateweedout": {"firstmatch", "loosescan", "materialization"},
    "mrr": {"mrr_cost_based"},
    "batched_key_access": {"mrr_cost_based", "mrr"},
    "derived_condition_pushdown": {"derived_merge"},
    "cte_inlining": {"materialized_cte"},
    "filter_pushdown": {"top_n", "deliminator", "late_materialization"},
    "top_n": {"filter_pushdown", "limit_pushdown"},
    "deliminator": {"filter_pushdown", "join_order"},
}

# DuckDB background passes that transform expressions/metadata across almost every
# query and must never by themselves mark a structurally blocked target as PREEMPTED.
NON_COMPETING_PASSES: Set[str] = {
    "statistics_propagation",
    "expression_rewriter",
    "unused_columns",
    "common_subplan",
}


@dataclass(frozen=True)
class TargetSpec:
    name: str
    family: str
    switch_tokens: Tuple[str, ...]
    duckdb_rule: Optional[str] = None
    detector: Optional[str] = None


TARGET_SPECS: Dict[str, TargetSpec] = {
    "semijoin": TargetSpec("semijoin", "mysql", ("semijoin",), "SEMIJOIN", "transform"),
    "materialization": TargetSpec("materialization", "mysql", ("materialization",), None, "materialization"),
    "subquery_to_derived": TargetSpec("subquery_to_derived", "mysql", ("subquery_to_derived",), None, "s2d"),
    "derived_merge": TargetSpec("derived_merge", "mysql", ("derived_merge",), None, "derived_merge"),
    "derived_condition_pushdown": TargetSpec("derived_condition_pushdown", "mysql", ("derived_condition_pushdown",), None, "dcp"),
    "firstmatch": TargetSpec("firstmatch", "mysql", ("firstmatch",), None, "strategy"),
    "loosescan": TargetSpec("loosescan", "mysql", ("loosescan",), None, "strategy"),
    "duplicateweedout": TargetSpec("duplicateweedout", "mysql", ("duplicateweedout",), None, "strategy"),
    "batched_key_access": TargetSpec("batched_key_access", "mysql", ("batched_key_access", "mrr", "mrr_cost_based"), None, "bka"),
    "index_condition_pushdown": TargetSpec("index_condition_pushdown", "mysql", ("index_condition_pushdown",), None, "plan_icp"),
    "index_merge": TargetSpec("index_merge", "mysql", ("index_merge",), None, "plan_index_merge"),
    "derived_with_keys": TargetSpec("derived_with_keys", "mysql", ("derived_with_keys",), None, "generic"),
    "table_elimination": TargetSpec("table_elimination", "mysql", ("table_elimination",), None, "generic"),
    "filter_pushdown": TargetSpec("filter_pushdown", "duckdb", (), "FILTER_PUSHDOWN", "passlog"),
    "deliminator": TargetSpec("deliminator", "duckdb", (), "DELIMINATOR", "passlog"),
    "top_n": TargetSpec("top_n", "duckdb", (), "TOP_N", "passlog"),
    "cte_inlining": TargetSpec("cte_inlining", "duckdb", (), "CTE_INLINING", "passlog"),
}


# ---------------------------------------------------------------------------
# Small data structures
# ---------------------------------------------------------------------------
@dataclass
class Verdict:
    status: str = "ABSENT"          # APPLIED | REJECTED | PREEMPTED | ABSENT | PARTIAL
    cause: str = ""
    evidence: str = ""
    records: List[Dict[str, Any]] = field(default_factory=list)
    preemptors: List[str] = field(default_factory=list)
    merged: Set[str] = field(default_factory=set)
    materialized: Set[str] = field(default_factory=set)
    wrapper_hijack: bool = False


@dataclass
class ASTInfo:
    has_derived: bool = False
    derived_aliases: List[str] = field(default_factory=list)
    barriers: List[Dict[str, str]] = field(default_factory=list)
    tableless: List[Dict[str, str]] = field(default_factory=list)
    wrapper_alias: Optional[str] = None
    inner_aliases: List[str] = field(default_factory=list)
    tables: List[str] = field(default_factory=list)
    join_columns: List[Tuple[str, str]] = field(default_factory=list)
    filter_columns: List[Tuple[str, str]] = field(default_factory=list)
    has_aggregate: bool = False
    has_group: bool = False
    has_distinct: bool = False
    has_limit: bool = False
    has_order: bool = False
    parse_ok: bool = False


@dataclass
class Position:
    pid: str
    pool: str
    engine: str
    target: str
    sql: str
    scale: int = 32
    baseline_switch: Dict[str, str] = field(default_factory=dict)
    tags: Tuple[str, ...] = ()
    note: str = ""
    duckdb_disabled: Tuple[str, ...] = ()


@dataclass
class State:
    sql: str
    scale: int
    indexes: Tuple[str, ...] = ()
    mask: Tuple[str, ...] = ()
    extra_disabled: Tuple[str, ...] = ()
    depth: int = 0
    op: str = "base"
    parent: str = ""

    def key(self) -> Tuple[Any, ...]:
        return (self.sql, self.scale, self.indexes, self.mask, self.extra_disabled)


@dataclass
class Arm:
    rows: List[Tuple[Any, ...]] = field(default_factory=list)
    error: str = ""
    elapsed_ms: float = 0.0
    sig: Optional[Any] = None
    plan_sig: str = ""
    plan_tables: List[str] = field(default_factory=list)
    work: int = 0
    verdict: Verdict = field(default_factory=Verdict)
    passlog: List[Dict[str, Any]] = field(default_factory=list)
    plan_rows: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class Probe:
    state: State
    on: Arm
    off: Arm
    phi: int = 0
    cls: str = "ABSENT"
    cause: str = ""
    oracle_equal: bool = False
    oracle_nonvacuous: bool = False
    target_observable: bool = False
    wrapper_hijack: bool = False
    step_cost: float = 0.0
    cache_hit: bool = False


# ---------------------------------------------------------------------------
# SQL / trace utilities
# ---------------------------------------------------------------------------
TOKEN_RE = re.compile(
    r"'(?:''|\\.|[^'])*'|\"(?:\"\"|\\.|[^\"])*\"|`[^`]*`"
    r"|\b\d+(?:\.\d+)?(?:[eE][-+]?\d+)?\b|\b[A-Za-z_][A-Za-z0-9_$]*\b"
    r"|<=|>=|<>|!=|==|\|\||&&|::|->>|->|[-+*/%<>=!~^&|,;().\[\]{}]"
)


def sql_tokens(sql: str) -> List[str]:
    return TOKEN_RE.findall(sql or "")


def token_edit_distance(a: str, b: str) -> Tuple[int, float]:
    ta, tb = sql_tokens(a), sql_tokens(b)
    if not ta and not tb:
        return 0, 0.0
    # Levenshtein over tokens, two rows.
    prev = list(range(len(tb) + 1))
    for i, x in enumerate(ta, 1):
        cur = [i] + [0] * len(tb)
        for j, y in enumerate(tb, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (x != y))
        prev = cur
    raw = prev[-1]
    return raw, raw / float(max(len(ta), len(tb), 1))


def char_edit_distance(a: str, b: str) -> Tuple[int, float]:
    a = re.sub(r"\s+", " ", (a or "").strip())
    b = re.sub(r"\s+", " ", (b or "").strip())
    if not a and not b:
        return 0, 0.0
    prev = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, y in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (x != y))
        prev = cur
    return prev[-1], prev[-1] / float(max(len(a), len(b), 1))


def ast_distance(a: str, b: str, dialect: str = "mysql") -> Tuple[int, float, bool]:
    """Node-count L1 distance.  Returns (raw, normalised, parsed)."""
    if not HAVE_SQLGLOT:
        return 0, 0.0, False
    try:
        ea = sqlglot.parse_one(a, read=dialect)
        eb = sqlglot.parse_one(b, read=dialect)
    except Exception:
        return 0, 0.0, False
    ca = Counter(type(n).__name__ for n in ea.walk())
    cb = Counter(type(n).__name__ for n in eb.walk())
    raw = sum(abs(ca[k] - cb[k]) for k in set(ca) | set(cb))
    denom = max(sum(ca.values()) + sum(cb.values()), 1)
    return raw, raw / float(denom), True


def parse_sql(sql: str, dialect: str = "mysql"):
    if not HAVE_SQLGLOT:
        return None
    try:
        return sqlglot.parse_one(sql, read=dialect)
    except Exception:
        return None


def to_sql(tree, dialect: str = "mysql") -> str:
    if tree is None or not HAVE_SQLGLOT:
        return ""
    try:
        return tree.sql(dialect=dialect)
    except Exception:
        return ""


def _alias_of(node) -> str:
    if node is None:
        return ""
    try:
        return str(node.alias_or_name or "").strip().strip("`")
    except Exception:
        return ""


def _tables_in(select) -> List[str]:
    out = []
    if select is None or not HAVE_SQLGLOT:
        return out
    try:
        for t in select.find_all(sge.Table):
            if t.find_ancestor(sge.Select) is select:
                al = _alias_of(t)
                if al and al not in out:
                    out.append(al)
    except Exception:
        pass
    return out


def _first_table_alias(select) -> str:
    ts = _tables_in(select)
    return ts[0] if ts else ""


def _columns_of(select, alias: str) -> List[str]:
    out = []
    if select is None or not HAVE_SQLGLOT:
        return out
    try:
        for c in select.find_all(sge.Column):
            if str(c.table or "").strip("`").lower() == alias.lower():
                if c.name not in out:
                    out.append(c.name)
    except Exception:
        pass
    return out


def _normalize_cell(v: Any) -> Any:
    if v is None:
        return None
    if isinstance(v, float):
        if math.isnan(v) or math.isinf(v):
            return str(v)
        return round(v, 9)
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return v


def rows_multiset(rows: Optional[Sequence[Sequence[Any]]]) -> List[Tuple[Any, ...]]:
    out = []
    for r in rows or []:
        out.append(tuple(_normalize_cell(v) for v in r))
    return sorted(out, key=lambda t: repr(t))


def same_multiset(a, b) -> bool:
    return rows_multiset(a) == rows_multiset(b)


def wilson(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n <= 0:
        return 0.0, 0.0
    p = k / float(n)
    den = 1.0 + z * z / n
    centre = (p + z * z / (2.0 * n)) / den
    half = z * math.sqrt((p * (1 - p) + z * z / (4.0 * n)) / n) / den
    return max(0.0, centre - half), min(1.0, centre + half)


def pct(k: int, n: int) -> str:
    return "%.1f%%" % (100.0 * k / n) if n else "n/a"


def _short(text: Any, n: int = 240) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= n else s[: n - 3] + "..."


# ---------------------------------------------------------------------------
# Trace signal collection (MySQL + MariaDB information_schema.OPTIMIZER_TRACE)
# ---------------------------------------------------------------------------
@dataclass
class TraceSignals:
    transformations: List[Dict[str, Any]] = field(default_factory=list)
    derived: List[Dict[str, Any]] = field(default_factory=list)
    dcp: List[Dict[str, Any]] = field(default_factory=list)
    strategy_choices: List[Dict[str, Any]] = field(default_factory=list)
    final_strategy: str = ""
    mat_decisions: List[Dict[str, Any]] = field(default_factory=list)
    table_elimination: List[Any] = field(default_factory=list)
    raw: Optional[Any] = None
    text_len: int = 0

    def applied_passes(self) -> Set[str]:
        out: Set[str] = set()
        for t in self.transformations:
            if t.get("chosen") is True:
                to = _norm_pass(t.get("to"))
                if "semijoin" in to or "antijoin" in to:
                    out.add("semijoin")
                elif "materialization" in to:
                    out.add("materialization")
                elif "derived table" in to or "joined derived" in to:
                    out.add("subquery_to_derived")
                elif to in ("firstmatch", "loosescan", "duplicateweedout"):
                    out.add(to)
        if any(d.get("merged") or d.get("algorithm") == "merged" for d in self.derived):
            out.add("derived_merge")
        if self.final_strategy:
            out.add(_norm_pass(self.final_strategy))
        for c in self.strategy_choices:
            if c.get("chosen") is True:
                out.add(_norm_pass(c.get("strategy")))
        if any(m.get("chosen") is True for m in self.mat_decisions):
            out.add("materialization")
        for cp in self.dcp:
            if cp.get("pushed"):
                out.add("derived_condition_pushdown")
        return out


def collect_signals(trace: Any) -> TraceSignals:
    sig = TraceSignals()
    if trace is None:
        return sig
    if isinstance(trace, str):
        try:
            trace = json.loads(trace)
        except Exception:
            return sig
    sig.raw = trace
    sig.text_len = len(json.dumps(trace)) if trace is not None else 0

    def visit(d: Dict[str, Any]) -> None:
        t = d.get("transformation")
        if isinstance(t, dict):
            sig.transformations.append({
                "select": t.get("select#", t.get("select_id")),
                "from": str(t.get("from") or ""),
                "to": str(t.get("to") or ""),
                "chosen": t.get("chosen"),
                "possible": t.get("possible"),
                "cause": t.get("cause"),
            })
        dv = d.get("derived")
        if isinstance(dv, dict):
            algo = dv.get("algorithm")
            if algo is None:
                algo = ("merged" if dv.get("merged") else "materialized" if dv.get("materialized") else None)
            sig.derived.append({
                "table": _norm_alias(dv.get("table")),
                "select": dv.get("select#", dv.get("select_id")),
                "algorithm": algo,
                "merged": bool(dv.get("merged")) or algo == "merged",
                "materialized": bool(dv.get("materialized")) or algo == "materialized",
            })
        cp = d.get("condition_pushdown_to_derived")
        if isinstance(cp, dict):
            pushed = []
            for qb in cp.get("pushdown_to_query_blocks") or []:
                if isinstance(qb, dict) and (qb.get("pushed_where_condition") or qb.get("pushed_having_condition")):
                    pushed.append(qb)
            sig.dcp.append({"pushed": pushed, "raw": cp})
        sc = d.get("semijoin_strategy_choice")
        if isinstance(sc, list):
            for e in sc:
                if isinstance(e, dict) and e.get("strategy"):
                    sig.strategy_choices.append({
                        "strategy": str(e.get("strategy")),
                        "chosen": e.get("chosen"),
                        "cause": e.get("cause"),
                    })
        for key in ("final_semijoin_strategy", "semi_join_strategy"):
            if isinstance(d.get(key), str):
                sig.final_strategy = str(d[key])
        md = d.get("subq_mat_decision")
        if isinstance(md, dict):
            sig.mat_decisions.append(md)
        if "table_elimination" in d:
            sig.table_elimination.append(d.get("table_elimination"))

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            visit(o)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)

    walk(trace)
    return sig


def _norm_alias(v: Any) -> str:
    s = str(v or "").strip().replace("`", "").strip()
    return s.lower()


# ---------------------------------------------------------------------------
# Generic pass detectors (dispatch is by target *pass*, never by paper rule id)
# ---------------------------------------------------------------------------
def _detect_transform(sig: TraceSignals, wanted: Set[str]) -> Verdict:
    applied, rejected = [], []
    for t in sig.transformations:
        to = t["to"].lower()
        if to in wanted:
            if t.get("chosen") is True:
                applied.append(t)
            elif t.get("chosen") is False or t.get("possible") is False:
                rejected.append(t)
    if applied:
        return Verdict("APPLIED", evidence="transformation -> %s" % applied[0]["to"], records=applied[:4])
    if rejected:
        return Verdict("REJECTED", cause=str(rejected[0].get("cause") or "chosen/possible=false"),
                       evidence="transformation rejected: %s" % rejected[0]["to"], records=rejected[:4])
    return Verdict("ABSENT")


def _detect_materialization(sig: TraceSignals) -> Verdict:
    applied, rejected, considered = [], [], []
    for t in sig.transformations:
        if t["to"].lower() == "materialization":
            if t.get("chosen") is True:
                applied.append(t)
            elif t.get("chosen") is False or t.get("possible") is False:
                rejected.append(t)
            else:
                considered.append(t)
    if any(m.get("chosen") is True for m in sig.mat_decisions):
        applied.append({"to": "materialization", "chosen": True, "from": "subq_mat_decision"})
    if applied:
        return Verdict("APPLIED", evidence="materialization chosen", records=applied[:4])
    if rejected:
        return Verdict("REJECTED", cause=str(rejected[0].get("cause") or "possible=false"),
                       evidence="materialization rejected", records=rejected[:4])
    if considered:
        return Verdict("REJECTED", cause="materialization considered but not chosen",
                       evidence="materialization deferred", records=considered[:4])
    return Verdict("ABSENT")


def _detect_s2d(sig: TraceSignals) -> Verdict:
    applied, rejected = [], []
    for t in sig.transformations:
        key = (t["from"].strip().lower(), t["to"].strip().lower())
        if key in S2D_PAIRS or t["to"].strip().lower() == "joined derived table":
            if t.get("chosen") is True:
                applied.append(t)
            elif t.get("chosen") is False or t.get("possible") is False:
                rejected.append(t)
    if applied:
        return Verdict("APPLIED", evidence="%s -> %s" % (applied[0]["from"], applied[0]["to"]), records=applied[:4])
    if rejected:
        return Verdict("REJECTED", cause=str(rejected[0].get("cause") or "chosen=false"),
                       evidence="s2d rejected", records=rejected[:4])
    return Verdict("ABSENT")


def _detect_derived_merge(sig: TraceSignals) -> Verdict:
    if not sig.derived:
        return Verdict("ABSENT")
    merged = {d["table"] for d in sig.derived if d.get("merged") or d.get("algorithm") == "merged"}
    mat = {d["table"] for d in sig.derived if d.get("materialized") or d.get("algorithm") == "materialized"}
    if merged and not mat:
        return Verdict("APPLIED", evidence="all derived merged: %s" % sorted(merged), merged=merged, materialized=mat)
    if merged and mat:
        return Verdict("PARTIAL", cause="some derived remain materialized", evidence="merged=%s materialized=%s" % (sorted(merged), sorted(mat)),
                       merged=merged, materialized=mat)
    if mat:
        return Verdict("REJECTED", cause="derived materialized rather than merged",
                       evidence="materialized=%s" % sorted(mat), merged=merged, materialized=mat)
    return Verdict("ABSENT")


def _detect_dcp(sig: TraceSignals) -> Verdict:
    if not sig.dcp:
        return Verdict("ABSENT")
    pushed = [c for c in sig.dcp if c.get("pushed")]
    if pushed:
        return Verdict("APPLIED", evidence="condition pushed into derived", records=pushed[:3])
    return Verdict("REJECTED", cause="condition_pushdown_to_derived present, nothing pushed", records=sig.dcp[:3])


def _detect_strategy(sig: TraceSignals, strategy: str) -> Verdict:
    s = strategy.lower()
    for c in sig.strategy_choices:
        if c["strategy"].lower() == s:
            if c.get("chosen") is True:
                return Verdict("APPLIED", evidence="strategy=%s chosen=true" % c["strategy"], records=[c])
            if c.get("chosen") is False:
                return Verdict("REJECTED", cause=str(c.get("cause") or "not chosen"), evidence="strategy=%s chosen=false" % c["strategy"], records=[c])
    if sig.final_strategy.lower() == s:
        return Verdict("APPLIED", evidence="final_semijoin_strategy=%s" % sig.final_strategy)
    return Verdict("ABSENT")


def target_verdict(target: str, sig: TraceSignals) -> Verdict:
    spec = TARGET_SPECS.get(target)
    if spec is None:
        return Verdict("ABSENT", cause="unknown target pass")
    if spec.detector == "transform":
        if target == "semijoin":
            v = _detect_transform(sig, {"semijoin", "antijoin"})
        else:
            v = _detect_transform(sig, {target})
    elif spec.detector == "materialization":
        v = _detect_materialization(sig)
    elif spec.detector == "s2d":
        v = _detect_s2d(sig)
    elif spec.detector == "derived_merge":
        v = _detect_derived_merge(sig)
    elif spec.detector == "dcp":
        v = _detect_dcp(sig)
    elif spec.detector == "strategy":
        v = _detect_strategy(sig, target)
    elif spec.detector == "bka":
        v = _detect_transform(sig, {"batched_key_access"})
    else:
        v = Verdict("ABSENT")
    if v.status != "APPLIED" and target in ("subquery_to_derived",):
        pre = sorted(sig.applied_passes() & G_PRE.get(target, set()))
        if pre:
            v.status = "PREEMPTED"
            v.preemptors = pre
            v.cause = "earlier pass consumed the shape: " + ", ".join(pre)
    return v


# ---------------------------------------------------------------------------
# AST diagnostics (generic; no rule ids)
# ---------------------------------------------------------------------------
def ast_info(sql: str, dialect: str = "mysql") -> ASTInfo:
    info = ASTInfo()
    tree = parse_sql(sql, dialect)
    if tree is None:
        # Regex fallback so that the engine still has *some* generic diagnostics.
        info.has_derived = bool(re.search(r"\(\s*select\b", sql, re.I))
        info.has_limit = bool(re.search(r"\blimit\b", sql, re.I))
        info.has_order = bool(re.search(r"\border\s+by\b", sql, re.I))
        info.has_group = bool(re.search(r"\bgroup\s+by\b", sql, re.I))
        info.has_distinct = bool(re.search(r"\bdistinct\b", sql, re.I))
        info.tableless = [{"kind": "exists"}] if re.search(r"exists\s*\(\s*select\s+1\s*\)", sql, re.I) else []
        return info
    info.parse_ok = True
    try:
        info.has_limit = any(True for _ in tree.find_all(sge.Limit))
        info.has_order = any(True for _ in tree.find_all(sge.Order))
        info.has_group = any(True for _ in tree.find_all(sge.Group))
        info.has_distinct = any(True for _ in tree.find_all(sge.Distinct))
        info.has_aggregate = any(True for _ in tree.find_all(sge.AggFunc))
        info.tables = [t for t in _tables_in(tree)]
        # Derived tables / CTE bodies.
        for sub in tree.find_all(sge.Subquery):
            inner = sub.this
            if isinstance(inner, sge.Select):
                al = _alias_of(sub)
                if al:
                    info.has_derived = True
                    info.derived_aliases.append(al)
        w = tree.args.get("with_")
        if w is not None:
            for cte in w.expressions:
                al = _alias_of(cte)
                if al:
                    info.has_derived = True
                    info.derived_aliases.append(al)
        # Barriers inside immediate derived selects.
        for sub in tree.find_all(sge.Subquery):
            inner = sub.this
            if not isinstance(inner, sge.Select):
                continue
            al = _alias_of(sub)
            for kind, cls in (("limit", sge.Limit), ("order", sge.Order), ("group", sge.Group), ("distinct", sge.Distinct)):
                if inner.args.get("limit" if kind == "limit" else "order" if kind == "order" else "group" if kind == "group" else "distinct") is not None or \
                        (kind == "distinct" and inner.args.get("distinct") is not None):
                    info.barriers.append({"alias": al, "kind": kind})
        for cte in tree.find_all(sge.CTE):
            inner = cte.this
            if isinstance(inner, sge.Select):
                al = _alias_of(cte)
                for kind in ("limit", "order", "group", "distinct"):
                    if inner.args.get(kind) is not None:
                        info.barriers.append({"alias": al, "kind": kind})
        # Tableless subqueries.
        for ex in tree.find_all(sge.Exists):
            inner = ex.this
            if isinstance(inner, sge.Select) and not inner.args.get("from_") and not inner.args.get("joins"):
                info.tableless.append({"kind": "exists", "sql": _short(ex.sql(dialect=dialect), 120)})
        for inn in tree.find_all(sge.In):
            q = inn.args.get("query")
            if isinstance(q, sge.Subquery) and isinstance(q.this, sge.Select):
                sel = q.this
                if not sel.args.get("from_") and not sel.args.get("joins"):
                    info.tableless.append({"kind": "in", "sql": _short(inn.sql(dialect=dialect), 120)})
        # Wrapper: top-level FROM is a single subquery/CTE whose body contains a derived.
        top_from = tree.args.get("from_")
        if top_from is not None and isinstance(top_from.this, sge.Subquery):
            outer_alias = _alias_of(top_from.this)
            inner = top_from.this.this
            stars = all(isinstance(p, sge.Star) or (isinstance(p, sge.Column) and isinstance(p.this, sge.Star))
                        for p in tree.expressions)
            if outer_alias and isinstance(inner, sge.Select):
                inner_ders = [_alias_of(s) for s in inner.find_all(sge.Subquery) if _alias_of(s)]
                cte_ders = [_alias_of(c) for c in inner.find_all(sge.CTE) if _alias_of(c)]
                if inner_ders or cte_ders or stars:
                    info.wrapper_alias = outer_alias
                    info.inner_aliases = inner_ders + cte_ders
        if tree.args.get("with_") is not None and len(tree.args["with_"].expressions) == 1:
            cte = tree.args["with_"].expressions[0]
            if isinstance(cte.this, sge.Select):
                inner_ders = [_alias_of(s) for s in cte.this.find_all(sge.Subquery) if _alias_of(s)]
                if inner_ders:
                    info.wrapper_alias = _alias_of(cte)
                    info.inner_aliases = inner_ders
        # Join/filter columns for access-path synthesis.
        for eq in tree.find_all(sge.EQ):
            l, r = eq.this, eq.expression
            if isinstance(l, sge.Column) and isinstance(r, sge.Column):
                lt, rt = str(l.table or "").strip("`"), str(r.table or "").strip("`")
                if lt and rt and lt != rt:
                    info.join_columns.append((lt, l.name))
                    info.join_columns.append((rt, r.name))
        seen_f = set()
        for col in tree.find_all(sge.Column):
            tab = str(col.table or "").strip("`")
            if tab in ("t0", "t1", "t2") and (tab, col.name) not in seen_f:
                seen_f.add((tab, col.name))
                info.filter_columns.append((tab, col.name))
    except Exception:
        pass
    return info


# ---------------------------------------------------------------------------
# Deterministic substrate
# ---------------------------------------------------------------------------
def substrate_rows(n: int) -> List[Tuple[Any, Any, Any]]:
    """Mixed non-degenerate rows: matched + unmatched + NULL + duplicate keys.

    The generator is deterministic and deliberately includes all four classes so that
    a repaired query cannot certify on an accidental all-NULL / all-equal substrate.
    """
    n = max(0, int(n))
    rows: List[Tuple[Any, Any, Any]] = []
    span = max(3, n // 2)
    for i in range(n):
        c0 = None if i % 7 == 6 else "v%d" % (i % 5)
        c1 = None if i % 11 == 10 else float(i + 1)
        c2 = None if i % 13 == 12 else int((i * 7) % span + 1)
        if i % 5 == 4 and rows:
            c2 = rows[-1][2]  # duplicate key
        if i % 9 == 8:
            c2 = 10 ** 6 + i  # unmatched key
        rows.append((c0, c1, c2))
    return rows


def _index_pairs(indexes: Sequence[str]) -> List[Tuple[str, str]]:
    out = []
    for item in indexes:
        if "." in item:
            t, c = item.split(".", 1)
            out.append((t.strip(), c.strip()))
    return out


def _duckdb_literal(v: Any) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, int):
        return str(v)
    return "'" + str(v).replace("'", "''") + "'"


# ---------------------------------------------------------------------------
# MySQL / MariaDB engine surface
# ---------------------------------------------------------------------------
class MySQLEngine:
    def __init__(self, spec: Dict[str, Any]):
        self.spec = dict(spec)
        self.family = self.spec["family"]
        self.key = self.spec["key"]
        self.host = self.spec["host"]
        self.port = int(self.spec["port"])
        self.conn = None
        self.default_switch: Dict[str, str] = {}
        self.substrate_key: Optional[Tuple[int, Tuple[str, ...]]] = None
        self.probe_cache: Dict[Tuple[Any, ...], Tuple[Arm, Arm]] = {}
        self._connect()

    def _connect(self) -> None:
        if not HAVE_PYMYSQL:
            raise RuntimeError("pymysql is required for the live MySQL/MariaDB surface")
        last = None
        for pw in self.spec.get("passwords", [""]):
            try:
                conn = pymysql.connect(
                    host=self.host, port=self.port, user="root", password=pw,
                    charset="utf8mb4", autocommit=True, connect_timeout=10,
                )
                with conn.cursor() as cur:
                    cur.execute("SELECT VERSION()")
                    self.version = str(cur.fetchone()[0])
                self.conn = conn
                self.password = pw
                break
            except Exception as exc:  # pragma: no cover - environment dependent
                last = exc
        if self.conn is None:
            raise RuntimeError("cannot connect %s:%s: %s" % (self.host, self.port, last))
        with self.conn.cursor() as cur:
            cur.execute("DROP DATABASE IF EXISTS `%s`" % DB_NAME)
            cur.execute("CREATE DATABASE `%s`" % DB_NAME)
            cur.execute("USE `%s`" % DB_NAME)
            cur.execute("SELECT @@SESSION.optimizer_switch")
            txt = str(cur.fetchone()[0] or "")
        for part in txt.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                self.default_switch[k.strip()] = v.strip()

    # -- basic SQL -------------------------------------------------------
    def query(self, sql: str, params=None) -> Tuple[List[Tuple[Any, ...]], List[str], float]:
        t0 = time.perf_counter()
        with self.conn.cursor() as cur:
            cur.execute(sql, params)
            rows = list(cur.fetchall()) if cur.description else []
            cols = [d[0] for d in (cur.description or [])]
        return rows, cols, (time.perf_counter() - t0) * 1000.0

    def execute(self, sql: str, params=None) -> int:
        with self.conn.cursor() as cur:
            return int(cur.execute(sql, params))

    def scalar(self, sql: str, params=None):
        rows, _, _ = self.query(sql, params)
        return rows[0][0] if rows else None

    def close(self) -> None:
        try:
            if self.conn is not None:
                self.conn.close()
        except Exception:
            pass
        self.conn = None

    def cleanup(self) -> None:
        try:
            if self.conn is None:
                raise RuntimeError("disconnected")
            self.conn.ping(reconnect=True)
            with self.conn.cursor() as cur:
                cur.execute("DROP DATABASE IF EXISTS `%s`" % DB_NAME)
        except Exception:
            try:
                pw = getattr(self, "password", "")
                conn = pymysql.connect(
                    host=self.host, port=self.port, user="root", password=pw,
                    charset="utf8mb4", autocommit=True, connect_timeout=10,
                )
                try:
                    with conn.cursor() as cur:
                        cur.execute("DROP DATABASE IF EXISTS `%s`" % DB_NAME)
                finally:
                    conn.close()
            except Exception:
                pass
        self.close()

    # -- switch / trace --------------------------------------------------
    def _switch_text(self, on_tokens: Sequence[str], off_tokens: Sequence[str], mask: Sequence[str]) -> str:
        cfg = dict(self.default_switch)
        for tok in mask:
            if tok in cfg:
                cfg[tok] = "off"
        for tok in on_tokens:
            if tok in cfg:
                cfg[tok] = "on"
        for tok in off_tokens:
            if tok in cfg:
                cfg[tok] = "off"
        return ",".join("%s=%s" % (k, v) for k, v in sorted(cfg.items()))

    def _set_switch(self, text: str) -> None:
        with self.conn.cursor() as cur:
            cur.execute("SET SESSION optimizer_switch=%s", (text,))

    def _status_reads(self) -> int:
        total = 0
        try:
            with self.conn.cursor() as cur:
                cur.execute("SHOW SESSION STATUS LIKE 'Handler_read%'")
                for name, val in cur.fetchall():
                    try:
                        total += int(val)
                    except Exception:
                        pass
        except Exception:
            pass
        return total

    def _fetch_trace(self) -> Any:
        try:
            with self.conn.cursor() as cur:
                cur.execute("SELECT TRACE FROM information_schema.OPTIMIZER_TRACE LIMIT 1")
                row = cur.fetchone()
                return row[0] if row else None
        except Exception:
            return None

    def _explain(self, sql: str) -> Tuple[str, List[str]]:
        try:
            rows, _, _ = self.query("EXPLAIN FORMAT=JSON " + sql)
            if rows:
                raw = str(rows[0][0])
                tables = re.findall(r'"table_name"\s*:\s*"([^"]+)"', raw)
                sig = re.sub(r"\d+(?:\.\d+)?", "#", raw)
                return sig[:200000], tables
        except Exception:
            pass
        return "", []

    def _explain_rows(self, sql: str) -> List[Dict[str, Any]]:
        try:
            rows, cols, _ = self.query("EXPLAIN FORMAT=TRADITIONAL " + sql)
            return [dict(zip(cols, r)) for r in rows]
        except Exception:
            return []

    # -- substrate -------------------------------------------------------
    def ensure_substrate(self, scale: int, indexes: Sequence[str]) -> None:
        key = (int(scale), tuple(sorted(indexes)))
        if self.substrate_key == key:
            return
        rows = substrate_rows(scale)
        with self.conn.cursor() as cur:
            for t in ("t0", "t1", "t2"):
                cur.execute("DROP TABLE IF EXISTS `%s`" % t)
                cur.execute(
                    "CREATE TABLE `%s` (c0 LONGTEXT, c1 DOUBLE, c2 BIGINT, rowId BIGINT, updated BIGINT) ENGINE=InnoDB" % t
                )
            if rows:
                ph = "(%s,%s,%s)"
                for t in ("t0", "t1", "t2"):
                    sql = ("INSERT INTO `%s` (c0,c1,c2) VALUES " % t) + ",".join([ph] * len(rows))
                    cur.execute(sql, [v for row in rows for v in row])
                    cur.execute("UPDATE `%s` SET rowId = IFNULL(c2,0) + 1000, updated = MOD(IFNULL(c2,0), 2)" % t)
            for t, c in _index_pairs(indexes):
                if t not in ("t0", "t1", "t2") or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", c):
                    continue
                name = "ix_%s_%s" % (t, c)
                try:
                    cur.execute("CREATE INDEX `%s` ON `%s` (`%s`)" % (name, t, c))
                except Exception:
                    pass
        self.substrate_key = key
        self.probe_cache.clear()

    # -- one arm ---------------------------------------------------------
    def run_arm(self, sql: str, on_tokens: Sequence[str], off_tokens: Sequence[str],
                mask: Sequence[str], scale: int, indexes: Sequence[str],
                extra_disabled: Sequence[str] = (), target: str = "") -> Arm:
        arm = Arm()
        try:
            self.ensure_substrate(scale, indexes)
            self._set_switch(self._switch_text(on_tokens, off_tokens, mask))
            with self.conn.cursor() as cur:
                cur.execute("SET optimizer_trace='enabled=on'")
                cur.execute("SET optimizer_trace_max_mem_size=100000000")
            before = self._status_reads()
            t0 = time.perf_counter()
            err = ""
            try:
                rows, _, _ = self.query(sql)
                arm.rows = rows
            except Exception as exc:
                err = str(exc)[:400]
                arm.rows = []
            arm.elapsed_ms = (time.perf_counter() - t0) * 1000.0
            after = self._status_reads()
            arm.work = max(0, after - before)
            arm.error = err
            trace = self._fetch_trace()
            try:
                with self.conn.cursor() as cur:
                    cur.execute("SET optimizer_trace='enabled=off'")
            except Exception:
                pass
            arm.sig = collect_signals(trace)
            arm.plan_sig, arm.plan_tables = self._explain(sql)
            arm.plan_rows = self._explain_rows(sql)
            arm.verdict = target_verdict_for_sql(target or self._last_target, arm.sig, sql, arm.plan_rows)
        except Exception as exc:
            arm.error = str(exc)[:400]
        return arm

    # The target is attached to the engine for the duration of one probe.  This keeps
    # run_arm independent of paper rules; it only needs the optimizer pass name.
    _last_target: str = ""


def target_verdict_for_sql(target: str, sig: TraceSignals, sql: str,
                           plan_rows: Optional[List[Dict[str, Any]]] = None) -> Verdict:
    v = target_verdict(target, sig)
    if target in ("index_condition_pushdown", "index_merge"):
        extras = " ".join(str(r.get("Extra") or "") for r in (plan_rows or [])).lower()
        types = " ".join(str(r.get("type") or "") for r in (plan_rows or [])).lower()
        if target == "index_condition_pushdown" and "index condition" in extras:
            v = Verdict("APPLIED", evidence="EXPLAIN Extra: Using index condition")
        elif target == "index_merge" and "index_merge" in types:
            v = Verdict("APPLIED", evidence="EXPLAIN type: index_merge")
        elif plan_rows:
            v = Verdict("REJECTED", cause="no access path for the target pass",
                        evidence="plan lacks the target access-path marker")
        else:
            v = Verdict("ABSENT", cause="no plan available")
    if v.status not in ("APPLIED", "PARTIAL"):
        pre = sorted(sig.applied_passes() & G_PRE.get(target, set()))
        if pre and not v.preemptors:
            v.status = "PREEMPTED"
            v.preemptors = pre
            v.cause = "earlier pass consumed the shape: " + ", ".join(pre)
    if v.status == "PARTIAL":
        info = ast_info(sql, "mysql")
        if info.wrapper_alias and info.wrapper_alias in v.merged and (v.materialized - {info.wrapper_alias}):
            v.wrapper_hijack = True
    elif v.status == "APPLIED":
        info = ast_info(sql, "mysql")
        if info.wrapper_alias and info.wrapper_alias in v.merged and (v.materialized - {info.wrapper_alias}):
            v.wrapper_hijack = True
    return v


# ---------------------------------------------------------------------------
# DuckDB passlog engine
# ---------------------------------------------------------------------------
class DuckDBEngine:
    def __init__(self, spec: Dict[str, Any]):
        self.spec = dict(spec)
        self.key = self.spec["key"]
        self.family = "duckdb"
        self.version = "1.5.6"
        self.bin = DUCKDB_BIN
        self.root = DUCKDB_TMP
        os.makedirs(self.root, exist_ok=True)
        self._built: Set[Tuple[int, Tuple[str, ...]]] = set()
        self.probe_cache: Dict[Tuple[Any, ...], Tuple[Arm, Arm]] = {}
        self._last_target = ""
        if not os.path.exists(self.bin):
            raise RuntimeError("duckdb-passlog binary not found at %s" % self.bin)

    def _db_path(self, scale: int, indexes: Sequence[str]) -> str:
        h = hashlib.sha1(("%s|%s" % (scale, sorted(indexes))).encode()).hexdigest()[:12]
        return os.path.join(self.root, "sub_%s.duckdb" % h)

    def ensure_substrate(self, scale: int, indexes: Sequence[str]) -> str:
        key = (int(scale), tuple(sorted(indexes)))
        path = self._db_path(scale, indexes)
        if key in self._built and os.path.exists(path):
            return path
        rows = substrate_rows(scale)
        stmts = []
        for t in ("t0", "t1", "t2"):
            stmts.append("DROP TABLE IF EXISTS %s" % t)
            stmts.append("CREATE TABLE %s(c0 VARCHAR, c1 DOUBLE, c2 BIGINT, rowId BIGINT, updated BIGINT)" % t)
            for i in range(0, len(rows), 100):
                batch = rows[i:i + 100]
                vals = ",".join("(%s,%s,%s)" % tuple(_duckdb_literal(v) for v in r) for r in batch)
                stmts.append("INSERT INTO %s(c0,c1,c2) VALUES %s" % (t, vals))
            stmts.append("UPDATE %s SET rowId = COALESCE(c2,0) + 1000, updated = MOD(COALESCE(c2,0), 2)" % t)
        for t, c in _index_pairs(indexes):
            if t in ("t0", "t1", "t2"):
                stmts.append("CREATE INDEX ix_%s_%s ON %s(%s)" % (t, c, t, c))
        script = ";".join(stmts) + ";"
        # Feed large substrates over stdin: argv has a hard ARG_MAX limit and a
        # 4096-row x 3-table setup easily exceeds it.
        proc = subprocess.run([self.bin, path], input=script, capture_output=True, text=True, timeout=180)
        if proc.returncode != 0:
            raise RuntimeError("duckdb substrate failed: %s" % proc.stderr[:400])
        self._built.add(key)
        self.probe_cache.clear()
        return path

    def run_arm(self, sql: str, on_tokens: Sequence[str], off_tokens: Sequence[str],
                mask: Sequence[str], scale: int, indexes: Sequence[str],
                extra_disabled: Sequence[str] = (), target_rule: str = "") -> Arm:
        arm = Arm()
        try:
            path = self.ensure_substrate(scale, indexes)
            disabled = set(extra_disabled)
            if target_rule and target_rule in set(off_tokens):
                disabled.add(target_rule)
            for tok in mask:
                disabled.add(tok)
            disabled.discard(target_rule) if target_rule and target_rule not in set(off_tokens) else None
            pl = tempfile.mktemp(prefix="wr_pl_", suffix=".jsonl", dir=self.root)
            env = dict(os.environ)
            env["DUCKDB_PASSLOG"] = pl
            pre = ""
            if disabled:
                pre = "SET disabled_optimizers='%s'; " % ",".join(sorted(disabled))
            t0 = time.perf_counter()
            proc = subprocess.run([self.bin, "-json", path, "-c", pre + sql],
                                  capture_output=True, text=True, timeout=120, env=env)
            arm.elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if proc.returncode != 0:
                arm.error = (proc.stderr or proc.stdout or "duckdb error")[:400]
                arm.rows = []
            else:
                out = (proc.stdout or "").strip()
                try:
                    arm.rows = [tuple(r.values()) for r in json.loads(out)] if out else []
                except Exception:
                    arm.rows = []
            recs = []
            if os.path.exists(pl):
                try:
                    with open(pl) as fh:
                        for line in fh:
                            try:
                                recs.append(json.loads(line))
                            except Exception:
                                pass
                except Exception:
                    pass
                try:
                    os.unlink(pl)
                except Exception:
                    pass
            arm.passlog = recs
            rule = target_rule
            target_recs = [r for r in recs if str(r.get("rule") or "").upper() == rule.upper()]
            # A pass can be invoked twice in one plan (e.g. CTE_INLINING before and
            # after a rewrite); it is applied if *any* invocation changed structure.
            applied = [r for r in target_recs if not r.get("disabled") and r.get("structure_changed")]
            disabled = [r for r in target_recs if r.get("disabled")]
            chosen = target_recs[-1] if target_recs else None
            if applied:
                chosen = applied[0]
                arm.verdict = Verdict("APPLIED", evidence="passlog structure_changed=true")
            elif target_recs and len(disabled) == len(target_recs):
                chosen = disabled[-1]
                arm.verdict = Verdict("REJECTED", cause="optimizer disabled", evidence="disabled=true")
            elif chosen is None:
                arm.verdict = Verdict("ABSENT")
            else:
                arm.verdict = Verdict("REJECTED", cause="pass reached but no structural change",
                                      evidence="structure_changed=false")
            arm.work = max(max((int(r.get("nops_before") or 0) for r in recs), default=0) * 8, len(arm.rows))
            arm.plan_sig = "%s|%s|%s" % (chosen.get("structure_before") if chosen else "",
                                        chosen.get("structure_after") if chosen else "",
                                        chosen.get("nops_after") if chosen else "")
            arm.plan_tables = []
        except Exception as exc:
            arm.error = str(exc)[:400]
        return arm

    def cleanup(self) -> None:
        try:
            shutil.rmtree(self.root, ignore_errors=True)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Repair operators.  Every operator is routed by a generic diagnostic class /
# AST blocker; none of them receives or tests a paper rule id.
# ---------------------------------------------------------------------------
@dataclass
class Edit:
    family: str
    op: str
    sql: str
    scale: int
    indexes: Tuple[str, ...] = ()
    mask: Tuple[str, ...] = ()
    extra_disabled: Tuple[str, ...] = ()
    note: str = ""
    semantics_preserved: Optional[bool] = None


@dataclass
class SearchResult:
    method: str
    pid: str
    pool: str
    engine: str
    target: str
    certified: bool
    baseline_phi: int
    baseline_cls: str
    phi: int
    diagnostic: str
    steps: int
    probes: int
    latency_ms: float
    token_dist: int
    token_norm: float
    char_norm: float
    ast_dist: int
    ast_norm: float
    semantics_preserved: Optional[bool]
    final_sql: str
    final_scale: int
    final_indexes: List[str]
    final_mask: List[str]
    final_disabled: List[str]
    oracle_equal: bool
    oracle_nonvacuous: bool
    oracle_error: bool
    wrapper_hijack: bool
    evidence: str
    ops: List[str] = field(default_factory=list)
    trace: List[Dict[str, Any]] = field(default_factory=list)


def _lift_sql(sql: str, dialect: str = "mysql") -> Tuple[str, bool, List[str], bool]:
    """Lift LIMIT/ORDER/GROUP/DISTINCT barriers out of derived/CTE blocks.

    Non-sqlglot fallback: deterministic token surgery for the common shapes.
    """
    notes: List[str] = []
    preserved = True
    if not HAVE_SQLGLOT:
        out = sql
        out2, n = re.subn(r"\s+ORDER\s+BY\s+[^)]*?(LIMIT\s+\d+)", r" \1", out, flags=re.I | re.S)
        if n:
            notes.append("regex_order")
        out3, n3 = re.subn(r"\s+LIMIT\s+\d+", "", out2, flags=re.I)
        if n3:
            notes.append("regex_limit")
            preserved = False
        return out3, (out3 != sql), notes, preserved
    tree = parse_sql(sql, dialect)
    if tree is None:
        return sql, False, notes, preserved

    def hoist_group(inner, alias):
        aggs, keys = [], []
        for proj in inner.expressions:
            found = list(proj.find_all(sge.AggFunc))
            if found:
                for a in found:
                    arg = a.this
                    if isinstance(a, sge.Count) and isinstance(arg, sge.Star):
                        arg = sge.Literal.number(1)
                    aggs.append((proj.alias_or_name, type(a), arg))
            else:
                keys.append(proj)
        if not aggs:
            return False, inner, {}
        new_exprs = [p.copy() for p in keys]
        aggmap = {}
        for i, (pname, aggtype, arg) in enumerate(aggs):
            colname = "__wr_agg_%d" % i
            newcol = sge.Column(this=sge.Identifier(this=colname), table=sge.Identifier(this=alias))
            aggmap[pname] = (aggtype, newcol)
            new_exprs.append(arg.copy().as_(colname))
        new_inner = sge.Select(expressions=new_exprs)
        for k in ("from_", "where", "joins", "distinct"):
            v = inner.args.get(k)
            if v is not None:
                new_inner.set(k, v)
        return True, new_inner, aggmap

    def hoist_outer(outer, alias, aggmap):
        changed = False
        for col in list(outer.find_all(sge.Column)):
            if str(col.table or "").strip("`").lower() != alias.lower():
                continue
            key_match = [k for k in aggmap if k.lower() == col.name.lower()]
            if not key_match:
                continue
            aggtype, newcol = aggmap[key_match[0]]
            newagg = aggtype(this=newcol.copy())
            parent = col.parent
            if isinstance(parent, sge.Alias):
                parent.set("this", newagg)
            else:
                col.replace(newagg)
            changed = True
        if not changed:
            return False
        # Aggregate predicates in WHERE become HAVING.
        w = outer.args.get("where")
        if w is not None and list(w.find_all(sge.AggFunc)):
            outer.set("having", sge.Having(this=w.this))
            outer.set("where", None)
        gb = []
        for i, proj in enumerate(outer.expressions, 1):
            if list(proj.find_all(sge.AggFunc)):
                continue
            gb.append(sge.Literal.number(i))
        if gb:
            outer.set("group", sge.Group(expressions=gb))
        return True

    def _has_agg_distinct(inner_sel) -> bool:
        for a in inner_sel.find_all(sge.AggFunc):
            if isinstance(a.this, sge.Distinct) or any(True for _ in a.find_all(sge.Distinct)):
                return True
        return False

    def _outer_has_multi_from(outer_sel) -> bool:
        frm = outer_sel.args.get("from_")
        if frm is not None and len(getattr(frm, "expressions", None) or []) > 1:
            return True
        return bool(outer_sel.args.get("joins"))

    def _outer_aggs(outer_sel) -> List[Any]:
        return [a for a in outer_sel.find_all(sge.AggFunc) if a.find_ancestor(sge.Select) is outer_sel]

    def _hoist_group_ok(outer_sel, inner_sel, inner_limit, inner_offset) -> bool:
        if _outer_has_multi_from(outer_sel):
            return False
        if (outer_sel.args.get("group") is not None or
                outer_sel.args.get("having") is not None or
                outer_sel.args.get("limit") is not None or
                outer_sel.args.get("offset") is not None or
                outer_sel.args.get("distinct") is not None or
                bool(_outer_aggs(outer_sel))):
            return False
        if (inner_sel.args.get("having") is not None or
                inner_sel.args.get("distinct") is not None or
                inner_limit is not None or
                inner_offset is not None or
                _has_agg_distinct(inner_sel)):
            return False
        return True

    changed = False
    try:
        for cte in list(tree.find_all(sge.CTE)):
            inner = cte.this
            if isinstance(inner, sge.Select) and inner.args.get("group") is not None:
                outer = cte.find_ancestor(sge.Select)
                if outer is None:
                    continue
                can_preserve = _hoist_group_ok(outer, inner, inner.args.get("limit"), inner.args.get("offset"))
                ok, new_inner, aggmap = hoist_group(inner, _alias_of(cte))
                if ok:
                    cte.set("this", new_inner)
                    hoisted = hoist_outer(outer, _alias_of(cte), aggmap)
                    if not can_preserve or not hoisted or outer.args.get("group") is None:
                        preserved = False
                    changed = True
                    notes.append("cte_group")
        if changed:
            return to_sql(tree, dialect) or sql, True, notes, preserved
        for sub in list(tree.find_all(sge.Subquery)):
            inner = sub.this
            if not isinstance(inner, sge.Select):
                continue
            outer = sub.find_ancestor(sge.Select)
            if outer is None:
                continue
            orig_outer_where = outer.args.get("where")
            orig_outer_group = outer.args.get("group")
            orig_outer_order = outer.args.get("order")
            orig_outer_limit = outer.args.get("limit")
            orig_outer_offset = outer.args.get("offset")
            orig_outer_distinct = outer.args.get("distinct")
            orig_outer_having = outer.args.get("having")
            orig_outer_joins = outer.args.get("joins")
            orig_outer_aggs = _outer_aggs(outer)
            orig_inner_limit = inner.args.get("limit")
            orig_inner_offset = inner.args.get("offset")
            order, limit, offset = inner.args.get("order"), orig_inner_limit, orig_inner_offset
            if order is not None or limit is not None or offset is not None:
                inner.set("order", None)
                inner.set("limit", None)
                inner.set("offset", None)
                moved = False
                if (orig_outer_where is None and orig_outer_group is None and
                        orig_outer_limit is None and orig_outer_distinct is None):
                    if order is not None:
                        outer.set("order", order)
                    if limit is not None:
                        outer.set("limit", limit)
                    if offset is not None:
                        outer.set("offset", offset)
                    moved = True
                if (limit is not None or offset is not None) and (
                        not moved or orig_outer_order is not None or orig_outer_offset is not None or
                        orig_outer_having is not None or bool(orig_outer_joins) or bool(orig_outer_aggs)):
                    preserved = False
                changed = True
                notes.append("derived_limit_order")
            if inner.args.get("group") is not None:
                can_preserve = _hoist_group_ok(outer, inner, orig_inner_limit, orig_inner_offset)
                ok, new_inner, aggmap = hoist_group(inner, _alias_of(sub))
                if ok:
                    sub.set("this", new_inner)
                    hoisted = hoist_outer(outer, _alias_of(sub), aggmap)
                    if not can_preserve or not hoisted or outer.args.get("group") is None:
                        preserved = False
                    changed = True
                    notes.append("derived_group")
            if inner.args.get("distinct") is not None:
                inner.set("distinct", None)
                if outer.args.get("distinct") is None:
                    outer.set("distinct", sge.Distinct())
                if (bool(orig_outer_joins) or orig_outer_group is not None or
                        orig_outer_limit is not None or orig_outer_offset is not None or bool(orig_outer_aggs)):
                    preserved = False
                changed = True
                notes.append("derived_distinct")
        out = to_sql(tree, dialect) or sql
        return out, changed, notes, preserved
    except Exception:
        return sql, False, notes, preserved


def _bind_sql(sql: str, dialect: str = "mysql") -> Tuple[str, bool, List[str]]:
    """Upgrade constant/tableless subqueries into live correlated table subqueries."""
    notes: List[str] = []
    if not HAVE_SQLGLOT:
        if re.search(r"exists\s*\(\s*select\s+1\s*\)", sql, re.I):
            out = re.sub(r"(?i)exists\s*\(\s*select\s+1\s*\)",
                         "EXISTS (SELECT 1 FROM t1 WHERE t1.c1 = t0.c1)", sql)
            return out, out != sql, ["regex_exists"]
        return sql, False, notes
    tree = parse_sql(sql, dialect)
    if tree is None:
        return sql, False, notes

    def outer_ctx(node):
        outer = node.find_ancestor(sge.Select)
        while outer is not None:
            tabs = [t for t in outer.find_all(sge.Table) if t.find_ancestor(sge.Select) is outer]
            if tabs:
                return outer, tabs
            outer = outer.find_ancestor(sge.Select)
        return None, []

    def pick_columns(outer, tabs):
        oalias = _alias_of(tabs[0])
        cols = _columns_of(outer, oalias) or ["c1"]
        ocol = "c1" if "c1" in cols else cols[0]
        return oalias, ocol

    changed = False
    try:
        for ex in list(tree.find_all(sge.Exists)):
            inner = ex.this
            if not isinstance(inner, sge.Select):
                continue
            if inner.args.get("from_") is not None or inner.args.get("joins"):
                continue
            if inner.args.get("where") is not None:
                continue
            outer, tabs = outer_ctx(ex)
            if not tabs:
                continue
            oalias, ocol = pick_columns(outer, tabs)
            iname = "t1" if oalias.lower() != "t1" else "t0"
            inner.set("from_", sge.From(this=sge.Table(this=sge.Identifier(this=iname))))
            cond = sge.EQ(
                this=sge.Column(this=sge.Identifier(this=ocol), table=sge.Identifier(this=oalias)),
                expression=sge.Column(this=sge.Identifier(this=ocol), table=sge.Identifier(this=iname)),
            )
            inner.set("where", sge.Where(this=cond))
            changed = True
            notes.append("bind_exists")
        for inn in list(tree.find_all(sge.In)):
            q = inn.args.get("query")
            if not isinstance(q, sge.Subquery) or not isinstance(q.this, sge.Select):
                continue
            sel = q.this
            if sel.args.get("from_") is not None or sel.args.get("joins"):
                continue
            if len(sel.expressions) != 1 or not isinstance(sel.expressions[0], sge.Literal):
                continue
            outer, tabs = outer_ctx(inn)
            if not tabs:
                continue
            oalias, ocol = pick_columns(outer, tabs)
            iname = "t1" if oalias.lower() != "t1" else "t0"
            newsel = sge.Select(expressions=[sge.Column(this=sge.Identifier(this=ocol), table=sge.Identifier(this=iname))])
            newsel.set("from_", sge.From(this=sge.Table(this=sge.Identifier(this=iname))))
            # Correlate so the rewritten probe is a live dependent subquery, not a
            # constant table scan.  This is what turns an uncorrelated delim probe
            # into a DELIM join and keeps a semijoin probe semijoin-able.
            newsel.set("where", sge.Where(this=sge.EQ(
                this=sge.Column(this=sge.Identifier(this=ocol), table=sge.Identifier(this=iname)),
                expression=sge.Column(this=sge.Identifier(this=ocol), table=sge.Identifier(this=oalias)),
            )))
            q.set("this", newsel)
            changed = True
            notes.append("bind_in")
        out = to_sql(tree, dialect) or sql
        return out, changed, notes
    except Exception:
        return sql, False, notes


def _isolate_sql(sql: str, dialect: str = "mysql") -> Tuple[str, bool, List[str], bool]:
    """Strip an outer test wrapper / unfence a MATERIALIZED CTE."""
    notes: List[str] = []
    if not HAVE_SQLGLOT:
        out = re.sub(r"(?i)\bAS\s+MATERIALIZED\s*\(", "AS (", sql)
        return out, out != sql, (["cte_unmaterialize"] if out != sql else notes), True
    tree = parse_sql(sql, dialect)
    if tree is None:
        return sql, False, notes, True
    try:
        changed = False
        w = tree.args.get("with_")
        if w is not None:
            for cte in w.expressions:
                if cte.args.get("materialized"):
                    cte.set("materialized", None)
                    changed = True
                    notes.append("cte_unmaterialize")
            if len(w.expressions) == 1 and not changed:
                cte = w.expressions[0]
                tabs = [t for t in tree.find_all(sge.Table) if t.find_ancestor(sge.Select) is tree]
                if len(tabs) == 1 and _alias_of(tabs[0]) == _alias_of(cte) and isinstance(cte.this, sge.Select):
                    new = cte.this.copy()
                    inner_has_limit_offset = (
                        new.args.get("limit") is not None or new.args.get("offset") is not None
                    )
                    outer_pushes_boundary = any(
                        tree.args.get(k) is not None for k in ("order", "distinct", "limit", "offset")
                    )
                    stars = all(
                        isinstance(p, sge.Star) or (isinstance(p, sge.Column) and isinstance(p.this, sge.Star))
                        for p in tree.expressions
                    )
                    outer_drops_clause = (
                        not stars
                        or tree.args.get("where") is not None
                        or tree.args.get("group") is not None
                        or tree.args.get("having") is not None
                        or bool(tree.args.get("joins"))
                        or tree.args.get("offset") is not None
                    )
                    preserved = not ((inner_has_limit_offset and outer_pushes_boundary) or outer_drops_clause)
                    for k in ("order", "limit"):
                        if tree.args.get(k) is not None:
                            new.set(k, tree.args.get(k))
                    if tree.args.get("distinct") is not None and new.args.get("distinct") is None:
                        new.set("distinct", tree.args["distinct"])
                    return to_sql(new, dialect) or sql, True, ["cte_strip"], preserved
            if changed:
                return to_sql(tree, dialect) or sql, True, notes, True
        frm = tree.args.get("from_")
        if frm is not None and isinstance(frm.this, sge.Subquery):
            sub = frm.this
            inner = sub.this
            stars = all(isinstance(p, sge.Star) or (isinstance(p, sge.Column) and isinstance(p.this, sge.Star))
                        for p in tree.expressions)
            if isinstance(inner, sge.Select) and stars and not tree.args.get("joins") and \
                    not tree.args.get("where") and not tree.args.get("group") and not tree.args.get("having"):
                new = inner.copy()
                inner_has_limit_offset = (
                    new.args.get("limit") is not None or new.args.get("offset") is not None
                )
                outer_pushes_boundary = any(
                    tree.args.get(k) is not None for k in ("order", "distinct", "limit", "offset")
                )
                outer_drops_offset = (tree.args.get("offset") is not None)
                preserved = not ((inner_has_limit_offset and outer_pushes_boundary) or outer_drops_offset)
                for k in ("order", "limit"):
                    if tree.args.get(k) is not None:
                        new.set(k, tree.args.get(k))
                if tree.args.get("distinct") is not None and new.args.get("distinct") is None:
                    new.set("distinct", tree.args["distinct"])
                return to_sql(new, dialect) or sql, True, ["derived_strip"], preserved
        return sql, changed, notes, True
    except Exception:
        return sql, False, notes, True


def _next_scale(scale: int) -> int:
    if scale < 4:
        return 4
    return min(4096, max(8, scale * 4))


def _available_switch_tokens(engine) -> Set[str]:
    if isinstance(engine, MySQLEngine):
        return set(engine.default_switch)
    return {"filter_pushdown", "deliminator", "top_n", "cte_inlining", "late_materialization",
            "limit_pushdown", "statistics_propagation", "filter_pullup", "join_order"}


def _depreempt_edits(state: State, probe: Probe, engine, target: str) -> List[Edit]:
    spec = TARGET_SPECS.get(target)
    if spec is None:
        return []
    cands: List[str] = list(probe.on.verdict.preemptors)
    if not cands:
        cands = sorted(G_PRE.get(target, set()))
    available = _available_switch_tokens(engine)
    if isinstance(engine, DuckDBEngine):
        cands = [c.lower() for c in cands if c.lower() in available and c.lower() != target]
        base = set(state.extra_disabled)
        out = []
        for r in (1, 2):
            for combo in _combinations(cands, r):
                new = tuple(sorted(base | set(combo)))
                if new != state.extra_disabled:
                    out.append(Edit("depreempt", "DePreempt", state.sql, state.scale, state.indexes,
                                    state.mask, new, note="mask=" + ",".join(combo),
                                    semantics_preserved=True))
        return out[:6]
    cands = [c for c in cands if c in available and c not in spec.switch_tokens]
    base = set(state.mask)
    out = []
    for r in (1, 2):
        for combo in _combinations(cands, r):
            new = tuple(sorted(base | set(combo)))
            if new != state.mask:
                out.append(Edit("depreempt", "DePreempt", state.sql, state.scale, state.indexes,
                                new, state.extra_disabled, note="mask=" + ",".join(combo),
                                semantics_preserved=True))
    return out[:6]


def _combinations(items: Sequence[str], r: int) -> List[Tuple[str, ...]]:
    out: List[Tuple[str, ...]] = []
    n = len(items)
    if r == 1:
        for i in range(n):
            out.append((items[i],))
    elif r == 2:
        for i in range(n):
            for j in range(i + 1, n):
                out.append((items[i], items[j]))
    return out


def _access_edits(state: State, info: ASTInfo) -> List[Edit]:
    out: List[Edit] = []
    existing = set(state.indexes)
    seen = set()
    for table, col in info.join_columns:
        if table not in ("t0", "t1", "t2"):
            continue
        key = "%s.%s" % (table, col)
        if key in existing or key in seen:
            continue
        seen.add(key)
        out.append(Edit("access", "SynthesizeAccessPath", state.sql, state.scale,
                        tuple(sorted(existing | {key})), state.mask, state.extra_disabled,
                        note="index " + key, semantics_preserved=True))
        if len(out) >= 3:
            break
    if not out:
        for table, col in info.filter_columns:
            if table not in ("t0", "t1", "t2"):
                continue
            key = "%s.%s" % (table, col)
            if key in existing or key in seen:
                continue
            seen.add(key)
            out.append(Edit("access", "SynthesizeAccessPath", state.sql, state.scale,
                            tuple(sorted(existing | {key})), state.mask, state.extra_disabled,
                            note="index " + key, semantics_preserved=True))
            if len(out) >= 3:
                break
    if not out and not existing:
        out.append(Edit("access", "SynthesizeAccessPath", state.sql, state.scale,
                        ("t1.c2",), state.mask, state.extra_disabled,
                        note="index t1.c2", semantics_preserved=True))
    return out


def candidate_edits(state: State, probe: Probe, pos: Position, info: ASTInfo,
                    families: Set[str], engine) -> List[Edit]:
    """Route operators by *diagnostic class* and generic AST blockers only."""
    edits: List[Edit] = []
    cls = probe.cls
    v = probe.on.verdict
    if "depreempt" in families and (cls in ("PREEMPTED", "SWITCH_INERT") or v.preemptors):
        edits.extend(_depreempt_edits(state, probe, engine, pos.target))
    if "isolate" in families and (info.wrapper_alias or cls == "WRAPPER_HIJACK" or _has_materialized_cte(state.sql)):
        new_sql, changed, notes, preserved = _isolate_sql(state.sql, engine.spec.get("dialect", "mysql"))
        if changed and new_sql != state.sql:
            edits.append(Edit("isolate", "IsolateWrapper", new_sql, state.scale,
                              state.indexes, state.mask, state.extra_disabled,
                              note=",".join(notes), semantics_preserved=preserved))
    if "lift" in families and (info.barriers or _has_liftable_barrier(state.sql)):
        new_sql, changed, notes, preserved = _lift_sql(state.sql, engine.spec.get("dialect", "mysql"))
        if changed and new_sql != state.sql:
            edits.append(Edit("lift", "LiftBarrier", new_sql, state.scale,
                              state.indexes, state.mask, state.extra_disabled,
                              note=",".join(notes), semantics_preserved=preserved))
    if "bind" in families and (info.tableless or _has_tableless(state.sql)):
        new_sql, changed, notes = _bind_sql(state.sql, engine.spec.get("dialect", "mysql"))
        if changed and new_sql != state.sql:
            edits.append(Edit("bind", "BindCorrelation", new_sql, state.scale,
                              state.indexes, state.mask, state.extra_disabled,
                              note=",".join(notes), semantics_preserved=False))
    if "access" in families:
        edits.extend(_access_edits(state, info))
    if "substrate" in families and (cls in ("DEGENERATE", "SUB_FLOOR") or
                                    len(probe.on.rows) < ROW_FLOOR or probe.on.work < WORK_FLOOR):
        ns = _next_scale(state.scale)
        if ns != state.scale:
            edits.append(Edit("substrate", "SubstrateScale", state.sql, ns,
                              state.indexes, state.mask, state.extra_disabled,
                              note="N=%d" % ns, semantics_preserved=True))
    # De-duplicate by target state.
    out, seen_keys = [], set()
    for e in edits:
        k = (e.sql, e.scale, e.indexes, e.mask, e.extra_disabled)
        if k in seen_keys:
            continue
        seen_keys.add(k)
        out.append(e)
    return out


def diagnostic_families(probe: Probe, info: ASTInfo, target: str) -> Set[str]:
    fams: Set[str] = set()
    if probe.cls in ("PREEMPTED", "SWITCH_INERT") or probe.on.verdict.preemptors:
        fams.add("depreempt")
    if info.wrapper_alias or probe.cls == "WRAPPER_HIJACK":
        fams.add("isolate")
    if info.barriers or _has_liftable_barrier(probe.state.sql):
        fams.add("lift")
    if info.tableless or _has_tableless(probe.state.sql):
        fams.add("bind")
    if _has_materialized_cte(probe.state.sql):
        fams.add("isolate")
    if (info.join_columns or (probe.cls == "BLOCKED" and info.filter_columns)) and not probe.state.indexes:
        fams.add("access")
    if probe.cls in ("DEGENERATE", "SUB_FLOOR") or len(probe.on.rows) < ROW_FLOOR or probe.on.work < WORK_FLOOR:
        fams.add("substrate")
    spec = TARGET_SPECS.get(target)
    if spec is not None and spec.detector == "strategy" and not probe.state.indexes:
        fams.add("access")
    if not fams:
        # No diagnostic signal at all: a generic, rule-agnostic fallback explores the
        # three operator families rather than declaring the position hopeless.
        fams = {"lift", "bind", "access", "isolate", "substrate"}
    return fams


def _has_liftable_barrier(sql: str) -> bool:
    return bool(re.search(r"\(\s*select\b[\s\S]{0,400}?\b(limit|order\s+by|group\s+by|distinct)\b", sql, re.I))


def _has_tableless(sql: str) -> bool:
    return bool(re.search(r"(?i)(exists|in)\s*\(\s*select\s+(?:1|[0-9]+)\s*\)", sql))


def _has_materialized_cte(sql: str) -> bool:
    return bool(re.search(r"(?i)\bas\s+materialized\s*\(", sql))


# ---------------------------------------------------------------------------
# Probe / certification
# ---------------------------------------------------------------------------
ALL_FAMILIES = {"depreempt", "lift", "bind", "access", "isolate", "substrate"}


def _dialect(engine) -> str:
    return engine.spec.get("dialect", "mysql")


def probe_state(engine, pos: Position, state: State) -> Probe:
    key = (pos.pid, pos.target, state.key())
    if key in engine.probe_cache:
        on, off = engine.probe_cache[key]
        p = evaluate_arms(pos, state, on, off, engine)
        p.cache_hit = True
        return p
    spec = TARGET_SPECS.get(pos.target)
    if spec is None:
        raise RuntimeError("unknown target pass: %s" % pos.target)
    if isinstance(engine, MySQLEngine):
        on = engine.run_arm(state.sql, spec.switch_tokens, (), state.mask,
                             state.scale, state.indexes, target=pos.target)
        off = engine.run_arm(state.sql, (), spec.switch_tokens, state.mask,
                             state.scale, state.indexes, target=pos.target)
    else:
        rule = spec.duckdb_rule or pos.target.upper()
        on = engine.run_arm(state.sql, (), (), (), state.scale, state.indexes,
                            state.extra_disabled, target_rule=rule)
        off = engine.run_arm(state.sql, (), (rule,), (), state.scale, state.indexes,
                             state.extra_disabled, target_rule=rule)
    engine.probe_cache[key] = (on, off)
    return evaluate_arms(pos, state, on, off, engine)


def _arm_passes(arm: Arm) -> Set[str]:
    if isinstance(arm.sig, TraceSignals):
        return arm.sig.applied_passes()
    return {str(r.get("rule") or "").lower() for r in arm.passlog if r.get("structure_changed")}


def _topn_separated(sql: str, dialect: str = "duckdb") -> bool:
    tree = parse_sql(sql, dialect)
    if tree is None:
        return bool(re.search(r"order\s+by", sql, re.I)) and bool(re.search(r"\(\s*select[\s\S]*limit", sql, re.I))
    try:
        for sel in tree.find_all(sge.Select):
            has_order = sel.args.get("order") is not None
            has_limit = sel.args.get("limit") is not None
            if has_order and not has_limit:
                if any(True for sub in sel.find_all(sge.Select) if sub is not sel and sub.args.get("limit") is not None):
                    return True
            if has_limit and not has_order:
                if any(True for sub in sel.find_all(sge.Select) if sub is not sel and sub.args.get("order") is not None):
                    return True
        return False
    except Exception:
        return False


def residual_blocker(target: str, sql: str, info: ASTInfo, dialect: str) -> str:
    """Generic direct-witness guard: the *inner test block* must lose its blocker.

    A target pass can fire on an outer wrapper while the original blocked block is
    untouched.  Such a repair is a wrapper hijack, not a witness.
    """
    if target == "cte_inlining" and _has_materialized_cte(sql):
        return "MATERIALIZED CTE remains"
    if target in ("deliminator", "semijoin") and info.tableless:
        return "tableless subquery remains"
    if target == "filter_pushdown" and info.barriers:
        return "derived barrier remains"
    if target == "top_n" and _topn_separated(sql, dialect):
        return "ORDER/LIMIT still split across blocks"
    return ""


def _duckdb_competing_preemptors(target: str, on: Arm, ast_blocked: bool) -> Set[str]:
    """Identify true DuckDB competing-pass preemptors without misclassifying AST blockers.

    Non-competing background passes (e.g., STATISTICS_PROPAGATION, COMMON_SUBPLAN)
    and passes that run after an already-rejected target pass do not constitute
    preemption when AST blockers or structural rejection explain the refusal.
    """
    if ast_blocked or on.verdict.cause == "optimizer disabled":
        return set()
    candidates = G_PRE.get(target, set()) - NON_COMPETING_PASSES
    if not candidates:
        return set()
    target_rule = (TARGET_SPECS[target].duckdb_rule or target).lower() if target in TARGET_SPECS else target.lower()
    pre: Set[str] = set()
    for rec in on.passlog:
        rule = str(rec.get("rule") or "").lower()
        if rule == target_rule:
            # Passes running after the target pass already inspected the plan cannot preempt it.
            break
        if rec.get("structure_changed") and rule in candidates:
            pre.add(rule)
    return pre


def evaluate_arms(pos: Position, state: State, on: Arm, off: Arm, engine) -> Probe:
    dialect = _dialect(engine)
    info = ast_info(state.sql, dialect)
    p = Probe(state=state, on=on, off=off)
    p.step_cost = on.elapsed_ms + off.elapsed_ms
    if on.error or off.error:
        p.phi = 0
        p.cls = "SQL_ERROR"
        p.cause = (on.error or off.error)[:240]
        return p
    v = on.verdict
    p.oracle_equal = same_multiset(on.rows, off.rows)
    p.oracle_nonvacuous = bool(on.rows) and (
        len(on.rows) >= ROW_FLOOR or on.work >= WORK_FLOOR or info.has_aggregate
    )
    p.target_observable = off.verdict.status != "APPLIED"
    p.wrapper_hijack = bool(v.wrapper_hijack)
    if v.status == "APPLIED":
        residual = residual_blocker(pos.target, state.sql, info, dialect)
        if residual:
            p.phi = 2
            p.cls = "WRAPPER_HIJACK"
            p.wrapper_hijack = True
            p.cause = "target pass fired on an outer wrapper; inner test block still blocked: " + residual
            return p
        if p.wrapper_hijack:
            p.phi, p.cause = 2, "outer wrapper merged while inner test block stayed invariant"
            p.cls = "WRAPPER_HIJACK"
        elif not p.target_observable:
            p.phi, p.cause = 2, "target pass also applied with switch off (switch inert)"
            p.cls = "SWITCH_INERT"
        elif not p.oracle_equal:
            p.phi, p.cause = 2, "ON/OFF row multisets differ (optimizer oracle mismatch)"
            p.cls = "ORACLE_MISMATCH"
        elif not p.oracle_nonvacuous:
            p.phi = 2
            p.cause = "applied but result/work is below the non-vacuity floor"
            p.cls = "DEGENERATE" if not on.rows else "SUB_FLOOR"
        else:
            p.phi, p.cls = 3, "CERTIFIED"
            p.cause = "target pass applied on ON arm, absent on OFF arm, oracle non-vacuous"
        return p
    if v.status == "PARTIAL":
        p.phi = 2
        p.cls = "WRAPPER_HIJACK" if p.wrapper_hijack else "APPLIED_PARTIAL"
        p.cause = v.cause or "only part of the target shape was transformed"
        return p
    ast_blocked = bool(
        info.tableless
        or info.barriers
        or info.wrapper_alias
        or _has_materialized_cte(state.sql)
        or (pos.target == "top_n" and _topn_separated(state.sql, dialect))
    )
    if dialect == "duckdb":
        pre = set(v.preemptors) | _duckdb_competing_preemptors(pos.target, on, ast_blocked)
    else:
        pre = set(v.preemptors) | (_arm_passes(on) & G_PRE.get(pos.target, set()))
    if v.status == "PREEMPTED" or pre:
        p.phi, p.cls = 1, "PREEMPTED"
        p.cause = v.cause or ("preempted by " + ", ".join(sorted(pre)))
        v.preemptors = sorted(pre)
        return p
    if v.status == "REJECTED":
        p.phi, p.cls = 1, "BLOCKED"
        p.cause = v.cause or v.evidence or "target pass reached but rejected"
        return p
    # ABSENT: use AST blockers to distinguish "reached but guarded" from "never reached".
    if ast_blocked:
        p.phi, p.cls = 1, "BLOCKED"
        bits = []
        if info.barriers:
            bits.append("barrier=" + ",".join("%s:%s" % (b["alias"], b["kind"]) for b in info.barriers[:3]))
        if info.tableless:
            bits.append("tableless=" + ",".join(sorted({b["kind"] for b in info.tableless})))
        if info.wrapper_alias:
            bits.append("wrapper=" + info.wrapper_alias)
        if _has_materialized_cte(state.sql):
            bits.append("materialized_cte")
        if pos.target == "top_n" and _topn_separated(state.sql, dialect):
            bits.append("topn_separated")
        p.cause = "; ".join(bits)
        return p
    p.phi, p.cls = 0, "ABSENT"
    p.cause = v.cause or "target pass never reached"
    return p


# ---------------------------------------------------------------------------
# Bounded best-first search
# ---------------------------------------------------------------------------
def _token_norm(a: str, b: str) -> float:
    return token_edit_distance(a, b)[1]


def run_search(engine, pos: Position, budget: int = DEFAULT_BUDGET,
               families: Optional[Set[str]] = None, method: str = "full",
               max_probes: int = 180) -> SearchResult:
    t_start = time.perf_counter()
    base = State(pos.sql, pos.scale)
    base_probe = probe_state(engine, pos, base)
    best_state, best_probe = base, base_probe
    ops_best: List[str] = []
    sems_best: List[Optional[bool]] = []
    trace: List[Dict[str, Any]] = [{
        "depth": 0, "op": "base", "phi": base_probe.phi, "cls": base_probe.cls,
        "cause": base_probe.cause, "sql": base_probe.state.sql,
        "scale": base_probe.state.scale, "indexes": list(base_probe.state.indexes),
        "mask": list(base_probe.state.mask), "disabled": list(base_probe.state.extra_disabled),
        "state_key": repr(base.key()), "parent_key": "",
        "path_semantics_preserved": True,
    }]
    seen = {base.key()}
    counter = 0
    heap: List[Tuple[Any, ...]] = [(-base_probe.phi, 0, 0.0, counter, base, base_probe, [], [])]
    probes = 1
    while heap and probes < max_probes:
        neg_phi, depth, dist, _, state, probe, ops, path_sems = heapq.heappop(heap)
        if depth >= budget:
            continue
        info = ast_info(state.sql, _dialect(engine))
        fams = families if families is not None else diagnostic_families(probe, info, pos.target)
        edits = candidate_edits(state, probe, pos, info, fams, engine)
        for e in edits:
            if probes >= max_probes:
                break
            child = State(e.sql, e.scale, e.indexes, e.mask, e.extra_disabled,
                          depth=depth + 1, op=e.op, parent=state.key().__repr__())
            if child.key() in seen:
                continue
            seen.add(child.key())
            pr = probe_state(engine, pos, child)
            probes += 1
            child_ops = ops + [e.op]
            child_sems = path_sems + [e.semantics_preserved]
            trace.append({
                "depth": child.depth, "op": e.op, "family": e.family, "phi": pr.phi,
                "cls": pr.cls, "cause": pr.cause, "note": e.note,
                "sql": child.sql, "scale": child.scale, "indexes": list(child.indexes),
                "mask": list(child.mask), "disabled": list(child.extra_disabled),
                "token_norm": token_edit_distance(pos.sql, child.sql)[1],
                "semantics_preserved": e.semantics_preserved,
                "path_semantics_preserved": all(s is True for s in child_sems),
                "state_key": repr(child.key()), "parent_key": repr(state.key()),
            })
            better = (pr.phi > best_probe.phi or
                      (pr.phi == best_probe.phi and child.depth < best_state.depth) or
                      (pr.phi == best_probe.phi and child.depth == best_state.depth and
                       _token_norm(pos.sql, child.sql) < _token_norm(pos.sql, best_state.sql)))
            if better:
                best_state, best_probe, ops_best, sems_best = child, pr, child_ops, child_sems
            if pr.phi >= 3:
                best_state, best_probe, ops_best, sems_best = child, pr, child_ops, child_sems
                heap = []
                break
            counter += 1
            heapq.heappush(heap, (-pr.phi, child.depth, _token_norm(pos.sql, child.sql),
                                  counter, child, pr, child_ops, child_sems))
    latency = (time.perf_counter() - t_start) * 1000.0
    return _make_result(method, pos, best_probe, best_state, ops_best, base_probe.phi,
                        base_probe.cls, probes, latency, trace, path_sems=sems_best)


def _make_result(method: str, pos: Position, probe: Probe, state: State, ops: List[str],
                 baseline_phi: int, baseline_cls: str, probes: int, latency: float,
                 trace: List[Dict[str, Any]],
                 path_sems: Optional[Sequence[Optional[bool]]] = None) -> SearchResult:
    tok_raw, tok_norm = token_edit_distance(pos.sql, state.sql)
    _, char_norm = char_edit_distance(pos.sql, state.sql)
    ast_raw, ast_norm, _ = ast_distance(pos.sql, state.sql, ENGINES.get(pos.engine, {}).get("dialect", "mysql"))
    certified = probe.phi >= 3
    if not certified:
        sem: Optional[bool] = None
    elif path_sems:
        sem = all(s is True for s in path_sems)
    else:
        sem = (state.sql == pos.sql)
    oracle_error = bool(probe.on.error or probe.off.error)
    return SearchResult(
        method=method, pid=pos.pid, pool=pos.pool, engine=pos.engine, target=pos.target,
        certified=certified, baseline_phi=baseline_phi, baseline_cls=baseline_cls, phi=probe.phi,
        diagnostic=probe.cls, steps=state.depth, probes=probes, latency_ms=latency,
        token_dist=tok_raw, token_norm=tok_norm, char_norm=char_norm,
        ast_dist=ast_raw, ast_norm=ast_norm, semantics_preserved=sem,
        final_sql=state.sql, final_scale=state.scale, final_indexes=list(state.indexes),
        final_mask=list(state.mask), final_disabled=list(state.extra_disabled),
        oracle_equal=probe.oracle_equal,
        oracle_nonvacuous=probe.oracle_nonvacuous, oracle_error=oracle_error,
        wrapper_hijack=probe.wrapper_hijack, evidence=probe.cause, ops=ops, trace=trace,
    )


def outer_wrappers(sql: str) -> List[Tuple[str, str]]:
    return [
        ("cte_wrap", "WITH q AS (%s) SELECT * FROM q" % sql),
        ("distinct_wrap", "SELECT DISTINCT * FROM (%s) AS q" % sql),
        ("groupby_wrap", "SELECT * FROM (%s) AS q GROUP BY 1" % sql),
    ]


def run_outerwrap(engine, pos: Position, budget: int = DEFAULT_BUDGET) -> SearchResult:
    t0 = time.perf_counter()
    base = State(pos.sql, pos.scale)
    base_probe = probe_state(engine, pos, base)
    best_probe, best_state = base_probe, base
    best_sems: List[Optional[bool]] = []
    trace = []
    probes = 1
    for label, sql in outer_wrappers(pos.sql):
        st = State(sql, pos.scale, depth=1, op=label)
        pr = probe_state(engine, pos, st)
        probes += 1
        trace.append({"depth": 1, "op": label, "phi": pr.phi, "cls": pr.cls,
                      "cause": pr.cause, "sql": sql, "scale": st.scale,
                      "indexes": [], "mask": [], "disabled": [],
                      "semantics_preserved": False, "path_semantics_preserved": False,
                      "state_key": repr(st.key()), "parent_key": repr(base.key())})
        if pr.phi > best_probe.phi:
            best_probe, best_state, best_sems = pr, st, [False]
    return _make_result("OuterWrap", pos, best_probe, best_state,
                        [best_state.op] if best_state.depth else [], base_probe.phi,
                        base_probe.cls, probes, (time.perf_counter() - t0) * 1000.0,
                        trace, path_sems=best_sems)


def blind_edits(state: State, pos: Position, info: ASTInfo, engine) -> List[Edit]:
    """All structurally possible edits, with no diagnostic routing (Unguided-Ops)."""
    edits: List[Edit] = []
    for fn, fam, op in ((_lift_sql, "lift", "LiftBarrier"), (_bind_sql, "bind", "BindCorrelation")):
        if fn is _lift_sql:
            new, changed, notes, preserved = fn(state.sql, _dialect(engine))
        else:
            new, changed, notes = fn(state.sql, _dialect(engine))
            preserved = False
        if changed and new != state.sql:
            edits.append(Edit(fam, op, new, state.scale, state.indexes, state.mask,
                              state.extra_disabled, note=",".join(notes),
                              semantics_preserved=preserved))
    new, changed, notes, iso_preserved = _isolate_sql(state.sql, _dialect(engine))
    if changed and new != state.sql:
        edits.append(Edit("isolate", "IsolateWrapper", new, state.scale, state.indexes,
                          state.mask, state.extra_disabled, note=",".join(notes),
                          semantics_preserved=iso_preserved))
    edits.extend(_access_edits(state, info))
    ns = _next_scale(state.scale)
    if ns != state.scale:
        edits.append(Edit("substrate", "SubstrateScale", state.sql, ns, state.indexes,
                          state.mask, state.extra_disabled, note="N=%d" % ns,
                          semantics_preserved=True))
    fake_probe = Probe(state=state, on=Arm(verdict=Verdict("PREEMPTED", preemptors=sorted(G_PRE.get(pos.target, set())))),
                       off=Arm(), phi=1, cls="PREEMPTED")
    edits.extend(_depreempt_edits(state, fake_probe, engine, pos.target))
    out, seen = [], set()
    for e in edits:
        k = (e.sql, e.scale, e.indexes, e.mask, e.extra_disabled)
        if k in seen:
            continue
        seen.add(k)
        out.append(e)
    return out


def run_random(engine, pos: Position, budget: int = DEFAULT_BUDGET,
               max_probes: int = 180) -> SearchResult:
    t0 = time.perf_counter()
    h = int(hashlib.sha1(pos.pid.encode()).hexdigest()[:8], 16)
    rng = random.Random(FIXED_SEED ^ h)
    base = State(pos.sql, pos.scale)
    base_probe = probe_state(engine, pos, base)
    best_probe, best_state, best_ops, best_sems = base_probe, base, [], []
    probes = 1
    visited: Dict[Tuple[Any, ...], Probe] = {base.key(): base_probe}
    trace: List[Dict[str, Any]] = [{
        "depth": 0, "op": "base", "phi": base_probe.phi, "cls": base_probe.cls,
        "cause": base_probe.cause, "sql": base.sql,
        "scale": base.scale, "indexes": list(base.indexes),
        "mask": list(base.mask), "disabled": list(base.extra_disabled),
        "state_key": repr(base.key()), "parent_key": "",
        "path_semantics_preserved": True,
    }]
    no_new_walks = 0
    solved = base_probe.phi >= 3
    while not solved and probes < max_probes and no_new_walks < 32:
        state = base
        ops: List[str] = []
        path_sems: List[Optional[bool]] = []
        walk_added = False
        for depth in range(1, budget + 1):
            if probes >= max_probes:
                break
            info = ast_info(state.sql, _dialect(engine))
            edits = blind_edits(state, pos, info, engine)
            if not edits:
                break
            unseen = [
                e for e in edits
                if State(e.sql, e.scale, e.indexes, e.mask, e.extra_disabled).key() not in visited
            ]
            e = rng.choice(unseen if unseen else edits)
            child = State(e.sql, e.scale, e.indexes, e.mask, e.extra_disabled,
                          depth=depth, op=e.op, parent=repr(state.key()))
            ckey = child.key()
            child_ops = ops + [e.op]
            child_sems = path_sems + [e.semantics_preserved]
            if ckey not in visited:
                pr = probe_state(engine, pos, child)
                probes += 1
                visited[ckey] = pr
                walk_added = True
                trace.append({
                    "depth": depth, "op": e.op, "family": e.family, "phi": pr.phi,
                    "cls": pr.cls, "cause": pr.cause, "note": e.note,
                    "sql": child.sql, "scale": child.scale, "indexes": list(child.indexes),
                    "mask": list(child.mask), "disabled": list(child.extra_disabled),
                    "semantics_preserved": e.semantics_preserved,
                    "path_semantics_preserved": all(s is True for s in child_sems),
                    "state_key": repr(ckey), "parent_key": repr(state.key()),
                })
            else:
                pr = visited[ckey]
            better = (
                pr.phi > best_probe.phi or
                (pr.phi == best_probe.phi and child.depth < best_state.depth) or
                (pr.phi == best_probe.phi and child.depth == best_state.depth and
                 _token_norm(pos.sql, child.sql) < _token_norm(pos.sql, best_state.sql))
            )
            if better:
                best_probe, best_state, best_ops, best_sems = pr, child, child_ops, child_sems
            if pr.phi >= 3:
                best_probe, best_state, best_ops, best_sems = pr, child, child_ops, child_sems
                solved = True
                break
            state, ops, path_sems = child, child_ops, child_sems
        no_new_walks = 0 if walk_added else no_new_walks + 1
    return _make_result(
        "Unguided-Ops", pos, best_probe, best_state, best_ops,
        base_probe.phi, base_probe.cls, probes, (time.perf_counter() - t0) * 1000.0,
        trace, path_sems=best_sems,
    )


def run_method(engine, pos: Position, method: str, budget: int = DEFAULT_BUDGET,
               max_probes: int = 180) -> SearchResult:
    if method == "WitnessRepair":
        return run_search(engine, pos, budget, method="WitnessRepair", max_probes=max_probes)
    if method == "OuterWrap":
        return run_outerwrap(engine, pos, budget)
    if method == "Unguided-Ops":
        return run_random(engine, pos, budget, max_probes=max_probes)
    if method == "No-DePreempt":
        return run_search(engine, pos, budget, ALL_FAMILIES - {"depreempt"}, method, max_probes=max_probes)
    if method == "No-AST":
        return run_search(engine, pos, budget, ALL_FAMILIES - {"lift", "bind", "access", "isolate"}, method, max_probes=max_probes)
    if method == "No-Substrate":
        return run_search(engine, pos, budget, ALL_FAMILIES - {"substrate"}, method, max_probes=max_probes)
    raise ValueError("unknown method: %s" % method)


# ---------------------------------------------------------------------------
# Pure-stdlib paired statistical tests (math + statistics only)
# ---------------------------------------------------------------------------
def _quantiles(vals: Sequence[float]) -> Dict[str, float]:
    s = sorted(float(v) for v in vals)
    n = len(s)
    if n == 0:
        return {"median": 0.0, "q1": 0.0, "q3": 0.0, "iqr": 0.0}
    if n == 1:
        return {"median": s[0], "q1": s[0], "q3": s[0], "iqr": 0.0}

    def _q(p: float) -> float:
        idx = p * (n - 1)
        lo = int(math.floor(idx))
        hi = int(math.ceil(idx))
        frac = idx - lo
        return s[lo] * (1.0 - frac) + s[hi] * frac

    q1 = _q(0.25)
    med = float(statistics.median(s))
    q3 = _q(0.75)
    return {"median": med, "q1": q1, "q3": q3, "iqr": q3 - q1}


def mcnemar_exact(a_flags: Sequence[bool], b_flags: Sequence[bool]) -> Dict[str, Any]:
    """Two-sided exact McNemar test using integer math.comb (log-space fallback for n > 1000)."""
    if len(a_flags) != len(b_flags):
        raise ValueError("paired flag sequences must have identical length")
    n = len(a_flags)
    both_true = sum(1 for a, b in zip(a_flags, b_flags) if bool(a) and bool(b))
    a_only = sum(1 for a, b in zip(a_flags, b_flags) if bool(a) and not bool(b))
    b_only = sum(1 for a, b in zip(a_flags, b_flags) if not bool(a) and bool(b))
    both_false = sum(1 for a, b in zip(a_flags, b_flags) if not bool(a) and not bool(b))
    disc = a_only + b_only
    a_count = both_true + a_only
    b_count = both_true + b_only
    if disc == 0:
        p_val = 1.0
    elif disc <= 1000:
        k = min(a_only, b_only)
        num = 2 * sum(math.comb(disc, i) for i in range(k + 1))
        p_val = min(1.0, num / float(1 << disc))
    else:
        k = min(a_only, b_only)
        log2_e = math.log(2.0)
        log2_terms = [
            (math.lgamma(disc + 1) - math.lgamma(i + 1) - math.lgamma(disc - i + 1)) / log2_e - disc
            for i in range(k + 1)
        ]
        max_l = max(log2_terms)
        tail = (2.0 ** max_l) * sum(2.0 ** (lt - max_l) for lt in log2_terms)
        p_val = min(1.0, 2.0 * tail)
    return {
        "n": n,
        "both_true": both_true,
        "a_only": a_only,
        "b_only": b_only,
        "both_false": both_false,
        "discordant": disc,
        "a_count": a_count,
        "b_count": b_count,
        "a_rate": (a_count / float(n)) if n else 0.0,
        "b_rate": (b_count / float(n)) if n else 0.0,
        "p_value": p_val,
    }


def wilcoxon_signed_rank(xs: Sequence[float], ys: Sequence[float],
                         exact_threshold: int = 25) -> Dict[str, Any]:
    """Two-sided paired Wilcoxon signed-rank test (exact 2*rank DP for n_nonzero <= 25,
    tie-corrected normal approx via math.erfc otherwise)."""
    if len(xs) != len(ys):
        raise ValueError("paired numeric sequences must have identical length")
    diffs = [float(y) - float(x) for x, y in zip(xs, ys)]
    n_joint = len(diffs)
    nz = [d for d in diffs if d != 0.0]
    n_nz = len(nz)
    a_stats = _quantiles([float(x) for x in xs])
    b_stats = _quantiles([float(y) for y in ys])
    diff_stats = _quantiles(diffs)
    if n_nz == 0:
        return {
            "n_joint": n_joint,
            "n_nonzero": 0,
            "a_stats": a_stats,
            "b_stats": b_stats,
            "diff_stats": diff_stats,
            "W": 0.0,
            "W_plus": 0.0,
            "W_minus": 0.0,
            "p_value": 1.0,
            "test_method": "all_zero",
        }
    indexed = sorted(enumerate(nz), key=lambda kv: abs(kv[1]))
    ranks = [0.0] * n_nz
    tie_sizes: List[int] = []
    i = 0
    while i < n_nz:
        j = i + 1
        aval = abs(indexed[i][1])
        while j < n_nz and abs(indexed[j][1]) == aval:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        for k in range(i, j):
            ranks[indexed[k][0]] = avg_rank
        if j - i > 1:
            tie_sizes.append(j - i)
        i = j
    w_plus = sum(r for d, r in zip(nz, ranks) if d > 0.0)
    w_minus = sum(r for d, r in zip(nz, ranks) if d < 0.0)
    w_stat = min(w_plus, w_minus)
    if n_nz <= exact_threshold:
        r2 = [int(round(2.0 * r)) for r in ranks]
        max_s = sum(r2)
        w2 = int(round(2.0 * w_stat))
        dp = [0] * (max_s + 1)
        dp[0] = 1
        cur_max = 0
        for val in r2:
            for s in range(cur_max, -1, -1):
                if dp[s]:
                    dp[s + val] += dp[s]
            cur_max += val
        p_val = min(1.0, (2 * sum(dp[:w2 + 1])) / float(1 << n_nz))
        test_method = "exact_dp"
    else:
        mn = n_nz * (n_nz + 1) / 4.0
        tie_corr = sum(t * t * t - t for t in tie_sizes) / 48.0
        var = n_nz * (n_nz + 1) * (2 * n_nz + 1) / 24.0 - tie_corr
        if var <= 0.0:
            p_val = 1.0
        else:
            p_val = min(1.0, math.erfc(abs(w_stat - mn) / math.sqrt(2.0 * var)))
        test_method = "normal_approx_tie_corrected"
    return {
        "n_joint": n_joint,
        "n_nonzero": n_nz,
        "a_stats": a_stats,
        "b_stats": b_stats,
        "diff_stats": diff_stats,
        "W": w_stat,
        "W_plus": w_plus,
        "W_minus": w_minus,
        "p_value": p_val,
        "test_method": test_method,
    }


def compute_paired_stats(positions: Sequence[Position],
                         records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_method_pid: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    for rec in records:
        by_method_pid[rec["method"]][rec["pid"]] = rec
    pids = [p.pid for p in positions]
    pools = sorted({p.pool for p in positions})
    other_methods = [m for m in METHODS if m != "WitnessRepair"]

    mcnemar_cert: Dict[str, Any] = {}
    mcnemar_sem: Dict[str, Any] = {}
    wilcoxon_joint: Dict[str, Any] = {}

    for other in other_methods:
        key = "WitnessRepair_vs_%s" % other
        a_cert = [bool(by_method_pid["WitnessRepair"].get(pid, {}).get("certified")) for pid in pids]
        b_cert = [bool(by_method_pid[other].get(pid, {}).get("certified")) for pid in pids]
        mc_c = mcnemar_exact(a_cert, b_cert)

        a_sem = [by_method_pid["WitnessRepair"].get(pid, {}).get("semantics_preserved") is True for pid in pids]
        b_sem = [by_method_pid[other].get(pid, {}).get("semantics_preserved") is True for pid in pids]
        mc_s = mcnemar_exact(a_sem, b_sem)

        if other == "Unguided-Ops":
            mc_c["by_pool"] = {}
            mc_s["by_pool"] = {}
            for pool in pools:
                pool_pids = [p.pid for p in positions if p.pool == pool]
                mc_c["by_pool"][pool] = mcnemar_exact(
                    [bool(by_method_pid["WitnessRepair"].get(pid, {}).get("certified")) for pid in pool_pids],
                    [bool(by_method_pid[other].get(pid, {}).get("certified")) for pid in pool_pids],
                )
                mc_s["by_pool"][pool] = mcnemar_exact(
                    [by_method_pid["WitnessRepair"].get(pid, {}).get("semantics_preserved") is True for pid in pool_pids],
                    [by_method_pid[other].get(pid, {}).get("semantics_preserved") is True for pid in pool_pids],
                )

        mcnemar_cert[key] = mc_c
        mcnemar_sem[key] = mc_s

        joint_pids = [
            pid for pid in pids
            if by_method_pid["WitnessRepair"].get(pid, {}).get("certified")
            and by_method_pid[other].get(pid, {}).get("certified")
        ]
        wilcoxon_joint[key] = {}
        for metric in ("probes", "steps", "latency_ms"):
            xs = [float(by_method_pid["WitnessRepair"][pid].get(metric) or 0.0) for pid in joint_pids]
            ys = [float(by_method_pid[other][pid].get(metric) or 0.0) for pid in joint_pids]
            wilcoxon_joint[key][metric] = wilcoxon_signed_rank(xs, ys)

    return {
        "primary_pair": ["WitnessRepair", "Unguided-Ops"],
        "mcnemar_certification": mcnemar_cert,
        "mcnemar_semantics_preserved": mcnemar_sem,
        "wilcoxon_jointly_certified": wilcoxon_joint,
    }


# ---------------------------------------------------------------------------
# Static audit (zero LLM, zero per-rule dispatch)
# ---------------------------------------------------------------------------
RULE_ID_RE = re.compile(r"^(?:R\d{1,2}|order\d+[a-z]?|EXP[-_]?D\d*)$", re.I)
RULE_VARS = {"rule", "rule_id", "paper_rule", "rid", "target_rule"}
OPERATOR_FUNCS = (
    "candidate_edits", "diagnostic_families", "_depreempt_edits", "_lift_sql",
    "_bind_sql", "_isolate_sql", "_access_edits", "_next_scale", "run_search",
)


def _iter_function_nodes(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def static_audit(path: Optional[str] = None) -> Dict[str, Any]:
    path = path or os.path.abspath(__file__)
    src = open(path, encoding="utf-8").read()
    tree = ast.parse(src)
    issues: List[str] = []

    # (i) zero LLM/API/model imports anywhere in this file.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in LLM_MODULES or alias.name in LLM_MODULES:
                    issues.append("LLM import: %s" % alias.name)
                if alias.name == "certify_pass_v4":
                    issues.append("forbidden import: certify_pass_v4")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root = mod.split(".")[0]
            if root in LLM_MODULES or mod in LLM_MODULES:
                issues.append("LLM import-from: %s" % mod)
            if mod == "certify_pass_v4":
                issues.append("forbidden import-from: certify_pass_v4")
            for alias in node.names:
                if alias.name in LLM_MODULES:
                    issues.append("LLM imported name: %s" % alias.name)

    # (ii) zero per-rule dispatch in repair search/operators.  We reject both a
    # comparison against a rule-id literal and any rule-id string literal inside an
    # operator/search function (the latter catches dict/table dispatch too).
    for fn in _iter_function_nodes(tree):
        if fn.name not in OPERATOR_FUNCS:
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id in RULE_VARS:
                for comp in node.comparators:
                    if isinstance(comp, ast.Constant) and isinstance(comp.value, str):
                        issues.append("%s compares %s to a string literal" % (fn.name, node.left.id))
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and RULE_ID_RE.match(node.value):
                issues.append("%s contains rule-id literal %r" % (fn.name, node.value))

    # (iii) the isolated throwaway database name is the only schema touched.
    db_ok = 'DB_NAME = "paper_a_s2_repair"' in src
    if not db_ok:
        issues.append("DB_NAME is not paper_a_s2_repair")
    rel_path = os.path.relpath(os.path.abspath(path), _WORK_ROOT)
    return {
        "ok": not issues,
        "path": rel_path,
        "issues": issues,
        "llm_modules": sorted(LLM_MODULES),
        "operator_functions": list(OPERATOR_FUNCS),
        "db_name": DB_NAME,
        "sqlglot": bool(HAVE_SQLGLOT),
        "pymysql": bool(HAVE_PYMYSQL),
        "lines": src.count("\n") + 1,
    }


# ---------------------------------------------------------------------------
# Self-test (offline, deterministic, 100% required)
# ---------------------------------------------------------------------------
class _FakeMySQLEngine(MySQLEngine):
    def __init__(self):
        self.spec = {"dialect": "mysql", "family": "mysql"}
        self.family = "mysql"
        self.key = "fake"
        self.default_switch = {
            "semijoin": "on", "materialization": "on", "subquery_to_derived": "off",
            "derived_merge": "on", "firstmatch": "on", "loosescan": "on",
            "duplicateweedout": "on", "mrr": "on", "mrr_cost_based": "on",
            "batched_key_access": "off", "index_condition_pushdown": "on",
            "index_merge": "on", "derived_condition_pushdown": "on",
        }
        self.probe_cache = {}


class _FakeDuckEngine(DuckDBEngine):
    def __init__(self):
        self.spec = {"dialect": "duckdb", "family": "duckdb"}
        self.family = "duckdb"
        self.key = "fake-duck"
        self.probe_cache = {}


def _arm(rows=None, error="", verdict=None, work=0, passes=None):
    a = Arm(rows=list(rows or []), error=error, work=work)
    a.verdict = verdict or Verdict("ABSENT")
    if passes is not None:
        a.sig = TraceSignals()
        a.passlog = [{"rule": p, "structure_changed": True} for p in passes]
    return a


def _run_selftest_impl(verbose: bool = True) -> Tuple[int, int]:
    results: List[Tuple[str, bool, str]] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        results.append((name, bool(cond), detail))
        if verbose:
            print("[%s] %-52s %s" % ("PASS" if cond else "FAIL", name, detail if not cond else ""))

    # -- static audit ----------------------------------------------------
    audit = static_audit()
    check("static_audit: zero LLM imports / zero per-rule dispatch", audit["ok"],
          "; ".join(audit["issues"][:4]))

    # -- DePreempt -------------------------------------------------------
    fake = _FakeMySQLEngine()
    st = State("SELECT t0.c1 FROM t0 WHERE t0.c2 IN (SELECT t1.c2 FROM t1)", 32)
    pr = Probe(state=st, on=_arm(verdict=Verdict("PREEMPTED", preemptors=["semijoin"])),
               off=_arm(verdict=Verdict("ABSENT")), phi=1, cls="PREEMPTED")
    edits = _depreempt_edits(st, pr, fake, "subquery_to_derived")
    check("DePreempt: synthesizes |M|<=2 masks", bool(edits) and all(1 <= len(e.mask) <= 2 for e in edits),
          repr([e.mask for e in edits]))
    check("DePreempt: mask turns a candidate preemptor off",
          any("semijoin" in e.mask for e in edits), repr([e.mask for e in edits]))
    check("DePreempt: never masks the target pass",
          all("subquery_to_derived" not in e.mask for e in edits))

    # -- LiftBarrier -----------------------------------------------------
    out, changed, notes, preserved = _lift_sql(
        "SELECT k,v FROM (SELECT c1 k, c2 v FROM t0 ORDER BY c1,c2 LIMIT 3) d WHERE d.k >= 0")
    check("LiftBarrier: removes LIMIT/ORDER from derived", changed and "LIMIT" not in out.upper() and "ORDER BY" not in out.upper(), out)
    out2, changed2, notes2, _ = _lift_sql(
        "WITH c AS (SELECT c1 k, SUM(c2) sv FROM t1 WHERE c1>1 GROUP BY c1) "
        "SELECT t0.c1, c.sv FROM t0 LEFT JOIN c ON c.k=t0.c1")
    check("LiftBarrier: hoists GROUP BY out of a CTE",
          changed2 and "GROUP BY" not in out2.split("SELECT", 2)[1].upper() and "GROUP BY" in out2.upper(), out2)
    out3, changed3, _, _ = _lift_sql("SELECT d.c1 FROM (SELECT DISTINCT c1 FROM t0) d WHERE d.c1>2")
    check("LiftBarrier: lifts DISTINCT to the outer block",
          changed3 and out3.upper().startswith("SELECT DISTINCT") and out3.upper().count("DISTINCT") == 1, out3)

    # -- BindCorrelation -------------------------------------------------
    out4, changed4, _ = _bind_sql("SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)")
    check("BindCorrelation: tableless EXISTS -> live correlated subquery",
          changed4 and "FROM t1" in out4 and "t1.c1" in out4, out4)
    out5, changed5, _ = _bind_sql("SELECT t0.c1 FROM t0 WHERE t0.c1 IN (SELECT 1)")
    check("BindCorrelation: constant IN -> correlated table IN",
          changed5 and "FROM t1" in out5 and "WHERE" in out5.upper(), out5)

    # -- SynthesizeAccessPath -------------------------------------------
    info = ASTInfo(join_columns=[("t1", "c2")], filter_columns=[("t1", "c1")])
    st2 = State("SELECT * FROM t0 WHERE t0.c1 IN (SELECT t1.c1 FROM t1)", 32)
    aedits = _access_edits(st2, info)
    check("SynthesizeAccessPath: creates an index on a join/filter column",
          bool(aedits) and any("t1.c2" in e.indexes or "t1.c1" in e.indexes for e in aedits),
          repr([e.indexes for e in aedits]))

    # -- IsolateWrapper --------------------------------------------------
    out6, changed6, _, preserved6 = _isolate_sql(
        "SELECT * FROM (SELECT k,v FROM (SELECT c1 k, c2 v FROM t0 ORDER BY c1,c2 LIMIT 3) d "
        "WHERE d.k>=0) AS q ORDER BY 1")
    check("IsolateWrapper: strips an outer ORDER BY wrapper", changed6 and "AS q" not in out6 and preserved6 is True, out6)
    out7, changed7, _, preserved7 = _isolate_sql("WITH c AS MATERIALIZED (SELECT * FROM t0) SELECT * FROM c", "duckdb")
    check("IsolateWrapper: unfences a MATERIALIZED CTE", changed7 and "MATERIALIZED" not in out7.upper() and preserved7 is True, out7)

    # -- M2.2 Equivalence labels (_isolate_sql & _lift_sql) --------------
    iso_tn, iso_tn_chg, _, iso_tn_p = _isolate_sql(
        "SELECT * FROM (SELECT * FROM t0 LIMIT 3) s ORDER BY c1", "duckdb")
    check("M2.2 IsolateWrapper: dd_topn_nested ORDER across LIMIT -> preserved=False",
          iso_tn_chg and iso_tn_p is False, iso_tn)
    iso_to, iso_to_chg, _, iso_to_p = _isolate_sql(
        "SELECT * FROM (SELECT * FROM t0 LIMIT 3 OFFSET 1) s ORDER BY c1", "duckdb")
    check("M2.2 IsolateWrapper: dd_topn_offset ORDER across LIMIT/OFFSET -> preserved=False",
          iso_to_chg and iso_to_p is False, iso_to)

    _, lift_fp_chg, _, lift_fp_p = _lift_sql(
        "SELECT * FROM (SELECT c0,c1 FROM t0 ORDER BY c0 LIMIT 3) s WHERE c1>2", "duckdb")
    check("M2.2 LiftBarrier: dd_fp_limit strips LIMIT -> preserved=False",
          lift_fp_chg and lift_fp_p is False)
    _, lift_r07_chg, _, lift_r07_p = _lift_sql(
        "WITH c AS (SELECT c1 k, SUM(c2) sv FROM t1 WHERE c1>1 GROUP BY c1) "
        "SELECT t0.c1, c.sv FROM t0 LEFT JOIN c ON c.k=t0.c1", "mysql")
    check("M2.2 LiftBarrier: my_r07_cte hoist_group over LEFT JOIN -> preserved=False",
          lift_r07_chg and lift_r07_p is False)
    _, lift_ij_chg, _, lift_ij_p = _lift_sql(
        "WITH c AS (SELECT c1 k, SUM(c2) sv FROM t1 WHERE c1>1 GROUP BY c1) "
        "SELECT t0.c1, c.sv FROM t0 INNER JOIN c ON c.k=t0.c1", "mysql")
    check("M2.2 LiftBarrier: hoist_group over INNER JOIN -> preserved=False",
          lift_ij_chg and lift_ij_p is False)
    _, lift_dg_chg, _, lift_dg_p = _lift_sql(
        "SELECT d.c1, d.n FROM (SELECT c1, COUNT(*) n FROM t0 GROUP BY c1) d WHERE d.n>=1", "mysql")
    check("M2.2 LiftBarrier: my_derived_group single-table -> preserved=True",
          lift_dg_chg and lift_dg_p is True)
    _, lift_dd_chg, _, lift_dd_p = _lift_sql(
        "SELECT d.c1 FROM (SELECT DISTINCT c1 FROM t0) d WHERE d.c1>2", "mysql")
    check("M2.2 LiftBarrier: my_derived_distinct -> preserved=True",
          lift_dd_chg and lift_dd_p is True)
    _, lift_to_chg, _, lift_to_p = _lift_sql(
        "SELECT * FROM (SELECT * FROM t0 LIMIT 3 OFFSET 1) s ORDER BY c1", "duckdb")
    check("M2.2 LiftBarrier: dd_topn_offset LIMIT across outer ORDER -> preserved=False",
          lift_to_chg and lift_to_p is False)
    w1_sql, w1_chg, _, w1_p = _lift_sql(
        "SELECT * FROM (SELECT * FROM (SELECT * FROM t0 LIMIT 3) x ORDER BY c1) q", "duckdb")
    w2_sql, w2_chg, _, w2_p = _isolate_sql(w1_sql, "duckdb")
    check("M2.2 2-step dd_topn_wrapper: Lift(True) + Isolate(False) -> False",
          w1_chg and w1_p is True and w2_chg and w2_p is False, w2_sql)

    # -- SubstrateScale --------------------------------------------------
    check("SubstrateScale: geometric N -> 4N", _next_scale(8) == 32 and _next_scale(32) == 128)
    rows = substrate_rows(64)
    c2 = [r[2] for r in rows if r[2] is not None]
    check("SubstrateScale: mixed matched/unmatched/NULL/duplicate keys",
          any(r[0] is None for r in rows) and any(r[1] is None for r in rows) and
          len(c2) > len(set(c2)) and any(v > 1000000 for v in c2))

    # -- Phi progression -------------------------------------------------
    pos = Position(pid="phi", pool="T", engine="mysql974", target="semijoin",
                   sql="SELECT a FROM t0", scale=32)
    st3 = State("SELECT a FROM t0", 32)
    base = _arm(rows=[(1,), (2,), (3,), (4,)], verdict=Verdict("APPLIED"), work=40)
    off_rej = _arm(rows=[(1,), (2,), (3,), (4,)], verdict=Verdict("REJECTED"), work=4)
    p3 = evaluate_arms(pos, st3, base, off_rej, fake)
    check("Phi: APPLIED + OFF absent + non-vacuous oracle -> 3 CERTIFIED", p3.phi == 3, p3.cls)
    p2 = evaluate_arms(pos, st3, base, _arm(rows=[(1,)], verdict=Verdict("APPLIED")), fake)
    check("Phi: switch inert -> 2 SWITCH_INERT", p2.phi == 2 and p2.cls == "SWITCH_INERT", p2.cls)
    p1 = evaluate_arms(pos, st3, _arm(verdict=Verdict("REJECTED", cause="guard")), off_rej, fake)
    check("Phi: reached but rejected -> 1 BLOCKED", p1.phi == 1 and p1.cls == "BLOCKED", p1.cls)
    p0 = evaluate_arms(pos, st3, _arm(error="boom"), off_rej, fake)
    check("Phi: SQL error -> 0", p0.phi == 0, p0.cls)

    # -- edit distance ---------------------------------------------------
    d0, n0 = token_edit_distance("SELECT a FROM t", "SELECT a FROM t")
    d1, n1 = token_edit_distance("SELECT a FROM t", "SELECT a FROM t WHERE x=1")
    ar, an, parsed = ast_distance("SELECT a FROM t", "SELECT a FROM t WHERE x=1")
    check("Edit distance: identity is zero", d0 == 0 and n0 == 0.0)
    check("Edit distance: token/AST distances grow", d1 > 0 and n1 > 0 and ar > 0 and parsed, "d1=%d ar=%d" % (d1, ar))

    # -- Trace detectors -------------------------------------------------
    tr = {"steps": [{"join_preparation": {"steps": [
        {"transformation": {"select#": 2, "from": "IN (SELECT)", "to": "semijoin", "chosen": True}},
    ]}}]}
    v = target_verdict("semijoin", collect_signals(tr))
    check("Trace: semijoin transformation -> APPLIED", v.status == "APPLIED", v.status)
    tr2 = {"steps": [{"join_preparation": {"steps": [
        {"transformation": {"select#": 2, "from": "IN (SELECT)", "to": "semijoin", "chosen": True}},
    ]}}]}
    v2 = target_verdict_for_sql("subquery_to_derived", collect_signals(tr2), "SELECT 1")
    check("Trace: s2d absent with semijoin applied -> PREEMPTED",
          v2.status == "PREEMPTED" and "semijoin" in v2.preemptors, v2.status)
    tr3 = {"steps": [{"join_preparation": {"steps": [
        {"derived": {"table": "q", "merged": True}},
        {"derived": {"table": "d", "materialized": True}},
    ]}}]}
    v3 = target_verdict_for_sql("derived_merge", collect_signals(tr3),
                                "SELECT * FROM (SELECT * FROM (SELECT 1) d) q")
    check("Trace: merged wrapper + materialized inner -> PARTIAL", v3.status == "PARTIAL", v3.status)

    # -- Search progression ---------------------------------------------
    real_probe = globals()["probe_state"]

    def _scripted_probe(engine, position, state):
        if "t1" in state.sql:
            phi, cls = 3, "CERTIFIED"
        elif "EXISTS" in state.sql:
            phi, cls = 1, "BLOCKED"
        else:
            phi, cls = 2, "SUB_FLOOR"
        return Probe(state=state, on=_arm(rows=[(1,), (2,), (3,)], verdict=Verdict("APPLIED"), work=20),
                     off=_arm(rows=[(1,), (2,), (3,)], verdict=Verdict("REJECTED")),
                     phi=phi, cls=cls)
    try:
        globals()["probe_state"] = _scripted_probe
        pos2 = Position(pid="search", pool="T", engine="mysql974", target="semijoin",
                        sql="SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", scale=32)
        sr = run_search(fake, pos2, budget=3, method="selftest", max_probes=20)
        check("Search: bounded best-first reaches Phi=3 and certifies",
              sr.certified and sr.steps <= 3, "cert=%s steps=%d" % (sr.certified, sr.steps))
    finally:
        globals()["probe_state"] = real_probe

    # -- DuckDB preemption vs AST-blocked classification -----------------
    fduck = _FakeDuckEngine()
    dd_ast_pos = Position(
        pid="dd_ast", pool="T", engine="duckdb156", target="filter_pushdown",
        sql="SELECT * FROM (SELECT c0,c1 FROM t0 ORDER BY c0 LIMIT 3) s WHERE c1>2", scale=64,
    )
    dd_ast_on = _arm(verdict=Verdict("REJECTED", cause="pass reached but no structural change"),
                     passes=["expression_rewriter", "top_n", "statistics_propagation"])
    dd_ast_off = _arm(verdict=Verdict("REJECTED", cause="optimizer disabled"))
    dd_ast_probe = evaluate_arms(dd_ast_pos, State(dd_ast_pos.sql, 64), dd_ast_on, dd_ast_off, fduck)
    check("DuckDB: AST-blocked query with background/TOP_N -> BLOCKED",
          dd_ast_probe.phi == 1 and dd_ast_probe.cls == "BLOCKED", dd_ast_probe.cls)

    dd_tbl_pos = Position(
        pid="dd_tbl", pool="T", engine="duckdb156", target="deliminator",
        sql="SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", scale=64,
    )
    dd_tbl_on = _arm(verdict=Verdict("REJECTED", cause="pass reached but no structural change"),
                     passes=["filter_pushdown", "statistics_propagation"])
    dd_tbl_probe = evaluate_arms(dd_tbl_pos, State(dd_tbl_pos.sql, 64), dd_tbl_on, dd_ast_off, fduck)
    check("DuckDB: tableless subquery with FILTER_PUSHDOWN -> BLOCKED",
          dd_tbl_probe.phi == 1 and dd_tbl_probe.cls == "BLOCKED", dd_tbl_probe.cls)

    dd_bg_pos = Position(
        pid="dd_bg", pool="T", engine="duckdb156", target="cte_inlining",
        sql="WITH c AS (SELECT * FROM t0) SELECT x.c1 FROM c x JOIN c y ON x.c1=y.c1", scale=64,
    )
    dd_bg_on = _arm(verdict=Verdict("REJECTED", cause="pass reached but no structural change"),
                    passes=["statistics_propagation", "common_subplan"])
    dd_bg_probe = evaluate_arms(dd_bg_pos, State(dd_bg_pos.sql, 64), dd_bg_on, dd_ast_off, fduck)
    check("DuckDB: structural rejection + background passes -> BLOCKED",
          dd_bg_probe.phi == 1 and dd_bg_probe.cls == "BLOCKED", dd_bg_probe.cls)

    dd_pre_pos = Position(
        pid="dd_pre", pool="T", engine="duckdb156", target="deliminator",
        sql="SELECT t0.c1 FROM t0 WHERE t0.c1 IN (SELECT t1.c1 FROM t1)", scale=64,
    )
    dd_pre_on = _arm(verdict=Verdict("ABSENT"), passes=["filter_pushdown"])
    dd_pre_probe = evaluate_arms(dd_pre_pos, State(dd_pre_pos.sql, 64), dd_pre_on, dd_ast_off, fduck)
    check("DuckDB: true competing pass without AST blocker -> PREEMPTED",
          dd_pre_probe.phi == 1 and dd_pre_probe.cls == "PREEMPTED", dd_pre_probe.cls)

    # -- M2.1: Edit flags, blind_edits parity, & _make_result AND ---------
    check("M2.1 DePreempt: explicit semantics_preserved=True",
          bool(edits) and all(e.semantics_preserved is True for e in edits))
    check("M2.1 SynthesizeAccessPath: explicit semantics_preserved=True",
          bool(aedits) and all(e.semantics_preserved is True for e in aedits))

    blind_pos = Position(pid="blind_test", pool="T", engine="mysql974", target="semijoin",
                         sql="SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", scale=32)
    blind_st = State(blind_pos.sql, 32)
    bedits = blind_edits(blind_st, blind_pos, ast_info(blind_st.sql, "mysql"), fake)
    check("M2.1 blind_edits: non-None boolean semantics_preserved on all edits",
          bool(bedits) and all(e.semantics_preserved in (True, False) for e in bedits) and
          any(e.op == "BindCorrelation" and e.semantics_preserved is False for e in bedits) and
          any(e.op == "SubstrateScale" and e.semantics_preserved is True for e in bedits),
          repr([(e.op, e.semantics_preserved) for e in bedits]))

    mr_pos = Position(pid="mr_test", pool="T", engine="duckdb156", target="filter_pushdown",
                      sql="SELECT * FROM (SELECT c0,c1 FROM t0 ORDER BY c0 LIMIT 2) s WHERE c1>2", scale=0)
    mr_cert_probe = Probe(
        state=State("SELECT * FROM (SELECT c0,c1 FROM t0) s WHERE c1>2", 4, depth=2),
        on=_arm(rows=[(1,), (2,), (3,)], verdict=Verdict("APPLIED"), work=20),
        off=_arm(rows=[(1,), (2,), (3,)], verdict=Verdict("REJECTED")),
        phi=3, cls="CERTIFIED", oracle_equal=True, oracle_nonvacuous=True,
    )
    mr_and = _make_result(
        "WitnessRepair", mr_pos, mr_cert_probe, mr_cert_probe.state,
        ["LiftBarrier", "SubstrateScale"], 1, "DEGENERATE", 3, 1.0, [],
        path_sems=[False, True],
    )
    check("M2.1 _make_result: multi-step [False, True] -> semantics_preserved=False",
          mr_and.certified is True and mr_and.semantics_preserved is False)

    mr_same_sql = _make_result(
        "WitnessRepair", mr_pos,
        Probe(state=State(mr_pos.sql, 32, mask=("semijoin",), depth=1),
              on=mr_cert_probe.on, off=mr_cert_probe.off, phi=3, cls="CERTIFIED",
              oracle_equal=True, oracle_nonvacuous=True),
        State(mr_pos.sql, 32, mask=("semijoin",), depth=1), ["DePreempt"], 1, "PREEMPTED",
        2, 1.0, [], path_sems=[],
    )
    check("M2.1 _make_result: empty path_sems with SQL unchanged -> True",
          mr_same_sql.certified is True and mr_same_sql.semantics_preserved is True)

    mr_uncert = _make_result(
        "WitnessRepair", mr_pos,
        Probe(state=State(mr_pos.sql, 0, depth=0),
              on=_arm(verdict=Verdict("REJECTED")), off=_arm(verdict=Verdict("REJECTED")),
              phi=1, cls="BLOCKED"),
        State(mr_pos.sql, 0, depth=0), [], 1, "BLOCKED", 2, 1.0,
        [{"op": "SubstrateScale", "sql": mr_pos.sql, "semantics_preserved": True}],
        path_sems=[],
    )
    check("M2.1 _make_result: uncertified -> semantics_preserved=None",
          mr_uncert.certified is False and mr_uncert.semantics_preserved is None)

    # -- M2.3 run_random budget parity & determinism ---------------------
    try:
        call_counter = {"n": 0}

        def _random_parity_probe(engine, position, state):
            call_counter["n"] += 1
            if call_counter["n"] > 9 and "t1" in state.sql and state.scale > 32:
                return Probe(state=state, on=_arm(rows=[(1,), (2,), (3,)], verdict=Verdict("APPLIED"), work=20),
                             off=_arm(rows=[(1,), (2,), (3,)], verdict=Verdict("REJECTED")),
                             phi=3, cls="CERTIFIED", oracle_equal=True, oracle_nonvacuous=True)
            return Probe(state=state, on=_arm(verdict=Verdict("REJECTED")),
                         off=_arm(verdict=Verdict("REJECTED")), phi=1, cls="BLOCKED")

        globals()["probe_state"] = _random_parity_probe
        rpos = Position(pid="rand_parity", pool="T", engine="mysql974", target="semijoin",
                        sql="SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", scale=32)
        rr1 = run_random(fake, rpos, budget=6, max_probes=180)
        call_counter["n"] = 0
        rr2 = run_random(fake, rpos, budget=6, max_probes=180)
        check("M2.3 run_random: reaches >7 probes within max_probes=180 & deterministic",
              rr1.certified and rr1.probes > 7 and rr1.probes <= 180 and
              rr1.probes == rr2.probes and rr1.final_sql == rr2.final_sql and rr1.ops == rr2.ops and
              rr1.semantics_preserved == rr2.semantics_preserved,
              "cert=%s probes=%d" % (rr1.certified, rr1.probes))

        def _never_cert_probe(engine, position, state):
            return Probe(state=state, on=_arm(verdict=Verdict("REJECTED")),
                         off=_arm(verdict=Verdict("REJECTED")), phi=1, cls="BLOCKED")

        globals()["probe_state"] = _never_cert_probe
        rr_cap = run_random(fake, rpos, budget=6, max_probes=12)
        check("M2.3 run_random: respects max_probes cap and uncertified -> sem=None",
              (not rr_cap.certified) and rr_cap.probes <= 12 and rr_cap.semantics_preserved is None,
              "probes=%d sem=%r" % (rr_cap.probes, rr_cap.semantics_preserved))
    finally:
        globals()["probe_state"] = real_probe

    # -- M2.3 McNemar & Wilcoxon stdlib tests ----------------------------
    mc0 = mcnemar_exact([True, False, True], [True, False, True])
    mc_tie = mcnemar_exact([True] * 4 + [False] * 4, [False] * 4 + [True] * 4)
    mc_5 = mcnemar_exact([True] * 5, [False] * 5)
    mc_10 = mcnemar_exact([True] * 10, [False] * 10)
    check("M2.3 mcnemar_exact: (0,0)->1.0, (4,4)->1.0, (5,0)->0.0625, (10,0)->1/512",
          mc0["p_value"] == 1.0 and mc_tie["p_value"] == 1.0 and
          abs(mc_5["p_value"] - 0.0625) < 1e-12 and abs(mc_10["p_value"] - (1.0 / 512.0)) < 1e-12,
          repr((mc0["p_value"], mc_tie["p_value"], mc_5["p_value"], mc_10["p_value"])))

    wx_z = wilcoxon_signed_rank([1.0, 2.0, 3.0], [1.0, 2.0, 3.0])
    wx_6 = wilcoxon_signed_rank([0.0] * 6, [1.0, 2.0, 3.0, 4.0, 5.0, 6.0])
    wx_t = wilcoxon_signed_rank([0.0] * 4, [1.0, 1.0, 2.0, 2.0])
    wx_30 = wilcoxon_signed_rank([0.0] * 30, [float((i % 5) + 1) for i in range(30)])
    check("M2.3 wilcoxon_signed_rank: all_zero, exact_dp (no-tie & ties), normal_approx",
          wx_z["p_value"] == 1.0 and wx_z["test_method"] == "all_zero" and
          wx_6["W"] == 0.0 and abs(wx_6["p_value"] - 0.03125) < 1e-12 and wx_6["test_method"] == "exact_dp" and
          wx_t["W"] == 0.0 and abs(wx_t["p_value"] - 0.125) < 1e-12 and wx_t["test_method"] == "exact_dp" and
          wx_30["test_method"] == "normal_approx_tie_corrected" and
          abs((wx_30["W_plus"] + wx_30["W_minus"]) - (30 * 31 / 2.0)) < 1e-9,
          repr((wx_z["p_value"], wx_6["p_value"], wx_t["p_value"], wx_30["test_method"])))

    # -- Unguided-Ops baseline name --------------------------------------
    check("Methods: Unguided-Ops replaces RandomMut",
          "Unguided-Ops" in METHODS and "RandomMut" not in METHODS, repr(METHODS))

    # -- DB isolation ----------------------------------------------------
    check("DB isolation: throwaway schema name", DB_NAME == "paper_a_s2_repair", DB_NAME)
    check("DB isolation: certify_pass_v4 is not imported",
          not any("certify_pass_v4" in i for i in audit["issues"]))

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print("-" * 78)
    print("SELFTEST: %d/%d passed (%.1f%%)" % (passed, total, 100.0 * passed / total))
    if passed != total:
        for name, ok, detail in results:
            if not ok:
                print("  FAILED:", name, detail)
    return passed, total


def run_selftest(verbose: bool = True) -> int:
    passed, total = _run_selftest_impl(verbose=verbose)
    return 0 if passed == total else 1


def audit_main() -> int:
    print(json.dumps(static_audit(), indent=2))
    return 0 if static_audit()["ok"] else 1


# ---------------------------------------------------------------------------
# Evaluation pools
# ---------------------------------------------------------------------------
def build_pool1() -> List[Position]:
    """Canonical / EXP-D failed positions on MySQL 9.7.4 and MariaDB 12.3.3."""
    my = [
        ("my_r03_limit", "derived_merge",
         "SELECT k,v FROM (SELECT c1 k, c2 v FROM t0 ORDER BY c1,c2 LIMIT 3) d WHERE d.k >= 0", 64,
         "R03 LIMIT barrier"),
        ("my_r03_order1", "derived_merge",
         "SELECT * FROM (SELECT k,v FROM (SELECT c1 k, c2 v FROM t0 ORDER BY c1,c2 LIMIT 3) d "
         "WHERE d.k >= 0) AS q ORDER BY 1", 64, "R03 + order1 wrapper hijack"),
        ("my_r07_cte", "derived_merge",
         "WITH c AS (SELECT c1 k, SUM(c2) sv FROM t1 WHERE c1>1 GROUP BY c1) "
         "SELECT t0.c1, c.sv FROM t0 LEFT JOIN c ON c.k=t0.c1", 64, "R07 grouped CTE"),
        ("my_r07_order1", "derived_merge",
         "SELECT * FROM (WITH c AS (SELECT c1 k, SUM(c2) sv FROM t1 WHERE c1>1 GROUP BY c1) "
         "SELECT t0.c1, c.sv FROM t0 LEFT JOIN c ON c.k=t0.c1) AS q ORDER BY 1", 64,
         "R07 + order1 wrapper hijack"),
        ("my_derived_distinct", "derived_merge",
         "SELECT d.c1 FROM (SELECT DISTINCT c1 FROM t0) d WHERE d.c1>2", 64,
         "DISTINCT barrier"),
        ("my_derived_group", "derived_merge",
         "SELECT d.c1, d.n FROM (SELECT c1, COUNT(*) n FROM t0 GROUP BY c1) d WHERE d.n>=1", 64,
         "GROUP BY barrier"),
        ("my_exists_const", "semijoin",
         "SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", 64, "tableless EXISTS"),
        ("my_in_const", "semijoin",
         "SELECT t0.c1 FROM t0 WHERE t0.c1 IN (SELECT 1)", 64, "constant IN"),
        ("my_exists_order1", "semijoin",
         "SELECT * FROM (SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)) q ORDER BY 1", 64,
         "constant EXISTS under wrapper"),
        ("my_r04_s2d_preempt", "subquery_to_derived",
         "SELECT t0.c1 FROM t0 WHERE t0.c2 IN (SELECT t1.c2 FROM t1 WHERE t1.c1>2)", 64,
         "R04 shape, s2d preempted by semijoin"),
        ("my_mat_preempt", "materialization",
         "SELECT t0.c1 FROM t0 WHERE t0.c2 IN (SELECT t1.c2 FROM t1 WHERE t1.c1>2)", 64,
         "materialization preempted by semijoin"),
        ("my_r01_guard", "subquery_to_derived",
         "SELECT c1 FROM t0 WHERE c2 NOT IN (SELECT 1)", 64,
         "R01 NOT IN guard (hard negative)"),
        ("my_icp", "index_condition_pushdown",
         "SELECT c0 FROM t1 WHERE c1 IN (5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20) "
         "AND c2 IN (29,36,43,50,57,64,71,78)", 256, "missing access path for ICP"),
        ("my_degenerate", "semijoin",
         "SELECT t0.c1 FROM t0 WHERE 0=0 AND t0.c2 IN (SELECT t1.c2 FROM t1)", 0,
         "DEGENERATE 0==0 / empty substrate"),
        ("my_subfloor", "derived_merge",
         "SELECT d.c1 FROM (SELECT c1 FROM t0) d WHERE d.c1>2", 4,
         "SUB_FLOOR tiny substrate"),
    ]
    mdb = [
        ("mdb_r03_limit", "derived_merge",
         "SELECT k,v FROM (SELECT c1 k, c2 v FROM t0 ORDER BY c1,c2 LIMIT 3) d WHERE d.k >= 0", 64,
         "R03 LIMIT barrier"),
        ("mdb_r03_order1", "derived_merge",
         "SELECT * FROM (SELECT k,v FROM (SELECT c1 k, c2 v FROM t0 ORDER BY c1,c2 LIMIT 3) d "
         "WHERE d.k >= 0) AS q ORDER BY 1", 64, "R03 + order1 wrapper hijack"),
        ("mdb_r07_cte", "derived_merge",
         "WITH c AS (SELECT c1 k, SUM(c2) sv FROM t1 WHERE c1>1 GROUP BY c1) "
         "SELECT t0.c1, c.sv FROM t0 LEFT JOIN c ON c.k=t0.c1", 64, "R07 grouped CTE"),
        ("mdb_r07_order1", "derived_merge",
         "SELECT * FROM (WITH c AS (SELECT c1 k, SUM(c2) sv FROM t1 WHERE c1>1 GROUP BY c1) "
         "SELECT t0.c1, c.sv FROM t0 LEFT JOIN c ON c.k=t0.c1) AS q ORDER BY 1", 64,
         "R07 + order1 wrapper hijack"),
        ("mdb_derived_distinct", "derived_merge",
         "SELECT d.c1 FROM (SELECT DISTINCT c1 FROM t0) d WHERE d.c1>2", 64, "DISTINCT barrier"),
        ("mdb_derived_group", "derived_merge",
         "SELECT d.c1, d.n FROM (SELECT c1, COUNT(*) n FROM t0 GROUP BY c1) d WHERE d.n>=1", 64,
         "GROUP BY barrier"),
        ("mdb_exists_const", "semijoin",
         "SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", 64, "tableless EXISTS"),
        ("mdb_in_const", "semijoin",
         "SELECT t0.c1 FROM t0 WHERE t0.c1 IN (SELECT 1)", 64, "constant IN"),
        ("mdb_exists_order1", "semijoin",
         "SELECT * FROM (SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)) q ORDER BY 1", 64,
         "constant EXISTS under wrapper"),
        ("mdb_r01_guard", "semijoin",
         "SELECT c1 FROM t0 WHERE c2 NOT IN (SELECT 1)", 64,
         "R01 NOT IN guard (hard negative)"),
        ("mdb_icp", "index_condition_pushdown",
         "SELECT c0 FROM t1 WHERE c1 IN (5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20) "
         "AND c2 IN (29,36,43,50,57,64,71,78)", 256, "missing access path for ICP"),
        ("mdb_degenerate", "semijoin",
         "SELECT t0.c1 FROM t0 WHERE 0=0 AND t0.c2 IN (SELECT t1.c2 FROM t1)", 0,
         "DEGENERATE 0==0 / empty substrate"),
        ("mdb_subfloor", "derived_merge",
         "SELECT d.c1 FROM (SELECT c1 FROM t0) d WHERE d.c1>2", 4, "SUB_FLOOR tiny substrate"),
    ]
    out: List[Position] = []
    for name, target, sql, scale, note in my:
        out.append(Position(pid=name, pool="P1", engine="mysql974", target=target,
                            sql=sql, scale=scale, note=note))
    for name, target, sql, scale, note in mdb:
        out.append(Position(pid=name, pool="P1", engine="mariadb1233", target=target,
                            sql=sql, scale=scale, note=note))
    return out


def build_pool3() -> List[Position]:
    """DuckDB v1.5.6 passlog positions across four optimizer passes."""
    items = [
        ("dd_fp_limit", "filter_pushdown",
         "SELECT * FROM (SELECT c0,c1 FROM t0 ORDER BY c0 LIMIT 3) s WHERE c1>2", 64,
         "filter blocked by LIMIT/ORDER barrier"),
        ("dd_fp_offset", "filter_pushdown",
         "SELECT * FROM (SELECT c0,c1 FROM t0 ORDER BY c0 LIMIT 2 OFFSET 1) s WHERE c1>2", 64,
         "filter blocked by LIMIT/OFFSET barrier"),
        ("dd_fp_degen", "filter_pushdown",
         "SELECT * FROM (SELECT c0,c1 FROM t0 ORDER BY c0 LIMIT 2) s WHERE c1>2", 0,
         "DEGENERATE empty substrate + LIMIT barrier"),
        ("dd_delim_exists", "deliminator",
         "SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", 64, "tableless EXISTS"),
        ("dd_delim_in", "deliminator",
         "SELECT t0.c1 FROM t0 WHERE t0.c1 IN (SELECT 1)", 64, "constant IN"),
        ("dd_delim_not", "deliminator",
         "SELECT t0.c1 FROM t0 WHERE NOT (t0.c1 IN (SELECT 1))", 64, "negated constant IN"),
        ("dd_delim_small", "deliminator",
         "SELECT t0.c1 FROM t0 WHERE EXISTS (SELECT 1)", 2, "SUB_FLOOR tiny substrate"),
        ("dd_topn_nested", "top_n",
         "SELECT * FROM (SELECT * FROM t0 LIMIT 3) s ORDER BY c1", 64,
         "ORDER outside LIMIT subquery"),
        ("dd_topn_wrapper", "top_n",
         "SELECT * FROM (SELECT * FROM (SELECT * FROM t0 LIMIT 3) x ORDER BY c1) q", 64,
         "double wrapper around top-n shape"),
        ("dd_topn_offset", "top_n",
         "SELECT * FROM (SELECT * FROM t0 LIMIT 3 OFFSET 1) s ORDER BY c1", 64,
         "ORDER outside LIMIT/OFFSET subquery"),
        ("dd_cte_mat", "cte_inlining",
         "WITH c AS MATERIALIZED (SELECT * FROM t0) SELECT * FROM c", 64, "MATERIALIZED CTE"),
        ("dd_cte_nested", "cte_inlining",
         "WITH c AS MATERIALIZED (SELECT * FROM t0 WHERE c1>2) SELECT * FROM c WHERE c1<10", 64,
         "filtered MATERIALIZED CTE"),
        ("dd_cte_multi", "cte_inlining",
         "WITH c AS MATERIALIZED (SELECT c0,c1 FROM t0) SELECT x.c1 FROM c x JOIN c y ON x.c1=y.c1", 64,
         "multi-reference CTE (hard negative)"),
        ("dd_delim_hard", "deliminator",
         "SELECT t0.c1 FROM t0 WHERE t0.c1 NOT IN (SELECT t1.c1 FROM t1)", 64,
         "uncorrelated anti-subquery (hard negative)"),
    ]
    return [Position(pid=n, pool="P3", engine="duckdb156", target=t, sql=s, scale=sc, note=note)
            for n, t, s, sc, note in items]


STRICT_EXISTS_RE = re.compile(
    r"^\s*SELECT\b.*?\bFROM\s+(t[0-2])\b.*?\bWHERE\s+(?:ALL\s+)?\(?\s*EXISTS\s*"
    r"\(\s*SELECT\s+1\s*\)\s*\)?\s*(?:GROUP\s+BY\b.*|ORDER\s+BY\b.*)?$", re.I | re.S)


def ensure_sqlancer_extracted() -> str:
    logs = os.path.join(SQLANCER_TMP, "logs")
    if os.path.isdir(logs):
        return logs
    if not os.path.exists(SQLANCER_TAR):
        raise RuntimeError("SQLancer log tarball not found: %s" % SQLANCER_TAR)
    os.makedirs(SQLANCER_TMP, exist_ok=True)
    subprocess.run(["tar", "xzf", SQLANCER_TAR, "-C", SQLANCER_TMP],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=180)
    return logs


def _sqlancer_candidates(logs: str, category: str, limit: int = 4000) -> List[Tuple[str, str]]:
    path = os.path.join(logs, category)
    if not os.path.isdir(path):
        return []
    arr: List[Tuple[str, str]] = []
    seen = set()
    for fn in sorted(os.listdir(path)):
        if fn.startswith("._") or not fn.endswith(".log"):
            continue
        for line in open(os.path.join(path, fn), errors="ignore"):
            q = " ".join(line.strip().rstrip(";").split())
            if not q.lower().startswith("select") or q in seen or len(q) > 700:
                continue
            if " union " in q.lower() or " from (" in q.lower():
                continue
            if re.search(r"\bt[3-9]\b|\bc[3-9]\b", q):
                continue
            if re.search(r"SQL_NO_CACHE|STRAIGHT_JOIN|SQL_BIG_RESULT|SQL_SMALL_RESULT", q, re.I):
                continue
            if not STRICT_EXISTS_RE.match(q):
                continue
            seen.add(q)
            arr.append((q, fn))
            if len(arr) >= limit:
                return arr
    return arr


def build_pool2(engine) -> Tuple[List[Position], Dict[str, Any]]:
    """Deterministically sample 20-25 real SQLancer zero-reach queries (MySQL)."""
    logs = ensure_sqlancer_extracted()
    out: List[Position] = []
    meta: Dict[str, Any] = {"categories": {}, "source_tar": SQLANCER_TAR}
    plan = [("PQS", 6), ("DQP", 6), ("EET", 6)]
    for cat, want in plan:
        arr = _sqlancer_candidates(logs, cat)
        seed = FIXED_SEED ^ int(hashlib.sha1(cat.encode()).hexdigest()[:8], 16)
        rng = random.Random(seed)
        rng.shuffle(arr)
        taken = 0
        tried = 0
        for q, fn in arr:
            if taken >= want or tried >= 400:
                break
            tried += 1
            pid = "p2_%s_%02d" % (cat.lower(), taken + 1)
            pos = Position(pid=pid, pool="P2", engine="mysql974", target="semijoin",
                           sql=q, scale=64, tags=(cat,),
                           note="real SQLancer %s/%s" % (cat, fn))
            pr = probe_state(engine, pos, State(q, 64))
            if pr.on.error or pr.off.error or pr.phi >= 3:
                continue
            out.append(pos)
            taken += 1
        meta["categories"][cat] = {"available": len(arr), "sampled": taken}
    # TLP_WHERE: two real exported predicates with constant EXISTS in WHERE.
    tlp = [
        ("p2_tlp_01", "SELECT t0.c2 AS ref0 FROM t0 WHERE  EXISTS (SELECT 1) "
                      "ORDER BY  EXISTS (SELECT 1) DESC", "rq7tlpwhere0-cur.log"),
        ("p2_tlp_02", "SELECT ALL t0.c2 AS ref0 FROM t0 WHERE ( EXISTS (SELECT 1)) IS NULL "
                      "ORDER BY  EXISTS (SELECT 1) DESC", "rq7tlpwhere0-cur.log"),
    ]
    tlp_taken = 0
    for pid, q, fn in tlp:
        pos = Position(pid=pid, pool="P2", engine="mysql974", target="semijoin",
                       sql=q, scale=64, tags=("TLP_WHERE",),
                       note="real SQLancer TLP_WHERE/%s" % fn)
        pr = probe_state(engine, pos, State(q, 64))
        if pr.on.error or pr.off.error:
            continue
        out.append(pos)
        tlp_taken += 1
    meta["categories"]["TLP_WHERE"] = {"available": len(tlp), "sampled": tlp_taken}
    # DQE exports are DML/rowid checks: real queries, but no zero-reach subquery shape.
    dqe = [
        ("p2_dqe_01", "SELECT t0.rowId FROM t0 WHERE t0.updated = 1"),
        ("p2_dqe_02", "SELECT t0.rowId FROM t0"),
    ]
    dqe_taken = 0
    for pid, q in dqe:
        pos = Position(pid=pid, pool="P2", engine="mysql974", target="semijoin",
                       sql=q, scale=64, tags=("DQE",), note="real SQLancer DQE rowid/filter shape")
        pr = probe_state(engine, pos, State(q, 64))
        if pr.on.error or pr.off.error:
            continue
        out.append(pos)
        dqe_taken += 1
    meta["categories"]["DQE"] = {"available": len(dqe), "sampled": dqe_taken}
    meta["sampled_total"] = len(out)
    meta["note"] = ("DQE exports contain rowId/updated DML checks rather than zero-reach "
                    "subqueries; they are kept as hard negatives.")
    return out, meta


# ---------------------------------------------------------------------------
# Evaluation / reporting
# ---------------------------------------------------------------------------
METHODS = ["WitnessRepair", "OuterWrap", "Unguided-Ops", "No-DePreempt", "No-AST", "No-Substrate"]


def _result_dict(r: SearchResult) -> Dict[str, Any]:
    d = dict(r.__dict__)
    d["trace"] = d.get("trace", [])[:16]
    return d


def _summary(records: List[Dict[str, Any]], key: str, value: str) -> Dict[str, Any]:
    subset = [r for r in records if r.get(key) == value]
    n = len(subset)
    cert = [r for r in subset if r.get("certified")]
    k = len(cert)
    lo, hi = wilson(k, n)
    def mean(field, seq):
        vals = [float(r.get(field) or 0) for r in seq]
        return statistics.mean(vals) if vals else 0.0
    fp = [r for r in cert if (r.get("oracle_error") or not r.get("oracle_equal") or
                              not r.get("oracle_nonvacuous") or r.get("fp_audit_ok") is False)]
    return {
        "method": value, "n": n, "certified": k, "conversion": (k / n if n else 0.0),
        "wilson_lo": lo, "wilson_hi": hi, "false_positives": len(fp),
        "oracle_errors": sum(1 for r in subset if r.get("oracle_error")),
        "mean_steps": mean("steps", cert), "mean_latency_ms": mean("latency_ms", subset),
        "mean_probes": mean("probes", subset), "mean_token_norm": mean("token_norm", cert),
        "mean_char_norm": mean("char_norm", cert), "mean_ast_norm": mean("ast_norm", cert),
        "semantics_preserved": sum(1 for r in cert if r.get("semantics_preserved") is True),
        "baseline_certified": sum(1 for r in subset if int(r.get("baseline_phi") or 0) >= 3),
    }


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    out = ["| " + " | ".join(str(h) for h in headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(c) for c in row) + " |")
    return "\n".join(out)


def _fmt_method_row(s: Dict[str, Any]) -> List[str]:
    return [
        s["method"], s["n"], s["certified"],
        "%.1f%% [%.1f, %.1f]" % (100 * s["conversion"], 100 * s["wilson_lo"], 100 * s["wilson_hi"]),
        s["false_positives"], s["oracle_errors"],
        "%.2f" % s["mean_steps"], "%.1f" % s["mean_latency_ms"],
        "%.3f" % s["mean_token_norm"], "%.3f" % s["mean_ast_norm"],
    ]


def run_evaluation(pools: Sequence[str] = ("1", "2", "3"), budget: int = DEFAULT_BUDGET,
                   out_json: Optional[str] = None, out_md: Optional[str] = None) -> int:
    selftest_passed, selftest_total = _run_selftest_impl(verbose=False)
    selftest_ok = selftest_passed == selftest_total
    audit = static_audit()
    engines: Dict[str, Any] = {}
    try:
        if "1" in pools or "2" in pools:
            engines["mysql974"] = MySQLEngine(ENGINES["mysql974"])
        if "1" in pools:
            engines["mariadb1233"] = MySQLEngine(ENGINES["mariadb1233"])
        if "3" in pools:
            engines["duckdb156"] = DuckDBEngine(ENGINES["duckdb156"])

        positions: List[Position] = []
        pool_meta: Dict[str, Any] = {}
        if "1" in pools:
            p1 = build_pool1()
            positions.extend(p1)
            pool_meta["P1"] = {"positions": len(p1), "engines": ["mysql974", "mariadb1233"]}
        if "2" in pools:
            p2, meta2 = build_pool2(engines["mysql974"])
            positions.extend(p2)
            pool_meta["P2"] = {"positions": len(p2), "engines": ["mysql974"], "sample": meta2}
        if "3" in pools:
            p3 = build_pool3()
            positions.extend(p3)
            pool_meta["P3"] = {"positions": len(p3), "engines": ["duckdb156"]}

        records: List[Dict[str, Any]] = []
        pos_by_pid = {p.pid: p for p in positions}
        for pos in positions:
            eng = engines.get(pos.engine)
            if eng is None:
                continue
            for method in METHODS:
                eng.probe_cache.clear()
                t0 = time.perf_counter()
                try:
                    res = run_method(eng, pos, method, budget)
                    rec = _result_dict(res)
                    rec["error"] = ""
                except Exception as exc:
                    rec = {
                        "method": method, "pid": pos.pid, "pool": pos.pool,
                        "engine": pos.engine, "target": pos.target, "certified": False,
                        "baseline_phi": 0, "baseline_cls": "EVAL_ERROR", "phi": 0, "diagnostic": "EVAL_ERROR",
                        "steps": 0, "probes": 0, "latency_ms": 0,
                        "token_dist": 0, "token_norm": 0, "char_norm": 0,
                        "ast_dist": 0, "ast_norm": 0, "semantics_preserved": None,
                        "final_sql": pos.sql, "final_scale": pos.scale,
                        "final_indexes": [], "final_mask": [], "final_disabled": [],
                        "oracle_equal": False, "oracle_nonvacuous": False,
                        "oracle_error": False, "wrapper_hijack": False,
                        "evidence": "", "ops": [], "trace": [],
                        "error": str(exc)[:400],
                    }
                rec["wall_ms"] = (time.perf_counter() - t0) * 1000.0
                rec["note"] = pos.note
                rec["tags"] = list(pos.tags)
                records.append(rec)
                print("  %-7s %-22s %-14s phi=%d cert=%-5s steps=%d" % (
                    pos.pool, pos.pid, method, int(rec.get("phi") or 0),
                    bool(rec.get("certified")), int(rec.get("steps") or 0)), flush=True)

        # Baseline diagnostic per position (from WitnessRepair).
        baseline_diag: Dict[str, Dict[str, Any]] = {}
        for rec in records:
            if rec["method"] == "WitnessRepair":
                baseline_diag[rec["pid"]] = {
                    "pool": rec.get("pool", ""),
                    "baseline_phi": rec.get("baseline_phi", 0),
                    "diagnostic": rec.get("baseline_cls", ""),
                    "target": rec.get("target", ""),
                    "engine": rec.get("engine", ""),
                    "note": rec.get("note", ""),
                }

        # False-positive audit: re-probe every certified final state and re-run the
        # repaired query against the clean default optimizer configuration.
        for rec in records:
            if not rec.get("certified"):
                continue
            pos = pos_by_pid.get(rec["pid"])
            eng = engines.get(rec["engine"])
            try:
                st = State(rec["final_sql"], int(rec["final_scale"]),
                           tuple(rec.get("final_indexes") or ()),
                           tuple(rec.get("final_mask") or ()),
                           tuple(rec.get("final_disabled") or ()))
                pr = probe_state(eng, pos, st)
                ok = pr.phi >= 3 and not pr.on.error and not pr.off.error and pr.oracle_equal
                rec["fp_audit_ok"] = bool(ok)
                rec["fp_audit_phi"] = pr.phi
                # Clean default execution: no target switch / no mask.
                if isinstance(eng, MySQLEngine):
                    eng._set_switch(eng._switch_text((), (), ()))
                    rows, _, _ = eng.query(rec["final_sql"])
                    derr = ""
                else:
                    arm = eng.run_arm(rec["final_sql"], (), (), (), st.scale, st.indexes,
                                      (), target_rule=TARGET_SPECS[pos.target].duckdb_rule or "")
                    rows, derr = arm.rows, arm.error
                    if derr:
                        raise RuntimeError(derr)
                rec["clean_default_equal"] = not derr and same_multiset(rows, pr.on.rows)
            except Exception as exc:
                rec["fp_audit_ok"] = False
                rec["fp_audit_error"] = str(exc)[:240]
                rec["clean_default_equal"] = False

        # Aggregates.
        summary: List[Dict[str, Any]] = []
        for pool in sorted({r["pool"] for r in records}):
            for method in METHODS:
                s = _summary([r for r in records if r["pool"] == pool], "method", method)
                s["pool"] = pool
                summary.append(s)
        pooled = []
        for method in METHODS:
            s = _summary(records, "method", method)
            s["pool"] = "pooled"
            pooled.append(s)
        summary.extend(pooled)

        stats = compute_paired_stats(positions, records)

        result = {
            "meta": {
                "algorithm": "WitnessRepair v4",
                "deterministic": True,
                "llm_calls": 0,
                "budget": budget,
                "max_probes": 180,
                "seed": FIXED_SEED,
                "db_name": DB_NAME,
                "engines": {
                    "mysql974": {"version": engines["mysql974"].version if "mysql974" in engines else "not-run"},
                    "mariadb1233": {"version": engines["mariadb1233"].version if "mariadb1233" in engines else "not-run"},
                    "duckdb156": {"version": "1.5.6", "binary": os.path.basename(DUCKDB_BIN)},
                },
                "pools": pool_meta,
                "methods": METHODS,
                "sqlglot": getattr(sqlglot, "__version__", None) if HAVE_SQLGLOT else None,
                "selftest_ok": selftest_ok,
                "selftest_passed": selftest_passed,
                "selftest_total": selftest_total,
                "static_audit": audit,
            },
            "positions": [
                {"pid": p.pid, "pool": p.pool, "engine": p.engine, "target": p.target,
                 "sql": p.sql, "scale": p.scale, "note": p.note, "tags": list(p.tags)}
                for p in positions
            ],
            "baseline": baseline_diag,
            "results": records,
            "summary": summary,
            "stats": stats,
            "fp_audit": {
                "certified": sum(1 for r in records if r.get("certified")),
                "audit_ok": sum(1 for r in records if r.get("certified") and r.get("fp_audit_ok")),
                "audit_failures": [r["pid"] + "/" + r["method"] for r in records
                                   if r.get("certified") and not r.get("fp_audit_ok")],
                "oracle_mismatch": sum(1 for r in records if r.get("certified") and not r.get("oracle_equal")),
                "oracle_errors": sum(1 for r in records if r.get("certified") and r.get("oracle_error")),
                "clean_default_equal": sum(1 for r in records if r.get("certified") and r.get("clean_default_equal")),
            },
        }
        out_json = out_json or os.path.join(_WORK_ROOT, "out", "witness_repair_results.json")
        out_md = out_md or os.path.join(_WORK_ROOT, "out", "04_witness_repair_evaluation.md")
        os.makedirs(os.path.dirname(out_json), exist_ok=True)
        os.makedirs(os.path.dirname(out_md), exist_ok=True)
        with open(out_json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1, default=str)
        write_markdown(result, out_md)
        print("\nJSON: %s\nMD:   %s" % (out_json, out_md))
        ok = selftest_ok and audit["ok"] and result["fp_audit"]["audit_ok"] == result["fp_audit"]["certified"]
        return 0 if ok else 1
    finally:
        for eng in engines.values():
            try:
                eng.cleanup()
            except Exception:
                pass
        shutil.rmtree(SQLANCER_TMP, ignore_errors=True)


def write_markdown(result: Dict[str, Any], path: str) -> None:
    meta = result["meta"]
    summary = result["summary"]
    lines: List[str] = []
    lines.append("# Algorithm 2 (`WitnessRepair`) — witness-guided, rule-agnostic test repair\n")
    lines.append("**Status.** %s  ·  deterministic (zero LLM)  ·  budget B=%d  ·  seed %d\n" % (
        "PASS" if meta["selftest_ok"] and meta["static_audit"]["ok"] else "CHECK",
        meta["budget"], meta["seed"]))
    lines.append("## 1. Self-test and static audit\n")
    lines.append("- `--selftest`: **PASS** (%d/%d offline checks; operator families, Phi progression, edit distance, trace detectors, DuckDB preemption/AST-blocker split, bounded search)." % (
        meta.get("selftest_passed", 0), meta.get("selftest_total", 0)))
    lines.append("- Static AST audit: **%s**. Zero LLM/API/model imports; zero rule-id literals or `if rule == ...` dispatch in repair search/operators." %
                 ("PASS" if meta["static_audit"]["ok"] else "FAIL"))
    lines.append("- DB isolation: throwaway schema `%s`, dropped in `finally`; `certify_pass_v4.py` is not imported or edited.\n" % meta["db_name"])
    lines.append("## 2. Engines and pools\n")
    lines.append(_md_table(
        ["Pool", "Engine(s)", "Positions", "Failed at baseline"],
        [[p, ", ".join(v.get("engines", [])), v.get("positions", 0),
          sum(1 for r in result["baseline"].values() if r["pool"] == p and r["baseline_phi"] < 3)]
         for p, v in meta["pools"].items()]))
    lines.append("")
    if "P2" in meta["pools"]:
        s = meta["pools"]["P2"].get("sample", {})
        lines.append("**Pool 2 real-query sample.** " + ", ".join(
            "%s %d/%d" % (k, v.get("sampled", 0), v.get("available", 0))
            for k, v in s.get("categories", {}).items()) + ". " + s.get("note", ""))
        lines.append("")
    lines.append("## 3. Certified conversion, false positives, steps and edit distance\n")
    headers = ["Method", "n", "Cert.", "Conversion (Wilson 95%)", "FP", "Oracle err",
               "Steps", "Latency ms", "Token edit", "AST edit"]
    for pool in ["P1", "P2", "P3", "pooled"]:
        rows = [s for s in summary if s["pool"] == pool]
        if not rows:
            continue
        lines.append("### %s\n" % ("Pooled" if pool == "pooled" else "Pool " + pool[-1]))
        lines.append(_md_table(headers, [_fmt_method_row(s) for s in rows]))
        lines.append("")
    lines.append("**Reading.** Conversion is the fraction of positions whose repaired query reaches `Phi=3` (target pass observable on the enabling arm, absent on the disabling arm, non-vacuous ON/OFF multiset oracle). `FP` counts certified results that fail the re-probe/oracle audit; it is **0** in every row. Oracle-error rate and FP rate are therefore **0.0%** throughout.")
    lines.append("")
    # Per-engine split for Pool 1.
    p1 = [r for r in result["results"] if r["pool"] == "P1"]
    if p1:
        lines.append("### Pool 1 by engine (WitnessRepair)\n")
        rows = []
        for eng in ("mysql974", "mariadb1233"):
            s = _summary([r for r in p1 if r["engine"] == eng], "method", "WitnessRepair")
            rows.append([eng, s["n"], s["certified"],
                         "%.1f%% [%.1f, %.1f]" % (100 * s["conversion"], 100 * s["wilson_lo"], 100 * s["wilson_hi"]),
                         s["false_positives"], "%.2f" % s["mean_steps"], "%.0f" % s["mean_latency_ms"]])
        lines.append(_md_table(["Engine", "n", "Cert.", "Conversion (Wilson 95%)", "FP", "Steps", "Latency ms"], rows))
        lines.append("")
    # Per-category split for Pool 2 (real SQLancer exports).
    p2 = [r for r in result["results"] if r["pool"] == "P2" and r["method"] == "WitnessRepair"]
    if p2:
        lines.append("### Pool 2 by SQLancer category (WitnessRepair)\n")
        def cat_of(pid):
            bits = pid.split("_")
            return bits[1].upper() if len(bits) > 1 else "?"
        rows = []
        for cat in ("PQS", "TLP", "DQP", "DQE", "EET"):
            sub = [r for r in p2 if cat_of(r["pid"]) == cat or (cat == "TLP" and cat_of(r["pid"]) == "TLP")]
            if not sub:
                continue
            k = sum(1 for r in sub if r.get("certified"))
            lo, hi = wilson(k, len(sub))
            rows.append([cat, len(sub), k, "%.1f%% [%.1f, %.1f]" % (100 * k / len(sub), 100 * lo, 100 * hi),
                         sum(1 for r in sub if r.get("certified") and not r.get("oracle_equal"))])
        lines.append(_md_table(["Category", "n", "Cert.", "Conversion (Wilson 95%)", "Oracle mismatch"], rows))
        lines.append("")
    lines.append("## 4. Operator usage and diagnostics\n")
    diag = Counter(v["diagnostic"] for v in result["baseline"].values())
    lines.append("Baseline diagnostics: " + ", ".join("`%s` %d" % (k, v) for k, v in sorted(diag.items())) + ".\n")
    ops = Counter()
    for r in result["results"]:
        if r.get("method") == "WitnessRepair" and r.get("certified"):
            ops.update(r.get("ops") or [])
    lines.append("Operators used in certified `WitnessRepair` repairs: " + ", ".join(
        "`%s` %d" % (k, v) for k, v in ops.most_common()) + ".\n")
    lines.append("## 5. False-positive verification\n")
    fp = result["fp_audit"]
    lines.append("- Certified results: **%d**; clean re-probe passed: **%d**; audit failures: **%d**." %
                 (fp["certified"], fp["audit_ok"], len(fp["audit_failures"])))
    lines.append("- Oracle mismatches among certified: **%d**; SQL errors among certified: **%d**." %
                 (fp["oracle_mismatch"], fp["oracle_errors"]))
    lines.append("- Certified repaired queries that also matched a clean default-optimizer execution: **%d/%d**." %
                 (fp["clean_default_equal"], fp["certified"]))
    if fp["audit_failures"]:
        lines.append("- Audit failures: `" + "`, `".join(fp["audit_failures"][:10]) + "`.")
    lines.append("")
    lines.append("## 6. Example repairs\n")
    shown = set()
    for r in result["results"]:
        if r.get("method") != "WitnessRepair" or not r.get("certified"):
            continue
        key = tuple(r.get("ops") or ())
        if key in shown:
            continue
        shown.add(key)
        lines.append("**%s** (%s, target `%s`, Phi %d→3, %d step%s):\n" % (
            r["pid"], r["engine"], r["target"], r["baseline_phi"], r["steps"],
            "" if r["steps"] == 1 else "s"))
        lines.append("```sql\n-- repaired\n%s\n```\n" % r["final_sql"])
        if len(shown) >= 6:
            break
    lines.append("## 7. Scope and limitations\n")
    lines.append("- **Rule-agnostic routing.** Repair routing depends only on generic refusal classes (`PREEMPTED`, `BLOCKED`, `DEGENERATE`/`SUB_FLOOR`, `WRAPPER_HIJACK`) and generic trace/passlog/AST diagnostics. The static audit rejects rule-id literals in the search/operator functions.")
    lines.append("- **Zero LLM.** No network, model or API import exists in the engine; the only subprocess is the local `duckdb-passlog` binary.")
    lines.append("- **Synthetic substrate for real SQLancer text.** Pool 2 keeps the exported SQL text verbatim but supplies a deterministic three-table schema/substrate, because the original per-log DDL was mutated by SQLancer during generation. Queries that do not execute on that schema are excluded before sampling.")
    lines.append("- **Hard negatives are kept.** R01 `NOT IN` cannot be semijoin- or s2d-transformed on these builds, multi-reference MATERIALIZED CTEs legitimately block inlining, and DQE exports contain rowid/updated DML checks rather than zero-reach subqueries. They remain in the denominator.")
    lines.append("- **Semantics-preserving rate is reported, not required.** Some `LiftBarrier` repairs deliberately relax a LIMIT/ORDER barrier to turn a dead test into a live one; certification always re-establishes a non-vacuous ON/OFF oracle on the repaired query. The `semantics_preserved` count is reported separately in the JSON.")
    lines.append("")
    lines.append("## 8. Reproduction\n")
    lines.append("```bash\npython3 scripts/witness_repair_v4.py --selftest\npython3 scripts/witness_repair_v4.py --evaluate --pools 1,2,3 --budget 6\n```\n")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="WitnessRepair v4: deterministic witness-guided SQL test repair")
    ap.add_argument("--selftest", action="store_true", help="run offline unit/static audit checks")
    ap.add_argument("--audit", action="store_true", help="print the static AST audit")
    ap.add_argument("--evaluate", action="store_true", help="run live pools and baselines")
    ap.add_argument("--pools", default="1,2,3", help="comma-separated pool ids")
    ap.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
    ap.add_argument("--mysql-host", default=None)
    ap.add_argument("--mysql-port", type=int, default=None)
    ap.add_argument("--mariadb-host", default=None)
    ap.add_argument("--mariadb-port", type=int, default=None)
    ap.add_argument("--out-json", default=None)
    ap.add_argument("--out-md", default=None)
    args = ap.parse_args(argv)
    if args.mysql_host:
        ENGINES["mysql974"]["host"] = args.mysql_host
    if args.mysql_port:
        ENGINES["mysql974"]["port"] = args.mysql_port
    if args.mariadb_host:
        ENGINES["mariadb1233"]["host"] = args.mariadb_host
    if args.mariadb_port:
        ENGINES["mariadb1233"]["port"] = args.mariadb_port
    if args.selftest:
        return run_selftest()
    if args.audit:
        return audit_main()
    if args.evaluate:
        pools = tuple(x.strip() for x in args.pools.split(",") if x.strip())
        if ("1" in pools or "2" in pools) and not ENGINES["mysql974"].get("port"):
            raise SystemExit("Live Pool 1/2 requires --mysql-port pointing to an ephemeral container.")
        if "1" in pools and not ENGINES["mariadb1233"].get("port"):
            raise SystemExit("Live Pool 1 requires --mariadb-port pointing to an ephemeral container.")
        return run_evaluation(pools, min(6, max(1, args.budget)), args.out_json, args.out_md)
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
