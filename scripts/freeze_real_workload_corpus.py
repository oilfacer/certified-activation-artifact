#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Extract, validate, and deterministically freeze a real-workload MySQL 9.4.0 corpus.

Sources (strictly third-party, unseen SQL+DDL+DML; zero synthetic calibration
templates, zero Paper B overlap):
  1. Official MySQL 9.4.0 upstream MTR regression tests extracted from
     ``/usr/src/mysql-server/mysql-test/`` inside the local MySQL 9.4.0 source
     image (``wzd_llm_mysql94_gcov:latest`` by default).
  2. Real SQLancer fuzzer outputs extracted from
     ``raw_inputs/62_rq7_oracle_reach/logs.tar.gz`` (PQS FROM-subquery /
     derived queries, plus DQP / EET / TLP_WHERE subquery queries).

Freezing protocol:
  - Fixed seed (``SEED = 20260414``).
  - Target query-block metadata (``target_block_spec``: derived/CTE alias or
    parse-order ``select_number``) is computed purely from the SQL AST via
    vendored ``sqlglot`` BEFORE any optimizer trace, EXPLAIN, or C++ probe run.
  - Stock ``mysql:9.4.0`` (pinned digest from ``docker_pins.json`` with tag
    fallback) is used ONLY with default settings to validate DDL/DML + SELECT
    syntax and clean non-error execution (no EXPLAIN, no OPTIMIZER_TRACE, no
    switch toggling, no CertifyPass or baseline invocation).
  - ``corpus_sha256`` is computed over the canonical frozen cell payload and
    written to ``data/real_workload_corpus_frozen.json`` BEFORE evaluation.

Zero LLM calls and zero forbidden network imports (no ``socket`` / HTTP clients).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tarfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
ARTIFACT_ROOT = SCRIPT_DIR.parent
REPO_ROOT = ARTIFACT_ROOT.parent.parent
VENDOR_DIR = ARTIFACT_ROOT / "vendor"
if str(VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(VENDOR_DIR))

import sqlglot  # noqa: E402
from sqlglot import exp  # noqa: E402

try:
    import pymysql
except Exception:  # pragma: no cover - --selftest runs offline
    pymysql = None

SEED = 20260414
DEFAULT_MTR_IMAGE = os.environ.get("MYSQL94_SOURCE_IMAGE", "wzd_llm_mysql94_gcov:latest")
DEFAULT_SQLANCER_TAR = ARTIFACT_ROOT / "raw_inputs" / "62_rq7_oracle_reach" / "logs.tar.gz"
DEFAULT_OUT = ARTIFACT_ROOT / "data" / "real_workload_corpus_frozen.json"
DOCKER_PINS_PATH = ARTIFACT_ROOT / "docker_pins.json"
STOCK_MYSQL_TAG = "mysql:9.4.0"

TARGET_RULES = (
    "derived_merge",
    "derived_condition_pushdown",
    "subquery_to_derived",
    "semijoin",
    "materialization",
)

# Upfront rule-semantic switch specification (frozen BEFORE seeing any probe/tool outputs).
UPFRONT_RULE_SPEC: dict[str, dict[str, Any]] = {
    "derived_merge": {
        "on_switch": "derived_merge=on",
        "off_switch": "derived_merge=off",
        "expect_on": {"derived_merge": "on"},
        "expect_off": {"derived_merge": "off"},
        "baseline_override_policy": "always empty {}",
        "proxy_pos_mode": "unmarked",
        "proxy_markers": ["materialize", "materialized", "<derived", "using temporary"],
    },
    "derived_condition_pushdown": {
        "on_switch": "derived_condition_pushdown=on",
        "off_switch": "derived_condition_pushdown=off",
        "expect_on": {"derived_condition_pushdown": "on"},
        "expect_off": {"derived_condition_pushdown": "off"},
        "baseline_override_policy": (
            "{'derived_merge': 'off'} strictly for derived_condition_pushdown MTR files "
            "whose target derived block has no syntactic unmergeable clause "
            "(matching upstream MTR file precondition); {} otherwise"
        ),
        "proxy_pos_mode": "unmarked",
        "proxy_markers": ["<derived", "using where"],
    },
    "subquery_to_derived": {
        "on_switch": "subquery_to_derived=on",
        "off_switch": "subquery_to_derived=off",
        "expect_on": {"subquery_to_derived": "on"},
        "expect_off": {"subquery_to_derived": "off"},
        "baseline_override_policy": "always empty {}",
        "proxy_pos_mode": "derived_or_mat",
        "proxy_markers": ["materialize", "materialized", "<derived", "using temporary"],
    },
    "semijoin": {
        "on_switch": "semijoin=on",
        "off_switch": "semijoin=off",
        "expect_on": {"semijoin": "on"},
        "expect_off": {"semijoin": "off"},
        "baseline_override_policy": "always empty {}",
        "proxy_pos_mode": "semijoin",
        "proxy_markers": ["semijoin", "firstmatch", "loosescan", "materialize", "materialized", "<subquery"],
    },
    "materialization": {
        "on_switch": "materialization=on",
        "off_switch": "materialization=off",
        "expect_on": {"materialization": "on"},
        "expect_off": {"materialization": "off"},
        "baseline_override_policy": (
            "{'semijoin': 'off'} for standalone subquery materialization sources "
            "(subquery_mat.inc, materialize_cost.inc, SQLancer) to prevent semijoin "
            "from consuming IN subqueries before standalone materialization; "
            "{} for semijoin-materialization sources (subquery_sj.inc, opt_hints_subquery.inc)"
        ),
        "proxy_pos_mode": "derived_or_mat",
        "proxy_markers": ["materialize", "materialized", "<subquery"],
    },
}

# Upstream MySQL 9.4.0 MTR test files (under /usr/src/mysql-server/mysql-test/)
MTR_SOURCES: list[tuple[str, str, bool]] = [
    # (relative_path, source_group, allow_explain_strip)
    ("t/derived.test", "derived", False),
    ("t/derived_limit.test", "derived", False),
    ("t/derived_correlated.test", "derived", False),
    ("include/with_non_recursive.inc", "cte", False),
    ("t/with_non_recursive_bugs.test", "cte", False),
    ("include/derived_condition_pushdown.inc", "dcp", False),
    ("suite/opt_trace/t/derived_condition_pushdown.test", "dcp", False),
    ("include/subquery_scalar_to_derived.inc", "s2d_scalar", False),
    ("include/subquery_table_to_derived.inc", "s2d_table", False),
    ("include/subquery_allany_test.inc", "s2d_allany", False),
    ("include/subquery_sj.inc", "sj", False),
    ("include/subquery_sj_innodb.inc", "sj", False),
    ("t/subquery_antijoin.test", "antijoin", False),
    ("include/opt_hints_subquery.inc", "hints_sj", True),
    ("include/subquery_mat.inc", "mat", False),
    ("include/materialize_cost.inc", "mat", True),
    ("t/subquery_bugs.test", "subq_bugs", False),
]

FORBIDDEN_SQL_TOKENS = (
    "INTO OUTFILE",
    "INTO DUMPFILE",
    "LOAD DATA",
    "SLEEP(",
    "RAND(",
    "UUID(",
    "UUID_SHORT(",
    "NOW(",
    "CURDATE(",
    "CURRENT_TIMESTAMP",
    "SYSDATE(",
    "BENCHMARK(",
    "GET_LOCK(",
    "RELEASE_LOCK(",
    "FOR UPDATE",
    "FOR SHARE",
    "LOCK IN SHARE MODE",
    "LOCK TABLE",
    "CREATE PROCEDURE",
    "CREATE FUNCTION",
    "CREATE TRIGGER",
    "CREATE EVENT",
    "PREPARE ",
    "EXECUTE ",
    "DEALLOCATE ",
    "INFORMATION_SCHEMA",
    "PERFORMANCE_SCHEMA",
    "MYSQL.",
    "SYS.",
    "SPATIAL ",
    "ST_GEOM",
    "POINT(",
    "POLYGON(",
    "FULLTEXT",
    "MATCH(",
    "JSON_TABLE(",
    "ENGINE=FEDERATED",
    "ENGINE=NDB",
    "ENGINE=ARCHIVE",
    "ENGINE=BLACKHOLE",
    "ENGINE=CSV",
    "ENGINE=MERGE",
    "SECONDARY_ENGINE",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def norm_sql(sql: str) -> str:
    return re.sub(r"\s+", " ", sql.strip().rstrip(";")).lower()


def resolve_stock_mysql_image() -> str:
    """Resolve pinned mysql:9.4.0 repo digest from docker_pins.json if present locally."""
    if DOCKER_PINS_PATH.is_file():
        pins = json.loads(DOCKER_PINS_PATH.read_text(encoding="utf-8"))
        for bucket in ("core_study_images", "historical_regression_images"):
            for item in pins.get(bucket, []):
                if item.get("tag") == STOCK_MYSQL_TAG and item.get("repo_digest"):
                    digest = item["repo_digest"]
                    chk = subprocess.run(
                        ["docker", "image", "inspect", digest],
                        capture_output=True, text=True,
                    )
                    if chk.returncode == 0:
                        return digest
    return STOCK_MYSQL_TAG


def _extract_created_table(stmt: str) -> str | None:
    m = re.match(
        r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMPORARY\s+)?(?:TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?`?([A-Za-z0-9_]+)`?",
        stmt, re.I,
    )
    return m.group(1).lower() if m else None


def _extract_dropped_tables(stmt: str) -> list[str]:
    m = re.match(
        r"^\s*DROP\s+(?:TEMPORARY\s+)?(?:TABLE|VIEW)S?\s+(?:IF\s+EXISTS\s+)?(.+)$",
        stmt, re.I,
    )
    if not m:
        return []
    body = re.sub(r"\b(?:RESTRICT|CASCADE)\b", "", m.group(1), flags=re.I)
    out = []
    for part in body.split(","):
        tok = part.strip().strip("`").split(".")[-1].strip("`").lower()
        if tok and re.match(r"^[a-z0-9_]+$", tok):
            out.append(tok)
    return out


def _is_safe_statement(stmt: str) -> bool:
    s = stmt.strip()
    if not s or "$" in s or "@@" in s or "@" in s:
        return False
    up = s.upper()
    for bad in FORBIDDEN_SQL_TOKENS:
        if bad in up:
            return False
    # Avoid non-ASCII control chars that break log/JSON clarity
    if any(ord(ch) < 32 and ch not in ("\t", "\n", "\r") for ch in s):
        return False
    return True


def _clean_setup_stmt(stmt: str) -> str | None:
    """Clean minor deprecated/noisy SQLancer/MTR modifiers without altering semantics."""
    s = stmt.strip().rstrip(";").strip()
    if not _is_safe_statement(s):
        return None
    up = s.upper()
    if up.startswith(("SET ", "FLUSH ", "RESET ", "USE ", "CREATE DATABASE", "DROP DATABASE", "SHOW ", "CHECK ", "REPAIR ", "OPTIMIZE ")):
        return None
    # Strip DELAYED (removed in MySQL 8/9) so SQLancer INSERT/REPLACE replays cleanly on 9.4.0
    s = re.sub(r"\b(INSERT|REPLACE)\s+DELAYED\b", r"\1", s, flags=re.I)
    # Strip ALGORITHM=COPY / INPLACE or STORAGE MEMORY / DISK if needed? Keep valid 9.4 DDL; stock 9.4 validator rejects invalid ones!
    return s


def parse_mtr_file(rel: str, text: str, allow_explain_strip: bool = False) -> list[dict[str, Any]]:
    """Parse an upstream MySQL MTR .test/.inc file into clean self-contained (setup_stmts, sql) blocks."""
    lines = text.splitlines()
    raw_stmts: list[tuple[int, str]] = []
    buf: list[str] = []
    buf_start_line = 1
    skip_next = False
    in_while = 0
    in_delimiter = False
    let_vars: dict[str, str] = {}

    i = 0
    while i < len(lines):
        lineno = i + 1
        raw = lines[i]
        i += 1
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("--"):
            low = s.lower()
            if re.match(r"^--\s*error\b", low):
                skip_next = True
            elif re.match(r"^--\s*delimiter\b", low):
                in_delimiter = not low.endswith(";")
            continue
        low = s.lower()
        if low.startswith("delimiter "):
            in_delimiter = not low.endswith(";")
            continue
        if in_delimiter:
            continue
        if re.match(
            r"^(disable_|enable_|sorted_result|echo\b|source\b|replace_|query_vertical|"
            r"connection\b|connect\b|disconnect\b|sleep\b|wait_|skip\b|die\b|send\b|"
            r"reap\b|dec\b|inc\b|flush\b|reset\b|sync_|save_master|check_testcase|"
            r"vertical_results|horizontal_results|perl\b|EOF\b)",
            low,
        ):
            continue
        if re.match(r"^(while|if)\s*\(", low):
            in_while += 1
            continue
        if s == "{":
            continue
        if s == "}":
            if in_while > 0:
                in_while -= 1
            continue
        if in_while > 0:
            continue
        if re.match(r"^error\s+", low):
            skip_next = True
            continue
        # Handle MTR `let $query = ...;` or `let query = ...;`
        m_let = re.match(r"^let\s+\$?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", s, re.I)
        if m_let and not buf:
            vname = m_let.group(1)
            val = m_let.group(2)
            while not val.rstrip().endswith(";") and i < len(lines):
                nxt = lines[i].strip()
                i += 1
                if not nxt or nxt.startswith("#") or nxt.startswith("--"):
                    continue
                val += " " + nxt
            let_vars[vname] = val.rstrip(";").strip()
            continue
        if re.match(r"^eval\s+", low) and not buf:
            rest = s[4:].strip().rstrip(";").strip()
            expanded = re.sub(
                r"\$([A-Za-z_][A-Za-z0-9_]*)",
                lambda m: let_vars.get(m.group(1), m.group(0)),
                rest,
            )
            if skip_next:
                skip_next = False
                continue
            raw_stmts.append((lineno, expanded))
            continue
        if not buf:
            buf_start_line = lineno
        buf.append(s)
        if s.endswith(";"):
            full = " ".join(buf).rstrip(";").strip()
            buf = []
            if skip_next:
                skip_next = False
                continue
            raw_stmts.append((buf_start_line, full))

    # Maintain live schema state across DROP/CREATE epochs
    setup: list[str] = []
    live_tables: set[str] = set()
    extracted: list[dict[str, Any]] = []
    seen_sqls: set[str] = set()

    for lineno, st in raw_stmts:
        up = st.upper().strip()
        if not _is_safe_statement(st):
            continue
        if up.startswith(("DROP TABLE", "DROP VIEW")):
            dropped = _extract_dropped_tables(st)
            for t in dropped:
                live_tables.discard(t)
            if not live_tables:
                setup = []
            else:
                setup.append(st)
            continue
        if up.startswith((
            "CREATE TABLE", "CREATE TEMPORARY TABLE", "CREATE INDEX",
            "CREATE UNIQUE INDEX", "CREATE VIEW", "CREATE OR REPLACE VIEW",
            "INSERT ", "REPLACE ", "UPDATE ", "DELETE ", "ALTER TABLE",
            "TRUNCATE ", "ANALYZE TABLE",
        )):
            cleaned = _clean_setup_stmt(st)
            if not cleaned:
                continue
            ct = _extract_created_table(cleaned)
            if ct:
                live_tables.add(ct)
            setup.append(cleaned)
            # Guard against huge runaway setup blocks
            if len(setup) > 90:
                setup = setup[-90:]
            continue

        q = st.strip()
        if up.startswith("EXPLAIN"):
            if not allow_explain_strip:
                continue
            m_ex = re.match(r"^EXPLAIN\s+(?:FORMAT\s*=\s*\w+\s+)?((?:SELECT|WITH)\b.+)$", q, re.I)
            if not m_ex:
                continue
            q = m_ex.group(1).strip()
            up = q.upper()

        if not up.startswith(("SELECT ", "WITH ")):
            continue
        if not live_tables or not setup or len(setup) > 60:
            continue
        if len(q) > 2200:
            continue
        ns = norm_sql(q)
        if ns in seen_sqls:
            continue
        seen_sqls.add(ns)
        extracted.append({
            "source": "mysql_mtr",
            "source_file": rel,
            "source_line": lineno,
            "sql": q,
            "setup_stmts": list(setup),
        })
    return extracted


def parse_sqlancer_tar(tar_path: Path, max_per_oracle: int = 120) -> list[dict[str, Any]]:
    """Extract self-contained real SQLancer (setup_stmts, sql) pairs from logs.tar.gz."""
    if not tar_path.is_file():
        return []
    out: list[dict[str, Any]] = []
    per_oracle: Counter[str] = Counter()
    seen_sqls: set[str] = set()

    with tarfile.open(tar_path, "r:gz") as tf:
        members = sorted(
            (m for m in tf.getmembers() if m.isfile() and not m.name.split("/")[-1].startswith("._")),
            key=lambda m: m.name,
        )
        for m in members:
            parts = m.name.split("/")
            if len(parts) < 3:
                continue
            oracle = parts[1]
            if oracle not in ("PQS", "DQP", "EET", "TLP_WHERE"):
                continue
            if per_oracle[oracle] >= max_per_oracle:
                continue
            raw_txt = tf.extractfile(m).read().decode("utf-8", errors="replace")
            setup: list[str] = []
            queries_in_file: list[tuple[int, str, list[str]]] = []
            for lineno, raw_line in enumerate(raw_txt.splitlines(), 1):
                line = raw_line.strip()
                if not line or line.startswith("--"):
                    continue
                # Strip trailing SQLancer timing comment `; -- 3ms;`
                stmt = re.sub(r";\s*--.*$", "", line).strip().rstrip(";").strip()
                if not stmt:
                    continue
                up = stmt.upper()
                if up.startswith(("DROP DATABASE", "CREATE DATABASE", "USE ", "SET ", "ANALYZE ", "CHECK ", "REPAIR ")):
                    continue
                if up.startswith(("CREATE TABLE", "CREATE INDEX", "CREATE UNIQUE INDEX", "INSERT ", "REPLACE ", "UPDATE ", "DELETE ", "ALTER TABLE")):
                    if len(setup) < 40:
                        cs = _clean_setup_stmt(stmt)
                        if cs:
                            setup.append(cs)
                    continue
                if up.startswith("SELECT ") and "INFORMATION_SCHEMA" not in up:
                    if not setup or not _is_safe_statement(stmt) or len(stmt) > 1800:
                        continue
                    low = stmt.lower()
                    # Keep only queries structurally relevant to derived tables or subqueries
                    has_deriv = ("from (" in low or "from(" in low)
                    has_subq = bool(re.search(r"\b(in|exists)\s*\(\s*select\b", low))
                    if not (has_deriv or has_subq):
                        continue
                    # For PQS, specifically prefer FROM-subquery derived queries!
                    if oracle == "PQS" and not has_deriv:
                        continue
                    # Skip queries containing non-ASCII binary garbage from SQLancer fuzz strings
                    if any(ord(ch) > 126 for ch in stmt):
                        continue
                    ns = norm_sql(stmt)
                    if ns in seen_sqls:
                        continue
                    seen_sqls.add(ns)
                    # Filter setup to clean printable ASCII statements
                    clean_setup = [st for st in setup if all(ord(ch) <= 126 for ch in st)]
                    if not clean_setup:
                        continue
                    queries_in_file.append((lineno, stmt, clean_setup))
                    if len(queries_in_file) >= 4:
                        break
            for lineno, stmt, su in queries_in_file:
                if per_oracle[oracle] >= max_per_oracle:
                    break
                out.append({
                    "source": f"sqlancer_{oracle.lower()}",
                    "source_file": m.name,
                    "source_line": lineno,
                    "sql": stmt,
                    "setup_stmts": su,
                })
                per_oracle[oracle] += 1
    return out


# ---------------------------------------------------------------------------
# Pure-AST SQL query-block & target_block_spec analyzer (ZERO optimizer calls!)
# ---------------------------------------------------------------------------
def _select_is_unmergeable(sel_node: exp.Expression) -> bool:
    """Syntactic check for standard MySQL derived-table unmergeable clauses."""
    if isinstance(sel_node, (exp.Union, exp.Intersect, exp.Except)):
        return True
    if not isinstance(sel_node, exp.Select):
        return False
    if sel_node.args.get("group") is not None:
        return True
    if sel_node.args.get("having") is not None:
        return True
    if sel_node.args.get("distinct") is not None:
        return True
    if sel_node.args.get("limit") is not None:
        return True
    # Direct window or aggregate function inside this SELECT (not inside nested subqueries)
    for node in sel_node.walk():
        if node is not sel_node and isinstance(node, (exp.Select, exp.Subquery)):
            continue
        if isinstance(node, (exp.Window, exp.AggFunc)):
            return True
    return False


def _direct_table_names(sel_node: exp.Expression) -> list[str]:
    names: list[str] = []
    for tbl in sel_node.find_all(exp.Table):
        # ensure tbl belongs directly to sel_node or union branch
        nm = tbl.name.lower() if tbl.name else ""
        if nm and nm != "dual" and nm not in names:
            names.append(nm)
    return names


def analyze_sql_ast(sql: str) -> dict[str, Any] | None:
    """Parse SQL with vendored sqlglot and extract all query blocks with MySQL select_numbers.

    MySQL 9.4.0 assigns 1-based ``select_number`` in parser order:
      - Outer main query block = 1
      - CTE definitions (WITH c1 AS (...), c2 AS (...)) = 2, 3, ...
      - All remaining nested SELECTs (SELECT list, FROM derived, JOIN, WHERE,
        HAVING, UNION branches) in left-to-right AST order.
    """
    try:
        parsed = sqlglot.parse_one(sql, read="mysql")
    except Exception:
        return None
    if not isinstance(parsed, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        return None

    # Skip top-level UNION/INTERSECT/EXCEPT with CTEs to avoid any select_number ambiguity
    if isinstance(parsed, (exp.Union, exp.Intersect, exp.Except)) and parsed.args.get("with_"):
        return None

    # Skip duplicate CTE references (e.g. FROM c1 x, c1 y) for unambiguous alias->select# mapping
    cte_names: list[str] = []
    with_clause = parsed.args.get("with_")
    if isinstance(with_clause, exp.With):
        if with_clause.args.get("recursive"):
            return None
        for cte in with_clause.expressions:
            if cte.alias:
                cte_names.append(cte.alias.lower())

    if cte_names:
        ref_counts: Counter[str] = Counter()
        for tbl in parsed.find_all(exp.Table):
            if tbl.name and tbl.name.lower() in cte_names:
                ref_counts[tbl.name.lower()] += 1
        if any(v != 1 for v in ref_counts.values()):
            return None

    # Assign MySQL parse-order select_numbers purely from AST
    blocks: list[dict[str, Any]] = []
    sel_num_by_id: dict[int, int] = {}
    counter = [0]

    def assign_num(node: exp.Select) -> int:
        nid = id(node)
        if nid not in sel_num_by_id:
            counter[0] += 1
            sel_num_by_id[nid] = counter[0]
        return sel_num_by_id[nid]

    def first_select_of(node: exp.Expression) -> exp.Select | None:
        if isinstance(node, exp.Select):
            return node
        if isinstance(node, (exp.Union, exp.Intersect, exp.Except)):
            return first_select_of(node.this)
        if isinstance(node, exp.Subquery):
            return first_select_of(node.this)
        return None

    def collect_query_expr(qexpr: exp.Expression) -> list[exp.Select]:
        if isinstance(qexpr, exp.Select):
            return [qexpr]
        if isinstance(qexpr, (exp.Union, exp.Intersect, exp.Except)):
            return collect_query_expr(qexpr.this) + collect_query_expr(qexpr.expression)
        if isinstance(qexpr, exp.Subquery):
            return collect_query_expr(qexpr.this)
        return []

    def walk_expr(node: exp.Expression, parent_sel: int, role_hint: str = "root") -> None:
        if isinstance(node, exp.Select):
            my_num = assign_num(node)
            # 1. CTEs attached to this SELECT come immediately after outer block 1
            w = node.args.get("with_")
            if isinstance(w, exp.With):
                for cte in w.expressions:
                    alias = (cte.alias or "").lower()
                    branches = collect_query_expr(cte.this)
                    if not branches:
                        continue
                    branch_nums = [assign_num(b) for b in branches]
                    unmerge = _select_is_unmergeable(cte.this)
                    blocks.append({
                        "kind": "cte",
                        "alias": alias,
                        "parent_select": my_num,
                        "select_number": branch_nums[0],
                        "branch_select_numbers": branch_nums,
                        "unmergeable": unmerge,
                        "has_outer_where": node.args.get("where") is not None,
                        "inner_tables": _direct_table_names(cte.this),
                        "is_tableless": len(_direct_table_names(cte.this)) == 0,
                        "subq_kind": None,
                        "has_hint": bool(list(cte.find_all(exp.Hint))),
                    })
                    for b in branches:
                        walk_select_children(b, sel_num_by_id[id(b)])
            walk_select_children(node, my_num)
        elif isinstance(node, (exp.Union, exp.Intersect, exp.Except)):
            walk_expr(node.this, parent_sel, role_hint)
            walk_expr(node.expression, parent_sel, role_hint)

    def walk_select_children(sel: exp.Select, my_num: int) -> None:
        # Walk clauses in MySQL Bison grammar order:
        # expressions (SELECT list) -> from -> joins -> where -> group -> having -> order
        clause_order = [
            ("select_list", sel.expressions),
            ("from", [sel.args.get("from_")]),
            ("joins", sel.args.get("joins") or []),
            ("where", [sel.args.get("where")]),
            ("group", [sel.args.get("group")]),
            ("having", [sel.args.get("having")]),
            ("order", [sel.args.get("order")]),
        ]
        for clause_name, items in clause_order:
            for item in items:
                if item is None:
                    continue
                _walk_clause(item, my_num, clause_name, sel.args.get("where") is not None)

    def _walk_clause(node: exp.Expression, parent_sel: int, clause_name: str, parent_has_where: bool) -> None:
        if isinstance(node, exp.Subquery):
            # Determine if derived table (in FROM / JOIN) vs scalar / IN / EXISTS subquery
            parent_node = node.parent
            is_derived = isinstance(parent_node, (exp.From, exp.Join))
            alias = (node.alias or "").lower() if is_derived else None
            branches = collect_query_expr(node.this)
            if not branches:
                return
            branch_nums = [assign_num(b) for b in branches]
            if is_derived:
                blocks.append({
                    "kind": "derived",
                    "alias": alias,
                    "parent_select": parent_sel,
                    "select_number": branch_nums[0],
                    "branch_select_numbers": branch_nums,
                    "unmergeable": _select_is_unmergeable(node.this),
                    "has_outer_where": parent_has_where,
                    "inner_tables": _direct_table_names(node.this),
                    "is_tableless": len(_direct_table_names(node.this)) == 0,
                    "subq_kind": None,
                    "has_hint": bool(list(node.find_all(exp.Hint))),
                })
            else:
                subq_kind = _classify_subquery_kind(node)
                blocks.append({
                    "kind": "subquery",
                    "alias": None,
                    "parent_select": parent_sel,
                    "select_number": branch_nums[0],
                    "branch_select_numbers": branch_nums,
                    "unmergeable": _select_is_unmergeable(node.this),
                    "has_outer_where": parent_has_where,
                    "inner_tables": _direct_table_names(node.this),
                    "is_tableless": len(_direct_table_names(node.this)) == 0,
                    "subq_kind": subq_kind,
                    "clause": clause_name,
                    "has_hint": bool(list(node.find_all(exp.Hint))),
                })
            for b in branches:
                walk_select_children(b, sel_num_by_id[id(b)])
            return
        if isinstance(node, exp.Select):
            # Bare Select directly inside Exists/In without Subquery wrapper
            my_num = assign_num(node)
            subq_kind = _classify_subquery_kind(node)
            blocks.append({
                "kind": "subquery",
                "alias": None,
                "parent_select": parent_sel,
                "select_number": my_num,
                "branch_select_numbers": [my_num],
                "unmergeable": _select_is_unmergeable(node),
                "has_outer_where": parent_has_where,
                "inner_tables": _direct_table_names(node),
                "is_tableless": len(_direct_table_names(node)) == 0,
                "subq_kind": subq_kind,
                "clause": clause_name,
                "has_hint": bool(list(node.find_all(exp.Hint))),
            })
            walk_select_children(node, my_num)
            return
        for child in node.iter_expressions():
            _walk_clause(child, parent_sel, clause_name, parent_has_where)

    def _classify_subquery_kind(node: exp.Expression) -> str:
        p = node.parent
        gp = p.parent if p is not None else None
        if isinstance(p, exp.Exists):
            return "not_exists" if isinstance(gp, exp.Not) else "exists"
        if isinstance(p, exp.In):
            return "not_in" if isinstance(gp, exp.Not) else "in"
        if isinstance(p, (exp.All, exp.Any)):
            return "all_any"
        return "scalar"

    walk_expr(parsed, 0, "root")
    if not blocks:
        return None

    derived_blocks = [b for b in blocks if b["kind"] in ("derived", "cte") and b.get("alias")]
    subq_blocks = [b for b in blocks if b["kind"] == "subquery"]
    # Avoid ambiguous duplicate derived aliases inside the same query
    d_aliases = [b["alias"] for b in derived_blocks]
    if len(d_aliases) != len(set(d_aliases)):
        return None

    return {
        "total_query_blocks": counter[0],
        "blocks": blocks,
        "derived_blocks": derived_blocks,
        "subq_blocks": subq_blocks,
        "all_derived_aliases": d_aliases,
        "is_multi_block": len(blocks) >= 2,
    }


def load_existing_benchmark_sqls() -> set[str]:
    """Load normalized SQLs from existing synthetic calibration/heldout/bug scripts for zero-overlap check."""
    existing: set[str] = set()
    # 1. third_party_bugs.json (Paper A bugs + excluded Paper B checks)
    tp_path = ARTIFACT_ROOT / "data" / "third_party_bugs.json"
    if tp_path.is_file():
        d = json.loads(tp_path.read_text(encoding="utf-8"))
        for b in d.get("bugs", []):
            for k in ("sql", "query", "repro_sql"):
                if isinstance(b.get(k), str):
                    existing.add(norm_sql(b[k]))
    # 2. validate_gcov_heldout.py held-out synthetic cells
    vgh = SCRIPT_DIR / "validate_gcov_heldout.py"
    if vgh.is_file():
        txt = vgh.read_text(encoding="utf-8")
        for m in re.finditer(r'"sql"\s*:\s*"([^"]+)"', txt):
            existing.add(norm_sql(m.group(1)))
    # 3. certify_pass_v4.py canonical rules
    cp4 = SCRIPT_DIR / "certify_pass_v4.py"
    if cp4.is_file():
        txt = cp4.read_text(encoding="utf-8")
        for m in re.finditer(r'"trigger"\s*:\s*"([^"]+)"', txt):
            existing.add(norm_sql(m.group(1)))
    return existing


def assign_rule_candidates(
    raw_candidates: list[dict[str, Any]],
    existing_sqls: set[str],
    rng: random.Random,
) -> dict[str, list[dict[str, Any]]]:
    """Map raw third-party SQL candidates to eligible rule-family cells purely from SQL AST."""
    by_rule: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for cand in raw_candidates:
        sql = cand["sql"]
        if norm_sql(sql) in existing_sqls:
            continue
        ast_info = analyze_sql_ast(sql)
        if ast_info is None:
            continue

        src = cand["source"]
        src_file = cand["source_file"]
        derived_blocks = ast_info["derived_blocks"]
        subq_blocks = ast_info["subq_blocks"]
        is_multi = ast_info["is_multi_block"]

        def _make_cell(
            rule: str,
            block: dict[str, Any],
            baseline_override: dict[str, str],
            stratum: str,
        ) -> dict[str, Any]:
            rspec = UPFRONT_RULE_SPEC[rule]
            inner_tbl = (block.get("inner_tables") or [""])[0]
            other_aliases = [a for a in ast_info["all_derived_aliases"] if a != block.get("alias")]
            return {
                "source": src,
                "source_file": src_file,
                "source_line": cand["source_line"],
                "target_rule": rule,
                "stratum": stratum,
                "structure_kind": "multi_block" if is_multi else "single_block",
                "sql": sql,
                "setup_stmts": cand["setup_stmts"],
                "target_block_spec": {
                    "kind": block["kind"],
                    "alias": block.get("alias"),
                    "parent_select": block["parent_select"],
                    "select_number": block["select_number"],
                    "branch_select_numbers": block["branch_select_numbers"],
                    "subq_kind": block.get("subq_kind"),
                    "unmergeable_syntax": bool(block.get("unmergeable")),
                    "is_tableless": bool(block.get("is_tableless")),
                    "all_derived_aliases": ast_info["all_derived_aliases"],
                    "other_derived_aliases": other_aliases,
                    "total_query_blocks": ast_info["total_query_blocks"],
                    "inner_tables": block.get("inner_tables") or [],
                },
                "on_switch": rspec["on_switch"],
                "off_switch": rspec["off_switch"],
                "expect_on": dict(rspec["expect_on"]),
                "expect_off": dict(rspec["expect_off"]),
                "baseline_override": dict(baseline_override),
                "proxy_pos_mode": rspec["proxy_pos_mode"],
                "proxy_inner_table": inner_tbl,
                "proxy_markers": list(rspec["proxy_markers"]),
            }

        # 1. derived_merge candidates
        if derived_blocks and (
            src == "sqlancer_pqs"
            or any(k in src_file for k in ("derived.test", "derived_limit.test", "derived_correlated.test", "with_non_recursive"))
        ):
            # For multi-block derived queries (natural wrapper nesting), pick deterministically
            # preferring an inner block (parent_select > 1) when nested so wrapper hijacking appears naturally!
            nested_inner = [b for b in derived_blocks if b["parent_select"] > 1]
            if nested_inner:
                chosen_b = nested_inner[-1]
                stratum = "mtr_nested_inner" if src == "mysql_mtr" else "pqs_nested"
            else:
                chosen_b = derived_blocks[0]
                if src == "sqlancer_pqs":
                    stratum = "pqs_unmergeable" if chosen_b["unmergeable"] else "pqs_simple"
                elif chosen_b["kind"] == "cte":
                    stratum = "mtr_cte_multi" if is_multi else "mtr_cte_single"
                else:
                    stratum = "mtr_derived_multi" if is_multi else "mtr_derived_single"
            by_rule["derived_merge"].append(_make_cell("derived_merge", chosen_b, {}, stratum))

        # 2. derived_condition_pushdown candidates
        dcp_blocks = [b for b in derived_blocks if b["has_outer_where"]]
        if dcp_blocks and (
            src == "sqlancer_pqs"
            or any(k in src_file for k in ("derived_condition_pushdown", "derived.test", "derived_limit.test"))
        ):
            is_dcp_mtr = "derived_condition_pushdown" in src_file
            # Prefer a derived block whose parent has WHERE
            chosen_b = dcp_blocks[-1] if (is_multi and len(dcp_blocks) > 1) else dcp_blocks[0]
            if src == "sqlancer_pqs":
                if chosen_b["unmergeable"]:
                    by_rule["derived_condition_pushdown"].append(
                        _make_cell("derived_condition_pushdown", chosen_b, {}, "pqs_unmergeable_dcp")
                    )
            else:
                # Upfront static rule: only apply derived_merge=off for DCP MTR tests with syntactically mergeable derived block
                ov = {"derived_merge": "off"} if (is_dcp_mtr and not chosen_b["unmergeable"]) else {}
                stratum = (
                    "mtr_dcp_multi" if is_multi
                    else ("mtr_dcp_unmergeable" if chosen_b["unmergeable"] else "mtr_dcp_mergeable_dm_off")
                )
                by_rule["derived_condition_pushdown"].append(
                    _make_cell("derived_condition_pushdown", chosen_b, ov, stratum)
                )

        # 3. subquery_to_derived candidates
        if subq_blocks and (
            src.startswith("sqlancer_")
            or any(k in src_file for k in ("subquery_scalar_to_derived", "subquery_table_to_derived", "subquery_allany", "subquery_bugs"))
        ):
            chosen_b = subq_blocks[0]
            if src.startswith("sqlancer_"):
                stratum = f"{src}_subq"
            elif "subquery_scalar_to_derived" in src_file:
                stratum = "mtr_s2d_scalar_multi" if is_multi else "mtr_s2d_scalar_single"
            elif "subquery_table_to_derived" in src_file or "subquery_allany" in src_file:
                stratum = "mtr_s2d_table_multi" if is_multi else "mtr_s2d_table_single"
            else:
                stratum = "mtr_s2d_bugs"
            by_rule["subquery_to_derived"].append(
                _make_cell("subquery_to_derived", chosen_b, {}, stratum)
            )

        # 4. semijoin candidates
        sj_blocks = [b for b in subq_blocks if b.get("subq_kind") in ("in", "not_in", "exists", "not_exists")]
        if sj_blocks and (
            src.startswith("sqlancer_")
            or any(k in src_file for k in ("subquery_sj", "subquery_antijoin", "opt_hints_subquery", "subquery_bugs"))
        ):
            # On multi-subquery hinted queries (e.g., opt_hints_subquery), pick hinted or non-hinted deterministically
            if len(sj_blocks) >= 2 and "opt_hints_subquery" in src_file:
                hinted = [b for b in sj_blocks if b.get("has_hint")]
                chosen_b = hinted[0] if hinted else sj_blocks[0]
                stratum = "mtr_sj_multi_hinted"
            else:
                chosen_b = sj_blocks[0]
                if src.startswith("sqlancer_"):
                    stratum = f"{src}_sj"
                elif chosen_b["subq_kind"] in ("exists", "not_exists"):
                    stratum = "mtr_sj_exists_multi" if is_multi else "mtr_sj_exists_single"
                else:
                    stratum = "mtr_sj_in_multi" if is_multi else "mtr_sj_in_single"
            by_rule["semijoin"].append(_make_cell("semijoin", chosen_b, {}, stratum))

        # 5. materialization candidates
        mat_blocks = [b for b in subq_blocks if b.get("subq_kind") in ("in", "not_in", "all_any", "exists")]
        if mat_blocks and (
            src.startswith("sqlancer_")
            or any(k in src_file for k in ("subquery_mat", "materialize_cost", "subquery_sj", "opt_hints_subquery"))
        ):
            chosen_b = mat_blocks[0]
            if src.startswith("sqlancer_"):
                ov = {"semijoin": "off"}
                stratum = f"{src}_mat"
            elif "subquery_mat" in src_file or "materialize_cost" in src_file:
                ov = {"semijoin": "off"}
                stratum = "mtr_mat_standalone_multi" if is_multi else "mtr_mat_standalone_single"
            else:
                ov = {}
                stratum = "mtr_mat_sj_multi" if is_multi else "mtr_mat_sj_single"
            by_rule["materialization"].append(_make_cell("materialization", chosen_b, ov, stratum))

    # Deterministic shuffle within each rule bucket (seed fixed upfront)
    for rule in TARGET_RULES:
        by_rule[rule].sort(key=lambda c: (c["source"], c["source_file"], c["source_line"], c["sql"]))
        rng.shuffle(by_rule[rule])
    return by_rule


def load_mtr_files_from_image(mtr_image: str) -> dict[str, str]:
    cmd_paths = [f"/usr/src/mysql-server/mysql-test/{rel}" for rel, _, _ in MTR_SOURCES]
    py = (
        "import json, sys; from pathlib import Path; "
        "out = {}; "
        "[out.__setitem__(p, Path(p).read_text(encoding='utf-8', errors='replace')) "
        "for p in sys.argv[1:] if Path(p).exists()]; "
        "print(json.dumps(out))"
    )
    res = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "bash", mtr_image, "-c",
         'python3 -c "$1" "${@:2}"', "_", py, *cmd_paths],
        capture_output=True, text=True, check=True,
    )
    return json.loads(res.stdout)


def start_validation_mysql(image: str) -> tuple[str, int]:
    cname = f"paper-a-rw-freeze-{os.getpid()}"
    subprocess.run(
        [
            "docker", "run", "-d", "--name", cname,
            "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
            "-p", "127.0.0.1::3306",
            image,
            "--innodb-use-native-aio=0",
        ],
        check=True, capture_output=True, text=True,
    )
    pout = subprocess.check_output(["docker", "port", cname, "3306/tcp"], text=True).strip().splitlines()[0]
    port = int(pout.rsplit(":", 1)[1])
    deadline = time.time() + 90
    last_err: Any = None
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
            time.sleep(0.75)
    raise RuntimeError(f"Stock MySQL failed to start for syntax validation: {last_err}")


def validate_candidate_on_stock(conn, db_name: str, cand: dict[str, Any]) -> bool:
    """Validate DDL/DML + SELECT syntax and clean execution on both switch arms on MySQL 9.4.0.

    For SQLancer logs (which record attempted DML/DDL statements including ones
    that SQLancer's own generator caught and ignored, e.g. out-of-range INSERTs
    or duplicate-key UPDATEs), replay setup statements and retain only the exact
    subset that succeeded so the frozen setup reproduces the exact SQLancer DB
    state cleanly with zero errors.  MTR setup statements must all succeed.

    Strictly NO EXPLAIN, NO OPTIMIZER_TRACE, NO passprobe, NO predictor scoring.
    Checks only that the SQL executes cleanly without MySQL runtime/syntax errors
    under both arm switches (e.g. catching MySQL queries whose alias resolution
    throws ER_BAD_FIELD_ERROR when derived_merge=off).
    """
    is_sqlancer = str(cand.get("source") or "").startswith("sqlancer_")
    base_ov = cand.get("baseline_override") or {}
    try:
        with conn.cursor() as cur:
            cur.execute("SET SESSION optimizer_switch='default'")
            cur.execute(f"DROP DATABASE IF EXISTS `{db_name}`")
            cur.execute(f"CREATE DATABASE `{db_name}`")
            cur.execute(f"USE `{db_name}`")
            cur.execute("SET SESSION max_execution_time=2000")
            if is_sqlancer:
                ok_setup: list[str] = []
                for st in cand["setup_stmts"]:
                    try:
                        cur.execute(st)
                        ok_setup.append(st)
                    except Exception:
                        continue
                if not ok_setup:
                    return False
                cand["setup_stmts"] = ok_setup
            else:
                for st in cand["setup_stmts"]:
                    cur.execute(st)
            for sw_key in ("on_switch", "off_switch"):
                cur.execute("SET SESSION optimizer_switch='default'")
                for k, v in base_ov.items():
                    cur.execute(f"SET SESSION optimizer_switch='{k}={v}'")
                cur.execute(f"SET SESSION optimizer_switch='{cand[sw_key]}'")
                cur.execute(cand["sql"])
                rows = cur.fetchall()
                # Reject extreme cartesian blowups (> 5000 rows) to keep downstream evaluation crisp
                if len(rows) > 5000:
                    return False
            cur.execute("SET SESSION optimizer_switch='default'")
            return True
    except Exception:
        try:
            with conn.cursor() as cur:
                cur.execute("SET SESSION optimizer_switch='default'")
        except Exception:
            pass
        return False


def select_stratified_corpus(
    by_rule: dict[str, list[dict[str, Any]]],
    conn,
    per_rule_target: int = 44,
) -> list[dict[str, Any]]:
    """Deterministically validate & select stratified cells per rule family (zero duplicate SQL across rules)."""
    # Desired strata quotas per rule (sums to per_rule_target = 44; fallback fills from remaining valid strata)
    quotas: dict[str, list[tuple[str, int]]] = {
        "derived_merge": [
            ("mtr_nested_inner", 8),
            ("mtr_cte_multi", 5),
            ("mtr_cte_single", 5),
            ("mtr_derived_multi", 5),
            ("mtr_derived_single", 5),
            ("pqs_simple", 8),
            ("pqs_unmergeable", 8),
        ],
        "derived_condition_pushdown": [
            ("mtr_dcp_multi", 10),
            ("mtr_dcp_unmergeable", 10),
            ("mtr_dcp_mergeable_dm_off", 8),
            ("pqs_unmergeable_dcp", 16),
        ],
        "subquery_to_derived": [
            ("mtr_s2d_scalar_single", 12),
            ("mtr_s2d_scalar_multi", 8),
            ("mtr_s2d_table_single", 8),
            ("mtr_s2d_table_multi", 4),
            ("mtr_s2d_bugs", 4),
            ("sqlancer_dqp_subq", 3),
            ("sqlancer_eet_subq", 3),
            ("sqlancer_tlp_where_subq", 2),
        ],
        "semijoin": [
            ("mtr_sj_exists_single", 10),
            ("mtr_sj_exists_multi", 6),
            ("mtr_sj_in_single", 8),
            ("mtr_sj_in_multi", 6),
            ("mtr_sj_multi_hinted", 4),
            ("sqlancer_dqp_sj", 4),
            ("sqlancer_eet_sj", 4),
            ("sqlancer_tlp_where_sj", 2),
        ],
        "materialization": [
            ("mtr_mat_standalone_single", 16),
            ("mtr_mat_standalone_multi", 8),
            ("mtr_mat_sj_single", 8),
            ("mtr_mat_sj_multi", 4),
            ("sqlancer_dqp_mat", 3),
            ("sqlancer_eet_mat", 3),
            ("sqlancer_pqs_mat", 2),
        ],
    }

    selected: list[dict[str, Any]] = []
    used_sql_global: set[str] = set()
    db_name = f"rw_freeze_{os.getpid()}"

    for rule in TARGET_RULES:
        cands = by_rule.get(rule, [])
        by_stratum: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for c in cands:
            by_stratum[c["stratum"]].append(c)

        rule_picked: list[dict[str, Any]] = []
        picked_keys: set[tuple[str, str, int]] = set()

        def try_pick(pool: list[dict[str, Any]], limit: int) -> int:
            got = 0
            for c in pool:
                if got >= limit or len(rule_picked) >= per_rule_target:
                    break
                key = (c["source"], c["source_file"], c["source_line"])
                ns = norm_sql(c["sql"])
                if key in picked_keys or ns in used_sql_global:
                    continue
                if validate_candidate_on_stock(conn, db_name, c):
                    picked_keys.add(key)
                    used_sql_global.add(ns)
                    rule_picked.append(c)
                    got += 1
            return got

        for st_name, q in quotas[rule]:
            try_pick(by_stratum.get(st_name, []), q)

        # If any stratum had fewer valid items than its quota, top up deterministically from other strata
        # (preferring MTR then SQLancer) so each rule reaches per_rule_target cleanly.
        if len(rule_picked) < per_rule_target:
            mtr_rest = [c for c in cands if c["source"] == "mysql_mtr"]
            try_pick(mtr_rest, per_rule_target - len(rule_picked))
        if len(rule_picked) < per_rule_target:
            try_pick(cands, per_rule_target - len(rule_picked))

        short = {
            "derived_merge": "dm",
            "derived_condition_pushdown": "dcp",
            "subquery_to_derived": "s2d",
            "semijoin": "sj",
            "materialization": "mat",
        }[rule]
        for idx, c in enumerate(rule_picked, 1):
            src_tag = "mtr" if c["source"] == "mysql_mtr" else "sqlc"
            c["cell_id"] = f"rw_{short}_{src_tag}_{idx:03d}"
            selected.append(c)
        print(
            f"Rule {rule:28s}: frozen {len(rule_picked):3d}/{per_rule_target} "
            f"(MTR={sum(1 for c in rule_picked if c['source']=='mysql_mtr')}, "
            f"SQLancer={sum(1 for c in rule_picked if c['source']!='mysql_mtr')}, "
            f"multi_block={sum(1 for c in rule_picked if c['structure_kind']=='multi_block')})",
            flush=True,
        )

    try:
        with conn.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS `{db_name}`")
    except Exception:
        pass
    return selected


def compute_corpus_sha256(cells: list[dict[str, Any]]) -> str:
    canonical = json.dumps(cells, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def freeze_corpus(mtr_image: str, sqlancer_tar: Path, out_path: Path, per_rule: int = 44) -> dict[str, Any]:
    if pymysql is None:
        raise RuntimeError("pymysql is required for --freeze")

    t0 = time.perf_counter()
    rng = random.Random(SEED)
    existing_sqls = load_existing_benchmark_sqls()
    print(f"Loaded {len(existing_sqls)} existing benchmark SQLs for strict zero-overlap exclusion.", flush=True)

    print(f"Extracting upstream MySQL 9.4.0 MTR tests from {mtr_image}...", flush=True)
    mtr_raw_files = load_mtr_files_from_image(mtr_image)
    mtr_cands: list[dict[str, Any]] = []
    for rel, _grp, allow_ex in MTR_SOURCES:
        full_p = f"/usr/src/mysql-server/mysql-test/{rel}"
        if full_p in mtr_raw_files:
            mtr_cands.extend(parse_mtr_file(rel, mtr_raw_files[full_p], allow_explain_strip=allow_ex))
    print(f"Parsed {len(mtr_cands)} MTR candidate queries.", flush=True)

    print(f"Extracting real SQLancer queries from {sqlancer_tar}...", flush=True)
    sqlc_cands = parse_sqlancer_tar(sqlancer_tar, max_per_oracle=150)
    print(f"Parsed {len(sqlc_cands)} SQLancer candidate queries.", flush=True)

    by_rule = assign_rule_candidates(mtr_cands + sqlc_cands, existing_sqls, rng)
    for r in TARGET_RULES:
        print(f"  Candidate pool {r:28s}: {len(by_rule[r])}", flush=True)

    stock_image = resolve_stock_mysql_image()
    print(f"Booting stock MySQL ({stock_image}) for syntax/execution validation only...", flush=True)
    cname = ""
    try:
        cname, port = start_validation_mysql(stock_image)
        conn = pymysql.connect(
            host="127.0.0.1", port=port, user="root", password="",
            charset="utf8mb4", autocommit=True,
        )
        try:
            cells = select_stratified_corpus(by_rule, conn, per_rule_target=per_rule)
        finally:
            conn.close()
    finally:
        if cname:
            subprocess.run(["docker", "rm", "-fv", cname], capture_output=True)

    # Final strict zero-overlap assertion
    for c in cells:
        assert norm_sql(c["sql"]) not in existing_sqls, f"Overlap detected: {c['cell_id']}"

    corpus_hash = compute_corpus_sha256(cells)
    mtr_img_id = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", mtr_image], text=True
    ).strip()

    payload = {
        "schema_version": "1.0",
        "zero_llm": True,
        "frozen_before_evaluation": True,
        "seed": SEED,
        "corpus_sha256": corpus_hash,
        "stock_validation_image": stock_image,
        "provenance": {
            "mysql_mtr_image": mtr_image,
            "mysql_mtr_image_id": mtr_img_id,
            "mysql_mtr_files": [rel for rel, _, _ in MTR_SOURCES],
            "sqlancer_archive": str(sqlancer_tar.relative_to(ARTIFACT_ROOT)) if sqlancer_tar.is_relative_to(ARTIFACT_ROOT) else (
                str(sqlancer_tar.relative_to(REPO_ROOT)) if sqlancer_tar.is_relative_to(REPO_ROOT) else str(sqlancer_tar)
            ),
            "sqlancer_archive_sha256": sha256_file(sqlancer_tar) if sqlancer_tar.is_file() else None,
            "zero_calibration_template_overlap": True,
            "zero_paper_b_overlap": True,
        },
        "rule_spec": UPFRONT_RULE_SPEC,
        "counts": {
            "total_cells": len(cells),
            "by_rule": dict(Counter(c["target_rule"] for c in cells)),
            "by_source": dict(Counter(c["source"] for c in cells)),
            "by_structure": dict(Counter(c["structure_kind"] for c in cells)),
            "by_stratum": dict(Counter(c["stratum"] for c in cells)),
        },
        "freeze_runtime_seconds": round(time.perf_counter() - t0, 2),
        "cells": cells,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(cells)} cells, corpus_sha256={corpus_hash[:16]}...)", flush=True)
    return payload


def run_selftest() -> int:
    # 1. Test MTR parser with let/eval, --error skipping, and DROP epoch reset
    sample_mtr = """
# comment
CREATE TABLE t1 (a INT, b INT);
INSERT INTO t1 VALUES (1, 10), (2, 20);
--error ER_BAD_FIELD_ERROR
SELECT bad_col FROM t1;
let $query = SELECT * FROM (SELECT a, b FROM t1) d1 WHERE d1.a > 0;
eval EXPLAIN $query;
eval $query;
DROP TABLE t1;
CREATE TABLE t2 (x INT);
INSERT INTO t2 VALUES (1), (2);
SELECT * FROM (SELECT * FROM (SELECT x FROM t2 LIMIT 1) d_in) d_out;
"""
    parsed_mtr = parse_mtr_file("t/derived.test", sample_mtr)
    assert len(parsed_mtr) == 2, f"Expected 2 MTR queries, got {len(parsed_mtr)}"
    assert "bad_col" not in parsed_mtr[0]["sql"]
    assert "d1" in parsed_mtr[0]["sql"]
    assert len(parsed_mtr[1]["setup_stmts"]) == 2  # DROP reset worked!

    # 2. Test AST select_number assignment on nested derived, CTE, scalar + IN subqueries
    a1 = analyze_sql_ast("SELECT * FROM (SELECT * FROM (SELECT x FROM t2 LIMIT 1) d_in) d_out")
    assert a1 is not None and a1["is_multi_block"]
    by_alias = {b["alias"]: b for b in a1["derived_blocks"]}
    assert by_alias["d_out"]["select_number"] == 2 and by_alias["d_out"]["parent_select"] == 1
    assert by_alias["d_in"]["select_number"] == 3 and by_alias["d_in"]["parent_select"] == 2
    assert by_alias["d_in"]["unmergeable"] is True and by_alias["d_out"]["unmergeable"] is False

    a2 = analyze_sql_ast(
        "WITH c1 AS (SELECT a FROM t1), c2 AS (SELECT a FROM t2) "
        "SELECT * FROM c1 JOIN c2 ON c1.a = c2.a WHERE c1.a IN (SELECT a FROM t1)"
    )
    assert a2 is not None and a2["total_query_blocks"] == 4
    c_map = {b["alias"]: b["select_number"] for b in a2["derived_blocks"]}
    assert c_map == {"c1": 2, "c2": 3}, c_map
    assert a2["subq_blocks"][0]["select_number"] == 4 and a2["subq_blocks"][0]["subq_kind"] == "in"

    a3 = analyze_sql_ast(
        "SELECT (SELECT MAX(a) FROM t2) m FROM (SELECT a FROM t1) d WHERE d.a IN (SELECT a FROM t2)"
    )
    assert a3 is not None and a3["total_query_blocks"] == 4
    assert a3["subq_blocks"][0]["select_number"] == 2 and a3["subq_blocks"][0]["subq_kind"] == "scalar"
    assert a3["derived_blocks"][0]["select_number"] == 3 and a3["derived_blocks"][0]["alias"] == "d"
    assert a3["subq_blocks"][1]["select_number"] == 4 and a3["subq_blocks"][1]["subq_kind"] == "in"

    # 3. Test deterministic SHA-256 & zero-overlap guard
    h1 = compute_corpus_sha256([{"a": 1, "b": 2}])
    h2 = compute_corpus_sha256([{"b": 2, "a": 1}])
    assert h1 == h2 and len(h1) == 64

    # 4. Verify standalone bundled SQLancer archive & frozen file integrity if present
    assert DEFAULT_SQLANCER_TAR.is_file(), f"Missing bundled SQLancer archive: {DEFAULT_SQLANCER_TAR}"
    bundled_tar_sha = sha256_file(DEFAULT_SQLANCER_TAR)
    if DEFAULT_OUT.is_file():
        data = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
        recomp = compute_corpus_sha256(data["cells"])
        assert recomp == data["corpus_sha256"], "Frozen corpus SHA-256 mismatch!"
        assert 200 <= len(data["cells"]) <= 230, f"Unexpected corpus size: {len(data['cells'])}"
        prov = data.get("provenance") or {}
        assert prov.get("sqlancer_archive") == "raw_inputs/62_rq7_oracle_reach/logs.tar.gz", (
            f"Expected standalone artifact-relative sqlancer_archive, got {prov.get('sqlancer_archive')!r}"
        )
        assert prov.get("sqlancer_archive_sha256") == bundled_tar_sha, (
            f"Bundled SQLancer archive SHA-256 mismatch: {prov.get('sqlancer_archive_sha256')} != {bundled_tar_sha}"
        )

    print("freeze_real_workload_corpus.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true", help="Run offline unit tests")
    ap.add_argument("--freeze", action="store_true", help="Extract, validate, and freeze corpus")
    ap.add_argument("--mtr-image", default=DEFAULT_MTR_IMAGE)
    ap.add_argument("--sqlancer-tar", type=Path, default=DEFAULT_SQLANCER_TAR)
    ap.add_argument("--per-rule", type=int, default=44)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    if args.selftest:
        return run_selftest()
    if args.freeze:
        freeze_corpus(args.mtr_image, args.sqlancer_tar, args.out, per_rule=args.per_rule)
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
