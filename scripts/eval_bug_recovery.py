#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic, zero-LLM evaluation of Drift #2.

Role A  CertifyPass false-green interception on the strict natural-blindness
        third-party MySQL bug qualifiers (single-switch ON/OFF, plan-diff,
        trace-diff).
Role B-1 Natural preemption / schema / guard recovery, with NO artificial
        wrapper.  Reported separately from Role B-2.
Role B-2 Controlled blocked-test recovery on genuine switch-gated upstream
        bugs.  Every cell is explicitly a wrapped/preempted test; these cells
        are never mixed into the Role B-1 table.

The harness uses only `docker exec` plus the stock `mysql`/`mariadb` client on
ephemeral ``paper-a-eval-*`` containers launched from locally cached images.
There is no model endpoint, SDK, API key, network client, or stochastic search
anywhere in this file.  Every live cell runs in the throwaway database
`paper_a_s2_bugs`, created per cell and dropped in the same SQL script and
again in a `finally` cleanup sweep before all ephemeral containers are removed.

Inputs (read-only):
  data/third_party_bugs.json

Output (default):
  out/bug_recovery_results.json
"""
from __future__ import annotations

import argparse
import ast
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import uuid
from decimal import Decimal, InvalidOperation

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
import docker_pins
import witness_repair_v4 as wr

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
MANIFEST_PATH = os.path.join(DATA, "third_party_bugs.json")
OUT_PATH = os.path.join(ROOT, "out", "bug_recovery_results.json")

DB = "paper_a_s2_bugs"
SMOKE_PREFIX = "paper-a-eval-"
ROWS_MARK = "__BP_ROWS_7c1f__"
TRACE_MARK = "__BP_TRACE_7c1f__"
TREE_MARK = "__BP_TREE_7c1f__"
JSON_MARK = "__BP_JSON_7c1f__"
SWITCH_MARK = "__BP_SWITCH_7c1f__"

RUN_ID = uuid.uuid4().hex[:8]
MYSQL_VERSIONS = (
    "8.0.22", "8.0.23", "8.0.26", "8.0.27", "8.0.28", "8.0.29", "8.0.30",
    "8.0.31", "8.0.32", "8.4.10", "9.0.0", "9.1.0", "9.2.0", "9.3.0",
    "9.4.0", "9.5.0", "9.6.0", "9.7.0", "9.7.1", "9.7.4", "26.7.0", "26.10.0",
)
IMAGE_MAP = {("mysql", v): "mysql:%s" % v for v in MYSQL_VERSIONS}
IMAGE_MAP[("mysql", "8.4.13")] = "mysql:8.4"
IMAGE_MAP[("mysql", "9.7.2")] = "mysql:9.7"
IMAGE_MAP[("mariadb", "12.3.2")] = "mariadb:12.3.2"
IMAGE_MAP[("mariadb", "12.3.3")] = "mariadb:12.3.3"

ACTIVE_CONTAINERS = {}
USED_CONTAINERS = set()
CELL_COUNT = 0
SQL_AUDIT = []


# ---------------------------------------------------------------------------
# Basic process / SQL plumbing (ephemeral paper-a-eval-* containers only)
# ---------------------------------------------------------------------------
def image_for(engine: str, version: str) -> str:
    key = (engine, version)
    if key not in IMAGE_MAP:
        raise KeyError("no Docker image mapped for %s %s" % (engine, version))
    return IMAGE_MAP[key]


def ephemeral_container_name(engine: str, version: str, run_id: str = RUN_ID) -> str:
    eng_slug = "mdb" if engine == "mariadb" else re.sub(r"[^a-zA-Z0-9]", "", engine)
    ver_slug = re.sub(r"[^a-zA-Z0-9]", "", version)
    return "%s%s-%s-%s" % (SMOKE_PREFIX, eng_slug, ver_slug, run_id)


def _client_bin(engine: str) -> str:
    return "mariadb" if engine == "mariadb" else "mysql"


def ensure_container(engine: str, version: str, timeout: int = 90) -> str:
    key = (engine, version)
    if key in ACTIVE_CONTAINERS:
        return ACTIVE_CONTAINERS[key]
    image = docker_pins.resolve_image(image_for(engine, version))
    cname = ephemeral_container_name(engine, version)
    subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
    if engine == "mariadb":
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "-e", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=1",
            image,
        ]
    else:
        cmd = [
            "docker", "run", "-d", "--name", cname,
            "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=1",
            image, "--innodb-use-native-aio=0",
        ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError("cannot start ephemeral container %s (%s): %s" % (
            cname, image, (res.stderr or res.stdout).strip()[:300]))

    client = _client_bin(engine)
    deadline = time.time() + timeout
    ok_streak = 0
    last_err = ""
    while time.time() < deadline:
        probe = subprocess.run(
            ["docker", "exec", cname, client, "-uroot", "--protocol=tcp",
             "-h127.0.0.1", "--batch", "--skip-column-names", "-e", "SELECT 1;"],
            capture_output=True, text=True,
        )
        if probe.returncode == 0 and probe.stdout.strip() == "1":
            ok_streak += 1
            if ok_streak >= 2:
                ACTIVE_CONTAINERS[key] = cname
                return cname
        else:
            ok_streak = 0
            last_err = (probe.stderr or probe.stdout).strip()
        time.sleep(0.5)
    subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
    raise RuntimeError("container %s (%s) not ready within %ds: %s" % (
        cname, image, timeout, last_err[:300]))


def _exec_container_sql(cname: str, engine: str, sql: str, timeout: int = 150,
                        audit: bool = True):
    global CELL_COUNT
    client = _client_bin(engine)
    cmd = ["docker", "exec", "-i", cname, client, "-uroot",
           "--batch", "--raw", "--force", "--skip-column-names"]
    USED_CONTAINERS.add(cname)
    if audit:
        CELL_COUNT += 1
        SQL_AUDIT.append(sql)
    try:
        p = subprocess.run(cmd, input=sql, capture_output=True, text=True,
                           timeout=timeout)
        stderr = "\n".join(
            line for line in p.stderr.splitlines()
            if "Using a password" not in line and "Warning" not in line)
        return p.stdout, stderr, p.returncode
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT after %ss" % timeout, 124
    except Exception as exc:  # pragma: no cover - host failure
        return "", "EXEC_ERROR: %s" % exc, 125


def docker_exec_sql(engine: str, version: str, sql: str, timeout: int = 150):
    """Run one SQL script through the stock client in a fresh session."""
    cname = ensure_container(engine, version)
    return _exec_container_sql(cname, engine, sql, timeout=timeout, audit=True)


def cleanup_containers():
    removed = {}
    for (_engine, _version), cname in list(ACTIVE_CONTAINERS.items()):
        rm = subprocess.run(["docker", "rm", "-fv", cname],
                            capture_output=True, text=True)
        removed[cname] = "removed" if rm.returncode == 0 else (
            rm.stderr or rm.stdout).strip()[:300]
    ACTIVE_CONTAINERS.clear()
    ps = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=" + SMOKE_PREFIX,
         "--format", "{{.Names}}"],
        capture_output=True, text=True,
    )
    residual = [
        line.strip() for line in (ps.stdout or "").splitlines()
        if line.strip() and line.strip().endswith("-" + RUN_ID)
    ]
    return {"removed": removed, "residual_containers": residual}


def _q(sql: str) -> str:
    """Strip a trailing semicolon so the statement can be embedded."""
    return sql.strip().rstrip(";").strip()


def _hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:16]


def _json_slice(text: str) -> str:
    if not text:
        return ""
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return ""
    return text[start:end + 1]


def _find_marker(lines, mark, start=0):
    """Find a bare marker line or a marker-prefixed tab-separated row."""
    for i in range(start, len(lines)):
        line = lines[i]
        if line == mark or line.startswith(mark + "\t"):
            return i
    return None


def _section(lines, start_mark, end_mark, start=0):
    i = _find_marker(lines, start_mark, start)
    if i is None:
        return None
    j = len(lines) if end_mark is None else _find_marker(lines, end_mark, i + 1)
    if j is None:
        j = len(lines)
    return lines[i + 1:j]


def _section_prefixed(lines, mark, end_mark):
    """Section whose first line is `mark<TAB><json first line>`."""
    i = _find_marker(lines, mark)
    if i is None:
        return None
    first = lines[i][len(mark):].lstrip("\t")
    j = len(lines) if end_mark is None else _find_marker(lines, end_mark, i + 1)
    if j is None:
        j = len(lines)
    body = ([first] if first else []) + lines[i + 1:j]
    return "\n".join(body).strip()


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------
VOLATILE_KEYS = {
    "cost", "cost_info", "rows", "filtered", "query_cost", "read_cost",
    "eval_cost", "prefix_cost", "data_read_per_join", "sort_cost",
    "rows_examined_per_scan", "rows_produced_per_join", "examined_rows",
    "r_rows", "r_filtered", "time", "timestamp", "elapsed", "memory",
    "memory_available", "disk", "disk_available", "temperature",
    "table_scan_cost", "index_scan_cost", "read_cost", "eval_cost",
    "sort_cost", "num_rows", "num_rows_examined", "rows_estimate",
    "estimated_rows", "actual_rows", "buffered", "bytes", "pages",
}


_VOLATILE_KEY_RE = re.compile(
    r"(cost|row|filter|time|timestamp|examin|memory|disk|temperature|"
    r"buffer|byte|page)")


def _strip_volatile(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            key = str(k).lower()
            if key in VOLATILE_KEYS or _VOLATILE_KEY_RE.search(key):
                continue
            out[k] = _strip_volatile(v)
        return out
    if isinstance(obj, list):
        return [_strip_volatile(x) for x in obj]
    return obj


def norm_rows(rows):
    out = []
    for row in rows or []:
        vals = []
        for value in row:
            if value is None:
                vals.append(None)
                continue
            s = str(value).strip()
            if s == "NULL":
                vals.append(None)
            elif s == "":
                vals.append("")
            else:
                try:
                    if re.fullmatch(r"[+-]?\d+", s):
                        vals.append(str(int(s)))
                    else:
                        d = Decimal(s)
                        vals.append(format(d.normalize(), "f"))
                except (InvalidOperation, ValueError):
                    vals.append(s)
        out.append(tuple(vals))
    return out


def rows_key(rows):
    return sorted(norm_rows(rows), key=lambda r: tuple(
        ("~NULL~" if v is None else v) for v in r))


def rows_equal(a, b):
    return rows_key(a) == rows_key(b)


def rows_text(rows):
    return json.dumps(norm_rows(rows), ensure_ascii=False)


def norm_plan_tree(text: str) -> str:
    if not text:
        return ""
    s = text
    s = re.sub(r"\(cost=[^)]*\)", "", s)
    s = re.sub(r"\b(?:cost|rows|filtered|query_cost|read_cost|eval_cost|"
               r"prefix_cost|sort_cost|examined_rows)\s*=\s*[0-9.eE+-]+",
               "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def norm_plan_json(text: str) -> str:
    if not text:
        return ""
    raw = _json_slice(text)
    if raw:
        try:
            obj = json.loads(raw)
            return json.dumps(_strip_volatile(obj), sort_keys=True,
                              separators=(",", ":"), ensure_ascii=False)
        except Exception:
            pass
    return norm_plan_tree(text)


def norm_trace(text: str) -> str:
    if not text:
        return ""
    raw = _json_slice(text)
    if raw:
        try:
            obj = json.loads(raw)
            return json.dumps(_strip_volatile(obj), sort_keys=True,
                              separators=(",", ":"), ensure_ascii=False)
        except Exception:
            pass
    s = re.sub(r'"(?:cost|rows|filtered|query_cost|read_cost|eval_cost|'
               r'prefix_cost|examined_rows|r_rows|time|timestamp)"\s*:\s*'
               r'("?[^",}]*"?)', "", text)
    return re.sub(r"\s+", " ", s).strip()


# ---------------------------------------------------------------------------
# One live cell
# ---------------------------------------------------------------------------
def _build_cell_sql(engine, setup, query, switch="", extra_sql="",
                    want_plan=True, want_trace=True):
    q = _q(query)
    setup = (setup or "").strip()
    extra_sql = (extra_sql or "").strip()
    parts = [
        "DROP DATABASE IF EXISTS %s;" % DB,
        "CREATE DATABASE %s;" % DB,
        "USE %s;" % DB,
        setup,
    ]
    if extra_sql:
        parts.append(extra_sql)
    if switch:
        parts.append("SET SESSION optimizer_switch='%s';" % switch.replace("'", "''"))
    parts.append("SELECT '%s', @@optimizer_switch;" % SWITCH_MARK)
    if want_trace:
        parts.append("SET SESSION optimizer_trace='enabled=on';")
    parts.append("SELECT '%s';" % ROWS_MARK)
    parts.append(q + ";")
    if want_trace:
        # The marker is a second column of the trace-read statement, so the
        # marker itself does not overwrite the trace of the bug query.
        parts.append("SELECT '%s', TRACE FROM information_schema.OPTIMIZER_TRACE;" %
                     TRACE_MARK)
    if want_plan:
        parts.append("SELECT '%s';" % TREE_MARK)
        if engine == "mariadb":
            parts.append("EXPLAIN " + q + ";")
        else:
            parts.append("EXPLAIN FORMAT=TREE " + q + ";")
        parts.append("SELECT '%s';" % JSON_MARK)
        parts.append("EXPLAIN FORMAT=JSON " + q + ";")
    parts.append("DROP DATABASE IF EXISTS %s;" % DB)
    return "\n".join(p for p in parts if p)


def run_cell(version, setup, query, switch="", extra_sql="",
             want_plan=True, want_trace=True, variant="", engine="mysql",
             target_switch=""):
    container = ephemeral_container_name(engine, version)
    sql = _build_cell_sql(engine, setup, query, switch=switch,
                          extra_sql=extra_sql, want_plan=want_plan,
                          want_trace=want_trace)
    out, err, rc = docker_exec_sql(engine, version, sql)
    lines = out.splitlines()
    switch_text = _section_prefixed(lines, SWITCH_MARK, ROWS_MARK) or ""
    effective_switch = switch_text.splitlines()[0].strip() if switch_text else ""
    rows_sec = _section(lines, ROWS_MARK, TRACE_MARK if want_trace else
                        (TREE_MARK if want_plan else None))
    rows = []
    rows_marker = rows_sec is not None
    if rows_sec:
        for line in rows_sec:
            if line.strip() == "":
                continue
            rows.append(tuple(line.split("\t")))
    trace_text = (_section_prefixed(lines, TRACE_MARK, TREE_MARK)
                  if want_trace else "") or ""
    tree_sec = _section(lines, TREE_MARK, JSON_MARK) if want_plan else []
    json_sec = _section(lines, JSON_MARK, None) if want_plan else []
    tree_text = "\n".join(tree_sec).strip() if tree_sec else ""
    json_text = "\n".join(json_sec).strip() if json_sec else ""

    switch_unavailable = bool(re.search(
        r"ERROR 1231|Unknown system variable|ERROR 3999|does not yet support|"
        r"Variable '.*' is not available", err, re.I))
    switch_readback_ok = True
    if switch:
        requested = {}
        for token in switch.split(","):
            if "=" in token:
                k, v = token.split("=", 1)
                requested[k.strip()] = v.strip()
        effective = {}
        for token in effective_switch.split(","):
            if "=" in token:
                k, v = token.split("=", 1)
                effective[k.strip()] = v.strip()
        mismatch = {k: (v, effective.get(k)) for k, v in requested.items()
                    if effective.get(k) != v}
        if mismatch:
            switch_readback_ok = False
            if not switch_unavailable:
                err = (err + "\nSWITCH_READBACK_MISMATCH: %s" % mismatch).strip()
                switch_unavailable = True
    fatal = bool(re.search(
        r"ERROR (1049|1050|1051|1054|1064|1146|1305)\b", err))
    usable = bool(rows_marker) and not switch_unavailable and not fatal
    cell = {
        "engine": engine,
        "version": version,
        "container": container,
        "variant": variant,
        "switch": switch,
        "target_switch": target_switch,
        "setup": setup,
        "query": query,
        "rows": norm_rows(rows),
        "rows_marker": rows_marker,
        "error": err,
        "returncode": rc,
        "switch_unavailable": switch_unavailable,
        "effective_switch": effective_switch,
        "switch_readback_ok": switch_readback_ok,
        "usable": usable,
        "plan_tree": tree_text,
        "plan_json": json_text,
        "trace": trace_text,
        "plan_tree_hash": _hash(norm_plan_tree(tree_text)),
        "plan_json_hash": _hash(norm_plan_json(json_text)),
        "trace_hash": _hash(norm_trace(trace_text)),
        "plan_available": bool(tree_text and json_text),
        "trace_available": bool(trace_text),
    }
    cell["signals"] = analyze_signals(cell, target_switch=target_switch)
    return cell


def cell_detects(cell, expected):
    return bool(cell.get("usable")) and not rows_equal(cell.get("rows"), expected)


def cell_brief(cell, expected=None):
    d = {
        "version": cell["version"],
        "container": cell["container"],
        "variant": cell["variant"],
        "switch": cell["switch"],
        "rows": cell["rows"],
        "usable": cell["usable"],
        "switch_unavailable": cell["switch_unavailable"],
        "effective_switch": cell.get("effective_switch", ""),
        "switch_readback_ok": cell.get("switch_readback_ok", True),
        "error": cell["error"][:500],
        "plan_tree_hash": cell["plan_tree_hash"],
        "plan_json_hash": cell["plan_json_hash"],
        "trace_hash": cell["trace_hash"],
    }
    if expected is not None:
        d["expected"] = norm_rows(expected)
        d["detected"] = cell_detects(cell, expected)
    return d


# ---------------------------------------------------------------------------
# Trace / plan signals and certifier verdicts
# ---------------------------------------------------------------------------
def _parse_json_obj(text: str):
    stripped = (text or "").strip().strip(",")
    if not stripped:
        return {}
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    else:
        try:
            obj = json.loads("{" + stripped + "}")
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    raw = _json_slice(stripped)
    if raw:
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return {}


def _walk_dicts(obj):
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _walk_dicts(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_dicts(item)


def analyze_signals(cell, target_switch=""):
    trace = cell.get("trace") or ""
    tree = cell.get("plan_tree") or ""
    pjson = cell.get("plan_json") or ""
    tree_low = tree.lower()
    pjson_low = pjson.lower()
    plan_low = tree_low + "\n" + pjson_low
    target = (target_switch or cell.get("target_switch") or "").strip()
    if not target:
        target = (cell.get("switch") or "").split("=")[0].strip()

    sig = {
        "target": target,
        "status": "ABSENT",
        "target_seen": False,
        "target_applied": False,
        "target_rejected": False,
        "competing": [],
        "isolated": True,
        "wrapper_hijack": False,
        "evidence": "",
    }
    if not target:
        return sig

    def add_competing(name):
        if name and name != target and name not in sig["competing"]:
            sig["competing"].append(name)

    trace_obj = _parse_json_obj(trace)
    tsig = wr.collect_signals(trace_obj) if trace_obj else wr.TraceSignals()
    if trace_obj:
        for d in _walk_dicts(trace_obj):
            vw = d.get("view")
            if isinstance(vw, dict):
                algo = vw.get("algorithm")
                if algo is None:
                    algo = ("merged" if vw.get("merged") else
                            "materialized" if vw.get("materialized") else None)
                tsig.derived.append({
                    "table": wr._norm_alias(vw.get("table")),
                    "select": vw.get("select#", vw.get("select_id")),
                    "algorithm": algo,
                    "merged": bool(vw.get("merged")) or algo == "merged",
                    "materialized": bool(vw.get("materialized")) or algo == "materialized",
                })

    def _norm_competing(raw_name):
        n = wr._norm_pass(raw_name)
        if n in ("duplicatesweedout", "duplicateweedout"):
            return "duplicateweedout"
        if n in ("materializescan", "materializelookup", "sj_materialization",
                 "sj_materialization_scan", "materialize"):
            return "materialization"
        return n

    for p in sorted(tsig.applied_passes()):
        add_competing(_norm_competing(p))

    if target in ("derived_merge", "derived_condition_pushdown", "semijoin",
                  "firstmatch", "loosescan", "materialization", "subquery_to_derived"):
        v = wr.target_verdict(target, tsig)
        sig["status"] = v.status
        sig["evidence"] = v.evidence or v.cause or ""
        sig["wrapper_hijack"] = bool(v.wrapper_hijack)
        if v.status == "APPLIED":
            sig["target_seen"] = True
            sig["target_applied"] = True
        elif v.status == "PARTIAL":
            if target == "derived_merge":
                q_str = cell.get("query") or ""
                q_info = wr.ast_info(q_str, "mysql") if q_str else wr.ASTInfo()
                if q_info.wrapper_alias and q_info.inner_aliases:
                    sig["status"] = "PARTIAL"
                    sig["target_seen"] = True
                    sig["target_applied"] = False
                    sig["wrapper_hijack"] = True
                    sig["isolated"] = False
                else:
                    # Nested tableless/const subquery materialized while target derived merged
                    sig["status"] = "APPLIED"
                    sig["target_seen"] = True
                    sig["target_applied"] = True
            else:
                sig["target_seen"] = True
                sig["target_applied"] = False
                sig["wrapper_hijack"] = True
                sig["isolated"] = False
        elif v.status == "REJECTED":
            sig["target_seen"] = True
            sig["target_rejected"] = True
        elif v.status == "PREEMPTED":
            sig["target_seen"] = True
            sig["target_rejected"] = True
            for p in v.preemptors:
                add_competing(_norm_competing(p))

        if target == "derived_condition_pushdown" and tsig.dcp:
            sig["target_seen"] = True
            if "materialize" in plan_low:
                add_competing("materialization")
        if target == "semijoin":
            if not sig["target_applied"] and (
                tsig.final_strategy
                or any(c.get("chosen") is True for c in tsig.strategy_choices)
                or (
                    sig["status"] == "ABSENT"
                    and (
                        any(c.get("chosen") is not False for c in tsig.strategy_choices)
                        or "semijoin" in plan_low
                    )
                )
            ):
                sig["status"] = "APPLIED"
                sig["target_seen"] = True
                sig["target_applied"] = True
            if "materialize" in plan_low:
                add_competing("materialization")
        if target == "derived_merge" and not sig["target_applied"] and sig["status"] == "ABSENT":
            if any(d.get("materialized") or d.get("algorithm") == "materialized" for d in tsig.derived):
                sig["status"] = "REJECTED"
                sig["target_seen"] = True
                sig["target_rejected"] = True
                add_competing("materialization")

    elif target == "duplicateweedout":
        final_low = (tsig.final_strategy or "").lower()
        dw_choices = [
            c for c in tsig.strategy_choices
            if (c.get("strategy") or "").lower() in ("duplicatesweedout", "duplicateweedout")
        ]
        if final_low in ("duplicatesweedout", "duplicateweedout") or any(
            c.get("chosen") is True for c in dw_choices
        ):
            sig["status"] = "APPLIED"
            sig["target_seen"] = True
            sig["target_applied"] = True
            sig["evidence"] = "semijoin strategy DuplicatesWeedout chosen"
        elif any(c.get("chosen") is False for c in dw_choices) or dw_choices:
            sig["status"] = "REJECTED"
            sig["target_seen"] = True
            sig["target_rejected"] = True
            sig["evidence"] = "DuplicatesWeedout listed with chosen=false"
        if "materialize" in plan_low:
            add_competing("materialization")

    elif target == "hash_set_operations":
        keys_seen = set()
        for d in _walk_dicts(trace_obj):
            for k in d.keys():
                keys_seen.add(str(k).lower())
        if "de-duplicate with hash table" in keys_seen:
            sig["status"] = "APPLIED"
            sig["target_seen"] = True
            sig["target_applied"] = True
            sig["evidence"] = "de-duplicate with hash table"
        elif ("de-duplicate with index" in keys_seen
              or "de-duplicate with temporary table" in keys_seen):
            sig["status"] = "REJECTED"
            sig["target_seen"] = True
            sig["target_rejected"] = True
            sig["evidence"] = "set-op fell back to index/temporary-table dedup"
        elif any(k.startswith("materialize for ") for k in keys_seen):
            sig["target_seen"] = True

    elif target == "batched_key_access":
        pushed_vals = []
        bka_rejected = False
        for d in _walk_dicts(trace_obj):
            if "pushed_to_bka" in d:
                pushed_vals.append(d["pushed_to_bka"])
            if str(d.get("transformation") or "").lower() == "batched_key_access":
                if d.get("chosen") is False:
                    bka_rejected = True
        if True in pushed_vals or "batched key access" in plan_low:
            sig["status"] = "APPLIED"
            sig["target_seen"] = True
            sig["target_applied"] = True
            sig["evidence"] = "batched_key_access active"
        elif False in pushed_vals or bka_rejected:
            sig["status"] = "REJECTED"
            sig["target_seen"] = True
            sig["target_rejected"] = True
            sig["evidence"] = "batched_key_access rejected"
        if not sig["target_applied"]:
            eff_low = (cell.get("effective_switch") or "").lower()
            if "mrr_cost_based=on" in eff_low:
                add_competing("mrr_cost_based")
            if "nested loop" in plan_low:
                add_competing("nested_loop")

    elif target == "index_merge_union":
        imu_entries = []
        chosen_rap = None
        for d in _walk_dicts(trace_obj):
            if isinstance(d.get("analyzing_index_merge_union"), list):
                imu_entries.extend(
                    e for e in d["analyzing_index_merge_union"] if isinstance(e, dict)
                )
            if isinstance(d.get("chosen_range_access_summary"), dict):
                rap = d["chosen_range_access_summary"].get("range_access_plan")
                if isinstance(rap, dict):
                    chosen_rap = rap
        use_roworder = any(e.get("use_roworder_union") is True for e in imu_entries)
        plan_imu = (
            ("index_merge" in plan_low or "index merge" in plan_low)
            and "union" in plan_low
        )
        if use_roworder or plan_imu:
            sig["status"] = "APPLIED"
            sig["target_seen"] = True
            sig["target_applied"] = True
            sig["evidence"] = "use_roworder_union=true" if use_roworder else "index_merge union in plan"
        elif imu_entries:
            sig["status"] = "REJECTED"
            sig["target_seen"] = True
            sig["target_rejected"] = True
            if isinstance(chosen_rap, dict) and chosen_rap.get("type") == "index_merge":
                sig["evidence"] = "use_roworder_union inactive; non-roworder index_merge chosen"
            else:
                sig["evidence"] = "analyzing_index_merge_union did not enable roworder union"
        if "table scan" in tree_low or "covering index scan" in tree_low:
            add_competing("scan")

    elif target == "index_merge":
        chosen_im = False
        seen_im = False
        for d in _walk_dicts(trace_obj):
            if any("index_merge" in str(k).lower() for k in d.keys()):
                seen_im = True
            rap = d.get("range_access_plan")
            if isinstance(rap, dict) and str(rap.get("type") or "").lower() == "index_merge":
                chosen_im = True
        if chosen_im or "index_merge" in plan_low or "index merge" in plan_low:
            sig["status"] = "APPLIED"
            sig["target_seen"] = True
            sig["target_applied"] = True
        elif seen_im:
            sig["status"] = "REJECTED"
            sig["target_seen"] = True
            sig["target_rejected"] = True
        if "table scan" in tree_low or "full scan" in tree_low:
            add_competing("scan")

    elif target == "hypergraph_optimizer":
        join_opt_steps = []
        hg_fallback = False
        for d in _walk_dicts(trace_obj):
            if isinstance(d.get("join_optimizer"), list):
                join_opt_steps.extend(str(x) for x in d["join_optimizer"])
            if any("hypergraph" in str(k).lower() for k in d.keys()):
                hg_fallback = True
        if join_opt_steps and (
            any("constructed hypergraph:" in s.lower() for s in join_opt_steps)
            or len(join_opt_steps) > 0
        ):
            sig["status"] = "APPLIED"
            sig["target_seen"] = True
            sig["target_applied"] = True
            sig["evidence"] = "join_optimizer hypergraph planner executed"
        elif hg_fallback:
            sig["status"] = "REJECTED"
            sig["target_seen"] = True
            sig["target_rejected"] = True
            sig["evidence"] = "hypergraph trace marker without join_optimizer"

    if "hash join" in plan_low:
        add_competing("hash_join")
    if "nested loop" in plan_low and target == "batched_key_access":
        add_competing("nested_loop")

    query = cell.get("query") or ""
    if query and target in ("derived_merge", "derived_condition_pushdown", "semijoin"):
        info = wr.ast_info(query, "mysql")
        res_blocker = wr.residual_blocker(target, query, info, "mysql")
        if res_blocker:
            sig["wrapper_hijack"] = True
            sig["isolated"] = False
        elif info.wrapper_alias and sig["target_applied"] and info.inner_aliases:
            # Outer CTE/derived wrapper present alongside inner derived blocks.
            sig["wrapper_hijack"] = True
            sig["isolated"] = False

    return sig


def _ra_verdict(verdict, reason_code, authority, detail,
                control_ok=True, observability_ok=True,
                vacuous_zero_eq_zero=False, oracle_mismatch=False):
    return {
        "verdict": verdict,
        "reason_code": reason_code,
        "authority": authority,
        "detail": detail,
        "control_ok": bool(control_ok),
        "observability_ok": bool(observability_ok),
        "vacuous_zero_eq_zero": bool(vacuous_zero_eq_zero),
        "oracle_mismatch": bool(oracle_mismatch),
    }


def certify_pass_single_release(cell_on, cell_off, has_switch=True, target_switch=""):
    """Authentic single-release Algorithm 1 (CertifyPass) on (ON, OFF).

    Evaluates Control -> Observability -> Effect (Direct Witness / PREEMPTED /
    BLOCKED) without peeking at any fixed release or ground-truth expected rows.
    """
    # 1. Switch surface (Algorithm 1, Line 1)
    if not has_switch:
        return _ra_verdict(
            "ABSTAIN", "NO_SURFACE", None,
            "no optimizer switch exists for this bug",
            control_ok=True, observability_ok=False,
        )

    # 2. Control pillar (Algorithm 1, Lines 3-6)
    if not cell_on.get("switch_readback_ok", True) or not cell_off.get("switch_readback_ok", True):
        return _ra_verdict(
            "ABSTAIN", "EPOCH_DRIFT", None,
            "switch readback mismatch on ON/OFF arm",
            control_ok=False, observability_ok=False,
        )
    if cell_on.get("switch_unavailable") or cell_off.get("switch_unavailable"):
        return _ra_verdict(
            "ABSTAIN", "SWITCH_UNAVAILABLE", None,
            "target switch rejected/unavailable on this build",
            control_ok=False, observability_ok=False,
        )
    if not cell_on.get("usable") or not cell_off.get("usable"):
        return _ra_verdict(
            "ABSTAIN", "EPOCH_DRIFT", None,
            "one arm produced no usable query result",
            control_ok=False, observability_ok=False,
        )

    # 3. Observability pillar (Algorithm 1, Lines 7-8; no peeking)
    rows_on = cell_on.get("rows") or []
    rows_off = cell_off.get("rows") or []
    if len(rows_on) == 0 and len(rows_off) == 0:
        return _ra_verdict(
            "ABSTAIN", "DEGENERATE", None,
            "0==0 vacuous: both ON and OFF arms returned 0 rows",
            control_ok=True, observability_ok=False,
            vacuous_zero_eq_zero=True, oracle_mismatch=False,
        )
    if not rows_equal(rows_on, rows_off):
        v = "REFUTED" if (len(rows_on) == 0 or len(rows_off) == 0) else "ABSTAIN"
        return _ra_verdict(
            v, "DEGENERATE", None,
            "ON/OFF oracle mismatch: results differ between arms (bug detected)",
            control_ok=True, observability_ok=False,
            vacuous_zero_eq_zero=False, oracle_mismatch=True,
        )

    # 4. Effect pillar — Direct Witness (Algorithm 1, Lines 10-15)
    if not (cell_on.get("trace_available") and cell_off.get("trace_available")):
        return _ra_verdict(
            "ABSTAIN", "NO_SURFACE", None,
            "optimizer trace unavailable on one or both arms",
            control_ok=True, observability_ok=True,
        )

    sig_on = cell_on.get("signals") or {}
    sig_off = cell_off.get("signals") or {}
    on_st = sig_on.get("status") or (
        "APPLIED" if sig_on.get("target_applied")
        else ("REJECTED" if sig_on.get("target_rejected") else "ABSENT")
    )
    off_st = sig_off.get("status") or (
        "APPLIED" if sig_off.get("target_applied")
        else ("REJECTED" if sig_off.get("target_rejected") else "ABSENT")
    )
    isolated = bool(sig_on.get("isolated", True)) and not bool(sig_on.get("wrapper_hijack", False))
    competing_on = sig_on.get("competing") or []
    competing_off = sig_off.get("competing") or []
    target = (target_switch or sig_on.get("target") or "").strip()
    pre_set = wr.G_PRE.get(target, set())
    preempted = (
        (on_st == "APPLIED" and off_st != "APPLIED" and bool(set(competing_off) & pre_set))
        or (on_st != "APPLIED" and bool((set(competing_on) | set(competing_off)) & pre_set))
    )

    if on_st == "APPLIED" and off_st != "APPLIED" and isolated and not preempted:
        return _ra_verdict(
            "CERTIFIED", "DIRECT_WITNESS", "DIRECT_WITNESS",
            "direct witness: target pass APPLIED on ON and inactive on OFF with clean control and non-vacuous observability",
        )
    if preempted or (
        on_st != "APPLIED"
        and (competing_on or competing_off)
        and cell_on.get("trace_hash") != cell_off.get("trace_hash")
    ):
        return _ra_verdict(
            "REFUTED", "PREEMPTED", None,
            "competing pass captures query or OFF arm: %s" % sorted(set(competing_on) | set(competing_off)),
        )
    if on_st == "APPLIED" and off_st == "APPLIED":
        return _ra_verdict(
            "REFUTED", "BLOCKED", None,
            "switch-inert: target pass applied in both ON and OFF arms",
        )
    return _ra_verdict(
        "REFUTED", "BLOCKED", None,
        "target pass guarded off/absent in both arms (on=%s, off=%s)" % (on_st, off_st),
    )


def measure_plan_invariance(cell_buggy, cell_fixed):
    """Empirical post-fix surface invariance check for EXPLAIN TREE + JSON."""
    if not cell_buggy.get("plan_available") or not cell_fixed.get("plan_available"):
        return {
            "available": False,
            "plan_tree_identical": None,
            "plan_json_identical": None,
            "plan_identical": None,
        }
    tree_id = (cell_buggy["plan_tree_hash"] == cell_fixed["plan_tree_hash"])
    json_id = (cell_buggy["plan_json_hash"] == cell_fixed["plan_json_hash"])
    return {
        "available": True,
        "plan_tree_identical": bool(tree_id),
        "plan_json_identical": bool(json_id),
        "plan_identical": bool(tree_id and json_id),
    }


def measure_trace_invariance(cell_buggy, cell_fixed):
    """Empirical post-fix surface invariance check for OPTIMIZER_TRACE."""
    if not cell_buggy.get("trace_available") or not cell_fixed.get("trace_available"):
        return {
            "available": False,
            "trace_identical": None,
        }
    return {
        "available": True,
        "trace_identical": bool(cell_buggy["trace_hash"] == cell_fixed["trace_hash"]),
    }


# ---------------------------------------------------------------------------
# Bug definitions
# ---------------------------------------------------------------------------
def load_manifest():
    with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


MANIFEST = load_manifest()
BUG_BY_ID = {b["bug_id"]: b for b in MANIFEST["bugs"]}


def bug_num(bug_id):
    return re.sub(r"\D", "", bug_id)


def manifest_expected(bug_id):
    return MANIFEST["bugs"][[b["bug_id"] for b in MANIFEST["bugs"]].index(bug_id)][
        "expected_vs_actual"]["expected"]


# Bug#36448705's manifest setup is already the de-preempted non-unique schema.
# Stage 1's natural/unique baseline removes the ALTER.
UNIQUE_36448705 = (
    "CREATE TABLE t0 (c2 SMALLINT UNSIGNED NOT NULL, UNIQUE KEY i0 (c2));"
    " INSERT INTO t0 VALUES (0),(1);")


def natural_setup(bug_id):
    if bug_id == "Bug#36448705":
        return UNIQUE_36448705
    return BUG_BY_ID[bug_id]["setup_sql"]


def depreempt_setup(bug_id):
    return BUG_BY_ID[bug_id]["setup_sql"]


def natural_query(bug_id):
    return BUG_BY_ID[bug_id]["query_sql"]


def natural_expected(bug_id):
    return BUG_BY_ID[bug_id]["expected_vs_actual"]["expected"]


ROLE_A_SPECS = [
    dict(bug_id="Bug#36448705", buggy="9.7.1", fixed="9.7.4",
         switch="hypergraph_optimizer",
         # Role A tests the switch/plan/trace differential on the schema where
         # the fault is active (the upstream test's non-unique variant).  The
         # natural UNIQUE-KEY preemption is evaluated separately in Role B-1.
         role_a_setup=depreempt_setup("Bug#36448705"),
         note="UNIQUE KEY schema preemption; after schema de-preemption the "
              "hypergraph switch is inert on 9.7.1"),
    dict(bug_id="Bug#36332697", buggy="8.4.13", fixed="9.0.0",
         switch="hash_set_operations",
         note="IN(EXCEPT ALL); switch inert in both arms"),
    dict(bug_id="Bug#37804715", buggy="9.6.0", fixed="9.7.0",
         switch="hash_set_operations",
         note="INTERSECT/EXCEPT NULL; switch inert in both arms"),
    dict(bug_id="Bug#32383712", buggy="8.0.32", fixed="8.4.10",
         switch=None,
         note="no optimizer switch; plan-identical CTE bug"),
    dict(bug_id="Bug#36846564", buggy="9.1.0", fixed="9.2.0",
         switch="derived_merge",
         note="BIT->INT materialization; switch inert"),
    dict(bug_id="Bug#38191248", buggy="9.6.0", fixed="9.7.0",
         switch="derived_merge",
         note="COALESCE(DATE) bug; switch differential DOES detect, plan/trace do not"),
    dict(bug_id="Bug#32424884", buggy="8.0.23", fixed="8.0.26",
         switch="batched_key_access",
         note="strict compound BKA+mrr_cost_based; single switch inert"),
    dict(bug_id="Bug#38110792", buggy="9.4.0", fixed="9.5.0",
         switch="duplicateweedout",
         note="materialized semijoin; strategy switches inert"),
]

# Live-verified additions (Part 1).  All are upstream MySQL wrong-result bugs
# with official regression SQL.
NEW_BUGS = [
    dict(
        bug_id="Bug#36584358",
        title="Wrong results with index_merge_union=off (DESC key parts)",
        commit="757d4757f88b5267378adcc0b14925590769b528",
        source_test="mysql-test/include/index_merge_innodb.inc",
        buggy_versions=["8.0.22", "8.0.23", "8.0.26", "8.0.31", "8.0.32",
                        "8.4.10", "8.4.13", "9.0.0", "9.1.0", "9.2.0",
                        "9.3.0", "9.4.0", "9.5.0", "9.6.0", "9.7.0", "9.7.1"],
        fixed_versions=["9.7.4", "26.7.0", "26.10.0"],
        target_switch="index_merge_union",
        blocker_switch="index_merge",
        setup=("CREATE TABLE a (f1 INTEGER, f2 INTEGER, "
               "KEY (f1 DESC,f2 DESC), KEY (f2 DESC,f1));"
               " INSERT INTO a VALUES (1,NULL),(2,NULL),(3,NULL),"
               "(NULL,NULL),(NULL,NULL),(NULL,NULL); ANALYZE TABLE a;"),
        query="SELECT f1 FROM a WHERE f1 OR f2;",
        expected=[["3"], ["2"], ["1"]],
        verify_buggy="9.7.1", verify_fixed="9.7.4",
        verify_switch="index_merge_union=off", verify_query=None,
        blindness="switch-gated: default index_merge_union=on is correct; "
                  "index_merge_union=off returns empty; index_merge=off preempts",
    ),
    dict(
        bug_id="Bug#35634714",
        title="Derived condition pushdown returns wrong results",
        commit="425e23afdf0da7cb8ef4497490b95c9a1eb1fdd6",
        source_test="mysql-test/t/derived_condition_pushdown.test",
        buggy_versions=["8.0.31", "8.0.32"],
        fixed_versions=["8.4.10", "8.4.13", "9.0.0", "9.7.4", "26.10.0"],
        target_switch="derived_condition_pushdown",
        blocker_switch="derived_merge",
        setup=("CREATE TABLE b1(f1 INTEGER); INSERT INTO b1 VALUES (NULL);"
               " CREATE TABLE b2(f1 INTEGER);"),
        query=("SELECT dt3.f1 FROM b1 JOIN (SELECT f1 FROM (SELECT dt1.f1 "
               "FROM b1 LEFT JOIN (SELECT 1 AS f1 FROM b2) AS dt1 ON TRUE) "
               "AS dt2 GROUP BY f1) AS dt3 WHERE dt3.f1 IS NOT NULL;"),
        expected=[],
        verify_buggy="8.0.32", verify_fixed="8.4.10",
        verify_switch="", verify_query=None,
        blindness="switch-gated: default DCP returns NULL; DCP=off or "
                  "derived_merge=off returns the correct empty result",
    ),
    dict(
        bug_id="Bug#35211828",
        title="Derived condition pushdown with ROLLUP gives wrong results",
        commit="db0b3019377a5ed8aca643cc6be1bfc30fdda0ff",
        source_test="mysql-test/t/derived_condition_pushdown.test",
        buggy_versions=["8.0.32"],
        fixed_versions=["8.0.31", "8.4.10", "8.4.13", "9.7.4", "26.10.0"],
        target_switch="derived_condition_pushdown",
        blocker_switch="(none: inherited_session_contamination in B-2; derived_merge=off does not hide it)",
        setup=("CREATE TABLE d1 (f1 INTEGER, f2 INTEGER);"
               " INSERT INTO d1 VALUES(1,2),(2,2);"),
        query=("SELECT f1, f2 FROM (SELECT f1, f2 FROM d1 GROUP BY f1, f2 "
               "WITH ROLLUP) as dt WHERE f2 IS NULL;"),
        expected=[["1", "NULL"], ["2", "NULL"], ["NULL", "NULL"]],
        verify_buggy="8.0.32", verify_fixed="8.4.10",
        verify_switch="", verify_query=None,
        blindness="switch-gated: default DCP on 8.0.32 drops the group rows; "
                  "DCP=off restores them; 8.0.31 did not choose the same plan",
    ),
    dict(
        bug_id="Bug#33767814",
        title="Wrong query result with index_merge and DESC column in PK",
        commit="1d7c7645f1455b0078ee995dd4810622e44c0c5e",
        source_test="mysql-test/suite/innodb/t/bug33767814.test",
        buggy_versions=["8.0.31", "8.0.32", "9.0.0", "9.1.0"],
        fixed_versions=["8.4.10", "8.4.13", "9.2.0", "9.7.4", "26.10.0"],
        target_switch="index_merge",
        blocker_switch="(schema: PRIMARY KEY (pk DESC); cost guard avoids index_merge)",
        setup=("CREATE TABLE t_asc (pk int, a int, b int, primary key (pk),"
               " key (a), key (b)) ENGINE=InnoDB;"
               " CREATE TABLE t_desc (pk int, a int, b int,"
               " primary key (pk DESC), key (a), key (b)) ENGINE=InnoDB;"
               " INSERT INTO t_asc VALUES (27,3,0),(28,39,NULL),(29,NULL,255),(30,NULL,0);"
               " INSERT INTO t_desc SELECT * FROM t_asc;"),
        query=("SELECT /*+ INDEX_MERGE(t_desc b, a) */ * FROM t_desc "
               "WHERE b = 255 AND a IS NULL;"),
        query_nohint=("SELECT * FROM t_desc WHERE b = 255 AND a IS NULL;"),
        expected=[["29", "NULL", "255"]],
        verify_buggy="9.1.0", verify_fixed="9.2.0",
        verify_switch="", verify_query="SELECT /*+ INDEX_MERGE(t_desc b, a) */ * FROM t_desc WHERE b = 255 AND a IS NULL;",
        blindness="schema+guard: DESC primary key + forced index_merge misses "
                  "the row; the cost guard does not choose index_merge without "
                  "the upstream INDEX_MERGE hint",
    ),
]
NEW_BY_ID = {b["bug_id"]: b for b in NEW_BUGS}


# Role B-1: natural preemption/schema/guard, no artificial wrapper.
ROLE_B1_SPECS = [
    dict(
        bug_id="Bug#32424884", engine="mysql", buggy="8.0.23", fixed="8.0.26",
        setup=natural_setup("Bug#32424884"),
        query=natural_query("Bug#32424884"),
        expected=natural_expected("Bug#32424884"),
        single_switches=["batched_key_access=on", "mrr_cost_based=off",
                         "batched_key_access=off,mrr_cost_based=off"],
        depreempt_switch="batched_key_access=on,mrr_cost_based=off",
        depreempt_query=None,
        depreempt_setup=None,
        operator="DePreempt",
        mechanism="compound switch: BKA=on alone and mrr_cost_based=off alone are inert; "
                  "the pair exposes the dropped pushed non-equality condition",
    ),
    dict(
        bug_id="Bug#36448705", engine="mysql", buggy="9.7.1", fixed="9.7.4",
        setup=UNIQUE_36448705,
        query=natural_query("Bug#36448705"),
        expected=natural_expected("Bug#36448705"),
        # Official single-switch arm: the upstream test only flips the switch
        # off.  `hypergraph_optimizer=on` is a non-default experimental arm
        # that is unavailable on most non-debug builds; it is measured and
        # disclosed separately because on 9.7.1 it happens to expose the fault
        # even before the schema is de-preempted.
        official_single_switches=["hypergraph_optimizer=off"],
        extra_single_switches=["hypergraph_optimizer=on"],
        depreempt_switch="",
        depreempt_query=None,
        depreempt_setup=depreempt_setup("Bug#36448705"),
        operator="SchemaDePreempt",
        mechanism="UNIQUE KEY pre-filter keeps the correct path; dropping the "
                  "uniqueness (ALTER ... DROP KEY/ADD KEY) exposes the lost post-filter",
    ),
    dict(
        bug_id="Bug#33767814", engine="mysql", buggy="9.1.0", fixed="9.2.0",
        setup=NEW_BY_ID["Bug#33767814"]["setup"],
        query=NEW_BY_ID["Bug#33767814"]["query_nohint"],
        expected=NEW_BY_ID["Bug#33767814"]["expected"],
        single_switches=["index_merge=off", "index_merge=on"],
        depreempt_switch="",
        depreempt_query=NEW_BY_ID["Bug#33767814"]["query"],
        depreempt_setup=None,
        operator="GuardEnrich",
        mechanism="schema guard: DESC primary key makes cmp_ref order-sensitive; "
                  "the cost guard avoids index_merge, the upstream INDEX_MERGE hint "
                  "forces the buggy plan",
    ),
    dict(
        bug_id="Bug#37161583", engine="mysql", buggy="9.1.0", fixed="9.2.0",
        backport_ids=["Bug#37278449"],
        commit="30ceeca83dd5d15a4bcc7f11a8bcf0ec0188f15f",
        backport_commit="20b15b58a508142aafb4403e9ec54e918f5888ae",
        source_test="mysql-test/t/hash_join.test",
        setup=("CREATE TABLE t1(a INT); INSERT INTO t1 VALUES (NULL);"
               " CREATE TABLE t2(b INT);"
               " INSERT INTO t2 WITH RECURSIVE s(n) AS "
               "(SELECT 1 UNION ALL SELECT n+1 FROM s WHERE n<1000) SELECT n FROM s;"
               " ANALYZE TABLE t1, t2;"),
        query="SELECT * FROM t1 WHERE NOT EXISTS (SELECT * FROM t2 WHERE a = b);",
        expected=[["NULL"]],
        single_switches=[
            "block_nested_loop=off", "block_nested_loop=on",
            "semijoin=off", "loosescan=off", "duplicateweedout=off",
            "materialization=off", "firstmatch=off", "subquery_to_derived=on",
        ],
        depreempt_switch="",
        depreempt_extra_sql="SET SESSION join_buffer_size=128;",
        depreempt_query=None,
        depreempt_setup=None,
        operator="GuardEnrich",
        mechanism="hash antijoin disk-spill guard: default join_buffer_size=262144 keeps "
                  "the hash table in memory; shrinking join_buffer_size=128 spills probe "
                  "chunks to disk where NULL probe keys were erroneously skipped",
    ),
    dict(
        bug_id="Bug#37308710", engine="mysql", buggy="9.7.1", fixed="9.7.4",
        commit="cde9f3eaaf926031ee2aaecca02f074395debd57",
        source_test="mysql-test/t/with_recursive_innodb_tmp_table.test",
        setup=("CREATE TABLE t1 (id INT PRIMARY KEY, col1 VARCHAR(32), KEY index_col1(col1));"
               " CREATE TABLE t2 (id INT PRIMARY KEY, col1 VARCHAR(32));"
               " INSERT INTO t1 WITH RECURSIVE s(n) AS "
               "(SELECT 1 UNION ALL SELECT n+1 FROM s WHERE n<99) SELECT n, LPAD(n,32,'0') FROM s;"
               " INSERT INTO t2 SELECT id, col1 FROM t1;"
               " ANALYZE TABLE t1, t2;"),
        query=("SELECT COUNT(DISTINCT d.col1) "
               "FROM (SELECT t1.col1 FROM t1 UNION SELECT t1.col1 FROM t1) d "
               "JOIN t2 ON d.col1 = t2.col1 WHERE t2.id = 1;"),
        expected=[["1"]],
        single_switches=[
            "derived_merge=off", "derived_condition_pushdown=off",
            "block_nested_loop=off",
        ],
        single_extra_sqls=[
            ("tmp_engine=memory", "SET SESSION internal_tmp_mem_storage_engine='memory';"),
            ("tmp_table_size=1024", "SET SESSION tmp_table_size=1024;"),
        ],
        depreempt_switch="",
        depreempt_extra_sql=("SET SESSION internal_tmp_mem_storage_engine='memory';"
                             " SET SESSION tmp_table_size=1024;"),
        depreempt_query=None,
        depreempt_setup=None,
        operator="DePreempt",
        mechanism="compound temp-table guard: default TempTable and each single setting "
                  "(internal_tmp_mem_storage_engine='memory' alone or tmp_table_size=1024 alone) "
                  "return 1; combining both triggers MEMORY->InnoDB overflow and CONST scan loss (0)",
    ),
    dict(
        bug_id="Bug#34554755", engine="mysql", buggy="8.0.31", fixed="8.0.32",
        commit="f8b4c9997c0f8866204e8ed6dbed960a015068a5",
        source_test="mysql-test/t/distinct.test",
        setup=("CREATE TABLE t1(v INTEGER);"
               " INSERT INTO t1 VALUES"
               " (-2007568257), (-2007568260), (-2007570000), (-2007567234), (-2007567230),"
               " (2007568257), (2007568260), (2007570000), (2007567234), (2007567230);"),
        query="SELECT DISTINCT CAST(v AS FLOAT) FROM t1;",
        expected=[["-2007570000"], ["-2007570000"], ["-2007570000"],
                  ["2007570000"], ["2007570000"], ["2007570000"]],
        expected_mode="row_count",
        expected_row_count=6,
        single_switches=["derived_merge=off", "block_nested_loop=off"],
        single_query_arms=[
            ("SQL_SMALL_RESULT", "SELECT SQL_SMALL_RESULT DISTINCT CAST(v AS FLOAT) FROM t1;"),
        ],
        depreempt_switch="",
        depreempt_query="SELECT SQL_BIG_RESULT DISTINCT CAST(v AS FLOAT) FROM t1;",
        depreempt_setup=None,
        operator="GuardEnrich",
        mechanism="filesort distinct guard: default / SQL_SMALL_RESULT uses temporary-table "
                  "deduplication (6 distinct FLOAT rows); SQL_BIG_RESULT forces filesort "
                  "Group->Sort that retains 10 duplicate rows on 8.0.31 (6 on 8.0.32)",
    ),
]


ROLE_B1_SCREENING = {
    "mariadb_12_3_2_to_12_3_3": {
        "commits_scanned": 506,
        "qualifying_bugs": 0,
        "note": (
            "Exhaustive scan of all 506 commits between mariadb-12.3.2 and mariadb-12.3.3; "
            "all 5 wrong-result candidates were live-tested on ephemeral mariadb:12.3.2/12.3.3 "
            "containers and rejected (default-wrong, non-optimizer expression, or result-equivalent). "
            "No MariaDB 10.x/11.x images are cached locally."
        ),
        "candidates": [
            {"bug_id": "MDEV-17846", "commit": "cf296cd38e", "verdict": "REJECTED",
             "reason": "default is WRONG (derived_merge=on); single-switch derived_merge=off fixes it"},
            {"bug_id": "MDEV-36610", "commit": "1bbe91facc", "verdict": "REJECTED",
             "reason": "result-equivalent query output on 12.3.2 vs 12.3.3; default-active table_elimination"},
            {"bug_id": "MDEV-38158", "commit": "96ca4d3d5a", "verdict": "REJECTED",
             "reason": "default with KEY/UNIQUE is immediately WRONG on 12.3.2; no switch preemption"},
            {"bug_id": "MDEV-38210", "commit": "78c72a9418", "verdict": "REJECTED",
             "reason": "LONGTEXT unary-negation type-width wrap bug; default WRONG on 12.3.2"},
            {"bug_id": "MDEV-39363", "commit": "d6015c8e7f", "verdict": "REJECTED",
             "reason": "scalar expression implicit-conversion bug; default WRONG on 12.3.2"},
            {"bug_id": "MDEV-39981", "commit": "d0eb9e167a", "verdict": "REJECTED",
             "reason": "ST_GeomFromGeoJSON key-order parser bug, not optimizer preemption"},
            {"bug_id": "MDEV-39916", "commit": "5552e25d16", "verdict": "REJECTED",
             "reason": "crash bug, not wrong-result"},
            {"bug_id": "MDEV-39932", "commit": "635eb28e73", "verdict": "REJECTED",
             "reason": "spurious ONLY_FULL_GROUP_BY error, not wrong-result"},
            {"bug_id": "MDEV-38327", "commit": "", "verdict": "REJECTED",
             "reason": "already fixed prior to 12.3.2; no 10.x/11.x image cached"},
            {"bug_id": "MDEV-36215", "commit": "", "verdict": "REJECTED",
             "reason": "already fixed prior to 12.3.2; no 10.x/11.x image cached"},
            {"bug_id": "MDEV-37407", "commit": "", "verdict": "REJECTED",
             "reason": "already fixed prior to 12.3.2; no 10.x/11.x image cached"},
        ],
    },
    "mysql_candidates": [
        {"bug_id": "Bug#37161583", "backport_ids": ["Bug#37278449"],
         "commit": "30ceeca83dd5d15a4bcc7f11a8bcf0ec0188f15f", "verdict": "ACCEPTED",
         "reason": "9.1.0 -> 9.2.0 GuardEnrich (join_buffer_size=128); default & 8 single switches green, 0 fixed FP"},
        {"bug_id": "Bug#37308710",
         "commit": "cde9f3eaaf926031ee2aaecca02f074395debd57", "verdict": "ACCEPTED",
         "reason": "9.7.1 -> 9.7.4 DePreempt (internal_tmp_mem_storage_engine='memory' + tmp_table_size=1024); default & single settings/switches green, 0 fixed FP"},
        {"bug_id": "Bug#34554755",
         "commit": "f8b4c9997c0f8866204e8ed6dbed960a015068a5", "verdict": "ACCEPTED",
         "reason": "8.0.31 -> 8.0.32 GuardEnrich (SQL_BIG_RESULT filesort DISTINCT FLOAT duplicates: 10 rows vs 6); default & single arms green, 0 fixed FP"},
        {"bug_id": "Bug#36492739", "commit": "1e26d070ff", "verdict": "REJECTED",
         "reason": "mysqld crash/abort on 9.7.1 rather than wrong-result"},
        {"bug_id": "Bug#35788971", "commit": "18d60d16c3", "verdict": "REJECTED",
         "reason": "default (hash join) is wrong and NO_BNL fixes it"},
        {"bug_id": "Bug#38564020", "commit": "cb144622e1", "verdict": "REJECTED",
         "reason": "default query triggers wrong result directly"},
        {"bug_id": "Bug#38947039", "commit": "5c8ee6e9db", "verdict": "REJECTED",
         "reason": "server crash / lost connection, not wrong-result"},
        {"bug_id": "Bug#37293822", "commit": "101f0aed74", "verdict": "REJECTED",
         "reason": "excluded prior-corpus overlap and default-wrong"},
        {"bug_id": "Bug#38729126", "commit": "ae9afb3fa1", "verdict": "REJECTED",
         "reason": "default query triggers wrong result directly"},
        {"bug_id": "Bug#38888307", "commit": "53661d386f", "verdict": "REJECTED",
         "reason": "default query triggers wrong result directly"},
        {"bug_id": "Bug#35100734", "commit": "d940b51577", "verdict": "REJECTED",
         "reason": "default with index is wrong (reverse of SchemaDePreempt)"},
        {"bug_id": "Bug#36070647", "commit": "e860dc8451", "verdict": "REJECTED",
         "reason": "default-wrong / single-switch subquery_to_derived=on wrong"},
        {"bug_id": "Bug#32348682", "commit": "a4d53a4808", "verdict": "REJECTED",
         "reason": "single-switch wrong"},
        {"bug_id": "Bug#36307622", "commit": "2837ba5d72", "verdict": "REJECTED",
         "reason": "default-wrong"},
        {"bug_id": "Bug#36361165", "commit": "d4affd70fe", "verdict": "REJECTED",
         "reason": "default-wrong"},
        {"bug_id": "Bug#38627346", "commit": "ed27622557", "verdict": "REJECTED",
         "reason": "default-wrong"},
        {"bug_id": "Bug#37004689", "commit": "645dc4ee69", "verdict": "REJECTED",
         "reason": "default-wrong"},
        {"bug_id": "Bug#35855294", "commit": "4c8e597e90", "verdict": "REJECTED",
         "reason": "default-wrong"},
        {"bug_id": "Bug#31969607", "commit": "fa9aa5eab1", "verdict": "REJECTED",
         "reason": "default-wrong"},
        {"bug_id": "Bug#38418831", "commit": "801dc8bd74", "verdict": "REJECTED",
         "reason": "hypergraph fixed prior to 9.7.0; ERROR 3999 on earlier non-debug builds"},
        {"bug_id": "Bug#38763106", "commit": "beabfd736b", "verdict": "REJECTED",
         "reason": "single-switch hypergraph_optimizer=on without natural de-preemption"},
        {"bug_id": "Bug#34173949", "commit": "b214d8d366", "verdict": "REJECTED",
         "reason": "hypergraph non-debug blocked (ERROR 3999)"},
        {"bug_id": "Bug#35854362", "commit": "5833f58bf3", "verdict": "REJECTED",
         "reason": "requires have_debug.inc (innodb_purge_stop_now)"},
        {"bug_id": "Bug#30289052", "commit": "31472229c1", "verdict": "REJECTED",
         "reason": "fixed prior to 8.0.22"},
        {"bug_id": "Bug#31546816", "commit": "1b2fffdbb5", "verdict": "REJECTED",
         "reason": "fixed in 8.0.23 and relies on disabling DCP"},
        {"bug_id": "Bug#32255904", "commit": "9fb18c2f3e", "verdict": "REJECTED",
         "reason": "fixed prior to cached window / non-qualifying"},
        {"bug_id": "Bug#31361838", "commit": "e13e08c6e9", "verdict": "REJECTED",
         "reason": "InnoDB DDL in-place collation cache, not optimizer"},
        {"bug_id": "Bug#33334928", "commit": "efccf571ed", "verdict": "REJECTED",
         "reason": "multi-value index sort order, non-qualifying"},
        {"bug_id": "Bug#33416308", "commit": "ceed8b1f53", "verdict": "REJECTED",
         "reason": "NDB-only"},
        {"bug_id": "Bug#37057380", "commit": "2e990d2038", "verdict": "REJECTED",
         "reason": "explicitly excluded in 01_third_party_bug_benchmark.md"},
    ],
}


# Role B-2: Controlled Harness-Failure Sensitivity.  Every baseline is an
# explicit harness failure (control contamination, switch preemption, outer CTE
# wrapper, or tiny substrate); every repair is applied only after the baseline
# returns the expected (green) result on the buggy release.
ROLE_B2_SPECS = [
    dict(
        bug_id="Bug#32113029", engine="mysql", buggy="8.0.23", fixed="8.0.26",
        setup=("CREATE TABLE t1 (id INTEGER); INSERT INTO t1 VALUES (1);"
               " CREATE TABLE t2 (table_id integer); INSERT INTO t2 VALUES (363);"
               " CREATE TABLE t3 (id integer); INSERT INTO t3 VALUES (362),(363);"
               " ANALYZE TABLE t1,t2,t3;"),
        query=("SELECT * FROM t1 LEFT JOIN (t3, LATERAL (SELECT * FROM t2 "
               "WHERE table_id = t3.id) l1) ON TRUE;"),
        expected=[["1", "363", "363"]],
        target_switch="derived_merge",
        blocker_family="active_pass_preemption",
        blocker_desc="default active derived_merge=on keeps the merged plan; the LATERAL bug lives in the derived_merge=off fallback",
        baseline_switch="derived_merge=on",
        repair_op="DePreempt",
        repair_switch="derived_merge=off",
        repair_setup=None, repair_query=None,
        default_blind=True,
        default_blind_note="Default-blind (single default-arm runner sees green), whereas standard single-switch ON/OFF CertifyPass differential detects the bug directly when toggling derived_merge=off.",
    ),
    dict(
        bug_id="Bug#36918913", engine="mysql", buggy="9.1.0", fixed="9.2.0",
        setup=("CREATE TABLE t1 (a INT); INSERT INTO t1 VALUES (1),(2),(3);"
               " CREATE TABLE t2 (b INT); INSERT INTO t2 VALUES (1),(2),(3);"
               " ANALYZE TABLE t1,t2;"),
        query=("SELECT * FROM t1 WHERE a IN (SELECT * FROM (SELECT b FROM t2 "
               "ORDER BY b LIMIT 2) x WHERE b > 1);"),
        expected=[["2"]],
        target_switch="semijoin",
        blocker_family="active_pass_preemption",
        blocker_desc="default active semijoin=on keeps the correct semijoin plan; the bug lives in semijoin=off",
        baseline_switch="",
        repair_op="DePreempt",
        repair_switch="semijoin=off",
        repair_setup=None, repair_query=None,
        default_blind=True,
        default_blind_note="Default-blind (single default-arm runner sees green), whereas standard single-switch ON/OFF CertifyPass differential detects the bug directly when toggling semijoin=off.",
    ),
    dict(
        bug_id="Bug#33971286", engine="mysql", buggy="8.0.26", fixed="8.0.31",
        setup=("CREATE TABLE ot (c0 BIGINT NOT NULL, c1 VARCHAR(5));"
               " INSERT INTO ot VALUES (1,'A'),(2,'B'),(3,'C'),(4,'C');"
               " CREATE TABLE it1 (c0 INT NOT NULL, c1 BIGINT NOT NULL);"
               " INSERT INTO it1 VALUES (1,3),(2,2);"
               " CREATE TABLE it2 (c0 BIGINT NOT NULL, c1 VARCHAR(5));"
               " INSERT INTO it2 VALUES (1,'A'),(2,'B'),(3,'C'),(4,'C');"
               " ANALYZE TABLE ot,it1,it2;"),
        query=("SELECT ot.c0, dt.c0 AS dt_c0 FROM ot LEFT JOIN (SELECT it1.* "
               "FROM it1 WHERE c0 IN (SELECT c0 FROM it2 WHERE c1 = 'A')) dt "
               "ON ot.c0 = dt.c0;"),
        expected=[["1", "1"], ["2", "NULL"], ["3", "NULL"], ["4", "NULL"]],
        target_switch="derived_merge",
        blocker_family="inherited_session_contamination",
        blocker_desc="Control-pillar failure: inherited session switch derived_merge=off,firstmatch=off directly disables the target derived_merge pass; restoring derived_merge while keeping firstmatch=off recovers the merge bug",
        baseline_switch="derived_merge=off,firstmatch=off",
        repair_op="DePreempt",
        repair_switch="firstmatch=off",
        repair_setup=None, repair_query=None,
        default_blind=False,
        default_blind_note="",
    ),
    dict(
        bug_id="Bug#34060289", engine="mysql", buggy="8.0.26", fixed="8.0.31",
        setup=("CREATE TABLE vt1 (c1 INT); CREATE TABLE vt2 (c1 INT);"
               " CREATE TABLE vt3 (c1 INT NOT NULL AUTO_INCREMENT, c2 INT, c3 INT,"
               " c4 INT, c5 INT, PRIMARY KEY (c1));"
               " INSERT INTO vt3 (c2,c3) VALUES (1,1);"
               " CREATE TABLE vt4 (c1 INT); INSERT INTO vt4 (c1) VALUES (1);"
               " CREATE VIEW v1 AS SELECT vt3.c2 AS vc1, vt3.c3 AS vc2, vt4.c1 AS vc3"
               " FROM (((vt3 LEFT JOIN vt1 ON vt1.c1 = vt3.c5)"
               " LEFT JOIN vt2 ON vt3.c4= vt2.c1) JOIN vt4);"
               " CREATE TABLE t1 (c1 INT, c2 CHAR(2)); INSERT INTO t1 VALUES (1,'01');"
               " CREATE TABLE t2 (c2 INT, c3 INT); INSERT INTO t2 VALUES (1,null);"),
        query=("SELECT * FROM v1 WHERE (v1.vc3 IN (SELECT c1 FROM t1 WHERE c2='01'))"
               " AND (null IS null OR v1.vc1 IN (SELECT c2 FROM t2 WHERE c3=null))"
               " AND (null IS null OR v1.vc2 IN (null));"),
        expected=[["1", "1", "1"]],
        target_switch="derived_merge",
        blocker_family="outer_cte_wrapper",
        blocker_desc="outer CTE wrapper materializes the view result and restores the missing row; unwrap recovers the bug",
        baseline_switch="",
        repair_op="Unwrap",
        repair_switch="",
        repair_setup=None, repair_query=None,
        default_blind=False,
        default_blind_note="",
    ),
    dict(
        bug_id="Bug#38191248", engine="mysql", buggy="9.6.0", fixed="9.7.0",
        setup=("CREATE TABLE t (id INT PRIMARY KEY, d DATE, t TIME, dt DATETIME);"
               " INSERT INTO t VALUES (1,'2025-01-01','00:00:00','2025-01-01 00:00:00'),"
               "(2,'2025-01-02','01:02:03','2025-01-02 01:02:03');"),
        query=("SELECT COALESCE(ttt.b,t.d) AS c2 FROM t LEFT JOIN "
               "(SELECT DATE'2024-01-03' AS b FROM (SELECT 1) AS tt WHERE FALSE) "
               "AS ttt ON TRUE;"),
        expected=[["2025-01-01"], ["2025-01-02"]],
        target_switch="derived_merge",
        blocker_family="inherited_session_contamination",
        blocker_desc="Control-pillar failure: inherited session switch derived_merge=off directly disables the target pass; restoring default recovers the DATE NULL bug",
        baseline_switch="derived_merge=off",
        repair_op="DePreempt",
        repair_switch="",
        repair_setup=None, repair_query=None,
        default_blind=False,
        default_blind_note="",
    ),
    dict(
        bug_id="Bug#33952115", engine="mysql", buggy="8.0.26", fixed="8.0.31",
        setup=("CREATE TABLE t1(c0 int); INSERT INTO t1 VALUES(NULL),(1),(NULL),(2),(NULL),(3);"),
        setup_tiny=("CREATE TABLE t1(c0 int); INSERT INTO t1 VALUES(NULL),(1);"),
        query=("SELECT COUNT(*) FROM t1 WHERE t1.c0 IN (SELECT t2.c0 AS ref1 "
               "FROM t1 as t2 WHERE t2.c0 NOT IN (SELECT t3.c0 AS ref2 FROM t1 "
               "as t3 WHERE t3.c0) = t2.c0);"),
        expected=[["0"]], expected_tiny=[["0"]],
        target_switch="semijoin",
        blocker_family="tiny_substrate",
        blocker_desc="two-row substrate never reaches the NOT IN/materialization path; scaling rows recovers the bug",
        baseline_switch="",
        repair_op="SubstrateScale",
        repair_switch="",
        repair_setup=True, repair_query=None,
        default_blind=False,
        default_blind_note="",
    ),
    dict(
        bug_id="Bug#36584358", engine="mysql", buggy="9.7.1", fixed="9.7.4",
        setup=("CREATE TABLE a (f1 INTEGER, f2 INTEGER, KEY (f1 DESC,f2 DESC),"
               " KEY (f2 DESC,f1)); INSERT INTO a VALUES (1,NULL),(2,NULL),(3,NULL),"
               "(NULL,NULL),(NULL,NULL),(NULL,NULL); ANALYZE TABLE a;"),
        setup_tiny=("CREATE TABLE a (f1 INTEGER, f2 INTEGER, KEY (f1 DESC,f2 DESC),"
                    " KEY (f2 DESC,f1)); INSERT INTO a VALUES (1,NULL); ANALYZE TABLE a;"),
        query="SELECT f1 FROM a WHERE f1 OR f2;",
        expected=[["3"], ["2"], ["1"]], expected_tiny=[["1"]],
        target_switch="index_merge_union",
        blocker_family="tiny_substrate",
        blocker_desc="one-row substrate makes the optimizer avoid the disjunctive index-merge path; scaling rows recovers it",
        baseline_switch="index_merge_union=off",
        repair_op="SubstrateScale",
        repair_switch="index_merge_union=off",
        repair_setup=True, repair_query=None,
        default_blind=False,
        default_blind_note="",
    ),
    dict(
        bug_id="Bug#35634714", engine="mysql", buggy="8.0.32", fixed="8.4.10",
        setup=("CREATE TABLE b1(f1 INTEGER); INSERT INTO b1 VALUES (NULL);"
               " CREATE TABLE b2(f1 INTEGER);"),
        query=("SELECT dt3.f1 FROM b1 JOIN (SELECT f1 FROM (SELECT dt1.f1 "
               "FROM b1 LEFT JOIN (SELECT 1 AS f1 FROM b2) AS dt1 ON TRUE) "
               "AS dt2 GROUP BY f1) AS dt3 WHERE dt3.f1 IS NOT NULL;"),
        expected=[],
        target_switch="derived_condition_pushdown",
        blocker_family="cross_switch_preemption",
        blocker_desc="cross-switch preemption: derived_merge=off materializes the derived table and prevents derived_condition_pushdown; restoring default recovers the NULL row",
        baseline_switch="derived_merge=off",
        repair_op="DePreempt",
        repair_switch="",
        repair_setup=None, repair_query=None,
        default_blind=False,
        default_blind_note="",
    ),
    dict(
        bug_id="Bug#35211828", engine="mysql", buggy="8.0.32", fixed="8.4.10",
        setup=("CREATE TABLE d1 (f1 INTEGER, f2 INTEGER); INSERT INTO d1 VALUES(1,2),(2,2);"),
        query=("SELECT f1, f2 FROM (SELECT f1, f2 FROM d1 GROUP BY f1, f2 "
               "WITH ROLLUP) as dt WHERE f2 IS NULL;"),
        expected=[["1", "NULL"], ["2", "NULL"], ["NULL", "NULL"]],
        target_switch="derived_condition_pushdown",
        blocker_family="inherited_session_contamination",
        blocker_desc="Control-pillar failure: inherited session switch derived_condition_pushdown=off directly disables the target pass; restoring default drops the group rows",
        baseline_switch="derived_condition_pushdown=off",
        repair_op="DePreempt",
        repair_switch="",
        repair_setup=None, repair_query=None,
        default_blind=False,
        default_blind_note="",
    ),
]


# ---------------------------------------------------------------------------
# Role A
# ---------------------------------------------------------------------------
def _build_release_eval(release_tag, cell_on, cell_off, has_switch, target_switch):
    res = certify_pass_single_release(
        cell_on, cell_off, has_switch=has_switch, target_switch=target_switch
    )
    sig_on = cell_on.get("signals") or {}
    sig_off = cell_off.get("signals") or {}
    on_st = sig_on.get("status") or (
        "APPLIED" if sig_on.get("target_applied")
        else ("REJECTED" if sig_on.get("target_rejected") else "ABSENT")
    )
    off_st = sig_off.get("status") or (
        "APPLIED" if sig_off.get("target_applied")
        else ("REJECTED" if sig_off.get("target_rejected") else "ABSENT")
    )
    competing = sorted(set(sig_on.get("competing") or []) | set(sig_off.get("competing") or []))
    isolated = bool(sig_on.get("isolated", True)) and not bool(sig_on.get("wrapper_hijack", False))
    return {
        "release": release_tag,
        "verdict": res["verdict"],
        "reason_code": res["reason_code"],
        "authority": res["authority"],
        "detail": res["detail"],
        "control_ok": res["control_ok"],
        "observability_ok": res["observability_ok"],
        "vacuous_zero_eq_zero": res["vacuous_zero_eq_zero"],
        "oracle_mismatch": res["oracle_mismatch"],
        "on_status": on_st,
        "off_status": off_st,
        "competing": competing,
        "isolated": isolated,
    }


def _verdict_counts(items):
    counts = {"CERTIFIED": 0, "REFUTED": 0, "ABSTAIN": 0}
    for it in items:
        v = it.get("verdict")
        if v in counts:
            counts[v] += 1
    return counts


def role_a(specs):
    rows = []
    cert_bugs = []
    surf_bugs = []
    for spec in specs:
        bug_id = spec["bug_id"]
        engine = spec.get("engine", "mysql")
        buggy, fixed = spec["buggy"], spec["fixed"]
        setup = spec.get("role_a_setup") or natural_setup(bug_id)
        query = natural_query(bug_id)
        expected = natural_expected(bug_id)
        sw = spec.get("switch")
        target_sw = sw or ""
        has_switch = bool(sw)

        base_buggy = run_cell(
            buggy, setup, query, "", variant="default-buggy",
            engine=engine, target_switch=target_sw,
        )
        base_fixed = run_cell(
            fixed, setup, query, "", variant="default-fixed",
            engine=engine, target_switch=target_sw,
        )
        if sw:
            buggy_on = run_cell(
                buggy, setup, query, "%s=on" % sw, variant="buggy-switch-on",
                engine=engine, target_switch=target_sw,
            )
            buggy_off = run_cell(
                buggy, setup, query, "%s=off" % sw, variant="buggy-switch-off",
                engine=engine, target_switch=target_sw,
            )
            fixed_on = run_cell(
                fixed, setup, query, "%s=on" % sw, variant="fixed-switch-on",
                engine=engine, target_switch=target_sw,
            )
            fixed_off = run_cell(
                fixed, setup, query, "%s=off" % sw, variant="fixed-switch-off",
                engine=engine, target_switch=target_sw,
            )
        else:
            buggy_on = run_cell(
                buggy, setup, query, "", variant="buggy-no-switch-on",
                engine=engine, target_switch="",
            )
            buggy_off = run_cell(
                buggy, setup, query, "", variant="buggy-no-switch-off",
                engine=engine, target_switch="",
            )
            fixed_on = run_cell(
                fixed, setup, query, "", variant="fixed-no-switch-on",
                engine=engine, target_switch="",
            )
            fixed_off = run_cell(
                fixed, setup, query, "", variant="fixed-no-switch-off",
                engine=engine, target_switch="",
            )

        buggy_rel = _build_release_eval("buggy", buggy_on, buggy_off, has_switch, target_sw)
        fixed_rel = _build_release_eval("fixed", fixed_on, fixed_off, has_switch, target_sw)

        plan_inv = measure_plan_invariance(base_buggy, base_fixed)
        trace_inv = measure_trace_invariance(base_buggy, base_fixed)
        plan_identical = plan_inv["plan_identical"]
        trace_identical = trace_inv["trace_identical"]
        both_invariant = bool(plan_identical and trace_identical)

        bug_present = cell_detects(base_buggy, expected)

        cert_bugs.append({
            "bug_id": bug_id,
            "buggy": buggy,
            "fixed": fixed,
            "switch": sw,
            "note": spec.get("note", ""),
            "bug_present_on_natural_buggy_arm": bool(bug_present),
            "buggy_release": buggy_rel,
            "fixed_release": fixed_rel,
        })
        surf_bugs.append({
            "bug_id": bug_id,
            "buggy": buggy,
            "fixed": fixed,
            "plan_identical": plan_identical,
            "plan_tree_identical": plan_inv["plan_tree_identical"],
            "plan_json_identical": plan_inv["plan_json_identical"],
            "trace_identical": trace_identical,
            "both_invariant": both_invariant,
        })
        rows.append({
            "bug_id": bug_id,
            "buggy": buggy,
            "fixed": fixed,
            "switch": sw,
            "note": spec.get("note", ""),
            "expected": norm_rows(expected),
            "bug_present_on_natural_buggy_arm": bool(bug_present),
            "plan_identical": plan_identical,
            "trace_identical": trace_identical,
            "buggy_t_sw": buggy_rel,
            "fixed_t_sw": fixed_rel,
            "cells": {
                "base_buggy": cell_brief(base_buggy, expected),
                "base_fixed": cell_brief(base_fixed, expected),
                "buggy_switch_on": cell_brief(buggy_on, expected),
                "buggy_switch_off": cell_brief(buggy_off, expected),
                "fixed_switch_on": cell_brief(fixed_on, expected),
                "fixed_switch_off": cell_brief(fixed_off, expected),
            },
        })

    n_bugs = len(rows)
    buggy_rels = [b["buggy_release"] for b in cert_bugs]
    fixed_rels = [b["fixed_release"] for b in cert_bugs]
    buggy_counts = _verdict_counts(buggy_rels)
    fixed_counts = _verdict_counts(fixed_rels)
    total_counts = {
        k: buggy_counts[k] + fixed_counts[k]
        for k in ("CERTIFIED", "REFUTED", "ABSTAIN")
    }
    cert_summary = {
        "n_bugs": n_bugs,
        "n_release_evaluations": len(buggy_rels) + len(fixed_rels),
        "buggy_verdict_counts": buggy_counts,
        "fixed_verdict_counts": fixed_counts,
        "total_verdict_counts": total_counts,
        "buggy_oracle_mismatches": sum(1 for r in buggy_rels if r["oracle_mismatch"]),
        "fixed_oracle_mismatches": sum(1 for r in fixed_rels if r["oracle_mismatch"]),
        "buggy_certified": buggy_counts["CERTIFIED"],
        "buggy_non_certified": n_bugs - buggy_counts["CERTIFIED"],
        "fixed_certified": fixed_counts["CERTIFIED"],
        "fixed_non_certified": n_bugs - fixed_counts["CERTIFIED"],
    }

    plan_inv_n = sum(1 for b in surf_bugs if b["plan_identical"] is True)
    plan_div_n = sum(1 for b in surf_bugs if b["plan_identical"] is False)
    trace_inv_n = sum(1 for b in surf_bugs if b["trace_identical"] is True)
    trace_div_n = sum(1 for b in surf_bugs if b["trace_identical"] is False)
    both_inv_n = sum(1 for b in surf_bugs if b["both_invariant"])
    either_inv_n = sum(1 for b in surf_bugs if b["plan_identical"] or b["trace_identical"])
    surf_summary = {
        "n_bugs": n_bugs,
        "plan_invariant": plan_inv_n,
        "plan_divergent": plan_div_n,
        "plan_invariance_rate": round(plan_inv_n / n_bugs, 6) if n_bugs else None,
        "trace_invariant": trace_inv_n,
        "trace_divergent": trace_div_n,
        "trace_invariance_rate": round(trace_inv_n / n_bugs, 6) if n_bugs else None,
        "both_invariant": both_inv_n,
        "both_invariant_rate": round(both_inv_n / n_bugs, 6) if n_bugs else None,
        "either_invariant": either_inv_n,
    }

    summary = dict(cert_summary)
    summary.update({
        "plan_invariant": plan_inv_n,
        "plan_divergent": plan_div_n,
        "trace_invariant": trace_inv_n,
        "trace_divergent": trace_div_n,
        "both_invariant": both_inv_n,
    })

    return {
        "certify_pass": {
            "n_bugs": n_bugs,
            "n_release_evaluations": cert_summary["n_release_evaluations"],
            "bugs": cert_bugs,
            "summary": cert_summary,
        },
        "surface_invariance": {
            "n_bugs": n_bugs,
            "bugs": surf_bugs,
            "summary": surf_summary,
        },
        "bugs": rows,
        "summary": summary,
        "protocol": {
            "single_release_certify_pass": (
                "Authentic single-release Algorithm 1 (Control -> Observability -> "
                "Direct Witness / PREEMPTED / BLOCKED) executed independently on "
                "(switch_on, switch_off) for both buggy and fixed builds without "
                "peeking at cross-release diffs or expected rows."
            ),
            "surface_invariance": (
                "Empirical post-fix measurement of how often normalized default "
                "EXPLAIN TREE+JSON plans (T_plan) and OPTIMIZER_TRACE (T_trace) "
                "remain identical between buggy and fixed releases (no CertifyPass "
                "verdict labels assigned)."
            ),
            "schema_note": (
                "Bug#36448705 Role A uses the upstream test's non-unique variant, "
                "where the fault is active; the UNIQUE-KEY schema preemption is a "
                "separate Role B-1 measurement and is not double-counted here."
            ),
        },
    }


# ---------------------------------------------------------------------------
# Role B-1
# ---------------------------------------------------------------------------
def cell_detects_b1(cell, spec, reference_cell=None):
    if not cell.get("usable"):
        return False
    rows = cell.get("rows") or []
    wrong = not rows_equal(rows, spec["expected"])
    if spec.get("expected_mode") == "row_count":
        n_exp = int(spec["expected_row_count"])
        wrong = wrong or (len(rows) != n_exp)
    if reference_cell is not None and reference_cell.get("usable"):
        wrong = wrong or (not rows_equal(rows, reference_cell.get("rows")))
    return wrong


def cell_matches_b1_fixed(cell, spec, reference_cell=None):
    if not cell.get("usable"):
        return False
    rows = cell.get("rows") or []
    if spec.get("expected_mode") == "row_count":
        n_exp = int(spec["expected_row_count"])
        if len(rows) != n_exp:
            return False
    if not rows_equal(rows, spec["expected"]):
        return False
    if reference_cell is not None and reference_cell.get("usable"):
        return rows_equal(rows, reference_cell.get("rows"))
    return True


def role_b1(specs):
    out = []
    for spec in specs:
        bug_id = spec["bug_id"]
        engine = spec.get("engine", "mysql")
        buggy, fixed = spec["buggy"], spec["fixed"]
        setup = spec["setup"]
        query = spec["query"]
        expected = spec["expected"]
        dep_setup = spec.get("depreempt_setup") or setup
        dep_query = spec.get("depreempt_query") or query
        dep_extra = spec.get("depreempt_extra_sql", "")

        default_cell = run_cell(buggy, setup, query, "", variant="default", engine=engine)
        official = spec.get("official_single_switches",
                            spec.get("single_switches", []))
        extra = spec.get("extra_single_switches", [])
        single_cells = []
        for sw in official:
            c = run_cell(buggy, setup, query, sw, variant="single:" + sw, engine=engine)
            single_cells.append(c)
        for label, extra_sql in spec.get("single_extra_sqls", []):
            c = run_cell(buggy, setup, query, "", extra_sql=extra_sql,
                         variant="single:" + label, engine=engine)
            single_cells.append(c)
        for label, q_override in spec.get("single_query_arms", []):
            c = run_cell(buggy, setup, q_override, "",
                         variant="single:" + label, engine=engine)
            single_cells.append(c)
        extra_cells = []
        for sw in extra:
            c = run_cell(buggy, setup, query, sw, variant="extra-single:" + sw, engine=engine)
            extra_cells.append(c)
        dep_cell = run_cell(buggy, dep_setup, dep_query,
                            spec["depreempt_switch"], extra_sql=dep_extra,
                            variant="depreempt", engine=engine)
        fixed_dep_cell = run_cell(fixed, dep_setup, dep_query,
                                  spec["depreempt_switch"], extra_sql=dep_extra,
                                  variant="fixed-depreempt", engine=engine)
        fixed_default_cell = None
        if spec.get("expected_mode") == "row_count":
            fixed_default_cell = run_cell(fixed, setup, query, "",
                                          variant="fixed-default", engine=engine)

        ref_buggy = default_cell if spec.get("expected_mode") == "row_count" else None
        default_det = cell_detects_b1(default_cell, spec)
        single_dets = [cell_detects_b1(c, spec, reference_cell=ref_buggy) for c in single_cells]
        extra_dets = [cell_detects_b1(c, spec, reference_cell=ref_buggy) for c in extra_cells]
        dep_det = cell_detects_b1(dep_cell, spec, reference_cell=ref_buggy)
        fixed_fp = bool(fixed_dep_cell.get("usable")) and not cell_matches_b1_fixed(
            fixed_dep_cell, spec, reference_cell=fixed_default_cell)
        entry = {
            "bug_id": bug_id,
            "engine": engine,
            "buggy": buggy,
            "fixed": fixed,
            "operator": spec["operator"],
            "mechanism": spec["mechanism"],
            "query": query,
            "depreempt_switch": spec["depreempt_switch"],
            "depreempt_extra_sql": dep_extra,
            "depreempt_query": dep_query,
            "expected": norm_rows(expected),
            "expected_mode": spec.get("expected_mode", "rows_equal"),
            "default_detected": bool(default_det),
            "single_switch_detected": bool(any(single_dets)),
            "single_switch_arms": [
                dict(cell_brief(c, expected), detected=bool(d))
                for c, d in zip(single_cells, single_dets)
            ],
            "extra_single_switch_arms": [
                dict(cell_brief(c, expected), detected=bool(d))
                for c, d in zip(extra_cells, extra_dets)
            ],
            "extra_single_switch_detected": bool(any(extra_dets)),
            "extra_single_switch_caveat": (
                "A non-default experimental arm detects the latent fault even "
                "before schema de-preemption; it is disclosed but excluded "
                "from the protocol's official single-switch rate."
                if any(extra_dets) else None),
            "depreempt_detected": bool(dep_det),
            "fixed_depreempt_false_positive": bool(fixed_fp),
            "cells": {
                "default": cell_brief(default_cell, expected),
                "depreempt": cell_brief(dep_cell, expected),
                "fixed_depreempt": cell_brief(fixed_dep_cell, expected),
            },
        }
        if spec.get("backport_ids"):
            entry["backport_ids"] = list(spec["backport_ids"])
        if fixed_default_cell is not None:
            entry["cells"]["fixed_default"] = cell_brief(fixed_default_cell, expected)
        out.append(entry)
    n = len(out)
    d = sum(1 for b in out if b["default_detected"])
    s = sum(1 for b in out if b["single_switch_detected"])
    sx = sum(1 for b in out if b.get("extra_single_switch_detected"))
    p = sum(1 for b in out if b["depreempt_detected"])
    fp = sum(1 for b in out if b["fixed_depreempt_false_positive"])
    summary = {
        "n_bugs": n,
        "default_detected": d,
        "default_detection_rate": round(d / n, 6) if n else None,
        "single_switch_detected": s,
        "single_switch_detection_rate": round(s / n, 6) if n else None,
        "extra_single_switch_detected": sx,
        "extra_single_switch_rate": round(sx / n, 6) if n else None,
        "depreempt_detected": p,
        "depreempt_detection_rate": round(p / n, 6) if n else None,
        "fixed_false_positives": fp,
        "fixed_false_positive_rate": round(fp / n, 6) if n else None,
    }
    return {"bugs": out, "summary": summary}


# ---------------------------------------------------------------------------
# Role B-2
# ---------------------------------------------------------------------------
def _diagnose_b2(spec, baseline_cell, expected):
    if cell_detects(baseline_cell, expected):
        return "NOT_BLOCKED", "baseline still returns the wrong result"
    return _diagnose_b2_nonpeeking(
        spec,
        baseline_cell,
        base_setup=baseline_cell.get("setup") or "",
        base_query=baseline_cell.get("query") or "",
    )


def _diagnose_b2_nonpeeking(spec, baseline_cell, base_setup="", base_query=""):
    sig = baseline_cell.get("signals", {})
    full_setup_sql = spec.get("setup") or ""
    base_setup_sql = base_setup or baseline_cell.get("setup") or spec.get("setup_tiny") or full_setup_sql
    if (
        base_setup_sql
        and base_setup_sql != full_setup_sql
        and _count_insert_rows(base_setup_sql) < wr.ROW_FLOOR
    ):
        return "DEGENERATE", "substrate below the pass-reach threshold"
    base_sw = _parse_switch_dict(spec.get("baseline_switch"))
    target_sw = (spec.get("target_switch") or "").strip()
    if target_sw and base_sw.get(target_sw) == "off":
        return (
            "INHERITED_SESSION_CONTAMINATION",
            "Control-pillar failure: inherited session switch disables target pass %s=off"
            % target_sw,
        )
    q = base_query or baseline_cell.get("query") or spec.get("query") or ""
    if q:
        _unwrapped, iso_changed, iso_notes, _iso_sem = wr._isolate_sql(q, "mysql")
        if iso_changed and "cte_strip" in iso_notes:
            return "PREEMPTED", "outer CTE wrapper hijacks the derived-table plan"
    competing = sig.get("competing") or []
    other_off = [k for k, v in sorted(base_sw.items()) if k != target_sw and v == "off"]
    if other_off and competing:
        return (
            "PREEMPTED",
            "cross-switch preemption: %s is enabled but preempted by competing %s"
            % (target_sw or sig.get("target") or "target pass", competing[0]),
        )
    if sig.get("target_seen") and not sig.get("target_applied"):
        if competing:
            return (
                "PREEMPTED",
                "%s is enabled but preempted by competing %s"
                % (target_sw or sig.get("target") or "target pass", competing[0]),
            )
        return "BLOCKED", "target pass is disabled/guarded off"
    if sig.get("target_applied"):
        return "PREEMPTED", "the active target pass itself keeps the buggy fallback unreachable"
    if competing:
        return "PREEMPTED", "a competing pass captures the query"
    return "BLOCKED", "target pass does not appear in the baseline plan/trace"


def role_b2(specs):
    out = []
    for spec in specs:
        bug_id = spec["bug_id"]
        engine = spec.get("engine", "mysql")
        buggy, fixed = spec["buggy"], spec["fixed"]
        setup = spec["setup"]
        query = spec["query"]
        expected = spec["expected"]
        family = spec["blocker_family"]
        target_sw = spec.get("target_switch", "")

        if family == "tiny_substrate":
            baseline_setup = spec["setup_tiny"]
            baseline_expected = spec["expected_tiny"]
            baseline_query = query
        elif family == "outer_cte_wrapper":
            baseline_setup = setup
            baseline_expected = expected
            baseline_query = "WITH w AS (%s) SELECT * FROM w;" % _q(query)
        else:
            baseline_setup = setup
            baseline_expected = expected
            baseline_query = query

        baseline_buggy = run_cell(buggy, baseline_setup, baseline_query,
                                  spec["baseline_switch"], variant="blocked-baseline",
                                  engine=engine,
                                  target_switch=target_sw)
        baseline_buggy["setup"] = baseline_setup
        baseline_buggy["query"] = baseline_query
        baseline_fixed = run_cell(fixed, baseline_setup, baseline_query,
                                  spec["baseline_switch"], variant="blocked-fixed",
                                  engine=engine,
                                  target_switch=target_sw)

        repair_setup = setup if spec.get("repair_setup") else baseline_setup
        repair_query = spec.get("repair_query") or query
        if family == "outer_cte_wrapper":
            repair_query = query
        # Bounded deterministic repair search.  In this suite each bug has one
        # rule-based candidate selected by its blocker family; the bound is 6
        # and the loop stops at the first candidate that restores detection.
        repair_candidates = [{
            "op": spec["repair_op"],
            "switch": spec["repair_switch"],
            "setup": repair_setup,
            "query": repair_query,
        }]
        repair_cell = None
        repair_attempts = []
        for attempt, cand in enumerate(repair_candidates[:6], 1):
            c = run_cell(buggy, cand["setup"], cand["query"], cand["switch"],
                         variant="repair-%d" % attempt, engine=engine,
                         target_switch=target_sw)
            det = cell_detects(c, expected)
            repair_attempts.append({
                "attempt": attempt,
                "op": cand["op"],
                "switch": cand["switch"],
                "detected": bool(det),
            })
            repair_cell = c
            if det:
                break
        fixed_repair = run_cell(fixed, repair_setup, repair_query,
                                spec["repair_switch"], variant="fixed-repair",
                                engine=engine,
                                target_switch=target_sw)

        baseline_det = cell_detects(baseline_buggy, baseline_expected)
        fixed_baseline_ok = (bool(baseline_fixed.get("usable")) and
                             rows_equal(baseline_fixed.get("rows"),
                                        baseline_expected))
        repair_det = cell_detects(repair_cell, expected)
        fixed_fp = bool(fixed_repair.get("usable")) and not rows_equal(
            fixed_repair.get("rows"), expected)
        diagnosis, why = _diagnose_b2(spec, baseline_buggy, baseline_expected)
        out.append({
            "bug_id": bug_id,
            "engine": engine,
            "buggy": buggy,
            "fixed": fixed,
            "target_switch": target_sw,
            "blocker_family": family,
            "blocker_desc": spec["blocker_desc"],
            "default_blind": bool(spec.get("default_blind", False)),
            "default_blind_note": spec.get("default_blind_note", ""),
            "baseline_switch": spec["baseline_switch"],
            "baseline_query": baseline_query,
            "baseline_setup_variant": ("tiny" if family == "tiny_substrate"
                                       else "full"),
            "repair_op": spec["repair_op"],
            "repair_switch": spec["repair_switch"],
            "repair_query": repair_query,
            "repair_setup_variant": ("full" if spec.get("repair_setup")
                                     else "same"),
            "repair_bound": 6,
            "repair_attempts": repair_attempts,
            "repair_stopped_at": len(repair_attempts),
            "expected": norm_rows(expected),
            "baseline_expected": norm_rows(baseline_expected),
            "baseline_detected": bool(baseline_det),
            "fixed_baseline_correct": bool(fixed_baseline_ok),
            "certify_diagnosis": diagnosis,
            "certify_reason": why,
            "certify_intercepted": diagnosis in (
                "PREEMPTED", "BLOCKED", "DEGENERATE", "INHERITED_SESSION_CONTAMINATION"
            ),
            "repair_detected": bool(repair_det),
            "recovered": bool(repair_det),
            "fixed_repair_false_positive": bool(fixed_fp),
            "edit_distance": 1,
            "cells": {
                "blocked_baseline": cell_brief(baseline_buggy, baseline_expected),
                "blocked_fixed": cell_brief(baseline_fixed, baseline_expected),
                "repair": cell_brief(repair_cell, expected),
                "fixed_repair": cell_brief(fixed_repair, expected),
            },
        })
    n = len(out)
    base_det = sum(1 for b in out if b["baseline_detected"])
    intercepted = sum(1 for b in out if b["certify_intercepted"])
    recovered = sum(1 for b in out if b["recovered"])
    fp = sum(1 for b in out if b["fixed_repair_false_positive"])
    fbm = sum(1 for b in out if not b["fixed_baseline_correct"])
    default_blind_n = sum(1 for b in out if b["default_blind"])
    fam = {}
    diag_counts = {}
    for b in out:
        fam[b["blocker_family"]] = fam.get(b["blocker_family"], 0) + 1
        diag_counts[b["certify_diagnosis"]] = diag_counts.get(b["certify_diagnosis"], 0) + 1
    harness_cats = {
        "control_contamination": fam.get("inherited_session_contamination", 0),
        "switch_preemption": (
            fam.get("cross_switch_preemption", 0)
            + fam.get("active_pass_preemption", 0)
        ),
        "outer_wrapper": fam.get("outer_cte_wrapper", 0),
        "tiny_substrate": fam.get("tiny_substrate", 0),
    }
    summary = {
        "study_role": "Controlled Harness-Failure Sensitivity",
        "n_bugs": n,
        "default_blind_bugs": default_blind_n,
        "baseline_detected": base_det,
        "baseline_detection_rate": round(base_det / n, 6) if n else None,
        "certify_intercepted": intercepted,
        "certify_interception_rate": round(intercepted / n, 6) if n else None,
        "repair_recovered": recovered,
        "recovery_rate": round(recovered / n, 6) if n else None,
        "fixed_false_positives": fp,
        "fixed_false_positive_rate": round(fp / n, 6) if n else None,
        "fixed_baseline_mismatches": fbm,
        "blocker_families": fam,
        "diagnosis_counts": diag_counts,
        "harness_failure_categories": harness_cats,
    }
    return {
        "study_role": "Controlled Harness-Failure Sensitivity",
        "bugs": out,
        "summary": summary,
    }


def blocker_sweep(specs):
    """Try the outer-CTE wrapper on every B-2 bug, on its bug-exposing arm.

    This is a breadth check, not a second denominator: the wrapper is only a
    primary blocker where it actually hides the bug (Bug#34060289).  The rest
    are reported honestly as 'wrapper did not hide this bug'.
    """
    out = []
    for spec in specs:
        if spec["blocker_family"] == "outer_cte_wrapper":
            continue
        engine = spec.get("engine", "mysql")
        setup = spec["setup"]
        query = spec["query"]
        expected = spec["expected"]
        wrapper = "WITH w AS (%s) SELECT * FROM w;" % _q(query)
        exposing_switch = spec["repair_switch"]
        c = run_cell(spec["buggy"], setup, wrapper, exposing_switch,
                     variant="cte-sweep", engine=engine)
        det = cell_detects(c, expected)
        applicable = not bool(re.search(
            r"ERROR 1060|Duplicate column name|ERROR 1064", c.get("error", "")))
        out.append({
            "bug_id": spec["bug_id"],
            "buggy": spec["buggy"],
            "exposing_switch": exposing_switch,
            "wrapper": "WITH w AS (<query>) SELECT * FROM w",
            "expected": norm_rows(expected),
            "applicable": applicable,
            "detected": bool(det) if applicable else None,
            "hidden": (not bool(det)) if applicable else None,
            "note": ("wrapper is syntactically inapplicable (duplicate column "
                     "name in the CTE projection)" if not applicable else
                     ("wrapper did not hide the bug" if det else
                      "wrapper hid the bug")),
            "cell": cell_brief(c, expected),
        })
    return out


# ---------------------------------------------------------------------------
# Unified Role B-2 verification via WitnessRepair v4 primitives
# ---------------------------------------------------------------------------
MYSQL_SWITCH_PALETTE = (
    "derived_merge",
    "semijoin",
    "materialization",
    "firstmatch",
    "loosescan",
    "duplicateweedout",
    "derived_condition_pushdown",
    "index_merge",
    "index_merge_union",
    "batched_key_access",
    "mrr_cost_based",
)


def _parse_switch_dict(switch_str):
    out = {}
    for tok in (switch_str or "").split(","):
        tok = tok.strip()
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip()] = v.strip().lower()
    return out


def _fmt_switch_dict(sw):
    return ",".join("%s=%s" % (k, sw[k]) for k in sorted(sw))


def _count_insert_rows(setup_sql):
    m = re.search(r"\bVALUES\s*(.+?);", setup_sql or "", re.I | re.S)
    if not m:
        return 0
    return len(re.findall(r"\([^)]*\)", m.group(1)))


def _build_scaled_setup(spec, target_n):
    """Deterministically scale a tiny-substrate setup to target_n rows.

    Returns (setup_sql, expected_rows, actual_row_count) preserving the exact
    mathematical query answer at any scale N >= 1.
    """
    n = max(1, int(target_n))
    bid = spec.get("bug_id", "")
    if bid == "Bug#33952115":
        vals = ["(NULL)" if i % 2 == 0 else "(%d)" % ((i + 1) // 2) for i in range(n)]
        setup_sql = "CREATE TABLE t1(c0 int); INSERT INTO t1 VALUES %s;" % ",".join(vals)
        return setup_sql, [["0"]], n
    if bid == "Bug#36584358":
        k = max(2, n // 2) if n >= 2 else 1
        vals = ["(%d,NULL)" % i for i in range(1, k + 1)] + ["(NULL,NULL)"] * max(0, n - k)
        setup_sql = (
            "CREATE TABLE a (f1 INTEGER, f2 INTEGER, KEY (f1 DESC,f2 DESC), "
            "KEY (f2 DESC,f1)); INSERT INTO a VALUES %s; ANALYZE TABLE a;"
            % ",".join(vals)
        )
        expected = [[str(i)] for i in range(1, k + 1)]
        return setup_sql, expected, n
    setup_sql = spec.get("setup") or ""
    return setup_sql, spec.get("expected") or [], _count_insert_rows(setup_sql)


def _b2_unified_candidates(setup_tag, sql, sw, cell, info, sig, tiny_rows):
    """Generate rule-agnostic repair candidates using witness_repair_v4 primitives.

    This helper never reads bug IDs, repair_op, repair_switch, or repair_query.
    """
    cands = []

    # 1. AST IsolateWrapper (e.g. outer CTE or derived wrapper)
    unwrapped, iso_changed, iso_notes, _iso_sem = wr._isolate_sql(sql, "mysql")
    if iso_changed and unwrapped and unwrapped.strip() != sql.strip():
        cands.append(((0, 0, 0), "IsolateWrapper", setup_tag, unwrapped, dict(sw),
                      ",".join(iso_notes) or "isolate"))

    # 2. SubstrateScale (geometric scaling via wr._next_scale when below ROW_FLOOR)
    if setup_tag == "tiny" and tiny_rows < wr.ROW_FLOOR:
        n1 = wr._next_scale(max(1, tiny_rows))
        n2 = wr._next_scale(n1)
        cands.append(((0, 1, 0), "SubstrateScale", "scale_%d" % n1, sql, dict(sw),
                      "N:%d->%d" % (tiny_rows, n1)))
        if n2 != n1:
            cands.append(((0, 1, 1), "SubstrateScale", "scale_%d" % n2, sql, dict(sw),
                          "N:%d->%d" % (n1, n2)))

    # 3. DePreempt: clear/flip overridden switches and mask trace-active passes
    if sw:
        keys = sorted(sw.keys())
        for r in (1, 2):
            for combo in wr._combinations(keys, r):
                nxt = {k: v for k, v in sw.items() if k not in combo}
                cands.append(((1, 0, len(combo)), "DePreempt", setup_tag, sql, nxt,
                              "restore:" + ",".join(combo)))
        for k in keys:
            if sw[k] == "on":
                nxt = dict(sw)
                nxt[k] = "off"
                cands.append(((1, 1, 1), "DePreempt", setup_tag, sql, nxt,
                              "flip:%s=off" % k))

    active = set(sig.applied_passes())
    competing = set(cell.get("signals", {}).get("competing", []))
    target_sig = cell.get("signals", {}).get("target") or ""
    prioritized = []
    fallback = []
    for tok in MYSQL_SWITCH_PALETTE:
        if sw.get(tok) == "off":
            continue
        if tok in active or tok in competing or tok == target_sig or (
            tok in ("semijoin", "firstmatch", "materialization") and active & {"semijoin", "firstmatch", "materialization"}
        ):
            prioritized.append(tok)
        else:
            fallback.append(tok)
    for tok in prioritized:
        nxt = dict(sw)
        nxt[tok] = "off"
        cands.append(((1, 2, 1), "DePreempt", setup_tag, sql, nxt, "mask:%s=off" % tok))
    for tok in fallback:
        nxt = dict(sw)
        nxt[tok] = "off"
        cands.append(((2, 0, 1), "DePreempt", setup_tag, sql, nxt, "palette:%s=off" % tok))

    # 4. AST LiftBarrier / BindCorrelation
    if info.barriers or wr._has_liftable_barrier(sql):
        lifted, l_changed, l_notes, _ = wr._lift_sql(sql, "mysql")
        if l_changed and lifted and lifted.strip() != sql.strip():
            cands.append(((3, 0, 1), "LiftBarrier", setup_tag, lifted, dict(sw),
                          ",".join(l_notes) or "lift"))
    if info.tableless or wr._has_tableless(sql):
        bound, b_changed, b_notes = wr._bind_sql(sql, "mysql")
        if b_changed and bound and bound.strip() != sql.strip():
            cands.append(((3, 1, 1), "BindCorrelation", setup_tag, bound, dict(sw),
                          ",".join(b_notes) or "bind"))

    cands.sort(key=lambda item: item[0])
    out = []
    seen = {(setup_tag, sql.strip(), tuple(sorted(sw.items())))}
    for _, op, tag, c_sql, c_sw, note in cands:
        key = (tag, c_sql.strip(), tuple(sorted(c_sw.items())))
        if key in seen:
            continue
        seen.add(key)
        out.append((op, tag, c_sql, c_sw, note))
    return out


def _select_b2_candidate_nonpeeking(spec, base_tag, base_setup, base_query, base_sw,
                                    base_buggy, full_setup, tiny_rows, full_rows,
                                    budget):
    """Non-peeking candidate search using ONLY single-release CertifyPass on buggy.

    Never reads ground-truth expected rows or runs on the fixed release.
    """
    engine = spec.get("engine", "mysql")
    buggy = spec["buggy"]
    target_sw = (spec.get("target_switch") or "").strip()

    info = wr.ast_info(base_query, "mysql")
    trace_obj = _parse_json_obj(base_buggy.get("trace") or "")
    sig = wr.collect_signals(trace_obj) if trace_obj else wr.TraceSignals()

    base_diag, _base_why = _diagnose_b2_nonpeeking(
        spec, base_buggy, base_setup=base_setup, base_query=base_query
    )
    cands = _b2_unified_candidates(
        base_tag, base_query, base_sw, base_buggy, info, sig, tiny_rows
    )

    def _setup_for_tag(tag):
        if tag == "tiny":
            return base_setup, tiny_rows, "tiny_baseline"
        if tag.startswith("scale_"):
            target_n = int(tag.split("_", 1)[1])
            s_sql, _s_exp, s_rows = _build_scaled_setup(spec, target_n)
            return s_sql, s_rows, "dynamic_geometric_scaling"
        return full_setup, full_rows, "fixed_substrate"

    attempts = []
    selected = None
    fallback_cert = None

    for idx, (op, tag, c_sql, c_sw, note) in enumerate(cands[:budget], 1):
        c_setup, row_count, setup_proto = _setup_for_tag(tag)
        sw_str = _fmt_switch_dict(c_sw)

        control_restored = not (
            base_diag == "INHERITED_SESSION_CONTAMINATION"
            and target_sw
            and c_sw.get(target_sw) == "off"
        )
        c_info = wr.ast_info(c_sql, "mysql")
        floor_ok = (row_count >= wr.ROW_FLOOR) if base_diag == "DEGENERATE" else True
        res_blocker = wr.residual_blocker(target_sw, c_sql, c_info, "mysql") if target_sw else ""
        blocker_resolved = bool(control_restored and floor_ok and not res_blocker)

        if not blocker_resolved:
            attempts.append({
                "attempt": idx,
                "op": op,
                "note": note,
                "setup_variant": tag,
                "row_count": row_count,
                "setup_protocol": setup_proto,
                "switch": sw_str,
                "blocker_resolved": False,
                "certify_verdict": "REFUSED",
                "certify_reason": "BLOCKER_UNRESOLVED",
                "oracle_mismatch": False,
                "target_applied_on": False,
                "target_applied_off": False,
                "unblocked": False,
            })
            continue

        sw_on = dict(c_sw)
        sw_off = dict(c_sw)
        if target_sw:
            sw_on[target_sw] = "on"
            sw_off[target_sw] = "off"
        sw_on_str = _fmt_switch_dict(sw_on)
        sw_off_str = _fmt_switch_dict(sw_off)

        c_on = run_cell(
            buggy, c_setup, c_sql, sw_on_str,
            variant="b2-uni-%d-on" % idx, engine=engine,
            target_switch=target_sw,
        )
        c_off = run_cell(
            buggy, c_setup, c_sql, sw_off_str,
            variant="b2-uni-%d-off" % idx, engine=engine,
            target_switch=target_sw,
        )
        cp = certify_pass_single_release(
            c_on, c_off, has_switch=bool(target_sw), target_switch=target_sw
        )
        on_sig = c_on.get("signals") or {}
        off_sig = c_off.get("signals") or {}
        on_applied = bool(on_sig.get("target_applied"))
        off_applied = bool(off_sig.get("target_applied"))
        on_isolated = bool(on_sig.get("isolated", True)) and not bool(on_sig.get("wrapper_hijack", False))
        pass_unblocked = bool(
            c_on.get("usable") and c_off.get("usable")
            and on_applied and not off_applied and on_isolated
        )
        unblocked_signal = bool(
            pass_unblocked and (cp["oracle_mismatch"] or cp["verdict"] == "CERTIFIED")
        )

        attempts.append({
            "attempt": idx,
            "op": op,
            "note": note,
            "setup_variant": tag,
            "row_count": row_count,
            "setup_protocol": setup_proto,
            "switch": sw_str,
            "blocker_resolved": True,
            "certify_verdict": cp["verdict"],
            "certify_reason": cp["reason_code"],
            "oracle_mismatch": bool(cp["oracle_mismatch"]),
            "target_applied_on": on_applied,
            "target_applied_off": off_applied,
            "unblocked": unblocked_signal,
        })

        cand_record = {
            "op": op,
            "note": note,
            "tag": tag,
            "setup": c_setup,
            "row_count": row_count,
            "setup_protocol": setup_proto,
            "query": c_sql,
            "switch": sw_str,
            "sw_on": sw_on_str,
            "sw_off": sw_off_str,
            "c_on": c_on,
            "c_off": c_off,
            "cp": cp,
        }
        if pass_unblocked and cp["oracle_mismatch"]:
            selected = cand_record
            break
        if pass_unblocked and cp["verdict"] == "CERTIFIED" and fallback_cert is None:
            fallback_cert = cand_record

    if selected is None and fallback_cert is not None:
        selected = fallback_cert
    return selected, attempts, base_diag


def verify_b2_unified(specs, budget=None):
    """Pass Role B-2's 9 blocked upstream bugs through WitnessRepair v4 primitives.

    Candidate selection uses ONLY single-release CertifyPass on the buggy build
    (never peeking at ground-truth expected rows or the fixed build). Ground-truth
    recovery and independent fixed_false_positive are evaluated post-selection.
    """
    budget = int(budget or wr.DEFAULT_BUDGET)
    rows = []
    for spec in specs:
        bug_id = spec["bug_id"]
        engine = spec.get("engine", "mysql")
        buggy, fixed = spec["buggy"], spec["fixed"]
        family = spec["blocker_family"]
        target_sw = (spec.get("target_switch") or "").strip()
        full_setup = spec["setup"]
        full_expected = spec["expected"]
        full_rows = _count_insert_rows(full_setup)

        if family == "tiny_substrate":
            base_tag = "tiny"
            base_setup = spec["setup_tiny"]
            base_expected = spec["expected_tiny"]
            base_query = spec["query"]
            tiny_rows = _count_insert_rows(base_setup)
        elif family == "outer_cte_wrapper":
            base_tag = "full"
            base_setup = full_setup
            base_expected = full_expected
            base_query = "WITH w AS (%s) SELECT * FROM w;" % _q(spec["query"])
            tiny_rows = full_rows
        else:
            base_tag = "full"
            base_setup = full_setup
            base_expected = full_expected
            base_query = spec["query"]
            tiny_rows = full_rows

        base_sw = _parse_switch_dict(spec["baseline_switch"])
        base_buggy = run_cell(
            buggy, base_setup, base_query, _fmt_switch_dict(base_sw),
            variant="b2-uni-base", engine=engine, target_switch=target_sw,
        )
        base_buggy["setup"] = base_setup
        base_buggy["query"] = base_query

        # Step 1: Purely non-peeking candidate selection on buggy build only.
        selected, attempts, base_diag = _select_b2_candidate_nonpeeking(
            spec, base_tag, base_setup, base_query, base_sw,
            base_buggy, full_setup, tiny_rows, full_rows, budget,
        )

        # Step 2: Post-selection ground-truth & independent fixed-build audit.
        base_ok_green = (
            bool(base_buggy.get("usable"))
            and rows_equal(base_buggy.get("rows"), base_expected)
        )
        if selected is not None:
            w_tag = selected["tag"]
            if w_tag == "tiny":
                exp = base_expected
            elif w_tag.startswith("scale_"):
                _s_sql, exp, _s_rows = _build_scaled_setup(spec, selected["row_count"])
            else:
                exp = full_expected

            recovered = (
                cell_detects(selected["c_on"], exp)
                or cell_detects(selected["c_off"], exp)
            )
            f_on = run_cell(
                fixed, selected["setup"], selected["query"], selected["sw_on"],
                variant="b2-uni-fixed-on", engine=engine, target_switch=target_sw,
            )
            f_off = run_cell(
                fixed, selected["setup"], selected["query"], selected["sw_off"],
                variant="b2-uni-fixed-off", engine=engine, target_switch=target_sw,
            )
            fixed_fp = not (
                bool(f_on.get("usable"))
                and bool(f_off.get("usable"))
                and rows_equal(f_on.get("rows"), exp)
                and rows_equal(f_off.get("rows"), exp)
            )
            winning_op = selected["op"]
            winning_note = selected["note"]
            winning_switch = selected["switch"]
            winning_tag = w_tag
            winning_query = selected["query"]
            winning_row_count = selected["row_count"]
            winning_proto = selected["setup_protocol"]
            cert_verdict = selected["cp"]["verdict"]
            cert_reason = selected["cp"]["reason_code"]
            oracle_mismatch = bool(selected["cp"]["oracle_mismatch"])
        else:
            recovered = False
            fixed_fp = False
            winning_op = None
            winning_note = ""
            winning_switch = ""
            winning_tag = base_tag
            winning_query = ""
            winning_row_count = tiny_rows if base_tag == "tiny" else full_rows
            winning_proto = "tiny_baseline" if base_tag == "tiny" else "fixed_substrate"
            cert_verdict = "REFUTED"
            cert_reason = "BUDGET_EXHAUSTED"
            oracle_mismatch = False

        rows.append({
            "bug_id": bug_id,
            "engine": engine,
            "buggy": buggy,
            "fixed": fixed,
            "target_switch": target_sw,
            "blocker_family": family,
            "baseline_diagnosis": base_diag,
            "default_blind": bool(spec.get("default_blind", False)),
            "default_blind_note": spec.get("default_blind_note", ""),
            "baseline_green": bool(base_ok_green),
            "recovered": bool(recovered),
            "fixed_false_positive": bool(fixed_fp),
            "winning_op": winning_op,
            "winning_note": winning_note,
            "winning_switch": winning_switch,
            "winning_setup_variant": winning_tag,
            "row_count": winning_row_count,
            "setup_protocol": winning_proto,
            "winning_query": winning_query,
            "certify_verdict": cert_verdict,
            "certify_reason": cert_reason,
            "oracle_mismatch": oracle_mismatch,
            "probes_used": len(attempts),
            "budget": budget,
            "attempts": attempts,
        })

    n = len(rows)
    rec_n = sum(1 for r in rows if r["recovered"])
    fp_n = sum(1 for r in rows if r["fixed_false_positive"])
    base_green_n = sum(1 for r in rows if r["baseline_green"])
    return {
        "study_role": "Controlled Harness-Failure Sensitivity",
        "primitives_source": "witness_repair_v4.py (ast_info, _isolate_sql, _lift_sql, _bind_sql, _next_scale, _combinations, collect_signals, ROW_FLOOR)",
        "rule_agnostic": True,
        "non_peeking_oracle": True,
        "budget": budget,
        "n_bugs": n,
        "baseline_green": base_green_n,
        "recovered": rec_n,
        "recovery_rate": round(rec_n / n, 6) if n else None,
        "fixed_false_positives": fp_n,
        "fixed_false_positive_rate": round(fp_n / n, 6) if n else None,
        "mean_probes": round(sum(r["probes_used"] for r in rows) / n, 3) if n else 0.0,
        "bugs": rows,
    }


def verify_new_bugs(specs=None):
    """Minimal live buggy/fixed pair for every Part-1 addition."""
    out = []
    for b in (NEW_BUGS if specs is None else specs):
        engine = b.get("engine", "mysql")
        q = b.get("verify_query") or b["query"]
        sw = b.get("verify_switch", "")
        buggy = run_cell(b["verify_buggy"], b["setup"], q, sw,
                         variant="new-buggy", engine=engine,
                         target_switch=b.get("target_switch", ""))
        fixed = run_cell(b["verify_fixed"], b["setup"], q, sw,
                         variant="new-fixed", engine=engine,
                         target_switch=b.get("target_switch", ""))
        expected = b["expected"]
        out.append({
            "bug_id": b["bug_id"],
            "engine": engine,
            "title": b["title"],
            "commit": b["commit"],
            "source_test": b["source_test"],
            "buggy": b["verify_buggy"],
            "fixed": b["verify_fixed"],
            "switch": sw,
            "expected": norm_rows(expected),
            "buggy_wrong": cell_detects(buggy, expected),
            "fixed_correct": bool(fixed.get("usable")) and rows_equal(
                fixed.get("rows"), expected),
            "cells": {
                "buggy": cell_brief(buggy, expected),
                "fixed": cell_brief(fixed, expected),
            },
        })
    return out





# ---------------------------------------------------------------------------
# Audits
# ---------------------------------------------------------------------------
def zero_llm_audit():
    with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
        src = fh.read()
    tree = ast.parse(src)
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    network_roots = {"requests", "urllib", "http", "socket", "openai",
                     "anthropic", "langchain", "transformers", "google",
                     "cohere", "mistralai", "ollama", "httpx", "aiohttp"}
    forbidden = sorted({i for i in imports
                        if i.split(".")[0].lower() in network_roots})
    return {
        "llm_calls": 0,
        "network_calls": 0,
        "model_endpoints": [],
        "api_keys": [],
        "imports": sorted(set(imports)),
        "forbidden_imports": forbidden,
        "method": ("docker exec + stock mysql/mariadb client; deterministic SQL; "
                   "no model SDK/endpoint, no HTTP client, no stochastic search"),
        "sql_provenance": ("official upstream mysql-test reproducers, the "
                           "Stage-1 manifest, and the exact switch states "
                           "reported in this file"),
    }


def db_hygiene_audit(cleanup, residual_containers=None):
    other = set()
    for sql in SQL_AUDIT:
        for m in re.finditer(r"\b(?:CREATE|DROP|USE)\s+DATABASE\s+"
                             r"(?:IF\s+(?:NOT\s+)?EXISTS\s+)?`?([A-Za-z0-9_]+)`?",
                             sql, re.I):
            if m.group(1) != DB:
                other.add(m.group(1))
    residual = {}
    for (engine, _version), cname in list(ACTIVE_CONTAINERS.items()):
        out, _err, _rc = _exec_container_sql(
            cname, engine, "SHOW DATABASES LIKE '%s';" % DB, audit=False)
        residual[cname] = bool(out.strip())
    res_c = list(residual_containers or [])
    return {
        "db_name": DB,
        "cell_count": CELL_COUNT,
        "databases_referenced": [DB],
        "other_databases_referenced": sorted(other),
        "cleanup": cleanup,
        "residual_database": residual,
        "residual_containers": res_c,
        "isolated": not any(residual.values()) and not other and not res_c,
    }


# ---------------------------------------------------------------------------
# Offline Selftest (zero Docker, zero network, zero disk writes)
# ---------------------------------------------------------------------------
def run_selftest(verbose=False):
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))
        if verbose:
            status = "PASS" if cond else "FAIL"
            print("[%s] %s%s" % (status, name, (": " + detail) if detail else ""))

    # 1. Zero-LLM & static AST audit
    z = zero_llm_audit()
    check("zero_llm_ast_audit", z["forbidden_imports"] == [],
          "forbidden=%s" % z["forbidden_imports"])

    # 2. Ephemeral container naming & zero legacy persistent container refs
    with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
        src = fh.read()
    tree = ast.parse(src)
    legacy_prefixes = tuple(
        "".join(parts)
        for parts in (
            ("o", "bs-"),
            ("h", "crb-"),
            ("fa", "hunt-"),
            ("mo", "zi-"),
            ("cross", "sql-"),
            ("b", "p-mysql"),
            ("b", "p-tmp-"),
            ("b", "p-clickhouse"),
        )
    )
    bad_literals = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.startswith(legacy_prefixes):
                bad_literals.append(node.value)
    cname_ok = (
        ephemeral_container_name("mysql", "8.0.32", "a1b2c3d4") == "paper-a-eval-mysql-8032-a1b2c3d4"
        and ephemeral_container_name("mariadb", "12.3.3", "a1b2c3d4") == "paper-a-eval-mdb-1233-a1b2c3d4"
        and image_for("mysql", "8.4.13") == "mysql:8.4"
        and image_for("mariadb", "12.3.3") == "mariadb:12.3.3"
    )
    check("ephemeral_naming_and_zero_legacy_containers",
          not bad_literals and cname_ok,
          "bad_literals=%s cname_ok=%s" % (bad_literals, cname_ok))

    # 3. MySQL vs. MariaDB SQL builder
    sql_my = _build_cell_sql("mysql", "CREATE TABLE t(a INT);", "SELECT * FROM t;")
    sql_md = _build_cell_sql("mariadb", "CREATE TABLE t(a INT);", "SELECT * FROM t;")
    sql_ok = (
        "EXPLAIN FORMAT=TREE SELECT * FROM t;" in sql_my
        and "EXPLAIN FORMAT=JSON SELECT * FROM t;" in sql_my
        and "EXPLAIN SELECT * FROM t;" in sql_md
        and "EXPLAIN FORMAT=JSON SELECT * FROM t;" in sql_md
        and "EXPLAIN FORMAT=TREE" not in sql_md
    )
    check("mysql_vs_mariadb_sql_builder", sql_ok, "mariadb skips FORMAT=TREE")

    # 4. Normalization & marker parsing
    norm_ok = (
        norm_rows([("NULL", "1.00", "007")]) == [(None, "1", "7")]
        and rows_equal([("1.0", "a"), ("2", "b")], [("2", "b"), ("1", "a")])
        and norm_plan_tree("-> Scan (cost=12.3 rows=4)") == "-> Scan"
        and norm_plan_json('{"query_block":{"cost_info":{"query_cost":"1.5"},"table":"t1"}}')
        == '{"query_block":{"table":"t1"}}'
        and norm_trace('{"steps":[{"time":12,"pass":"dm"}]}') == '{"steps":[{"pass":"dm"}]}'
    )
    sample_lines = [
        "%s\tderived_merge=on" % SWITCH_MARK,
        ROWS_MARK,
        "1\tNULL",
        "%s\t{\"trace\":1}" % TRACE_MARK,
        TREE_MARK,
        "-> Table scan",
        JSON_MARK,
        "{\"ok\":true}",
    ]
    sec_ok = (
        _section_prefixed(sample_lines, SWITCH_MARK, ROWS_MARK) == "derived_merge=on"
        and _section(sample_lines, ROWS_MARK, TRACE_MARK) == ["1\tNULL"]
        and _section_prefixed(sample_lines, TRACE_MARK, TREE_MARK) == "{\"trace\":1}"
        and _section(sample_lines, TREE_MARK, JSON_MARK) == ["-> Table scan"]
        and _section(sample_lines, JSON_MARK, None) == ["{\"ok\":true}"]
    )
    check("normalization_and_marker_parsing", norm_ok and sec_ok,
          "norm=%s sec=%s" % (norm_ok, sec_ok))

    # 5. Role A: analyze_signals, certify_pass_single_release, and surface invariance
    sig_dw_rej = analyze_signals(
        {
            "switch": "duplicateweedout=on",
            "trace": json.dumps({
                "steps": [{
                    "join_optimization": {
                        "steps": [{
                            "considered_execution_plans": [{
                                "semijoin_strategy_choice": [
                                    {"strategy": "MaterializeScan", "chosen": True},
                                    {"strategy": "DuplicatesWeedout", "chosen": False},
                                ],
                                "final_semijoin_strategy": "MaterializeScan",
                            }]
                        }]
                    }
                }]
            }),
            "plan_tree": "-> Materialize",
            "plan_json": "",
        },
        target_switch="duplicateweedout",
    )
    sig_dw_app = analyze_signals(
        {
            "switch": "duplicateweedout=on",
            "trace": json.dumps({
                "semijoin_strategy_choice": [{"strategy": "DuplicatesWeedout", "chosen": True}],
                "final_semijoin_strategy": "DuplicatesWeedout",
            }),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="duplicateweedout",
    )
    sig_dcp_rej = analyze_signals(
        {
            "switch": "derived_condition_pushdown=on",
            "trace": '"condition_pushdown_to_derived": {"condition_to_push": "x > 1", "pushdown_to_query_blocks": []}',
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="derived_condition_pushdown",
    )
    sig_imu_app = analyze_signals(
        {
            "switch": "index_merge_union=on",
            "trace": json.dumps({"analyzing_index_merge_union": [{"use_roworder_union": True}]}),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="index_merge_union",
    )
    sig_imu_rej = analyze_signals(
        {
            "switch": "index_merge_union=off",
            "trace": json.dumps({
                "analyzing_index_merge_union": [{"indexes_to_merge": [{"chosen": False}]}],
                "chosen_range_access_summary": {"range_access_plan": {"type": "index_merge"}},
            }),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="index_merge_union",
    )
    sig_hg_app = analyze_signals(
        {
            "switch": "hypergraph_optimizer=on",
            "trace": json.dumps({"join_optimizer": ["Constructed hypergraph:", "Final cost is 1.9."]}),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="hypergraph_optimizer",
    )
    sig_hg_abs = analyze_signals(
        {
            "switch": "hypergraph_optimizer=off",
            "trace": json.dumps({"steps": [{"join_optimization": {"steps": []}}]}),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="hypergraph_optimizer",
    )
    sig_hso_app = analyze_signals(
        {
            "switch": "hash_set_operations=on",
            "trace": json.dumps({"join_execution": {"steps": [{"de-duplicate with hash table": {"steps": []}}]}}),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="hash_set_operations",
    )
    sig_hso_rej = analyze_signals(
        {
            "switch": "hash_set_operations=off",
            "trace": json.dumps({"join_execution": {"steps": [{"de-duplicate with index": {"steps": []}}]}}),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="hash_set_operations",
    )
    sig_view_app = analyze_signals(
        {
            "switch": "derived_merge=on",
            "trace": json.dumps({"view": {"table": "`v1`", "select#": 4, "merged": True}}),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="derived_merge",
    )
    sig_dm_partial = analyze_signals(
        {
            "switch": "derived_merge=on",
            "query": "SELECT COALESCE(ttt.b, t.d) FROM t LEFT JOIN (SELECT 1 AS b FROM (SELECT 1) AS tt WHERE FALSE) AS ttt ON TRUE;",
            "trace": json.dumps({"steps": [
                {"derived": {"table": "`tt`", "materialized": True}},
                {"derived": {"table": "`ttt`", "algorithm": "merged", "merged": True}},
            ]}),
            "plan_tree": "",
            "plan_json": "",
        },
        target_switch="derived_merge",
    )
    sig_parse_ok = (
        sig_dw_rej["status"] == "REJECTED"
        and not sig_dw_rej["target_applied"]
        and sig_dw_rej["target_rejected"]
        and "materialization" in sig_dw_rej["competing"]
        and sig_dw_app["status"] == "APPLIED"
        and sig_dw_app["target_applied"]
        and sig_dcp_rej["status"] == "REJECTED"
        and not sig_dcp_rej["target_applied"]
        and sig_imu_app["status"] == "APPLIED"
        and sig_imu_rej["status"] == "REJECTED"
        and sig_hg_app["status"] == "APPLIED"
        and sig_hg_abs["status"] == "ABSENT"
        and sig_hso_app["status"] == "APPLIED"
        and sig_hso_rej["status"] == "REJECTED"
        and sig_view_app["status"] == "APPLIED"
        and sig_view_app["target_applied"]
        and sig_dm_partial["status"] == "APPLIED"
        and sig_dm_partial["target_applied"]
    )

    c_on = {"usable": True, "trace_available": True, "trace_hash": "t1", "rows": [("1",)],
            "signals": {"target": "derived_merge", "status": "APPLIED", "target_seen": True,
                        "target_applied": True, "competing": [], "isolated": True, "wrapper_hijack": False}}
    c_off_clean = {"usable": True, "trace_available": True, "trace_hash": "t2", "rows": [("1",)],
                   "signals": {"target": "derived_merge", "status": "REJECTED", "target_seen": True,
                               "target_applied": False, "competing": [], "isolated": True}}
    c_off_diff = {"usable": True, "trace_available": True, "trace_hash": "t2", "rows": [("2",)],
                  "signals": {"target": "derived_merge", "status": "REJECTED", "target_seen": True,
                              "target_applied": False, "competing": [], "isolated": True}}
    c_off_empty = {"usable": True, "trace_available": True, "trace_hash": "t2", "rows": [],
                   "signals": {"target": "derived_merge", "status": "REJECTED", "target_seen": True,
                               "target_applied": False, "competing": [], "isolated": True}}
    c_zero = {"usable": True, "trace_available": True, "trace_hash": "t1", "rows": [],
              "signals": {"target": "derived_merge", "status": "APPLIED", "target_seen": True,
                          "target_applied": True, "competing": [], "isolated": True}}
    c_inert = {"usable": True, "trace_available": True, "trace_hash": "t1", "rows": [("1",)],
               "signals": {"target": "derived_merge", "status": "APPLIED", "target_seen": True,
                           "target_applied": True, "competing": [], "isolated": True}}
    c_preempt = {"usable": True, "trace_available": True, "trace_hash": "t1", "rows": [("1",)],
                 "signals": {"target": "duplicateweedout", "status": "REJECTED", "target_seen": True,
                             "target_applied": False, "competing": ["materialization"], "isolated": True}}
    c_blocked = {"usable": True, "trace_available": True, "trace_hash": "t1", "rows": [("1",)],
                 "signals": {"target": "derived_merge", "status": "ABSENT", "target_seen": False,
                             "target_applied": False, "competing": [], "isolated": True}}
    c_drift = {"usable": True, "switch_readback_ok": False, "trace_available": True, "rows": [("1",)]}
    c_unavail = {"usable": False, "switch_unavailable": True, "rows": []}
    c_notrace = {"usable": True, "trace_available": False, "rows": [("1",)], "signals": {}}

    cp_cert = certify_pass_single_release(c_on, c_off_clean, True, "derived_merge")
    cp_mismatch = certify_pass_single_release(c_on, c_off_diff, True, "derived_merge")
    cp_mismatch_zero = certify_pass_single_release(c_on, c_off_empty, True, "derived_merge")
    cp_zero_zero = certify_pass_single_release(c_zero, c_zero, True, "derived_merge")
    cp_nosw = certify_pass_single_release(c_on, c_off_clean, False, "")
    cp_drift = certify_pass_single_release(c_drift, c_off_clean, True, "derived_merge")
    cp_unavail = certify_pass_single_release(c_on, c_unavail, True, "derived_merge")
    cp_notrace = certify_pass_single_release(c_on, c_notrace, True, "derived_merge")
    cp_preempt = certify_pass_single_release(c_preempt, c_preempt, True, "duplicateweedout")
    cp_inert = certify_pass_single_release(c_on, c_inert, True, "derived_merge")
    cp_blocked = certify_pass_single_release(c_blocked, c_blocked, True, "derived_merge")

    pi_same = measure_plan_invariance(
        {"plan_available": True, "plan_tree_hash": "a", "plan_json_hash": "b"},
        {"plan_available": True, "plan_tree_hash": "a", "plan_json_hash": "b"},
    )
    pi_diff = measure_plan_invariance(
        {"plan_available": True, "plan_tree_hash": "a", "plan_json_hash": "b"},
        {"plan_available": True, "plan_tree_hash": "c", "plan_json_hash": "b"},
    )
    ti_same = measure_trace_invariance(
        {"trace_available": True, "trace_hash": "x"},
        {"trace_available": True, "trace_hash": "x"},
    )
    ti_diff = measure_trace_invariance(
        {"trace_available": True, "trace_hash": "x"},
        {"trace_available": True, "trace_hash": "y"},
    )
    surf_no_verdict = all(
        "verdict" not in d
        and not any(v in ("CERTIFIED", "REFUTED", "ABSTAIN") for v in d.values())
        for d in (pi_same, pi_diff, ti_same, ti_diff)
    )

    verdicts_ok = (
        sig_parse_ok
        and cp_cert["verdict"] == "CERTIFIED" and cp_cert["reason_code"] == "DIRECT_WITNESS"
        and not cp_cert["oracle_mismatch"]
        and cp_mismatch["verdict"] == "ABSTAIN" and cp_mismatch["reason_code"] == "DEGENERATE"
        and cp_mismatch["oracle_mismatch"] is True
        and cp_mismatch_zero["verdict"] == "REFUTED" and cp_mismatch_zero["reason_code"] == "DEGENERATE"
        and cp_mismatch_zero["oracle_mismatch"] is True
        and cp_zero_zero["verdict"] == "ABSTAIN" and cp_zero_zero["reason_code"] == "DEGENERATE"
        and cp_zero_zero["vacuous_zero_eq_zero"] is True and not cp_zero_zero["oracle_mismatch"]
        and cp_nosw["verdict"] == "ABSTAIN" and cp_nosw["reason_code"] == "NO_SURFACE"
        and cp_drift["verdict"] == "ABSTAIN" and cp_drift["reason_code"] == "EPOCH_DRIFT"
        and cp_unavail["verdict"] == "ABSTAIN" and cp_unavail["reason_code"] == "SWITCH_UNAVAILABLE"
        and cp_notrace["verdict"] == "ABSTAIN" and cp_notrace["reason_code"] == "NO_SURFACE"
        and cp_preempt["verdict"] == "REFUTED" and cp_preempt["reason_code"] == "PREEMPTED"
        and cp_inert["verdict"] == "REFUTED" and cp_inert["reason_code"] == "BLOCKED"
        and cp_blocked["verdict"] == "REFUTED" and cp_blocked["reason_code"] == "BLOCKED"
        and pi_same["plan_identical"] is True
        and pi_diff["plan_identical"] is False
        and ti_same["trace_identical"] is True
        and ti_diff["trace_identical"] is False
        and surf_no_verdict
    )
    check("role_a_certify_pass_and_surface_invariance", verdicts_ok,
          "sig_parse=%s surf_no_verdict=%s" % (sig_parse_ok, surf_no_verdict))

    # 6. Role B-1 / Role B-2 disjointness, value-sound row_count & zero label-leakage taxonomy
    b1_ids = {s["bug_id"] for s in ROLE_B1_SPECS}
    b2_ids = {s["bug_id"] for s in ROLE_B2_SPECS}
    b2_map = {s["bug_id"]: s for s in ROLE_B2_SPECS}
    b1_map = {s["bug_id"]: s for s in ROLE_B1_SPECS}
    disjoint_ok = (b1_ids.isdisjoint(b2_ids) and "Bug#32424884" in b1_ids and len(b1_ids) >= 5)

    # Verify analyze_signals prioritizes explicit target_switch over cell["switch"]
    sig_35634714 = analyze_signals(
        {
            "switch": "derived_merge=off",
            "trace": '"condition_pushdown_to_derived": {"condition_to_push": "(dt3.f1 is not null)", "pushed_where_condition": "(dt3.f1 is not null)"}',
            "plan_tree": "-> Materialize",
            "plan_json": "",
        },
        target_switch="derived_condition_pushdown",
    )
    sig_36918913 = analyze_signals(
        {
            "switch": "",
            "trace": '"semijoin_strategy_choice": [{"strategy": "FirstMatch"}]',
            "plan_tree": "-> Nested loop semijoin (FirstMatch)\n-> Materialize",
            "plan_json": "",
        },
        target_switch="semijoin",
    )
    sig_priority_ok = (
        sig_35634714["target"] == "derived_condition_pushdown"
        and "materialization" in sig_35634714["competing"]
        and sig_36918913["target"] == "semijoin"
        and sig_36918913["target_seen"]
        and sig_36918913["target_applied"]
    )

    cell_35634714 = {"usable": True, "rows": [], "signals": sig_35634714}
    cell_36918913 = {
        "usable": True,
        "rows": norm_rows(b2_map["Bug#36918913"]["expected"]),
        "signals": sig_36918913,
    }
    cell_34060289 = {
        "usable": True,
        "rows": norm_rows(b2_map["Bug#34060289"]["expected"]),
        "query": "WITH w AS (%s) SELECT * FROM w;" % _q(b2_map["Bug#34060289"]["query"]),
        "signals": {},
    }
    diag_35634714, reason_35634714 = _diagnose_b2(b2_map["Bug#35634714"], cell_35634714, [])
    cell_contam = {"usable": True, "rows": norm_rows(b2_map["Bug#35211828"]["expected"]), "signals": {}}
    diag_35211828, _ = _diagnose_b2(b2_map["Bug#35211828"], cell_contam, b2_map["Bug#35211828"]["expected"])
    diag_38191248, _ = _diagnose_b2(
        b2_map["Bug#38191248"],
        {"usable": True, "rows": norm_rows(b2_map["Bug#38191248"]["expected"]), "signals": {}},
        b2_map["Bug#38191248"]["expected"],
    )
    diag_33971286, _ = _diagnose_b2(
        b2_map["Bug#33971286"],
        {"usable": True, "rows": norm_rows(b2_map["Bug#33971286"]["expected"]), "signals": {}},
        b2_map["Bug#33971286"]["expected"],
    )
    diag_32113029, _ = _diagnose_b2(
        b2_map["Bug#32113029"],
        {"usable": True, "rows": norm_rows(b2_map["Bug#32113029"]["expected"]),
         "signals": {"target": "derived_merge", "target_seen": True, "target_applied": True, "competing": []}},
        b2_map["Bug#32113029"]["expected"],
    )
    diag_36918913, _ = _diagnose_b2(
        b2_map["Bug#36918913"], cell_36918913, b2_map["Bug#36918913"]["expected"],
    )
    diag_34060289, _ = _diagnose_b2(
        b2_map["Bug#34060289"], cell_34060289, b2_map["Bug#34060289"]["expected"],
    )
    diag_33952115, _ = _diagnose_b2(
        b2_map["Bug#33952115"],
        {"usable": True, "rows": norm_rows(b2_map["Bug#33952115"]["expected_tiny"]),
         "setup": b2_map["Bug#33952115"]["setup_tiny"], "signals": {}},
        b2_map["Bug#33952115"]["expected_tiny"],
    )
    diag_36584358, _ = _diagnose_b2(
        b2_map["Bug#36584358"],
        {"usable": True, "rows": norm_rows(b2_map["Bug#36584358"]["expected_tiny"]),
         "setup": b2_map["Bug#36584358"]["setup_tiny"], "signals": {}},
        b2_map["Bug#36584358"]["expected_tiny"],
    )

    # Zero label-leakage: overwrite spec["blocker_family"]="masked" (and non-empty repair_switch
    # for contamination) and verify identical diagnoses for all 9 Role B-2 cases.
    synth_b2_cases = [
        ("Bug#35634714", cell_35634714, []),
        ("Bug#35211828", cell_contam, b2_map["Bug#35211828"]["expected"]),
        ("Bug#38191248", {"usable": True, "rows": norm_rows(b2_map["Bug#38191248"]["expected"]), "signals": {}}, b2_map["Bug#38191248"]["expected"]),
        ("Bug#33971286", {"usable": True, "rows": norm_rows(b2_map["Bug#33971286"]["expected"]), "signals": {}}, b2_map["Bug#33971286"]["expected"]),
        ("Bug#32113029", {"usable": True, "rows": norm_rows(b2_map["Bug#32113029"]["expected"]), "signals": {"target": "derived_merge", "target_seen": True, "target_applied": True, "competing": []}}, b2_map["Bug#32113029"]["expected"]),
        ("Bug#36918913", cell_36918913, b2_map["Bug#36918913"]["expected"]),
        ("Bug#34060289", cell_34060289, b2_map["Bug#34060289"]["expected"]),
        ("Bug#33952115", {"usable": True, "rows": norm_rows(b2_map["Bug#33952115"]["expected_tiny"]), "setup": b2_map["Bug#33952115"]["setup_tiny"], "signals": {}}, b2_map["Bug#33952115"]["expected_tiny"]),
        ("Bug#36584358", {"usable": True, "rows": norm_rows(b2_map["Bug#36584358"]["expected_tiny"]), "setup": b2_map["Bug#36584358"]["setup_tiny"], "signals": {}}, b2_map["Bug#36584358"]["expected_tiny"]),
    ]
    no_leak_ok = True
    for bid, bcell, bexp in synth_b2_cases:
        orig_res = _diagnose_b2(b2_map[bid], bcell, bexp)
        masked_spec = dict(b2_map[bid], blocker_family="masked")
        if b2_map[bid]["blocker_family"] == "inherited_session_contamination":
            masked_spec["repair_switch"] = b2_map[bid]["target_switch"] + "=on"
        masked_res = _diagnose_b2(masked_spec, bcell, bexp)
        if orig_res != masked_res:
            no_leak_ok = False

    row_count_ok = True
    if "Bug#34554755" in b1_map:
        rc_spec = b1_map["Bug#34554755"]
        def _stub_cell(rows):
            return {
                "version": "8.0.32", "container": "stub", "variant": "stub",
                "switch": "", "rows": rows, "usable": True,
                "switch_unavailable": False, "error": "",
                "plan_tree_hash": "0", "plan_json_hash": "0", "trace_hash": "0",
            }
        rc_valid = _stub_cell([("-2007570000",)] * 3 + [("2007570000",)] * 3)
        rc_wrong_6 = _stub_cell([("1",), ("2",), ("3",), ("4",), ("5",), ("6",)])
        rc_wrong_10 = _stub_cell([("-2007570000",)] * 5 + [("2007570000",)] * 5)
        row_count_ok = (
            rc_spec["expected"] == [
                ["-2007570000"], ["-2007570000"], ["-2007570000"],
                ["2007570000"], ["2007570000"], ["2007570000"],
            ]
            and not cell_detects_b1(rc_valid, rc_spec)
            and cell_detects_b1(rc_wrong_6, rc_spec)
            and cell_detects_b1(rc_wrong_10, rc_spec)
            and cell_matches_b1_fixed(rc_valid, rc_spec, reference_cell=rc_valid)
            and not cell_matches_b1_fixed(rc_wrong_6, rc_spec, reference_cell=rc_wrong_6)
            and not cell_brief(rc_valid, rc_spec["expected"])["detected"]
            and cell_brief(rc_wrong_10, rc_spec["expected"])["detected"]
        )
    all_diags = {
        diag_35634714, diag_35211828, diag_38191248, diag_33971286,
        diag_32113029, diag_36918913, diag_34060289, diag_33952115, diag_36584358,
    }
    intercept_all = all(
        d in ("PREEMPTED", "BLOCKED", "DEGENERATE", "INHERITED_SESSION_CONTAMINATION")
        for d in all_diags
    )
    tax_ok = (
        disjoint_ok
        and sig_priority_ok
        and no_leak_ok
        and row_count_ok
        and b2_map["Bug#35634714"]["baseline_switch"] == "derived_merge=off"
        and b2_map["Bug#35634714"]["blocker_family"] == "cross_switch_preemption"
        and diag_35634714 == "PREEMPTED"
        and "target pass is off" not in reason_35634714
        and "derived_condition_pushdown" in reason_35634714
        and all(b2_map[k]["blocker_family"] == "inherited_session_contamination"
                for k in ("Bug#35211828", "Bug#38191248", "Bug#33971286"))
        and diag_35211828 == "INHERITED_SESSION_CONTAMINATION"
        and diag_38191248 == "INHERITED_SESSION_CONTAMINATION"
        and diag_33971286 == "INHERITED_SESSION_CONTAMINATION"
        and b2_map["Bug#32113029"]["blocker_family"] == "active_pass_preemption"
        and b2_map["Bug#36918913"]["blocker_family"] == "active_pass_preemption"
        and diag_32113029 == "PREEMPTED"
        and diag_36918913 == "PREEMPTED"
        and diag_34060289 == "PREEMPTED"
        and diag_33952115 == "DEGENERATE"
        and diag_36584358 == "DEGENERATE"
        and intercept_all
        and "inherited_preemption" not in {s["blocker_family"] for s in ROLE_B2_SPECS}
        and b2_map["Bug#33971286"]["repair_switch"] == "firstmatch=off"
        and b2_map["Bug#32113029"]["default_blind"] is True
        and b2_map["Bug#36918913"]["default_blind"] is True
        and all(not b2_map[k]["default_blind"] for k in b2_map if k not in ("Bug#32113029", "Bug#36918913"))
        and _diagnose_b2_nonpeeking(b2_map["Bug#35634714"], cell_35634714)[0] == "PREEMPTED"
        and _diagnose_b2_nonpeeking(b2_map["Bug#33952115"], {"setup": b2_map["Bug#33952115"]["setup_tiny"], "signals": {}})[0] == "DEGENERATE"
    )
    check("role_b1_b2_disjointness_and_taxonomy", tax_ok,
          "b1=%d b2=%d diags=%s sig_ok=%s no_leak=%s rc_ok=%s" % (
              len(b1_ids), len(b2_ids), sorted(all_diags),
              sig_priority_ok, no_leak_ok, row_count_ok))

    # 7. Unified B-2 candidate ordering, dynamic SubstrateScale, & non-peeking verify_b2_unified
    s_3563 = b2_map["Bug#35634714"]
    cand_3563 = _b2_unified_candidates(
        "full", s_3563["query"], _parse_switch_dict(s_3563["baseline_switch"]),
        cell_35634714, wr.ast_info(s_3563["query"], "mysql"),
        wr.collect_signals({}), 1,
    )
    s_3406 = b2_map["Bug#34060289"]
    q_3406_wrap = "WITH w AS (%s) SELECT * FROM w;" % _q(s_3406["query"])
    cand_3406 = _b2_unified_candidates(
        "full", q_3406_wrap, {}, {"signals": {}},
        wr.ast_info(q_3406_wrap, "mysql"), wr.collect_signals({}), 2,
    )
    s_3395 = b2_map["Bug#33952115"]
    cand_3395 = _b2_unified_candidates(
        "tiny", s_3395["query"], {}, {"signals": {}},
        wr.ast_info(s_3395["query"], "mysql"), wr.collect_signals({}),
        _count_insert_rows(s_3395["setup_tiny"]),
    )
    sc3395_sql_4, sc3395_exp_4, sc3395_n_4 = _build_scaled_setup(s_3395, 4)
    sc3395_sql_16, sc3395_exp_16, sc3395_n_16 = _build_scaled_setup(s_3395, 16)
    s_3658 = b2_map["Bug#36584358"]
    sc3658_sql_4, sc3658_exp_4, sc3658_n_4 = _build_scaled_setup(s_3658, 4)
    sc3658_sql_16, sc3658_exp_16, sc3658_n_16 = _build_scaled_setup(s_3658, 16)

    scale_ok = (
        sc3395_n_4 == 4 and _count_insert_rows(sc3395_sql_4) == 4 and sc3395_exp_4 == [["0"]]
        and sc3395_n_16 == 16 and _count_insert_rows(sc3395_sql_16) == 16 and sc3395_exp_16 == [["0"]]
        and sc3658_n_4 == 4 and _count_insert_rows(sc3658_sql_4) == 4 and sc3658_exp_4 == [["1"], ["2"]]
        and sc3658_n_16 == 16 and _count_insert_rows(sc3658_sql_16) == 16
        and sc3658_exp_16 == [[str(i)] for i in range(1, 9)]
    )

    # Offline mock test proving verify_b2_unified never touches `fixed` during search
    # and independently detects fixed-release false positives post-selection.
    mock_calls = []
    orig_run_cell = globals()["run_cell"]

    def _mock_run_cell(version, setup, query, switch="", extra_sql="",
                       want_plan=True, want_trace=True, variant="",
                       engine="mysql", target_switch=""):
        mock_calls.append((version, variant, switch))
        is_on = ("%s=on" % target_switch) in (switch or "")
        is_fixed = (version == s_3395["fixed"])
        n_rows_in = _count_insert_rows(setup)
        if is_fixed:
            # Deliberately return wrong rows on fixed when testing independent FP
            rows_val = [("99",)] if variant == "b2-uni-fixed-off" and is_on is False else [("0",)]
            if variant == "b2-uni-fixed-off":
                rows_val = [("99",)]
        else:
            if n_rows_in >= 16 and is_on:
                rows_val = [("8",)]
            else:
                rows_val = [("0",)]
        sig_dict = {
            "target": target_switch,
            "status": "APPLIED" if is_on else "ABSENT",
            "target_seen": is_on,
            "target_applied": is_on,
            "target_rejected": False,
            "competing": [],
            "isolated": True,
            "wrapper_hijack": False,
        }
        return {
            "engine": engine, "version": version, "container": "mock",
            "variant": variant, "switch": switch, "target_switch": target_switch,
            "rows": rows_val, "usable": True, "switch_unavailable": False,
            "switch_readback_ok": True, "error": "", "trace_available": True,
            "trace_hash": "on" if is_on else "off", "plan_available": True,
            "plan_tree_hash": "p", "plan_json_hash": "p", "signals": sig_dict,
        }

    nonpeeking_ok = False
    try:
        globals()["run_cell"] = _mock_run_cell
        mock_res = verify_b2_unified([s_3395], budget=4)
        m_bug = mock_res["bugs"][0]
        fixed_indices = [i for i, c in enumerate(mock_calls) if c[0] == s_3395["fixed"]]
        buggy_indices = [i for i, c in enumerate(mock_calls) if c[0] == s_3395["buggy"]]
        nonpeeking_ok = (
            m_bug["recovered"] is True
            and m_bug["winning_op"] == "SubstrateScale"
            and m_bug["winning_setup_variant"] == "scale_16"
            and m_bug["row_count"] == 16
            and m_bug["setup_protocol"] == "dynamic_geometric_scaling"
            and m_bug["probes_used"] == 2
            and m_bug["fixed_false_positive"] is True
            and bool(fixed_indices) and bool(buggy_indices)
            and min(fixed_indices) > max(buggy_indices)
        )
    finally:
        globals()["run_cell"] = orig_run_cell

    uni_ok = (
        bool(cand_3563) and cand_3563[0][0] == "DePreempt" and cand_3563[0][4] == "restore:derived_merge"
        and bool(cand_3406) and cand_3406[0][0] == "IsolateWrapper"
        and bool(cand_3395) and cand_3395[0][0] == "SubstrateScale"
        and cand_3395[0][1] == "scale_4" and cand_3395[1][0] == "SubstrateScale" and cand_3395[1][1] == "scale_16"
        and scale_ok
        and nonpeeking_ok
    )
    check("unified_b2_candidate_ordering_and_nonpeeking", uni_ok,
          "first=(%s, %s, %s) scale_ok=%s nonpeeking_ok=%s" % (
              cand_3563[0][4], cand_3406[0][0], cand_3395[0][1], scale_ok, nonpeeking_ok))

    # 8. DB hygiene isolation audit logic
    saved_audit = list(SQL_AUDIT)
    try:
        SQL_AUDIT.append("CREATE DATABASE foreign_leak_db;")
        hyg = db_hygiene_audit({})
    finally:
        SQL_AUDIT[:] = saved_audit
    hyg_ok = (
        not hyg["isolated"]
        and "foreign_leak_db" in hyg["other_databases_referenced"]
    )
    check("db_hygiene_isolation_audit", hyg_ok,
          "foreign_detected=%s" % (not hyg["isolated"],))

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print("selftest: %d checks, %d failures" % (total, total - passed))
    return 0 if passed == total else 1


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true",
                        help="run offline deterministic selftests (no Docker)")
    parser.add_argument("--verbose", action="store_true",
                        help="print per-check selftest details")
    parser.add_argument("--role", choices=["all", "a", "b1", "b2"],
                        default="all")
    parser.add_argument("--bug", default=None,
                        help="optional bug id filter, e.g. 36584358")
    parser.add_argument("--verify-b2", action="store_true",
                        help="run only the unified WitnessRepair-v4 Role B-2 check and print report")
    parser.add_argument("--out", default=None,
                        help="output JSON path (default: out/bug_recovery_results.json)")
    parser.add_argument("--no-write", action="store_true",
                        help="do not write output JSON file")
    parser.add_argument("--smoke-prefix", default="paper-a-eval-",
                        help="ephemeral container prefix (e.g. paper-a-smoke-)")
    args = parser.parse_args(argv)

    global SMOKE_PREFIX
    SMOKE_PREFIX = args.smoke_prefix

    if args.selftest:
        return run_selftest(verbose=args.verbose)

    def filtered(specs):
        if not args.bug:
            return specs
        return [s for s in specs if bug_num(s["bug_id"]) == args.bug]

    if args.verify_b2:
        started = time.time()
        cleanup = {}
        uni = {}
        try:
            b2_specs = filtered(ROLE_B2_SPECS) if args.bug else ROLE_B2_SPECS
            uni = verify_b2_unified(b2_specs)
            uni["runtime_seconds"] = round(time.time() - started, 3)
        finally:
            try:
                for (engine, _version), cname in list(ACTIVE_CONTAINERS.items()):
                    _out, err, _rc = _exec_container_sql(
                        cname, engine, "DROP DATABASE IF EXISTS %s;" % DB, audit=False)
                    cleanup[cname] = "dropped" if "ERROR" not in err else err[:300]
                hyg = db_hygiene_audit(cleanup)
            finally:
                c_res = cleanup_containers()
            hyg["ephemeral_containers_removed"] = c_res["removed"]
            hyg["residual_containers"] = c_res["residual_containers"]
            hyg["isolated"] = bool(hyg.get("isolated")) and not c_res["residual_containers"]
            uni["db_hygiene"] = hyg
        print("=" * 78)
        print("Role B-2 Unified Verification via witness_repair_v4 primitives (B=%d)" % uni["budget"])
        print("=" * 78)
        for r in uni["bugs"]:
            print("  %-14s %-30s base_green=%-5s rec=%-5s fp=%-5s probes=%d op=%s (%s)" % (
                r["bug_id"], r["blocker_family"], r["baseline_green"], r["recovered"],
                r["fixed_false_positive"], r["probes_used"], r["winning_op"], r["winning_note"]))
        print("-" * 78)
        print("Summary: %d/%d recovered (%.1f%%), fixed FP=%d/%d, mean_probes=%.2f, isolated=%s" % (
            uni["recovered"], uni["n_bugs"], 100.0 * (uni["recovery_rate"] or 0),
            uni["fixed_false_positives"], uni["n_bugs"], uni["mean_probes"],
            uni["db_hygiene"].get("isolated")))
        print("=" * 78)
        ok = (uni["recovered"] == uni["n_bugs"] and uni["fixed_false_positives"] == 0
              and uni["db_hygiene"].get("isolated"))
        return 0 if ok else 1

    started = time.time()
    cleanup = {}
    engines_present = sorted({
        ("MariaDB" if (s.get("engine", "mysql") == "mariadb") else "MySQL")
        for s in (ROLE_A_SPECS + ROLE_B1_SPECS + ROLE_B2_SPECS + NEW_BUGS)
    })

    result = {
        "schema_version": "1.0",
        "artifact": "Paper A v4 Drift #2 bug-recovery evaluation",
        "generated": datetime.date.today().isoformat(),
        "zero_llm": zero_llm_audit(),
        "method": {
            "engines": engines_present,
            "transport": "docker exec + stock mysql/mariadb client on ephemeral paper-a-eval-* containers",
            "isolated_db": DB,
            "fresh_session_per_arm": True,
            "normalization": ("rows: NULL/decimal canonicalization; plans: "
                              "cost/rows stripped, TREE/tabular+JSON; traces: volatile "
                              "numeric fields stripped"),
        },
    }

    try:
        if args.role == "all":
            new_specs = filtered(NEW_BUGS)
            result["part1_new_bugs"] = {
                "target": "+3 to +5",
                "found": len(NEW_BUGS),
                "target_met": len(NEW_BUGS) >= 3,
                "pool_total": int(MANIFEST["summary"]["live_reproduced_total"]) +
                              len(NEW_BUGS),
                "bugs": NEW_BUGS,
                "live_evidence": verify_new_bugs(new_specs),
            }
        result["role_b1_screening"] = ROLE_B1_SCREENING

        if args.role in ("all", "a"):
            result["role_a"] = role_a(filtered(ROLE_A_SPECS))
        if args.role in ("all", "b1"):
            result["role_b1"] = role_b1(filtered(ROLE_B1_SPECS))
        if args.role in ("all", "b2"):
            result["role_b2"] = role_b2(filtered(ROLE_B2_SPECS))
            sweep = blocker_sweep(filtered(ROLE_B2_SPECS))
            result["role_b2"]["blocker_family_sweep"] = sweep
            valid_sweep = [x for x in sweep if x["applicable"]]
            result["role_b2"]["blocker_family_sweep_summary"] = {
                "tested": len(sweep),
                "applicable": len(valid_sweep),
                "inapplicable": len(sweep) - len(valid_sweep),
                "hidden": sum(1 for x in valid_sweep if x["hidden"]),
                "did_not_hide": sum(1 for x in valid_sweep if not x["hidden"]),
                "primary_wrapper_case": "Bug#34060289 (included in the B-2 table, not the sweep)",
            }
            result["role_b2_unified_check"] = verify_b2_unified(filtered(ROLE_B2_SPECS))

        result["runtime_seconds"] = round(time.time() - started, 3)
    finally:
        hyg = None
        c_res = {"removed": {}, "residual_containers": []}
        try:
            for (engine, _version), cname in list(ACTIVE_CONTAINERS.items()):
                _out, err, _rc = _exec_container_sql(
                    cname, engine, "DROP DATABASE IF EXISTS %s;" % DB, audit=False)
                cleanup[cname] = "dropped" if "ERROR" not in err else err[:300]
            hyg = db_hygiene_audit(cleanup)
        except Exception as exc:
            hyg = {"error": str(exc), "cleanup": cleanup}
        finally:
            c_res = cleanup_containers()
        if isinstance(hyg, dict):
            hyg["ephemeral_containers_removed"] = c_res["removed"]
            hyg["residual_containers"] = c_res["residual_containers"]
            if "isolated" in hyg:
                hyg["isolated"] = bool(hyg["isolated"]) and not c_res["residual_containers"]
        result["db_hygiene"] = hyg

    out_path = args.out or OUT_PATH
    if not args.no_write:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1, ensure_ascii=False, sort_keys=True)

    # Console summary
    print("=" * 78)
    print("Drift #2 evaluation  (zero LLM, isolated DB %s)" % DB)
    print("=" * 78)
    if "part1_new_bugs" in result:
        p = result["part1_new_bugs"]
        print("Part 1: %d new live bugs (target %s), pool=%d" %
              (p["found"], p["target"], p["pool_total"]))
    if "role_a" in result:
        cp = result["role_a"]["certify_pass"]["summary"]
        si = result["role_a"]["surface_invariance"]["summary"]
        print("Role A CertifyPass: %d bugs (%d release evals); "
              "buggy=%s (mismatches=%d); fixed=%s (mismatches=%d)" % (
                  cp["n_bugs"], cp["n_release_evaluations"],
                  cp["buggy_verdict_counts"], cp["buggy_oracle_mismatches"],
                  cp["fixed_verdict_counts"], cp["fixed_oracle_mismatches"]))
        print("Role A Surface Invariance: plan_inv=%d/%d; trace_inv=%d/%d; both_inv=%d/%d" % (
            si["plan_invariant"], si["n_bugs"],
            si["trace_invariant"], si["n_bugs"],
            si["both_invariant"], si["n_bugs"]))
    if "role_b1" in result:
        s = result["role_b1"]["summary"]
        print("Role B-1: %d bugs; default=%d/%d; single-switch=%d/%d; "
              "de-preempt=%d/%d; fixed FP=%d/%d" % (
                  s["n_bugs"], s["default_detected"], s["n_bugs"],
                  s["single_switch_detected"], s["n_bugs"],
                  s["depreempt_detected"], s["n_bugs"],
                  s["fixed_false_positives"], s["n_bugs"]))
    if "role_b2" in result:
        s = result["role_b2"]["summary"]
        print("Role B-2 (%s): %d bugs; baseline=%d/%d; intercepted=%d/%d; "
              "recovered=%d/%d; fixed FP=%d/%d" % (
                  s.get("study_role", ""), s["n_bugs"], s["baseline_detected"], s["n_bugs"],
                  s["certify_intercepted"], s["n_bugs"],
                  s["repair_recovered"], s["n_bugs"],
                  s["fixed_false_positives"], s["n_bugs"]))
        print("Blockers:", s["blocker_families"])
        print("Diagnoses:", s["diagnosis_counts"])
    if "role_b2_unified_check" in result:
        u = result["role_b2_unified_check"]
        print("Role B-2 Unified (witness_repair_v4): recovered=%d/%d (%.1f%%); "
              "fixed FP=%d/%d; mean_probes=%.2f" % (
                  u["recovered"], u["n_bugs"], 100.0 * (u["recovery_rate"] or 0),
                  u["fixed_false_positives"], u["n_bugs"], u["mean_probes"]))
    if "db_hygiene" in result:
        print("DB hygiene: isolated=%s residual_dbs=%s residual_containers=%s" % (
            result["db_hygiene"].get("isolated"),
            {k: v for k, v in result["db_hygiene"].get("residual_database", {}).items() if v},
            result["db_hygiene"].get("residual_containers")))
    if not args.no_write:
        print("Wrote", out_path)
    else:
        print("Live run complete (--no-write)")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
