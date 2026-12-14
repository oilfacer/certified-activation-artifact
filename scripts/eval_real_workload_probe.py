#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Independent C++ pass-commit probe & strong-baseline evaluation on frozen real-workload corpus.

Runs every frozen cell in ``data/real_workload_corpus_frozen.json`` across TWO
completely isolated ephemeral Docker containers (prefix ``paper-a-rw-*``,
``--innodb-use-native-aio=0``, mandatory ``try/finally`` cleanup):

  1. ``mysql94-passprobe:latest`` (built from ``patches/Dockerfile.mysql94-passprobe``
     with strictly read-only ``patches/mysql94-passprobe.patch``):
     pure SQL execution ONLY (no EXPLAIN, no OPTIMIZER_TRACE), recording separated
     factual ground-truth fields per cell:
       - ``target_committed_on``, ``target_committed_off``
       - ``other_block_committed_on/off`` (+ counts)
       - ``competitor_committed_on/off`` (e.g., ``materialization``,
         ``subquery_to_derived``, ``in_to_exists``, ``derived_condition_pushdown``,
         ``firstmatch``, ``loosescan``, ``duplicateweedout``, etc.)
       - ``rows_on``, ``rows_off``, ``rows_equal``, ``is_zero_eq_zero``
       - Dual ground-truth flags:
           * ``T_exec`` = ``target_committed_on and not target_committed_off``
           * ``T_isolated`` = ``T_exec and len(competitor_committed_off) == 0``

  2. Stock ``mysql:9.4.0`` (resolved via ``docker_pins.json`` repo digest with tag
     fallback):
     blindly evaluates 6 predictors using unmodified ``certify_pass_v4.py`` logic:
       1. ``Proxy-Diff`` (normalized EXPLAIN FORMAT=TRADITIONAL diff)
       2. ``Mozi BM2`` (positive plan marker + normalized EXPLAIN diff)
       3. ``Reset+Unscoped-Trace`` (clean reset + fixed EXPLAIN + unscoped trace)
       4. ``StrongTrace+Abstain`` (clean reset + readback + fixed EXPLAIN +
          query-block-scoped positive trace matching target ``select#``/alias +
          ABSTAIN when trace is missing/truncated/unsupported for target block)
       5. ``StrongTrace+ScopedComp`` (``StrongTrace+Abstain`` PLUS same-block
          OFF-arm competitor check via stock MySQL ``OPTIMIZER_TRACE`` over
          ``materialization``, ``subquery_to_derived``, ``in_to_exists``,
          ``semijoin``, ``derived_condition_pushdown``, ``derived_merge``, and
          ``duplicateweedout``; WITHOUT ``0=0`` abstention and WITHOUT
          ``CertifyPass v4``'s unscoped ``blocked_by()``)
       6. ``CertifyPass`` (unmodified Direct/Trace-First ``certify_pass_v4.py``:
          adds preemption check + 0=0 abstention + structural witness checks)

Also verifies BOTH row-count parity AND canonical normalized row-multiset parity
(``on`` and ``off`` arms) between ``mysql94-passprobe:latest`` and pinned stock
``mysql:9.4.0`` across all 220 cells.

Computes overall AND per-rule confusion matrices (TP/FP/FN/TN, Precision, FDR,
Recall, F1, Abstain count & rate, 95% Wilson CIs) under BOTH ``T_exec`` and
``T_isolated``, plus a complete cell-by-cell ``disagreement_audit`` strictly
separating OFF-arm competitor catches from ``0=0`` ``T_isolated`` abstentions,
alongside ``StrongTrace+ScopedComp`` diff breakdowns.

Zero LLM calls and zero forbidden network imports (no ``socket`` / HTTP clients).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
ARTIFACT_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import certify_pass_v4 as cp  # noqa: E402

try:
    import pymysql
except Exception:  # pragma: no cover - --selftest runs offline
    pymysql = None

DEFAULT_CORPUS = ARTIFACT_ROOT / "data" / "real_workload_corpus_frozen.json"
DEFAULT_OUT = ARTIFACT_ROOT / "data" / "real_workload_probe_results.json"
DOCKER_PINS_PATH = ARTIFACT_ROOT / "docker_pins.json"
DEFAULT_PROBE_IMAGE = os.environ.get("MYSQL94_PASSPROBE_IMAGE", "mysql94-passprobe:latest")
STOCK_MYSQL_TAG = "mysql:9.4.0"

PREDICTORS = (
    "Proxy-Diff",
    "Mozi BM2",
    "Reset+Unscoped-Trace",
    "StrongTrace+Abstain",
    "StrongTrace+ScopedComp",
    "CertifyPass",
)

TARGET_RULES = (
    "derived_merge",
    "derived_condition_pushdown",
    "subquery_to_derived",
    "semijoin",
    "materialization",
)


def compute_corpus_sha256(cells: list[dict[str, Any]]) -> str:
    canonical = json.dumps(cells, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def resolve_stock_mysql_image() -> str:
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


def _clean_ident(val: Any) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    s = s.replace("`", " ").strip()
    if not s:
        return ""
    # Handle MySQL trace forms like "`` `dt1`" or "`db`.`t1` `alias`" -> take final identifier token
    s = s.split()[-1]
    if "." in s:
        s = s.split(".")[-1]
    return s.strip().lower()


# ---------------------------------------------------------------------------
# 1. C++ pass-probe ground-truth aggregation (ZERO trace / EXPLAIN!)
# ---------------------------------------------------------------------------
def expand_renumbered_selects(
    base_sels: set[int],
    events: list[dict[str, Any]],
) -> set[int]:
    """Follow transitive Query_block::renumber edges (parent_select=old -> target_select=new)."""
    eff = set(base_sels)
    changed = True
    while changed:
        changed = False
        for ev in events:
            if ev.get("pass") == "query_block" and ev.get("event") == "renumber":
                old_s = ev.get("parent_select")
                new_s = ev.get("target_select")
                if old_s in eff and isinstance(new_s, int) and new_s not in eff:
                    eff.add(new_s)
                    changed = True
    return eff


def event_matches_target(
    ev: dict[str, Any],
    target_rule: str,
    target_block_spec: dict[str, Any],
    effective_sels: set[int] | None = None,
) -> bool:
    """Return True iff a C++ passprobe event belongs to the frozen target query block."""
    if effective_sels is not None:
        branch_sels = effective_sels
    else:
        branch_sels = set(int(x) for x in (target_block_spec.get("branch_select_numbers") or []))
        if target_block_spec.get("select_number") is not None:
            branch_sels.add(int(target_block_spec["select_number"]))
    ev_sel = ev.get("target_select")
    ev_alias = _clean_ident(ev.get("alias"))
    target_alias = _clean_ident(target_block_spec.get("alias"))

    if target_rule in ("derived_merge", "derived_condition_pushdown"):
        if target_alias:
            # Derived/CTE passes always emit alias; subquery passes with alias=None
            # cannot commit on a FROM/CTE derived block (avoids select# collision
            # when a CTE is referenced inside a subquery).
            return bool(ev_alias and ev_alias == target_alias)
        return ev_sel in branch_sels

    # Subquery rules (subquery_to_derived, semijoin, materialization) match exact select_number
    return ev_sel in branch_sels


def summarize_probe_ground_truth(
    cell: dict[str, Any],
    events_on: list[dict[str, Any]],
    events_off: list[dict[str, Any]],
    rows_on: list[tuple[Any, ...]],
    rows_off: list[tuple[Any, ...]],
) -> dict[str, Any]:
    """Derive strictly separated factual C++ ground-truth fields + dual T_exec / T_isolated."""
    target_rule = cell["target_rule"]
    spec = cell["target_block_spec"]
    base_sels = set(int(x) for x in (spec.get("branch_select_numbers") or []))
    if spec.get("select_number") is not None:
        base_sels.add(int(spec["select_number"]))

    def _split(events: list[dict[str, Any]]) -> dict[str, Any]:
        eff_sels = expand_renumbered_selects(base_sels, events)
        target_commit = False
        target_commit_details: list[str] = []
        other_blocks: list[tuple[int, str]] = []
        competitors: set[str] = set()
        guards: set[str] = set()

        for ev in events:
            p = str(ev.get("pass") or "")
            kind = str(ev.get("event") or "")
            if p == "query_block":
                continue
            on_target = event_matches_target(ev, target_rule, spec, effective_sels=eff_sels)
            if kind == "commit":
                if p == target_rule:
                    if on_target:
                        target_commit = True
                        if ev.get("detail"):
                            target_commit_details.append(str(ev["detail"]))
                    else:
                        other_blocks.append((int(ev.get("target_select", -1)), str(ev.get("alias") or "")))
                else:
                    if on_target:
                        competitors.add(p)
            elif kind.startswith("guard") and on_target and p == target_rule:
                guards.add(kind)

        return {
            "effective_selects": sorted(eff_sels),
            "target_committed": target_commit,
            "target_commit_details": sorted(set(target_commit_details)),
            "other_blocks": sorted(set(other_blocks)),
            "competitors": sorted(competitors),
            "guards": sorted(guards),
        }

    on_s = _split(events_on)
    off_s = _split(events_off)

    # Note: for semijoin, semijoin strategies (firstmatch/loosescan/duplicateweedout/materialization)
    # on ON arm are sub-strategies of semijoin itself; on OFF arm semijoin is disabled, so any
    # commit on target block in OFF (materialization, subquery_to_derived, in_to_exists, etc.)
    # is a genuine competing transformation!
    target_committed_on = on_s["target_committed"]
    target_committed_off = off_s["target_committed"]
    comp_off = off_s["competitors"]

    t_exec = bool(target_committed_on and not target_committed_off)
    t_isolated = bool(t_exec and len(comp_off) == 0)

    n_on = len(rows_on)
    n_off = len(rows_off)
    rows_eq = cp.same_multiset(cp.norm_rows(rows_on), cp.norm_rows(rows_off))
    is_0eq0 = (n_on == 0 and n_off == 0)

    return {
        "target_committed_on": target_committed_on,
        "target_committed_off": target_committed_off,
        "target_commit_details_on": on_s["target_commit_details"],
        "target_commit_details_off": off_s["target_commit_details"],
        "other_block_committed_on": len(on_s["other_blocks"]) > 0,
        "other_block_commit_count_on": len(on_s["other_blocks"]),
        "other_block_committed_off": len(off_s["other_blocks"]) > 0,
        "other_block_commit_count_off": len(off_s["other_blocks"]),
        "competitor_committed_on": on_s["competitors"],
        "competitor_committed_off": comp_off,
        "guard_events_on": on_s["guards"],
        "guard_events_off": off_s["guards"],
        "rows_on": n_on,
        "rows_off": n_off,
        "rows_equal": bool(rows_eq),
        "is_zero_eq_zero": bool(is_0eq0),
        "T_exec": t_exec,
        "T_isolated": t_isolated,
        "raw_events_on": events_on,
        "raw_events_off": events_off,
    }


# ---------------------------------------------------------------------------
# 2. Query-block-scoped trace extraction for StrongTrace+Abstain
# ---------------------------------------------------------------------------
def extract_scoped_trace_facts(trace_obj: Any, plan_rows: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Extract query-block-scoped trace facts directly from raw MySQL 9.4.0 OPTIMIZER_TRACE JSON."""
    seen_selects: set[int] = set()
    seen_aliases: set[str] = set()
    derived_entries: list[dict[str, Any]] = []
    dcp_entries: list[dict[str, Any]] = []
    s2d_entries: list[dict[str, Any]] = []
    sj_entries: list[dict[str, Any]] = []
    mat_entries: list[dict[str, Any]] = []
    in2exists_entries: list[dict[str, Any]] = []
    dupweed_entries: list[dict[str, Any]] = []
    sj_final_by_parent: dict[int, list[str]] = defaultdict(list)
    sj_converted_by_parent: dict[int, list[int]] = defaultdict(list)
    subquery_mat_tables_in_trace: set[int] = set()
    prep_body_to_sels: dict[str, list[int]] = defaultdict(list)
    renumber_edges: list[tuple[int, int]] = []

    def _extract_select_snippets(expanded: str) -> list[tuple[int, str]]:
        """Extract (select_num, normalized_body_prefix) for /* select#N */ blocks in expanded_query."""
        out_snips: list[tuple[int, str]] = []
        for m in re.finditer(r"/\*\s*select#(\d+)\s*\*/\s*", expanded):
            snum = int(m.group(1))
            start = m.end()
            # Read balanced snippet until closing ')' at depth 0 (or end of string)
            depth = 0
            pos = start
            while pos < len(expanded):
                ch = expanded[pos]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    if depth == 0:
                        break
                    depth -= 1
                pos += 1
            body = re.sub(r"/\*\s*select#\d+\s*\*/", "", expanded[start:pos])
            body = re.sub(r"\s+", " ", body).strip().lower()
            if body:
                out_snips.append((snum, body))
        return out_snips

    def walk(node: Any, ctx_sel: int | None = None) -> None:
        if isinstance(node, dict):
            cur_sel = ctx_sel
            if isinstance(node.get("select#"), int):
                cur_sel = int(node["select#"])
                seen_selects.add(cur_sel)
            if isinstance(node.get("query_block"), int):
                seen_selects.add(int(node["query_block"]))

            # Capture join_preparation expanded_query bodies so trace can resolve select# renumbering
            exp_q = node.get("expanded_query")
            if isinstance(exp_q, str) and "/* select#" in exp_q:
                for snum, body in _extract_select_snippets(exp_q):
                    seen_selects.add(snum)
                    if snum not in prep_body_to_sels[body]:
                        prep_body_to_sels[body].append(snum)

            # Track <subqueryN> table mentions in trace plans
            tbl_val = node.get("table")
            if isinstance(tbl_val, str):
                m_sq = re.search(r"<subquery(\d+)>", tbl_val)
                if m_sq:
                    subquery_mat_tables_in_trace.add(int(m_sq.group(1)))

            # derived / view decisions
            for dk in ("derived", "view"):
                dv = node.get(dk)
                if isinstance(dv, dict):
                    alias = _clean_ident(dv.get("table"))
                    sel_n = dv.get("select#", dv.get("select_id"))
                    if alias:
                        seen_aliases.add(alias)
                    if isinstance(sel_n, int):
                        seen_selects.add(sel_n)
                    algo = dv.get("algorithm")
                    merged = bool(dv.get("merged")) or algo == "merged"
                    materialized = bool(dv.get("materialized")) or algo == "materialized"
                    derived_entries.append({
                        "alias": alias,
                        "select": int(sel_n) if isinstance(sel_n, int) else None,
                        "merged": merged,
                        "materialized": materialized,
                    })

            # condition_pushdown_to_derived
            dcp = node.get("condition_pushdown_to_derived")
            if isinstance(dcp, dict):
                alias = _clean_ident(dcp.get("table"))
                if alias:
                    seen_aliases.add(alias)
                qbs = dcp.get("pushdown_to_query_blocks") or []
                pushed_qbs: list[int] = []
                all_qbs: list[int] = []
                for qb in qbs:
                    if isinstance(qb, dict):
                        qn = qb.get("query_block")
                        if isinstance(qn, int):
                            all_qbs.append(qn)
                            seen_selects.add(qn)
                        if qb.get("pushed_where_condition") or qb.get("pushed_having_condition"):
                            if isinstance(qn, int):
                                pushed_qbs.append(qn)
                            else:
                                pushed_qbs.append(-1)
                dcp_entries.append({
                    "alias": alias,
                    "all_qbs": all_qbs,
                    "pushed_qbs": pushed_qbs,
                    "pushed": len(pushed_qbs) > 0,
                })

            # transformation entries
            tr = node.get("transformation")
            if isinstance(tr, dict) and ("from" in tr or "to" in tr):
                sel_n = tr.get("select#", tr.get("select_id"))
                if isinstance(sel_n, int):
                    seen_selects.add(sel_n)
                frm = tr.get("from")
                to = tr.get("to")
                chosen = tr.get("chosen")
                possible = tr.get("possible")
                if (frm, to) in cp.S2D_PAIRS:
                    if frm == "grouped subquery" and isinstance(tr.get("expanded_query"), str):
                        # Track select# renumbering emitted by grouped_to_derived in trace expanded_query
                        for new_s, body in _extract_select_snippets(tr["expanded_query"]):
                            for old_s in prep_body_to_sels.get(body, []):
                                if old_s != new_s and (old_s, new_s) not in renumber_edges:
                                    renumber_edges.append((old_s, new_s))
                    else:
                        s2d_entries.append({
                            "select": int(sel_n) if isinstance(sel_n, int) else None,
                            "applied": (chosen is not False and possible is not False),
                        })
                if to in cp.SEMIJOIN_TO:
                    app = (chosen is not False)
                    sj_entries.append({
                        "select": int(sel_n) if isinstance(sel_n, int) else None,
                        "parent_select": cur_sel,
                        "applied": app,
                    })
                    if app and isinstance(cur_sel, int) and isinstance(sel_n, int):
                        sj_converted_by_parent[cur_sel].append(sel_n)
                if to == "materialization":
                    mat_entries.append({
                        "select": int(sel_n) if isinstance(sel_n, int) else None,
                        "applied": (chosen is True),
                        "rejected": (possible is False or chosen is False),
                    })
                if to == "EXISTS (CORRELATED SELECT)":
                    in2exists_entries.append({
                        "select": int(sel_n) if isinstance(sel_n, int) else None,
                        "applied": (chosen is not False and possible is not False),
                    })

            # subq_mat_decision inside enclosing select#
            md = node.get("subq_mat_decision")
            if isinstance(md, dict):
                mat_entries.append({
                    "select": cur_sel,
                    "applied": (md.get("chosen") is True),
                    "rejected": (md.get("chosen") is False),
                })

            # final_semijoin_strategy inside parent select#
            fs = node.get("final_semijoin_strategy")
            if isinstance(fs, str) and isinstance(cur_sel, int):
                sj_final_by_parent[cur_sel].append(fs)

            for v in node.values():
                walk(v, cur_sel)
        elif isinstance(node, list):
            for v in node:
                walk(v, ctx_sel)

    walk(trace_obj, None)

    # Also capture <subqueryN> from fixed EXPLAIN FORMAT=TRADITIONAL for semijoin-mat block scoping
    plan_subq_mat_ids: set[int] = set()
    for r in (plan_rows or []):
        tbl = str(cp.plan_row_get(r, "table") or "")
        m_sq = re.search(r"<subquery(\d+)>", tbl)
        if m_sq:
            plan_subq_mat_ids.add(int(m_sq.group(1)))

    # Attribute MaterializeLookup/MaterializeScan and DuplicateWeedout to exact target select#s
    for parent_sel, strats in sj_final_by_parent.items():
        conv = sorted(set(sj_converted_by_parent.get(parent_sel, [])))
        if any(s in cp.MAT_STRATEGIES for s in strats):
            # Prefer explicit <subqueryN> match from trace or EXPLAIN when multiple semijoins exist
            scoped_hits = [s for s in conv if s in subquery_mat_tables_in_trace or s in plan_subq_mat_ids]
            if scoped_hits:
                for s in scoped_hits:
                    mat_entries.append({"select": s, "applied": True, "rejected": False})
            elif len(conv) == 1:
                mat_entries.append({"select": conv[0], "applied": True, "rejected": False})
            else:
                for s in conv:
                    mat_entries.append({"select": s, "applied": True, "rejected": False})
        if any(s in ("DuplicateWeedout", "DuplicatesWeedout") for s in strats):
            non_mat = [s for s in conv if s not in subquery_mat_tables_in_trace and s not in plan_subq_mat_ids]
            dw_targets = non_mat if non_mat else conv
            for s in dw_targets:
                dupweed_entries.append({"select": s, "parent_select": parent_sel, "applied": True})

    return {
        "seen_selects": sorted(seen_selects),
        "seen_aliases": sorted(seen_aliases),
        "renumber_edges": renumber_edges,
        "derived": derived_entries,
        "dcp": dcp_entries,
        "s2d": s2d_entries,
        "sj": sj_entries,
        "mat": mat_entries,
        "in2exists": in2exists_entries,
        "dupweed": dupweed_entries,
    }


def eval_strong_trace_abstain(
    cell: dict[str, Any],
    arm_on: dict[str, Any],
    arm_off: dict[str, Any],
) -> dict[str, Any]:
    """StrongTrace+Abstain: clean reset + readback + fixed EXPLAIN + query-block-scoped
    positive trace matching target select#/alias + ABSTAIN on missing/truncated/unsupported trace.

    Intentionally lacks CertifyPass's preemption check, 0=0 abstention, and structural
    witness conflict/fallback so the head-to-head comparison isolates those exact components.
    """
    if not (arm_on["control_ok"] and arm_off["control_ok"]):
        return {"verdict": "ABSTAIN", "claim": None, "reason": "control_reset_or_readback_failed"}
    if (
        arm_on["trace_status"] != "OK"
        or arm_off["trace_status"] != "OK"
        or (arm_on.get("trace_missing_bytes") or 0) > 0
        or (arm_off.get("trace_missing_bytes") or 0) > 0
    ):
        return {"verdict": "ABSTAIN", "claim": None, "reason": "trace_missing_or_truncated"}

    rule = cell["target_rule"]
    spec = cell["target_block_spec"]
    target_alias = _clean_ident(spec.get("alias"))
    branch_sels = set(int(x) for x in (spec.get("branch_select_numbers") or []))
    if spec.get("select_number") is not None:
        branch_sels.add(int(spec["select_number"]))

    f_on = arm_on["scoped_trace"]
    f_off = arm_off["scoped_trace"]

    def _eff_sels(f: dict[str, Any]) -> set[int]:
        eff = set(branch_sels)
        changed = True
        while changed:
            changed = False
            for old_s, new_s in f.get("renumber_edges") or []:
                if old_s in eff and new_s not in eff:
                    eff.add(new_s)
                    changed = True
        return eff

    sels_on = _eff_sels(f_on)
    sels_off = _eff_sels(f_off)

    def _target_traced(f: dict[str, Any], sels: set[int]) -> bool:
        if target_alias and target_alias in f["seen_aliases"]:
            return True
        if sels & set(f["seen_selects"]):
            return True
        return False

    if not _target_traced(f_on, sels_on):
        return {"verdict": "ABSTAIN", "claim": None, "reason": "target_block_absent_from_trace"}

    if rule == "derived_merge":
        def _dm_state(f: dict[str, Any], sels: set[int]) -> tuple[bool, bool]:
            matches = [
                d for d in f["derived"]
                if (target_alias and d["alias"] == target_alias)
                or (not target_alias and d["select"] in sels)
                or (d["select"] in sels and not d["alias"])
            ]
            has_dec = any(d["merged"] or d["materialized"] for d in matches)
            is_merged = any(d["merged"] for d in matches)
            return has_dec, is_merged

        on_dec, on_app = _dm_state(f_on, sels_on)
        _off_dec, off_app = _dm_state(f_off, sels_off)
        if not on_dec:
            return {"verdict": "ABSTAIN", "claim": None, "reason": "no_derived_decision_for_target_in_trace"}
        acc = on_app and not off_app
        return {
            "verdict": "ACCEPT" if acc else "REJECT",
            "claim": acc,
            "reason": f"scoped_derived_merge on={on_app} off={off_app}",
        }

    if rule == "derived_condition_pushdown":
        def _dcp_applied(f: dict[str, Any], sels: set[int]) -> bool:
            for d in f["dcp"]:
                alias_hit = bool(target_alias and d["alias"] == target_alias)
                qb_hit = bool(sels & set(d["all_qbs"]))
                if (alias_hit or qb_hit) and d["pushed"]:
                    return True
            return False

        on_app = _dcp_applied(f_on, sels_on)
        off_app = _dcp_applied(f_off, sels_off)
        acc = on_app and not off_app
        return {
            "verdict": "ACCEPT" if acc else "REJECT",
            "claim": acc,
            "reason": f"scoped_dcp on={on_app} off={off_app}",
        }

    if rule == "subquery_to_derived":
        def _s2d_applied(f: dict[str, Any], sels: set[int]) -> bool:
            return any(e["select"] in sels and e["applied"] for e in f["s2d"])

        on_app = _s2d_applied(f_on, sels_on)
        off_app = _s2d_applied(f_off, sels_off)
        acc = on_app and not off_app
        return {
            "verdict": "ACCEPT" if acc else "REJECT",
            "claim": acc,
            "reason": f"scoped_s2d on={on_app} off={off_app}",
        }

    if rule == "semijoin":
        def _sj_applied(f: dict[str, Any], sels: set[int]) -> bool:
            return any(e["select"] in sels and e["applied"] for e in f["sj"])

        on_app = _sj_applied(f_on, sels_on)
        off_app = _sj_applied(f_off, sels_off)
        acc = on_app and not off_app
        return {
            "verdict": "ACCEPT" if acc else "REJECT",
            "claim": acc,
            "reason": f"scoped_semijoin on={on_app} off={off_app}",
        }

    if rule == "materialization":
        def _mat_applied(f: dict[str, Any], sels: set[int]) -> bool:
            return any(e["select"] in sels and e["applied"] for e in f["mat"])

        on_app = _mat_applied(f_on, sels_on)
        off_app = _mat_applied(f_off, sels_off)
        acc = on_app and not off_app
        return {
            "verdict": "ACCEPT" if acc else "REJECT",
            "claim": acc,
            "reason": f"scoped_materialization on={on_app} off={off_app}",
        }

    return {"verdict": "ABSTAIN", "claim": None, "reason": f"unsupported_rule_{rule}"}


def _effective_trace_selects(branch_sels: set[int], scoped_trace: dict[str, Any]) -> set[int]:
    eff = set(branch_sels)
    changed = True
    while changed:
        changed = False
        for old_s, new_s in scoped_trace.get("renumber_edges") or []:
            if old_s in eff and new_s not in eff:
                eff.add(new_s)
                changed = True
    return eff


def _detect_scoped_off_competitors(
    cell: dict[str, Any],
    f_off: dict[str, Any],
    sels_off: set[int],
) -> list[str]:
    """Detect tracked competing passes that committed on the SAME target query block
    in the OFF arm, reading strictly from stock MySQL's OPTIMIZER_TRACE JSON.

    Tracked passes (rule-general, zero peeking at C++ passprobe):
      materialization, subquery_to_derived, in_to_exists, semijoin,
      derived_condition_pushdown, derived_merge, duplicateweedout.
    """
    rule = cell["target_rule"]
    spec = cell["target_block_spec"]
    target_alias = _clean_ident(spec.get("alias"))
    is_derived_target = rule in ("derived_merge", "derived_condition_pushdown")

    comps: list[str] = []

    if is_derived_target:
        # Derived/CTE targets scope strictly by alias (or select# if alias is absent)
        # so subqueries elsewhere in the query cannot trigger cross-block false preemption.
        if rule != "derived_merge":
            dm_hit = any(
                d["merged"]
                and (
                    (target_alias and d["alias"] == target_alias)
                    or (not target_alias and d["select"] in sels_off)
                    or (d["select"] in sels_off and not d["alias"])
                )
                for d in f_off.get("derived", [])
            )
            if dm_hit:
                comps.append("derived_merge")

        if rule != "derived_condition_pushdown":
            dcp_hit = any(
                d["pushed"]
                and (
                    (target_alias and d["alias"] == target_alias)
                    or (not target_alias and bool(sels_off & set(d["all_qbs"])))
                    or (bool(sels_off & set(d["all_qbs"])) and not d["alias"])
                )
                for d in f_off.get("dcp", [])
            )
            if dcp_hit:
                comps.append("derived_condition_pushdown")
    else:
        # Subquery targets (subquery_to_derived, semijoin, materialization) scope by select#.
        mat_hit = any(e["select"] in sels_off and e["applied"] for e in f_off.get("mat", []))
        s2d_hit = any(e["select"] in sels_off and e["applied"] for e in f_off.get("s2d", []))
        sj_hit = any(e["select"] in sels_off and e["applied"] for e in f_off.get("sj", []))
        dw_hit = any(e["select"] in sels_off and e["applied"] for e in f_off.get("dupweed", []))
        # MySQL prepares IN->EXISTS tentatively before JOIN::decide_subquery_strategy;
        # it commits iff materialization was NOT chosen on that same subquery block.
        in2ex_raw = any(e["select"] in sels_off and e["applied"] for e in f_off.get("in2exists", []))
        in2ex_hit = in2ex_raw and not mat_hit

        if rule != "materialization" and mat_hit:
            comps.append("materialization")
        if rule != "subquery_to_derived" and s2d_hit:
            comps.append("subquery_to_derived")
        if rule != "in_to_exists" and in2ex_hit:
            comps.append("in_to_exists")
        if rule != "semijoin" and sj_hit:
            comps.append("semijoin")
        if rule != "semijoin" and dw_hit:
            comps.append("duplicateweedout")

    return sorted(set(comps))


def eval_strong_trace_scoped_comp(
    cell: dict[str, Any],
    arm_on: dict[str, Any],
    arm_off: dict[str, Any],
    strong_trace_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """StrongTrace+ScopedComp: StrongTrace+Abstain PLUS same-block OFF-arm competitor check
    via stock MySQL's OPTIMIZER_TRACE (WITHOUT 0=0 abstention and WITHOUT CertifyPass v4's
    unscoped blocked_by()).
    """
    base = (
        strong_trace_result
        if strong_trace_result is not None
        else eval_strong_trace_abstain(cell, arm_on, arm_off)
    )
    if base["verdict"] != "ACCEPT":
        return {
            "verdict": base["verdict"],
            "claim": base["claim"],
            "reason": base["reason"],
            "scoped_off_competitors": [],
        }

    spec = cell["target_block_spec"]
    branch_sels = set(int(x) for x in (spec.get("branch_select_numbers") or []))
    if spec.get("select_number") is not None:
        branch_sels.add(int(spec["select_number"]))

    f_off = arm_off["scoped_trace"]
    sels_off = _effective_trace_selects(branch_sels, f_off)
    comp_off = _detect_scoped_off_competitors(cell, f_off, sels_off)
    if comp_off:
        return {
            "verdict": "REJECT",
            "claim": False,
            "reason": "scoped_off_competitor:" + ",".join(comp_off),
            "scoped_off_competitors": comp_off,
        }
    return {
        "verdict": "ACCEPT",
        "claim": True,
        "reason": base["reason"] + "; no_scoped_off_competitor",
        "scoped_off_competitors": [],
    }


def compare_probe_vs_stock_rows(
    probe_rows_on: list[tuple[Any, ...]],
    probe_rows_off: list[tuple[Any, ...]],
    stock_norm_on: list[tuple[Any, ...]],
    stock_norm_off: list[tuple[Any, ...]],
) -> dict[str, Any]:
    """Compare BOTH row counts AND canonical normalized row multisets between passprobe and stock."""
    p_norm_on = cp.norm_rows(probe_rows_on)
    p_norm_off = cp.norm_rows(probe_rows_off)
    p_hash_on = cp.multiset_hash(p_norm_on)
    p_hash_off = cp.multiset_hash(p_norm_off)
    s_hash_on = cp.multiset_hash(stock_norm_on)
    s_hash_off = cp.multiset_hash(stock_norm_off)
    count_match = (len(stock_norm_on) == len(p_norm_on) and len(stock_norm_off) == len(p_norm_off))
    multiset_match_on = (s_hash_on == p_hash_on)
    multiset_match_off = (s_hash_off == p_hash_off)
    return {
        "count_match": count_match,
        "multiset_match_on": multiset_match_on,
        "multiset_match_off": multiset_match_off,
        "multiset_match": bool(multiset_match_on and multiset_match_off),
        "probe_multiset_hash_on": p_hash_on,
        "probe_multiset_hash_off": p_hash_off,
        "stock_multiset_hash_on": s_hash_on,
        "stock_multiset_hash_off": s_hash_off,
    }


# ---------------------------------------------------------------------------
# 3. Unscoped trace, Proxy-Diff, Mozi BM2, and unmodified CertifyPass
# ---------------------------------------------------------------------------
def _make_cp_rule_obj(cell: dict[str, Any]) -> dict[str, Any]:
    spec = cell["target_block_spec"]
    target_names = [spec["alias"]] if spec.get("alias") else []
    return {
        "id": cell["cell_id"],
        "name": cell["cell_id"],
        "target": cell["target_rule"],
        "target_names": target_names,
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


def _structural_target_dcp(on_rows: list[dict[str, Any]], off_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Exact DCP structural check matching validate_gcov_heldout.py."""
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
    pushed_diff = bool(on_der) and (on_der != off_der or cp.plan_signature(on_rows) != cp.plan_signature(off_rows))
    return {
        "status": cp.APPLIED if pushed_diff else cp.ABSENT,
        "detail": f"derived/union pushdown diff={pushed_diff}",
        "on_present": bool(on_der),
        "off_present": bool(off_der),
        "target_on": pushed_diff,
    }


def eval_all_predictors(
    cell: dict[str, Any],
    arm_on: dict[str, Any],
    arm_off: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate all 5 blind predictors on stock MySQL 9.4.0 arm artifacts."""
    rule = _make_cp_rule_obj(cell)
    target = cell["target_rule"]

    # 1. Proxy-Diff
    diff = cp.proxy_diff(arm_on["plan_rows"], arm_off["plan_rows"])
    proxy_diff_claim = (diff["claim"] == "ACTIVATED")

    # 2. Mozi BM2
    pos = cp.proxy_pos(rule, arm_on["plan_rows"])
    mozi_bm2_claim = (pos["claim"] == "ACTIVATED" and proxy_diff_claim)

    # 3. Reset+Unscoped-Trace (clean reset + fixed EXPLAIN + unscoped trace count toggle; no abstain)
    if (
        arm_on["control_ok"]
        and arm_off["control_ok"]
        and arm_on["trace_status"] == "OK"
        and arm_off["trace_status"] == "OK"
    ):
        f_on = arm_on["scoped_trace"]
        f_off = arm_off["scoped_trace"]
        if target == "derived_merge":
            unscoped_claim = sum(1 for d in f_on["derived"] if d["merged"]) > sum(1 for d in f_off["derived"] if d["merged"])
        elif target == "derived_condition_pushdown":
            unscoped_claim = sum(1 for d in f_on["dcp"] if d["pushed"]) > sum(1 for d in f_off["dcp"] if d["pushed"])
        elif target == "subquery_to_derived":
            unscoped_claim = sum(1 for e in f_on["s2d"] if e["applied"]) > sum(1 for e in f_off["s2d"] if e["applied"])
        elif target == "semijoin":
            unscoped_claim = sum(1 for e in f_on["sj"] if e["applied"]) > sum(1 for e in f_off["sj"] if e["applied"])
        elif target == "materialization":
            unscoped_claim = sum(1 for e in f_on["mat"] if e["applied"]) > sum(1 for e in f_off["mat"] if e["applied"])
        else:
            unscoped_claim = False
    else:
        unscoped_claim = False

    # 4. StrongTrace+Abstain
    strong_trace = eval_strong_trace_abstain(cell, arm_on, arm_off)

    # 5. StrongTrace+ScopedComp (StrongTrace+Abstain + same-block OFF-arm competitor check)
    strong_trace_scoped_comp = eval_strong_trace_scoped_comp(
        cell, arm_on, arm_off, strong_trace_result=strong_trace
    )

    # 6. CertifyPass (UNMODIFIED certify_pass_v4.py rules & logic)
    on_tr_status = arm_on["trace_status"]
    off_tr_status = arm_off["trace_status"]
    if (arm_on.get("trace_missing_bytes") or 0) > 0:
        on_tr_status = "TRACE_TRUNCATED"
    if (arm_off.get("trace_missing_bytes") or 0) > 0:
        off_tr_status = "TRACE_TRUNCATED"
    on_trace = {"status": on_tr_status, "signals": arm_on["signals"]}
    off_trace = {"status": off_tr_status, "signals": arm_off["signals"]}

    if target != "derived_condition_pushdown":
        direct = cp.build_direct(rule, on_trace, off_trace, arm_on["plan_rows"], arm_off["plan_rows"])
    else:
        on_target = cp.detect_target(rule, arm_on["signals"], arm_on["plan_rows"])
        off_target = cp.detect_target(rule, arm_off["signals"], arm_off["plan_rows"])
        on_struct = _structural_target_dcp(arm_on["plan_rows"], arm_off["plan_rows"])
        off_struct = _structural_target_dcp(arm_off["plan_rows"], arm_on["plan_rows"])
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
            "authoritative": (on_tr_status == "OK" and off_tr_status == "OK"),
        }

    # Differential non-vacuous multiset oracle (ON rows vs OFF rows)
    oracle = cp.oracle_eval(arm_on["rows"], arm_off["rows"], arm_off["rows"])
    rec = {
        "rule": target,
        "switch": cell["on_switch"],
        "control_ok": bool(arm_on["control_ok"] and arm_off["control_ok"]),
        "data_ok": True,
        "data_detail": "ok",
        "oracle": oracle,
        "epoch_stable": True,
        "direct": direct,
        "authority_mode": "auto",
        "work": {"available": False, "ok": False},
    }
    cp_verdict, cp_reason_code, cp_reason, cp_authority = cp.decide_cell(rec, work_validated=False)

    cp_pred = {
        "verdict": "ACCEPT" if cp_verdict == cp.CERTIFIED else ("ABSTAIN" if cp_verdict == cp.ABSTAIN else "REJECT"),
        "raw_verdict": cp_verdict,
        "reason_code": cp_reason_code,
        "authority": cp_authority,
        "reason": cp_reason,
        "claim": None if cp_verdict == cp.ABSTAIN else (cp_verdict == cp.CERTIFIED),
        "direct_summary": {
            "on_status": direct["on"].get("status"),
            "on_source": direct["on"].get("source"),
            "off_status": direct["off"].get("status"),
            "off_source": direct["off"].get("source"),
            "preempted": bool(direct.get("preempted")),
            "isolated": bool(direct.get("isolated")),
            "wrapper_hijack": bool(direct.get("wrapper_hijack")),
            "trace_plan_conflict": bool(direct.get("trace_plan_conflict")),
            "on_competing": direct["on"].get("competing") or [],
            "off_competing": direct["off"].get("competing") or [],
        },
    }

    return {
        "Proxy-Diff": {"verdict": "ACCEPT" if proxy_diff_claim else "REJECT", "claim": proxy_diff_claim, "detail": diff["detail"]},
        "Mozi BM2": {"verdict": "ACCEPT" if mozi_bm2_claim else "REJECT", "claim": mozi_bm2_claim, "pos_claim": pos["claim"], "diff_claim": diff["claim"]},
        "Reset+Unscoped-Trace": {"verdict": "ACCEPT" if unscoped_claim else "REJECT", "claim": unscoped_claim},
        "StrongTrace+Abstain": strong_trace,
        "StrongTrace+ScopedComp": strong_trace_scoped_comp,
        "CertifyPass": cp_pred,
    }


# ---------------------------------------------------------------------------
# 4. Confusion matrices (under BOTH T_exec and T_isolated) & Disagreement Audit
# ---------------------------------------------------------------------------
def score_method(
    records: list[dict[str, Any]],
    method: str,
    truth_key: str,
) -> dict[str, Any]:
    """Compute exact confusion matrix, CIs, abstain rates, and conditional/unconditional recall."""
    tp = fp = fn = tn = 0
    abstain_pos = abstain_neg = 0
    total = len(records)

    for r in records:
        truth = bool(r["ground_truth"][truth_key])
        pred_obj = r["predictors"][method]
        claim = pred_obj["claim"]  # True / False / None (ABSTAIN)
        if claim is None:
            if truth:
                abstain_pos += 1
            else:
                abstain_neg += 1
            continue
        if claim and truth:
            tp += 1
        elif claim and not truth:
            fp += 1
        elif (not claim) and truth:
            fn += 1
        else:
            tn += 1

    abstain_count = abstain_pos + abstain_neg
    scored_cells = total - abstain_count
    claims = tp + fp
    pos_non_abstain = tp + fn
    pos_all = tp + fn + abstain_pos

    prec = tp / claims if claims else 1.0
    fdr = fp / claims if claims else 0.0
    rec_scored = tp / pos_non_abstain if pos_non_abstain else 0.0
    rec_all = tp / pos_all if pos_all else 0.0
    f1_scored = (2.0 * prec * rec_scored / (prec + rec_scored)) if (prec + rec_scored) else 0.0
    f1_all = (2.0 * prec * rec_all / (prec + rec_all)) if (prec + rec_all) else 0.0

    return {
        "total_cells": total,
        "scored_cells": scored_cells,
        "abstain_count": abstain_count,
        "abstain_rate": round(abstain_count / total, 4) if total else 0.0,
        "abstain_on_positive": abstain_pos,
        "abstain_on_negative": abstain_neg,
        "positives_total": pos_all,
        "claims": claims,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 4),
        "precision_wilson": wilson_ci(tp, claims) if claims else [0.0, 0.0],
        "fdr": round(fdr, 4),
        "fdr_wilson": wilson_ci(fp, claims) if claims else [0.0, 0.0],
        "recall_non_abstain": round(rec_scored, 4),
        "recall_non_abstain_wilson": wilson_ci(tp, pos_non_abstain) if pos_non_abstain else [0.0, 0.0],
        "recall_all": round(rec_all, 4),
        "recall_all_wilson": wilson_ci(tp, pos_all) if pos_all else [0.0, 0.0],
        "f1_non_abstain": round(f1_scored, 4),
        "f1_all": round(f1_all, 4),
    }


def build_score_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for truth_key in ("T_exec", "T_isolated"):
        overall = {m: score_method(records, m, truth_key) for m in PREDICTORS}
        by_rule: dict[str, Any] = {}
        for rule in TARGET_RULES:
            sub = [r for r in records if r["target_rule"] == rule]
            by_rule[rule] = {m: score_method(sub, m, truth_key) for m in PREDICTORS}
        non_vac = [r for r in records if not r["ground_truth"]["is_zero_eq_zero"]]
        non_vac_overall = {m: score_method(non_vac, m, truth_key) for m in PREDICTORS}
        out[truth_key] = {
            "overall": overall,
            "non_vacuous_overall": non_vac_overall,
            "by_rule": by_rule,
        }
    return out


def build_disagreement_audit(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Explicitly name and categorize EVERY cell where CertifyPass, StrongTrace+Abstain,
    and StrongTrace+ScopedComp disagree, strictly separating OFF-arm competitor catches
    from 0=0 T_isolated abstentions (NEVER bundling them as 'confounders caught').
    """
    cat1a_off_arm_competitor_caught: list[dict[str, Any]] = []
    cat1b_t_isolated_zero_eq_zero_abstained: list[dict[str, Any]] = []
    cat2_non_vacuous_isolated_recall_cost: list[dict[str, Any]] = []
    cat3_non_accept_diffs: list[dict[str, Any]] = []

    sc_vs_st_cells: list[dict[str, Any]] = []
    sc_vs_cp_cells: list[dict[str, Any]] = []

    for r in records:
        st = r["predictors"]["StrongTrace+Abstain"]
        sc = r["predictors"]["StrongTrace+ScopedComp"]
        cp_p = r["predictors"]["CertifyPass"]
        gt = r["ground_truth"]

        # A. StrongTrace+Abstain vs CertifyPass (4 strictly separated categories)
        if st["verdict"] != cp_p["verdict"]:
            entry = {
                "cell_id": r["cell_id"],
                "source": r["source"],
                "source_file": r["source_file"],
                "target_rule": r["target_rule"],
                "structure_kind": r["structure_kind"],
                "T_exec": gt["T_exec"],
                "T_isolated": gt["T_isolated"],
                "target_committed_on": gt["target_committed_on"],
                "target_committed_off": gt["target_committed_off"],
                "other_block_committed_on": gt["other_block_committed_on"],
                "competitor_committed_off": gt["competitor_committed_off"],
                "is_zero_eq_zero": gt["is_zero_eq_zero"],
                "strong_trace_verdict": st["verdict"],
                "strong_trace_reason": st["reason"],
                "strong_trace_scoped_comp_verdict": sc["verdict"],
                "strong_trace_scoped_comp_reason": sc["reason"],
                "certifypass_verdict": cp_p["verdict"],
                "certifypass_raw_verdict": cp_p["raw_verdict"],
                "certifypass_reason_code": cp_p["reason_code"],
                "certifypass_reason": cp_p["reason"],
            }

            if st["verdict"] == "ACCEPT" and cp_p["verdict"] != "ACCEPT":
                if not gt["T_isolated"]:
                    causes: list[str] = []
                    if not gt["T_exec"]:
                        causes.append("not_T_exec")
                    if gt["T_exec"] and not gt["T_isolated"]:
                        causes.append("competitor_preemption_off:" + ",".join(gt["competitor_committed_off"]))
                    entry["competitor_causes"] = causes
                    cat1a_off_arm_competitor_caught.append(entry)
                elif gt["is_zero_eq_zero"]:
                    # T_isolated=True cells abstained by CertifyPass due to 0=0 (abstention cost, NOT confounders!)
                    entry["abstention_cause"] = cp_p["reason_code"]
                    cat1b_t_isolated_zero_eq_zero_abstained.append(entry)
                else:
                    # Non-vacuous T_isolated=True cells rejected by CertifyPass (unscoped blocked_by / conflict)
                    entry["cost_cause"] = (
                        "trace_plan_conflict"
                        if cp_p["direct_summary"].get("trace_plan_conflict")
                        else cp_p["reason_code"]
                    )
                    cat2_non_vacuous_isolated_recall_cost.append(entry)
            else:
                if cp_p["verdict"] == "ACCEPT" and st["verdict"] != "ACCEPT":
                    if gt["T_isolated"]:
                        sub_cat = "certifypass_recovered_valid_isolated"
                    elif gt["T_exec"]:
                        sub_cat = "certifypass_accepted_T_exec_only"
                    else:
                        sub_cat = "certifypass_false_positive_vs_strong_trace"
                else:
                    sub_cat = f"non_accept_diff_st={st['verdict']}_cp={cp_p['verdict']}"
                entry["sub_category"] = sub_cat
                cat3_non_accept_diffs.append(entry)

        # B. StrongTrace+ScopedComp vs StrongTrace+Abstain
        if sc["verdict"] != st["verdict"]:
            if not gt["T_exec"]:
                gt_bucket = "not_T_exec"
            elif not gt["T_isolated"]:
                gt_bucket = "T_exec_off_arm_competitor_caught"
            else:
                gt_bucket = "T_isolated_false_reject"
            sc_vs_st_cells.append({
                "cell_id": r["cell_id"],
                "target_rule": r["target_rule"],
                "structure_kind": r["structure_kind"],
                "T_exec": gt["T_exec"],
                "T_isolated": gt["T_isolated"],
                "is_zero_eq_zero": gt["is_zero_eq_zero"],
                "competitor_committed_off": gt["competitor_committed_off"],
                "scoped_off_competitors": sc.get("scoped_off_competitors") or [],
                "strong_trace_verdict": st["verdict"],
                "strong_trace_scoped_comp_verdict": sc["verdict"],
                "strong_trace_scoped_comp_reason": sc["reason"],
                "gt_bucket": gt_bucket,
            })

        # C. StrongTrace+ScopedComp vs CertifyPass
        if sc["verdict"] != cp_p["verdict"]:
            if sc["verdict"] == "ACCEPT" and cp_p["verdict"] != "ACCEPT":
                if gt["T_isolated"] and gt["is_zero_eq_zero"]:
                    diff_cat = "sc_accept_cp_abstain_0eq0_T_isolated"
                elif gt["T_isolated"] and not gt["is_zero_eq_zero"]:
                    diff_cat = (
                        "sc_accept_cp_reject_trace_plan_conflict"
                        if cp_p["direct_summary"].get("trace_plan_conflict")
                        else "sc_accept_cp_reject_unscoped_blocked_by"
                    )
                else:
                    diff_cat = "sc_accept_cp_not_not_T_isolated"
            elif cp_p["verdict"] == "ACCEPT" and sc["verdict"] != "ACCEPT":
                if not gt["T_isolated"]:
                    diff_cat = "cp_accept_sc_caught_off_arm_competitor"
                else:
                    diff_cat = "cp_accept_sc_not_T_isolated"
            else:
                diff_cat = f"non_accept_diff_sc={sc['verdict']}_cp={cp_p['verdict']}"

            sc_vs_cp_cells.append({
                "cell_id": r["cell_id"],
                "target_rule": r["target_rule"],
                "structure_kind": r["structure_kind"],
                "T_exec": gt["T_exec"],
                "T_isolated": gt["T_isolated"],
                "is_zero_eq_zero": gt["is_zero_eq_zero"],
                "competitor_committed_off": gt["competitor_committed_off"],
                "scoped_off_competitors": sc.get("scoped_off_competitors") or [],
                "strong_trace_scoped_comp_verdict": sc["verdict"],
                "strong_trace_scoped_comp_reason": sc["reason"],
                "certifypass_verdict": cp_p["verdict"],
                "certifypass_reason_code": cp_p["reason_code"],
                "certifypass_reason": cp_p["reason"],
                "diff_category": diff_cat,
            })

    st_acc_cp_not = (
        cat1a_off_arm_competitor_caught
        + cat1b_t_isolated_zero_eq_zero_abstained
        + cat2_non_vacuous_isolated_recall_cost
    )

    sc_vs_st = {
        "total_diffs": len(sc_vs_st_cells),
        "counts_by_gt_bucket": dict(Counter(e["gt_bucket"] for e in sc_vs_st_cells)),
        "counts_by_rule": dict(Counter(e["target_rule"] for e in sc_vs_st_cells)),
        "counts_by_scoped_off_competitors": dict(Counter(
            ",".join(e["scoped_off_competitors"]) for e in sc_vs_st_cells
        )),
        "cells": sc_vs_st_cells,
    }

    sc_vs_cp = {
        "total_diffs": len(sc_vs_cp_cells),
        "counts_by_category": dict(Counter(e["diff_category"] for e in sc_vs_cp_cells)),
        "counts_by_rule": dict(Counter(e["target_rule"] for e in sc_vs_cp_cells)),
        "cells": sc_vs_cp_cells,
    }

    return {
        "total_verdict_disagreements": (
            len(cat1a_off_arm_competitor_caught)
            + len(cat1b_t_isolated_zero_eq_zero_abstained)
            + len(cat2_non_vacuous_isolated_recall_cost)
            + len(cat3_non_accept_diffs)
        ),
        "counts": {
            "cat1a_off_arm_competitor_caught": len(cat1a_off_arm_competitor_caught),
            "cat1a_breakdown": dict(Counter(
                "+".join(e["competitor_causes"]) + ("+0eq0" if e["is_zero_eq_zero"] else "")
                for e in cat1a_off_arm_competitor_caught
            )),
            "cat1a_by_cp_verdict": dict(Counter(
                f"{e['certifypass_verdict']}({e['certifypass_reason_code']})"
                for e in cat1a_off_arm_competitor_caught
            )),
            "cat1b_t_isolated_zero_eq_zero_abstained": len(cat1b_t_isolated_zero_eq_zero_abstained),
            "cat1b_by_rule": dict(Counter(
                e["target_rule"] for e in cat1b_t_isolated_zero_eq_zero_abstained
            )),
            "cat2_non_vacuous_isolated_recall_cost": len(cat2_non_vacuous_isolated_recall_cost),
            "cat2_breakdown": dict(Counter(
                e["cost_cause"] for e in cat2_non_vacuous_isolated_recall_cost
            )),
            "cat3_non_accept_diffs": len(cat3_non_accept_diffs),
            "cat3_breakdown": dict(Counter(
                e["sub_category"] for e in cat3_non_accept_diffs
            )),
            "strong_trace_accepted_certifypass_did_not_T_exec_true": sum(1 for e in st_acc_cp_not if e["T_exec"]),
            "strong_trace_accepted_certifypass_did_not_T_isolated_true": sum(1 for e in st_acc_cp_not if e["T_isolated"]),
            "strong_trace_accepted_certifypass_did_not_0eq0": sum(1 for e in st_acc_cp_not if e["is_zero_eq_zero"]),
        },
        "cat1a_off_arm_competitor_caught": cat1a_off_arm_competitor_caught,
        "cat1b_t_isolated_zero_eq_zero_abstained": cat1b_t_isolated_zero_eq_zero_abstained,
        "cat2_non_vacuous_isolated_recall_cost": cat2_non_vacuous_isolated_recall_cost,
        "cat3_non_accept_diffs": cat3_non_accept_diffs,
        "strong_trace_scoped_comp_vs_strong_trace": sc_vs_st,
        "strong_trace_scoped_comp_vs_certifypass": sc_vs_cp,
    }


# ---------------------------------------------------------------------------
# 5. Ephemeral Docker runners (strictly paper-a-rw-*, --innodb-use-native-aio=0)
# ---------------------------------------------------------------------------
def start_probe_container(probe_image: str, host_log_dir: Path) -> tuple[str, int]:
    cname = f"paper-a-rw-probe-{os.getpid()}"
    subprocess.run(
        [
            "docker", "run", "-d", "--name", cname,
            "-v", f"{host_log_dir}:/tmp/passprobe",
            "-e", "MYSQL_PASSPROBE_LOG=/tmp/passprobe/events.jsonl",
            "-p", "127.0.0.1::3306",
            "--entrypoint", "bash",
            probe_image,
            "-c",
            "mkdir -p /tmp/mysql-data && chown -R mysql:mysql /tmp/mysql-data && "
            "/usr/local/mysql/bin/mysqld --initialize-insecure --user=mysql "
            "--basedir=/usr/local/mysql --datadir=/tmp/mysql-data --innodb-use-native-aio=0 && "
            "exec /usr/local/mysql/bin/mysqld --user=mysql --basedir=/usr/local/mysql "
            "--datadir=/tmp/mysql-data --innodb-use-native-aio=0 --bind-address=0.0.0.0 --port=3306",
        ],
        check=True, capture_output=True, text=True,
    )
    pout = subprocess.check_output(["docker", "port", cname, "3306/tcp"], text=True).strip().splitlines()[0]
    port = int(pout.rsplit(":", 1)[1])

    deadline = time.time() + 120
    ready = False
    while time.time() < deadline:
        chk = subprocess.run(
            ["docker", "exec", cname, "/usr/local/mysql/bin/mysqladmin", "ping", "--silent"],
            capture_output=True,
        )
        if chk.returncode == 0:
            ready = True
            break
        time.sleep(0.5)
    if not ready:
        raise RuntimeError(f"Probe container {cname} failed to boot within 120s")

    subprocess.run(
        [
            "docker", "exec", cname, "/usr/local/mysql/bin/mysql", "-u", "root", "-e",
            "CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY ''; "
            "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION; FLUSH PRIVILEGES;",
        ],
        check=True, capture_output=True, text=True,
    )
    return cname, port


def start_stock_container(stock_image: str) -> tuple[str, int]:
    cname = f"paper-a-rw-stock-{os.getpid()}"
    subprocess.run(
        [
            "docker", "run", "-d", "--name", cname,
            "-e", "MYSQL_ALLOW_EMPTY_PASSWORD=yes",
            "-p", "127.0.0.1::3306",
            stock_image,
            "--innodb-use-native-aio=0",
        ],
        check=True, capture_output=True, text=True,
    )
    pout = subprocess.check_output(["docker", "port", cname, "3306/tcp"], text=True).strip().splitlines()[0]
    port = int(pout.rsplit(":", 1)[1])

    deadline = time.time() + 120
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
    raise RuntimeError(f"Stock container {cname} failed to boot: {last_err}")


def stop_container(cname: str) -> None:
    if cname:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True)


def run_probe_arm(
    cur,
    log_host: Path,
    baseline_override: dict[str, str],
    switch_expr: str,
    sql: str,
) -> tuple[list[dict[str, Any]], list[tuple[Any, ...]]]:
    """Pure SQL execution on mysql94-passprobe (NO EXPLAIN, NO OPTIMIZER_TRACE)."""
    try:
        cur.execute("SET SESSION optimizer_switch='default'")
        for k, v in baseline_override.items():
            cur.execute(f"SET SESSION optimizer_switch='{k}={v}'")
        cur.execute(f"SET SESSION optimizer_switch='{switch_expr}'")
        with open(log_host, "w", encoding="utf-8") as fh:
            fh.truncate(0)
        cur.execute(sql)
        rows = list(cur.fetchall())
        raw_txt = log_host.read_text(encoding="utf-8", errors="replace").strip()
        events = [json.loads(ln) for ln in raw_txt.splitlines() if ln.strip()]
        return events, rows
    finally:
        cur.execute("SET SESSION optimizer_switch='default'")


def run_stock_arm(
    cur,
    baseline_override: dict[str, str],
    switch_expr: str,
    expect_map: dict[str, str],
    sql: str,
) -> dict[str, Any]:
    """Execute one blind arm on stock MySQL 9.4.0 with reset, readback, EXPLAIN, and OPTIMIZER_TRACE."""
    try:
        cur.execute("SET SESSION optimizer_switch='default'")
        for k, v in baseline_override.items():
            cur.execute(f"SET SESSION optimizer_switch='{k}={v}'")
        cur.execute(f"SET SESSION optimizer_switch='{switch_expr}'")
        cur.execute("SELECT @@optimizer_switch")
        rb = cp.parse_switch(cur.fetchone()[0])
        ctrl_ok = all(rb.get(k) == v for k, v in expect_map.items())

        # Fixed EXPLAIN FORMAT=TRADITIONAL
        cur.execute("EXPLAIN FORMAT=TRADITIONAL " + sql)
        desc = [d[0] for d in cur.description]
        plan_rows = [dict(zip(desc, r)) for r in cur.fetchall()]

        # OPTIMIZER_TRACE + query execution
        cur.execute(f"SET SESSION optimizer_trace_max_mem_size={cp.TRACE_MEM}")
        cur.execute("SET SESSION optimizer_trace='enabled=on'")
        cur.execute(sql)
        rows = list(cur.fetchall())
        cur.execute(
            "SELECT TRACE, MISSING_BYTES_BEYOND_MAX_MEM_SIZE "
            "FROM information_schema.OPTIMIZER_TRACE LIMIT 1"
        )
        trow = cur.fetchone()
        cur.execute("SET SESSION optimizer_trace='enabled=off'")

        trace_status = "EMPTY"
        missing_bytes = 0
        trace_obj: dict[str, Any] = {}
        if trow and trow[0]:
            missing_bytes = int(trow[1] or 0)
            try:
                trace_obj = json.loads(trow[0])
                trace_status = "OK"
            except Exception:
                trace_status = "TRACE_TRUNCATED" if missing_bytes > 0 else "TRACE_PARSE_FAIL"
        sig = cp.collect_signals(trace_obj) if trace_status == "OK" else cp.empty_signals()
        scoped = extract_scoped_trace_facts(trace_obj, plan_rows) if trace_status == "OK" else {
            "seen_selects": [],
            "seen_aliases": [],
            "renumber_edges": [],
            "derived": [],
            "dcp": [],
            "s2d": [],
            "sj": [],
            "mat": [],
            "in2exists": [],
            "dupweed": [],
        }

        return {
            "control_ok": ctrl_ok,
            "plan_rows": plan_rows,
            "rows": cp.norm_rows(rows),
            "trace_status": trace_status,
            "trace_missing_bytes": missing_bytes,
            "signals": sig,
            "scoped_trace": scoped,
        }
    finally:
        cur.execute("SET SESSION optimizer_trace='enabled=off'")
        cur.execute("SET SESSION optimizer_switch='default'")


def run_live_evaluation(
    corpus_path: Path,
    probe_image: str,
    out_path: Path,
) -> dict[str, Any]:
    if pymysql is None:
        raise RuntimeError("pymysql is required for --run")

    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    cells = corpus["cells"]
    recomputed_hash = compute_corpus_sha256(cells)
    assert recomputed_hash == corpus["corpus_sha256"], (
        f"Frozen corpus SHA-256 mismatch: expected {corpus['corpus_sha256']}, got {recomputed_hash}"
    )

    stock_image = resolve_stock_mysql_image()
    t0 = time.perf_counter()
    probe_cname = ""
    stock_cname = ""
    records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="paper_a_rw_probe_") as td:
        os.chmod(td, 0o777)
        log_host = Path(td) / "events.jsonl"
        log_host.write_text("", encoding="utf-8")
        os.chmod(log_host, 0o666)

        try:
            print(f"Booting pass-probe container ({probe_image})...", flush=True)
            probe_cname, probe_port = start_probe_container(probe_image, Path(td))
            print(f"Booting stock MySQL container ({stock_image})...", flush=True)
            stock_cname, stock_port = start_stock_container(stock_image)

            p_conn = pymysql.connect(
                host="127.0.0.1", port=probe_port, user="root", password="",
                charset="utf8mb4", autocommit=True,
            )
            s_conn = pymysql.connect(
                host="127.0.0.1", port=stock_port, user="root", password="",
                charset="utf8mb4", autocommit=True,
            )
            probe_db = f"rw_probe_{os.getpid()}"
            stock_db = f"rw_stock_{os.getpid()}"
            try:
                with p_conn.cursor() as p_cur, s_conn.cursor() as s_cur:
                    for idx, cell in enumerate(cells, 1):
                        base_ov = cell.get("baseline_override") or {}

                        # 1. Pure SQL execution on mysql94-passprobe:latest (NO EXPLAIN, NO TRACE)
                        p_cur.execute(f"DROP DATABASE IF EXISTS `{probe_db}`")
                        p_cur.execute(f"CREATE DATABASE `{probe_db}`")
                        p_cur.execute(f"USE `{probe_db}`")
                        p_cur.execute("SET SESSION max_execution_time=5000")
                        for st in cell["setup_stmts"]:
                            p_cur.execute(st)

                        ev_on, p_rows_on = run_probe_arm(p_cur, log_host, base_ov, cell["on_switch"], cell["sql"])
                        ev_off, p_rows_off = run_probe_arm(p_cur, log_host, base_ov, cell["off_switch"], cell["sql"])
                        gt = summarize_probe_ground_truth(cell, ev_on, ev_off, p_rows_on, p_rows_off)

                        # 2. Blind evaluation on stock mysql:9.4.0
                        s_cur.execute(f"DROP DATABASE IF EXISTS `{stock_db}`")
                        s_cur.execute(f"CREATE DATABASE `{stock_db}`")
                        s_cur.execute(f"USE `{stock_db}`")
                        s_cur.execute("SET SESSION max_execution_time=5000")
                        for st in cell["setup_stmts"]:
                            s_cur.execute(st)

                        arm_on = run_stock_arm(s_cur, base_ov, cell["on_switch"], cell["expect_on"], cell["sql"])
                        arm_off = run_stock_arm(s_cur, base_ov, cell["off_switch"], cell["expect_off"], cell["sql"])
                        preds = eval_all_predictors(cell, arm_on, arm_off)

                        # Cross-check read-only probe equivalence: BOTH row counts AND canonical normalized
                        # row multisets (ON and OFF arms) between passprobe and stock mysql:9.4.0!
                        row_parity = compare_probe_vs_stock_rows(
                            p_rows_on, p_rows_off, arm_on["rows"], arm_off["rows"]
                        )
                        stock_rows_match_probe = row_parity["count_match"]

                        records.append({
                            "cell_id": cell["cell_id"],
                            "source": cell["source"],
                            "source_file": cell["source_file"],
                            "source_line": cell["source_line"],
                            "target_rule": cell["target_rule"],
                            "stratum": cell["stratum"],
                            "structure_kind": cell["structure_kind"],
                            "target_block_spec": cell["target_block_spec"],
                            "baseline_override": base_ov,
                            "stock_rows_match_probe": stock_rows_match_probe,
                            "stock_rows_count_match_probe": row_parity["count_match"],
                            "stock_multiset_match_probe_on": row_parity["multiset_match_on"],
                            "stock_multiset_match_probe_off": row_parity["multiset_match_off"],
                            "stock_multiset_match_probe": row_parity["multiset_match"],
                            "probe_multiset_hash_on": row_parity["probe_multiset_hash_on"],
                            "probe_multiset_hash_off": row_parity["probe_multiset_hash_off"],
                            "stock_multiset_hash_on": row_parity["stock_multiset_hash_on"],
                            "stock_multiset_hash_off": row_parity["stock_multiset_hash_off"],
                            "trace_status_on": arm_on["trace_status"],
                            "trace_status_off": arm_off["trace_status"],
                            "trace_missing_bytes_on": arm_on["trace_missing_bytes"],
                            "trace_missing_bytes_off": arm_off["trace_missing_bytes"],
                            "ground_truth": gt,
                            "predictors": preds,
                        })
                        if idx % 20 == 0 or idx == len(cells):
                            print(
                                f"[{idx:3d}/{len(cells)}] {cell['cell_id']:20s} "
                                f"T_exec={int(gt['T_exec'])} T_iso={int(gt['T_isolated'])} "
                                f"0=0={int(gt['is_zero_eq_zero'])} "
                                f"MS={int(row_parity['multiset_match'])} "
                                f"ST={preds['StrongTrace+Abstain']['verdict']:7s} "
                                f"SC={preds['StrongTrace+ScopedComp']['verdict']:7s} "
                                f"CP={preds['CertifyPass']['verdict']:7s}({preds['CertifyPass']['reason_code']})",
                                flush=True,
                            )
                    p_cur.execute(f"DROP DATABASE IF EXISTS `{probe_db}`")
                    s_cur.execute(f"DROP DATABASE IF EXISTS `{stock_db}`")
            finally:
                p_conn.close()
                s_conn.close()
        finally:
            stop_container(stock_cname)
            stop_container(probe_cname)

    summary = build_score_summary(records)
    disagreement_audit = build_disagreement_audit(records)
    probe_img_id = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", probe_image], text=True
    ).strip()
    stock_img_id = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", stock_image], text=True
    ).strip()

    multiset_mismatches = [
        {
            "cell_id": r["cell_id"],
            "target_rule": r["target_rule"],
            "source_file": r["source_file"],
            "count_match": r["stock_rows_count_match_probe"],
            "multiset_match_on": r["stock_multiset_match_probe_on"],
            "multiset_match_off": r["stock_multiset_match_probe_off"],
            "rows_on": r["ground_truth"]["rows_on"],
            "rows_off": r["ground_truth"]["rows_off"],
        }
        for r in records
        if not r["stock_multiset_match_probe"]
    ]

    gt_stats = {
        "total_cells": len(records),
        "T_exec_true": sum(1 for r in records if r["ground_truth"]["T_exec"]),
        "T_isolated_true": sum(1 for r in records if r["ground_truth"]["T_isolated"]),
        "T_exec_true_but_preempted_off": sum(
            1 for r in records if r["ground_truth"]["T_exec"] and not r["ground_truth"]["T_isolated"]
        ),
        "other_block_committed_on_cells": sum(
            1 for r in records if r["ground_truth"]["other_block_committed_on"]
        ),
        "zero_eq_zero_cells": sum(1 for r in records if r["ground_truth"]["is_zero_eq_zero"]),
        "rows_equal_cells": sum(1 for r in records if r["ground_truth"]["rows_equal"]),
        "stock_rows_match_probe_all": all(r["stock_rows_match_probe"] for r in records),
        "stock_rows_count_match_probe_count": sum(1 for r in records if r["stock_rows_count_match_probe"]),
        "stock_multiset_match_probe_count": sum(1 for r in records if r["stock_multiset_match_probe"]),
        "stock_multiset_match_probe_all": all(r["stock_multiset_match_probe"] for r in records),
        "stock_multiset_mismatch_cells": [m["cell_id"] for m in multiset_mismatches],
        "stock_multiset_mismatch_details": multiset_mismatches,
        "competitor_off_counts": dict(Counter(
            c for r in records for c in r["ground_truth"]["competitor_committed_off"]
        )),
        "by_rule_truth": {
            rule: {
                "total": sum(1 for r in records if r["target_rule"] == rule),
                "T_exec_true": sum(1 for r in records if r["target_rule"] == rule and r["ground_truth"]["T_exec"]),
                "T_isolated_true": sum(1 for r in records if r["target_rule"] == rule and r["ground_truth"]["T_isolated"]),
                "zero_eq_zero": sum(1 for r in records if r["target_rule"] == rule and r["ground_truth"]["is_zero_eq_zero"]),
                "other_block_on": sum(1 for r in records if r["target_rule"] == rule and r["ground_truth"]["other_block_committed_on"]),
            }
            for rule in TARGET_RULES
        },
    }

    payload = {
        "schema_version": "1.0",
        "zero_llm": True,
        "engine_version": "9.4.0",
        "corpus_path": str(corpus_path.relative_to(ARTIFACT_ROOT)) if corpus_path.is_relative_to(ARTIFACT_ROOT) else str(corpus_path),
        "corpus_sha256": recomputed_hash,
        "seed": corpus["seed"],
        "probe_image": probe_image,
        "probe_image_id": probe_img_id,
        "stock_image": stock_image,
        "stock_image_id": stock_img_id,
        "runtime_seconds": round(time.perf_counter() - t0, 2),
        "ground_truth_stats": gt_stats,
        "summary": summary,
        "disagreement_audit": disagreement_audit,
        "records": records,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(records)} cells, runtime={payload['runtime_seconds']}s)", flush=True)
    return payload


def run_selftest() -> int:
    # 0. Test MySQL trace identifier normalization (including "`` `dt1`" derived form)
    assert _clean_ident("`` `dt1`") == "dt1"
    assert _clean_ident(" `dg`") == "dg"
    assert _clean_ident("`db`.`t1` `alias1`") == "alias1"
    assert expand_renumbered_selects(
        {2},
        [{"pass": "query_block", "event": "renumber", "parent_select": 2, "target_select": 4}],
    ) == {2, 4}

    # 1. Test separated ground-truth fields + dual T_exec / T_isolated on synthetic probe events
    dm_cell = {
        "cell_id": "test_dm_wrap",
        "source": "mysql_mtr",
        "source_file": "t/derived.test",
        "target_rule": "derived_merge",
        "structure_kind": "multi_block",
        "on_switch": "derived_merge=on",
        "off_switch": "derived_merge=off",
        "expect_on": {"derived_merge": "on"},
        "expect_off": {"derived_merge": "off"},
        "proxy_pos_mode": "unmarked",
        "proxy_inner_table": "t1",
        "proxy_markers": ["<derived"],
        "target_block_spec": {
            "kind": "derived",
            "alias": "d_in",
            "select_number": 3,
            "branch_select_numbers": [3],
        },
    }
    gt_wrap = summarize_probe_ground_truth(
        dm_cell,
        events_on=[
            {"pass": "derived_merge", "event": "commit", "parent_select": 1, "target_select": 2, "alias": "d_out"},
            {"pass": "derived_merge", "event": "guard_unmergeable", "parent_select": 2, "target_select": 3, "alias": "d_in"},
        ],
        events_off=[
            {"pass": "derived_merge", "event": "guard_switch_or_hint_off", "parent_select": 1, "target_select": 2, "alias": "d_out"},
        ],
        rows_on=[(1,), (2,)],
        rows_off=[(1,), (2,)],
    )
    assert gt_wrap["target_committed_on"] is False
    assert gt_wrap["other_block_committed_on"] is True and gt_wrap["other_block_commit_count_on"] == 1
    assert gt_wrap["T_exec"] is False and gt_wrap["T_isolated"] is False

    # 1b. Test CTE referenced inside a subquery: semijoin (alias=None, select#=2) must NOT
    # be misattributed as a competitor on the CTE (alias="cte", MySQL select#=3) even when
    # AST definition-order select_number for the CTE is 2.
    cte_in_subq_cell = dict(
        dm_cell,
        cell_id="test_cte_in_subq_no_false_comp",
        target_block_spec={
            "kind": "cte",
            "alias": "cte",
            "select_number": 2,
            "branch_select_numbers": [2],
        },
    )
    gt_cte = summarize_probe_ground_truth(
        cte_in_subq_cell,
        events_on=[
            {"pass": "derived_merge", "event": "commit", "parent_select": 2, "target_select": 3, "alias": "cte"},
            {"pass": "semijoin", "event": "commit", "parent_select": 1, "target_select": 2, "alias": None},
        ],
        events_off=[
            {"pass": "derived_merge", "event": "guard_switch_or_hint_off", "parent_select": 2, "target_select": 3, "alias": "cte"},
            {"pass": "semijoin", "event": "commit", "parent_select": 1, "target_select": 2, "alias": None},
        ],
        rows_on=[(1,)],
        rows_off=[(1,)],
    )
    assert gt_cte["T_exec"] is True and gt_cte["T_isolated"] is True, gt_cte
    assert gt_cte["competitor_committed_on"] == [] and gt_cte["competitor_committed_off"] == []

    # 2. Test preemption separation: T_exec=True, T_isolated=False when competitor commits on OFF
    sj_cell = {
        "cell_id": "test_sj_preempt",
        "source": "mysql_mtr",
        "source_file": "include/subquery_sj.inc",
        "target_rule": "semijoin",
        "structure_kind": "single_block",
        "on_switch": "semijoin=on",
        "off_switch": "semijoin=off",
        "expect_on": {"semijoin": "on"},
        "expect_off": {"semijoin": "off"},
        "proxy_pos_mode": "semijoin",
        "proxy_inner_table": "t2",
        "proxy_markers": ["semijoin"],
        "target_block_spec": {
            "kind": "subquery",
            "alias": None,
            "select_number": 2,
            "branch_select_numbers": [2],
        },
    }
    gt_sj = summarize_probe_ground_truth(
        sj_cell,
        events_on=[
            {"pass": "semijoin", "event": "commit", "parent_select": 1, "target_select": 2, "alias": None, "detail": "semijoin"},
            {"pass": "duplicateweedout", "event": "commit", "parent_select": 1, "target_select": 2, "alias": "(sj-nest)"},
        ],
        events_off=[
            {"pass": "semijoin", "event": "guard_not_sj", "parent_select": 1, "target_select": 2, "alias": None},
            {"pass": "materialization", "event": "commit", "parent_select": 1, "target_select": 2, "alias": None, "detail": "SUBQ_MATERIALIZATION"},
        ],
        rows_on=[(1,)],
        rows_off=[(1,)],
    )
    assert gt_sj["T_exec"] is True
    assert gt_sj["T_isolated"] is False
    assert gt_sj["competitor_committed_off"] == ["materialization"]

    # 3. Test StrongTrace+Abstain truncation abstention & query-block scoping
    tr_on = {"steps": [{"join_preparation": {"select#": 1}}, {"derived": {"table": "`d_out`", "select#": 2, "merged": True}}, {"derived": {"table": "`d_in`", "select#": 3, "materialized": True}}]}
    tr_off = {"steps": [{"join_preparation": {"select#": 1}}, {"derived": {"table": "`d_out`", "select#": 2, "materialized": True}}, {"derived": {"table": "`d_in`", "select#": 3, "materialized": True}}]}
    arm_on_ok = {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_on)}
    arm_off_ok = {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_off)}
    st_res = eval_strong_trace_abstain(dm_cell, arm_on_ok, arm_off_ok)
    assert st_res["verdict"] == "REJECT" and st_res["claim"] is False, st_res

    arm_trunc = dict(arm_on_ok, trace_missing_bytes=128)
    st_trunc = eval_strong_trace_abstain(dm_cell, arm_trunc, arm_off_ok)
    assert st_trunc["verdict"] == "ABSTAIN" and st_trunc["claim"] is None, st_trunc

    # 3b. Test canonical row-multiset parity (same count, different content MUST fail!)
    rp_same = compare_probe_vs_stock_rows(
        [(2, "b"), (1, "a")], [(1, None)],
        cp.norm_rows([(1, "a"), (2, "b")]), cp.norm_rows([(1, None)]),
    )
    assert rp_same["count_match"] is True and rp_same["multiset_match"] is True, rp_same
    rp_diff = compare_probe_vs_stock_rows(
        [(1, "a"), (2, "b")], [(1, "x")],
        cp.norm_rows([(1, "a"), (2, "c")]), cp.norm_rows([(1, "x")]),
    )
    assert rp_diff["count_match"] is True and rp_diff["multiset_match_on"] is False and rp_diff["multiset_match"] is False, rp_diff

    # 3c. Test StrongTrace+ScopedComp: catches same-block OFF-arm competitors (dcp on derived_merge,
    # in_to_exists / materialization on semijoin, semijoin+dupweed on materialization) and ignores
    # competing passes on OTHER query blocks (no unscoped blocked_by false reject!).
    dm_target_cell = dict(
        dm_cell,
        cell_id="test_dm_dcp_off",
        target_block_spec={"kind": "derived", "alias": "d_in", "select_number": 3, "branch_select_numbers": [3]},
    )
    tr_dm_on = {"steps": [{"join_preparation": {"select#": 1}}, {"derived": {"table": "`d_in`", "select#": 3, "merged": True}}]}
    tr_dm_off_dcp = {
        "steps": [
            {"join_preparation": {"select#": 1}},
            {"derived": {"table": "`d_in`", "select#": 3, "materialized": True}},
            {"condition_pushdown_to_derived": {"table": "`d_in`", "pushdown_to_query_blocks": [{"query_block": 3, "pushed_where_condition": "a > 1"}]}},
        ]
    }
    tr_dm_off_other_subq = {
        "steps": [
            {"join_preparation": {"select#": 1}},
            {"derived": {"table": "`d_in`", "select#": 3, "materialized": True}},
            {"transformation": {"select#": 4, "from": "IN (SELECT)", "to": "semijoin", "chosen": True}},
        ]
    }
    a_dm_on = {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_dm_on)}
    a_dm_off_dcp = {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_dm_off_dcp)}
    a_dm_off_other = {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_dm_off_other_subq)}
    sc_dm_dcp = eval_strong_trace_scoped_comp(dm_target_cell, a_dm_on, a_dm_off_dcp)
    assert sc_dm_dcp["verdict"] == "REJECT" and sc_dm_dcp["scoped_off_competitors"] == ["derived_condition_pushdown"], sc_dm_dcp
    sc_dm_other = eval_strong_trace_scoped_comp(dm_target_cell, a_dm_on, a_dm_off_other)
    assert sc_dm_other["verdict"] == "ACCEPT" and sc_dm_other["scoped_off_competitors"] == [], sc_dm_other

    # Semijoin OFF falling back to in_to_exists vs materialization vs clean EXISTS (no competitor)
    tr_sj_on = {"steps": [{"join_preparation": {"select#": 1}}, {"transformation": {"select#": 2, "from": "IN (SELECT)", "to": "semijoin", "chosen": True}}]}
    tr_sj_off_i2e = {"steps": [{"join_preparation": {"select#": 1}}, {"transformation": {"select#": 2, "from": "IN (SELECT)", "to": "EXISTS (CORRELATED SELECT)", "chosen": True}}]}
    tr_sj_off_mat = {
        "steps": [
            {"join_preparation": {"select#": 1}},
            {"transformation": {"select#": 2, "from": "IN (SELECT)", "to": "EXISTS (CORRELATED SELECT)", "chosen": True}},
            {"join_optimization": {"select#": 2, "steps": [{"subq_mat_decision": {"chosen": True}}]}},
        ]
    }
    tr_sj_off_clean = {"steps": [{"join_preparation": {"select#": 1}}, {"join_optimization": {"select#": 2, "steps": []}}]}
    a_sj_on = {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_sj_on)}
    sc_sj_i2e = eval_strong_trace_scoped_comp(sj_cell, a_sj_on, {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_sj_off_i2e)})
    assert sc_sj_i2e["verdict"] == "REJECT" and sc_sj_i2e["scoped_off_competitors"] == ["in_to_exists"], sc_sj_i2e
    sc_sj_mat = eval_strong_trace_scoped_comp(sj_cell, a_sj_on, {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_sj_off_mat)})
    assert sc_sj_mat["verdict"] == "REJECT" and sc_sj_mat["scoped_off_competitors"] == ["materialization"], sc_sj_mat
    sc_sj_clean = eval_strong_trace_scoped_comp(sj_cell, a_sj_on, {"control_ok": True, "trace_status": "OK", "trace_missing_bytes": 0, "scoped_trace": extract_scoped_trace_facts(tr_sj_off_clean)})
    assert sc_sj_clean["verdict"] == "ACCEPT" and sc_sj_clean["scoped_off_competitors"] == [], sc_sj_clean

    # 4. If results JSON exists, verify arithmetic, multiset parity fields, & corpus SHA-256 consistency!
    if DEFAULT_OUT.is_file() and DEFAULT_CORPUS.is_file():
        res = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
        corp = json.loads(DEFAULT_CORPUS.read_text(encoding="utf-8"))
        assert res["corpus_sha256"] == corp["corpus_sha256"]
        assert len(res["records"]) == len(corp["cells"])
        re_sum = build_score_summary(res["records"])
        assert re_sum == res["summary"], "Summary mismatch vs recomputed records!"
        assert "StrongTrace+ScopedComp" in res["summary"]["T_isolated"]["overall"]
        re_dis = build_disagreement_audit(res["records"])
        assert re_dis["counts"] == res["disagreement_audit"]["counts"], "Disagreement counts mismatch!"
        assert "cat_i_confounder_caught_by_certifypass" not in res["disagreement_audit"]["counts"]
        assert "cat1a_off_arm_competitor_caught" in res["disagreement_audit"]["counts"]
        assert "cat1b_t_isolated_zero_eq_zero_abstained" in res["disagreement_audit"]["counts"]
        gt_s = res["ground_truth_stats"]
        assert gt_s["stock_multiset_match_probe_count"] == sum(
            1 for r in res["records"] if r["stock_multiset_match_probe"]
        )
        assert gt_s["stock_multiset_match_probe_all"] == all(
            r["stock_multiset_match_probe"] for r in res["records"]
        )

    print("eval_real_workload_probe.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true", help="Run offline unit tests")
    ap.add_argument("--run", action="store_true", help="Run live dual-container evaluation")
    ap.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    ap.add_argument("--probe-image", default=DEFAULT_PROBE_IMAGE)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    if args.selftest:
        return run_selftest()
    if args.run:
        run_live_evaluation(args.corpus, args.probe_image, args.out)
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
