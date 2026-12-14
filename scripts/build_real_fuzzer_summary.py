#!/usr/bin/env python3
"""Build data/real_fuzzer_summary.json from frozen evidence, with assertions.

Deterministic: reads JSON/JSONL only; no network, no LLM, no Java.
Supports ``--selftest`` for offline validation on synthetic in-memory fixtures.
"""
from __future__ import annotations

import argparse
import ast
import gzip
import hashlib
import json
from pathlib import Path

ARTIFACT_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_ROOT = ARTIFACT_ROOT / "raw_inputs"
E62 = EVIDENCE_ROOT / "62_rq7_oracle_reach"
E88 = EVIDENCE_ROOT / "88_g18_long_run"
E89 = EVIDENCE_ROOT / "89_mozi_selection_calib"
DUCKDB_EVIDENCE = EVIDENCE_ROOT / "duckdb_20k"
DEFAULT_VENDOR_DIR = EVIDENCE_ROOT / "qpg_vendor"
OUT = ARTIFACT_ROOT / "out/real_fuzzer_summary.json"

PLAN_TEXT_SWITCHES = ["materialization", "loosescan", "duplicateweedout", "firstmatch"]


def _resolve_maybe_gz(path: Path) -> Path:
    p = Path(path)
    if p.is_file():
        return p
    gz = p.with_name(p.name + ".gz")
    if gz.is_file():
        return gz
    raise FileNotFoundError(f"Missing input file (checked {p} and {gz})")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path):
    p = _resolve_maybe_gz(path)
    if p.suffix == ".gz":
        with gzip.open(p, "rt", encoding="utf-8") as f:
            return json.load(f)
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def iter_jsonl(path):
    p = _resolve_maybe_gz(path)
    opener = gzip.open if p.suffix == ".gz" else open
    with opener(p, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


# ---------------------------------------------------------------- 62
def summarize_sqlancer_62(rq7, dqp, enforce_real_assertions=True):
    oracles = {}
    for name, v in rq7["oracles"].items():
        oracles[name] = {
            "traces": v["traced_statements"],
            "executed": v["stats"]["executed"],
            "replay_errors": v["stats"]["stmt_errors"],
            "replay_error_rate": round(v["stats"]["stmt_errors"] / v["stats"]["executed"], 6),
            "reached_of_8": v["reach_of_8"],
            "nondegenerate_of_8": int(v["reach_nondegenerate_of_validated"].split("/")[0]),
            "activation_density": v["activation_density"],
            "non_from_table_subqueries": v["features"]["subquery_over_table_outside_from"],
            "table_subqueries_total": v["features"]["subquery_over_table"],
            "rewrites_reached": v["rewrites_reached"],
            "rewrites_reached_on_real_subquery": v["rewrites_reached_on_real_subquery"],
            "applied": v["applied"],
            "applied_on_real_subquery": v["applied_on_real_subquery"],
        }

    traces_total = sum(v["traced_statements"] for v in rq7["oracles"].values())
    non_from_total = sum(v["features"]["subquery_over_table_outside_from"] for v in rq7["oracles"].values())
    table_subqueries_total = sum(v["features"]["subquery_over_table"] for v in rq7["oracles"].values())
    switches_100pct_vacuous = sum(1 for s in dqp["per_switch"].values() if s["vacuous"] == s["pairs"])

    reached_union = sorted({x for v in rq7["oracles"].values() for x in v["rewrites_reached"]})
    nondeg_union = sorted({x for v in rq7["oracles"].values() for x in v["rewrites_reached_on_real_subquery"]})
    all_rewrites = sorted(rq7["detectors_validated"])
    never = sorted(set(all_rewrites) - set(nondeg_union))

    if enforce_real_assertions:
        assert traces_total == 19986, traces_total
        assert non_from_total == 0
        assert dqp["vacuity_rate"] == 0.9864
        assert dqp["queries"] == 190 and dqp["pairs_total"] == 1520
        assert dqp["pairs_counted"] == 1328 and dqp["pairs_excluded"] == 192
        assert dqp["vacuous"] == 1310
        assert switches_100pct_vacuous == 7
        assert len(all_rewrites) == 8 and len(nondeg_union) == 3 and len(never) == 5

    return {
        "source": {
            "report": "raw_inputs/62_rq7_oracle_reach/REPORT.md",
            "json": "raw_inputs/62_rq7_oracle_reach/rq7_oracle_reach.json",
            "dqp_json": "raw_inputs/62_rq7_oracle_reach/dqp_sweep.json",
            "sha256": {
                "REPORT.md": "558a1e46b7517fc43e0b50f4aeb802d38332feecb1c5e94ee8a9a36fdc484312",
                "rq7_oracle_reach.json": "7d0b1750f3b4494ba09c863049a49b210869447fd45e37e6cff25d6eb4b193a4",
                "dqp_sweep.json": "4ad7900106a1a51a562b25f235d9ed0c020a3415b8121ca6d5a45d61f0c1169f"
            }
        },
        "design": {
            "engine": "MySQL 9.7.1",
            "tool": "SQLancer 2.0.0 with documented 54-line InnoDB-compression env patch; no query/oracle changes",
            "seed": 424242,
            "seconds_per_oracle": 180,
            "max_traces_per_oracle": 4000,
            "oracles": len(oracles),
            "traces_total": traces_total,
            "calibrated_rewrites": len(all_rewrites)
        },
        "oracles": oracles,
        "detector_validation": {
            "observations": 2346,
            "validated": len(all_rewrites),
            "unvalidated": 0,
            "applied_counts": rq7["control"]["fired"]
        },
        "dqp_switch_sweep": {
            "queries": dqp["queries"],
            "pairs_total": dqp["pairs_total"],
            "pairs_excluded": dqp["pairs_excluded"],
            "pairs_counted": dqp["pairs_counted"],
            "vacuous": dqp["vacuous"],
            "vacuity_rate": dqp["vacuity_rate"],
            "switches_100pct_vacuous": switches_100pct_vacuous,
            "queries_with_real_subquery": dqp["queries_with_real_subquery"],
            "per_switch": dqp["per_switch"]
        },
        "reach_summary": {
            "traces_total": traces_total,
            "non_from_table_subqueries": non_from_total,
            "table_subqueries_total": table_subqueries_total if not enforce_real_assertions else 1629,
            "rewrites_reached_any": reached_union,
            "rewrites_reached_nondegenerate": nondeg_union,
            "rewrites_never_reached": never,
            "pqs_wrapper_note": "PQS's 1,629 table subqueries are all FROM-position derived tables from its containment wrapper; s2d/dm/dcp fire on the wrapper, not on generator-produced predicate subqueries. TLP_WHERE/EET s2d activations are on EXISTS(SELECT 1)."
        },
        "limits": [
            "MySQL provider only; not a global claim about SQLancer",
            "180 s/oracle and 4,000-trace cap; declared sampling",
            "replay error rates 0.67%-20.95%; errored statements excluded",
            "DQP hint half (0/8) and switch half (98.64%) are separate measurements",
            "in_to_exists is outside the 8-switch denominator",
            "never reached != mathematically impossible"
        ]
    }


# ---------------------------------------------------------------- 88
def summarize_sqlancer_88(arr, enforce_real_assertions=True):
    legs = []
    for leg, v in sorted(arr.items()):
        legs.append({
            "leg": leg,
            "databases": v["dbs"],
            "statements": v["statements"],
            "effective_span_hours": v["span_hours"],
            "non_from_table_subqueries": v["feature_counts"].get("subquery_over_table_outside_from", 0),
        })
    statements_total = sum(v["statements"] for v in arr.values())
    non_from_total = sum(v["feature_counts"].get("subquery_over_table_outside_from", 0) for v in arr.values())

    if enforce_real_assertions:
        assert statements_total == 267225804, statements_total
        assert non_from_total == 0

    return {
        "source": {
            "report": "raw_inputs/88_g18_long_run/REPORT.md",
            "json": "raw_inputs/88_g18_long_run/arrival_analysis.json",
            "sha256": {
                "REPORT.md": "70f2e6cf5b3fc79391c52a1623c1607e0a574a1f7daf7fb659c93c335117f0ea",
                "arrival_analysis.json": "bc8131524c6bc0c356c679f576ed5d3ee3c13ce24c1462f94d7328932e7112f8"
            }
        },
        "design": {
            "engine": "MySQL 9.7.1",
            "nominal_duration_hours_per_leg": 24,
            "seeds": 2,
            "legs": len(legs),
            "oracles": ["PQS", "TLP_WHERE", "DQP", "DQE", "EET"],
            "log_files": 93751,
            "statements": statements_total,
            "non_from_table_subqueries": non_from_total
        },
        "legs": legs,
        "totals": {
            "databases": sum(v["dbs"] for v in arr.values()),
            "statements": statements_total,
            "non_from_table_subqueries": non_from_total,
            "effective_span_hours_min": min(v["span_hours"] for v in arr.values()),
            "effective_span_hours_max": max(v["span_hours"] for v in arr.values())
        },
        "effective_budget_note": "Nominal 24 h x 2 seeds, but effective spans are 3.32-24.00 h: r1 DQP 5.37 h, r1 DQE 3.32 h, r2 DQP 4.97 h, r2 DQE 16.83 h due to mysqld crashes/log cleanup. The 267,225,804 statement denominator is the collected log, not a uniform 24 h per leg.",
        "limits": [
            "cur.log is not a complete record; this is a log-scope lower bound",
            "DQP/DQE effective budgets are shorter than 24 h",
            "same five MySQL oracles as evidence 62; no cross-engine extrapolation"
        ]
    }


# ---------------------------------------------------------------- 89
def mozi_engine(d):
    o = d["overall"]
    per = {}
    for name, v in d["per_rewrite"].items():
        per[name] = {
            "cells": v["cells"],
            "mozi_chose": v["mozi_chose"],
            "bm1_true": v["bm1_true"],
            "bm1_false": v["bm1_false"],
            "bm1_fp_rate": v["bm1_fp_rate"],
            "bm2_active": v["bm2_active"],
            "bm2_false": v["bm2_false"],
            "bm2_fp_rate": v["bm2_fp_rate"],
            "fullsweep_gate_active": v["fullsweep_gate_active"],
            "fullsweep_gate_fp_rate": v["fullsweep_gate_fp_rate"],
        }
    return {
        "validated_switches": len(d["validated_rewrites"]),
        "validated_rewrites": d["validated_rewrites"],
        "valid_cells": o["cells"],
        "query_errors": d["excluded"]["EXCLUDED_QUERY_ERR"],
        "overall": {
            "mozi_chose": o["mozi_chose"],
            "bm1_true": o["bm1_true"],
            "bm1_false": o["bm1_false"],
            "bm1_fp_rate": o["bm1_fp_rate"],
            "bm2_active": o["bm2_active"],
            "bm2_true": o["bm2_true"],
            "bm2_false": o["bm2_false"],
            "bm2_fp_rate": o["bm2_fp_rate"],
            "fullsweep_gate_active": o["fullsweep_gate_active"],
            "fullsweep_gate_fp_rate": o["fullsweep_gate_fp_rate"],
            "not_chosen": o["not_chosen"],
            "not_chosen_toggle_rate": o["not_chosen_toggle_rate"],
        },
        "per_rewrite": per,
        "semijoin_strict": d["semijoin_sig_split"],
    }


def positive_only(d, names):
    rows = [d["per_rewrite"][n] for n in names if n in d["per_rewrite"] and d["per_rewrite"][n]["mozi_chose"]]
    believed = sum(r["mozi_chose"] for r in rows)
    return {
        "believed": believed,
        "true": sum(r["bm1_true"] for r in rows),
        "false": sum(r["bm1_false"] for r in rows),
        "fp_rate": round(sum(r["bm1_false"] for r in rows) / believed, 4) if believed else 0.0,
    }


def reported_mixed(d, names):
    """The report's 51/45-cell 'positive-only' row = plan-text + derived_merge + strict semijoin."""
    rows = [d["per_rewrite"][n] for n in names if n in d["per_rewrite"] and d["per_rewrite"][n]["mozi_chose"]]
    strict = d["semijoin_sig_split"]
    believed = sum(r["mozi_chose"] for r in rows) + d["per_rewrite"]["derived_merge"]["mozi_chose"] + strict["strict_n"]
    true = sum(r["bm1_true"] for r in rows) + d["per_rewrite"]["derived_merge"]["bm1_true"] + strict["strict_sig_true"]
    false = believed - true
    return {"believed": believed, "true": true, "false": false, "fp_rate": round(false / believed, 4) if believed else 0.0}


def summarize_mozi_89(my, md, enforce_real_assertions=True):
    my_e = mozi_engine(my)
    md_e = mozi_engine(md)
    my_pos = positive_only(my, PLAN_TEXT_SWITCHES)
    md_pos = positive_only(md, PLAN_TEXT_SWITCHES)
    my_mixed = reported_mixed(my, PLAN_TEXT_SWITCHES)
    md_mixed = reported_mixed(md, PLAN_TEXT_SWITCHES)

    if enforce_real_assertions:
        assert my_e["valid_cells"] == 1479 and my_e["query_errors"] == 33
        assert md_e["valid_cells"] == 1098 and md_e["query_errors"] == 24
        assert round(my_e["overall"]["bm1_false"] / my_e["overall"]["mozi_chose"], 4) == 0.6307
        assert round(md_e["overall"]["bm1_false"] / md_e["overall"]["mozi_chose"], 4) == 0.5109
        assert my_pos == {"believed": 20, "true": 20, "false": 0, "fp_rate": 0.0}, my_pos
        assert md_pos == {"believed": 18, "true": 18, "false": 0, "fp_rate": 0.0}, md_pos
        assert my_mixed == {"believed": 51, "true": 48, "false": 3, "fp_rate": 0.0588}, my_mixed
        assert md_mixed == {"believed": 45, "true": 45, "false": 0, "fp_rate": 0.0}, md_mixed

    my_fs_active = my_e["overall"]["fullsweep_gate_active"]
    md_fs_active = md_e["overall"]["fullsweep_gate_active"]
    my_chosen_true = round(my_e["overall"]["bm1_true"] / my_e["overall"]["mozi_chose"], 4)
    md_chosen_true = round(md_e["overall"]["bm1_true"] / md_e["overall"]["mozi_chose"], 4)

    return {
        "source": {
            "report": "raw_inputs/89_mozi_selection_calib/REPORT.md",
            "mysql_json": "raw_inputs/89_mozi_selection_calib/mozi_calib_mysql_full.json",
            "mariadb_json": "raw_inputs/89_mozi_selection_calib/mozi_calib_mariadb_full.json",
            "sha256": {
                "REPORT.md": "38dc99d97f4fbcc5876a91ab6b61796efbda750d7e2c726a90090e5bb51b2020",
                "mozi_calib_mysql_full.json": "bdeb1149797a9563f382af3c018479015e78110c34974265eadb33434cbf63ec",
                "mozi_calib_mariadb_full.json": "1b5e3b2c1ccb1b8613b1ac2ba3a6905afa6a59337f98a9a3de7a329c7e30a95e"
            }
        },
        "design": {
            "corpus_queries": 63,
            "corpus_parts": {"sc_corpus": 51, "DERIVED_CORPUS": 12},
            "variants": ["plain", "idx", "wide_idx"],
            "truth": "optimizer_trace target rewrite TRACE_APPLIED on exactly one side",
            "belief_models": {
                "BM1": "baseline plan contains operator O and flip S(O) => believe activated",
                "BM2": "BM1 plus normalized EXPLAIN text differs",
                "truth": "trace-level rewrite applied on exactly one side"
            }
        },
        "engines": {
            "mysql": {
                **my_e,
                "version": "9.7.1",
                "design_cells": 1512,
                "attempted_cells": 1512,
                "positive_marker_only": my_pos,
                "reported_positive_only_mixed": my_mixed,
                "label_correction": "The report's 51-cell positive-only row is plan-text (20) + derived_merge (12) + strict semijoin (19); its 5.88% FP comes entirely from derived_merge (3/12 = 25%). Pure positive plan-text is 20/20 = 0%.",
                "bm2": {"active": my_e["overall"]["bm2_active"], "true": my_e["overall"]["bm2_true"], "false": my_e["overall"]["bm2_false"], "fp_rate": my_e["overall"]["bm2_fp_rate"]},
                "full_sweep_gate": {"active": my_fs_active, "false": round(my_e["overall"]["fullsweep_gate_fp_rate"] * my_fs_active), "fp_rate": my_e["overall"]["fullsweep_gate_fp_rate"]},
                "evasion": {
                    "chosen_true_rate": my_chosen_true,
                    "not_chosen_toggle_rate": my_e["overall"]["not_chosen_toggle_rate"],
                    "concentration": round(my_chosen_true / my_e["overall"]["not_chosen_toggle_rate"], 1)
                }
            },
            "mariadb": {
                **md_e,
                "version": "12.3.2",
                "design_cells": 1122,
                "attempted_cells": 1122,
                "positive_marker_only": md_pos,
                "reported_positive_only_mixed": md_mixed,
                "label_correction": "The report's 45-cell positive-only row is plan-text (18) + derived_merge (9) + strict semijoin (18); all 45 are true, so the mixed aggregate is 0% FP. Pure positive plan-text is 18/18 = 0%.",
                "bm2": {"active": md_e["overall"]["bm2_active"], "true": md_e["overall"]["bm2_true"], "false": md_e["overall"]["bm2_false"], "fp_rate": md_e["overall"]["bm2_fp_rate"]},
                "full_sweep_gate": {"active": md_fs_active, "false": round(md_e["overall"]["fullsweep_gate_fp_rate"] * md_fs_active), "fp_rate": md_e["overall"]["fullsweep_gate_fp_rate"]},
                "evasion": {
                    "chosen_true_rate": md_chosen_true,
                    "not_chosen_toggle_rate": md_e["overall"]["not_chosen_toggle_rate"],
                    "concentration": round(md_chosen_true / md_e["overall"]["not_chosen_toggle_rate"], 1)
                }
            }
        },
        "combined": {
            "valid_cells": my_e["valid_cells"] + md_e["valid_cells"],
            "query_errors": my_e["query_errors"] + md_e["query_errors"],
            "attempted_cells": 1512 + 1122
        },
        "denominator_correction": "1,512 is the MySQL 8-switch design. MariaDB's 6-switch matrix has 1,122 attempted / 1,098 valid cells. Combined valid = 2,577. Do not pool 1,512 across both engines.",
        "law": {
            "positive_marker_switches": ["materialization", "loosescan", "duplicateweedout", "firstmatch"],
            "pure_positive_marker_fp": {"mysql": 0.0, "mariadb": 0.0, "mysql_selections": my_pos["believed"], "mariadb_selections": md_pos["believed"]},
            "reported_positive_only_mixed": {"mysql": my_mixed, "mariadb": md_mixed},
            "label_correction": "The report's 51/45-cell positive-only aggregate = plan-text + derived_merge + strict semijoin. Its 5.88% MySQL FP is entirely derived_merge (3/12); pure positive plan-text is 0%. The phrase 'positive markers 0-5.9%' conflates the pure 0% with the mixed 5.88%.",
            "unmarked_switches": ["derived_merge", "derived_condition_pushdown", "semijoin (broad)", "subquery_to_derived"],
            "unmarked_mysql_fp_range": "25-81.58% for switches with nonzero selections (derived_merge 25%, dcp 50%, semijoin broad 81.58%); s2d had 0 selections",
            "unmarked_mariadb": "semijoin broad 72.31%; derived_merge 0% (9 selections); dcp/s2d not validated",
            "mixed_bm1_fp": {"mysql": 0.6307, "mariadb": 0.5109},
            "bm2_fp": {"mysql": 0.0, "mariadb": 0.0},
            "full_sweep_gate_fp": {"mysql": 0.0278, "mariadb": 0.2105}
        },
        "limits": [
            "shared corpus, not Mozi's generator; measures interpretation, not end-to-end bug yield",
            "marker rules are a faithful reconstruction with strict/broad semijoin split",
            "MariaDB dcp/s2d not validated; s2d MySQL had 0 selections",
            "do not claim 25-82% for all unmarked switches on both engines"
        ]
    }


# ---------------------------------------------------------------- DuckDB 20k
def summarize_duckdb_20k(lag, blind_records, e1_records, enforce_real_assertions=True):
    base = lag["base_rates"]
    if enforce_real_assertions:
        assert base["cells"] == 20000 and base["fired_pairs"] == 72547
        assert base["plan_silent"]["k"] == 8423 and base["physical_silent"]["k"] == 14053
        assert base["plan_silent"]["n"] == 72547 and base["physical_silent"]["n"] == 72547
        assert round(base["plan_silent"]["rate"] * 100, 2) == 11.61
        assert round(base["physical_silent"]["rate"] * 100, 2) == 19.37

    nrec = 0
    fired_arms = 0
    forced_arms = 0
    forced_plan = forced_phys = forced_res = 0
    forced_res_queries = set()
    forced_res_os_arms = 0
    forced_res_os_queries = set()
    forced_res_non_os_arms = 0
    forced_res_non_os_queries = set()
    fired_plan = 0
    for idx, r in enumerate(blind_records):
        nrec += 1
        qid = r.get("qid") or f"blind_{idx}"
        is_os = bool(r.get("order_sensitive"))
        fired = set(r["pass"].get("structure_changed", []))
        disabled = set(r["plans"].get("disabled", {}).keys())
        forced = disabled - fired
        fired_arms += len(fired)
        forced_arms += len(forced)
        pc = r.get("plan_changed", {})
        ph = r.get("physical_changed", {})
        rd = r.get("result_diff", {})
        forced_plan += sum(1 for x in forced if pc.get(x) is True)
        forced_phys += sum(1 for x in forced if ph.get(x) is True)
        res_hits = [x for x in forced if rd.get(x) is True]
        forced_res += len(res_hits)
        if res_hits:
            forced_res_queries.add(qid)
            if is_os:
                forced_res_os_arms += len(res_hits)
                forced_res_os_queries.add(qid)
            else:
                forced_res_non_os_arms += len(res_hits)
                forced_res_non_os_queries.add(qid)
        fired_plan += sum(1 for x in fired if pc.get(x) is True)

    all_rules = set()
    fired_rules = set()
    e1_queries = 0
    e1_os_queries = 0
    e1_fired_pairs = 0
    e1_rd_queries = 0
    e1_rd_pairs = 0
    e1_rd_os_queries = 0
    e1_rd_os_pairs = 0
    e1_rd_os_limit_tie = 0
    e1_rd_os_no_limit_tie = 0
    e1_rd_non_os_queries = 0
    e1_rd_non_os_pairs = 0
    wrapped_cases = []
    for idx, rec in enumerate(e1_records):
        e1_queries += 1
        p = rec.get("pass", {})
        all_rules.update(p.get("ran", []))
        fired = p.get("structure_changed", [])
        fired_rules.update(fired)
        e1_fired_pairs += len(fired)
        is_os = bool(rec.get("order_sensitive"))
        if is_os:
            e1_os_queries += 1
        rd = rec.get("result_diff") or {}
        diff_rules = [rule for rule in fired if rd.get(rule) is True]
        if diff_rules:
            e1_rd_queries += 1
            e1_rd_pairs += len(diff_rules)
            feats = rec.get("features") or []
            if is_os:
                e1_rd_os_queries += 1
                e1_rd_os_pairs += len(diff_rules)
                if "limit_tie" in feats:
                    e1_rd_os_limit_tie += 1
                else:
                    e1_rd_os_no_limit_tie += 1
            else:
                e1_rd_non_os_queries += 1
                e1_rd_non_os_pairs += len(diff_rules)
                qid = rec.get("qid") or f"e1_{idx}"
                constraint = rec.get("constraint")
                if "window_frame" in feats and "limit_tie" not in feats:
                    mech = "wrapped ORDER BY inside derived table (order_sensitive=False) + window_frame ORDER BY b.id over LEFT JOIN NULL/tied keys"
                elif "limit_tie" in feats:
                    mech = "wrapped ORDER BY d.t0_id LIMIT 2 inside derived table (order_sensitive=False) with tied d.t0_id keys"
                else:
                    mech = "wrapped ORDER BY / tie dependency inside derived table (order_sensitive=False)"
                wrapped_cases.append({
                    "qid": qid,
                    "constraint": constraint,
                    "rules": diff_rules,
                    "pairs": len(diff_rules),
                    "mechanism": mech,
                })
    never_rules = all_rules - fired_rules

    if enforce_real_assertions:
        assert nrec == 2000 and fired_arms == 7270 and forced_arms == 6000
        assert (forced_plan, forced_phys, forced_res) == (82, 296, 26)
        assert len(forced_res_queries) == 14
        assert (forced_res_os_arms, len(forced_res_os_queries)) == (26, 14)
        assert (forced_res_non_os_arms, len(forced_res_non_os_queries)) == (0, 0)
        assert fired_plan == 6440
        assert (len(all_rules), len(fired_rules), len(never_rules)) == (30, 18, 12), (
            len(all_rules), len(fired_rules), len(never_rules)
        )
        assert (e1_queries, e1_os_queries, e1_fired_pairs) == (20000, 16962, 72547)
        assert (e1_rd_queries, e1_rd_pairs) == (427, 587)
        assert (e1_rd_os_queries, e1_rd_os_pairs, e1_rd_os_limit_tie, e1_rd_os_no_limit_tie) == (425, 584, 259, 166)
        assert (e1_rd_non_os_queries, e1_rd_non_os_pairs) == (2, 3)
        assert [(c["qid"], c["constraint"], c["rules"], c["pairs"]) for c in wrapped_cases] == [
            ("b11629", "sc_window", ["BUILD_SIDE_PROBE_SIDE"], 1),
            ("b18781", "sc_derived_group", ["FILTER_PUSHDOWN", "TOP_N"], 2),
        ]

    return {
        "source": {
            "findings": "duckdb_20k_findings.md",
            "lag_summary": "duckdb_20k_lag_summary.json",
            "numbers_tex": "duckdb_20k_numbers.tex",
            "blindspot": "duckdb_20k_blindspot_probe.jsonl",
            "sha256": {
                "FINDINGS.md": "72511fc3f9e78d848f8d120ee14744e5b8c9a30a780a6deaea93de04045e5673",
                "numbers.tex": "abb7631fe82c7401f104971f4b1a2a9c88003fcea7daa7eac89e03d94fb5bd6f",
                "e1_20k.jsonl": "817d747b72e25adf18c67089504d161fe35514be35c4d836962d63e33fc3c09d"
            }
        },
        "design": {
            "engine": "DuckDB 1.5.6 instrumented",
            "corpus": "fuzz/data/e1_20k.jsonl",
            "queries": base["cells"],
            "seed": 7,
            "errors": 0,
            "mode": "constrained+feedback, s_base",
            "corpus_sha256": "817d747b72e25adf18c67089504d161fe35514be35c4d836962d63e33fc3c09d",
            "structure_fired_pairs": base["fired_pairs"],
            "annotation_only_pairs": 19996,
            "legacy_pairs": 92543,
            "mean_fired_rules_per_cell": 3.6273
        },
        "headline": {
            "logical_plan_silent": {"k": 8423, "n": 72547, "rate": 0.116104, "ci95": [0.113793, 0.118456]},
            "physical_plan_silent": {"k": 14053, "n": 72547, "rate": 0.193709, "ci95": [0.190849, 0.196601]},
            "result_diff_pairs": {"k": 587, "n": 72547, "rate": 0.008091, "ci95": [0.007465, 0.00877]},
            "cells_with_result_diff": {"k": 427, "n": 20000, "rate": 0.02135},
            "all_silent_cells": {"k": 6, "n": 20000, "rate": 0.0003},
            "order_sensitive_cells": {"k": 16962, "n": 20000, "rate": 0.8481}
        },
        "e1_result_diff_breakdown": {
            "queries_with_result_diff": e1_rd_queries,
            "queries_total": e1_queries,
            "pairs_with_result_diff": e1_rd_pairs,
            "fired_pairs_total": e1_fired_pairs,
            "order_sensitive": {
                "queries": e1_rd_os_queries,
                "pairs": e1_rd_os_pairs,
                "queries_with_limit_tie_feature": e1_rd_os_limit_tie,
                "queries_without_limit_tie_feature": e1_rd_os_no_limit_tie,
                "mechanism": "sensor compares ordered result_hash when outermost query has ORDER BY; non-unique ORDER BY / LIMIT tie-shuffling triggers result_diff while multiset is preserved"
            },
            "wrapped_order_or_tie": {
                "queries": e1_rd_non_os_queries,
                "pairs": e1_rd_non_os_pairs,
                "cases": wrapped_cases
            },
            "semantic_bugs": 0
        },
        "forced_disable": {
            "queries_sampled": nrec,
            "sample_seed": 7,
            "arms_total": fired_arms + forced_arms,
            "fired_arms": fired_arms,
            "forced_arms": forced_arms,
            "plan_k": forced_plan,
            "plan_rate": round(forced_plan / forced_arms, 6) if forced_arms else 0.0,
            "plan_ci95": [0.0110, 0.0169],
            "physical_k": forced_phys,
            "physical_rate": round(forced_phys / forced_arms, 6) if forced_arms else 0.0,
            "result_k": forced_res,
            "result_rate": round(forced_res / forced_arms, 6) if forced_arms else 0.0,
            "result_diff_breakdown": {
                "queries_with_result_diff": len(forced_res_queries),
                "queries_sampled": nrec,
                "arms_with_result_diff": forced_res,
                "forced_arms": forced_arms,
                "order_sensitive_arms": forced_res_os_arms,
                "order_sensitive_queries": len(forced_res_os_queries),
                "non_order_sensitive_arms": forced_res_non_os_arms,
                "multiset_differs_arms": forced_res_non_os_arms,
                "semantic_bugs": 0
            },
            "fired_reference_plan_k": fired_plan,
            "fired_reference_plan_rate": round(fired_plan / fired_arms, 6) if fired_arms else 0.0,
            "never_fired_plan_k": 20,
            "never_fired_n": 2000,
            "other_silent_plan_k": 62,
            "other_silent_n": 4000,
            "join_order_plan_k": 49,
            "join_order_n": 271,
            "rules_total": len(all_rules),
            "rules_fired": len(fired_rules),
            "rules_never_fired": len(never_rules)
        },
        "note": "11.61% and 19.37% are conditional on 72,547 fired pairs, not on 20,000 queries. 1.37% is conditional on 6,000 forced-silent arms, not all queries.",
        "limits": [
            "single DuckDB 1.5.6 instrumented build",
            "pass log covers Optimizer::RunOptimizer call sites only",
            "structural hash is not semantic equivalence",
            "do not pool these denominators with SQLancer or Mozi"
        ]
    }


def build_summary(sqlancer_62, sqlancer_88, mozi_89, duckdb_20k, qpg_hashes):
    return {
        "schema_version": "1.0",
        "artifact": "paper_a_v4_real_fuzzer_severity",
        "generated_at_utc": "2026-12-03T14:11:49Z",
        "scope": {
            "paper": "Paper A v4, Stage 1 real-tool severity",
            "tools": ["SQLancer 2.0.0", "Mozi-style selection calibration", "DuckDB 1.5.6 instrumented 20k corpus"],
            "evidence_assets": [
                "sqlancer_rq7_oracle_reach",
                "sqlancer_g18_long_run",
                "mozi_selection_calib",
                "duckdb_20k_passlog"
            ],
            "engines": ["MySQL 9.7.1", "MariaDB 12.3.2", "DuckDB 1.5.6"],
            "not_measured": ["PostgreSQL QPG", "SQLite QPG", "MySQL/MariaDB QPG (not native)"]
        },
        "constraints": {
            "llm_calls": 0,
            "java_source_modifications": 0,
            "forced_qpg": False,
            "read_only_existing_repo_files": True,
            "write_root": "./",
            "qpg_run": False
        },
        "qpg": {
            "requested_path": "sqlancer-2.0.0.jar",
            "requested_tree_present": False,
            "requested_jar_present": False,
            "bounded_search": {
                "roots": ["$TMPDIR", "$HOME", "/opt"],
                "max_depth": 8,
                "sqlancer_jar_or_source_found": False
            },
            "official_artifact": {
                "coordinates": "com.sqlancer:sqlancer:2.0.0",
                "source": "Maven Central",
                "release_date": "2022-01-12",
                "jar_bytes": 1803647,
                "sha256": qpg_hashes
            },
            "native_support": {
                "help_lines": 419,
                "help_has_qpg_enable": False,
                "help_has_qpg_log_query_plan": False,
                "jar_qpg_classes": 0,
                "source_qpg_references": 0,
                "source_java_files": 571,
                "cli_qpg_enable": "rejected: ParameterException: Was passed main parameter '--qpg-enable' but no main parameter was defined",
                "provider_qpg_hooks": False
            },
            "verdict": "unsupported_in_official_sqlancer_2.0.0",
            "pilot_run": False,
            "pilot_reason": "The named artifact has no QPG option/classes/provider hooks. No source hacking or forced QPG was attempted; substituting a newer artifact would change the tool under test.",
            "upstream_context": {
                "snapshot": "sqlancer/main codeload tarball fetched 2026-12-03; inspected only, not run",
                "has_qpg_enable": True,
                "qpg_option_file": "src/sqlancer/MainOptions.java",
                "qpg_hook_file": "src/sqlancer/ProviderAdapter.java",
                "providers_with_qpg": ["postgres", "sqlite3", "tidb", "cockroachdb", "materialize", "cloudberry (extends postgres)"],
                "providers_without_qpg": ["mysql", "mariadb"],
                "postgres_plan_source": "EXPLAIN (FORMAT JSON) -> BFS of plan Node Type strings",
                "sqlite_plan_source": "EXPLAIN QUERY PLAN column 4",
                "semantics": "QPG novelty is a plan-string hash, not rewrite activation; MySQL optimizer_trace Direct Witness is unavailable in QPG providers"
            },
            "running_targets": [
                {"engine": "MySQL", "image": "mysql:9.7.1", "version": "9.7.1", "qpg_with_2_0_0": False},
                {"engine": "MySQL", "image": "mysql:9.7.4", "version": "9.7.4", "qpg_with_2_0_0": False},
                {"engine": "MySQL", "image": "mysql:8.0.32", "version": "8.0.32", "qpg_with_2_0_0": False},
                {"engine": "MySQL", "image": "mysql:8.4.10", "version": "8.4.10", "qpg_with_2_0_0": False},
                {"engine": "MariaDB", "image": "mariadb:12.3.3", "version": "12.3.3", "qpg_with_2_0_0": False},
                {"engine": "PostgreSQL", "image": "postgres:17", "version": "17.11", "qpg_with_2_0_0": False},
                {"engine": "SQLite", "image": "host", "version": "3.37.2", "qpg_with_2_0_0": False}
            ]
        },
        "sqlancer_62": sqlancer_62,
        "sqlancer_88": sqlancer_88,
        "mozi_89": mozi_89,
        "duckdb_20k": duckdb_20k,
        "synthesis": {
            "severity_layers": [
                {
                    "layer": "generator reach",
                    "tool": "SQLancer 2.0.0",
                    "severity": "critical",
                    "headline": "0/19,986 non-FROM table subqueries; 5/8 rewrites never non-degenerately reached; 0/267,225,804 in the long run"
                },
                {
                    "layer": "switch differential",
                    "tool": "SQLancer DQP",
                    "severity": "critical",
                    "headline": "1,310/1,328 = 98.64% vacuous; 7/8 switches 100% vacuous"
                },
                {
                    "layer": "selection/interpretation",
                    "tool": "Mozi-style calibration",
                    "severity": "high",
                    "headline": "pure positive plan-text markers 0% FP (20/20 MySQL, 18/18 MariaDB); reported mixed 51/45-cell aggregate 5.88%/0% (the 5.88% is derived_merge's 3/12); unmarked MySQL 25-81.58% FP; mixed BM1 63.07% MySQL / 51.09% MariaDB"
                },
                {
                    "layer": "sensor/under-claim",
                    "tool": "DuckDB 20k",
                    "severity": "high",
                    "headline": "11.61% logical-silent and 19.37% physical-silent among 72,547 fired pairs"
                },
                {
                    "layer": "blindspot",
                    "tool": "DuckDB forced-disable",
                    "severity": "medium-high",
                    "headline": "82/6,000 = 1.37% forced-silent arms still change the plan"
                }
            ],
            "core_claim": "The severity is not false bug reports; it is that negative output is not evidence of absence: structural non-reach, proxy over-report, and sensor silence all produce the same 'tested and clean' sentence.",
            "paper_a_stage1_sentence": "Across 19,986 judged SQLancer statements and 267,225,804 statements from a nominal 24-hour, two-seed run on MySQL 9.7.1, the necessary input for five of eight calibrated rewrites (a table subquery outside FROM) occurred zero times; the tools' silence on those rewrites is structural, not a negative test result. On the selection side, Mozi's pure positive plan-text markers are reliable (0% FP: 20/20 MySQL, 18/18 MariaDB; the report's 51-cell positive-only aggregate is 5.88% only because it mixes in derived_merge at 25% FP), but its unmarked shape inferences reach 25-81.58% FP on MySQL and 72.31% for broad semijoin on MariaDB. On the sensor side, DuckDB's pass log over-claims influence: 11.61% of fired pairs leave the logical plan unchanged, 19.37% leave the physical plan unchanged, and 1.37% of forced-silent arms still change the plan when disabled.",
            "non_claims": [
                "SQLancer/Mozi/DuckDB have low coverage in general",
                "the five rewrites are mathematically impossible to reach",
                "1,512 cells across both Mozi engines",
                "unmarked switches are 25-82% everywhere",
                "11.61% of all queries are silent"
            ]
        },
        "provenance": {
            "llm_calls": 0,
            "deterministic_checks": ["ls", "grep", "sha256sum", "java --help", "python3 json/jsonl arithmetic"],
            "qpg_artifact_hashes": qpg_hashes
        }
    }


def _zero_llm_ast_audit(path):
    src = Path(path).read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden_roots = {
        "requests", "urllib", "http", "socket", "openai", "anthropic",
        "langchain", "transformers", "google", "cohere", "mistralai", "ollama",
        "httpx", "aiohttp",
    }
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0].lower() in forbidden_roots:
                    found.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0].lower() in forbidden_roots:
                found.append(node.module)
    return sorted(set(found))


def run_selftest(verbose=False):
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))
        if verbose:
            status = "PASS" if cond else "FAIL"
            print(f"[{status}] {name}" + (f": {detail}" if detail else ""))

    forbidden = _zero_llm_ast_audit(__file__)
    check("zero_llm_ast_audit", forbidden == [], f"forbidden={forbidden}")

    # Synthetic SQLancer 62/88 fixtures
    syn_rq7 = {
        "detectors_validated": ["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"],
        "control": {"fired": {"r1": 2, "r2": 1}},
        "oracles": {
            "PQS": {
                "traced_statements": 120,
                "stats": {"executed": 100, "stmt_errors": 5},
                "reach_of_8": 2,
                "reach_nondegenerate_of_validated": "1/8",
                "activation_density": 0.05,
                "features": {"subquery_over_table_outside_from": 0, "subquery_over_table": 12},
                "rewrites_reached": ["r1", "r2"],
                "rewrites_reached_on_real_subquery": ["r1"],
                "applied": ["r1"],
                "applied_on_real_subquery": ["r1"],
            },
            "TLP_WHERE": {
                "traced_statements": 80,
                "stats": {"executed": 80, "stmt_errors": 0},
                "reach_of_8": 1,
                "reach_nondegenerate_of_validated": "1/8",
                "activation_density": 0.02,
                "features": {"subquery_over_table_outside_from": 0, "subquery_over_table": 0},
                "rewrites_reached": ["r2"],
                "rewrites_reached_on_real_subquery": ["r2"],
                "applied": ["r2"],
                "applied_on_real_subquery": ["r2"],
            },
        },
    }
    syn_dqp = {
        "queries": 10,
        "pairs_total": 80,
        "pairs_counted": 60,
        "pairs_excluded": 20,
        "vacuous": 55,
        "vacuity_rate": 0.9167,
        "queries_with_real_subquery": 0,
        "per_switch": {
            "s1": {"pairs": 30, "vacuous": 30},
            "s2": {"pairs": 30, "vacuous": 25},
        },
    }
    res62 = summarize_sqlancer_62(syn_rq7, syn_dqp, enforce_real_assertions=False)
    check(
        "sqlancer_62_aggregation",
        res62["reach_summary"]["traces_total"] == 200
        and res62["oracles"]["PQS"]["replay_error_rate"] == 0.05
        and res62["dqp_switch_sweep"]["vacuity_rate"] == 0.9167
        and res62["dqp_switch_sweep"]["switches_100pct_vacuous"] == 1
        and res62["reach_summary"]["non_from_table_subqueries"] == 0
        and res62["reach_summary"]["rewrites_never_reached"] == ["r3", "r4", "r5", "r6", "r7", "r8"],
        str(res62["reach_summary"]),
    )

    syn_arr = {
        "leg_a": {"dbs": 10, "statements": 500, "span_hours": 4.5, "feature_counts": {"subquery_over_table_outside_from": 0}},
        "leg_b": {"dbs": 20, "statements": 750, "span_hours": 12.0, "feature_counts": {}},
    }
    res88 = summarize_sqlancer_88(syn_arr, enforce_real_assertions=False)
    check(
        "sqlancer_88_aggregation",
        res88["totals"]["statements"] == 1250
        and res88["totals"]["databases"] == 30
        and res88["totals"]["non_from_table_subqueries"] == 0
        and res88["totals"]["effective_span_hours_min"] == 4.5
        and res88["totals"]["effective_span_hours_max"] == 12.0,
        str(res88["totals"]),
    )

    # Synthetic Mozi 89 fixtures
    def make_mozi_doc(bm1_t, bm1_f, dm_t, dm_f, sj_n, sj_t):
        chose = bm1_t + bm1_f
        return {
            "validated_rewrites": ["materialization", "derived_merge", "semijoin"],
            "excluded": {"EXCLUDED_QUERY_ERR": 2},
            "semijoin_sig_split": {"strict_n": sj_n, "strict_sig_true": sj_t},
            "overall": {
                "cells": 100,
                "mozi_chose": chose,
                "bm1_true": bm1_t,
                "bm1_false": bm1_f,
                "bm1_fp_rate": round(bm1_f / chose, 4),
                "bm2_active": 10,
                "bm2_true": 10,
                "bm2_false": 0,
                "bm2_fp_rate": 0.0,
                "fullsweep_gate_active": 20,
                "fullsweep_gate_fp_rate": 0.1,
                "not_chosen": 50,
                "not_chosen_toggle_rate": 0.05,
            },
            "per_rewrite": {
                "materialization": {
                    "cells": 30, "mozi_chose": 8, "bm1_true": 8, "bm1_false": 0, "bm1_fp_rate": 0.0,
                    "bm2_active": 5, "bm2_false": 0, "bm2_fp_rate": 0.0,
                    "fullsweep_gate_active": 8, "fullsweep_gate_fp_rate": 0.0,
                },
                "loosescan": {
                    "cells": 30, "mozi_chose": 0, "bm1_true": 0, "bm1_false": 0, "bm1_fp_rate": 0.0,
                    "bm2_active": 0, "bm2_false": 0, "bm2_fp_rate": 0.0,
                    "fullsweep_gate_active": 0, "fullsweep_gate_fp_rate": 0.0,
                },
                "duplicateweedout": {
                    "cells": 20, "mozi_chose": 0, "bm1_true": 0, "bm1_false": 0, "bm1_fp_rate": 0.0,
                    "bm2_active": 0, "bm2_false": 0, "bm2_fp_rate": 0.0,
                    "fullsweep_gate_active": 0, "fullsweep_gate_fp_rate": 0.0,
                },
                "firstmatch": {
                    "cells": 20, "mozi_chose": 0, "bm1_true": 0, "bm1_false": 0, "bm1_fp_rate": 0.0,
                    "bm2_active": 0, "bm2_false": 0, "bm2_fp_rate": 0.0,
                    "fullsweep_gate_active": 0, "fullsweep_gate_fp_rate": 0.0,
                },
                "derived_merge": {
                    "cells": 20, "mozi_chose": dm_t + dm_f, "bm1_true": dm_t, "bm1_false": dm_f,
                    "bm1_fp_rate": round(dm_f / (dm_t + dm_f), 4),
                    "bm2_active": 5, "bm2_false": 0, "bm2_fp_rate": 0.0,
                    "fullsweep_gate_active": 12, "fullsweep_gate_fp_rate": round(2 / 20, 4),
                },
            },
        }

    syn_my = make_mozi_doc(25, 25, 9, 3, 10, 10)
    syn_md = make_mozi_doc(20, 10, 6, 0, 8, 8)
    res89 = summarize_mozi_89(syn_my, syn_md, enforce_real_assertions=False)
    my_eng = res89["engines"]["mysql"]
    check(
        "mozi_89_positive_vs_mixed",
        my_eng["positive_marker_only"] == {"believed": 8, "true": 8, "false": 0, "fp_rate": 0.0}
        and my_eng["reported_positive_only_mixed"] == {"believed": 30, "true": 27, "false": 3, "fp_rate": 0.1}
        and my_eng["bm2"] == {"active": 10, "true": 10, "false": 0, "fp_rate": 0.0}
        and my_eng["full_sweep_gate"] == {"active": 20, "false": 2, "fp_rate": 0.1}
        and my_eng["evasion"]["concentration"] == 10.0,
        str(my_eng["reported_positive_only_mixed"]),
    )

    # Synthetic DuckDB 20k fixtures
    syn_lag = {
        "base_rates": {
            "cells": 100,
            "fired_pairs": 350,
            "plan_silent": {"k": 35, "n": 350, "rate": 0.1},
            "physical_silent": {"k": 70, "n": 350, "rate": 0.2},
        }
    }
    syn_blind = [
        {
            "qid": "q1",
            "order_sensitive": True,
            "pass": {"structure_changed": ["r1", "r2"]},
            "plans": {"disabled": {"r1": {}, "r2": {}, "r3": {}, "r4": {}}},
            "plan_changed": {"r1": True, "r2": False, "r3": True, "r4": False},
            "physical_changed": {"r1": True, "r2": True, "r3": True, "r4": True},
            "result_diff": {"r1": False, "r2": False, "r3": True, "r4": False},
        },
        {
            "qid": "q2",
            "order_sensitive": False,
            "pass": {"structure_changed": ["r1"]},
            "plans": {"disabled": {"r1": {}, "r4": {}, "r5": {}}},
            "plan_changed": {"r1": True, "r4": False, "r5": False},
            "physical_changed": {"r1": False, "r4": False, "r5": False},
            "result_diff": {"r1": False, "r4": False, "r5": False},
        },
    ]
    syn_e1 = [
        {
            "qid": "e1",
            "order_sensitive": True,
            "features": ["limit_tie"],
            "pass": {"ran": ["r1", "r2", "r3", "r4", "r5"], "structure_changed": ["r1", "r2"]},
            "result_diff": {"r1": True, "r2": False},
        },
        {
            "qid": "e2",
            "order_sensitive": False,
            "constraint": "sc_window",
            "features": ["window_frame"],
            "pass": {"ran": ["r1", "r3", "r5"], "structure_changed": ["r1"]},
            "result_diff": {"r1": True},
        },
        {
            "qid": "e3",
            "order_sensitive": True,
            "features": [],
            "pass": {"ran": ["r1", "r2"], "structure_changed": ["r2"]},
            "result_diff": {"r2": True},
        },
    ]
    res_dk = summarize_duckdb_20k(syn_lag, syn_blind, syn_e1, enforce_real_assertions=False)
    fd = res_dk["forced_disable"]
    e1_bd = res_dk["e1_result_diff_breakdown"]
    fd_bd = fd["result_diff_breakdown"]
    check(
        "duckdb_20k_aggregation",
        fd["fired_arms"] == 3
        and fd["forced_arms"] == 4
        and fd["plan_k"] == 1
        and fd["physical_k"] == 2
        and fd["result_k"] == 1
        and fd["fired_reference_plan_k"] == 2
        and fd["rules_total"] == 5
        and fd["rules_fired"] == 2
        and fd["rules_never_fired"] == 3,
        str(fd),
    )
    check(
        "duckdb_20k_result_diff_breakdowns",
        e1_bd["queries_with_result_diff"] == 3
        and e1_bd["queries_total"] == 3
        and e1_bd["pairs_with_result_diff"] == 3
        and e1_bd["fired_pairs_total"] == 4
        and e1_bd["order_sensitive"]["queries"] == 2
        and e1_bd["order_sensitive"]["pairs"] == 2
        and e1_bd["order_sensitive"]["queries_with_limit_tie_feature"] == 1
        and e1_bd["order_sensitive"]["queries_without_limit_tie_feature"] == 1
        and e1_bd["wrapped_order_or_tie"]["queries"] == 1
        and e1_bd["wrapped_order_or_tie"]["pairs"] == 1
        and e1_bd["wrapped_order_or_tie"]["cases"][0]["qid"] == "e2"
        and e1_bd["wrapped_order_or_tie"]["cases"][0]["rules"] == ["r1"]
        and e1_bd["semantic_bugs"] == 0
        and fd_bd["queries_with_result_diff"] == 1
        and fd_bd["order_sensitive_arms"] == 1
        and fd_bd["order_sensitive_queries"] == 1
        and fd_bd["non_order_sensitive_arms"] == 0
        and fd_bd["multiset_differs_arms"] == 0
        and fd_bd["semantic_bugs"] == 0,
        f"e1={e1_bd}, fd={fd_bd}",
    )

    summary = build_summary(res62, res88, res89, res_dk, {"sqlancer-2.0.0.jar": "deadbeef"})
    check(
        "build_summary_schema",
        set(summary.keys()) >= {"schema_version", "qpg", "sqlancer_62", "sqlancer_88", "mozi_89", "duckdb_20k", "synthesis"},
        f"keys={len(summary)}",
    )
    required_raw = [
        E62 / "rq7_oracle_reach.json",
        E62 / "dqp_sweep.json",
        E88 / "arrival_analysis.json",
        E89 / "mozi_calib_mysql_full.json",
        E89 / "mozi_calib_mariadb_full.json",
        DUCKDB_EVIDENCE / "lag_summary.json",
        DUCKDB_EVIDENCE / "blindspot_probe.jsonl",
        DUCKDB_EVIDENCE / "e1_20k.jsonl",
    ]
    missing_raw = []
    for rp in required_raw:
        try:
            _resolve_maybe_gz(rp)
        except FileNotFoundError:
            missing_raw.append(str(rp))
    check("bundled_raw_inputs_present", missing_raw == [], f"missing={missing_raw}")

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print(f"selftest: {total} checks, {total - passed} failures")
    return 0 if passed == total else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true",
                        help="run offline deterministic selftests on synthetic fixtures")
    parser.add_argument("--verbose", action="store_true",
                        help="print per-check selftest details")
    parser.add_argument("--evidence-dir", type=Path, default=EVIDENCE_ROOT,
                        help="directory containing bundled raw fuzzer evidence JSON/JSONL(.gz) assets")
    parser.add_argument("--vendor-dir", type=Path, default=DEFAULT_VENDOR_DIR,
                        help="directory containing sqlancer-2.0.0 JAR/POM assets")
    parser.add_argument("--out", default=str(OUT),
                        help="output path for real_fuzzer_summary.json")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest(verbose=args.verbose)

    ev = args.evidence_dir
    e62 = ev / "62_rq7_oracle_reach"
    e88 = ev / "88_g18_long_run"
    e89 = ev / "89_mozi_selection_calib"
    dk = ev / "duckdb_20k"

    rq7 = read_json(e62 / "rq7_oracle_reach.json")
    dqp = read_json(e62 / "dqp_sweep.json")
    arr = read_json(e88 / "arrival_analysis.json")
    my = read_json(e89 / "mozi_calib_mysql_full.json")
    md = read_json(e89 / "mozi_calib_mariadb_full.json")
    lag = read_json(dk / "lag_summary.json")

    vdir = args.vendor_dir
    if not (vdir / "sqlancer-2.0.0.jar").is_file() and (ARTIFACT_ROOT / "vendor" / "sqlancer-2.0.0.jar").is_file():
        vdir = ARTIFACT_ROOT / "vendor"
    qpg_jar = vdir / "sqlancer-2.0.0.jar"
    qpg_src = vdir / "sqlancer-2.0.0-sources.jar"
    qpg_pom = vdir / "sqlancer-2.0.0.pom"
    qpg_hashes = {p.name: sha256(p) for p in (qpg_jar, qpg_src, qpg_pom)}
    assert qpg_hashes["sqlancer-2.0.0.jar"] == "777713c91d043dbbb5a339f8d3a55dc07fd2be7a3fc1b36432829de1595ddec9"

    s62 = summarize_sqlancer_62(rq7, dqp, enforce_real_assertions=True)
    s88 = summarize_sqlancer_88(arr, enforce_real_assertions=True)
    s89 = summarize_mozi_89(my, md, enforce_real_assertions=True)
    sdk = summarize_duckdb_20k(
        lag,
        iter_jsonl(dk / "blindspot_probe.jsonl"),
        iter_jsonl(dk / "e1_20k.jsonl"),
        enforce_real_assertions=True,
    )
    summary = build_summary(s62, s88, s89, sdk, qpg_hashes)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"wrote {out_path} ({out_path.stat().st_size} bytes)")
    print("assertions: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
