#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Strong baseline comparison, live Trace-First benchmark, cluster CIs,
0=0 ledger, and 3-tier unblocking / Role B provenance analysis.

Computes exact metrics over:
  1. Mozi 2,577-cell corpus (raw_inputs/89_mozi_selection_calib/records_{mysql,mariadb}_full.json.gz):
     TP, FP, FN, TN, Precision, FDR, Recall, F1 across BM1, BM2, and Full-Sweep+Diff
     scored against optimizer_trace_toggle (not self-scored; retaining the 53/163 missed
     true activations under BM2).
  2. 432-cell calibration corpus (scaled_clean_calibration.json):
     component-ablation verdict divergence relative to Full 3-Pillar CertifyPass
     (no method scored against itself) + R03/R07 wrapper sample-mix sensitivity +
     rule-family and query-template clustered 95% bootstrap CIs (10,000 reps).
  3. Live Trace-First vs. Full 3-Pillar vs. Mozi BM2 vs. Reset+Scoped-Trace
     wall-clock benchmark on a fresh ephemeral ``paper-a-smoke-tf-*`` pinned
     mysql:9.7.4 container across the 30 stratified validation cells.
  4. Cost/benefit ledger for conservative 0=0 abstention.
  5. Exact 3-tier unblocking breakdown (exact fixture vs. SQL-preserved/DB-scaled
     vs. query-relaxing) and structured Role B-1/B-2 per-case provenance.

Zero LLM calls and zero forbidden network imports.
"""
from __future__ import annotations

import argparse
import gzip
import json
import math
import os
import random
import statistics
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import certify_pass_v4 as cp
import docker_pins
import validate_trace_and_overhead as vto

try:
    import pymysql
except Exception:  # pragma: no cover - --selftest runs offline
    pymysql = None

ARTIFACT_ROOT = _SCRIPTS_DIR.parent
REPO_ROOT = ARTIFACT_ROOT.parent.parent
DATA_DIR = ARTIFACT_ROOT / "data"
RAW_INPUTS_DIR = ARTIFACT_ROOT / "raw_inputs"
MOZI_EVIDENCE_DIR = RAW_INPUTS_DIR / "89_mozi_selection_calib"

DEFAULT_OUT = DATA_DIR / "strong_baseline_comparison.json"
DEFAULT_WORK_OUT = REPO_ROOT / "paper_a_v4_work" / "data" / "strong_baseline_comparison.json"

MYSQL_IMAGE = "mysql:9.7.4"
DB_NAME = "paper_a_rev_tf"
BOOT_SEED = 202604
BOOT_REPS = 10000


def _read_json_maybe_gz(path: Path) -> Any:
    """Read a JSON file, transparently falling back to ``<name>.gz`` when compressed."""
    if path.is_file():
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8") as fh:
                return json.load(fh)
        return json.loads(path.read_text(encoding="utf-8"))
    gz_path = path.with_name(path.name + ".gz")
    if gz_path.is_file():
        with gzip.open(gz_path, "rt", encoding="utf-8") as fh:
            return json.load(fh)
    raise FileNotFoundError(f"Missing JSON input (checked {path} and {gz_path})")


def _wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def _binary_metrics(
    tp: int, fp: int, fn: int, tn: int, excluded_na: int = 0
) -> dict[str, Any]:
    claims = tp + fp
    pos_total = tp + fn
    scored = tp + fp + fn + tn
    prec = tp / claims if claims else 1.0
    fdr = fp / claims if claims else 0.0
    rec = tp / pos_total if pos_total else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "scored_cells": scored,
        "excluded_na": excluded_na,
        "claims": claims,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 4),
        "precision_wilson": _wilson_ci(tp, claims) if claims else [0.0, 0.0],
        "fdr": round(fdr, 4),
        "fdr_wilson": _wilson_ci(fp, claims) if claims else [0.0, 0.0],
        "recall": round(rec, 4),
        "recall_wilson": _wilson_ci(tp, pos_total) if pos_total else [0.0, 0.0],
        "f1": round(f1, 4),
    }


def _confusion(rows: list[dict[str, Any]], truth_fn, pred_fn) -> dict[str, Any]:
    tp = fp = fn = tn = na = 0
    for r in rows:
        truth = truth_fn(r)
        if truth is None:
            continue
        pred = pred_fn(r)
        if pred is None:
            na += 1
            continue
        if pred and truth:
            tp += 1
        elif pred and not truth:
            fp += 1
        elif (not pred) and truth:
            fn += 1
        else:
            tn += 1
    return _binary_metrics(tp, fp, fn, tn, excluded_na=na)


def _ablation_divergence(rows: list[dict[str, Any]], ref_fn, pred_fn) -> dict[str, Any]:
    """Measure component-ablation verdict divergence relative to Full 3-Pillar CertifyPass.

    Explicitly avoids self-scoring Full CertifyPass or framing internal verdict agreement
    as independent ground-truth accuracy.
    """
    agree_cert = extra_claims = omissions = agree_ref = na = 0
    for r in rows:
        ref = ref_fn(r)
        if ref is None:
            continue
        pred = pred_fn(r)
        if pred is None:
            na += 1
            continue
        if pred and ref:
            agree_cert += 1
        elif pred and not ref:
            extra_claims += 1
        elif (not pred) and ref:
            omissions += 1
        else:
            agree_ref += 1
    scored = agree_cert + extra_claims + omissions + agree_ref
    matching = agree_cert + agree_ref
    variant_claims = agree_cert + extra_claims
    ref_certified = agree_cert + omissions
    agree_rate = matching / scored if scored else 0.0
    extra_rate = extra_claims / variant_claims if variant_claims else 0.0
    capture_rate = agree_cert / ref_certified if ref_certified else 0.0
    return {
        "scored_cells": scored,
        "excluded_na": na,
        "variant_claims": variant_claims,
        "ref_certified_in_scope": ref_certified,
        "agree_certified": agree_cert,
        "agree_refuted": agree_ref,
        "verdicts_matching_full": matching,
        "divergent_claims_extra": extra_claims,
        "divergent_omissions": omissions,
        "agreement_rate": round(agree_rate, 4),
        "agreement_rate_wilson": _wilson_ci(matching, scored) if scored else [0.0, 0.0],
        "extra_claim_rate_among_claims": round(extra_rate, 4),
        "extra_claim_rate_wilson": _wilson_ci(extra_claims, variant_claims) if variant_claims else [0.0, 0.0],
        "full_certified_capture_rate": round(capture_rate, 4),
        "full_certified_capture_wilson": _wilson_ci(agree_cert, ref_certified) if ref_certified else [0.0, 0.0],
    }


# ---------------------------------------------------------------------------
# 1. Mozi 2,577-cell exact corpus analysis
# ---------------------------------------------------------------------------
def compute_mozi_2577(mozi_dir: Path = MOZI_EVIDENCE_DIR) -> dict[str, Any]:
    if not mozi_dir.is_dir():
        raise FileNotFoundError(f"Missing Mozi raw_inputs dir: {mozi_dir}")

    engines_out: dict[str, Any] = {}
    pooled_raw: list[dict[str, Any]] = []

    for eng in ("mysql", "mariadb"):
        summary_ref = _read_json_maybe_gz(mozi_dir / f"mozi_calib_{eng}_full.json")
        validated_rewrites = set(summary_ref["validated_rewrites"])
        raw_recs = _read_json_maybe_gz(mozi_dir / f"records_{eng}_full.json")
        valid = [
            r for r in raw_recs
            if r.get("rewrite") in validated_rewrites
            and r.get("cell") == "PENDING"
            and r.get("a_status") == "OK"
            and r.get("b_status") == "OK"
            and r.get("a_trace_status") == "OK"
            and r.get("b_trace_status") == "OK"
        ]
        assert len(valid) == summary_ref["overall"]["cells"], (
            f"{eng}: {len(valid)} != {summary_ref['overall']['cells']}"
        )
        pooled_raw.extend(valid)

        def _score_engine(recs: list[dict[str, Any]]) -> dict[str, Any]:
            truth_fn = lambda r: bool(r["trace_toggle"])
            methods = {
                "Mozi_BM1": _confusion(recs, truth_fn, lambda r: bool(r["mozi_sig"])),
                "Mozi_BM2": _confusion(recs, truth_fn, lambda r: bool(r["mozi_sig"] and r["explain_norm_diff"])),
                "FullSweep_PlanDiff": _confusion(recs, truth_fn, lambda r: bool(r["explain_norm_diff"])),
            }
            per_rw: dict[str, Any] = {}
            for rw in sorted(set(r["rewrite"] for r in recs)):
                sub = [r for r in recs if r["rewrite"] == rw]
                true_act = sum(1 for r in sub if r["trace_toggle"])
                bm2_tp = sum(1 for r in sub if r["mozi_sig"] and r["explain_norm_diff"] and r["trace_toggle"])
                bm2_fp = sum(1 for r in sub if r["mozi_sig"] and r["explain_norm_diff"] and not r["trace_toggle"])
                bm2_fn = sum(1 for r in sub if not (r["mozi_sig"] and r["explain_norm_diff"]) and r["trace_toggle"])
                bm1_tp = sum(1 for r in sub if r["mozi_sig"] and r["trace_toggle"])
                bm1_fp = sum(1 for r in sub if r["mozi_sig"] and not r["trace_toggle"])
                per_rw[rw] = {
                    "cells": len(sub),
                    "true_activations": true_act,
                    "bm1_tp": bm1_tp,
                    "bm1_fp": bm1_fp,
                    "bm1_fdr": round(bm1_fp / max(1, bm1_tp + bm1_fp), 4) if (bm1_tp + bm1_fp) else None,
                    "bm2_tp": bm2_tp,
                    "bm2_fp": bm2_fp,
                    "bm2_fn_missed_true": bm2_fn,
                    "bm2_recall": round(bm2_tp / true_act, 4) if true_act else None,
                }
            return {
                "reference_label": "optimizer_trace_toggle (not self-scored)",
                "cells": len(recs),
                "true_activations": sum(1 for r in recs if r["trace_toggle"]),
                "methods": methods,
                "per_rewrite": per_rw,
            }

        eng_res = _score_engine(valid)
        assert eng_res["methods"]["Mozi_BM1"]["fp"] == summary_ref["overall"]["bm1_false"]
        assert eng_res["methods"]["Mozi_BM1"]["tp"] == summary_ref["overall"]["bm1_true"]
        assert eng_res["methods"]["Mozi_BM2"]["tp"] == summary_ref["overall"]["bm2_true"]
        assert eng_res["methods"]["Mozi_BM2"]["fp"] == summary_ref["overall"]["bm2_false"]
        engines_out[eng] = eng_res

    pooled_truth = lambda r: bool(r["trace_toggle"])
    pooled_methods = {
        "Mozi_BM1": _confusion(pooled_raw, pooled_truth, lambda r: bool(r["mozi_sig"])),
        "Mozi_BM2": _confusion(pooled_raw, pooled_truth, lambda r: bool(r["mozi_sig"] and r["explain_norm_diff"])),
        "FullSweep_PlanDiff": _confusion(pooled_raw, pooled_truth, lambda r: bool(r["explain_norm_diff"])),
    }

    return {
        "reference_label": "optimizer_trace_toggle (not self-scored)",
        "total_cells": len(pooled_raw),
        "total_true_activations": sum(1 for r in pooled_raw if r["trace_toggle"]),
        "mysql": engines_out["mysql"],
        "mariadb": engines_out["mariadb"],
        "pooled": pooled_methods,
    }


# ---------------------------------------------------------------------------
# 2. 432-cell calibration 7-method ablation + wrapper mix + cluster CIs
# ---------------------------------------------------------------------------
def _pred_proxy_pos_app(c: dict[str, Any]) -> bool | None:
    cl = c["proxies"]["pos"]["claim"]
    if cl == "NOT_APPLICABLE":
        return None
    return cl == "ACTIVATED"


def _pred_mozi_bm2(c: dict[str, Any]) -> bool:
    return bool(
        c["proxies"]["pos"]["claim"] == "ACTIVATED"
        and c["proxies"]["diff"]["claim"] == "ACTIVATED"
    )


def _pred_unscoped_pure_trace(c: dict[str, Any]) -> bool:
    if c["arm_on"].get("trace_status") != "OK" or c["arm_off"].get("trace_status") != "OK":
        return False
    rule = c["rule"]
    if rule in ("R03", "S03", "R07", "S07"):
        on_der = c["arm_on"].get("trace_signals", {}).get("derived", [])
        off_der = c["arm_off"].get("trace_signals", {}).get("derived", [])
        on_m = any(d.get("merged") or d.get("algorithm") == "merged" for d in on_der)
        off_m = any(d.get("merged") or d.get("algorithm") == "merged" for d in off_der)
        return on_m and not off_m
    d = c["direct"]
    if d["on"].get("source") != "trace":
        return False
    return bool(d["on"].get("status") == "APPLIED" and d["off"].get("status") != "APPLIED")


def _pred_scoped_no_preempt_pure_trace(c: dict[str, Any]) -> bool:
    if c["arm_on"].get("trace_status") != "OK" or c["arm_off"].get("trace_status") != "OK":
        return False
    d = c["direct"]
    if d["on"].get("source") != "trace":
        return False
    return bool(d["on"].get("status") == "APPLIED" and d["off"].get("status") != "APPLIED")


def _pred_scoped_no_preempt_with_struct(c: dict[str, Any]) -> bool:
    if c["verdict"] == cp.ABSTAIN or c["authority"] == "WORK_WITNESS":
        return False
    d = c["direct"]
    return bool(d["on"].get("status") == "APPLIED" and d["off"].get("status") != "APPLIED")


def _pred_trace_first_no_work(c: dict[str, Any]) -> bool:
    d = c["direct"]
    return bool(
        c["authority"] == "DIRECT_WITNESS"
        and d["on"].get("status") == "APPLIED"
        and d["off"].get("status") != "APPLIED"
        and not d.get("preempted")
    )


def _pred_trace_first_work_on_demand(c: dict[str, Any]) -> bool:
    return c["verdict"] == cp.CERTIFIED


def _cluster_bootstrap_rate(
    clusters: list[list[tuple[bool, bool]]],
    num_key: str,
    den_key: str,
    rng: random.Random,
    reps: int = BOOT_REPS,
) -> dict[str, Any]:
    # Each element in clusters is a list of (num_hit, den_hit) booleans for one cluster
    cluster_sums = [
        (sum(1 for a, _ in cl if a), sum(1 for _, b in cl if b))
        for cl in clusters
    ]
    k_clusters = len(cluster_sums)
    tot_num = sum(a for a, _ in cluster_sums)
    tot_den = sum(b for _, b in cluster_sums)
    point = tot_num / tot_den if tot_den else 0.0

    vals: list[float] = []
    for _ in range(reps):
        sn = 0
        sd = 0
        for _idx in range(k_clusters):
            a, b = cluster_sums[rng.randrange(k_clusters)]
            sn += a
            sd += b
        if sd > 0:
            vals.append(sn / sd)
    vals.sort()
    lo = vals[int(0.025 * len(vals))] if vals else 0.0
    hi = vals[min(len(vals) - 1, int(0.975 * len(vals)))] if vals else 0.0
    return {
        "metric": f"{num_key}/{den_key}",
        "clusters": k_clusters,
        "point": round(point, 4),
        "ci95": [round(lo, 4), round(hi, 4)],
    }


def compute_calibration_baselines_and_cis() -> dict[str, Any]:
    sc = json.loads((DATA_DIR / "scaled_clean_calibration.json").read_text(encoding="utf-8"))
    cells = sc["cells"]
    scorable = [c for c in cells if c["verdict"] != cp.ABSTAIN]
    assert len(cells) == 432 and len(scorable) == 396

    ref_full_cert = lambda c: c["verdict"] == cp.CERTIFIED
    n_ref_cert = sum(1 for c in scorable if ref_full_cert(c))
    n_ref_refuted = len(scorable) - n_ref_cert

    # Strictly component-ablation verdict divergence vs. Full 3-Pillar CertifyPass:
    # Full_3Pillar_CertifyPass and TraceFirst_WorkOnDemand are NOT scored against themselves.
    ablation_divergence = {
        "Proxy_Pos_AppOnly": _ablation_divergence(scorable, ref_full_cert, _pred_proxy_pos_app),
        "Mozi_BM2_AllScorable": _ablation_divergence(scorable, ref_full_cert, _pred_mozi_bm2),
        "Proxy_Shape": _ablation_divergence(scorable, ref_full_cert, lambda c: c["proxies"]["shape"]["claim"] == "ACTIVATED"),
        "Proxy_Diff": _ablation_divergence(scorable, ref_full_cert, lambda c: c["proxies"]["diff"]["claim"] == "ACTIVATED"),
        "Reset_Unscoped_Trace_Pure": _ablation_divergence(scorable, ref_full_cert, _pred_unscoped_pure_trace),
        "Reset_Scoped_Trace_NoPreempt_Pure": _ablation_divergence(scorable, ref_full_cert, _pred_scoped_no_preempt_pure_trace),
        "Reset_Scoped_Struct_NoPreempt": _ablation_divergence(scorable, ref_full_cert, _pred_scoped_no_preempt_with_struct),
        "TraceFirst_NoWork": _ablation_divergence(scorable, ref_full_cert, _pred_trace_first_no_work),
    }

    # Verify R03/R07 wrapper sample-mix sensitivity (relative to Full CertifyPass verdicts)
    no_r03_r07_wrap = [
        c for c in scorable
        if not (c["rule"] in ("R03", "R07") and c["topology"] in ("order1", "derived_where", "cte"))
    ]
    r03_r07_wrap_only = [
        c for c in scorable
        if (c["rule"] in ("R03", "R07") and c["topology"] in ("order1", "derived_where", "cte"))
    ]
    diff_wrap_sensitivity = {
        "reference_note": (
            "Proxy-Diff sensitivity relative to Full 3-Pillar CertifyPass verdicts on the 396 scorable "
            "calibration cells (90/93 extra claims come from R03/R07 wrapper cells; 98.34% agreement-among-claims "
            "without wrappers)."
        ),
        "all_scorable": _confusion(scorable, ref_full_cert, lambda c: c["proxies"]["diff"]["claim"] == "ACTIVATED"),
        "r03_r07_wrapper_cells": len(r03_r07_wrap_only),
        "r03_r07_wrapper_fps": sum(
            1 for c in r03_r07_wrap_only
            if c["verdict"] == cp.REFUTED and c["proxies"]["diff"]["claim"] == "ACTIVATED"
        ),
        "excluding_r03_r07_wrappers": _confusion(
            no_r03_r07_wrap, ref_full_cert, lambda c: c["proxies"]["diff"]["claim"] == "ACTIVATED"
        ),
    }

    # Cluster-level 95% bootstrap CIs (by rule family & by (rule, topology) query template)
    by_rule: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_tpl: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in scorable:
        by_rule[c["rule"]].append(c)
        by_tpl[f"{c['rule']}:{c['topology']}"].append(c)

    def _compute_clusters(cluster_dict: dict[str, list[dict[str, Any]]], seed_offset: int) -> dict[str, Any]:
        rng = random.Random(BOOT_SEED + seed_offset)
        cls_list = list(cluster_dict.values())

        def pairs_diff_prec():
            return [[(c["proxies"]["diff"]["claim"] == "ACTIVATED" and c["verdict"] == cp.CERTIFIED,
                      c["proxies"]["diff"]["claim"] == "ACTIVATED") for c in cl] for cl in cls_list]

        def pairs_diff_fdr():
            return [[(c["proxies"]["diff"]["claim"] == "ACTIVATED" and c["verdict"] == cp.REFUTED,
                      c["proxies"]["diff"]["claim"] == "ACTIVATED") for c in cl] for cl in cls_list]

        def pairs_shape_prec():
            return [[(c["proxies"]["shape"]["claim"] == "ACTIVATED" and c["verdict"] == cp.CERTIFIED,
                      c["proxies"]["shape"]["claim"] == "ACTIVATED") for c in cl] for cl in cls_list]

        def pairs_bm2_rec():
            return [[(_pred_mozi_bm2(c) and c["verdict"] == cp.CERTIFIED,
                      c["verdict"] == cp.CERTIFIED) for c in cl] for cl in cls_list]

        def pairs_cert_rate():
            return [[(c["verdict"] == cp.CERTIFIED, True) for c in cl] for cl in cls_list]

        return {
            "proxy_diff_precision": _cluster_bootstrap_rate(pairs_diff_prec(), "tp", "claims", rng),
            "proxy_diff_fdr": _cluster_bootstrap_rate(pairs_diff_fdr(), "fp", "claims", rng),
            "proxy_shape_precision": _cluster_bootstrap_rate(pairs_shape_prec(), "tp", "claims", rng),
            "mozi_bm2_recall": _cluster_bootstrap_rate(pairs_bm2_rec(), "tp", "positives", rng),
            "certifypass_certified_rate": _cluster_bootstrap_rate(pairs_cert_rate(), "certified", "scorable", rng),
        }

    cluster_cis = {
        "reference_note": (
            "Cluster-bootstrap 95% CIs for proxy divergence relative to Full 3-Pillar CertifyPass verdicts "
            "(and Full CertifyPass certification rate) across rule families and query templates."
        ),
        "bootstrap_reps": BOOT_REPS,
        "seed": BOOT_SEED,
        "by_rule_family": _compute_clusters(by_rule, 1),
        "by_query_template": _compute_clusters(by_tpl, 2),
    }

    return {
        "reference_label": "Full_3Pillar_CertifyPass (component-ablation reference; not self-scored)",
        "comparison_semantics": "component_ablation_verdict_divergence_vs_full_certifypass",
        "total_cells": len(cells),
        "scorable_cells": len(scorable),
        "abstain_cells": len(cells) - len(scorable),
        "full_certifypass_reference_counts": {
            "certified": n_ref_cert,
            "refuted": n_ref_refuted,
            "abstain": len(cells) - len(scorable),
            "note": (
                "Reference verdict distribution only; independent ground-truth accuracy is measured "
                "on external C++ gcov/PassProbe benchmarks, never by self-scoring Full CertifyPass."
            ),
        },
        "ablation_divergence": ablation_divergence,
        "diff_wrapper_sample_mix": diff_wrap_sensitivity,
        "cluster_cis": cluster_cis,
    }


# ---------------------------------------------------------------------------
# 3. Ephemeral MySQL 9.7.4 container + Live Trace-First benchmark (30 cells)
# ---------------------------------------------------------------------------
def start_tf_mysql974(image: str = MYSQL_IMAGE, timeout_s: int = 90) -> tuple[str, int]:
    run_image = docker_pins.resolve_image(image)
    cname = f"paper-a-smoke-tf-mysql974-{os.getpid()}"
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

    port_res = subprocess.run(["docker", "port", cname, "3306/tcp"], capture_output=True, text=True)
    if port_res.returncode != 0 or ":" not in port_res.stdout:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
        raise RuntimeError(f"Failed to resolve port for {cname}: {port_res.stderr}")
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
    raise RuntimeError(f"Timeout waiting for {cname}: {last_err}")


def stop_container(cname: str) -> None:
    if cname:
        subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)


def _summarize_timings(vals: list[float]) -> dict[str, Any]:
    s = sorted(vals)
    n = len(s)
    med = statistics.median(s)
    mean_v = statistics.mean(s)
    p95 = s[min(n - 1, int(math.ceil(0.95 * n)) - 1)]
    return {
        "n": n,
        "median_ms": round(med, 2),
        "mean_ms": round(mean_v, 2),
        "p95_ms": round(p95, 2),
        "throughput_median_cells_s": round(1000.0 / med, 2) if med > 0 else 0.0,
        "throughput_mean_cells_s": round(1000.0 / mean_v, 2) if mean_v > 0 else 0.0,
    }


def _arm_scoped_trace_only(eng, baseline: str, sw_spec: dict[str, Any], arm_name: str, sql: str, trace: bool):
    eng.reset_to(baseline)
    eng.apply_switch(sw_spec[arm_name], sw_spec["expect_" + arm_name])
    eng.probe()
    plan_res = eng.explain(sql)
    if trace:
        q_res, tr_res = eng.traced_query(sql)
    else:
        q_res = eng.query(sql)
        tr_res = {"status": "DISABLED", "signals": cp.empty_signals()}
    eng.reset_to(baseline)
    return {
        "plan_rows": plan_res.get("rows") or [],
        "trace_status": tr_res.get("status"),
        "trace_signals": tr_res.get("signals", cp.empty_signals()),
        "rows": cp.norm_rows(q_res.get("rows") or []),
    }


def _arm_bm2_unreset(eng, sw_spec: dict[str, Any], arm_name: str, sql: str):
    # BM2-style: single toggle without full baseline snapshot/readback/reset, EXPLAIN + query
    eng.apply_switch(sw_spec[arm_name], sw_spec["expect_" + arm_name])
    plan_res = eng.explain(sql)
    q_res = eng.query(sql)
    return {
        "plan_sig": cp.plan_signature(plan_res.get("rows") or []),
        "plan_text": cp.plan_text(plan_res.get("rows") or []),
        "n_rows": len(q_res.get("rows") or []),
    }


def run_live_trace_first_benchmark() -> dict[str, Any]:
    if pymysql is None:
        raise RuntimeError("pymysql is required for --run")

    specs = vto.build_validation_specs()
    cname, port = start_tf_mysql974()
    per_cell: list[dict[str, Any]] = []

    try:
        engine_spec = {
            "key": "mysql974", "family": "mysql", "version": "9.7.4",
            "host": "127.0.0.1", "port": port, "container": cname,
            "image": MYSQL_IMAGE, "password_candidates": [""], "db": DB_NAME,
        }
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
            sql = cp.apply_topology(rule["trigger"], topo)

            # Setup dataset once for this cell
            setup_eng = cp.Engine(engine_spec, db=DB_NAME)
            try:
                cp.create_dataset(setup_eng, var)
                t_rows, s_rows, u_rows = cp.collect_table_rows(setup_eng)
                data = cp.data_check(rule["substrate"], t_rows, s_rows, u_rows)
            finally:
                setup_eng.close()

            # 1) Live Full 3-Pillar CertifyPass (always runs 1+3 Work settlement)
            t0 = time.perf_counter()
            eng_full = cp.Engine(engine_spec, db=DB_NAME)
            wit_full = cp.Witness(eng_full)
            try:
                baseline = eng_full.read_switch()
                if cs.get("baseline_override"):
                    eng_full.apply_switch(cs["baseline_override"], cp.parse_switch(cs["baseline_override"]))
                    baseline = eng_full.read_switch()
                on_f, _ = vto.timed_arm(eng_full, wit_full, baseline, sw_spec, "on", sql, trace=cs["trace"])
                off_f, _ = vto.timed_arm(eng_full, wit_full, baseline, sw_spec, "off", sql, trace=cs["trace"])
                direct_f = cp.build_direct(
                    eff_rule,
                    {"status": on_f["trace_status"], "signals": on_f["trace_signals"]},
                    {"status": off_f["trace_status"], "signals": off_f["trace_signals"]},
                    on_f["plan_rows"], off_f["plan_rows"],
                )
                w_on = on_f["work"].get("value")
                w_off = off_f["work"].get("value")
                ratio = round(max(w_on, w_off) / float(min(w_on, w_off)), 3) if (w_on and w_off and min(w_on, w_off) > 0) else None
                delta = abs(w_on - w_off) if (w_on is not None and w_off is not None) else None
                work_f = {
                    "available": bool(on_f["work"].get("available") and off_f["work"].get("available")),
                    "on": w_on, "off": w_off, "ratio": ratio, "delta": delta,
                    "ok": bool(ratio is not None and ratio >= cp.TAU and delta is not None and delta >= cp.DELTA),
                    "stable": bool(on_f["work"].get("stable") and off_f["work"].get("stable")),
                }
                oracle_f = cp.build_oracle(eng_full, rule, topo, baseline, on_f["rows"], off_f["rows"])
                eng_full.reset_to(baseline)
                v_full, c_full, _, auth_full = cp.decide_cell(
                    {
                        "rule": rid, "switch": sw_spec, "authority_mode": cs["authority_mode"],
                        "control_ok": bool(on_f["control_ok"] and off_f["control_ok"]),
                        "data_ok": data["ok"], "data_detail": data["detail"],
                        "epoch_stable": bool(on_f["episode_stable"] and off_f["episode_stable"]),
                        "oracle": oracle_f, "direct": direct_f, "work": work_f,
                    },
                    work_validated=True,
                )
            finally:
                try:
                    wit_full.close()
                except Exception:
                    pass
                eng_full.close()
            full_ms = (time.perf_counter() - t0) * 1000.0

            # 2) Live Trace-First (Control + Scoped Trace + Oracle; invokes 1+3 Work ONLY if Direct absent/disabled)
            t0 = time.perf_counter()
            eng_tf = cp.Engine(engine_spec, db=DB_NAME)
            wit_tf = None
            work_invoked = False
            try:
                base_tf = eng_tf.read_switch()
                if cs.get("baseline_override"):
                    eng_tf.apply_switch(cs["baseline_override"], cp.parse_switch(cs["baseline_override"]))
                    base_tf = eng_tf.read_switch()

                # Run Control + EXPLAIN + Trace (no Work yet!)
                on_tf_Ctrl = _arm_scoped_trace_only(eng_tf, base_tf, sw_spec, "on", sql, trace=cs["trace"])
                off_tf_Ctrl = _arm_scoped_trace_only(eng_tf, base_tf, sw_spec, "off", sql, trace=cs["trace"])
                direct_tf = cp.build_direct(
                    eff_rule,
                    {"status": on_tf_Ctrl["trace_status"], "signals": on_tf_Ctrl["trace_signals"]},
                    {"status": off_tf_Ctrl["trace_status"], "signals": off_tf_Ctrl["trace_signals"]},
                    on_tf_Ctrl["plan_rows"], off_tf_Ctrl["plan_rows"],
                )
                oracle_tf = cp.build_oracle(eng_tf, rule, topo, base_tf, on_tf_Ctrl["rows"], off_tf_Ctrl["rows"])

                need_work = (
                    (not cs["trace"])
                    or cs["authority_mode"] == "work"
                    or direct_tf["on"].get("source") != "trace"
                    or direct_tf["off"].get("source") != "trace"
                )
                if need_work and oracle_tf["ok"] and not oracle_tf["vacuous"]:
                    work_invoked = True
                    wit_tf = cp.Witness(eng_tf)
                    eng_tf.reset_to(base_tf)
                    eng_tf.apply_switch(sw_spec["on"], sw_spec["expect_on"])
                    wk_on = cp.measure_work(eng_tf, wit_tf, sql, reps=cp.WORK_REPS, warmup_already=False)
                    eng_tf.reset_to(base_tf)
                    eng_tf.apply_switch(sw_spec["off"], sw_spec["expect_off"])
                    wk_off = cp.measure_work(eng_tf, wit_tf, sql, reps=cp.WORK_REPS, warmup_already=False)
                    won_v, woff_v = wk_on.get("value"), wk_off.get("value")
                    rat_tf = round(max(won_v, woff_v) / float(min(won_v, woff_v)), 3) if (won_v and woff_v and min(won_v, woff_v) > 0) else None
                    del_tf = abs(won_v - woff_v) if (won_v is not None and woff_v is not None) else None
                    work_tf = {
                        "available": bool(wk_on.get("available") and wk_off.get("available")),
                        "on": won_v, "off": woff_v, "ratio": rat_tf, "delta": del_tf,
                        "ok": bool(rat_tf is not None and rat_tf >= cp.TAU and del_tf is not None and del_tf >= cp.DELTA),
                        "stable": bool(wk_on.get("stable") and wk_off.get("stable")),
                    }
                    ep_stable = bool(wk_on.get("stable", True) and wk_off.get("stable", True))
                else:
                    work_tf = {"available": False, "on": None, "off": None, "ratio": None, "delta": None, "ok": False, "stable": True}
                    ep_stable = True

                eng_tf.reset_to(base_tf)
                v_tf, c_tf, _, auth_tf = cp.decide_cell(
                    {
                        "rule": rid, "switch": sw_spec, "authority_mode": cs["authority_mode"],
                        "control_ok": True,
                        "data_ok": data["ok"], "data_detail": data["detail"],
                        "epoch_stable": ep_stable,
                        "oracle": oracle_tf, "direct": direct_tf, "work": work_tf,
                    },
                    work_validated=True,
                )
            finally:
                if wit_tf is not None:
                    try:
                        wit_tf.close()
                    except Exception:
                        pass
                eng_tf.close()
            tf_ms = (time.perf_counter() - t0) * 1000.0

            # 3) Live Reset+Scoped-Trace (no Staged Oracle, no Work)
            t0 = time.perf_counter()
            eng_sc = cp.Engine(engine_spec, db=DB_NAME)
            try:
                base_sc = eng_sc.read_switch()
                if cs.get("baseline_override"):
                    eng_sc.apply_switch(cs["baseline_override"], cp.parse_switch(cs["baseline_override"]))
                    base_sc = eng_sc.read_switch()
                _arm_scoped_trace_only(eng_sc, base_sc, sw_spec, "on", sql, trace=cs["trace"])
                _arm_scoped_trace_only(eng_sc, base_sc, sw_spec, "off", sql, trace=cs["trace"])
                eng_sc.reset_to(base_sc)
            finally:
                eng_sc.close()
            scoped_ms = (time.perf_counter() - t0) * 1000.0

            # 4) Live Mozi BM2 (single toggle, EXPLAIN + query, no reset/trace/oracle/work)
            t0 = time.perf_counter()
            eng_bm2 = cp.Engine(engine_spec, db=DB_NAME)
            try:
                _arm_bm2_unreset(eng_bm2, sw_spec, "on", sql)
                _arm_bm2_unreset(eng_bm2, sw_spec, "off", sql)
            finally:
                eng_bm2.close()
            bm2_ms = (time.perf_counter() - t0) * 1000.0

            per_cell.append({
                "cell_id": f"mysql974-{rid}-{topo}-{var}",
                "full_verdict": f"{v_full}/{c_full}",
                "tf_verdict": f"{v_tf}/{c_tf}",
                "verdict_match": (v_full == v_tf and c_full == c_tf),
                "work_invoked_by_trace_first": work_invoked,
                "full_ms": round(full_ms, 2),
                "trace_first_ms": round(tf_ms, 2),
                "reset_scoped_trace_ms": round(scoped_ms, 2),
                "mozi_bm2_ms": round(bm2_ms, 2),
            })

        drop_c = cp.connect(engine_spec, db="", port=port)
        with drop_c.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS {DB_NAME}")
        drop_c.close()
    finally:
        stop_container(cname)

    full_stats = _summarize_timings([r["full_ms"] for r in per_cell])
    tf_stats = _summarize_timings([r["trace_first_ms"] for r in per_cell])
    scoped_stats = _summarize_timings([r["reset_scoped_trace_ms"] for r in per_cell])
    bm2_stats = _summarize_timings([r["mozi_bm2_ms"] for r in per_cell])

    agreements = sum(1 for r in per_cell if r["verdict_match"])
    work_invocations = sum(1 for r in per_cell if r["work_invoked_by_trace_first"])

    return {
        "engine": MYSQL_IMAGE,
        "engine_digest": docker_pins.pinned_digest_for(MYSQL_IMAGE),
        "cells": len(per_cell),
        "trace_first_verdict_agreement": agreements,
        "trace_first_verdict_agreement_rate": round(agreements / max(1, len(per_cell)), 4),
        "work_invoked_cells_trace_first": work_invocations,
        "work_invoked_pct_trace_first": round(100.0 * work_invocations / max(1, len(per_cell)), 1),
        "speedup_median_trace_first_vs_full": round(
            full_stats["median_ms"] / max(0.01, tf_stats["median_ms"]), 2
        ),
        "speedup_mean_trace_first_vs_full": round(
            full_stats["mean_ms"] / max(0.01, tf_stats["mean_ms"]), 2
        ),
        "timings": {
            "Full_3Pillar_CertifyPass": full_stats,
            "TraceFirst_CertifyPass": tf_stats,
            "Reset_Scoped_Trace_NoWork": scoped_stats,
            "Mozi_BM2_Unreset": bm2_stats,
        },
        "records": per_cell,
    }


# ---------------------------------------------------------------------------
# 4. 0=0 abstention cost/benefit ledger
# ---------------------------------------------------------------------------
def compute_zero_eq_zero_ledger() -> dict[str, Any]:
    sc = json.loads((DATA_DIR / "scaled_clean_calibration.json").read_text(encoding="utf-8"))
    br = json.loads((DATA_DIR / "bug_recovery_results.json").read_text(encoding="utf-8"))

    cal_degen = [c for c in sc["cells"] if c["verdict"] == cp.ABSTAIN and c["reason_code"] == cp.DEGENERATE]

    ra_bugs = br["role_a"]["certify_pass"]["bugs"]
    ra_buggy_0 = [b["bug_id"] for b in ra_bugs if b["buggy_release"]["vacuous_zero_eq_zero"]]
    ra_fixed_0 = [b["bug_id"] for b in ra_bugs if b["fixed_release"]["vacuous_zero_eq_zero"]]
    ra_fixed_false_cert = [b["bug_id"] for b in ra_bugs if b["buggy_release"]["oracle_mismatch"]]

    gcov_info: dict[str, Any] = {}
    gcov_path = DATA_DIR / "gcov_heldout_validation.json"
    if gcov_path.exists():
        gd = json.loads(gcov_path.read_text(encoding="utf-8"))
        g_degen = [r["cell_id"] for r in gd["records"] if r["gcov_truth"]["reason_code"] == cp.DEGENERATE]
        g_sent = [r["cell_id"] for r in gd["records"] if r["cell_id"].startswith("ho_sentinel_") and r["eval"]["certify_pass"]["verdict"] == cp.CERTIFIED]
        gcov_info = {
            "cells": gd["cells"],
            "abstain_0eq0_count": len(g_degen),
            "abstain_0eq0_cells": g_degen,
            "sentinel_recovered_cells": g_sent,
        }

    return {
        "calibration_432": {
            "total_cells": len(sc["cells"]),
            "abstain_0eq0_count": len(cal_degen),
            "abstain_0eq0_pct": round(100.0 * len(cal_degen) / len(sc["cells"]), 2),
            "cells": [f"{c['engine']}-{c['rule']}-{c['topology']}-{c['variant']}" for c in cal_degen],
        },
        "role_a_release_matrix_16": {
            "total_release_cells": len(ra_bugs) * 2,
            "abstain_0eq0_total": len(ra_buggy_0) + len(ra_fixed_0),
            "abstain_0eq0_buggy_count": len(ra_buggy_0),
            "abstain_0eq0_buggy_ids": ra_buggy_0,
            "abstain_0eq0_fixed_count": len(ra_fixed_0),
            "abstain_0eq0_fixed_ids": ra_fixed_0,
            "fixed_build_false_abstains_of_legit_empty": len(ra_fixed_0),
            "single_release_both_arms_wrong_buggy_ids": [
                b["bug_id"] for b in ra_bugs
                if b["buggy_release"]["verdict"] == cp.CERTIFIED and b["bug_present_on_natural_buggy_arm"]
            ],
            "note": (
                "In differential ON/OFF mode, Bug#36448705 and Bug#37804715 return identical non-empty "
                "wrong results on both arms in the buggy release (CERTIFIED as pass execution, not release safety) "
                "and empty results (0 rows) on both arms in the fixed release (ABSTAIN 0=0 under the strict gate). "
                "Bug#36332697 returns empty on the buggy build and non-empty CERTIFIED on the fixed build."
            ),
        },
        "heldout_gcov_26": gcov_info,
    }


# ---------------------------------------------------------------------------
# 5. 3-tier unblocking split & Role B-1/B-2 per-case provenance
# ---------------------------------------------------------------------------
def compute_unblocking_and_provenance() -> dict[str, Any]:
    wr = json.loads((DATA_DIR / "witness_repair_results.json").read_text(encoding="utf-8"))
    br = json.loads((DATA_DIR / "bug_recovery_results.json").read_text(encoding="utf-8"))

    pos_raw = wr["positions"]
    pos_map = {p["pid"]: p for p in pos_raw} if isinstance(pos_raw, list) else pos_raw

    tier_summary: dict[str, Any] = {}
    for meth in sorted(set(r["method"] for r in wr["results"])):
        rows = [r for r in wr["results"] if r["method"] == meth]
        exact_fixture = []
        sql_preserved_db_scaled = []
        query_relaxed = []
        hard_negative = []
        for r in rows:
            p = pos_map[r["pid"]]
            b_scale = p.get("scale")
            ops = r.get("ops", [])
            if not r["certified"]:
                hard_negative.append(r["pid"])
            elif r.get("semantics_preserved"):
                if "SubstrateScale" in ops or (b_scale is not None and r.get("final_scale") != b_scale):
                    sql_preserved_db_scaled.append(r["pid"])
                else:
                    exact_fixture.append(r["pid"])
            else:
                query_relaxed.append(r["pid"])

        n = len(rows)
        sem_tot = len(exact_fixture) + len(sql_preserved_db_scaled)
        cert_tot = sem_tot + len(query_relaxed)
        tier_summary[meth] = {
            "total": n,
            "certified_total": cert_tot,
            "certified_rate": round(cert_tot / n, 4),
            "exact_fixture_preserved": len(exact_fixture),
            "exact_fixture_rate": round(len(exact_fixture) / n, 4),
            "sql_preserved_db_scaled": len(sql_preserved_db_scaled),
            "sql_preserved_db_scaled_rate": round(len(sql_preserved_db_scaled) / n, 4),
            "semantics_preserved_total": sem_tot,
            "semantics_preserved_rate": round(sem_tot / n, 4),
            "query_relaxed": len(query_relaxed),
            "query_relaxed_rate": round(len(query_relaxed) / n, 4),
            "hard_negative": len(hard_negative),
            "exact_fixture_pids": exact_fixture,
            "db_scaled_pids": sql_preserved_db_scaled,
        }

    # Verify invariant sums across all 6 diagnostic unblocking variants
    for m in ("WitnessRepair", "Unguided-Ops", "No-DePreempt", "No-Substrate", "No-AST", "OuterWrap"):
        t = tier_summary[m]
        assert t["exact_fixture_preserved"] + t["sql_preserved_db_scaled"] + t["query_relaxed"] + t["hard_negative"] == 64

    role_b1_cases = []
    for b in br["role_b1"]["bugs"]:
        role_b1_cases.append({
            "bug_id": b["bug_id"],
            "engine": b.get("engine"),
            "buggy": b.get("buggy"),
            "fixed": b.get("fixed"),
            "operator_class": b.get("operator"),
            "manual_step": (
                "manual root-cause isolation of competing guard/schema condition: "
                + (b.get("mechanism") or "")
            ),
            "auto_step": "dual-arm execution + oracle check on isolated configuration",
            "stop_criterion": "single isolated preemption/guard reproducer verified against oracle & fixed build",
            "assertion_preserved": (
                "original oracle mode retained (rows_equal)"
                if b.get("expected_mode") == "rows_equal"
                else f"relaxed/aggregate oracle ({b.get('expected_mode')})"
            ),
            "default_detected": bool(b.get("default_detected")),
            "recovered_detected": bool(b.get("depreempt_detected")),
            "fixed_fp": bool(b.get("fixed_depreempt_false_positive")),
        })

    role_b2_cases = []
    for b in br["role_b2"]["bugs"]:
        att = b.get("repair_attempts") or []
        chosen_op = att[-1].get("op") if att else b.get("repair_op")
        chosen_sw = att[-1].get("switch") if att else b.get("repair_switch")
        role_b2_cases.append({
            "bug_id": b["bug_id"],
            "blocker_family": b.get("blocker_family"),
            "manual_step": (
                f"controlled blocker injection into upstream switch-bug reproducer "
                f"({b.get('blocker_family')}: {b.get('blocker_desc')})"
            ),
            "auto_step": f"CertifyPass diagnosis ({b.get('certify_reason')}) -> {chosen_op}" + (f" ({chosen_sw})" if chosen_sw else ""),
            "stop_criterion": f"certified pass activation + oracle mismatch within bounded attempts (stopped={b.get('repair_stopped_at')}/{b.get('repair_bound')})",
            "assertion_preserved": (
                "SQL & assertion preserved; SubstrateScale scaled tiny->full DB instance"
                if b.get("repair_op") == "SubstrateScale"
                else (
                    "outer CTE wrapper unwrapped; inner query assertion preserved"
                    if b.get("repair_op") == "Unwrap"
                    else "original SQL, data, and test assertion preserved"
                )
            ),
            "recovered": bool(b.get("recovered")),
            "fixed_fp": bool(b.get("fixed_repair_false_positive")),
        })

    return {
        "unblocking_3tier": tier_summary,
        "role_b1_provenance": role_b1_cases,
        "role_b2_provenance": role_b2_cases,
    }


def run_all(offline: bool = False, mozi_dir: Path = MOZI_EVIDENCE_DIR) -> dict[str, Any]:
    t0 = time.monotonic()
    mozi_res = compute_mozi_2577(mozi_dir=mozi_dir)
    calib_res = compute_calibration_baselines_and_cis()
    if offline:
        if not DEFAULT_OUT.exists():
            raise FileNotFoundError(
                f"--offline requires existing live_trace_first_30 records in {DEFAULT_OUT}"
            )
        prev = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
        tf_live = dict(prev["live_trace_first_30"])
        if "engine_digest" not in tf_live:
            tf_live["engine_digest"] = docker_pins.pinned_digest_for(MYSQL_IMAGE)
    else:
        tf_live = run_live_trace_first_benchmark()
    z_ledger = compute_zero_eq_zero_ledger()
    unblock = compute_unblocking_and_provenance()
    return {
        "schema_version": 2,
        "zero_llm": True,
        "mozi_2577": mozi_res,
        "calibration_432": calib_res,
        "live_trace_first_30": tf_live,
        "zero_eq_zero_ledger": z_ledger,
        "unblocking_and_provenance": unblock,
        "runtime_seconds": round(time.monotonic() - t0, 2),
    }


def run_selftest() -> None:
    syn_rows = [
        {"t": True, "p": True},
        {"t": True, "p": False},
        {"t": False, "p": True},
        {"t": False, "p": False},
    ]
    syn_cm = _confusion(syn_rows, lambda r: r["t"], lambda r: r["p"])
    assert syn_cm["tp"] == 1 and syn_cm["fp"] == 1 and syn_cm["fn"] == 1 and syn_cm["tn"] == 1
    assert syn_cm["precision"] == 0.5 and syn_cm["recall"] == 0.5 and syn_cm["f1"] == 0.5

    syn_div = _ablation_divergence(syn_rows, lambda r: r["t"], lambda r: r["p"])
    assert syn_div["verdicts_matching_full"] == 2
    assert syn_div["divergent_claims_extra"] == 1
    assert syn_div["divergent_omissions"] == 1
    assert syn_div["agreement_rate"] == 0.5

    assert MOZI_EVIDENCE_DIR.is_dir(), f"Missing bundled Mozi raw_inputs dir: {MOZI_EVIDENCE_DIR}"
    m_res = compute_mozi_2577(mozi_dir=MOZI_EVIDENCE_DIR)
    assert m_res["reference_label"] == "optimizer_trace_toggle (not self-scored)"
    assert "CertifyPass_Direct" not in m_res["pooled"]
    assert "CertifyPass_Direct" not in m_res["mysql"]["methods"]
    assert "CertifyPass_Direct" not in m_res["mariadb"]["methods"]
    assert m_res["total_cells"] == 2577
    assert m_res["mysql"]["methods"]["Mozi_BM2"]["tp"] == 65
    assert m_res["mariadb"]["methods"]["Mozi_BM2"]["tp"] == 45
    assert m_res["pooled"]["Mozi_BM2"]["fn"] == 53

    c_res = compute_calibration_baselines_and_cis()
    assert c_res["scorable_cells"] == 396
    assert "methods" not in c_res
    ab = c_res["ablation_divergence"]
    assert "Full_3Pillar_CertifyPass" not in ab
    assert "TraceFirst_WorkOnDemand" not in ab
    assert ab["Mozi_BM2_AllScorable"]["divergent_claims_extra"] == 3
    assert ab["Mozi_BM2_AllScorable"]["divergent_omissions"] == 70
    assert ab["Proxy_Diff"]["divergent_claims_extra"] == 93
    assert ab["Proxy_Diff"]["verdicts_matching_full"] == 303
    assert ab["TraceFirst_NoWork"]["divergent_claims_extra"] == 0
    assert ab["TraceFirst_NoWork"]["divergent_omissions"] == 3
    assert c_res["diff_wrapper_sample_mix"]["r03_r07_wrapper_fps"] == 90

    unb = compute_unblocking_and_provenance()
    wr_t = unb["unblocking_3tier"]["WitnessRepair"]
    assert wr_t["exact_fixture_preserved"] == 10
    assert wr_t["sql_preserved_db_scaled"] == 4
    assert wr_t["query_relaxed"] == 42
    assert wr_t["hard_negative"] == 8

    if DEFAULT_OUT.exists():
        art = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
        assert art.get("zero_llm") is True
        assert art["live_trace_first_30"]["cells"] == 30
        assert "CertifyPass_Direct" not in art["mozi_2577"]["pooled"]
        assert "Full_3Pillar_CertifyPass" not in art["calibration_432"].get("ablation_divergence", {})
        assert "TraceFirst_WorkOnDemand" not in art["calibration_432"].get("ablation_divergence", {})
        assert "methods" not in art["calibration_432"]
        if DEFAULT_WORK_OUT.exists():
            wrk = json.loads(DEFAULT_WORK_OUT.read_text(encoding="utf-8"))
            assert art == wrk, f"Parity mismatch between {DEFAULT_OUT} and {DEFAULT_WORK_OUT}"

    print("eval_strong_baselines.py --selftest: PASS")


def main() -> None:
    parser = argparse.ArgumentParser(description="Strong baselines, live Trace-First, cluster CIs, 0=0 ledger.")
    parser.add_argument("--selftest", action="store_true", help="Run offline checks")
    parser.add_argument("--offline", action="store_true", help="Recompute all offline sections from artifact/raw_inputs + data/, preserving live_trace_first_30")
    parser.add_argument("--run", action="store_true", help="Compute offline analyses + run live 30-cell Trace-First benchmark")
    parser.add_argument("--mozi-dir", type=Path, default=MOZI_EVIDENCE_DIR, help="Path to bundled 89_mozi_selection_calib directory")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--work-out", type=Path, default=DEFAULT_WORK_OUT)
    args = parser.parse_args()

    if args.selftest:
        run_selftest()
        return
    if not (args.run or args.offline):
        parser.print_help()
        return

    report = run_all(offline=args.offline and not args.run, mozi_dir=args.mozi_dir)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    for dest in (args.out, args.work_out):
        if dest is not None and (dest != DEFAULT_WORK_OUT or DEFAULT_WORK_OUT.parent.exists()):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            print(f"Wrote {dest}")

    print("=== STRONG BASELINE COMPARISON SUMMARY ===")
    print("Mozi pooled BM2:", report["mozi_2577"]["pooled"]["Mozi_BM2"])
    print("432-cell Proxy_Diff wrapper sensitivity:", report["calibration_432"]["diff_wrapper_sample_mix"])
    print("Live Trace-First vs Full:", {
        k: v for k, v in report["live_trace_first_30"].items() if k != "records"
    })
    print("WitnessRepair 3-tier:", report["unblocking_and_provenance"]["unblocking_3tier"]["WitnessRepair"])


if __name__ == "__main__":
    main()
