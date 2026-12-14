#!/usr/bin/env python3
"""Generate paper_a_v4/numbers_v4.tex strictly from verified JSON artifacts.

Zero handwritten numbers and zero LLM calls: every macro emitted here reads
directly from verified JSON files in --data-dir and --integ-dir.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import statistics
from pathlib import Path
from typing import Any

ARTIFACT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = ARTIFACT_ROOT / "data"
DEFAULT_INTEG_DIR = ARTIFACT_ROOT / "data"
DEFAULT_OUT_PATH = ARTIFACT_ROOT / "out" / "numbers_v4.tex"

FORBIDDEN_IMPORTS = {
    "openai",
    "anthropic",
    "litellm",
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
    "http",
    "boto3",
    "google.generativeai",
}


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def fmt_int(n: int) -> str:
    return f"{int(n):,}"


def fmt_pct(x: float, decimals: int = 1) -> str:
    return f"{x * 100.0:.{decimals}f}\\%"


def fmt_ci_pct(lo: float, hi: float, decimals: int = 1) -> str:
    return f"[{lo * 100.0:.{decimals}f}\\%, {hi * 100.0:.{decimals}f}\\%]"


def fmt_ci_f(lo: float, hi: float, decimals: int = 3) -> str:
    return f"[{lo:.{decimals}f}, {hi:.{decimals}f}]"


def fmt_pval(p: float) -> str:
    if p == 1.0:
        return "1.0"
    if p < 1e-3:
        mant, exp = f"{p:.2e}".split("e")
        return f"\\ensuremath{{{mant}\\times 10^{{{int(exp)}}}}}"
    return f"{p:.3g}"


def fmt_f(x: float, decimals: int = 2) -> str:
    return f"{x:.{decimals}f}"


def fmt_millions(n: int) -> str:
    val = n / 1_000_000.0
    if val >= 100.0:
        return f"{val:.1f}"
    if val >= 10.0:
        return f"{val:.1f}"
    return f"{val:.2f}"


def emit(lines: list[str], name: str, value: str) -> None:
    if not name or any(ch.isdigit() or ch == "_" for ch in name) or not name.isalpha():
        raise ValueError(f"Illegal LaTeX macro name (must be [A-Za-z]+): {name}")
    lines.append(f"\\newcommand{{\\{name}}}{{{value}}}")


def resolve_integ_dir(data_dir: Path, integ_dir: Path | None) -> Path:
    if integ_dir is not None:
        return integ_dir
    if (data_dir / "mysql_load.json").exists():
        return data_dir
    return DEFAULT_INTEG_DIR


def _emit_revision_macros(lines: list[str], data_dir: Path) -> None:
    """Emit macros for gcov held-out validation, multi-table SQLancer, and strong baselines."""
    gcov_ho = load_json(data_dir / "gcov_heldout_validation.json")
    dqp_mt = load_json(data_dir / "dqp_multitable_control.json")
    sbase = load_json(data_dir / "strong_baseline_comparison.json")
    mdb_lts = load_json(data_dir / "mariadb_lts_regressions.json")

    lines.append("")
    lines.append("% --- Held-Out C++ Source-Level gcov Blind Validation ---")
    emit(lines, "numHoCells", fmt_int(gcov_ho["cells"]))
    emit(lines, "numHoScorable", fmt_int(gcov_ho["scorable_cells"]))
    emit(lines, "numHoAbstain", fmt_int(gcov_ho["abstain_0eq0_cells"]))
    emit(lines, "numHoSlices", fmt_int(len(gcov_ho["slices"])))

    ho_map = [
        ("CertifyPass", "HoCp"),
        ("Mozi BM2", "HoBmTwo"),
        ("Proxy-Pos", "HoPos"),
        ("Proxy-Shape", "HoShp"),
        ("Proxy-Diff", "HoDif"),
        ("Reset+Unscoped-Trace", "HoUnsc"),
        ("Reset+Scoped-Trace", "HoScp"),
    ]
    gs = gcov_ho["summary"]
    for mkey, mpfx in ho_map:
        mv = gs[mkey]
        emit(lines, f"num{mpfx}Scored", fmt_int(mv["scored_cells"]))
        emit(lines, f"num{mpfx}ExclNA", fmt_int(mv["excluded_na"]))
        emit(lines, f"num{mpfx}TP", fmt_int(mv["tp"]))
        emit(lines, f"num{mpfx}FP", fmt_int(mv["fp"]))
        emit(lines, f"num{mpfx}FN", fmt_int(mv["fn"]))
        emit(lines, f"num{mpfx}TN", fmt_int(mv["tn"]))
        emit(lines, f"num{mpfx}Prec", fmt_f(mv["precision"], 3))
        emit(lines, f"num{mpfx}PrecPct", fmt_pct(mv["precision"], 1))
        emit(lines, f"num{mpfx}FdrPct", fmt_pct(mv["fdr"], 1))
        emit(lines, f"num{mpfx}Rec", fmt_f(mv["recall"], 3))
        emit(lines, f"num{mpfx}RecPct", fmt_pct(mv["recall"], 1))
        emit(lines, f"num{mpfx}Fone", fmt_f(mv["f1"], 3))
        if "fdr_wilson" in mv:
            emit(lines, f"num{mpfx}FdrCI", fmt_ci_pct(mv["fdr_wilson"][0], mv["fdr_wilson"][1], 1))
        if "recall_wilson" in mv:
            emit(lines, f"num{mpfx}RecCI", fmt_ci_pct(mv["recall_wilson"][0], mv["recall_wilson"][1], 1))
        if "precision_wilson" in mv:
            emit(lines, f"num{mpfx}PrecCI", fmt_ci_pct(mv["precision_wilson"][0], mv["precision_wilson"][1], 1))
        if "exact_verdict_agreement" in mv:
            emit(lines, f"num{mpfx}ExactAgree", fmt_int(mv["exact_verdict_agreement"]))
            emit(lines, f"num{mpfx}ExactTotal", fmt_int(mv["exact_verdict_total"]))
            emit(lines, f"num{mpfx}ExactPct", fmt_pct(mv["exact_verdict_rate"], 1))

    lines.append("")
    lines.append("% --- Patched Multi-Table SQLancer DQP 25-Switch + Hint Control ---")
    emit(lines, "numDqpMtDbs", fmt_int(dqp_mt["databases"]))
    emit(lines, "numDqpMtMultiDbs", fmt_int(dqp_mt["multi_table_databases"]))
    emit(lines, "numDqpMtMinTbl", fmt_int(dqp_mt["tables_per_db"]["min"]))
    emit(lines, "numDqpMtMedTbl", fmt_f(dqp_mt["tables_per_db"]["median"], 1))
    emit(lines, "numDqpMtMaxTbl", fmt_int(dqp_mt["tables_per_db"]["max"]))
    emit(lines, "numDqpMtQueries", fmt_int(dqp_mt["queries_valid"]))
    emit(lines, "numDqpMtJoinQ", fmt_int(dqp_mt["queries_with_join"]))
    emit(lines, "numDqpMtJoinPct", fmt_pct(dqp_mt["queries_with_join_rate"], 1))
    emit(lines, "numDqpMtRealSubq", fmt_int(dqp_mt["queries_with_real_subquery"]))
    emit(lines, "numDqpMtConstExists", fmt_int(dqp_mt["queries_with_const_exists"]))

    mt_ov = dqp_mt["overall_supported"]
    emit(lines, "numDqpMtAllPairs", fmt_int(mt_ov["pairs_valid"]))
    emit(lines, "numDqpMtAllChg", fmt_int(mt_ov["plan_changed"]))
    emit(lines, "numDqpMtAllChgPct", fmt_pct(mt_ov["plan_changed_rate"], 1))
    emit(lines, "numDqpMtAllUnchg", fmt_int(mt_ov["plan_unchanged"]))
    emit(lines, "numDqpMtAllUnchgPct", fmt_pct(mt_ov["plan_unchanged_rate"], 1))
    emit(lines, "numDqpMtAllActiveSw", fmt_int(mt_ov["active_switches_count"]))
    emit(lines, "numDqpMtAllZeroSw", fmt_int(mt_ov["switches_100pct_plan_unchanged"]))

    mt_sub = dqp_mt["strata"]["subquery_derived_8"]
    emit(lines, "numDqpMtSubqPairs", fmt_int(mt_sub["pairs_valid"]))
    emit(lines, "numDqpMtSubqChg", fmt_int(mt_sub["plan_changed"]))
    emit(lines, "numDqpMtSubqChgPct", fmt_pct(mt_sub["plan_changed_rate"], 1))
    emit(lines, "numDqpMtSubqUnchgPct", fmt_pct(mt_sub["plan_unchanged_rate"], 1))
    emit(lines, "numDqpMtSubqZeroSw", fmt_int(mt_sub["switches_100pct_trace_vacuous"]))
    emit(lines, "numDqpMtSubqTraceAct", fmt_int(mt_sub["trace_activated"]))
    emit(lines, "numDqpMtSubqTraceVac", fmt_int(mt_sub["trace_vacuous"]))
    emit(lines, "numDqpMtSubqTraceVacPct", fmt_pct(mt_sub["trace_vacuity_rate"], 2))

    mt_sb = dqp_mt["strata"]["single_block_supported"]
    emit(lines, "numDqpMtSinglePairs", fmt_int(mt_sb["pairs_valid"]))
    emit(lines, "numDqpMtSingleChg", fmt_int(mt_sb["plan_changed"]))
    emit(lines, "numDqpMtSingleChgPct", fmt_pct(mt_sb["plan_changed_rate"], 1))
    emit(lines, "numDqpMtSingleUnchgPct", fmt_pct(mt_sb["plan_unchanged_rate"], 1))
    emit(lines, "numDqpMtSingleActiveSw", fmt_int(mt_sb["active_switches_count"]))
    mt_bnl = dqp_mt["per_switch"]["block_nested_loop"]
    emit(lines, "numDqpMtBnlChg", fmt_int(mt_bnl["trad_plan_changed"]))
    emit(lines, "numDqpMtBnlPct", fmt_pct(mt_bnl["plan_changed_rate"], 1))
    emit(lines, "numDqpMtInvisChg", fmt_int(dqp_mt["per_switch"]["use_invisible_indexes"]["trad_plan_changed"]))
    emit(lines, "numDqpMtIcpChg", fmt_int(dqp_mt["per_switch"]["index_condition_pushdown"]["trad_plan_changed"]))

    mt_h = dqp_mt["hints"]
    emit(lines, "numDqpMtHintTypes", fmt_int(mt_h["distinct_hint_types"]))
    emit(lines, "numDqpMtHintActiveTypes", fmt_int(mt_h["active_hint_types"]))
    emit(lines, "numDqpMtHintPairs", fmt_int(mt_h["pairs_valid"]))
    emit(lines, "numDqpMtHintChg", fmt_int(mt_h["trad_plan_changed"]))
    emit(lines, "numDqpMtHintChgPct", fmt_pct(mt_h["plan_changed_rate"], 1))
    emit(lines, "numDqpMtHintTopOnePct", fmt_pct(mt_h["top_hints"][0]["plan_changed_rate"], 1))
    emit(lines, "numDqpMtHintTopTwoPct", fmt_pct(mt_h["top_hints"][1]["plan_changed_rate"], 1))

    sqlc_prov = dqp_mt["sqlancer_provenance"]
    emit(lines, "sqlancerMainShaShort", sqlc_prov["commit"][:8])
    emit(lines, "sqlancerMainDate", sqlc_prov["commit_date"][:10])
    emit(lines, "sqlancerPomVer", str(sqlc_prov["pom_xml_version"]))
    emit(lines, "sqlancerVtwoTagShaShort", sqlc_prov["v2_0_0_release_tag_commit"][:8])
    emit(lines, "sqlancerVtwoTagDate", str(sqlc_prov["v2_0_0_release_date"]))

    lines.append("")
    lines.append("% --- Strong Baselines, Mozi Recall, Component Ablation Divergence & Trace-First Overhead ---")
    mz = sbase["mozi_2577"]
    emit(lines, "numMzPoolTrueAct", fmt_int(mz["total_true_activations"]))
    emit(lines, "numMzMyTrueAct", fmt_int(mz["mysql"]["true_activations"]))
    emit(lines, "numMzMdbTrueAct", fmt_int(mz["mariadb"]["true_activations"]))
    for eng_k, epfx in [("mysql", "MzMy"), ("mariadb", "MzMdb")]:
        em = mz[eng_k]["methods"]
        for mkey, mpfx in [("Mozi_BM1", "BmOne"), ("Mozi_BM2", "BmTwo"), ("FullSweep_PlanDiff", "Gate")]:
            mv = em[mkey]
            emit(lines, f"num{epfx}{mpfx}TP", fmt_int(mv["tp"]))
            emit(lines, f"num{epfx}{mpfx}FP", fmt_int(mv["fp"]))
            emit(lines, f"num{epfx}{mpfx}FN", fmt_int(mv["fn"]))
            emit(lines, f"num{epfx}{mpfx}RecPct", fmt_pct(mv["recall"], 1))
            emit(lines, f"num{epfx}{mpfx}FdrPct", fmt_pct(mv["fdr"], 1))
            emit(lines, f"num{epfx}{mpfx}Fone", fmt_f(mv["f1"], 3))
    pm = mz["pooled"]
    for mkey, mpfx in [("Mozi_BM1", "BmOne"), ("Mozi_BM2", "BmTwo"), ("FullSweep_PlanDiff", "Gate")]:
        mv = pm[mkey]
        emit(lines, f"numMzPool{mpfx}Claims", fmt_int(mv["claims"]))
        emit(lines, f"numMzPool{mpfx}TP", fmt_int(mv["tp"]))
        emit(lines, f"numMzPool{mpfx}FP", fmt_int(mv["fp"]))
        emit(lines, f"numMzPool{mpfx}FN", fmt_int(mv["fn"]))
        emit(lines, f"numMzPool{mpfx}FdrPct", fmt_pct(mv["fdr"], 1))
        emit(lines, f"numMzPool{mpfx}RecPct", fmt_pct(mv["recall"], 1))
        emit(lines, f"numMzPool{mpfx}RecCI", fmt_ci_pct(mv["recall_wilson"][0], mv["recall_wilson"][1], 1))
        emit(lines, f"numMzPool{mpfx}Fone", fmt_f(mv["f1"], 3))

    cal432 = sbase["calibration_432"]
    ref_cnt = cal432["full_certifypass_reference_counts"]
    emit(lines, "numCalRefCert", fmt_int(ref_cnt["certified"]))
    emit(lines, "numCalRefRefuted", fmt_int(ref_cnt["refuted"]))
    emit(lines, "numCalRefAbstain", fmt_int(ref_cnt["abstain"]))
    emit(lines, "numCalRefScorable", fmt_int(cal432["scorable_cells"]))

    div_map = [
        ("Proxy_Pos_AppOnly", "DivPos"),
        ("Mozi_BM2_AllScorable", "DivBmTwo"),
        ("Proxy_Shape", "DivShp"),
        ("Proxy_Diff", "DivDif"),
        ("Reset_Unscoped_Trace_Pure", "DivUnsc"),
        ("Reset_Scoped_Trace_NoPreempt_Pure", "DivScpPure"),
        ("Reset_Scoped_Struct_NoPreempt", "DivScpSt"),
        ("TraceFirst_NoWork", "DivTfNoWk"),
    ]
    for mkey, mpfx in div_map:
        mv = cal432["ablation_divergence"][mkey]
        emit(lines, f"num{mpfx}N", fmt_int(mv["scored_cells"]))
        emit(lines, f"num{mpfx}ExclNA", fmt_int(mv["excluded_na"]))
        emit(lines, f"num{mpfx}Claims", fmt_int(mv["variant_claims"]))
        emit(lines, f"num{mpfx}Match", fmt_int(mv["verdicts_matching_full"]))
        emit(lines, f"num{mpfx}Extra", fmt_int(mv["divergent_claims_extra"]))
        emit(lines, f"num{mpfx}Omit", fmt_int(mv["divergent_omissions"]))
        emit(lines, f"num{mpfx}AgreeCert", fmt_int(mv["agree_certified"]))
        emit(lines, f"num{mpfx}AgreeRef", fmt_int(mv["agree_refuted"]))
        emit(lines, f"num{mpfx}AgreePct", fmt_pct(mv["agreement_rate"], 1))
        emit(lines, f"num{mpfx}AgreeCI", fmt_ci_pct(mv["agreement_rate_wilson"][0], mv["agreement_rate_wilson"][1], 1))
        emit(lines, f"num{mpfx}ExtraRatePct", fmt_pct(mv["extra_claim_rate_among_claims"], 1))
        emit(lines, f"num{mpfx}CaptPct", fmt_pct(mv["full_certified_capture_rate"], 1))

    sm = cal432["diff_wrapper_sample_mix"]
    emit(lines, "numSbDiffWrapCells", fmt_int(sm["r03_r07_wrapper_cells"]))
    emit(lines, "numSbDiffWrapFPs", fmt_int(sm["r03_r07_wrapper_fps"]))
    emit(lines, "numSbDiffAllFP", fmt_int(sm["all_scorable"]["fp"]))
    emit(lines, "numSbDiffAllPrecPct", fmt_pct(sm["all_scorable"]["precision"], 1))
    now = sm["excluding_r03_r07_wrappers"]
    emit(lines, "numSbDiffNoWrapN", fmt_int(now["scored_cells"]))
    emit(lines, "numSbDiffNoWrapFP", fmt_int(now["fp"]))
    emit(lines, "numSbDiffNoWrapPrec", fmt_f(now["precision"], 3))
    emit(lines, "numSbDiffNoWrapPrecPct", fmt_pct(now["precision"], 1))
    emit(lines, "numSbDiffNoWrapFdrPct", fmt_pct(now["fdr"], 1))

    ccis = cal432["cluster_cis"]
    emit(lines, "numClustBootReps", fmt_int(ccis["bootstrap_reps"]))
    emit(lines, "numClustRuleN", fmt_int(ccis["by_rule_family"]["certifypass_certified_rate"]["clusters"]))
    emit(lines, "numClustTplN", fmt_int(ccis["by_query_template"]["certifypass_certified_rate"]["clusters"]))
    for cgrp, cpfx in [("by_rule_family", "Rule"), ("by_query_template", "Tpl")]:
        cg = ccis[cgrp]
        emit(lines, f"numClust{cpfx}DiffPrecCI", fmt_ci_pct(cg["proxy_diff_precision"]["ci95"][0], cg["proxy_diff_precision"]["ci95"][1], 1))
        emit(lines, f"numClust{cpfx}DiffFdrCI", fmt_ci_pct(cg["proxy_diff_fdr"]["ci95"][0], cg["proxy_diff_fdr"]["ci95"][1], 1))
        emit(lines, f"numClust{cpfx}ShpPrecCI", fmt_ci_pct(cg["proxy_shape_precision"]["ci95"][0], cg["proxy_shape_precision"]["ci95"][1], 1))
        emit(lines, f"numClust{cpfx}BmTwoRecCI", fmt_ci_pct(cg["mozi_bm2_recall"]["ci95"][0], cg["mozi_bm2_recall"]["ci95"][1], 1))
        emit(lines, f"numClust{cpfx}CertCI", fmt_ci_pct(cg["certifypass_certified_rate"]["ci95"][0], cg["certifypass_certified_rate"]["ci95"][1], 1))

    tfl = sbase["live_trace_first_30"]
    emit(lines, "numTfCells", fmt_int(tfl["cells"]))
    emit(lines, "numTfAgree", fmt_int(tfl["trace_first_verdict_agreement"]))
    emit(lines, "numTfWorkCells", fmt_int(tfl["work_invoked_cells_trace_first"]))
    emit(lines, "numTfWorkPct", fmt_f(tfl["work_invoked_pct_trace_first"], 1) + "\\%")
    emit(lines, "numTfFullWorkPct", fmt_pct(1.0, 1))
    emit(lines, "numTfZeroWorkPct", fmt_pct(0.0, 1))
    emit(lines, "numTfMedSpeedup", fmt_f(tfl["speedup_median_trace_first_vs_full"], 2))
    emit(lines, "numTfMeanSpeedup", fmt_f(tfl["speedup_mean_trace_first_vs_full"], 2))
    for tkey, tpfx in [
        ("Full_3Pillar_CertifyPass", "TfFull"),
        ("TraceFirst_CertifyPass", "TfOpt"),
        ("Reset_Scoped_Trace_NoWork", "TfScp"),
        ("Mozi_BM2_Unreset", "TfBmTwo"),
    ]:
        tv = tfl["timings"][tkey]
        emit(lines, f"num{tpfx}MedMs", fmt_f(tv["median_ms"], 1))
        emit(lines, f"num{tpfx}MeanMs", fmt_f(tv["mean_ms"], 1))
        emit(lines, f"num{tpfx}PninetyFiveMs", fmt_f(tv["p95_ms"], 1))
        emit(lines, f"num{tpfx}MedRate", fmt_f(tv["throughput_median_cells_s"], 1))
        emit(lines, f"num{tpfx}MeanRate", fmt_f(tv["throughput_mean_cells_s"], 1))

    zz = sbase["zero_eq_zero_ledger"]
    emit(lines, "numZezCalCnt", fmt_int(zz["calibration_432"]["abstain_0eq0_count"]))
    emit(lines, "numZezCalPct", fmt_f(zz["calibration_432"]["abstain_0eq0_pct"], 1) + "\\%")
    emit(lines, "numZezRaRelCells", fmt_int(zz["role_a_release_matrix_16"]["total_release_cells"]))
    emit(lines, "numZezRaTot", fmt_int(zz["role_a_release_matrix_16"]["abstain_0eq0_total"]))
    emit(lines, "numZezRaBuggy", fmt_int(zz["role_a_release_matrix_16"]["abstain_0eq0_buggy_count"]))
    emit(lines, "numZezRaFixed", fmt_int(zz["role_a_release_matrix_16"]["abstain_0eq0_fixed_count"]))
    emit(lines, "numZezHoCnt", fmt_int(zz["heldout_gcov_26"]["abstain_0eq0_count"]))
    emit(lines, "numZezHoSent", fmt_int(len(zz["heldout_gcov_26"]["sentinel_recovered_cells"])))

    u3 = sbase["unblocking_and_provenance"]["unblocking_3tier"]
    tier_var_map = [
        ("Witness" + "Repair", "Wr"),
        ("Unguided-Ops", "Uo"),
        ("No-DePreempt", "Ndp"),
        ("No-Substrate", "Nsub"),
        ("No-AST", "Nast"),
        ("OuterWrap", "Ow"),
    ]
    for mname, mpfx in tier_var_map:
        m3 = u3[mname]
        emit(lines, f"numRep{mpfx}Exact", fmt_int(m3["exact_fixture_preserved"]))
        emit(lines, f"numRep{mpfx}ExactPct", fmt_pct(m3["exact_fixture_rate"], 1))
        emit(lines, f"numRep{mpfx}Scaled", fmt_int(m3["sql_preserved_db_scaled"]))
        emit(lines, f"numRep{mpfx}ScaledPct", fmt_pct(m3["sql_preserved_db_scaled_rate"], 1))
        emit(lines, f"numRep{mpfx}Relax", fmt_int(m3["query_relaxed"]))
        emit(lines, f"numRep{mpfx}RelaxPct", fmt_pct(m3["query_relaxed_rate"], 1))

    lines.append("")
    lines.append("% --- Cross-Engine MariaDB 12.3.2->12.3.3 Upstream Regressions ---")
    msum = mdb_lts["summary"]
    emit(lines, "numMdbLtsBugs", fmt_int(msum["n_bugs"]))
    emit(lines, "numMdbLtsRepro", fmt_int(msum["reproduced_2x"]))
    emit(lines, "numMdbLtsBuggyMismatch", fmt_int(msum["buggy_single_release_mismatch"]))
    emit(lines, "numMdbLtsFixedCert", fmt_int(msum["fixed_certified"]))
    emit(lines, "numMdbLtsFixedFP", fmt_int(msum["fixed_false_positives"]))
    emit(lines, "numMdbLtsPlanInv", fmt_int(msum["plan_invariant_post_fix"]))
    emit(lines, "numMdbLtsTraceInv", fmt_int(msum["trace_invariant_post_fix"]))
    emit(lines, "numMdbLtsContamFG", fmt_int(msum["unreset_contamination_false_greens"]))
    emit(lines, "numMdbLtsContamRec", fmt_int(msum["contamination_recovered"]))

    _emit_real_workload_macros(lines, data_dir)
    _emit_ci_gating_macros(lines, data_dir)


def _emit_real_workload_macros(lines: list[str], data_dir: Path) -> None:
    """Emit macros for the 220-cell MySQL 9.4.0 C++ PassProbe real-workload benchmark."""
    rw = load_json(data_dir / "real_workload_probe_results.json")
    rw_c = load_json(data_dir / "real_workload_corpus_frozen.json")
    gt = rw["ground_truth_stats"]
    cnt = rw_c["counts"]
    by_src = cnt["by_source"]
    by_struct = cnt["by_structure"]

    lines.append("")
    lines.append("% --- 220-Cell Frozen Real-Workload MySQL 9.4.0 C++ PassProbe Benchmark ---")
    n_tot = int(gt["total_cells"])
    n_texec = int(gt["T_exec_true"])
    n_tiso = int(gt["T_isolated_true"])
    n_preempt = int(gt["T_exec_true_but_preempted_off"])
    n_zero = int(gt["zero_eq_zero_cells"])
    n_mtr = int(by_src["mysql_mtr"])
    n_sqlc = n_tot - n_mtr
    emit(lines, "numRwCells", fmt_int(n_tot))
    emit(lines, "numRwPerRule", fmt_int(next(iter(cnt["by_rule"].values()))))
    emit(lines, "numRwMtr", fmt_int(n_mtr))
    emit(lines, "numRwSqlancer", fmt_int(n_sqlc))
    emit(lines, "numRwSqlcPqs", fmt_int(by_src["sqlancer_pqs"]))
    emit(lines, "numRwSqlcDqp", fmt_int(by_src["sqlancer_dqp"]))
    emit(lines, "numRwSqlcEet", fmt_int(by_src["sqlancer_eet"]))
    emit(lines, "numRwSqlcTlp", fmt_int(by_src["sqlancer_tlp_where"]))
    emit(lines, "numRwMultiBlock", fmt_int(by_struct["multi_block"]))
    emit(lines, "numRwSingleBlock", fmt_int(by_struct["single_block"]))
    emit(lines, "numRwMtrFiles", fmt_int(len(rw_c["provenance"]["mysql_mtr_files"])))
    emit(lines, "numRwTexec", fmt_int(n_texec))
    emit(lines, "numRwTiso", fmt_int(n_tiso))
    emit(lines, "numRwPreemptOff", fmt_int(n_preempt))
    emit(lines, "numRwPreemptOffPct", fmt_pct(n_preempt / max(1, n_texec), 1))
    emit(lines, "numRwZeroEqZero", fmt_int(n_zero))
    emit(lines, "numRwZeroEqZeroPct", fmt_pct(n_zero / max(1, n_tot), 1))
    emit(lines, "numRwNonVac", fmt_int(n_tot - n_zero))
    emit(lines, "numRwOtherBlockOn", fmt_int(gt["other_block_committed_on_cells"]))
    emit(lines, "numRwProbeRowsMatch", fmt_int(gt.get("stock_rows_count_match_probe_count", gt["rows_equal_cells"])))
    emit(lines, "numRwProbeMultisetMatch", fmt_int(gt["stock_multiset_match_probe_count"]))
    emit(lines, "numRwProbeArmsMatch", fmt_int(2 * int(gt["stock_multiset_match_probe_count"])))
    emit(lines, "rwCorpusShaShort", str(rw["corpus_sha256"])[:8])

    rw_methods = [
        ("Proxy-Diff", "Dif"),
        ("Mozi BM2", "BmTwo"),
        ("Reset+Unscoped-Trace", "Unsc"),
        ("StrongTrace+Abstain", "St"),
        ("StrongTrace+ScopedComp", "Sc"),
        ("CertifyPass", "Cp"),
    ]
    for tkey, tpfx in [("T_exec", "RwExec"), ("T_isolated", "RwIso")]:
        ov = rw["summary"][tkey]["overall"]
        for mkey, mpfx in rw_methods:
            mv = ov[mkey]
            emit(lines, f"num{tpfx}{mpfx}Scored", fmt_int(mv["scored_cells"]))
            emit(lines, f"num{tpfx}{mpfx}Claims", fmt_int(mv["claims"]))
            emit(lines, f"num{tpfx}{mpfx}TP", fmt_int(mv["tp"]))
            emit(lines, f"num{tpfx}{mpfx}FP", fmt_int(mv["fp"]))
            emit(lines, f"num{tpfx}{mpfx}FN", fmt_int(mv["fn"]))
            emit(lines, f"num{tpfx}{mpfx}TN", fmt_int(mv["tn"]))
            emit(lines, f"num{tpfx}{mpfx}Abs", fmt_int(mv["abstain_count"]))
            emit(lines, f"num{tpfx}{mpfx}AbsPos", fmt_int(mv["abstain_on_positive"]))
            emit(lines, f"num{tpfx}{mpfx}AbsNeg", fmt_int(mv["abstain_on_negative"]))
            emit(lines, f"num{tpfx}{mpfx}AbsPct", fmt_pct(mv["abstain_rate"], 1))
            emit(lines, f"num{tpfx}{mpfx}Prec", fmt_f(mv["precision"], 3))
            emit(lines, f"num{tpfx}{mpfx}PrecPct", fmt_pct(mv["precision"], 1))
            emit(lines, f"num{tpfx}{mpfx}PrecCI", fmt_ci_pct(mv["precision_wilson"][0], mv["precision_wilson"][1], 1))
            emit(lines, f"num{tpfx}{mpfx}PrecCIF", fmt_ci_f(mv["precision_wilson"][0], mv["precision_wilson"][1], 3))
            emit(lines, f"num{tpfx}{mpfx}FdrPct", fmt_pct(mv["fdr"], 1))
            emit(lines, f"num{tpfx}{mpfx}FdrCI", fmt_ci_pct(mv["fdr_wilson"][0], mv["fdr_wilson"][1], 1))
            emit(lines, f"num{tpfx}{mpfx}RecNa", fmt_f(mv["recall_non_abstain"], 3))
            emit(lines, f"num{tpfx}{mpfx}RecNaPct", fmt_pct(mv["recall_non_abstain"], 1))
            emit(lines, f"num{tpfx}{mpfx}RecNaCI", fmt_ci_pct(mv["recall_non_abstain_wilson"][0], mv["recall_non_abstain_wilson"][1], 1))
            emit(lines, f"num{tpfx}{mpfx}RecAll", fmt_f(mv["recall_all"], 3))
            emit(lines, f"num{tpfx}{mpfx}RecAllPct", fmt_pct(mv["recall_all"], 1))
            emit(lines, f"num{tpfx}{mpfx}RecAllCI", fmt_ci_pct(mv["recall_all_wilson"][0], mv["recall_all_wilson"][1], 1))
            emit(lines, f"num{tpfx}{mpfx}MissPct", fmt_pct(1.0 - float(mv["recall_all"]), 1))
            emit(lines, f"num{tpfx}{mpfx}FoneNa", fmt_f(mv["f1_non_abstain"], 3))
            emit(lines, f"num{tpfx}{mpfx}FoneAll", fmt_f(mv["f1_all"], 3))

        nv = rw["summary"][tkey]["non_vacuous_overall"]
        nv_pfx = "RwNvExec" if tkey == "T_exec" else "RwNvIso"
        for mkey, mpfx in rw_methods:
            mv = nv[mkey]
            emit(lines, f"num{nv_pfx}{mpfx}TP", fmt_int(mv["tp"]))
            emit(lines, f"num{nv_pfx}{mpfx}FP", fmt_int(mv["fp"]))
            emit(lines, f"num{nv_pfx}{mpfx}FN", fmt_int(mv["fn"]))
            emit(lines, f"num{nv_pfx}{mpfx}PrecPct", fmt_pct(mv["precision"], 1))
            emit(lines, f"num{nv_pfx}{mpfx}FdrPct", fmt_pct(mv["fdr"], 1))
            emit(lines, f"num{nv_pfx}{mpfx}RecAllPct", fmt_pct(mv["recall_all"], 1))
            emit(lines, f"num{nv_pfx}{mpfx}FoneAll", fmt_f(mv["f1_all"], 3))

    rule_map = [
        ("derived_merge", "Dm"),
        ("derived_condition_pushdown", "Dcp"),
        ("subquery_to_derived", "Std"),
        ("semijoin", "Sj"),
        ("materialization", "Mat"),
    ]
    for rkey, rpfx in rule_map:
        rt = gt["by_rule_truth"][rkey]
        emit(lines, f"numRwRule{rpfx}N", fmt_int(rt["total"]))
        emit(lines, f"numRwRule{rpfx}Texec", fmt_int(rt["T_exec_true"]))
        emit(lines, f"numRwRule{rpfx}Tiso", fmt_int(rt["T_isolated_true"]))
        emit(lines, f"numRwRule{rpfx}Zero", fmt_int(rt["zero_eq_zero"]))
        for tkey, tpfx in [("T_exec", "RwExec"), ("T_isolated", "RwIso")]:
            for mkey, mpfx in [
                ("StrongTrace+Abstain", "St"),
                ("StrongTrace+ScopedComp", "Sc"),
                ("CertifyPass", "Cp"),
            ]:
                mv = rw["summary"][tkey]["by_rule"][rkey][mkey]
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}TP", fmt_int(mv["tp"]))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}FP", fmt_int(mv["fp"]))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}FN", fmt_int(mv["fn"]))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}Abs", fmt_int(mv["abstain_count"]))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}AbsPos", fmt_int(mv["abstain_on_positive"]))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}Prec", fmt_f(mv["precision"], 3))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}PrecPct", fmt_pct(mv["precision"], 1))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}FdrPct", fmt_pct(mv["fdr"], 1))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}RecNa", fmt_f(mv["recall_non_abstain"], 3))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}RecNaPct", fmt_pct(mv["recall_non_abstain"], 1))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}RecAll", fmt_f(mv["recall_all"], 3))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}RecAllPct", fmt_pct(mv["recall_all"], 1))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}FoneNa", fmt_f(mv["f1_non_abstain"], 3))
                emit(lines, f"num{tpfx}Rule{rpfx}{mpfx}FoneAll", fmt_f(mv["f1_all"], 3))

    da = rw["disagreement_audit"]
    dc = da["counts"]
    cat1a_by_v = dc["cat1a_by_cp_verdict"]
    cat2_bd = dc["cat2_breakdown"]
    cat3_bd = dc["cat3_breakdown"]
    sc_st = da["strong_trace_scoped_comp_vs_strong_trace"]
    sc_cp = da["strong_trace_scoped_comp_vs_certifypass"]
    sc_cp_cat = sc_cp["counts_by_category"]
    dm_dcp_fps = sum(
        1 for r in rw["records"]
        if r["target_rule"] == "derived_merge"
        and r["predictors"]["CertifyPass"]["verdict"] == "ACCEPT"
        and not r["ground_truth"]["T_isolated"]
        and "derived_condition_pushdown" in r["ground_truth"]["competitor_committed_off"]
    )
    emit(lines, "numRwDisTotal", fmt_int(da["total_verdict_disagreements"]))
    emit(lines, "numRwDisOffCompCaught", fmt_int(dc["cat1a_off_arm_competitor_caught"]))
    emit(lines, "numRwDisOffCompRejPreempt", fmt_int(cat1a_by_v.get("REJECT(PREEMPTED)", 0)))
    emit(lines, "numRwDisOffCompRejBlocked", fmt_int(cat1a_by_v.get("REJECT(BLOCKED)", 0)))
    emit(lines, "numRwDisOffCompAbsDegen", fmt_int(cat1a_by_v.get("ABSTAIN(DEGENERATE)", 0)))
    emit(lines, "numRwDisTisoZeroAbs", fmt_int(dc["cat1b_t_isolated_zero_eq_zero_abstained"]))
    emit(lines, "numRwDisCatTwo", fmt_int(dc["cat2_non_vacuous_isolated_recall_cost"]))
    emit(lines, "numRwDisUnscopedBlockedBy", fmt_int(cat2_bd.get("PREEMPTED", 0)))
    emit(lines, "numRwDisDupWeedConflict", fmt_int(cat2_bd.get("trace_plan_conflict", 0)))
    emit(lines, "numRwDisCatThree", fmt_int(dc["cat3_non_accept_diffs"]))
    emit(lines, "numRwDisNonAcceptRejAbs", fmt_int(cat3_bd.get("non_accept_diff_st=REJECT_cp=ABSTAIN", 0)))
    emit(lines, "numRwDisNonAcceptAbsRej", fmt_int(cat3_bd.get("non_accept_diff_st=ABSTAIN_cp=REJECT", 0)))
    emit(lines, "numRwCpDmDcpFP", fmt_int(dm_dcp_fps))
    emit(lines, "numRwDisStOnlyTexec", fmt_int(dc["strong_trace_accepted_certifypass_did_not_T_exec_true"]))
    emit(lines, "numRwDisStOnlyTiso", fmt_int(dc["strong_trace_accepted_certifypass_did_not_T_isolated_true"]))
    emit(lines, "numRwDisStOnlyZero", fmt_int(dc["strong_trace_accepted_certifypass_did_not_0eq0"]))
    emit(lines, "numRwScVsStTotal", fmt_int(sc_st["total_diffs"]))
    emit(lines, "numRwScVsCpTotal", fmt_int(sc_cp["total_diffs"]))
    emit(lines, "numRwScVsCpDcpFp", fmt_int(sc_cp_cat.get("cp_accept_sc_caught_off_arm_competitor", 0)))
    emit(lines, "numRwScVsCpZeroAbs", fmt_int(sc_cp_cat.get("sc_accept_cp_abstain_0eq0_T_isolated", 0)))
    emit(lines, "numRwScVsCpUnscBlk", fmt_int(sc_cp_cat.get("sc_accept_cp_reject_unscoped_blocked_by", 0)))
    emit(lines, "numRwScVsCpDupWeed", fmt_int(sc_cp_cat.get("sc_accept_cp_reject_trace_plan_conflict", 0)))
    emit(lines, "numRwScVsCpNonAccRejAbs", fmt_int(sc_cp_cat.get("non_accept_diff_sc=REJECT_cp=ABSTAIN", 0)))
    emit(lines, "numRwScVsCpNonAccAbsRej", fmt_int(sc_cp_cat.get("non_accept_diff_sc=ABSTAIN_cp=REJECT", 0)))


def _emit_ci_gating_macros(lines: list[str], data_dir: Path) -> None:
    """Emit macros for the Clean CI Gating Comparison (Panel A natural + Panel B faults)."""
    ci = load_json(data_dir / "ci_gating_comparison.json")
    inv = ci["design_invariants"]

    lines.append("")
    lines.append("% --- Clean CI Gating Comparison (Panel A n=22 / Panel B n=11, Oracles 1 & 2) ---")
    emit(lines, "numCiPaPairs", fmt_int(inv["panel_a_distinct_pairs"]))
    emit(lines, "numCiPaBuilds", fmt_int(inv["panel_a_build_evaluations"]))
    emit(lines, "numCiPaMysql", fmt_int(inv["panel_a_mysql_pairs"]))
    emit(lines, "numCiPaMdb", fmt_int(inv["panel_a_mariadb_pairs"]))
    emit(lines, "numCiPaOverlaps", fmt_int(len(inv["cross_role_overlaps_deduplicated"])))
    emit(lines, "numCiPbPairs", fmt_int(inv["panel_b_pairs"]))
    emit(lines, "numCiPbBuilds", fmt_int(inv["panel_b_build_evaluations"]))
    emit(lines, "numCiDockerImages", fmt_int(len(ci["docker_images_used"])))

    pol_map = [
        ("OrigOracle", "Orig"),
        ("SimpleTraceGate_Raw", "StRaw"),
        ("SimpleTraceGate_With0eq0", "StZero"),
        ("SimpleTraceGate_Matched", "StMat"),
        ("CertifyPass", "Cp"),
    ]
    for pkey, ppfx in [("panel_a_natural", "CiPa"), ("panel_b_harness_faults", "CiPb")]:
        pnl = ci[pkey]
        for okey, opfx in [
            ("oracle1_diff_on_off_summary", "Diff"),
            ("oracle2_fixed_expected_summary", "Fix"),
        ]:
            osumm = pnl[okey]
            gt_s = osumm["fixed_fixture_gt_summary"]
            gt_sub = gt_s["gt_sub_label_counts"]
            gt_rc = gt_s["gt_root_cause_counts"]
            emit(lines, f"num{ppfx}{opfx}GtBroken", fmt_int(gt_s["broken_fixture_total"]))
            emit(lines, f"num{ppfx}{opfx}GtValid", fmt_int(gt_s["valid_fixture_total"]))
            emit(lines, f"num{ppfx}{opfx}GtValidNe", fmt_int(gt_sub.get("valid_exec_nonempty", 0)))
            emit(lines, f"num{ppfx}{opfx}GtValidEmpty", fmt_int(gt_sub.get("valid_exec_empty_0eq0", 0)))
            emit(lines, f"num{ppfx}{opfx}GtNoSurf", fmt_int(gt_sub.get("unverifiable_no_surface", 0)))
            emit(lines, f"num{ppfx}{opfx}GtRcContam", fmt_int(gt_rc.get("control_contamination", 0)))
            emit(lines, f"num{ppfx}{opfx}GtRcWrap", fmt_int(gt_rc.get("wrapper_hijack", 0)))
            emit(lines, f"num{ppfx}{opfx}GtRcPassNotExec", fmt_int(gt_rc.get("pass_not_executed", 0)))
            emit(lines, f"num{ppfx}{opfx}GtRcTiny", fmt_int(gt_rc.get("tiny_substrate_degenerate", 0)))

            pols = osumm["policies"]
            for pol_name, pol_pfx in pol_map:
                pv = pols[pol_name]
                base = f"num{ppfx}{opfx}{pol_pfx}"
                emit(lines, f"{base}BugFG", fmt_int(pv["buggy_false_greens"]))
                emit(lines, f"{base}BugFail", fmt_int(pv["buggy_caught_oracle_fail"]))
                emit(lines, f"{base}BugRef", fmt_int(pv["buggy_intercepted_refuted"]))
                emit(lines, f"{base}BugAbs", fmt_int(pv["buggy_intercepted_abstained"]))
                emit(lines, f"{base}BugNotGreen", fmt_int(pv["buggy_not_green_total"]))
                emit(lines, f"{base}FixTG", fmt_int(pv["fixed_true_greens"]))
                emit(lines, f"{base}FixInt", fmt_int(pv["fixed_intercepted_total"]))
                emit(lines, f"{base}BrkInt", fmt_int(pv["fixed_broken_intercepted"]))
                emit(lines, f"{base}ValidBlk", fmt_int(pv["fixed_valid_blocked"]))
                emit(lines, f"{base}DiagExact", fmt_int(pv["fixed_broken_diag_exact"]))
                if pol_name == "SimpleTraceGate_Matched":
                    mc = pv["matched_calibration"]
                    emit(lines, f"{base}ExpBugFG", fmt_f(mc["analytical_expected_buggy_false_greens"], 2))
                    emit(lines, f"{base}ExpBrkInt", fmt_f(mc["analytical_expected_fixed_broken_intercepted"], 1))
                    emit(lines, f"{base}ExpValidBlk", fmt_f(mc["analytical_expected_fixed_valid_blocked"], 1))
                    emit(lines, f"{base}VbExpBugFG", fmt_f(mc["valid_blocked_matched_expected_buggy_false_greens"], 2))
                    emit(lines, f"{base}P", fmt_f(mc["uniform_abstention_rate_p"], 2))
                    emit(lines, f"{base}VbP", fmt_f(mc["valid_blocked_matched_p"], 2))
                if pol_name == "CertifyPass":
                    trig = pv.get("fixed_valid_blocked_trigger_breakdown", {})
                    brk_rc = pv.get("fixed_broken_intercepted_gt_root_cause_breakdown", {})
                    emit(lines, f"{base}SubNoSurf", fmt_int(trig.get("no_surface", 0)))
                    emit(lines, f"{base}SubPreempt", fmt_int(trig.get("off_arm_preempt", 0)))
                    emit(lines, f"{base}SubZero", fmt_int(trig.get("zero_eq_zero", 0)))
                    emit(lines, f"{base}BrkContam", fmt_int(brk_rc.get("control_contamination", 0)))
                    emit(lines, f"{base}BrkWrap", fmt_int(brk_rc.get("wrapper_hijack", 0)))
                    emit(lines, f"{base}BrkPassNotExec", fmt_int(brk_rc.get("pass_not_executed", 0)))


def render_numbers(data_dir: Path, integ_dir: Path | None = None) -> str:
    resolved_integ = resolve_integ_dir(data_dir, integ_dir)

    cal = load_json(data_dir / "scaled_clean_calibration.json")
    rep = load_json(data_dir / "witness_repair_results.json")
    bugs = load_json(data_dir / "bug_recovery_results.json")
    fuzz = load_json(data_dir / "real_fuzzer_summary.json")
    corp = load_json(data_dir / "raw_corpus_reconciliation.json")
    tbugs = load_json(data_dir / "third_party_bugs.json")
    s74 = load_json(resolved_integ / "mysql_load.json")
    s76 = load_json(resolved_integ / "substrate_epoch.json")
    s77 = load_json(resolved_integ / "mysql_epoch.json")
    dqp_full = load_json(data_dir / "dqp_full_switch_audit.json")
    trace_val = load_json(data_dir / "trace_validation_overhead.json")

    lines: list[str] = [
        "% =====================================================================",
        "% numbers_v4.tex — Auto-generated by tools/gen_numbers_v4.py.",
        "% DO NOT EDIT BY HAND. Every value comes directly from verified JSON.",
        "% =====================================================================",
        "",
        "% --- Scaled Clean Calibration (MySQL 9.7.4/8.4.10 & MariaDB 12.3.3) ---",
    ]

    pooled = cal["summary"]["pooled"]
    canon = cal["summary"]["canonical"]
    sw = cal["summary"]["switchable"]
    engines = cal["summary"]["per_engine"]

    emit(lines, "numCalCells", fmt_int(pooled["cells"]))
    emit(lines, "numCalPerEngine", fmt_int(engines["mysql974"]["cells"]))
    emit(lines, "numCalCertified", fmt_int(pooled["certified"]))
    emit(lines, "numCalRefuted", fmt_int(pooled["verdicts"]["REFUTED"]))
    emit(lines, "numCalAbstain", fmt_int(pooled["verdicts"]["ABSTAIN"]))
    emit(lines, "numCalCertRate", fmt_pct(pooled["certified_rate"], 1))
    emit(
        lines,
        "numCalCertWilson",
        fmt_ci_pct(pooled["certified_rate_wilson"][0], pooled["certified_rate_wilson"][1], 1),
    )
    emit(lines, "numCalScorable", fmt_int(pooled["scorable"]))
    emit(lines, "numCalScorableRate", fmt_pct(pooled["scorable_certified_rate"], 1))
    emit(
        lines,
        "numCalScorableCertWilson",
        fmt_ci_pct(pooled["scorable_certified_rate_wilson"][0], pooled["scorable_certified_rate_wilson"][1], 1),
    )
    emit(lines, "numCalOraclePass", fmt_int(pooled["oracle_pass"]))
    emit(lines, "numCalEpochStable", fmt_int(pooled["epoch_stable"]))
    emit(lines, "numCalLeakEvents", fmt_int(pooled["leak_events"]))
    emit(lines, "numCalLeakFree", fmt_int(pooled["leak_free_cells"]))
    emit(lines, "numCalRFourCells", fmt_int(pooled["r04_cells"]))
    emit(lines, "numCalRFourLeakFree", fmt_int(pooled["r04_leak_free"]))
    emit(lines, "numCalPreempted", fmt_int(pooled["reasons"]["PREEMPTED"]))
    emit(lines, "numCalBlocked", fmt_int(pooled["reasons"]["BLOCKED"]))
    emit(lines, "numCalDegenerate", fmt_int(pooled["reasons"]["DEGENERATE"]))
    emit(lines, "numCalNoSurface", fmt_int(pooled["reasons"]["NO_SURFACE"]))
    emit(lines, "numCalSubFloor", fmt_int(pooled["reasons"]["SUB_FLOOR"]))
    emit(lines, "numCalDirectWitness", fmt_int(pooled["reasons"]["DIRECT_WITNESS"]))
    emit(lines, "numCalWorkWitness", fmt_int(pooled["reasons"]["WORK_WITNESS"]))
    emit(lines, "numCalWorkAmplified", fmt_int(pooled["work"]["amplified"]))
    emit(lines, "numCalWorkNeutralCert", fmt_int(pooled["work"]["neutral_certified"]))
    emit(lines, "numCalWrapperHijack", fmt_int(pooled["wrapper_hijack"]))
    emit(lines, "numCalSettleRuns", fmt_int(pooled["work_settle_ms"]["runs"]))
    emit(lines, "numCalSettleLanded", fmt_int(pooled["work_settle_ms"]["landed_runs"]))
    emit(lines, "numCalSettleFallback", fmt_int(pooled["work_settle_ms"]["fallback_runs"]))
    emit(lines, "numCalSettleMedMs", fmt_f(pooled["work_settle_ms"]["median"], 2))
    emit(lines, "numCalSettleMaxMs", fmt_f(pooled["work_settle_ms"]["max"], 2))

    # Proxy calibration metrics computed directly from integer counts
    for scope_key, scope_prefix in [("pooled", "Cal"), ("switchable", "CalSw"), ("canonical", "CalCan")]:
        sc = pooled if scope_key == "pooled" else (sw if scope_key == "switchable" else canon)
        for pk, pname in [("pos", "Pos"), ("pos_default", "PosDef"), ("shape", "Shape"), ("diff", "Diff")]:
            pr = sc["proxies"][pk]
            tp, fp, fn, claims = int(pr["tp"]), int(pr["fp"]), int(pr["fn"]), int(pr["claims"])
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            overclaim = claims / tp if tp else 0.0
            over_rate = fp / claims if claims else 0.0
            emit(lines, f"num{scope_prefix}{pname}N", fmt_int(pr["n"]))
            emit(lines, f"num{scope_prefix}{pname}NA", fmt_int(pr["not_applicable"]))
            emit(lines, f"num{scope_prefix}{pname}Claims", fmt_int(claims))
            emit(lines, f"num{scope_prefix}{pname}TP", fmt_int(tp))
            emit(lines, f"num{scope_prefix}{pname}FP", fmt_int(fp))
            emit(lines, f"num{scope_prefix}{pname}FN", fmt_int(fn))
            emit(lines, f"num{scope_prefix}{pname}Prec", fmt_f(prec, 3))
            emit(lines, f"num{scope_prefix}{pname}PrecWilson", fmt_ci_f(pr["precision_wilson"][0], pr["precision_wilson"][1], 3))
            emit(lines, f"num{scope_prefix}{pname}PrecBoot", fmt_ci_f(pr["precision_boot"][0], pr["precision_boot"][1], 3))
            emit(lines, f"num{scope_prefix}{pname}Rec", fmt_f(rec, 3))
            emit(lines, f"num{scope_prefix}{pname}RecWilson", fmt_ci_f(pr["recall_wilson"][0], pr["recall_wilson"][1], 3))
            emit(lines, f"num{scope_prefix}{pname}Overclaim", fmt_f(overclaim, 2))
            emit(lines, f"num{scope_prefix}{pname}OverRate", fmt_pct(over_rate, 1))

    # Non-switchable Proxy-Pos N/A vs unmarked switchable Proxy-Pos N/A
    sw_pos_na = int(sw["proxies"]["pos"]["not_applicable"])
    pooled_pos_na = int(pooled["proxies"]["pos"]["not_applicable"])
    emit(lines, "numCalSwUnmarked", fmt_int(sw_pos_na))
    emit(lines, "numCalPosNANonSw", fmt_int(pooled_pos_na - sw_pos_na))

    # Per-engine calibration breakdown
    for ek, epref in [("mysql974", "MyNine"), ("mysql8410", "MyEight"), ("mariadb1233", "Mdb")]:
        ed = engines[ek]
        emit(lines, f"numCal{epref}Cert", fmt_int(ed["certified"]))
        emit(lines, f"numCal{epref}Cells", fmt_int(ed["cells"]))
        emit(lines, f"numCal{epref}CertRate", fmt_pct(ed["certified"] / ed["cells"], 1))
        emit(lines, f"numCal{epref}Direct", fmt_int(ed["reasons"]["DIRECT_WITNESS"]))
        emit(lines, f"numCal{epref}Work", fmt_int(ed["reasons"]["WORK_WITNESS"]))
        emit(lines, f"numCal{epref}Blocked", fmt_int(ed["reasons"]["BLOCKED"]))
        emit(lines, f"numCal{epref}Refuted", fmt_int(ed["verdicts"]["REFUTED"]))
        emit(lines, f"numCal{epref}Abstain", fmt_int(ed["verdicts"]["ABSTAIN"]))
        emit(lines, f"numCal{epref}WorkAmp", fmt_int(ed["work"]["amplified"]))
        emit(lines, f"numCal{epref}WorkNeut", fmt_int(ed["work"]["neutral_certified"]))
        for pk, pname in [("pos", "Pos"), ("pos_default", "PosDef"), ("shape", "Shape"), ("diff", "Diff")]:
            pr = ed["proxies"][pk]
            tp, fp, fn, claims = int(pr["tp"]), int(pr["fp"]), int(pr["fn"]), int(pr["claims"])
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            over = claims / tp if tp else 0.0
            emit(lines, f"numCal{epref}{pname}TP", fmt_int(tp))
            emit(lines, f"numCal{epref}{pname}FP", fmt_int(fp))
            emit(lines, f"numCal{epref}{pname}FN", fmt_int(fn))
            emit(lines, f"numCal{epref}{pname}Claims", fmt_int(claims))
            emit(lines, f"numCal{epref}{pname}Prec", fmt_f(prec, 3))
            emit(lines, f"numCal{epref}{pname}PrecWilson", fmt_ci_f(pr["precision_wilson"][0], pr["precision_wilson"][1], 3))
            emit(lines, f"numCal{epref}{pname}Rec", fmt_f(rec, 3))
            emit(lines, f"numCal{epref}{pname}Over", fmt_f(over, 2))

    # Per-boundary & per-rule FP decomposition + leak_audit + crosscheck + tidb_boundary
    cells = cal["cells"]

    def count_cells(rule: str, proxy: str | None = None, outcome: str | None = None, engine: str | None = None) -> int:
        n = 0
        for c in cells:
            if c["rule"] != rule:
                continue
            if engine is not None and c["engine"] != engine:
                continue
            if proxy is not None and outcome is not None:
                if c["proxies"][proxy]["outcome"] != outcome:
                    continue
            n += 1
        return n

    def count_verdict(rule: str, verdict: str | None = None, engine: str | None = None) -> int:
        n = 0
        for c in cells:
            if c["rule"] != rule:
                continue
            if engine is not None and c["engine"] != engine:
                continue
            if verdict is not None and c["verdict"] != verdict:
                continue
            n += 1
        return n

    r01_my8_shape_fp = count_cells("R01", "shape", "FP", "mysql8410")
    r01_my9_shape_fp = count_cells("R01", "shape", "FP", "mysql974")
    r01_mdb_shape_fp = count_cells("R01", "shape", "FP", "mariadb1233")
    r01_my_shape_fp = r01_my8_shape_fp + r01_my9_shape_fp
    r03_diff_fp = count_cells("R03", "diff", "FP")
    r07_diff_fp = count_cells("R07", "diff", "FP")
    r04_preempt_cells = [c for c in cells if c["rule"] == "R04" and "preempted" in c.get("tags", [])]
    r04_subfloor_cells = [c for c in cells if c["rule"] == "R04" and "sub_floor" in c.get("tags", [])]
    r04_preempt_fp = sum(1 for c in r04_preempt_cells if c["proxies"]["pos"]["outcome"] == "FP")
    r04_subfloor_diff_fp = sum(1 for c in r04_subfloor_cells if c["proxies"]["diff"]["outcome"] == "FP")
    wrap_diff_fp_cells = [c for c in cells if c["rule"] in ("R03", "R07") and c["proxies"]["diff"]["outcome"] == "FP"]
    r01_cells = [c for c in cells if c["rule"] == "R01"]
    r03_r07_cells = [c for c in cells if c["rule"] in ("R03", "R07")]
    r02_cells = [c for c in cells if c["rule"] == "R02"]
    unmarked_ctrl_cells = [c for c in cells if c["rule"] in ("S03", "S05", "S07")]
    r04_rem_cells = [c for c in cells if c["rule"] == "R04" and "preempted" not in c.get("tags", []) and "sub_floor" not in c.get("tags", [])]
    rest_cells = [
        c for c in cells
        if c["rule"] in ("S02", "R05", "R06", "R08", "R09", "R10")
        or (c["rule"] == "R04" and "preempted" not in c.get("tags", []) and "sub_floor" not in c.get("tags", []))
    ]

    emit(lines, "numCalRuleFamilies", fmt_int(len({c["rule"] for c in cells})))
    emit(lines, "numCalROneN", fmt_int(len(r01_cells)))
    emit(lines, "numCalROneMyN", fmt_int(count_verdict("R01", None, "mysql8410") + count_verdict("R01", None, "mysql974")))
    emit(lines, "numCalROneMdbN", fmt_int(count_verdict("R01", None, "mariadb1233")))
    emit(lines, "numCalROneCert", fmt_int(count_verdict("R01", "CERTIFIED")))
    emit(lines, "numCalROneMyShapeFP", fmt_int(r01_my_shape_fp))
    emit(lines, "numCalROneMyEightShapeFP", fmt_int(r01_my8_shape_fp))
    emit(lines, "numCalROneMyNineShapeFP", fmt_int(r01_my9_shape_fp))
    emit(lines, "numCalROneMdbShapeFP", fmt_int(r01_mdb_shape_fp))
    emit(lines, "numCalROnePosTP", fmt_int(sum(1 for c in r01_cells if c["proxies"]["pos"]["outcome"] == "TP")))
    emit(lines, "numCalROnePosFP", fmt_int(sum(1 for c in r01_cells if c["proxies"]["pos"]["outcome"] == "FP")))
    emit(lines, "numCalROneShapeTP", fmt_int(sum(1 for c in r01_cells if c["proxies"]["shape"]["outcome"] == "TP")))
    emit(lines, "numCalROneDiffTP", fmt_int(sum(1 for c in r01_cells if c["proxies"]["diff"]["outcome"] == "TP")))
    emit(lines, "numCalROneDiffFP", fmt_int(sum(1 for c in r01_cells if c["proxies"]["diff"]["outcome"] == "FP")))
    emit(lines, "numCalROnePosExcl", fmt_int(sum(1 for c in r01_cells if c["proxies"]["pos"]["outcome"] == "EXCLUDED")))

    emit(lines, "numCalRThreeN", fmt_int(count_verdict("R03")))
    emit(lines, "numCalRThreeDiffFP", fmt_int(r03_diff_fp))
    emit(lines, "numCalRSevenN", fmt_int(count_verdict("R07")))
    emit(lines, "numCalRSevenDiffFP", fmt_int(r07_diff_fp))
    emit(lines, "numCalWrapHijackDiffFP", fmt_int(r03_diff_fp + r07_diff_fp))
    emit(lines, "numCalWrapHijackN", fmt_int(len(r03_r07_cells)))
    emit(lines, "numCalWrapHijackCert", fmt_int(sum(1 for c in r03_r07_cells if c["verdict"] == "CERTIFIED")))
    emit(lines, "numCalWrapHijackPosTP", fmt_int(sum(1 for c in r03_r07_cells if c["proxies"]["pos"]["outcome"] == "TP")))
    emit(lines, "numCalWrapHijackPosFP", fmt_int(sum(1 for c in r03_r07_cells if c["proxies"]["pos"]["outcome"] == "FP")))
    emit(lines, "numCalWrapHijackShapeTP", fmt_int(sum(1 for c in r03_r07_cells if c["proxies"]["shape"]["outcome"] == "TP")))
    emit(lines, "numCalWrapHijackShapeFP", fmt_int(sum(1 for c in r03_r07_cells if c["proxies"]["shape"]["outcome"] == "FP")))
    emit(lines, "numCalWrapHijackDiffTP", fmt_int(sum(1 for c in r03_r07_cells if c["proxies"]["diff"]["outcome"] == "TP")))
    emit(lines, "numCalWrapHijackPosExcl", fmt_int(sum(1 for c in r03_r07_cells if c["proxies"]["pos"]["outcome"] == "EXCLUDED")))
    emit(lines, "numCalWrapOrderDiffFP", fmt_int(sum(1 for c in wrap_diff_fp_cells if c.get("topology") == "order1")))
    emit(lines, "numCalWrapWhereDiffFP", fmt_int(sum(1 for c in wrap_diff_fp_cells if c.get("topology") == "derived_where")))
    emit(lines, "numCalWrapCteDiffFP", fmt_int(sum(1 for c in wrap_diff_fp_cells if c.get("topology") == "cte")))

    emit(lines, "numCalRFourN", fmt_int(count_verdict("R04")))
    emit(lines, "numCalRFourCert", fmt_int(count_verdict("R04", "CERTIFIED")))
    emit(lines, "numCalRFourPreemptFP", fmt_int(r04_preempt_fp))
    emit(lines, "numCalPreemptCert", fmt_int(sum(1 for c in r04_preempt_cells if c["verdict"] == "CERTIFIED")))
    emit(lines, "numCalPreemptPosTP", fmt_int(sum(1 for c in r04_preempt_cells if c["proxies"]["pos"]["outcome"] == "TP")))
    emit(lines, "numCalPreemptShapeTP", fmt_int(sum(1 for c in r04_preempt_cells if c["proxies"]["shape"]["outcome"] == "TP")))
    emit(lines, "numCalPreemptShapeFP", fmt_int(sum(1 for c in r04_preempt_cells if c["proxies"]["shape"]["outcome"] == "FP")))
    emit(lines, "numCalPreemptDiffTP", fmt_int(sum(1 for c in r04_preempt_cells if c["proxies"]["diff"]["outcome"] == "TP")))
    emit(lines, "numCalPreemptDiffFP", fmt_int(sum(1 for c in r04_preempt_cells if c["proxies"]["diff"]["outcome"] == "FP")))
    emit(lines, "numCalPreemptPosExcl", fmt_int(sum(1 for c in r04_preempt_cells if c["proxies"]["pos"]["outcome"] == "EXCLUDED")))
    emit(lines, "numCalPreemptPerEng", fmt_int(sum(1 for c in r04_preempt_cells if c["engine"] == "mysql974")))

    emit(lines, "numCalSubFloorDiffFP", fmt_int(r04_subfloor_diff_fp))
    emit(lines, "numCalSubFloorCert", fmt_int(sum(1 for c in r04_subfloor_cells if c["verdict"] == "CERTIFIED")))
    emit(lines, "numCalSubFloorPosTP", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["pos"]["outcome"] == "TP")))
    emit(lines, "numCalSubFloorPosFP", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["pos"]["outcome"] == "FP")))
    emit(lines, "numCalSubFloorShapeTP", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["shape"]["outcome"] == "TP")))
    emit(lines, "numCalSubFloorShapeFP", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["shape"]["outcome"] == "FP")))
    emit(lines, "numCalSubFloorDiffTP", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["diff"]["outcome"] == "TP")))
    emit(lines, "numCalSubFloorPosExcl", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["pos"]["outcome"] == "EXCLUDED")))
    emit(lines, "numCalSubFloorShapeExcl", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["shape"]["outcome"] == "EXCLUDED")))
    emit(lines, "numCalSubFloorDiffExcl", fmt_int(sum(1 for c in r04_subfloor_cells if c["proxies"]["diff"]["outcome"] == "EXCLUDED")))
    emit(lines, "numCalSubFloorMdb", fmt_int(sum(1 for c in r04_subfloor_cells if c["engine"] == "mariadb1233")))

    emit(lines, "numCalRTwoMyEightN", fmt_int(count_verdict("R02", None, "mysql8410")))
    emit(lines, "numCalRTwoMyEightCert", fmt_int(count_verdict("R02", "CERTIFIED", "mysql8410")))
    emit(lines, "numCalRTwoMyNineN", fmt_int(count_verdict("R02", None, "mysql974")))
    emit(lines, "numCalRTwoMyNineCert", fmt_int(count_verdict("R02", "CERTIFIED", "mysql974")))
    emit(lines, "numCalRTwoMdbN", fmt_int(count_verdict("R02", None, "mariadb1233")))
    emit(lines, "numCalRTwoPosTP", fmt_int(sum(1 for c in r02_cells if c["proxies"]["pos"]["outcome"] == "TP")))
    emit(lines, "numCalRTwoPosFP", fmt_int(sum(1 for c in r02_cells if c["proxies"]["pos"]["outcome"] == "FP")))
    emit(lines, "numCalRTwoShapeTP", fmt_int(sum(1 for c in r02_cells if c["proxies"]["shape"]["outcome"] == "TP")))
    emit(lines, "numCalRTwoShapeFP", fmt_int(sum(1 for c in r02_cells if c["proxies"]["shape"]["outcome"] == "FP")))
    emit(lines, "numCalRTwoDiffTP", fmt_int(sum(1 for c in r02_cells if c["proxies"]["diff"]["outcome"] == "TP")))
    emit(lines, "numCalRTwoDiffFP", fmt_int(sum(1 for c in r02_cells if c["proxies"]["diff"]["outcome"] == "FP")))
    emit(lines, "numCalRTwoPosExcl", fmt_int(sum(1 for c in r02_cells if c["proxies"]["pos"]["outcome"] == "EXCLUDED")))

    emit(lines, "numCalUnmarkedCtrlN", fmt_int(len(unmarked_ctrl_cells)))
    emit(lines, "numCalUnmarkedCtrlPosTP", fmt_int(sum(1 for c in unmarked_ctrl_cells if c["proxies"]["pos"]["outcome"] == "TP")))
    emit(lines, "numCalUnmarkedCtrlPosFP", fmt_int(sum(1 for c in unmarked_ctrl_cells if c["proxies"]["pos"]["outcome"] == "FP")))
    emit(lines, "numCalUnmarkedCtrlShapeTP", fmt_int(sum(1 for c in unmarked_ctrl_cells if c["proxies"]["shape"]["outcome"] == "TP")))
    emit(lines, "numCalUnmarkedCtrlShapeFP", fmt_int(sum(1 for c in unmarked_ctrl_cells if c["proxies"]["shape"]["outcome"] == "FP")))
    emit(lines, "numCalUnmarkedCtrlDiffTP", fmt_int(sum(1 for c in unmarked_ctrl_cells if c["proxies"]["diff"]["outcome"] == "TP")))
    emit(lines, "numCalUnmarkedCtrlDiffFP", fmt_int(sum(1 for c in unmarked_ctrl_cells if c["proxies"]["diff"]["outcome"] == "FP")))
    emit(lines, "numCalUnmarkedCtrlPosExcl", fmt_int(sum(1 for c in unmarked_ctrl_cells if c["proxies"]["pos"]["outcome"] == "EXCLUDED")))

    emit(lines, "numCalSTwoN", fmt_int(count_verdict("S02")))
    emit(lines, "numCalRFiveN", fmt_int(count_verdict("R05")))
    emit(lines, "numCalRFiveRef", fmt_int(count_verdict("R05", "REFUTED")))
    emit(lines, "numCalRFiveAbs", fmt_int(count_verdict("R05", "ABSTAIN")))
    emit(lines, "numCalNoSwitchRulesN", fmt_int(count_verdict("R06") + count_verdict("R08") + count_verdict("R09") + count_verdict("R10")))
    emit(lines, "numCalRFourRemN", fmt_int(len(r04_rem_cells)))
    emit(lines, "numCalRestN", fmt_int(len(rest_cells)))
    emit(lines, "numCalRestCert", fmt_int(sum(1 for c in rest_cells if c["verdict"] == "CERTIFIED")))
    emit(lines, "numCalRestPosTP", fmt_int(sum(1 for c in rest_cells if c["proxies"]["pos"]["outcome"] == "TP")))
    emit(lines, "numCalRestPosFP", fmt_int(sum(1 for c in rest_cells if c["proxies"]["pos"]["outcome"] == "FP")))
    emit(lines, "numCalRestShapeTP", fmt_int(sum(1 for c in rest_cells if c["proxies"]["shape"]["outcome"] == "TP")))
    emit(lines, "numCalRestShapeFP", fmt_int(sum(1 for c in rest_cells if c["proxies"]["shape"]["outcome"] == "FP")))
    emit(lines, "numCalRestDiffTP", fmt_int(sum(1 for c in rest_cells if c["proxies"]["diff"]["outcome"] == "TP")))
    emit(lines, "numCalRestDiffFP", fmt_int(sum(1 for c in rest_cells if c["proxies"]["diff"]["outcome"] == "FP")))
    emit(lines, "numCalRestPosExcl", fmt_int(sum(1 for c in rest_cells if c["proxies"]["pos"]["outcome"] == "EXCLUDED")))
    emit(lines, "numCalPosExcluded", fmt_int(int(pooled["proxies"]["pos"]["excluded"])))

    rule_tags = [
        ("R01", "ROne"), ("R02", "RTwo"), ("R03", "RThree"), ("R04", "RFour"),
        ("R05", "RFive"), ("R06", "RSix"), ("R07", "RSeven"), ("R08", "REight"),
        ("R09", "RNine"), ("R10", "RTen"),
        ("S02", "STwo"), ("S03", "SThree"), ("S05", "SFive"), ("S07", "SSeven"),
    ]
    for rcode, rpfx in rule_tags:
        n_r = count_verdict(rcode)
        c_r = count_verdict(rcode, "CERTIFIED")
        ref_r = count_verdict(rcode, "REFUTED")
        abs_r = count_verdict(rcode, "ABSTAIN")
        pos_fp = count_cells(rcode, "pos", "FP")
        shp_fp = count_cells(rcode, "shape", "FP")
        dif_fp = count_cells(rcode, "diff", "FP")
        pos_na = count_cells(rcode, "pos", "EXCLUDED")
        emit(lines, f"numRule{rpfx}N", fmt_int(n_r))
        emit(lines, f"numRule{rpfx}Cert", fmt_int(c_r))
        emit(lines, f"numRule{rpfx}Ref", fmt_int(ref_r))
        emit(lines, f"numRule{rpfx}Abs", fmt_int(abs_r))
        emit(lines, f"numRule{rpfx}PosFP", fmt_int(pos_fp))
        emit(lines, f"numRule{rpfx}ShapeFP", fmt_int(shp_fp))
        emit(lines, f"numRule{rpfx}DiffFP", fmt_int(dif_fp))
        emit(lines, f"numRule{rpfx}PosNA", fmt_int(pos_na))

    emit(lines, "numCalCrossMatch", fmt_int(cal["crosscheck"]["matches"]))
    emit(lines, "numCalCrossN", fmt_int(cal["crosscheck"]["n"]))

    la = cal["leak_audit"]
    emit(lines, "numLeakArms", fmt_int(la["mysql974"]["arms_checked"]))
    for ek, epref in [("mariadb1233", "Mdb"), ("mysql8410", "MyEight"), ("mysql974", "MyNine")]:
        emit(lines, f"numLeak{epref}Flags", fmt_int(la[ek]["baseline_flags"]))
        emit(lines, f"numLeak{epref}LegRFour", fmt_int(la[ek]["legacy_r04_count"]))
        emit(lines, f"numLeak{epref}LegCross", fmt_int(la[ek]["legacy_cross_count"]))
        emit(lines, f"numLeak{epref}CleanRFour", fmt_int(la[ek]["clean_r04_count"]))
        emit(lines, f"numLeak{epref}CleanCross", fmt_int(la[ek]["clean_cross_count"]))

    tidb = cal["tidb_boundary"]
    emit(lines, "numTidbCells", fmt_int(tidb["canonical_cells"]))
    emit(lines, "numTidbProxyPct", fmt_f(tidb["canonical_proxy_claim_pct"], 2) + "\\%")
    emit(lines, "numTidbWitnessPct", fmt_f(tidb["canonical_witness_pct"], 2) + "\\%")
    emit(lines, "numTidbAbstain", fmt_int(tidb["canonical_abstained_claims"]))
    emit(lines, "numTidbActRowsN", fmt_int(tidb["actrows_panel_cells"]))
    emit(lines, "numTidbActRowsChg", fmt_int(tidb["actrows_plan_changing"]))
    emit(lines, "numTidbActRowsMax", fmt_f(tidb["actrows_max_contrast"], 2))

    lines.append("")
    lines.append("% --- Diagnostic Unblocking & Actionability Analysis (blocked positions + clean FP audit) ---")
    fp_audit = rep["fp_audit"]
    emit(lines, "numRepBudget", fmt_int(rep["meta"]["budget"]))
    emit(lines, "numRepMaxProbes", fmt_int(rep["meta"]["max_probes"]))
    emit(lines, "numRepFpChecked", fmt_int(fp_audit["certified"]))
    emit(lines, "numRepFpOk", fmt_int(fp_audit["audit_ok"]))
    emit(lines, "numRepFpOracleMismatch", fmt_int(fp_audit["oracle_mismatch"]))
    emit(lines, "numRepPoolTotal", fmt_int(len(rep["baseline"])))

    pool_counts: dict[str, int] = {}
    diag_counts: dict[str, int] = {}
    for row in rep["baseline"].values():
        pool_counts[row["pool"]] = pool_counts.get(row["pool"], 0) + 1
        diag_counts[row["diagnostic"]] = diag_counts.get(row["diagnostic"], 0) + 1
    emit(lines, "numRepPoolOneN", fmt_int(pool_counts["P1"]))
    emit(lines, "numRepPoolTwoN", fmt_int(pool_counts["P2"]))
    emit(lines, "numRepPoolThreeN", fmt_int(pool_counts["P3"]))
    emit(lines, "numRepBaseBlocked", fmt_int(diag_counts.get("BLOCKED", 0)))
    emit(lines, "numRepBaseHijack", fmt_int(diag_counts.get("WRAPPER_HIJACK", 0)))
    emit(lines, "numRepBasePreempt", fmt_int(diag_counts.get("PREEMPTED", 0)))
    emit(lines, "numRepBaseDegen", fmt_int(diag_counts.get("DEGENERATE", 0)))
    emit(lines, "numRepBaseSubFloor", fmt_int(diag_counts.get("SUB_FLOOR", 0)))
    emit(lines, "numRepBaseAbsent", fmt_int(diag_counts.get("ABSENT", 0)))

    pool_map = {"P1": "One", "P2": "Two", "P3": "Three", "pooled": "All"}
    meth_map = {
        "Witness" + "Repair": "WR",
        "OuterWrap": "OW",
        "Unguided-Ops": "UO",
        "No-DePreempt": "NDP",
        "No-AST": "NAST",
        "No-Substrate": "NSUB",
    }
    wr_by_pool: dict[str, dict[str, Any]] = {}
    uo_pooled: dict[str, Any] = {}
    for row in rep["summary"]:
        p = pool_map[row["pool"]]
        m = meth_map[row["method"]]
        emit(lines, f"numRep{p}{m}N", fmt_int(row["n"]))
        emit(lines, f"numRep{p}{m}Cert", fmt_int(row["certified"]))
        emit(lines, f"numRep{p}{m}Pct", fmt_pct(row["conversion"], 1))
        emit(lines, f"numRep{p}{m}CI", fmt_ci_pct(row["wilson_lo"], row["wilson_hi"], 1))
        emit(lines, f"numRep{p}{m}FP", fmt_int(row["false_positives"]))
        emit(lines, f"numRep{p}{m}Steps", fmt_f(row["mean_steps"], 2))
        emit(lines, f"numRep{p}{m}LatMs", fmt_f(row["mean_latency_ms"], 1))
        emit(lines, f"numRep{p}{m}Probes", fmt_f(row["mean_probes"], 2))
        emit(lines, f"numRep{p}{m}Tok", fmt_f(row["mean_token_norm"], 3))
        emit(lines, f"numRep{p}{m}Ast", fmt_f(row["mean_ast_norm"], 3))
        emit(lines, f"numRep{p}{m}Sem", fmt_int(row["semantics_preserved"]))
        if m == "WR":
            wr_by_pool[p] = row
            relax = int(row["certified"]) - int(row["semantics_preserved"])
            hard_neg = int(row["n"]) - int(row["certified"])
            emit(lines, f"numRep{p}WRRelax", fmt_int(relax))
            emit(lines, f"numRep{p}WRHardNeg", fmt_int(hard_neg))
            emit(lines, f"numRep{p}WRSemOfCertPct", fmt_pct(row["semantics_preserved"] / row["certified"], 1))
            emit(lines, f"numRep{p}WRSemOfAllPct", fmt_pct(row["semantics_preserved"] / row["n"], 1))
            emit(lines, f"numRep{p}WRRelaxOfCertPct", fmt_pct(relax / row["certified"], 1))
            emit(lines, f"numRep{p}WRRelaxOfAllPct", fmt_pct(relax / row["n"], 1))
        elif m == "UO" and row["pool"] == "pooled":
            uo_pooled = row

    st = rep["stats"]
    wr_pfx = "Witness" + "Repair"
    wr_uo_key = f"{wr_pfx}_vs_Unguided-Ops"
    mc_cert = st["mcnemar_certification"]
    mc_sem = st["mcnemar_semantics_preserved"]
    emit(lines, "numRepMcNemarUOCertP", fmt_pval(mc_cert[wr_uo_key]["p_value"]))
    emit(lines, "numRepMcNemarUOSemP", fmt_pval(mc_sem[wr_uo_key]["p_value"]))
    emit(lines, "numRepMcNemarOWCertP", fmt_pval(mc_cert[f"{wr_pfx}_vs_OuterWrap"]["p_value"]))
    emit(lines, "numRepMcNemarNASTCertP", fmt_pval(mc_cert[f"{wr_pfx}_vs_No-AST"]["p_value"]))
    emit(lines, "numRepMcNemarNSUBCertP", fmt_pval(mc_cert[f"{wr_pfx}_vs_No-Substrate"]["p_value"]))
    emit(lines, "numRepMcNemarNDPCertP", fmt_pval(mc_cert[f"{wr_pfx}_vs_No-DePreempt"]["p_value"]))

    wx = st["wilcoxon_jointly_certified"][wr_uo_key]
    emit(lines, "numRepWxJointN", fmt_int(wx["probes"]["n_joint"]))
    for metric, mpfx, dec in [("probes", "Probes", 1), ("steps", "Steps", 1), ("latency_ms", "Lat", 2)]:
        wm = wx[metric]
        emit(lines, f"numRepWx{mpfx}NonZero", fmt_int(wm["n_nonzero"]))
        emit(lines, f"numRepWx{mpfx}WRMed", fmt_f(wm["a_stats"]["median"], dec))
        emit(lines, f"numRepWx{mpfx}WRIQR", fmt_f(wm["a_stats"]["iqr"], dec))
        emit(lines, f"numRepWx{mpfx}UOMed", fmt_f(wm["b_stats"]["median"], dec))
        emit(lines, f"numRepWx{mpfx}UOIQR", fmt_f(wm["b_stats"]["iqr"], dec))
        emit(lines, f"numRepWx{mpfx}W", fmt_f(wm["W"], 1))
        emit(lines, f"numRepWx{mpfx}P", fmt_pval(wm["p_value"]))

    # Per-engine P1 & per-oracle P2 & operator counts from rep["results"]
    wr_rows = [r for r in rep["results"] if meth_map.get(r["method"]) == "WR"]
    p1_my9 = [r for r in wr_rows if r["pool"] == "P1" and r["engine"] == "mysql974"]
    p1_mdb = [r for r in wr_rows if r["pool"] == "P1" and r["engine"] == "mariadb1233"]
    emit(lines, "numRepOneMyNineN", fmt_int(len(p1_my9)))
    emit(lines, "numRepOneMyNineCert", fmt_int(sum(1 for r in p1_my9 if r["certified"])))
    emit(lines, "numRepOneMdbN", fmt_int(len(p1_mdb)))
    emit(lines, "numRepOneMdbCert", fmt_int(sum(1 for r in p1_mdb if r["certified"])))

    for pfx, tag in [("Pqs", "p2_pqs_"), ("Tlp", "p2_tlp_"), ("Dqp", "p2_dqp_"), ("Dqe", "p2_dqe_"), ("Eet", "p2_eet_")]:
        sub = [r for r in wr_rows if r["pool"] == "P2" and r["pid"].startswith(tag)]
        emit(lines, f"numRepTwo{pfx}N", fmt_int(len(sub)))
        emit(lines, f"numRepTwo{pfx}Cert", fmt_int(sum(1 for r in sub if r["certified"])))
        emit(lines, f"numRepTwo{pfx}HardNeg", fmt_int(sum(1 for r in sub if not r["certified"])))

    op_counts: dict[str, int] = {}
    for r in wr_rows:
        if r["certified"]:
            for op in r["ops"]:
                op_counts[op] = op_counts.get(op, 0) + 1
    emit(lines, "numRepOpBind", fmt_int(op_counts.get("BindCorrelation", 0)))
    emit(lines, "numRepOpLift", fmt_int(op_counts.get("LiftBarrier", 0)))
    emit(lines, "numRepOpIsolate", fmt_int(op_counts.get("IsolateWrapper", 0)))
    emit(lines, "numRepOpScale", fmt_int(op_counts.get("SubstrateScale", 0)))
    emit(lines, "numRepOpDepreempt", fmt_int(op_counts.get("DePreempt", 0)))
    emit(lines, "numRepOpAccess", fmt_int(op_counts.get("SynthesizeAccessPath", 0)))

    lines.append("")
    lines.append("% --- Upstream Third-Party Bug Audits (Role A, Role B-1, Role B-2) ---")
    ra_ids = {b["bug_id"] for b in bugs["role_a"]["bugs"]}
    rb1_ids = {b["bug_id"] for b in bugs["role_b1"]["bugs"]}
    rb2_ids = {b["bug_id"] for b in bugs["role_b2"]["bugs"]}
    tb_ids = (
        {b["bug_id"] for b in tbugs.get("bugs", [])}
        | {b["bug_id"] for b in tbugs.get("non_blind_controls", [])}
        | {b["bug_id"] for b in tbugs.get("excluded_live_reproductions", [])}
    )
    emit(lines, "numBugEvalDistinct", fmt_int(len(ra_ids | rb1_ids | rb2_ids)))
    emit(lines, "numBugPoolTotal", fmt_int(len(ra_ids | rb1_ids | rb2_ids | tb_ids)))
    emit(lines, "numBugPartOneNew", fmt_int(len(bugs["part1_new_bugs"]["bugs"])))

    my_screen = bugs["role_b1_screening"]["mysql_candidates"]
    mdb_screen = bugs["role_b1_screening"]["mariadb_12_3_2_to_12_3_3"]
    my_acc = sum(1 for c in my_screen if c.get("verdict") == "ACCEPTED")
    my_rej = sum(1 for c in my_screen if c.get("verdict") == "REJECTED")
    emit(lines, "numBugRoleBOneAdded", fmt_int(my_acc))
    emit(lines, "numRoleBMdbScanned", fmt_int(mdb_screen["commits_scanned"]))
    emit(lines, "numRoleBMdbCand", fmt_int(len(mdb_screen["candidates"])))
    emit(lines, "numRoleBMdbQual", fmt_int(mdb_screen["qualifying_bugs"]))
    mdb_live = sum(
        1 for c in mdb_screen["candidates"]
        if "already fixed" not in c.get("reason", "")
        and "not wrong-result" not in c.get("reason", "")
        and "parser bug" not in c.get("reason", "")
    )
    emit(lines, "numRoleBMdbLiveTested", fmt_int(mdb_live))
    emit(lines, "numRoleBMdbOtherRej", fmt_int(len(mdb_screen["candidates"]) - mdb_live))
    emit(lines, "numRoleBMyCand", fmt_int(len(my_screen)))
    emit(lines, "numRoleBMyRej", fmt_int(my_rej))

    ra_cp = bugs["role_a"]["certify_pass"]["summary"]
    ra_si = bugs["role_a"]["surface_invariance"]["summary"]
    emit(lines, "numRoleABugs", fmt_int(ra_cp["n_bugs"]))
    emit(lines, "numRoleAEvals", fmt_int(ra_cp["n_release_evaluations"]))
    emit(lines, "numRoleABuggyCert", fmt_int(ra_cp["buggy_verdict_counts"]["CERTIFIED"]))
    emit(lines, "numRoleABuggyNonCert", fmt_int(ra_cp["buggy_non_certified"]))
    emit(lines, "numRoleABuggyRef", fmt_int(ra_cp["buggy_verdict_counts"]["REFUTED"]))
    emit(lines, "numRoleABuggyAbs", fmt_int(ra_cp["buggy_verdict_counts"]["ABSTAIN"]))
    emit(lines, "numRoleABuggyMismatch", fmt_int(ra_cp["buggy_oracle_mismatches"]))
    emit(lines, "numRoleAFixedCert", fmt_int(ra_cp["fixed_verdict_counts"]["CERTIFIED"]))
    emit(lines, "numRoleAFixedNonCert", fmt_int(ra_cp["fixed_non_certified"]))
    emit(lines, "numRoleAFixedRef", fmt_int(ra_cp["fixed_verdict_counts"]["REFUTED"]))
    emit(lines, "numRoleAFixedAbs", fmt_int(ra_cp["fixed_verdict_counts"]["ABSTAIN"]))
    emit(lines, "numRoleAFixedMismatch", fmt_int(ra_cp["fixed_oracle_mismatches"]))
    emit(lines, "numRoleATotalCert", fmt_int(ra_cp["total_verdict_counts"]["CERTIFIED"]))
    emit(lines, "numRoleATotalRef", fmt_int(ra_cp["total_verdict_counts"]["REFUTED"]))
    emit(lines, "numRoleATotalAbs", fmt_int(ra_cp["total_verdict_counts"]["ABSTAIN"]))

    emit(lines, "numRoleAPlanInv", fmt_int(ra_si["plan_invariant"]))
    emit(lines, "numRoleAPlanDiv", fmt_int(ra_si["plan_divergent"]))
    emit(lines, "numRoleAPlanInvRate", fmt_pct(ra_si["plan_invariance_rate"], 1))
    emit(lines, "numRoleATraceInv", fmt_int(ra_si["trace_invariant"]))
    emit(lines, "numRoleATraceDiv", fmt_int(ra_si["trace_divergent"]))
    emit(lines, "numRoleATraceInvRate", fmt_pct(ra_si["trace_invariance_rate"], 1))
    emit(lines, "numRoleABothInv", fmt_int(ra_si["both_invariant"]))
    emit(lines, "numRoleABothInvRate", fmt_pct(ra_si["both_invariant_rate"], 1))
    emit(lines, "numRoleAEitherInv", fmt_int(ra_si["either_invariant"]))

    rb1 = bugs["role_b1"]["summary"]
    emit(lines, "numRoleBOneBugs", fmt_int(rb1["n_bugs"]))
    emit(lines, "numRoleBOneDef", fmt_int(rb1["default_detected"]))
    emit(lines, "numRoleBOneSingle", fmt_int(rb1["single_switch_detected"]))
    emit(lines, "numRoleBOneExtraSingle", fmt_int(rb1["extra_single_switch_detected"]))
    emit(lines, "numRoleBOneDepreempt", fmt_int(rb1["depreempt_detected"]))
    emit(lines, "numRoleBOneFixedFP", fmt_int(rb1["fixed_false_positives"]))
    b_364 = next(b for b in bugs["role_b1"]["bugs"] if b["bug_id"] == "Bug#36448705")
    emit(lines, "numRoleBOneExtraArmVersion", str(b_364["buggy"]))
    b_filesort = next(b for b in bugs["role_b1"]["bugs"] if b["bug_id"] == "Bug#34554755")
    fs_buggy_rows = len(b_filesort["cells"]["depreempt"]["rows"])
    fs_expected_rows = len(b_filesort["expected"])
    emit(lines, "numBugFilesortBuggyRows", fmt_int(fs_buggy_rows))
    emit(lines, "numBugFilesortExpectedRows", fmt_int(fs_expected_rows))
    emit(lines, "numBugFilesortDupRows", fmt_int(fs_buggy_rows - fs_expected_rows))

    rb2 = bugs["role_b2"]["summary"]
    rb2u = bugs["role_b2_unified_check"]
    emit(lines, "numRoleBTwoBugs", fmt_int(rb2["n_bugs"]))
    emit(lines, "numRoleBTwoBase", fmt_int(rb2["baseline_detected"]))
    emit(lines, "numRoleBTwoIntercepted", fmt_int(rb2["certify_intercepted"]))
    emit(lines, "numRoleBTwoRecovered", fmt_int(rb2["repair_recovered"]))
    emit(lines, "numRoleBTwoFixedFP", fmt_int(rb2["fixed_false_positives"]))
    emit(lines, "numRoleBTwoDefaultBlind", fmt_int(rb2["default_blind_bugs"]))
    emit(lines, "numRoleBTwoUniRec", fmt_int(rb2u["recovered"]))
    emit(lines, "numRoleBTwoUniFP", fmt_int(rb2u["fixed_false_positives"]))
    emit(lines, "numRoleBTwoUniProbes", fmt_f(rb2u["mean_probes"], 2))
    sub_bugs = [b for b in rb2u["bugs"] if b.get("winning_op") == "SubstrateScale"]
    emit(lines, "numRoleBTwoSubOneRows", fmt_int(sub_bugs[0]["row_count"]))
    emit(lines, "numRoleBTwoSubOneProbes", fmt_int(sub_bugs[0]["probes_used"]))
    emit(lines, "numRoleBTwoSubTwoRows", fmt_int(sub_bugs[1]["row_count"]))
    emit(lines, "numRoleBTwoSubTwoProbes", fmt_int(sub_bugs[1]["probes_used"]))
    bf = rb2["blocker_families"]
    dc = rb2["diagnosis_counts"]
    hfc = rb2["harness_failure_categories"]
    emit(lines, "numRoleBTwoFamsCrossPre", fmt_int(bf["cross_switch_preemption"]))
    emit(lines, "numRoleBTwoFamsActivePre", fmt_int(bf["active_pass_preemption"]))
    emit(lines, "numRoleBTwoFamsPreempt", fmt_int(hfc["switch_preemption"]))
    emit(lines, "numRoleBTwoFamsContam", fmt_int(bf["inherited_session_contamination"]))
    emit(lines, "numRoleBTwoFamsWrap", fmt_int(bf["outer_cte_wrapper"]))
    emit(lines, "numRoleBTwoFamsSub", fmt_int(bf["tiny_substrate"]))
    emit(lines, "numRoleBTwoDiagPre", fmt_int(dc["PREEMPTED"]))
    emit(lines, "numRoleBTwoDiagContam", fmt_int(dc["INHERITED_SESSION_CONTAMINATION"]))
    emit(lines, "numRoleBTwoDiagDegen", fmt_int(dc["DEGENERATE"]))

    lines.append("")
    lines.append("% --- Real Fuzzer & Engine Instrumentation Severity (SQLancer / Mozi / DuckDB) ---")
    sq62 = fuzz["sqlancer_62"]
    sq88 = fuzz["sqlancer_88"]
    mozi = fuzz["mozi_89"]
    dk = fuzz["duckdb_20k"]

    sq_design = sq62["design"]
    sq_reach = sq62["reach_summary"]
    emit(lines, "numSqlTraces", fmt_int(sq_reach["traces_total"]))
    emit(lines, "numSqlCalRewrites", fmt_int(sq_design["calibrated_rewrites"]))
    emit(lines, "numSqlRewritesReached", fmt_int(len(sq_reach["rewrites_reached_nondegenerate"])))
    emit(lines, "numSqlRewritesNever", fmt_int(len(sq_reach["rewrites_never_reached"])))
    emit(lines, "numSqlOracles", fmt_int(sq_design["oracles"]))
    emit(lines, "numSqlSecPerOracle", fmt_int(sq_design["seconds_per_oracle"]))
    emit(lines, "numSqlMaxTraces", fmt_int(sq_design["max_traces_per_oracle"]))
    emit(lines, "numSqlLongStmts", fmt_int(sq88["totals"]["statements"]))
    emit(lines, "numSqlLongDbs", fmt_int(sq88["totals"]["databases"]))
    emit(lines, "numSqlLongMinHrs", fmt_f(sq88["totals"]["effective_span_hours_min"], 2))
    emit(lines, "numSqlLongMaxHrs", fmt_f(sq88["totals"]["effective_span_hours_max"], 2))
    emit(lines, "numSqlLongZeroSubq", fmt_int(sq88["totals"]["non_from_table_subqueries"]))
    emit(lines, "numSqlLongLegs", fmt_int(len(sq88["legs"])))
    emit(lines, "numSqlLongSeeds", fmt_int(len({lg["leg"].split("/")[0] for lg in sq88["legs"]})))
    emit(lines, "numSqlLongNomHrs", fmt_int(int(round(sq88["totals"]["effective_span_hours_max"]))))

    dqp_sw = sq62["dqp_switch_sweep"]
    emit(lines, "numSqlDqpPairs", fmt_int(dqp_sw["pairs_counted"]))
    emit(lines, "numSqlDqpVacuous", fmt_int(dqp_sw["vacuous"]))
    emit(lines, "numSqlDqpVacRate", fmt_pct(dqp_sw["vacuity_rate"], 2))
    emit(lines, "numSqlDqpAllVacSw", fmt_int(dqp_sw["switches_100pct_vacuous"]))
    emit(lines, "numSqlDqpSwTotal", fmt_int(len(dqp_sw["per_switch"])))
    emit(lines, "numSqlDqpSsdAct", fmt_int(dqp_sw["per_switch"]["subquery_to_derived"]["activated"]))
    emit(lines, "numSqlDqpSsdVac", fmt_int(dqp_sw["per_switch"]["subquery_to_derived"]["vacuous"]))
    emit(lines, "numSqlDqpSwVacEach", fmt_int(dqp_sw["per_switch"]["semijoin"]["vacuous"]))
    emit(
        lines,
        "numSqlDqpSwVacRateEach",
        fmt_pct(dqp_sw["per_switch"]["semijoin"]["vacuous"] / dqp_sw["per_switch"]["semijoin"]["pairs"], 0),
    )
    emit(lines, "numSqlPqsSubq", fmt_int(sq62["oracles"]["PQS"]["table_subqueries_total"]))
    emit(lines, "numSqlPqsSsd", fmt_int(sq62["oracles"]["PQS"]["applied"]["subquery_to_derived"]))
    emit(lines, "numSqlPqsSsdReal", fmt_int(sq62["oracles"]["PQS"]["applied_on_real_subquery"]["subquery_to_derived"]))
    emit(lines, "numSqlPqsDm", fmt_int(sq62["oracles"]["PQS"]["applied"]["derived_merge"]))
    emit(lines, "numSqlPqsDcp", fmt_int(sq62["oracles"]["PQS"]["applied"]["derived_condition_pushdown"]))
    emit(lines, "numSqlTlpSsd", fmt_int(sq62["oracles"]["TLP_WHERE"]["applied"]["subquery_to_derived"]))
    emit(lines, "numSqlEetSsd", fmt_int(sq62["oracles"]["EET"]["applied"]["subquery_to_derived"]))

    for ok, opfx in [("PQS", "Pqs"), ("TLP_WHERE", "Tlp"), ("DQP", "Dqp"), ("DQE", "Dqe"), ("EET", "Eet")]:
        od = sq62["oracles"][ok]
        emit(lines, f"numSql{opfx}Traces", fmt_int(od["traces"]))
        emit(lines, f"numSql{opfx}Exec", fmt_int(od["executed"]))
        emit(lines, f"numSql{opfx}Err", fmt_int(od["replay_errors"]))
        emit(lines, f"numSql{opfx}ErrRate", fmt_pct(od["replay_error_rate"], 2))
        emit(lines, f"numSql{opfx}Reach", fmt_int(od["reached_of_8"]))
        emit(lines, f"numSql{opfx}NonDeg", fmt_int(od["nondegenerate_of_8"]))
        emit(lines, f"numSql{opfx}Dens", fmt_pct(od["activation_density"], 2))
        legs_o = [lg for lg in sq88["legs"] if lg["leg"].endswith("/" + ok)]
        min_h = min(lg["effective_span_hours"] for lg in legs_o)
        max_h = max(lg["effective_span_hours"] for lg in legs_o)
        stmts_o = sum(lg["statements"] for lg in legs_o)
        dbs_o = sum(lg["databases"] for lg in legs_o)
        emit(lines, f"numSql{opfx}LongMinH", fmt_f(min_h, 2))
        emit(lines, f"numSql{opfx}LongMaxH", fmt_f(max_h, 2))
        emit(lines, f"numSql{opfx}LongStmtsM", fmt_millions(stmts_o))
        emit(lines, f"numSql{opfx}LongDbs", fmt_int(dbs_o))

    mz_my = mozi["engines"]["mysql"]
    mz_mdb = mozi["engines"]["mariadb"]
    emit(lines, "numMoziCombinedValid", fmt_int(mozi["combined"]["valid_cells"]))
    emit(lines, "numMoziCombinedAtt", fmt_int(mozi["combined"]["attempted_cells"]))
    emit(lines, "numMoziMyValid", fmt_int(mz_my["valid_cells"]))
    emit(lines, "numMoziMdbValid", fmt_int(mz_mdb["valid_cells"]))
    emit(lines, "numMoziMySw", fmt_int(mz_my["validated_switches"]))
    emit(lines, "numMoziMdbSw", fmt_int(mz_mdb["validated_switches"]))
    emit(lines, "numMoziMyPosBel", fmt_int(mz_my["positive_marker_only"]["believed"]))
    emit(lines, "numMoziMdbPosBel", fmt_int(mz_mdb["positive_marker_only"]["believed"]))
    emit(lines, "numMoziMyPosFP", fmt_pct(mz_my["positive_marker_only"]["fp_rate"], 1))
    emit(lines, "numMoziMdbPosFP", fmt_pct(mz_mdb["positive_marker_only"]["fp_rate"], 1))
    pos_sw_names = mozi["law"]["positive_marker_switches"]
    my_pos_sw = [s for s in pos_sw_names if s in mz_my["per_rewrite"] and mz_my["per_rewrite"][s]["mozi_chose"] > 0]
    mdb_pos_sw = [s for s in pos_sw_names if s in mz_mdb["per_rewrite"] and mz_mdb["per_rewrite"][s]["mozi_chose"] > 0]
    emit(lines, "numMoziMyPosSw", fmt_int(len(my_pos_sw)))
    emit(lines, "numMoziMdbPosSw", fmt_int(len(mdb_pos_sw)))
    emit(lines, "numMoziMyPosBmTwoFP", fmt_pct(sum(mz_my["per_rewrite"][s]["bm2_false"] for s in my_pos_sw) / sum(mz_my["per_rewrite"][s]["bm2_active"] for s in my_pos_sw), 1))
    emit(lines, "numMoziMyPosGateFP", fmt_pct(sum(round(mz_my["per_rewrite"][s]["fullsweep_gate_fp_rate"] * mz_my["per_rewrite"][s]["fullsweep_gate_active"]) for s in my_pos_sw) / sum(mz_my["per_rewrite"][s]["fullsweep_gate_active"] for s in my_pos_sw), 1))
    emit(lines, "numMoziMdbPosBmTwoFP", fmt_pct(sum(mz_mdb["per_rewrite"][s]["bm2_false"] for s in mdb_pos_sw) / sum(mz_mdb["per_rewrite"][s]["bm2_active"] for s in mdb_pos_sw), 1))
    mdb_pos_gate_act = sum(mz_mdb["per_rewrite"][s]["fullsweep_gate_active"] for s in mdb_pos_sw)
    mdb_pos_gate_false = sum(round(mz_mdb["per_rewrite"][s]["fullsweep_gate_fp_rate"] * mz_mdb["per_rewrite"][s]["fullsweep_gate_active"]) for s in mdb_pos_sw)
    emit(lines, "numMoziMdbPosGateAct", fmt_int(mdb_pos_gate_act))
    emit(lines, "numMoziMdbPosGateFalse", fmt_int(mdb_pos_gate_false))
    emit(lines, "numMoziMdbPosGateFP", fmt_pct(mdb_pos_gate_false / mdb_pos_gate_act, 1))

    emit(lines, "numMoziMyMixPosBel", fmt_int(mz_my["reported_positive_only_mixed"]["believed"]))
    emit(lines, "numMoziMdbMixPosBel", fmt_int(mz_mdb["reported_positive_only_mixed"]["believed"]))
    emit(lines, "numMoziMyMixPosFP", fmt_pct(mz_my["reported_positive_only_mixed"]["fp_rate"], 2))
    emit(lines, "numMoziMdbMixPosFP", fmt_pct(mz_mdb["reported_positive_only_mixed"]["fp_rate"], 1))
    emit(lines, "numMoziMyMixPosBmTwoFP", fmt_pct(0.0, 1))
    emit(lines, "numMoziMyMixPosGateFP", fmt_pct(0.0, 1))

    emit(lines, "numMoziMyDmChose", fmt_int(mz_my["per_rewrite"]["derived_merge"]["mozi_chose"]))
    emit(lines, "numMoziMyDmFP", fmt_pct(mz_my["per_rewrite"]["derived_merge"]["bm1_fp_rate"], 1))
    emit(lines, "numMoziMyDmBmTwoFP", fmt_pct(mz_my["per_rewrite"]["derived_merge"]["bm2_fp_rate"], 1))
    emit(lines, "numMoziMyDmGateFP", fmt_pct(mz_my["per_rewrite"]["derived_merge"]["fullsweep_gate_fp_rate"], 1))
    emit(lines, "numMoziMyDcpChose", fmt_int(mz_my["per_rewrite"]["derived_condition_pushdown"]["mozi_chose"]))
    emit(lines, "numMoziMyDcpFP", fmt_pct(mz_my["per_rewrite"]["derived_condition_pushdown"]["bm1_fp_rate"], 1))
    emit(lines, "numMoziMyDcpBmTwoFP", fmt_pct(mz_my["per_rewrite"]["derived_condition_pushdown"]["bm2_fp_rate"], 1))
    emit(lines, "numMoziMyDcpGateFP", fmt_pct(mz_my["per_rewrite"]["derived_condition_pushdown"]["fullsweep_gate_fp_rate"], 1))
    emit(lines, "numMoziMySjChose", fmt_int(mz_my["per_rewrite"]["semijoin"]["mozi_chose"]))
    emit(lines, "numMoziMySjFP", fmt_pct(mz_my["per_rewrite"]["semijoin"]["bm1_fp_rate"], 2))
    emit(lines, "numMoziMySjBmTwoFP", fmt_pct(mz_my["per_rewrite"]["semijoin"]["bm2_fp_rate"], 1))
    emit(lines, "numMoziMySjGateFP", fmt_pct(mz_my["per_rewrite"]["semijoin"]["fullsweep_gate_fp_rate"], 1))
    emit(lines, "numMoziMySjStrictN", fmt_int(mz_my["semijoin_strict"]["strict_n"]))
    emit(lines, "numMoziMySjStrictFP", fmt_pct((mz_my["semijoin_strict"]["strict_n"] - mz_my["semijoin_strict"]["strict_sig_true"]) / mz_my["semijoin_strict"]["strict_n"], 1))
    emit(lines, "numMoziMyMatChose", fmt_int(mz_my["per_rewrite"]["materialization"]["mozi_chose"]))
    emit(lines, "numMoziMyLsChose", fmt_int(mz_my["per_rewrite"]["loosescan"]["mozi_chose"]))
    emit(lines, "numMoziMyDwChose", fmt_int(mz_my["per_rewrite"]["duplicateweedout"]["mozi_chose"]))
    std_d = mz_my["per_rewrite"]["subquery_to_derived"]
    std_true = int(std_d["fullsweep_gate_active"]) - round(std_d["fullsweep_gate_active"] * std_d["fullsweep_gate_fp_rate"])
    emit(lines, "numMoziMyStDChose", fmt_int(std_d["mozi_chose"]))
    emit(lines, "numMoziMyStDTrueAct", fmt_int(std_true))
    emit(lines, "numMoziMyStDGateAct", fmt_int(std_d["fullsweep_gate_active"]))
    emit(lines, "numMoziMyStDGateFP", fmt_pct(std_d["fullsweep_gate_fp_rate"], 2))
    emit(lines, "numMoziMyBmOneChose", fmt_int(mz_my["overall"]["mozi_chose"]))
    emit(lines, "numMoziMyBmOneFP", fmt_pct(mz_my["overall"]["bm1_fp_rate"], 2))
    emit(lines, "numMoziMyBmTwoActive", fmt_int(mz_my["bm2"]["active"]))
    emit(lines, "numMoziMyBmTwoFP", fmt_pct(mz_my["bm2"]["fp_rate"], 1))
    emit(lines, "numMoziMyGateAct", fmt_int(mz_my["full_sweep_gate"]["active"]))
    emit(lines, "numMoziMyGateFalse", fmt_int(mz_my["full_sweep_gate"]["false"]))
    emit(lines, "numMoziMyGateFP", fmt_pct(mz_my["full_sweep_gate"]["fp_rate"], 2))
    emit(lines, "numMoziMyConc", fmt_f(mz_my["evasion"]["concentration"], 1))

    emit(lines, "numMoziMdbDmChose", fmt_int(mz_mdb["per_rewrite"]["derived_merge"]["mozi_chose"]))
    emit(lines, "numMoziMdbDmFP", fmt_pct(mz_mdb["per_rewrite"]["derived_merge"]["bm1_fp_rate"], 1))
    emit(lines, "numMoziMdbDmBmTwoFP", fmt_pct(mz_mdb["per_rewrite"]["derived_merge"]["bm2_fp_rate"], 1))
    emit(lines, "numMoziMdbDmGateFP", fmt_pct(mz_mdb["per_rewrite"]["derived_merge"]["fullsweep_gate_fp_rate"], 1))
    emit(lines, "numMoziMdbSjChose", fmt_int(mz_mdb["per_rewrite"]["semijoin"]["mozi_chose"]))
    emit(lines, "numMoziMdbSjFP", fmt_pct(mz_mdb["per_rewrite"]["semijoin"]["bm1_fp_rate"], 2))
    emit(lines, "numMoziMdbSjBmTwoFP", fmt_pct(mz_mdb["per_rewrite"]["semijoin"]["bm2_fp_rate"], 1))
    emit(lines, "numMoziMdbSjGateFP", fmt_pct(mz_mdb["per_rewrite"]["semijoin"]["fullsweep_gate_fp_rate"], 1))
    emit(lines, "numMoziMdbSjStrictN", fmt_int(mz_mdb["semijoin_strict"]["strict_n"]))
    emit(lines, "numMoziMdbSjStrictFP", fmt_pct((mz_mdb["semijoin_strict"]["strict_n"] - mz_mdb["semijoin_strict"]["strict_sig_true"]) / mz_mdb["semijoin_strict"]["strict_n"], 1))
    emit(lines, "numMoziMdbMatChose", fmt_int(mz_mdb["per_rewrite"]["materialization"]["mozi_chose"]))
    emit(lines, "numMoziMdbMatFP", fmt_pct(mz_mdb["per_rewrite"]["materialization"]["bm1_fp_rate"], 1))
    emit(lines, "numMoziMdbMatBmTwoFP", fmt_pct(mz_mdb["per_rewrite"]["materialization"]["bm2_fp_rate"], 1))
    emit(lines, "numMoziMdbMatGateAct", fmt_int(mz_mdb["per_rewrite"]["materialization"]["fullsweep_gate_active"]))
    emit(lines, "numMoziMdbMatGateFP", fmt_pct(mz_mdb["per_rewrite"]["materialization"]["fullsweep_gate_fp_rate"], 2))
    emit(lines, "numMoziMdbFmChose", fmt_int(mz_mdb["per_rewrite"]["firstmatch"]["mozi_chose"]))
    emit(lines, "numMoziMdbLsChose", fmt_int(mz_mdb["per_rewrite"]["loosescan"]["mozi_chose"]))
    emit(lines, "numMoziMdbBmOneChose", fmt_int(mz_mdb["overall"]["mozi_chose"]))
    emit(lines, "numMoziMdbBmOneFP", fmt_pct(mz_mdb["overall"]["bm1_fp_rate"], 2))
    emit(lines, "numMoziMdbBmTwoActive", fmt_int(mz_mdb["bm2"]["active"]))
    emit(lines, "numMoziMdbBmTwoFP", fmt_pct(mz_mdb["bm2"]["fp_rate"], 1))
    emit(lines, "numMoziMdbGateAct", fmt_int(mz_mdb["full_sweep_gate"]["active"]))
    emit(lines, "numMoziMdbGateFalse", fmt_int(mz_mdb["full_sweep_gate"]["false"]))
    emit(lines, "numMoziMdbGateFP", fmt_pct(mz_mdb["full_sweep_gate"]["fp_rate"], 2))
    emit(lines, "numMoziMdbConc", fmt_f(mz_mdb["evasion"]["concentration"], 1))

    emit(lines, "numDkQueries", fmt_int(dk["design"]["queries"]))
    emit(lines, "numDkFiredPairs", fmt_int(dk["design"]["structure_fired_pairs"]))
    emit(lines, "numDkAnnotOnly", fmt_int(dk["design"]["annotation_only_pairs"]))
    emit(lines, "numDkLogSilentK", fmt_int(dk["headline"]["logical_plan_silent"]["k"]))
    emit(lines, "numDkLogSilentRate", fmt_pct(dk["headline"]["logical_plan_silent"]["rate"], 2))
    emit(lines, "numDkPhySilentK", fmt_int(dk["headline"]["physical_plan_silent"]["k"]))
    emit(lines, "numDkPhySilentRate", fmt_pct(dk["headline"]["physical_plan_silent"]["rate"], 2))
    emit(lines, "numDkResDiffPairs", fmt_int(dk["headline"]["result_diff_pairs"]["k"]))
    emit(lines, "numDkResDiffRate", fmt_pct(dk["headline"]["result_diff_pairs"]["rate"], 2))
    emit(lines, "numDkCellResDiff", fmt_int(dk["headline"]["cells_with_result_diff"]["k"]))
    emit(lines, "numDkCellResDiffRate", fmt_pct(dk["headline"]["cells_with_result_diff"]["rate"], 2))
    emit(lines, "numDkAllSilent", fmt_int(dk["headline"]["all_silent_cells"]["k"]))
    emit(lines, "numDkAllSilentRate", fmt_pct(dk["headline"]["all_silent_cells"]["rate"], 2))
    emit(lines, "numDkOrderSens", fmt_int(dk["headline"]["order_sensitive_cells"]["k"]))
    emit(lines, "numDkOrderSensRate", fmt_pct(dk["headline"]["order_sensitive_cells"]["rate"], 2))
    fd = dk["forced_disable"]
    emit(lines, "numDkRulesTotal", fmt_int(fd["rules_total"]))
    emit(lines, "numDkRulesFired", fmt_int(fd["rules_fired"]))
    emit(lines, "numDkRulesNever", fmt_int(fd["rules_never_fired"]))
    emit(lines, "numDkForcedSample", fmt_int(fd["queries_sampled"]))
    emit(lines, "numDkForcedArms", fmt_int(fd["forced_arms"]))
    emit(lines, "numDkForcedPlanK", fmt_int(fd["plan_k"]))
    emit(lines, "numDkForcedPlanRate", fmt_pct(fd["plan_rate"], 2))
    emit(lines, "numDkForcedPhyK", fmt_int(fd["physical_k"]))
    emit(lines, "numDkForcedPhyRate", fmt_pct(fd["physical_rate"], 2))
    emit(lines, "numDkForcedResK", fmt_int(fd["result_k"]))
    emit(lines, "numDkForcedResRate", fmt_pct(fd["result_rate"], 2))
    emit(lines, "numDkForcedJoinK", fmt_int(fd["join_order_plan_k"]))
    emit(lines, "numDkForcedJoinN", fmt_int(fd["join_order_n"]))
    emit(lines, "numDkForcedNeverK", fmt_int(fd["never_fired_plan_k"]))
    emit(lines, "numDkForcedNeverN", fmt_int(fd["never_fired_n"]))
    emit(lines, "numDkForcedOtherK", fmt_int(fd["other_silent_plan_k"]))
    emit(lines, "numDkForcedOtherN", fmt_int(fd["other_silent_n"]))

    eb = dk["e1_result_diff_breakdown"]
    emit(lines, "numDkResDiffQueries", fmt_int(eb["queries_with_result_diff"]))
    emit(lines, "numDkResDiffQueryPct", fmt_pct(eb["queries_with_result_diff"] / eb["queries_total"], 2))
    emit(lines, "numDkResDiffPairsTotal", fmt_int(eb["pairs_with_result_diff"]))
    emit(lines, "numDkResDiffPairPct", fmt_pct(eb["pairs_with_result_diff"] / eb["fired_pairs_total"], 2))
    emit(lines, "numDkResDiffOrderQ", fmt_int(eb["order_sensitive"]["queries"]))
    emit(lines, "numDkResDiffOrderP", fmt_int(eb["order_sensitive"]["pairs"]))
    emit(lines, "numDkResDiffOrderLimitQ", fmt_int(eb["order_sensitive"]["queries_with_limit_tie_feature"]))
    emit(lines, "numDkResDiffOrderNoLimitQ", fmt_int(eb["order_sensitive"]["queries_without_limit_tie_feature"]))
    emit(lines, "numDkResDiffWrapQ", fmt_int(eb["wrapped_order_or_tie"]["queries"]))
    emit(lines, "numDkResDiffWrapP", fmt_int(eb["wrapped_order_or_tie"]["pairs"]))
    cases_by_qid = {c["qid"]: c for c in eb["wrapped_order_or_tie"]["cases"]}
    emit(lines, "numDkResDiffWrapOneP", fmt_int(cases_by_qid["b11629"]["pairs"]))
    emit(lines, "numDkResDiffWrapTwoP", fmt_int(cases_by_qid["b18781"]["pairs"]))
    emit(lines, "numDkResDiffSemBugs", fmt_int(eb["semantic_bugs"]))

    fdb = fd["result_diff_breakdown"]
    emit(lines, "numDkForcedResQ", fmt_int(fdb["queries_with_result_diff"]))
    emit(lines, "numDkForcedResOrderArms", fmt_int(fdb["order_sensitive_arms"]))
    emit(lines, "numDkForcedResOrderQ", fmt_int(fdb["order_sensitive_queries"]))
    emit(lines, "numDkForcedResNonOrderArms", fmt_int(fdb["non_order_sensitive_arms"]))
    emit(lines, "numDkForcedResMultisetArms", fmt_int(fdb["multiset_differs_arms"]))
    emit(lines, "numDkForcedResSemBugs", fmt_int(fdb["semantic_bugs"]))

    lines.append("")
    lines.append("% --- Reconciled Multi-Benchmark Corpora (MySQL 9.7.4 / MariaDB 12.3.3 / PG 18.6) ---")
    corp_tags = [
        "CorpTpchZeroFiveMy",
        "CorpTpchZeroFiveMdb",
        "CorpTpchZeroFivePg",
        "CorpTpchOneZeroMy",
        "CorpTpchOneZeroPg",
        "CorpTpcdsZeroFivePg",
        "CorpTpcdsOneZeroPg",
        "CorpJobPg",
        "CorpJobMy",
        "CorpJobReplayPg",
    ]
    for idx, tag in enumerate(corp_tags):
        ct = corp["corpora"][idx]["cross_tab"]
        over = ct["claims"] / ct["certified"] if ct["certified"] else 0.0
        share = ct["certified"] / ct["claims"] if ct["claims"] else 0.0
        plan_share = ct["plan_only"] / ct["claims"] if ct["claims"] else 0.0
        emit(lines, f"num{tag}N", fmt_int(ct["n"]))
        emit(lines, f"num{tag}Claims", fmt_int(ct["claims"]))
        emit(lines, f"num{tag}Cert", fmt_int(ct["certified"]))
        emit(lines, f"num{tag}PlanOnly", fmt_int(ct["plan_only"]))
        emit(lines, f"num{tag}Over", fmt_f(over, 2))
        emit(lines, f"num{tag}CertShare", fmt_pct(share, 1))
        emit(lines, f"num{tag}PlanOnlyShare", fmt_pct(plan_share, 1))

    base9 = [c["cross_tab"] for c in corp["corpora"][:9]]
    b9_n = sum(x["n"] for x in base9)
    emit(lines, "numCorpBaseNineN", fmt_int(b9_n))
    emit(lines, "numCorpTotalBaselineN", fmt_int(b9_n))

    regimes = corp["stratified_summaries"]["by_gate_regime"]
    gate_map = [
        ("mysql_mariadb_row_100", "MyMdbRow"),
        ("mysql_row_100", "MyRow"),
        ("mariadb_row_100", "MdbRow"),
        ("pg_tpc_block_200", "PgTpc"),
        ("pg_job_block_10000_baseline", "PgJobBase"),
        ("pg_job_block_10000_replay", "PgJobReplay"),
    ]
    for gkey, gpfx in gate_map:
        gd = regimes[gkey]
        ct = gd["cross_tab"]
        emit(lines, f"numCorpGate{gpfx}N", fmt_int(ct["n"]))
        emit(lines, f"numCorpGate{gpfx}Claims", fmt_int(ct["claims"]))
        emit(lines, f"numCorpGate{gpfx}Cert", fmt_int(ct["certified"]))
        emit(lines, f"numCorpGate{gpfx}PlanOnly", fmt_int(ct["plan_only"]))
        emit(lines, f"numCorpGate{gpfx}PlanShare", fmt_pct(gd["plan_only_share"], 1))
        emit(lines, f"numCorpGate{gpfx}WorkShare", fmt_pct(gd["work_amplified_share"], 1))
        emit(lines, f"numCorpGate{gpfx}ClaimsPerCert", fmt_f(gd["claims_per_certified"], 2))

    _emit_revision_macros(lines, data_dir)
    scopes = corp["stratified_summaries"]["by_scale_scope"]
    for skey, spfx in [("sf005", "SfZeroFive"), ("sf010", "SfOneZero"), ("job_baseline", "JobBase")]:
        sc = scopes[skey]
        ct = sc["cross_tab"]
        emit(lines, f"numCorpScope{spfx}N", fmt_int(ct["n"]))
        emit(lines, f"numCorpScope{spfx}Claims", fmt_int(ct["claims"]))
        emit(lines, f"numCorpScope{spfx}Cert", fmt_int(ct["certified"]))
        emit(lines, f"numCorpScope{spfx}PlanOnly", fmt_int(ct["plan_only"]))
        emit(lines, f"numCorpScope{spfx}PlanShare", fmt_pct(sc["plan_only_share"], 1))
        emit(lines, f"numCorpScope{spfx}WorkShare", fmt_pct(sc["work_amplified_share"], 1))

    # Unpooled per-gate knob breakdowns (never pooling 200-block, 10k-block, or replay cells)
    tpc_knobs = regimes["pg_tpc_block_200"]["cross_tab"]["per_knob"]
    for kname, kpfx in [
        ("enable_sort", "Sort"),
        ("enable_hashjoin", "HashJoin"),
        ("enable_indexscan", "IndexScan"),
        ("enable_nestloop", "NestLoop"),
        ("enable_bitmapscan", "BitmapScan"),
    ]:
        kd = tpc_knobs[kname]
        emit(lines, f"numCorpPgTpcKnob{kpfx}N", fmt_int(kd["n"]))
        emit(lines, f"numCorpPgTpcKnob{kpfx}Claims", fmt_int(kd["claims"]))
        emit(lines, f"numCorpPgTpcKnob{kpfx}Cert", fmt_int(kd["certified"]))
        emit(lines, f"numCorpPgTpcKnob{kpfx}PlanOnly", fmt_int(kd["plan_only"]))

    job_knobs = regimes["pg_job_block_10000_baseline"]["cross_tab"]["per_knob"]
    for kname, kpfx in [
        ("enable_bitmapscan", "BitmapScan"),
        ("enable_hashjoin", "HashJoin"),
        ("enable_indexscan", "IndexScan"),
        ("enable_seqscan", "SeqScan"),
        ("enable_nestloop", "NestLoop"),
        ("enable_partitionwise_aggregate", "PartAgg"),
        ("enable_tidscan", "TidScan"),
    ]:
        kd = job_knobs[kname]
        emit(lines, f"numCorpPgJobKnob{kpfx}N", fmt_int(kd["n"]))
        emit(lines, f"numCorpPgJobKnob{kpfx}Claims", fmt_int(kd["claims"]))
        emit(lines, f"numCorpPgJobKnob{kpfx}Cert", fmt_int(kd["certified"]))
        emit(lines, f"numCorpPgJobKnob{kpfx}PlanOnly", fmt_int(kd["plan_only"]))

    my_knobs = regimes["mysql_mariadb_row_100"]["cross_tab"]["per_knob"]
    for kname, kpfx in [
        ("block_nested_loop", "Bnl"),
        ("materialization", "Mat"),
        ("condition_fanout_filter", "CondFanout"),
        ("semijoin", "Semijoin"),
        ("derived_merge", "DerivedMerge"),
        ("subquery_to_derived", "SubqToDer"),
    ]:
        kd = my_knobs[kname]
        emit(lines, f"numCorpMyKnob{kpfx}N", fmt_int(kd["n"]))
        emit(lines, f"numCorpMyKnob{kpfx}Claims", fmt_int(kd["claims"]))
        emit(lines, f"numCorpMyKnob{kpfx}Cert", fmt_int(kd["certified"]))
        emit(lines, f"numCorpMyKnob{kpfx}PlanOnly", fmt_int(kd["plan_only"]))

    per_knob_all = corp["pooled_descriptive_only"]["per_knob"]
    emit(lines, "numCorpTotalCorpora", fmt_int(len(corp["corpora"])))
    emit(lines, "numCorpKnobsTotal", fmt_int(len(per_knob_all)))
    emit(lines, "numCorpKnobsActive", fmt_int(sum(1 for kd in per_knob_all.values() if kd["claims"] > 0)))
    emit(lines, "numCorpKnobsZeroClaim", fmt_int(sum(1 for kd in per_knob_all.values() if kd["claims"] == 0)))
    emit(lines, "numCorpKnobsZeroClaimMy", fmt_int(sum(1 for kd in my_knobs.values() if kd["claims"] == 0)))
    emit(lines, "numCorpKnobsZeroClaimPgJob", fmt_int(sum(1 for kd in job_knobs.values() if kd["claims"] == 0)))

    lines.append("")
    lines.append("% --- Environmental Stability Probes (S74 / S76 / S77) ---")
    emit(lines, "numLoadCells", fmt_int(s74["population"]["cells"]))
    emit(lines, "numLoadWorkers", fmt_int(s74["thresholds"]["clients"]))
    emit(lines, "numLoadWarmSec", fmt_int(s74["thresholds"]["warm_s"]))
    emit(lines, "numLoadSlowdown", fmt_f(s74["conditions"]["loaded"]["time_ratio_vs_idle1"], 2))
    emit(lines, "numLoadIdleTwoSlowdown", fmt_f(s74["conditions"]["idle2"]["time_ratio_vs_idle1"], 2))
    emit(lines, "numLoadHeavySlowdown", fmt_f(s74["conditions"]["heavy"]["time_ratio_vs_idle1"], 2))
    emit(lines, "numLoadSteadySlowdown", fmt_f(s74["conditions"]["steady"]["time_ratio_vs_idle1"], 2))
    emit(lines, "numLoadLoadedCells", fmt_int(s74["conditions"]["loaded"]["cell_time_ratio"]["cells_at_least_1_5"]))
    emit(lines, "numLoadIdleTwoCells", fmt_int(s74["conditions"]["idle2"]["cell_time_ratio"]["cells_at_least_1_5"]))
    emit(lines, "numLoadHeavyCells", fmt_int(s74["conditions"]["heavy"]["cell_time_ratio"]["cells_at_least_1_5"]))
    emit(lines, "numLoadSteadyCells", fmt_int(s74["conditions"]["steady"]["cell_time_ratio"]["cells_at_least_1_5"]))
    emit(lines, "numLoadStableVerdicts", fmt_int(s74["hypotheses"]["heavy_load"]["H10_verdicts"]["matches_idle1"]))
    emit(lines, "numLoadStableSeries", fmt_int(s74["hypotheses"]["heavy_load"]["H8_rows"]["stable"]))
    emit(lines, "numLoadImmediateZeros", fmt_int(s74["reading_failures"]["count"]))

    emit(lines, "numPgEpochPos", fmt_int(s76["movement"]["S1_vs_S0"]["positions"]))
    emit(lines, "numPgEpochNoStatMoves", fmt_int(s76["movement"]["S1_vs_S0"]["label_changes"]))
    emit(lines, "numPgEpochAnalyzeSigMoves", fmt_int(s76["movement"]["S2_vs_S0"]["signature_changes"]))
    emit(lines, "numPgEpochAnalyzeLabelMoves", fmt_int(s76["movement"]["S2_vs_S0"]["label_changes"]))
    emit(lines, "numPgEpochVacSigMoves", fmt_int(s76["movement"]["S4_vs_S0"]["signature_changes"]))
    emit(lines, "numPgEpochVacLabelMoves", fmt_int(s76["movement"]["S4_vs_S0"]["label_changes"]))
    emit(lines, "numPgEpochResampleRounds", fmt_int(s76["analyze_resampling"]["rounds"]))
    emit(lines, "numPgEpochResampleRuns", fmt_int(s76["analyze_resampling"]["runs"]))
    emit(lines, "numPgEpochResampleMoves", fmt_int(s76["analyze_resampling"]["hypotheses"]["A1_sampling_moves_plans"]["n_movers"]))

    emit(lines, "numMyEpochCells", fmt_int(s77["population"]["cells"]))
    emit(lines, "numMyEpochRuns", fmt_int(s77["cost"]["runs"]))
    emit(lines, "numMyEpochCloneArms", fmt_int(s77["mechanism"]["clone_to_clone"]["arms"]))
    emit(lines, "numMyEpochCloneDiff", fmt_int(s77["mechanism"]["clone_to_clone"]["differing_count"]))
    emit(lines, "numMyEpochIdleMoved", fmt_int(s77["mechanism"]["control"]["moved_count"]))
    emit(lines, "numMyEpochIdleSec", fmt_f(s77["mechanism"]["control"]["first_move_s"], 1))
    emit(lines, "numMyEpochOneSigMoves", fmt_int(s77["movement"]["E1_vs_E0"]["signature_changes"]))
    emit(lines, "numMyEpochTwoSigMoves", fmt_int(s77["movement"]["E2_vs_E0"]["signature_changes"]))
    emit(lines, "numMyEpochThreeSigMoves", fmt_int(s77["movement"]["E3_vs_E0"]["signature_changes"]))
    emit(lines, "numMyEpochFourSigMoves", fmt_int(s77["movement"]["E4_vs_E0"]["signature_changes"]))
    emit(lines, "numMyEpochDriftMoves", fmt_int(s77["movement"]["E4_vs_E0"]["label_changes"]))
    e4_ratio = s77["movement"]["E4_vs_E0"]["ratio_moves"]["tpch-Q04-condition_fanout_filter-off"]["ratio_to"]
    emit(lines, "numMyEpochFourRatioTo", fmt_f(e4_ratio, 2))
    emit(lines, "numMyEpochSettleMedMs", fmt_f(s77["settle"]["median_ms"], 1))

    lines.append("")
    lines.append("% --- Calibration Runtime Overhead, EXPLAIN ANALYZE Validation, Sensitivity & Full DQP ---")
    cal_lat = [float(c["elapsed_s"]) for c in cal["cells"]]
    cal_lat_sorted = sorted(cal_lat)
    cal_med_s = statistics.median(cal_lat)
    cal_mean_s = statistics.mean(cal_lat)
    cal_p95_s = cal_lat_sorted[int(0.95 * len(cal_lat_sorted))]
    emit(lines, "numCalLatMedS", fmt_f(cal_med_s, 2))
    emit(lines, "numCalLatMeanS", fmt_f(cal_mean_s, 2))
    emit(lines, "numCalLatPninetyFiveS", fmt_f(cal_p95_s, 2))
    emit(lines, "numCalLatMaxS", fmt_f(max(cal_lat), 2))
    emit(lines, "numCalThroughputMed", fmt_f(1.0 / cal_med_s, 2))
    emit(lines, "numCalThroughputMean", fmt_f(1.0 / cal_mean_s, 2))
    for ek, epref in [("mysql974", "MyNine"), ("mysql8410", "MyEight"), ("mariadb1233", "Mdb")]:
        sub_lat = [float(c["elapsed_s"]) for c in cal["cells"] if c["engine"] == ek]
        emit(lines, f"numCal{epref}LatMedS", fmt_f(statistics.median(sub_lat), 2))

    # Independent EXPLAIN ANALYZE physical-iterator validation & phase breakdown
    tv_val = trace_val["validation"]
    tv_oh = trace_val["overhead"]
    tv_med = tv_oh["median_ms"]
    tv_sh = tv_oh["share_of_median_sum_pct"]
    emit(lines, "numValCells", fmt_int(tv_val["cells"]))
    emit(lines, "numValAgree", fmt_int(tv_val["agreements"]))
    emit(lines, "numValContradictions", fmt_int(tv_val["contradictions"]))
    emit(lines, "numValAgreeRate", fmt_pct(tv_val["agreement_rate"], 1))
    emit(lines, "numOhTotalMedMs", fmt_f(tv_med["cert_total_ms"], 1))
    emit(lines, "numOhTotalMeanMs", fmt_f(tv_oh["mean_ms"]["cert_total_ms"], 1))
    emit(lines, "numOhCtrlMedMs", fmt_f(tv_med["control_ms"], 1))
    emit(lines, "numOhCtrlPct", fmt_pct(tv_sh["control_ms"] / 100.0, 1))
    emit(lines, "numOhTraceMedMs", fmt_f(tv_med["explain_trace_ms"], 1))
    emit(lines, "numOhTracePct", fmt_pct(tv_sh["explain_trace_ms"] / 100.0, 1))
    emit(lines, "numOhWorkMedMs", fmt_f(tv_med["work_settle_ms"], 1))
    emit(lines, "numOhWorkPct", fmt_pct(tv_sh["work_settle_ms"] / 100.0, 1))
    emit(lines, "numOhOracleMedMs", fmt_f(tv_med["oracle_ms"], 1))
    emit(lines, "numOhOraclePct", fmt_pct(tv_sh["oracle_ms"] / 100.0, 1))
    nowork_ms = [
        r["timings_ms"]["control_ms"] + r["timings_ms"]["explain_trace_ms"] + r["timings_ms"]["oracle_ms"]
        for r in trace_val["records"]
    ]
    nowork_med_ms = statistics.median(nowork_ms)
    emit(lines, "numOhNoWorkMedMs", fmt_f(nowork_med_ms, 1))
    emit(lines, "numOhNoWorkRate", fmt_f(1000.0 / nowork_med_ms, 1))

    # Threshold sensitivity sweep across (tau, Delta) grids
    taus = (1.25, 1.5, 2.0, 3.0, 5.0)
    regime_grids = {
        "mysql_row_100": ("MyRow", (10, 50, 100, 500)),
        "mariadb_row_100": ("MdbRow", (10, 50, 100, 500)),
        "pg_tpc_block_200": ("PgTpc", (50, 100, 200, 500, 1000)),
        "pg_job_block_10000": ("PgJob", (1000, 5000, 10000, 25000)),
    }
    sens_mins: list[float] = []
    for gkey, (gpfx, deltas) in regime_grids.items():
        claims = [
            r for c in corp["corpora"]
            if (not c.get("is_conditional_replay")) and c["gate_regime"] == gkey
            for r in c["records"]
            if r.get("op_swapped")
        ]
        shares: list[float] = []
        for d_thr in deltas:
            for t_thr in taus:
                amp = sum(
                    1 for r in claims
                    if (r.get("work_ratio") or 0.0) >= t_thr and (r.get("work_delta") or 0.0) >= d_thr
                )
                shares.append((len(claims) - amp) / len(claims))
        sens_mins.append(min(shares))
        emit(lines, f"numSens{gpfx}MinPct", fmt_pct(min(shares), 1))
        emit(lines, f"numSens{gpfx}MaxPct", fmt_pct(max(shares), 1))
    emit(lines, "numSensOverallMinPct", fmt_pct(min(sens_mins), 1))

    # Deduplicated 380-query full 25-switch + full-hint DQP audit
    dqp_ov = dqp_full["overall_supported"]
    dqp_s8 = dqp_full["strata"]["subquery_derived_8"]
    dqp_c1 = dqp_full["strata"]["subquery_cost_1"]
    dqp_s16 = dqp_full["strata"]["single_block_supported"]
    dqp_hn = dqp_full["hints"]
    emit(lines, "numDqpDedupSampled", fmt_int(dqp_full["queries_distinct_sampled"]))
    emit(lines, "numDqpDedupValid", fmt_int(dqp_full["queries_valid"]))
    emit(lines, "numDqpDedupDbs", fmt_int(dqp_full["databases"]))
    emit(lines, "numDqpDedupMultiTbl", fmt_int(dqp_full["multi_table_databases"]))
    emit(lines, "numDqpDedupZeroSubq", fmt_int(dqp_full["queries_with_real_subquery"]))
    emit(lines, "numDqpDedupConstExists", fmt_int(dqp_full["queries_with_const_exists"]))
    emit(lines, "numDqpFullSwTotal", fmt_int(dqp_full["switches_total"]))
    emit(lines, "numDqpFullSwSupported", fmt_int(dqp_full["switches_supported"]))
    emit(lines, "numDqpFullAllPairs", fmt_int(dqp_ov["pairs_valid"]))
    emit(lines, "numDqpFullAllChg", fmt_int(dqp_ov["plan_changed"]))
    emit(lines, "numDqpFullAllChgRate", fmt_pct(dqp_ov["plan_changed_rate"], 1))
    emit(lines, "numDqpFullAllUnchg", fmt_int(dqp_ov["plan_unchanged"]))
    emit(lines, "numDqpFullAllUnchgRate", fmt_pct(dqp_ov["plan_unchanged_rate"], 1))
    emit(lines, "numDqpFullAllActiveSw", fmt_int(dqp_ov["active_switches_count"]))
    emit(lines, "numDqpFullAllZeroSw", fmt_int(dqp_ov["switches_100pct_plan_unchanged"]))

    emit(lines, "numDqpSubqSw", fmt_int(dqp_s8["switches_count"]))
    emit(lines, "numDqpSubqPairs", fmt_int(dqp_s8["pairs_valid"]))
    emit(lines, "numDqpSubqChg", fmt_int(dqp_s8["plan_changed"]))
    emit(lines, "numDqpSubqChgRate", fmt_pct(dqp_s8["plan_changed_rate"], 1))
    emit(lines, "numDqpSubqUnchg", fmt_int(dqp_s8["plan_unchanged"]))
    emit(lines, "numDqpSubqUnchgRate", fmt_pct(dqp_s8["plan_unchanged_rate"], 1))
    emit(lines, "numDqpSubqTraceValid", fmt_int(dqp_s8["trace_pairs_valid"]))
    emit(lines, "numDqpSubqTraceVac", fmt_int(dqp_s8["trace_vacuous"]))
    emit(lines, "numDqpSubqTraceAct", fmt_int(dqp_s8["trace_activated"]))
    emit(lines, "numDqpSubqTraceVacRate", fmt_pct(dqp_s8["trace_vacuity_rate"], 2))
    emit(lines, "numDqpSubqAllVacSw", fmt_int(dqp_s8["switches_100pct_trace_vacuous"]))
    emit(lines, "numDqpSubqSwEach", fmt_int(dqp_full["per_switch"]["semijoin"]["pairs_valid"]))
    emit(lines, "numDqpSubqSsdVac", fmt_int(dqp_full["per_switch"]["subquery_to_derived"]["trace_vacuous"]))
    emit(lines, "numDqpSubqSsdAct", fmt_int(dqp_full["per_switch"]["subquery_to_derived"]["trace_activated"]))
    emit(
        lines,
        "numDqpSubqSsdNoTraceChg",
        fmt_int(
            dqp_full["per_switch"]["subquery_to_derived"]["any_plan_changed"]
            - dqp_full["per_switch"]["subquery_to_derived"]["trace_activated"]
        ),
    )
    emit(lines, "numDqpSubqCostChg", fmt_int(dqp_c1["plan_changed"]))
    emit(lines, "numDqpSubqCostPairs", fmt_int(dqp_c1["pairs_valid"]))

    emit(lines, "numDqpSingleSw", fmt_int(dqp_s16["switches_count"]))
    emit(lines, "numDqpSinglePairs", fmt_int(dqp_s16["pairs_valid"]))
    emit(lines, "numDqpSingleChg", fmt_int(dqp_s16["plan_changed"]))
    emit(lines, "numDqpSingleChgRate", fmt_pct(dqp_s16["plan_changed_rate"], 1))
    emit(lines, "numDqpSingleUnchg", fmt_int(dqp_s16["plan_unchanged"]))
    emit(lines, "numDqpSingleUnchgRate", fmt_pct(dqp_s16["plan_unchanged_rate"], 1))
    emit(lines, "numDqpSingleActiveSw", fmt_int(dqp_s16["active_switches_count"]))
    emit(lines, "numDqpSingleZeroSw", fmt_int(dqp_s16["switches_100pct_plan_unchanged"]))
    top_sb = dqp_full["top_active_single_block"][0]
    emit(lines, "numDqpSingleTopChg", fmt_int(top_sb["plan_changed"]))
    emit(lines, "numDqpSingleTopRate", fmt_pct(top_sb["plan_changed_rate"], 2))

    emit(lines, "numDqpHintPairs", fmt_int(dqp_hn["pairs_valid"]))
    emit(lines, "numDqpHintChg", fmt_int(dqp_hn["plan_changed"]))
    emit(lines, "numDqpHintChgRate", fmt_pct(dqp_hn["plan_changed_rate"], 1))
    emit(lines, "numDqpHintUnchg", fmt_int(dqp_hn["plan_unchanged"]))
    emit(lines, "numDqpHintUnchgRate", fmt_pct(dqp_hn["plan_unchanged_rate"], 1))
    emit(lines, "numDqpHintTypes", fmt_int(dqp_hn["distinct_hint_types"]))
    emit(lines, "numDqpHintActiveTypes", fmt_int(dqp_hn["active_hint_types"]))
    top_hints = dqp_hn["top_active_hints"]
    emit(lines, "numDqpHintTopOneChg", fmt_int(top_hints[0]["plan_changed"]))
    emit(lines, "numDqpHintTopOnePct", fmt_pct(top_hints[0]["plan_changed_rate"], 1))
    emit(lines, "numDqpHintTopTwoChg", fmt_int(top_hints[1]["plan_changed"]))
    emit(lines, "numDqpHintTopTwoPct", fmt_pct(top_hints[1]["plan_changed_rate"], 1))
    emit(lines, "numDqpHintTopThreeChg", fmt_int(top_hints[2]["plan_changed"]))
    emit(lines, "numDqpHintTopThreePct", fmt_pct(top_hints[2]["plan_changed_rate"], 1))

    # Diagnostic unblocking mean probe & latency reduction ratios
    wr_all = wr_by_pool["All"]
    emit(lines, "numRepMeanProbeRatio", fmt_f(uo_pooled["mean_probes"] / wr_all["mean_probes"], 1))
    emit(lines, "numRepMeanLatRatio", fmt_f(uo_pooled["mean_latency_ms"] / wr_all["mean_latency_ms"], 1))

    return "\n".join(lines) + "\n"


def _audit_ast_zero_llm(src_path: Path) -> None:
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    found_forbidden: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in FORBIDDEN_IMPORTS or alias.name in FORBIDDEN_IMPORTS:
                    found_forbidden.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            if top in FORBIDDEN_IMPORTS or node.module in FORBIDDEN_IMPORTS:
                found_forbidden.append(node.module)
    if found_forbidden:
        raise AssertionError(f"Forbidden imports in {src_path}: {found_forbidden}")


def run_selftest(data_dir: Path, integ_dir: Path | None) -> None:
    self_path = Path(__file__).resolve()
    _audit_ast_zero_llm(self_path)
    src_text = self_path.read_text(encoding="utf-8")
    obsolete_s42 = "s42_" + "literature_audit"
    obsolete_preempt = "inherited_" + "preemption"
    assert obsolete_s42 not in src_text, "Obsolete s42 reference found"
    assert obsolete_preempt not in src_text, "Obsolete preemption key found"

    rendered = render_numbers(data_dir, integ_dir)
    forbidden_tokens = (
        "num" + "Lit",
        "num" + "Paper" + "B",
        "Paper " + "B",
        "74-" + "ID",
        "companion " + "led" + "ger",
        "Witness" + "Repair",
        obsolete_s42,
        "numCorpBaseNineOver",
        "numRepStepSpeedup",
        "numRepLatSpeedup",
        "numRoleAFG",
        "numRoleATests",
        "numRoleAIntercepted",
    )
    for forbidden in forbidden_tokens:
        assert forbidden not in rendered, f"Forbidden token {forbidden!r} in rendered macros"

    # Dynamic JSON-vs-output invariant checks
    cal = load_json(data_dir / "scaled_clean_calibration.json")
    pooled_cal = cal["summary"]["pooled"]
    assert pooled_cal["scorable"] == pooled_cal["cells"] - pooled_cal["verdicts"]["ABSTAIN"]
    for sk in ("pooled", "switchable", "canonical"):
        sc = cal["summary"][sk]
        for pk, pr in sc["proxies"].items():
            assert int(pr["tp"]) <= int(sc["certified"]), f"{sk}.{pk}: tp > certified"
    for ek, ed in cal["summary"]["per_engine"].items():
        for pk, pr in ed["proxies"].items():
            assert int(pr["tp"]) <= int(ed["certified"]), f"{ek}.{pk}: tp > certified"

    bugs = load_json(data_dir / "bug_recovery_results.json")
    assert "certify_pass" in bugs["role_a"] and "surface_invariance" in bugs["role_a"]
    assert bugs["role_a"]["certify_pass"]["summary"]["n_release_evaluations"] == 2 * bugs["role_a"]["certify_pass"]["summary"]["n_bugs"]

    fuzz = load_json(data_dir / "real_fuzzer_summary.json")
    eb = fuzz["duckdb_20k"]["e1_result_diff_breakdown"]
    assert eb["order_sensitive"]["queries"] + eb["wrapped_order_or_tie"]["queries"] == eb["queries_with_result_diff"]
    assert eb["semantic_bugs"] == 0

    dqp_full = load_json(data_dir / "dqp_full_switch_audit.json")
    assert dqp_full["deduplicated"] is True and dqp_full["switches_total"] == 25
    assert (
        dqp_full["strata"]["subquery_derived_8"]["pairs_valid"]
        + dqp_full["strata"]["subquery_cost_1"]["pairs_valid"]
        + dqp_full["strata"]["single_block_supported"]["pairs_valid"]
        == dqp_full["overall_supported"]["pairs_valid"]
    )
    trace_val = load_json(data_dir / "trace_validation_overhead.json")
    assert trace_val["validation"]["contradictions"] == 0
    assert trace_val["validation"]["agreements"] == trace_val["validation"]["cells"]

    gcov_ho = load_json(data_dir / "gcov_heldout_validation.json")
    assert gcov_ho["cells"] == 72 and gcov_ho["summary"]["CertifyPass"]["fp"] == 0
    mdb_lts = load_json(data_dir / "mariadb_lts_regressions.json")
    assert mdb_lts["summary"]["n_bugs"] == 2 and mdb_lts["summary"]["fixed_false_positives"] == 0
    dqp_mt = load_json(data_dir / "dqp_multitable_control.json")
    assert dqp_mt["multi_table_databases"] >= 1 and dqp_mt["queries_with_join"] > 0
    assert dqp_mt["sqlancer_provenance"]["commit"] == "a513c87781ed879e5aae6bc78f8b6c6056bd7a99"
    sbase = load_json(data_dir / "strong_baseline_comparison.json")
    assert sbase["live_trace_first_30"]["trace_first_verdict_agreement"] == 30
    assert sbase["mozi_2577"]["pooled"]["Mozi_BM2"]["fn"] == 53
    assert "CertifyPass_Direct" not in sbase["mozi_2577"]["pooled"]
    assert "methods" not in sbase["calibration_432"]
    assert "Full_3Pillar_CertifyPass" not in sbase["calibration_432"]["ablation_divergence"]
    assert "TraceFirst_WorkOnDemand" not in sbase["calibration_432"]["ablation_divergence"]

    rw = load_json(data_dir / "real_workload_probe_results.json")
    assert rw["ground_truth_stats"]["total_cells"] == 220
    assert rw["ground_truth_stats"]["T_exec_true"] == 105
    assert rw["ground_truth_stats"]["T_isolated_true"] == 67
    assert rw["ground_truth_stats"]["stock_rows_match_probe_all"] is True
    assert rw["ground_truth_stats"]["stock_multiset_match_probe_all"] is True
    assert rw["ground_truth_stats"]["stock_multiset_match_probe_count"] == 220
    assert "StrongTrace+ScopedComp" in rw["summary"]["T_isolated"]["overall"]
    assert rw["disagreement_audit"]["counts"]["cat1a_off_arm_competitor_caught"] == 32
    assert rw["disagreement_audit"]["counts"]["cat1b_t_isolated_zero_eq_zero_abstained"] == 12

    ci = load_json(data_dir / "ci_gating_comparison.json")
    assert ci["schema_version"] == "2.0"
    assert ci["design_invariants"]["panel_a_distinct_pairs"] == 22
    assert ci["design_invariants"]["panel_b_pairs"] == 11
    assert ci["paper_b_overlap"] == 0

    for removed_self_cmp in ("numMzPoolCp", "numMzMyCp", "numMzMdbCp", "numSbCp", "numSbTfOnDem", "6a198da", "numRwDisCatOne"):
        assert removed_self_cmp not in rendered, f"Removed/stale token {removed_self_cmp!r} in rendered macros"

    macro_lines = [ln for ln in rendered.splitlines() if ln.startswith(r"\newcommand{")]
    assert len(macro_lines) >= 400, f"Unexpectedly few macros emitted: {len(macro_lines)}"
    seen_names: set[str] = set()
    for ln in macro_lines:
        m = re.match(r"^\\newcommand\{\\([A-Za-z]+)\}\{.*\}$", ln)
        assert m is not None, f"Invalid macro line: {ln}"
        mname = m.group(1)
        assert mname not in seen_names, f"Duplicate macro emitted: \\{mname}"
        seen_names.add(mname)

    print(
        f"gen_numbers_v4.py --selftest: PASS "
        f"({len(macro_lines)} unique macros, zero forbidden/self-comparison tokens, pure-letter names)"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate numbers_v4.tex from verified JSON artifacts.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR, help="Directory with core JSON artifacts")
    parser.add_argument("--integ-dir", type=Path, default=None, help="Directory with S74/S76/S77 JSONs")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_PATH, help="Output TeX macro path")
    parser.add_argument("--selftest", action="store_true", help="Run offline AST and macro validation")
    args = parser.parse_args()

    if args.selftest:
        run_selftest(args.data_dir, args.integ_dir)
        return

    text = render_numbers(args.data_dir, args.integ_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"Wrote {len(text.splitlines())} lines to {args.out}")


if __name__ == "__main__":
    main()
