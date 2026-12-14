#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Controlled multi-table SQLancer DQP ablation across all 25 optimizer switches + hints.

Replicates the deduplicated 25-switch + full-hint DQP audit from
``audit_dqp_full_switches.py`` on a patched copy of upstream ``sqlancer/sqlancer``
``main`` (commit ``a513c87781ed879e5aae6bc78f8b6c6056bd7a99``, whose ``pom.xml`` still
declares ``<version>2.0.0</version>``; distinct from the 2022 ``v2.0.0`` release tag
``77a5fd6b768d23e20a08b2dd603c724dcde54b87``, which lacks ``DQP``/``DQE``/``EET`` and
uses ``Randomly.smallNumber() + 1``) in a temporary build directory where the
``MySQLProvider.java`` table-count bound ``Randomly.getNotCachedInteger(1, 2)`` (which
pins upstream ``sqlancer/main`` to 1-table schemas) is relaxed to
``Randomly.getNotCachedInteger(2, 5)`` (yielding 2-4 tables per generated database) and
container-incompatible ``COMPRESSION`` clauses are pinned to ``'NONE'``.

Runs strictly against a brand-new ephemeral ``paper-a-sqlmt-*`` pinned
``mysql:9.7.1`` container and never touches any pre-existing container.
Zero LLM calls and zero forbidden network imports.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import audit_dqp_full_switches as adqp
import docker_pins

try:
    import pymysql
except Exception:  # pragma: no cover - --selftest runs offline
    pymysql = None

ARTIFACT_ROOT = _SCRIPTS_DIR.parent
REPO_ROOT = ARTIFACT_ROOT.parent.parent
SQLANCER_REPO = "https://github.com/sqlancer/sqlancer.git"
SQLANCER_COMMIT = "a513c87781ed879e5aae6bc78f8b6c6056bd7a99"
SQLANCER_PROVENANCE: dict[str, Any] = {
    "repository": SQLANCER_REPO,
    "branch": "main",
    "commit": SQLANCER_COMMIT,
    "commit_date": "2026-11-15T23:44:50+08:00",
    "commit_subject": "Merge pull request #1375 from VoltDB/upstream-voltdb-provider",
    "pom_xml_version": "2.0.0",
    "v2_0_0_release_tag_commit": "77a5fd6b768d23e20a08b2dd603c724dcde54b87",
    "v2_0_0_release_date": "2022-01-12",
    "version_disambiguation": (
        "Upstream sqlancer/sqlancer main (commit a513c87781ed879e5aae6bc78f8b6c6056bd7a99) "
        "still declares <version>2.0.0</version> in pom.xml (producing sqlancer-2.0.0.jar), "
        "which differs from the historical 2022-01-12 v2.0.0 release tag "
        "(77a5fd6b768d23e20a08b2dd603c724dcde54b87 / Maven Central com.sqlancer:sqlancer:2.0.0). "
        "The v2.0.0 tag lacks MySQL DQP/DQE/EET oracles and used Randomly.smallNumber() + 1; "
        "sqlancer/main at a513c877 includes DQP/DQE/EET and pins MySQLProvider.java:142 to "
        "Randomly.getNotCachedInteger(1, 2)."
    ),
}
UPSTREAM_SQLANCER_DIR = REPO_ROOT / "paper_a_v4_work" / "qpg_pilot" / "upstream" / "sqlancer-main"
DEFAULT_SQLANCER_DIR = (
    Path(os.environ["SQLANCER_DIR"]) if os.environ.get("SQLANCER_DIR") else UPSTREAM_SQLANCER_DIR
)
DEFAULT_OUT = ARTIFACT_ROOT / "data" / "dqp_multitable_control.json"
DEFAULT_WORK_OUT = REPO_ROOT / "paper_a_v4_work" / "data" / "dqp_multitable_control.json"

MYSQL_IMAGE = "mysql:9.7.1"
TARGET_DISTINCT_QUERIES = 300
MIN_DISTINCT_QUERIES = 200
PRIMARY_SEED = 424242
SECONDARY_SEED = 424243

CREATE_TABLE_RE = re.compile(r"^\s*CREATE\s+(?:TEMPORARY\s+)?TABLE\b", re.I)
JOIN_OR_MULTI_FROM_RE = re.compile(
    r"\b(?:INNER\s+JOIN|LEFT\s+(?:OUTER\s+)?JOIN|RIGHT\s+(?:OUTER\s+)?JOIN|CROSS\s+JOIN|STRAIGHT_JOIN|NATURAL\s+(?:LEFT\s+|RIGHT\s+)?JOIN)\b"
    r"|\bFROM\s+[`\"a-zA-Z0-9_]+\s*,\s*[`\"a-zA-Z0-9_]+",
    re.I,
)
META_STMT_RE = re.compile(
    r"\binformation_schema\b|\bperformance_schema\b|^\s*SHOW\s+",
    re.I,
)
FROM_DERIVED_RE = re.compile(
    r"\b(?:FROM|JOIN)\s*\(\s*SELECT\b|\bWITH\s+[`a-zA-Z0-9_]+\s+AS\s*\(",
    re.I,
)
SUBQ_CONSTRUCT_RE = re.compile(
    r"\bIN\s*\(\s*SELECT\b|\bNOT\s+IN\s*\(\s*SELECT\b|\bEXISTS\s*\(\s*SELECT\b|\(\s*SELECT\b",
    re.I,
)
FROM_ONLY_SUBQ_RE = re.compile(
    r"\b(?:FROM|JOIN)\s*\(\s*SELECT\b|\bWITH\s+[`a-zA-Z0-9_]+\s+AS\s*\(",
    re.I,
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def patch_sqlancer_tree(src_root: Path) -> dict[str, Any]:
    """Patch copied sqlancer-main sources in-place and return patch metadata."""
    prov_rel = Path("src/sqlancer/mysql/MySQLProvider.java")
    tbl_rel = Path("src/sqlancer/mysql/gen/MySQLTableGenerator.java")
    alt_rel = Path("src/sqlancer/mysql/gen/MySQLAlterTable.java")

    prov_path = src_root / prov_rel
    tbl_path = src_root / tbl_rel
    alt_path = src_root / alt_rel

    prov_orig = prov_path.read_text(encoding="utf-8")
    old_bound = "Randomly.getNotCachedInteger(1, 2)"
    new_bound = "Randomly.getNotCachedInteger(2, 5)"
    if prov_orig.count(old_bound) != 1:
        raise RuntimeError(f"Expected 1 occurrence of {old_bound!r} in {prov_path}")
    prov_new = prov_orig.replace(old_bound, new_bound, 1)
    prov_path.write_text(prov_new, encoding="utf-8")

    comp_old = (
        "            case COMPRESSION:\n"
        '                sb.append("COMPRESSION = \'");\n'
        '                sb.append(Randomly.fromOptions("ZLIB", "LZ4", "NONE"));'
    )
    comp_new = (
        "            case COMPRESSION:\n"
        '                sb.append("COMPRESSION = \'");\n'
        '                sb.append("NONE");'
    )
    tbl_orig = tbl_path.read_text(encoding="utf-8")
    if tbl_orig.count(comp_old) != 1:
        raise RuntimeError(f"Expected 1 COMPRESSION block in {tbl_path}")
    tbl_new = tbl_orig.replace(comp_old, comp_new, 1)
    tbl_path.write_text(tbl_new, encoding="utf-8")

    alt_old = (
        "            case COMPRESSION:\n"
        '                sb.append("COMPRESSION ");\n'
        '                sb.append("\'");\n'
        '                sb.append(Randomly.fromOptions("ZLIB", "LZ4", "NONE"));'
    )
    alt_new = (
        "            case COMPRESSION:\n"
        '                sb.append("COMPRESSION ");\n'
        '                sb.append("\'");\n'
        '                sb.append("NONE");'
    )
    alt_orig = alt_path.read_text(encoding="utf-8")
    if alt_orig.count(alt_old) != 1:
        raise RuntimeError(f"Expected 1 COMPRESSION block in {alt_path}")
    alt_new_txt = alt_orig.replace(alt_old, alt_new, 1)
    alt_path.write_text(alt_new_txt, encoding="utf-8")

    return {
        "patches": [
            {
                "file": str(prov_rel),
                "line": 142,
                "from": old_bound,
                "to": new_bound,
                "sha256_before": _sha256_text(prov_orig),
                "sha256_after": _sha256_text(prov_new),
            },
            {
                "file": str(tbl_rel),
                "line": 196,
                "from": 'Randomly.fromOptions("ZLIB", "LZ4", "NONE")',
                "to": '"NONE"',
                "sha256_before": _sha256_text(tbl_orig),
                "sha256_after": _sha256_text(tbl_new),
            },
            {
                "file": str(alt_rel),
                "line": 96,
                "from": 'Randomly.fromOptions("ZLIB", "LZ4", "NONE")',
                "to": '"NONE"',
                "sha256_before": _sha256_text(alt_orig),
                "sha256_after": _sha256_text(alt_new_txt),
            },
        ]
    }


def build_patched_sqlancer(
    tmp_dir: Path, sqlancer_dir: Path = DEFAULT_SQLANCER_DIR
) -> tuple[Path, dict[str, Any]]:
    """Copy upstream sqlancer source to tmp_dir, patch, and compile shaded jar."""
    if not sqlancer_dir.is_dir():
        raise FileNotFoundError(
            f"Missing upstream sqlancer checkout at {sqlancer_dir}. "
            f"Pass --sqlancer-dir or set SQLANCER_DIR after cloning:\n"
            f"  git clone https://github.com/sqlancer/sqlancer.git && "
            f"git -C sqlancer checkout {SQLANCER_COMMIT}"
        )
    work_src = tmp_dir / "sqlancer-mt-src"
    shutil.copytree(
        sqlancer_dir,
        work_src,
        ignore=shutil.ignore_patterns("target", ".git", "logs"),
    )
    meta = patch_sqlancer_tree(work_src)

    cmd_off = ["mvn", "-o", "-q", "package", "-DskipTests"]
    res = subprocess.run(cmd_off, cwd=work_src, capture_output=True, text=True)
    used_offline = True
    if res.returncode != 0:
        used_offline = False
        res = subprocess.run(
            ["mvn", "-q", "package", "-DskipTests"],
            cwd=work_src, capture_output=True, text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Maven build failed:\nSTDOUT:\n{res.stdout[-1500:]}\nSTDERR:\n{res.stderr[-1500:]}"
            )

    jars = [
        p for p in (work_src / "target").glob("*.jar")
        if not p.name.startswith("original-")
        and "sources" not in p.name
        and "javadoc" not in p.name
    ]
    if not jars:
        raise RuntimeError(f"No built shaded jar found in {work_src / 'target'}")
    jar_path = max(jars, key=lambda p: p.stat().st_size)
    meta["maven_offline"] = used_offline
    meta["jar_name"] = jar_path.name
    return jar_path, meta


def start_mt_mysql_container(image: str = MYSQL_IMAGE, timeout_s: int = 90) -> tuple[str, int]:
    """Boot a fresh ephemeral paper-a-sqlmt-* pinned MySQL 9.7.1 container."""
    run_image = docker_pins.resolve_image(image)
    cname = f"paper-a-sqlmt-mysql971-{os.getpid()}"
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
                cur.execute("CREATE USER IF NOT EXISTS 'sqlancer'@'%' IDENTIFIED BY 'sqlancer'")
                cur.execute("GRANT ALL PRIVILEGES ON *.* TO 'sqlancer'@'%' WITH GRANT OPTION")
                cur.execute("FLUSH PRIVILEGES")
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


def run_sqlancer_dqp(
    jar_path: Path,
    run_dir: Path,
    port: int,
    seed: int,
    db_prefix: str,
    timeout_seconds: int = 90,
    num_queries: int = 15,
) -> dict[str, Any]:
    """Execute patched SQLancer DQP against the ephemeral container and return log metadata."""
    run_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "java", "-jar", str(jar_path),
        "--username", "sqlancer",
        "--password", "sqlancer",
        "--host", "127.0.0.1",
        "--port", str(port),
        "--num-threads", "8",
        "--max-generated-databases", "1",
        "--max-num-inserts", "6",
        "--timeout-seconds", str(timeout_seconds),
        "--random-seed", str(seed),
        "--num-queries", str(num_queries),
        "--num-tries", "10000",
        "--log-each-select", "true",
        "--log-execution-time", "false",
        "--print-progress-information", "false",
        "--database-prefix", db_prefix,
        "mysql",
        "--oracle", "DQP",
    ]
    t0 = time.monotonic()
    res = subprocess.run(cmd, cwd=run_dir, capture_output=True, text=True, timeout=timeout_seconds + 60)
    elapsed = time.monotonic() - t0
    log_dir = run_dir / "logs" / "mysql"
    logs = sorted(log_dir.glob("*-cur.log")) if log_dir.is_dir() else []
    return {
        "seed": seed,
        "db_prefix": db_prefix,
        "timeout_seconds": timeout_seconds,
        "num_queries": num_queries,
        "returncode": res.returncode,
        "elapsed_s": round(elapsed, 2),
        "log_count": len(logs),
        "log_paths": logs,
        "stderr_tail": (res.stderr or "")[-600:],
    }


def classify_query_features(sql: str) -> dict[str, bool]:
    has_join = bool(JOIN_OR_MULTI_FROM_RE.search(sql))
    has_from_derived = bool(FROM_ONLY_SUBQ_RE.search(sql))
    has_subq = bool(SUBQ_CONSTRUCT_RE.search(sql))
    has_const_ex = adqp.has_const_exists(sql)
    has_real_subq = adqp.has_real_table_subquery(sql)
    return {
        "has_join_or_multitable": has_join,
        "has_from_derived": has_from_derived,
        "has_subquery_construct": has_subq,
        "has_const_exists": has_const_ex,
        "has_real_subquery": has_real_subq,
    }


def collect_multitable_corpus(
    log_paths: list[Path], limit_distinct: int = TARGET_DISTINCT_QUERIES
) -> dict[str, Any]:
    """Parse generated DQP logs, record schema multiplicity, and extract distinct SELECT bundles."""
    seen_global: set[str] = set()
    db_bundles: list[dict[str, Any]] = []
    tables_per_db: list[int] = []
    total_distinct = 0
    raw_stmts_total = 0

    for idx, lp in enumerate(log_paths):
        text = lp.read_text(encoding="utf-8", errors="replace")
        raw_stmts = adqp.parse_log_text(text)
        raw_stmts_total += len(raw_stmts)
        cleaned = [s for s in raw_stmts if not META_STMT_RE.search(s)]
        setup_stmts, q_bundles = adqp.collect_distinct_queries_with_hints(cleaned, limit_distinct)

        n_tables = sum(1 for s in setup_stmts if CREATE_TABLE_RE.match(s))
        tables_per_db.append(n_tables)
        if n_tables < 2:
            continue

        kept_bundles: list[tuple[str, list[str]]] = []
        for base_sql, hints in q_bundles:
            if base_sql in seen_global:
                continue
            if total_distinct >= limit_distinct:
                break
            seen_global.add(base_sql)
            kept_bundles.append((base_sql, hints))
            total_distinct += 1

        if kept_bundles:
            db_bundles.append({
                "db_name": f"mtdqp_replay_{idx}",
                "source_log": lp.name,
                "table_count": n_tables,
                "setup_stmts": setup_stmts,
                "bundles": kept_bundles,
            })
        if total_distinct >= limit_distinct:
            break

    return {
        "total_logs_parsed": len(tables_per_db),
        "raw_stmts_total": raw_stmts_total,
        "tables_per_db": tables_per_db,
        "multi_table_databases": sum(1 for n in tables_per_db if n >= 2),
        "min_tables_per_db": min(tables_per_db) if tables_per_db else 0,
        "median_tables_per_db": round(statistics.median(tables_per_db), 2) if tables_per_db else 0.0,
        "max_tables_per_db": max(tables_per_db) if tables_per_db else 0,
        "distinct_queries_collected": total_distinct,
        "db_bundles": db_bundles,
    }


def _extract_hint_name(hint_sql: str) -> str:
    m = re.search(r"/\*\+\s*([A-Z_]+)\s*\(", hint_sql)
    if m:
        return m.group(1)
    m2 = re.search(r"/\*\+\s*([A-Z_]+)\s*\*/", hint_sql)
    return m2.group(1) if m2 else "OTHER_HINT"


def run_live_audit(sqlancer_dir: Path = DEFAULT_SQLANCER_DIR) -> dict[str, Any]:
    if pymysql is None:
        raise RuntimeError("pymysql is required for --run")

    t_start = time.monotonic()
    cname = ""
    with tempfile.TemporaryDirectory(prefix="sqlancer_mt_") as tmp:
        tmp_path = Path(tmp)
        jar_path, patch_meta = build_patched_sqlancer(tmp_path, sqlancer_dir=sqlancer_dir)
        print(f"Built patched SQLancer jar: {jar_path.name} (offline={patch_meta['maven_offline']})")

        cname, port = start_mt_mysql_container()
        try:
            # Generate multi-table DQP logs with deterministic seed(s)
            run1 = run_sqlancer_dqp(
                jar_path, tmp_path / "run_seed1", port,
                seed=PRIMARY_SEED, db_prefix="mtdqpa", timeout_seconds=75, num_queries=15,
            )
            print(
                f"SQLancer seed {PRIMARY_SEED}: elapsed={run1['elapsed_s']}s, "
                f"logs={run1['log_count']}, rc={run1['returncode']}",
                flush=True,
            )
            log_paths = list(run1["log_paths"])
            corpus = collect_multitable_corpus(log_paths, limit_distinct=TARGET_DISTINCT_QUERIES)

            if corpus["distinct_queries_collected"] < MIN_DISTINCT_QUERIES:
                run2 = run_sqlancer_dqp(
                    jar_path, tmp_path / "run_seed2", port,
                    seed=SECONDARY_SEED, db_prefix="mtdqpb", timeout_seconds=75, num_queries=20,
                )
                print(
                    f"SQLancer seed {SECONDARY_SEED}: elapsed={run2['elapsed_s']}s, "
                    f"logs={run2['log_count']}, rc={run2['returncode']}",
                    flush=True,
                )
                log_paths.extend(run2["log_paths"])
                corpus = collect_multitable_corpus(log_paths, limit_distinct=TARGET_DISTINCT_QUERIES)
                runs_info = [
                    {k: v for k, v in run1.items() if k != "log_paths"},
                    {k: v for k, v in run2.items() if k != "log_paths"},
                ]
            else:
                runs_info = [{k: v for k, v in run1.items() if k != "log_paths"}]

            print(
                f"Collected {corpus['distinct_queries_collected']} distinct queries across "
                f"{corpus['total_logs_parsed']} DBs "
                f"({corpus['multi_table_databases']}/{corpus['total_logs_parsed']} multi-table, "
                f"tables/db min={corpus['min_tables_per_db']}, med={corpus['median_tables_per_db']}, max={corpus['max_tables_per_db']})",
                flush=True,
            )

            # Now replay collected distinct queries + hints cleanly against fresh DBs on the same ephemeral MySQL 9.7.1
            conn = pymysql.connect(
                host="127.0.0.1", port=port, user="root", password="",
                charset="utf8mb4", autocommit=True,
            )
            with conn.cursor() as cur:
                cur.execute("SELECT @@optimizer_switch")
                base_sw_str = cur.fetchone()[0]
                base_sw_map = adqp.parse_optimizer_switch(base_sw_str)

                supported_switches = [sw for sw in adqp.ALL_DQP_SWITCHES_25 if sw in base_sw_map]
                unsupported_switches = [sw for sw in adqp.ALL_DQP_SWITCHES_25 if sw not in base_sw_map]

                per_switch: dict[str, dict[str, Any]] = {}
                for sw in supported_switches:
                    def_val = base_sw_map[sw]
                    flip_val = "off" if def_val == "on" else "on"
                    stratum = (
                        "subquery_derived_8"
                        if sw in adqp.SUBQUERY_DERIVED_8
                        else ("subquery_cost_1" if sw in adqp.SUBQUERY_COST_1 else "single_block_16")
                    )
                    per_switch[sw] = {
                        "switch": sw,
                        "stratum": stratum,
                        "supported": True,
                        "default_val": def_val,
                        "flipped_val": flip_val,
                        "pairs_attempted": 0,
                        "pairs_excluded": 0,
                        "pairs_valid": 0,
                        "trad_plan_changed": 0,
                        "tree_plan_changed": 0,
                        "any_plan_changed": 0,
                        "plan_unchanged": 0,
                        "result_diffs": 0,
                        "trace_pairs_valid": 0,
                        "trace_activated": 0,
                        "trace_considered_only": 0,
                        "trace_vacuous": 0,
                    }

                per_hint: dict[str, dict[str, int]] = {}
                hint_pairs_attempted = 0
                hint_pairs_valid = 0
                hint_pairs_excluded = 0
                hint_trad_changed = 0
                hint_tree_changed = 0
                hint_any_changed = 0
                hint_result_diffs = 0

                feat_counts = {
                    "queries_valid": 0,
                    "queries_excluded": 0,
                    "queries_with_join": 0,
                    "queries_with_from_derived": 0,
                    "queries_with_subquery_construct": 0,
                    "queries_with_const_exists": 0,
                    "queries_with_real_subquery": 0,
                    "setup_stmt_errors": 0,
                }

                for db_item in corpus["db_bundles"]:
                    r_db = db_item["db_name"]
                    cur.execute(f"DROP DATABASE IF EXISTS {r_db}")
                    cur.execute(f"CREATE DATABASE {r_db}")
                    cur.execute(f"USE {r_db}")
                    cur.execute(f"SET SESSION optimizer_switch='{base_sw_str}'")

                    for st in db_item["setup_stmts"]:
                        try:
                            cur.execute(st)
                        except Exception:
                            feat_counts["setup_stmt_errors"] += 1

                    cur.execute("SHOW TABLES")
                    created_tables = cur.fetchall()
                    if len(created_tables) < 2:
                        continue

                    for base_sql, hint_list in db_item["bundles"]:
                        cur.execute(f"SET SESSION optimizer_switch='{base_sw_str}'")
                        base_arm = adqp.run_single_arm(
                            cur, base_sql, want_trace=True, exec_query=True
                        )
                        if not base_arm.get("ok"):
                            feat_counts["queries_excluded"] += 1
                            continue

                        feat_counts["queries_valid"] += 1
                        feats = classify_query_features(base_sql)
                        if feats["has_join_or_multitable"]:
                            feat_counts["queries_with_join"] += 1
                        if feats["has_from_derived"]:
                            feat_counts["queries_with_from_derived"] += 1
                        if feats["has_subquery_construct"]:
                            feat_counts["queries_with_subquery_construct"] += 1
                        if feats["has_const_exists"]:
                            feat_counts["queries_with_const_exists"] += 1
                        if feats["has_real_subquery"]:
                            feat_counts["queries_with_real_subquery"] += 1

                        # Replay all 25 optimizer switches cleanly
                        for sw in supported_switches:
                            ps = per_switch[sw]
                            ps["pairs_attempted"] += 1
                            cur.execute(f"SET SESSION optimizer_switch='{sw}={ps['flipped_val']}'")
                            want_tr = sw in adqp.SUBQUERY_DERIVED_8
                            alt_arm = adqp.run_single_arm(
                                cur, base_sql, want_trace=want_tr, exec_query=True
                            )
                            cur.execute(f"SET SESSION optimizer_switch='{base_sw_str}'")

                            if not alt_arm.get("ok"):
                                ps["pairs_excluded"] += 1
                                continue
                            ps["pairs_valid"] += 1

                            trad_diff = base_arm["trad"] != alt_arm["trad"]
                            tree_diff = base_arm["tree"] != alt_arm["tree"]
                            # Primary MySQL DQP/EXPLAIN comparator is TRADITIONAL plan; record both
                            if trad_diff:
                                ps["trad_plan_changed"] += 1
                            if tree_diff:
                                ps["tree_plan_changed"] += 1
                            if trad_diff or tree_diff:
                                ps["any_plan_changed"] += 1
                            else:
                                ps["plan_unchanged"] += 1
                            if base_arm.get("res_hash") != alt_arm.get("res_hash"):
                                ps["result_diffs"] += 1

                            if want_tr and base_arm.get("trace_status") == "OK" and alt_arm.get("trace_status") == "OK":
                                ps["trace_pairs_valid"] += 1
                                on_arm = base_arm if ps["default_val"] == "on" else alt_arm
                                off_arm = alt_arm if ps["default_val"] == "on" else base_arm
                                on_cls = adqp.detect_switch_trace(sw, on_arm["sig"])
                                off_cls = adqp.detect_switch_trace(sw, off_arm["sig"])
                                if on_cls == "TRACE_APPLIED" and off_cls != "TRACE_APPLIED":
                                    ps["trace_activated"] += 1
                                elif on_cls in ("TRACE_APPLIED", "TRACE_REJECTED"):
                                    ps["trace_considered_only"] += 1
                                    ps["trace_vacuous"] += 1
                                else:
                                    ps["trace_vacuous"] += 1

                        # Replay all hint variants
                        for hsql in hint_list:
                            hname = adqp.extract_hint_token(hsql)
                            hb = per_hint.setdefault(
                                hname,
                                {
                                    "pairs_attempted": 0,
                                    "pairs_excluded": 0,
                                    "pairs_valid": 0,
                                    "plan_changed": 0,
                                    "trad_plan_changed": 0,
                                    "tree_plan_changed": 0,
                                    "plan_unchanged": 0,
                                    "result_diffs": 0,
                                },
                            )
                            hint_pairs_attempted += 1
                            hb["pairs_attempted"] += 1
                            halt = adqp.run_single_arm(cur, hsql, want_trace=False, exec_query=True)
                            if not halt.get("ok"):
                                hint_pairs_excluded += 1
                                hb["pairs_excluded"] += 1
                                continue
                            hint_pairs_valid += 1
                            hb["pairs_valid"] += 1
                            htrad = base_arm["trad"] != halt["trad"]
                            htree = base_arm["tree"] != halt["tree"]
                            if htrad:
                                hint_trad_changed += 1
                                hb["trad_plan_changed"] += 1
                                hb["plan_changed"] += 1
                            else:
                                hb["plan_unchanged"] += 1
                            if htree:
                                hint_tree_changed += 1
                                hb["tree_plan_changed"] += 1
                            if htrad or htree:
                                hint_any_changed += 1
                            if base_arm.get("res_hash") != halt.get("res_hash"):
                                hint_result_diffs += 1
                                hb["result_diffs"] += 1

            conn.close()
        finally:
            stop_container(cname)

    for ps in per_switch.values():
        pv = max(1, ps["pairs_valid"])
        ps["plan_changed_rate"] = round(ps["trad_plan_changed"] / pv, 4)
        ps["plan_unchanged_rate"] = round(ps["plan_unchanged"] / pv, 4)

    sub8 = [sw for sw in adqp.SUBQUERY_DERIVED_8 if sw in per_switch]
    subc1 = [sw for sw in adqp.SUBQUERY_COST_1 if sw in per_switch]
    sb16 = [sw for sw in adqp.SINGLE_BLOCK_16 if sw in per_switch]

    strata = {
        "subquery_derived_8": adqp.stratum_summary(sub8, per_switch, include_trace=True),
        "subquery_cost_1": adqp.stratum_summary(subc1, per_switch, include_trace=False),
        "single_block_supported": adqp.stratum_summary(sb16, per_switch, include_trace=False),
    }
    overall = adqp.stratum_summary(supported_switches, per_switch, include_trace=False)

    top_single = sorted(
        [
            {
                "switch": sw,
                "pairs_valid": per_switch[sw]["pairs_valid"],
                "plan_changed": per_switch[sw]["trad_plan_changed"],
                "plan_changed_rate": per_switch[sw]["plan_changed_rate"],
                "trad_plan_changed": per_switch[sw]["trad_plan_changed"],
                "tree_plan_changed": per_switch[sw]["tree_plan_changed"],
            }
            for sw in sb16
        ],
        key=lambda x: (-x["plan_changed"], x["switch"]),
    )
    top_hints = sorted(
        [
            {
                "hint": h,
                "pairs_valid": d["pairs_valid"],
                "plan_changed": d["trad_plan_changed"],
                "plan_changed_rate": round(d["trad_plan_changed"] / max(1, d["pairs_valid"]), 4),
            }
            for h, d in per_hint.items()
        ],
        key=lambda x: (-x["plan_changed"], x["hint"]),
    )
    active_hint_types = sum(1 for d in per_hint.values() if d["trad_plan_changed"] > 0)

    return {
        "schema_version": 1,
        "zero_llm": True,
        "engine": MYSQL_IMAGE,
        "engine_digest": docker_pins.pinned_digest_for(MYSQL_IMAGE),
        "control_type": "patched_sqlancer_multitable_dqp",
        "sqlancer_provenance": SQLANCER_PROVENANCE,
        "patch_metadata": patch_meta,
        "sqlancer_runs": runs_info,
        "databases": corpus["total_logs_parsed"],
        "multi_table_databases": corpus["multi_table_databases"],
        "tables_per_db": {
            "min": corpus["min_tables_per_db"],
            "median": corpus["median_tables_per_db"],
            "max": corpus["max_tables_per_db"],
            "counts": corpus["tables_per_db"],
        },
        "queries_distinct_sampled": corpus["distinct_queries_collected"],
        "queries_valid": feat_counts["queries_valid"],
        "queries_excluded": feat_counts["queries_excluded"],
        "queries_with_join": feat_counts["queries_with_join"],
        "queries_with_join_rate": round(
            feat_counts["queries_with_join"] / max(1, feat_counts["queries_valid"]), 4
        ),
        "queries_with_from_derived": feat_counts["queries_with_from_derived"],
        "queries_with_subquery_construct": feat_counts["queries_with_subquery_construct"],
        "queries_with_const_exists": feat_counts["queries_with_const_exists"],
        "queries_with_real_subquery": feat_counts["queries_with_real_subquery"],
        "setup_stmt_errors": feat_counts["setup_stmt_errors"],
        "switches_total": len(adqp.ALL_DQP_SWITCHES_25),
        "switches_supported": len(supported_switches),
        "switches_unsupported": unsupported_switches,
        "overall_supported": overall,
        "strata": strata,
        "per_switch": per_switch,
        "top_active_single_block": top_single,
        "hints": {
            "distinct_hint_types": len(per_hint),
            "active_hint_types": active_hint_types,
            "pairs_attempted": hint_pairs_attempted,
            "pairs_valid": hint_pairs_valid,
            "pairs_excluded": hint_pairs_excluded,
            "trad_plan_changed": hint_trad_changed,
            "tree_plan_changed": hint_tree_changed,
            "any_plan_changed": hint_any_changed,
            "plan_changed_rate": round(hint_trad_changed / max(1, hint_pairs_valid), 4),
            "result_diffs": hint_result_diffs,
            "top_hints": top_hints[:12],
            "per_hint": per_hint,
        },
        "runtime_seconds": round(time.monotonic() - t_start, 2),
    }


def run_selftest() -> None:
    """Offline checks for feature classifier, patcher target checks, and JSON parity."""
    assert JOIN_OR_MULTI_FROM_RE.search("SELECT t0.c0 FROM t0 INNER JOIN t1 ON t0.c0 = t1.c0")
    assert not JOIN_OR_MULTI_FROM_RE.search("SELECT t0.c0 FROM t0 WHERE t0.c0 > 1")
    f_join = classify_query_features("SELECT t0.c0 FROM t0 LEFT JOIN t1 ON t0.c0 = t1.c0 WHERE EXISTS (SELECT 1 WHERE TRUE)")
    assert f_join["has_join_or_multitable"] and f_join["has_const_exists"] and not f_join["has_real_subquery"]
    assert not classify_query_features("SELECT * FROM (SELECT 1) d")["has_real_subquery"]

    assert SQLANCER_COMMIT == "a513c87781ed879e5aae6bc78f8b6c6056bd7a99"
    assert SQLANCER_PROVENANCE["commit"] == SQLANCER_COMMIT
    assert SQLANCER_PROVENANCE["v2_0_0_release_tag_commit"] == "77a5fd6b768d23e20a08b2dd603c724dcde54b87"

    if DEFAULT_SQLANCER_DIR.is_dir():
        prov = (DEFAULT_SQLANCER_DIR / "src/sqlancer/mysql/MySQLProvider.java").read_text(encoding="utf-8")
        assert prov.count("Randomly.getNotCachedInteger(1, 2)") == 1

    if DEFAULT_OUT.exists():
        art = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
        assert art.get("zero_llm") is True
        assert art.get("sqlancer_provenance", {}).get("commit") == SQLANCER_COMMIT
        assert art["switches_supported"] == 25
        assert art["multi_table_databases"] >= 1
        assert art["queries_valid"] >= MIN_DISTINCT_QUERIES
        assert art["queries_with_join"] > 0
        if DEFAULT_WORK_OUT.exists():
            wrk = json.loads(DEFAULT_WORK_OUT.read_text(encoding="utf-8"))
            assert art == wrk, f"Parity mismatch between {DEFAULT_OUT} and {DEFAULT_WORK_OUT}"

    print("audit_dqp_multitable_control.py --selftest: PASS")


def main() -> None:
    parser = argparse.ArgumentParser(description="Patched multi-table SQLancer DQP 25-switch + hint control.")
    parser.add_argument("--selftest", action="store_true", help="Run offline checks")
    parser.add_argument("--run", action="store_true", help="Build patched SQLancer and run live audit")
    parser.add_argument(
        "--sqlancer-dir",
        type=Path,
        default=DEFAULT_SQLANCER_DIR,
        help=f"Path to upstream sqlancer checkout at commit {SQLANCER_COMMIT} (or SQLANCER_DIR)",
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

    report = run_live_audit(sqlancer_dir=args.sqlancer_dir)
    payload = json.dumps(report, indent=2, sort_keys=True) + "\n"
    for dest in (args.out, args.work_out):
        if dest is not None and (dest != DEFAULT_WORK_OUT or DEFAULT_WORK_OUT.parent.exists()):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            print(f"Wrote {dest}")
    print("=== MULTI-TABLE SQLANCER CONTROL SUMMARY ===")
    print(json.dumps({
        "databases": report["databases"],
        "multi_table_databases": report["multi_table_databases"],
        "queries_valid": report["queries_valid"],
        "queries_with_join": report["queries_with_join"],
        "queries_with_real_subquery": report["queries_with_real_subquery"],
        "overall_supported": {
            "pairs_valid": report["overall_supported"]["pairs_valid"],
            "plan_changed": report["overall_supported"]["plan_changed"],
            "plan_unchanged_rate": report["overall_supported"]["plan_unchanged_rate"],
            "active_switches_count": report["overall_supported"]["active_switches_count"],
        },
        "strata": {
            k: {
                sk: sv
                for sk, sv in v.items()
                if sk in ("switches_count", "active_switches_count", "pairs_valid", "plan_changed", "plan_unchanged_rate", "trace_activated", "trace_vacuity_rate")
            }
            for k, v in report["strata"].items()
        },
        "hints": {
            "pairs_valid": report["hints"]["pairs_valid"],
            "trad_plan_changed": report["hints"]["trad_plan_changed"],
            "plan_changed_rate": report["hints"]["plan_changed_rate"],
            "active_hint_types": report["hints"]["active_hint_types"],
        },
    }, indent=2))


if __name__ == "__main__":
    main()
