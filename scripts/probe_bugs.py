#!/usr/bin/env python3
"""Deterministic live probe of third-party optimizer bugs across ephemeral containers.

No LLM calls. Uses only docker exec + stock mysql/mariadb client on ephemeral
``paper-a-probe-*`` containers with throwaway DB ``paper_a_s1_bugs``.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import time
import uuid

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
import docker_pins

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
DB = "paper_a_s1_bugs"
RUN_ID = uuid.uuid4().hex[:8]

MYSQL_VERSIONS = (
    "8.0.22", "8.0.23", "8.0.26", "8.0.27", "8.0.28", "8.0.29", "8.0.30",
    "8.0.31", "8.0.32", "8.4.10", "9.0.0", "9.1.0", "9.2.0", "9.3.0",
    "9.4.0", "9.5.0", "9.6.0", "9.7.0", "9.7.1", "9.7.4", "26.7.0", "26.10.0",
)
IMAGE_MAP = {("mysql", v): f"mysql:{v}" for v in MYSQL_VERSIONS}
IMAGE_MAP[("mysql", "8.4.13")] = "mysql:8.4"
IMAGE_MAP[("mysql", "9.7.2")] = "mysql:9.7"
IMAGE_MAP[("mariadb", "12.3.2")] = "mariadb:12.3.2"
IMAGE_MAP[("mariadb", "12.3.3")] = "mariadb:12.3.3"

ACTIVE_CONTAINERS = {}


def image_for(engine, version):
    key = (engine, version)
    if key not in IMAGE_MAP:
        raise KeyError("no Docker image mapped for %s %s" % (engine, version))
    return IMAGE_MAP[key]


def ephemeral_container_name(engine, version, run_id=RUN_ID):
    eng_slug = "mdb" if engine == "mariadb" else re.sub(r"[^a-zA-Z0-9]", "", engine)
    ver_slug = re.sub(r"[^a-zA-Z0-9]", "", version)
    return "paper-a-probe-%s-%s-%s" % (eng_slug, ver_slug, run_id)


def _client_bin(engine):
    return "mariadb" if engine == "mariadb" else "mysql"


def ensure_container(engine, version, timeout=90):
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
        raise RuntimeError("failed to start %s (%s): %s" % (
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


def cleanup_containers():
    removed = {}
    for (engine, _version), cname in list(ACTIVE_CONTAINERS.items()):
        client = _client_bin(engine)
        subprocess.run(
            ["docker", "exec", "-i", cname, client, "-uroot", "--batch", "--force"],
            input=_build_probe_cleanup_sql(),
            capture_output=True, text=True, timeout=30,
        )
        rm = subprocess.run(["docker", "rm", "-fv", cname], capture_output=True, text=True)
        removed[cname] = rm.returncode == 0
    ACTIVE_CONTAINERS.clear()
    return removed


def run_script(engine, version, sql):
    cname = ensure_container(engine, version)
    client = _client_bin(engine)
    cmd = ["docker", "exec", "-i", cname, client, "-uroot", "--batch", "--raw", "--force"]
    p = subprocess.run(cmd, input=sql, capture_output=True, text=True, timeout=180)
    err = "\n".join(
        l for l in p.stderr.splitlines()
        if "Using a password" not in l and "Warning" not in l
    )
    return p.stdout, err


def parse_rows(out):
    rows = []
    for line in out.splitlines():
        if not line.strip() and not rows:
            continue
        rows.append(tuple(line.split("\t")))
    return rows


def _build_probe_setup_sql(b):
    setup = "\n".join(b["setup"])
    return (
        "DROP DATABASE IF EXISTS %s; CREATE DATABASE %s; USE %s;\n%s"
        % (DB, DB, DB, setup)
    )


def _build_probe_cleanup_sql():
    return "DROP DATABASE IF EXISTS %s;\n" % DB


# Bug definitions. expected is list of tuples of strings; None means compare across versions instead.
BUGS = [
    dict(bug_id="36448705", engine="mysql", test="mysql-test/t/hypergraph_bugs.test",
         commit="", title="Wrong results for ref access with decimal-to-int truncation",
         target_switch="hypergraph_optimizer", blocker_switch="(none: UNIQUE KEY preemption)",
         setup=[
             "CREATE TABLE t0 (c2 SMALLINT UNSIGNED NOT NULL, UNIQUE KEY i0 (c2));",
             "INSERT INTO t0 VALUES (0),(1);",
             "ALTER TABLE t0 DROP KEY i0, ADD KEY i0 (c2);"],
         query="SELECT t0.c2 FROM t0 WHERE t0.c2 = IFNULL(0.335691025520639, 0.6008055594894641);",
         expected=[],
         arms=[("default", "default"), ("hg_off", "hypergraph_optimizer=off"), ("hg_on", "hypergraph_optimizer=on")],
         versions=["8.4.10", "8.4.13", "9.0.0", "9.1.0", "9.2.0",
                   "9.3.0", "9.4.0", "9.5.0", "9.6.0", "9.7.0",
                   "9.7.1", "9.7.4"]),
    dict(bug_id="36332697", engine="mysql", test="mysql-test/t/query_expression-bugs.test",
         commit="", title="IN predicate containing EXCEPT ALL set operation gives wrong result",
         target_switch="hash_set_operations", blocker_switch="(none: switch-inert)",
         setup=["CREATE TABLE t (i INTEGER);", "INSERT INTO t VALUES (1),(2),(3),(4),(5);", "ANALYZE TABLE t;"],
         query="SELECT i FROM t WHERE i IN ((SELECT 2 UNION ALL SELECT 2) EXCEPT ALL SELECT 2);",
         expected=[("2",)],
         arms=[("default", "default"), ("hso_off", "hash_set_operations=off")],
         versions=["8.4.10", "8.4.13", "9.0.0", "9.7.4"]),
    dict(bug_id="37804715", engine="mysql", test="mysql-test/t/query_expression-bugs.test",
         commit="", title="INTERSECT operation return wrong result",
         target_switch="hash_set_operations", blocker_switch="(none: switch-inert)",
         setup=["CREATE TABLE t0 (c0 INT);", "CREATE TABLE t1 (c1 INT PRIMARY KEY);",
                "INSERT INTO t0(c0) VALUES(NULL);", "INSERT INTO t1(c1) VALUES(1);"],
         query="SELECT c1 FROM t1 INTERSECT SELECT c0 FROM t0;",
         expected=[],
         arms=[("default", "default"), ("hso_off", "hash_set_operations=off")],
         versions=["8.4.10", "9.0.0", "9.1.0", "9.2.0", "9.3.0",
                   "9.4.0", "9.5.0", "9.6.0", "9.7.0", "9.7.4"],
         extra_queries=[("except", "SELECT c1 FROM t1 EXCEPT SELECT c0 FROM t0;", [("1",)])]),
    dict(bug_id="32383712", engine="mysql", test="mysql-test/t/with_non_recursive_bugs.test",
         commit="edf9ce6d85c2286f2aa807ea0c84b3651429de35", title="CTE produces wrong result",
         target_switch="(none)", blocker_switch="(none)",
         setup=["CREATE TABLE c1 (f1 TEXT);", "INSERT INTO c1 VALUES ('x');"],
         query="WITH cte1 AS (SELECT * FROM c1 UNION SELECT * FROM c1), cte2 AS (SELECT COUNT(*) FROM cte1) SELECT * FROM cte1, cte2;",
         expected=[("x", "1")],
         arms=[("default", "default")],
         versions=["8.0.22", "8.0.26", "8.0.27", "8.0.28", "8.0.29",
                   "8.0.30", "8.0.31", "8.0.32", "8.4.10", "9.7.4"]),
    dict(bug_id="32565875", engine="mysql", test="mysql-test/t/olap.test",
         commit="05be4d634f4f940fdc87b5f8e2dacb6045f37cfc", title="DISTINCT with GROUP BY and ROLLUP on primary key returns wrong result",
         target_switch="(none)", blocker_switch="(none)",
         setup=["CREATE TABLE r1 (i INTEGER NOT NULL PRIMARY KEY);", "INSERT INTO r1 VALUES (1),(2),(3);"],
         query="SELECT DISTINCT i FROM r1 WHERE i = 1 GROUP BY i WITH ROLLUP;",
         expected=[("NULL",), ("1",)],
         arms=[("default", "default")],
         versions=["8.0.22", "8.0.23", "8.0.26", "8.4.10", "9.7.4"]),
    dict(bug_id="34843764", engine="mysql", test="mysql-test/include/query_expression_common.inc",
         commit="", title="Wrong results when INTERSECT/EXCEPT combine with JOIN",
         target_switch="(none)", blocker_switch="(none)",
         setup=["CREATE TABLE s1 (a INT, b INT);",
                "INSERT INTO s1 VALUES (NULL,NULL),(1,NULL),(2,3),(4,5),(6,5),(NULL,NULL),(1,NULL),(2,3),(4,5),(6,5),(NULL,NULL),(1,NULL),(2,3),(4,5),(6,5);",
                "CREATE TABLE s2 (a INT, b INT);",
                "INSERT INTO s2 VALUES (NULL,NULL),(1,NULL),(2,3),(4,5),(6,5),(7,5),(8,9),(NULL,NULL),(1,NULL),(2,3),(4,5),(6,5),(7,5),(8,9);",
                "CREATE TABLE s3 (a INT, b INT);",
                "INSERT INTO s3 VALUES (NULL,NULL),(1,NULL),(2,3),(4,5),(NULL,NULL),(1,NULL),(2,3),(4,5);",
                "ANALYZE TABLE s1,s2,s3;"],
         query="SELECT * FROM (SELECT a,b FROM s1 INTERSECT SELECT a,b FROM s3) AS x JOIN s2 ON x.a=s2.a AND x.b=s2.b ORDER BY 1,2;",
         expected=[("2", "3", "2", "3"), ("2", "3", "2", "3"), ("4", "5", "4", "5"), ("4", "5", "4", "5")],
         arms=[("default", "default")],
         versions=["8.0.31", "8.0.32", "8.4.10", "9.7.4"],
         extra_queries=[("except", "SELECT * FROM (SELECT a,b FROM s1 EXCEPT SELECT a,b FROM s3) AS x JOIN s2 ON x.a=s2.a AND x.b=s2.b ORDER BY 1,2;", [("6", "5", "6", "5"), ("6", "5", "6", "5")])]),
    dict(bug_id="36846564", engine="mysql", test="mysql-test/t/window_functions_bugs.test",
         commit="", title="Window function applied to BIT column produces non-BIT type",
         target_switch="derived_merge", blocker_switch="(none: switch-inert)",
         setup=["CREATE TABLE b0 (c0 BIT(8));", "INSERT INTO b0 VALUES (65),(66);"],
         query="SELECT c0, ':', LEAD(c0) OVER() FROM b0;",
         expected=[("A", ":", "B"), ("B", ":", "NULL")],
         arms=[("default", "default"), ("dm_off", "derived_merge=off")],
         versions=["8.0.22", "8.4.10", "9.0.0", "9.1.0", "9.2.0",
                   "9.6.0", "9.7.4"],
         extra_queries=[("derived_dmoff", "SET optimizer_switch='derived_merge=off'; SELECT c0 FROM (SELECT NULLIF(c0,1) FROM b0) t0(c0) ORDER BY c0;", [("A",), ("B",)])]),
    dict(bug_id="38191248", engine="mysql", test="mysql-test/t/derived.test",
         commit="", title="Issue with NULL detection for DATE-type columns in derived tables after derived merge",
         target_switch="derived_merge", blocker_switch="(none)",
         setup=["CREATE TABLE t (id INT PRIMARY KEY, d DATE, t TIME, dt DATETIME);",
                "INSERT INTO t(id,d,t,dt) VALUES (1,'2025-01-01','00:00:00','2025-01-01 00:00:00'),(2,'2025-01-02','01:02:03','2025-01-02 01:02:03');"],
         query="SELECT COALESCE(ttt.b,t.d) AS c2 FROM t LEFT JOIN (SELECT DATE'2024-01-03' AS b FROM (SELECT 1) AS tt WHERE FALSE) AS ttt ON TRUE;",
         expected=[("2025-01-01",), ("2025-01-02",)],
         arms=[("default", "default"), ("dm_off", "derived_merge=off")],
         versions=["8.4.10", "9.0.0", "9.6.0", "9.7.0", "9.7.4"]),
    dict(bug_id="33952115", engine="mysql", test="mysql-test/t/subquery_bugs.test",
         commit="50f601a54559c1d12059ac7c90facd7b87d32020", title="Semijoin may give wrong result",
         target_switch="semijoin", blocker_switch="materialization",
         setup=["CREATE TABLE t1 (c0 int);", "INSERT INTO t1 VALUES (NULL),(1),(NULL),(2),(NULL),(3);"],
         query="SELECT t1.c0 AS ref0 FROM t1 WHERE t1.c0 IN (SELECT t2.c0 AS ref1 FROM t1 as t2 WHERE t2.c0 NOT IN (SELECT t3.c0 AS ref2 FROM t1 as t3 WHERE t3.c0) = t2.c0);",
         expected=[],
         arms=[("default", "default"), ("sj_off", "semijoin=off"), ("mat_off", "materialization=off"), ("both_off", "semijoin=off,materialization=off")],
         versions=["8.0.22", "8.0.26", "8.0.27", "8.0.28", "8.0.29",
                   "8.0.30", "8.0.31", "8.4.10"]),
    dict(bug_id="32424884", engine="mysql", test="mysql-test/t/join.test",
         commit="", title="MRR or batched key access with joins and timestamps produce wrong results",
         target_switch="batched_key_access", blocker_switch="mrr_cost_based",
         setup=["CREATE TABLE t1 (ts datetime, x integer, y integer);", "INSERT INTO t1 VALUES ('2020-11-20 10:38:31',1,2);",
                "CREATE TABLE t2 (x integer, ts datetime, KEY i1 (x));", "INSERT INTO t2 VALUES (1,'2020-11-16 14:18:55');",
                "CREATE TABLE t3 (ts datetime, y integer, z INTEGER, KEY i2 (y,ts));", "INSERT INTO t3 VALUES ('2020-12-29 18:23:02',2,100);",
                "CREATE TABLE t4 (z INTEGER);"],
         query="SELECT COUNT(*) FROM t1 LEFT JOIN t2 ON t1.x = t2.x AND t2.ts <= t1.ts JOIN t3 ON t1.y = t3.y AND t3.ts <= t1.ts LEFT JOIN t4 ON t3.z = t4.z;",
         expected=[("0",)],
         arms=[("default", "default"), ("bka_on", "batched_key_access=on"), ("cost_off", "mrr_cost_based=off"), ("compound", "batched_key_access=on,mrr_cost_based=off")],
         versions=["8.0.22", "8.0.23", "8.0.26", "8.0.27", "8.4.10"]),
    dict(bug_id="33971286", engine="mysql", test="mysql-test/t/subquery_bugs.test",
         commit="", title="LEFT JOIN and subquery single condition returns incorrect results",
         target_switch="derived_merge", blocker_switch="firstmatch",
         setup=["CREATE TABLE ot (c0 BIGINT NOT NULL, c1 VARCHAR(5));", "INSERT INTO ot VALUES (1,'A'),(2,'B'),(3,'C'),(4,'C');",
                "CREATE TABLE it1 (c0 INT NOT NULL, c1 BIGINT NOT NULL);", "INSERT INTO it1 VALUES (1,3),(2,2);",
                "CREATE TABLE it2 (c0 BIGINT NOT NULL, c1 VARCHAR(5));", "INSERT INTO it2 VALUES (1,'A'),(2,'B'),(3,'C'),(4,'C');",
                "ANALYZE TABLE ot,it1,it2;"],
         query="SELECT ot.c0, dt.c0 AS dt_c0 FROM ot LEFT JOIN (SELECT it1.* FROM it1 WHERE c0 IN (SELECT c0 FROM it2 WHERE c1 = 'A')) dt ON ot.c0 = dt.c0;",
         expected=[("1", "1"), ("2", "NULL"), ("3", "NULL"), ("4", "NULL")],
         arms=[("default", "default"), ("dm_off", "derived_merge=off"), ("dm_fm_off", "derived_merge=off,firstmatch=off")],
         versions=["8.0.22", "8.0.26", "8.0.30", "8.0.31", "8.4.10"]),
    dict(bug_id="34060289", engine="mysql", test="mysql-test/t/subquery_bugs.test",
         commit="", title="Optimizer rewrites view and turns left joins into inner joins",
         target_switch="derived_merge", blocker_switch="(none)",
         setup=["CREATE TABLE vt1 (c1 INT);", "CREATE TABLE vt2 (c1 INT);",
                "CREATE TABLE vt3 (c1 INT NOT NULL AUTO_INCREMENT, c2 INT, c3 INT, c4 INT, c5 INT, PRIMARY KEY (c1));", "INSERT INTO vt3 (c2,c3) VALUES (1,1);",
                "CREATE TABLE vt4 (c1 INT);", "INSERT INTO vt4 (c1) VALUES (1);",
                "CREATE VIEW v1 AS SELECT vt3.c2 AS vc1, vt3.c3 AS vc2, vt4.c1 AS vc3 FROM (((vt3 LEFT JOIN vt1 ON vt1.c1 = vt3.c5) LEFT JOIN vt2 ON vt3.c4= vt2.c1) JOIN vt4);",
                "CREATE TABLE t1 (c1 INT, c2 CHAR(2));", "INSERT INTO t1 VALUES (1,'01');",
                "CREATE TABLE t2 (c2 INT, c3 INT);", "INSERT INTO t2 VALUES (1,null);"],
         query="SELECT * FROM v1 WHERE (v1.vc3 IN (SELECT c1 FROM t1 WHERE c2='01')) AND (null IS null OR v1.vc1 IN (SELECT c2 FROM t2 WHERE c3=null)) AND (null IS null OR v1.vc2 IN (null));",
         expected=[("1", "1", "1")],
         arms=[("default", "default"), ("dm_off", "derived_merge=off")],
         versions=["8.0.23", "8.0.26", "8.0.30", "8.0.31", "8.4.10"]),
    dict(bug_id="38110792", engine="mysql", test="mysql-test/t/subquery_bugs.test",
         commit="", title="The missing semi join condition causes incorrect result",
         target_switch="duplicateweedout", blocker_switch="firstmatch/loosescan",
         setup=["CREATE TABLE t1 (id INT);", "CREATE TABLE t2 (id INT);",
                "CREATE VIEW v1 AS SELECT abs(t1.id) AS id FROM t1 LEFT JOIN t2 ON t1.id = t2.id;",
                "INSERT INTO t1 VALUES (1),(2);", "INSERT INTO t2 VALUES (1),(2);"],
         query="SELECT /*+ JOIN_SUFFIX(t1, t2) */ * FROM v1 WHERE v1.id IN (SELECT id FROM v1);",
         expected=[("1",), ("2",)],
         arms=[("default", "default"), ("ls_off", "loosescan=off"), ("fm_off", "firstmatch=off"),
               ("dw_off", "duplicateweedout=off"), ("all_off", "loosescan=off,firstmatch=off,duplicateweedout=off")],
         versions=["9.0.0", "9.1.0", "9.2.0", "9.3.0", "9.4.0",
                   "9.5.0", "9.6.0", "9.7.0", "9.7.4"]),
    # explicit non-blind controls
    dict(bug_id="32113029", engine="mysql", test="mysql-test/t/derived_correlated.test",
         commit="dbde0db808947be088af45c17c00a4b7a024fa1b", title="Wrong result produced when left joining information_schema tables",
         target_switch="derived_merge", blocker_switch="(none)",
         setup=["CREATE TABLE t1 (id INTEGER);", "INSERT INTO t1 VALUES (1);",
                "CREATE TABLE t2 (table_id integer);", "INSERT INTO t2 VALUES (363);",
                "CREATE TABLE t3 (id integer);", "INSERT INTO t3 VALUES (362),(363);", "ANALYZE TABLE t1,t2,t3;"],
         query="SELECT * FROM t1 LEFT JOIN (t3, LATERAL (SELECT * FROM t2 WHERE table_id = t3.id) l1) ON TRUE;",
         expected=[("1", "363", "363")],
         arms=[("default", "default"), ("dm_off", "derived_merge=off")],
         versions=["8.0.22", "8.0.23", "8.0.26", "8.4.10"]),
    dict(bug_id="36918913", engine="mysql", test="mysql-test/t/condition_filter.test",
         commit="", title="Incorrect query result for index_subquery type IN NULL subquery",
         target_switch="semijoin", blocker_switch="(none)",
         setup=["CREATE TABLE t1 (a INT);", "INSERT INTO t1 VALUES (1),(2),(3);",
                "CREATE TABLE t2 (b INT);", "INSERT INTO t2 VALUES (1),(2),(3);", "ANALYZE TABLE t1,t2;"],
         query="SELECT * FROM t1 WHERE a IN (SELECT * FROM (SELECT b FROM t2 ORDER BY b LIMIT 2) x WHERE b > 1);",
         expected=[("2",)],
         arms=[("default", "default"), ("sj_off", "semijoin=off")],
         versions=["9.0.0", "9.1.0", "9.2.0", "9.7.4"]),
]


def probe_bug(b, version):
    engine = b.get("engine", "mysql")
    container = ensure_container(engine, version)
    out = {"bug_id": b["bug_id"], "engine": engine, "version": version,
           "container": container, "arms": {}, "extra": {}}
    so, se = run_script(engine, version, _build_probe_setup_sql(b))
    out["setup_stderr"] = se
    for arm, sw in b["arms"]:
        armout = {}
        prefix = "USE %s;\n" % DB
        if sw == "default":
            prefix += "SET optimizer_switch=default;\n"
        else:
            prefix += "SET optimizer_switch='%s';\n" % sw
        eff, err = run_script(engine, version, prefix + "SELECT @@optimizer_switch;")
        armout["effective_switch"] = eff.strip()
        armout["switch_err"] = err
        qo, qe = run_script(engine, version, prefix + b["query"])
        armout["result_raw"] = qo
        armout["result_rows"] = parse_rows(qo)
        armout["query_err"] = qe
        if engine == "mariadb":
            to, te = run_script(engine, version, prefix + "EXPLAIN " + b["query"])
        else:
            to, te = run_script(engine, version, prefix + "EXPLAIN FORMAT=TREE " + b["query"])
        armout["explain_tree"] = to.strip()
        armout["explain_tree_err"] = te
        jo, je = run_script(engine, version, prefix + "EXPLAIN FORMAT=JSON " + b["query"])
        armout["explain_json"] = jo.strip()
        armout["explain_json_err"] = je
        trace_sql = (
            prefix
            + "SET optimizer_trace='enabled=on';\n"
            + b["query"] + ";\n"
            + "SELECT TRACE FROM information_schema.OPTIMIZER_TRACE;\n"
            + "SET optimizer_trace='enabled=off';"
        )
        tro, tre = run_script(engine, version, trace_sql)
        armout["trace_raw"] = tro
        armout["trace_err"] = tre
        out["arms"][arm] = armout
    for name, q, exp in b.get("extra_queries", []):
        qo, qe = run_script(engine, version, "USE %s;\n%s" % (DB, q))
        out["extra"][name] = {"result_rows": parse_rows(qo), "raw": qo, "err": qe, "expected": exp}
    run_script(engine, version, _build_probe_cleanup_sql())
    return out


def _zero_llm_ast_audit():
    with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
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
            print("[%s] %s%s" % (status, name, (": " + detail) if detail else ""))

    forbidden = _zero_llm_ast_audit()
    check("zero_llm_ast_audit", forbidden == [], "forbidden=%s" % forbidden)

    with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
        src = fh.read()
    # Check AST string literals & data structures for any legacy persistent container names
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
    tree = ast.parse(src)
    bad_literals = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.startswith(legacy_prefixes):
                bad_literals.append(node.value)
    cname_ok = (
        ephemeral_container_name("mysql", "8.4.13", "abcd1234") == "paper-a-probe-mysql-8413-abcd1234"
        and ephemeral_container_name("mariadb", "12.3.3", "abcd1234") == "paper-a-probe-mdb-1233-abcd1234"
        and image_for("mysql", "8.4.13") == "mysql:8.4"
        and image_for("mariadb", "12.3.3") == "mariadb:12.3.3"
    )
    check("zero_legacy_containers_and_naming", not bad_literals and cname_ok,
          "bad_literals=%s cname_ok=%s" % (bad_literals, cname_ok))

    check(
        "parse_rows_unit",
        parse_rows("") == []
        and parse_rows("\n\n1\tNULL\n2\tfoo\n") == [("1", "NULL"), ("2", "foo")]
        and parse_rows("42\n") == [("42",)],
        "parse_rows verified",
    )

    bug_ids = [b["bug_id"] for b in BUGS]
    schemas_ok = (
        len(bug_ids) == len(set(bug_ids))
        and all(
            b.get("setup") and b.get("query")
            and ("default", "default") in b.get("arms", [])
            and b.get("versions")
            and all((b.get("engine", "mysql"), v) in IMAGE_MAP for v in b["versions"])
            for b in BUGS
        )
    )
    check("bugs_schema_invariants", schemas_ok, "count=%d" % len(BUGS))

    sample_setup = _build_probe_setup_sql(BUGS[0])
    sample_cleanup = _build_probe_cleanup_sql()
    hygiene_ok = (
        ("DROP DATABASE IF EXISTS %s;" % DB) in sample_setup
        and ("CREATE DATABASE %s;" % DB) in sample_setup
        and ("DROP DATABASE IF EXISTS %s;" % DB) in sample_cleanup
        and not any(
            m.group(1) != DB
            for m in re.finditer(
                r"\b(?:CREATE|DROP|USE)\s+DATABASE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?`?([A-Za-z0-9_]+)`?",
                sample_setup + "\n" + sample_cleanup, re.I
            )
        )
    )
    check("sql_hygiene_and_cleanup", hygiene_ok, "db=%s" % DB)

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    print("selftest: %d checks, %d failures" % (total, total - passed))
    return 0 if passed == total else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true",
                        help="run offline deterministic selftests (no Docker)")
    parser.add_argument("--verbose", action="store_true",
                        help="print per-check selftest details")
    parser.add_argument("--out", default=None,
                        help="output JSON path (default: artifact/data/live/live_probe_raw.json)")
    parser.add_argument("--no-write", action="store_true",
                        help="do not write output JSON file")
    parser.add_argument("bug_ids", nargs="*",
                        help="optional bug IDs to probe")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest(verbose=args.verbose)

    only = set(args.bug_ids) if args.bug_ids else None
    allres = []
    try:
        for b in BUGS:
            if only and b["bug_id"] not in only:
                continue
            engine = b.get("engine", "mysql")
            for ver in b["versions"]:
                if (engine, ver) not in IMAGE_MAP:
                    print("%s %s SKIP (image unmapped)" % (b["bug_id"], ver), flush=True)
                    continue
                t0 = time.time()
                try:
                    r = probe_bug(b, ver)
                    r["ok"] = True
                except Exception as e:
                    r = {"bug_id": b["bug_id"], "engine": engine, "version": ver,
                         "ok": False, "error": repr(e)}
                r["elapsed"] = round(time.time() - t0, 2)
                allres.append(r)
                print("%s %s ok=%s %ss" % (b["bug_id"], ver, r.get("ok"), r.get("elapsed")),
                      flush=True)
    finally:
        cleanup_containers()

    if args.no_write:
        print("probe_bugs complete (--no-write): %d records" % len(allres))
        return 0

    fn = args.out or os.path.join(DATA, "live", "live_probe_raw.json")
    os.makedirs(os.path.dirname(fn), exist_ok=True)
    old = []
    if os.path.exists(fn):
        with open(fn, "r", encoding="utf-8") as fh:
            old = json.load(fh)
    idx = {(r["bug_id"], r.get("version") or r.get("container")): r for r in old}
    for r in allres:
        idx[(r["bug_id"], r["version"])] = r
    with open(fn, "w", encoding="utf-8") as fh:
        json.dump(list(idx.values()), fh, indent=1)
    print("wrote", fn, len(idx))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
