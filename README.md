# PVLDB Vol. 20 EA&B Reproducibility Artifact Package

**Paper Title**: *Measuring Optimizer Pass Activation in DBMS Testing: Signal Boundaries, Confounding, and CI Gating Trade-offs [Experiment, Analysis & Benchmark]*
**Target Venue**: PVLDB Vol. 20 (2027), Experiment, Analysis & Benchmark (EA&B) Track
**Zero-LLM Guarantee**: 100% deterministic Python/SQL/TeX pipeline with **zero LLM or network-LLM calls** (formally audited in [`ZERO_LLM_AUDIT.md`](ZERO_LLM_AUDIT.md)).

---

## 1. Directory Contents

```
artifact/
├── .gitignore                 # Ignore Python caches, standalone out/, and staging dirs
├── .gitattributes             # Normalize LF line endings across scripts, patches, and JSON
├── README.md                  # This documentation
├── LICENSE                    # MIT (code/scripts/patches) + CC BY 4.0 (data/) license
├── Dockerfile                 # Pinned python:3.11-slim + TeX Live + PyMySQL/duckdb/sqlglot (+ optional duckdb-passlog build)
├── docker_pins.json           # Machine-readable SHA-256 digests for all 12 core + 16 auxiliary DBMS images
├── DOCKER_IMAGES.md           # Human-readable DBMS image pins, flags, and build provenance
├── ZERO_LLM_AUDIT.md          # AST + keyword static audit proving 0 LLM/network imports in runtime scripts
├── SHA256SUMS                 # SHA-256 manifest of every file in artifact/
├── reproduce_tables.sh        # One-command driver: --from-json (offline) and --live-smoke (ephemeral Docker)
├── patches/                   # Build recipes & read-only C++ instrumentation probes
│   ├── mysql94-passprobe.patch# Read-only MySQL 9.4.0 C++ pass-commit JSONL probe for §4.1 (220 real-workload cells)
│   ├── Dockerfile.mysql94-passprobe # Reproducible MySQL 9.4.0 PassProbe build (mysql94-passprobe:latest)
│   ├── Dockerfile.mysql94-gcov# Reproducible MySQL 9.4.0 (-DENABLE_GCOV=ON) build for §4.2 held-out gcov check
│   ├── duckdb-passlog.patch   # Unified diff against DuckDB v1.5.6 (069cc9f9b5be802405797faecc284961b07c70ef)
│   └── build_duckdb_passlog.sh# Standalone CMake+Ninja Release build script for duckdb-passlog
├── data/                      # 19 bundled verified JSON datasets (~15 MB)
│   ├── real_workload_corpus_frozen.json # Frozen 220-cell third-party corpus (162 MTR + 58 SQLancer; seed 20260414)
│   ├── real_workload_probe_results.json # Independent MySQL 9.4.0 C++ PassProbe evaluation (T_exec & T_isolated, 220/220 multiset parity)
│   ├── ci_gating_comparison.json        # Clean CI gating evaluation (v2.0 policy-independent GT labels + DiagExact, Panel A n=22 & B n=11)
│   ├── scaled_clean_calibration.json
│   ├── real_fuzzer_summary.json
│   ├── raw_corpus_reconciliation.json
│   ├── witness_repair_results.json
│   ├── bug_recovery_results.json
│   ├── mariadb_lts_regressions.json   # Cross-release MariaDB 12.3.2->12.3.3 regressions (MDEV-17846, MDEV-40143)
│   ├── third_party_bugs.json
│   ├── qualifying_bugs.json
│   ├── mysql_load.json                # 120-worker load sweep evidence
│   ├── substrate_epoch.json           # PostgreSQL 18.6 substrate epoch stability
│   ├── mysql_epoch.json               # MySQL post-switch settlement / epoch stability
│   ├── dqp_full_switch_audit.json     # SQLancer stock 25-switch + 32-hint DQP audit
│   ├── dqp_multitable_control.json    # SQLancer patched multi-table DQP ablation (main a513c877, seed 424242)
│   ├── gcov_heldout_validation.json   # Independent MySQL 9.4.0 gcov blind validation (72 cells)
│   ├── strong_baseline_comparison.json# Mozi/432-cell ablation divergence/30-cell Trace-First/cluster CIs/unblocking tiers
│   └── trace_validation_overhead.json # Source/EXPLAIN ANALYZE validation & overhead breakdown
├── vendor/                    # Vendored sqlglot==30.37.0 (zero external pip/network dependency for --selftest)
│   ├── sqlglot/
│   └── sqlglot-30.37.0.dist-info/
├── raw_inputs/                # Bundled raw inputs (~30 MB) for self-contained offline recomputation
│   ├── 89_mozi_selection_calib/ # Mozi 2,577-cell raw records (.json.gz) + per-engine calibration summaries
│   ├── 62_rq7_oracle_reach/     # Full multi-oracle SQLancer logs (logs.tar.gz, 16 MB) + 19 DQP logs (dqp_logs.tar.gz) + rq7/dqp summaries + env patch
│   ├── 88_g18_long_run/         # 267M-statement long-run arrival_analysis.json + REPORT.md
│   ├── duckdb_20k/              # DuckDB 20k lag_summary.json, blindspot_probe.jsonl.gz, e1_20k.jsonl.gz
│   └── qpg_vendor/              # Maven Central sqlancer-2.0.0 JAR/sources/POM for QPG hash verification
└── scripts/                   # 18 self-contained deterministic scripts (zero LLM / network imports)
    ├── docker_pins.py         # Resolves all Docker tags to immutable @sha256: RepoDigests from docker_pins.json
    ├── freeze_real_workload_corpus.py # Deterministic third-party MTR + SQLancer corpus freezer (220 cells; standalone rebuild from raw_inputs/)
    ├── eval_real_workload_probe.py    # Independent C++ PassProbe evaluation (T_exec & T_isolated, 6 methods incl. StrongTrace+ScopedComp)
    ├── eval_ci_gating.py              # Clean admission-time CI gating comparison (policy-independent GT BrkInt/ValidBlk + DiagExact)
    ├── certify_pass_v4.py
    ├── witness_repair_v4.py
    ├── eval_bug_recovery.py
    ├── eval_mariadb_lts_bugs.py
    ├── probe_bugs.py
    ├── build_real_fuzzer_summary.py
    ├── audit_dqp_full_switches.py
    ├── audit_dqp_multitable_control.py
    ├── validate_trace_and_overhead.py
    ├── validate_gcov_heldout.py
    ├── eval_strong_baselines.py
    ├── gen_numbers_v4.py
    ├── gen_figures_v4.py
    └── audit_zero_llm.py
```

---

## 2. Quickstart

Run all commands from inside the `artifact/` directory:

### 2.1 Offline Verification & Full Table/Figure/PDF Reproduction (`--from-json`, ~10s)

```bash
bash ./reproduce_tables.sh --from-json
```

This runs:
1. `--selftest` on all 18 artifact scripts (including `docker_pins.py`, `freeze_real_workload_corpus.py`, `eval_real_workload_probe.py`, `eval_ci_gating.py`, `gen_numbers_v4.py`, `gen_figures_v4.py`, and `audit_zero_llm.py`).
2. `gen_numbers_v4.py --data-dir "$ART/data"` and `gen_figures_v4.py --data-dir "$ART/data"` into an isolated staging directory, followed by `diff -u` byte-for-byte parity checks against `../numbers_v4.tex` and `../figures/*.tex` (when present).
3. `../build.sh --clean` (when present), verifying `11.50 <= body_pages <= 12.00`, `warnings=0`, `overfull=0`, `leaks=0`, and BibTeX `warning$ -- 0`.
4. `audit_zero_llm.py --check` and `sha256sum -c SHA256SUMS`.

*(Note: If running `--from-json` standalone without the parent manuscript directory, `gen_numbers_v4.py` and `gen_figures_v4.py` still regenerate `out/numbers_v4.tex` and the 3 TikZ figures under `out/figures/` directly from `data/`.)*

### 2.2 Ephemeral Live Smoke Verification (`--live-smoke`, ~35–45s)

```bash
bash ./reproduce_tables.sh --live-smoke
```

This launches **strictly ephemeral `paper-a-smoke-*` containers** resolved via `scripts/docker_pins.py` to immutable `@sha256:` `RepoDigests` (`mysql@sha256:86b390ef...`, `mariadb@sha256:d46e102f...`, plus pinned `eval_bug_recovery.py` ephemeral containers with `--smoke-prefix paper-a-smoke-`), verifies:
- `certify_pass_v4.py`: `witness_selfcheck`, `R04:base` -> `CERTIFIED / DIRECT_WITNESS`, `R03:order1` -> `REFUTED / BLOCKED` (outer-wrapper hijack), and `run_leak_audit` on MySQL 9.7.4 (`legacy_r04` leaks vs. `clean_r04` zero leaks) and MariaDB 12.3.3 (`R04:base`).
- `eval_bug_recovery.py`: Role B-1 `Bug#37308710` (`mysql:9.7.1` -> `mysql:9.7.4`, default & single settings green, compound de-preemption detects bug, 0 fixed-release FP) and Role B-2 `Bug#35634714` (`mysql:8.0.32` -> `mysql:8.4.10`, `derived_merge=off` cross-switch preemption intercepted and recovered, 0 fixed-release FP) with `--no-write` so frozen `data/*.json` are never mutated.
- `duckdb==1.5.6` in-memory query execution check.
- Automatic `trap ... EXIT` cleanup dropping all throwaway DBs and `docker rm -fv` removing all `paper-a-smoke-*` containers, asserting `docker ps -a --filter name=paper-a-` is empty.

### 2.3 Checksum Verification

```bash
sha256sum -c SHA256SUMS
```

---

## 3. Custom Instrumentation Builds & Optional Upstream Raw Rebuilds

- **DuckDB `v1.5.6` Pass-Log Instrumentation (`patches/`)**: While MySQL, MariaDB, and PostgreSQL run completely unmodified stock binaries, the §5.3 DuckDB 20k ground-truth study uses a lightweight, read-only `Optimizer::RunOptimizer` pass-log probe (`patches/duckdb-passlog.patch`) applied to upstream DuckDB `v1.5.6` (commit `069cc9f9b5be802405797faecc284961b07c70ef`). Build it standalone with:

  ```bash
  bash ./patches/build_duckdb_passlog.sh
  ```

  Or inside Docker with `docker build --build-arg BUILD_DUCKDB_PASSLOG=1 -t paper-a-artifact .` (see [`DOCKER_IMAGES.md`](DOCKER_IMAGES.md)).
- **MySQL 9.4.0 Read-Only C++ PassProbe Image (`patches/mysql94-passprobe.patch`, `patches/Dockerfile.mysql94-passprobe`)**: For the §4.1 centerpiece 220-cell real-workload benchmark (`162` official MySQL 9.4.0 MTR + `58` SQLancer queries across PQS/DQP/EET/TLP_WHERE; frozen in `data/real_workload_corpus_frozen.json`, SHA-256 `a6f02192...`; standalone rebuildable from `raw_inputs/62_rq7_oracle_reach/logs.tar.gz`), build the read-only C++ pass-commit logger (`mysql94-passprobe:latest`, zero changes to optimizer decisions, EXPLAIN, or OPTIMIZER_TRACE; verified at `220/220` canonical row-multiset parity across all `440/440` `ON`/`OFF` arms against pinned stock `mysql@sha256:135bc87c...`) and evaluate all six blind predictors (including `StrongTrace+ScopedComp` and unmodified `CertifyPass v4`, separating `32` `OFF`-arm competitor rejections from `12` `T_isolated` `0=0` abstentions):
  ```bash
  docker build -f patches/Dockerfile.mysql94-passprobe -t mysql94-passprobe:latest patches/
  python3 scripts/eval_real_workload_probe.py --run
  ```
- **Clean Admission-Time CI Gating Benchmark (`scripts/eval_ci_gating.py`)**: Re-run the §6.1 clean CI gating comparison (`schema_version="2.0"`) across all 22 distinct unmodified upstream bug pairs (44 builds, Panel A) + 11 harness-fault/contamination pairs (22 builds, Panel B) under both Differential ON/OFF and Strict Fixed Expected Assertion oracles using 17 pinned `@sha256:` DBMS digests, with policy-independent shared ground-truth fixed-fixture labels (`BROKEN_FIXTURE` / `VALID_FIXTURE` -> `BrkInt` / `ValidBlk`) and orthogonal exact root-cause diagnostic accuracy (`DiagExact`):
  ```bash
  python3 scripts/eval_ci_gating.py --run
  ```
- **MySQL 9.4.0 `gcov` Validation Image (`patches/Dockerfile.mysql94-gcov`)**: To re-run the §4.2 secondary 72-cell C++ source-level `gcov` validation live, build the `gcov`-instrumented MySQL 9.4.0 image (`mysql94-gcov:latest`) and pass `--gcov-image mysql94-gcov:latest` (or set `MYSQL94_GCOV_IMAGE`):
  ```bash
  docker build -f patches/Dockerfile.mysql94-gcov -t mysql94-gcov:latest patches/
  python3 scripts/validate_gcov_heldout.py --run --gcov-image mysql94-gcov:latest
  ```
- **SQLancer Three-Tier Source Provenance & Pinned Multi-Table Control (`--sqlancer-dir`)**: Every `sqlancer` revision in §5.1 declares `<version>2.0.0</version>` in `pom.xml` (producing `sqlancer-2.0.0.jar`), so the paper and artifact strictly separate three distinct source tiers:
  1. **Historical `sqlancer/main` runs (Aug–Sep 2026)**: The Aug 2026 5-oracle 180 s reach and stock 25-switch/32-hint DQP audit (`raw_inputs/62_rq7_oracle_reach/`) were collected from an August 2026 `sqlancer/main` snapshot (exact upstream commit SHA not recorded at collection time; archived logs, summaries, and the 54-line `sqlancer_env_patch.diff` are bundled in `raw_inputs/62_rq7_oracle_reach/`). The Sep 2026 24 h × 2-seed long-run (`267,225,804` statements; `raw_inputs/88_g18_long_run/`) was built from upstream `sqlancer/main` commit `e85447514bbe075c5ae5475ff007c0782ba4f420` (committed `2026-08-17`, plus the same 54-line InnoDB compression env patch).
  2. **Pinned `sqlancer/main` Multi-Table DQP Control (`a513c877`)**: To re-run the §5.1 patched multi-table SQLancer DQP ablation (`scripts/audit_dqp_multitable_control.py --run`) from a standalone checkout, clone `https://github.com/sqlancer/sqlancer.git` at pinned `main` commit `a513c87781ed879e5aae6bc78f8b6c6056bd7a99` (committed `2026-11-15`; verified via all three `sha256_before` hashes in `data/dqp_multitable_control.json`) and pass `--sqlancer-dir <PATH>` (or set `SQLANCER_DIR`). Both `e8544751` and `a513c877` have byte-identical `MySQLProvider.java` (pinning line 142 to `Randomly.getNotCachedInteger(1, 2)`), `MySQLTableGenerator.java`, and `MySQLAlterTable.java`, and register zero QPG hooks for MySQL/MariaDB.
  3. **Official `2022-01-12` `v2.0.0` release tag (`77a5fd6b`)**: Maven Central `com.sqlancer:sqlancer:2.0.0` (`raw_inputs/qpg_vendor/`, `sqlancer-2.0.0.jar` SHA-256 `777713c91d043dbbb5a339f8d3a55dc07fd2be7a3fc1b36432829de1595ddec9`, upstream tag commit `77a5fd6b768d23e20a08b2dd603c724dcde54b87`), audited strictly to confirm QPG absence; it predates QPG and MySQL `DQP`/`DQE`/`EET` and used `Randomly.smallNumber() + 1`.
- **Self-Contained Raw Input Rebuilds (`raw_inputs/`)**: All raw empirical inputs required to recompute `real_workload_corpus_frozen.json` (`freeze_real_workload_corpus.py`, via `raw_inputs/62_rq7_oracle_reach/logs.tar.gz`, 16 MB, SHA-256 `c7236d18...`), `strong_baseline_comparison.json` (`eval_strong_baselines.py --offline`), `real_fuzzer_summary.json` (`build_real_fuzzer_summary.py`), and the stock DQP audit (`audit_dqp_full_switches.py`) are bundled directly inside `raw_inputs/` (~30 MB, gzip-compressed where large) with zero dependency on parent repository directories. Optional full live rebuilds (`certify_pass_v4.py --reconcile --runs-dir <RUNS_DIR>`, `DUCKDB_PASSLOG_BIN=<BIN> python3 scripts/witness_repair_v4.py --evaluate`) remain supported when local build binaries are supplied.

---

## 4. Paper-to-Artifact Mapping

Every numerical claim in `paper_a_v4` is emitted deterministically from `data/*.json` via `scripts/gen_numbers_v4.py` (`numbers_v4.tex`) and `scripts/gen_figures_v4.py` (`figures/*.tex`).

| Paper Element | Section | Primary Data File(s) (`data/`) | Generator / Experimental Script (`scripts/`) | Reproduction Mode |
|---|---|---|---|---|
| **Fig. 1 (`fig:case`)** | §2.1 | — (diagram) | `gen_figures_v4.py` | `--from-json` |
| **Fig. 2 (`fig:overview`)** | §2.3 | — (architecture TikZ in §2) | `../sections/02_motivation.tex` | `--from-json` |
| **Prior-Work & Surface Tables** | §2.3, §3.2 | `real_fuzzer_summary.json` | `build_real_fuzzer_summary.py`, `gen_numbers_v4.py` | `--from-json` |
| **Real-Workload 220-Cell PassProbe Benchmark & Per-Rule/Disagreement Audit** | §4.1 | `real_workload_corpus_frozen.json`, `real_workload_probe_results.json` | `freeze_real_workload_corpus.py`, `eval_real_workload_probe.py`, `patches/mysql94-passprobe.patch`, `gen_numbers_v4.py` | `--from-json`, live `--run` |
| **Held-Out 72-Cell `gcov` Check & 432-Cell Component-Ablation Divergence + Trace-First** | §4.2 | `gcov_heldout_validation.json`, `strong_baseline_comparison.json`, `trace_validation_overhead.json` | `validate_gcov_heldout.py`, `eval_strong_baselines.py` (`--offline`/`--run`), `validate_trace_and_overhead.py`, `gen_numbers_v4.py` | `--from-json`, live `--run` |
| **Controlled Calibration, Wrapper Sensitivity & Fig. 3 (`fig:visibility`)** | §4.2 | `scaled_clean_calibration.json`, `strong_baseline_comparison.json`, `real_fuzzer_summary.json` | `certify_pass_v4.py --calibrate --grid scaled`, `eval_strong_baselines.py`, `gen_figures_v4.py`, `gen_numbers_v4.py` | `--from-json`, `--live-smoke` |
| **SQLancer Historical Reach/24h + Patched Multi-Table DQP (`main` `a513c877`)** | §5.1 | `real_fuzzer_summary.json`, `dqp_full_switch_audit.json`, `dqp_multitable_control.json` | `build_real_fuzzer_summary.py`, `audit_dqp_full_switches.py`, `audit_dqp_multitable_control.py`, `gen_numbers_v4.py` | `--from-json`, live `--run` |
| **Mozi 2,577-Cell Signal Calibration** | §5.2 | `real_fuzzer_summary.json`, `strong_baseline_comparison.json` | `build_real_fuzzer_summary.py`, `eval_strong_baselines.py --offline`, `gen_numbers_v4.py` | `--from-json` |
| **DuckDB 20k Pass-Log Sensor Audit** | §5.3 | `real_fuzzer_summary.json` | `build_real_fuzzer_summary.py`, `patches/build_duckdb_passlog.sh`, `gen_numbers_v4.py` | `--from-json`, `--live-smoke` |
| **TPC-H/TPC-DS/JOB Work Separation & Load/Epoch Stability** | §5.4 | `raw_corpus_reconciliation.json`, `mysql_load.json`, `substrate_epoch.json`, `mysql_epoch.json` | `certify_pass_v4.py --reconcile`, `gen_numbers_v4.py` | `--from-json` |
| **Clean CI Gating Comparison (Panel A n=22 & Panel B n=11, Oracles 1 & 2) + Role A** | §6.1 | `ci_gating_comparison.json`, `bug_recovery_results.json`, `qualifying_bugs.json`, `third_party_bugs.json` | `eval_ci_gating.py`, `eval_bug_recovery.py`, `probe_bugs.py`, `gen_numbers_v4.py` | `--from-json`, live `--run` |
| **Diagnostic Unblocking 3-Tier Actionability** | §6.2 | `witness_repair_results.json`, `strong_baseline_comparison.json` | `witness_repair_v4.py --evaluate --pools 1,2,3 --budget 6`, `eval_strong_baselines.py`, `gen_numbers_v4.py` | `--from-json` |
| **Post-Gating Upstream Follow-Ups (Role B-1, Role B-2, MariaDB LTS)** | §6.3 | `bug_recovery_results.json`, `mariadb_lts_regressions.json` | `eval_bug_recovery.py`, `eval_mariadb_lts_bugs.py`, `gen_numbers_v4.py` | `--from-json`, `--live-smoke` |

---

## 5. PVLDB Vol. 20 Reproducibility Specifications

- **(a) Code Compilation & Container Setup**:
  - Build the evaluation environment with `docker build -t paper-a-artifact .` (optional `--build-arg BUILD_DUCKDB_PASSLOG=1` compiles the read-only `duckdb-passlog` binary from DuckDB `v1.5.6` via `patches/build_duckdb_passlog.sh`, taking ~10–15 min depending on CPU cores).
  - Running inside the container:
    - To run `--from-json` and rebuild the parent manuscript PDF, mount the parent paper directory: `docker run --rm -v "$PWD/..:/paper_a_v4" -w /paper_a_v4/artifact paper-a-artifact bash ./reproduce_tables.sh --from-json`.
    - To run `--live-smoke` from inside the container, pass the host Docker socket and host networking: `docker run --rm -v /var/run/docker.sock:/var/run/docker.sock --network host -v "$PWD:/artifact" -w /artifact paper-a-artifact bash ./reproduce_tables.sh --live-smoke`.
- **(b) Input Data & Bundled Datasets**:
  - All `certify_pass_v4.py` and `eval_bug_recovery.py` schemas, substrates, and SQL fixtures are deterministically synthesized in Python with zero external downloads.
  - Pre-collected empirical datasets and raw-corpus aggregates (~15 MB across 19 JSON files in `data/*.json` plus ~30 MB of compressed raw inputs in `raw_inputs/`) are bundled and verified by `SHA256SUMS`.
- **(c) Execution Protocol & Expected Runtimes**:
  - `bash ./reproduce_tables.sh --from-json`: ~15–20 s (runs all 18 `--selftest` suites, byte-for-byte JSON-to-TeX parity checks, full `pdflatex`/`bibtex` build if the parent manuscript tree is present, zero-LLM AST audit, and `sha256sum -c SHA256SUMS`).
  - `bash ./reproduce_tables.sh --live-smoke`: ~35–45 s (ephemeral `@sha256:`-pinned MySQL 9.7.4/9.7.1/8.0.32/8.4.10 and MariaDB 12.3.3 Docker checks + DuckDB 1.5.6 check; automatic cleanup).
  - Additional live evaluations (`eval_real_workload_probe.py --run` ~56 s on `mysql94-passprobe:latest` + pinned `mysql@sha256:135bc87c...`; `eval_ci_gating.py --run` ~47 s across 17 pinned `@sha256:` DBMS digests; `validate_gcov_heldout.py --run --gcov-image mysql94-gcov:latest`; `audit_dqp_multitable_control.py --run --sqlancer-dir <PATH>` at pinned `sqlancer/sqlancer` `main` commit `a513c87781ed879e5aae6bc78f8b6c6056bd7a99` with `--random-seed 424242`; `eval_strong_baselines.py --run` with bootstrap seed `202604` + live 30-cell `Trace-First` check on pinned `mysql:9.7.4`) resolve all DBMS tags via `scripts/docker_pins.py` to immutable `@sha256:` digests and run in ephemeral containers (~1–8 min).
  - Full 432-cell live calibration (`certify_pass_v4.py --calibrate --grid scaled --engines mysql974,mysql8410,mariadb1233 --repeats 3`) and full upstream bug suite (`eval_bug_recovery.py`) take ~10–25 min depending on container cold-start speed.
- **(d) Hardware & OS Requirements**:
  - Evaluation host used for all experiments: `amd64/linux` (`x86_64`), 128 vCPUs, 503 GiB RAM, Docker Engine 28.0.2, Python 3.10+/3.11, and TeX Live 2026 (`pdfTeX` + `BibTeX` + `poppler-utils` `pdftotext`), executing against stock container images (`mysql:9.4.0`, `mysql:9.7.1`, `mysql:9.7.4`, `mariadb:12.3.3`, `postgres:18.6`, plus `mysql94-passprobe:latest` built from `patches/Dockerfile.mysql94-passprobe` for §4.1 and `mysql94-gcov:latest` built from `patches/Dockerfile.mysql94-gcov` for §4.2 blind `gcov` source validation; `data/gcov_heldout_validation.json` retains the historical local build tag provenance from the original run).
  - Minimum recommended resources: 4 CPU cores, 8 GB RAM, ~2 GB free disk for `--from-json` + `--live-smoke` core images (or ~15–20 GB disk if pulling all 28 historical DBMS tags in `docker_pins.json`; `--innodb-use-native-aio=0` is used on MySQL containers to avoid Linux host AIO slot exhaustion).
- **(e) Software Dependencies, Licenses & Zero-LLM Guarantee**:
  - Only unmodified open-source DBMS Docker images (`mysql`, `mariadb`, `postgres`, `pingcap/tidb`) plus `duckdb==1.5.6` and vendored `sqlglot==30.37.0` (`vendor/`) are used; no commercial or restricted-access software is required.
  - Zero LLM APIs, model weights, or network-client calls exist anywhere in the runtime or build pipeline (`ZERO_LLM_AUDIT.md`).
  - License: MIT for scripts, patches, and documentation; CC BY 4.0 for `data/*.json` (see [`LICENSE`](LICENSE)).
