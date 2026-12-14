# PVLDB Vol. 20 EA&B Reproducibility Artifact Package

**Paper Title**: *Certified Activation: Stopping False Greens in Query Optimizer Testing via Contrastive Certification and Diagnostic Unblocking [Experiment, Analysis & Benchmark]*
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
├── patches/                   # Build recipes & read-only DuckDB v1.5.6 pass-log instrumentation
│   ├── Dockerfile.mysql94-gcov# Reproducible MySQL 9.4.0 (-DENABLE_GCOV=ON) build for §4.1 validation
│   ├── duckdb-passlog.patch   # Unified diff against DuckDB v1.5.6 (069cc9f9b5be802405797faecc284961b07c70ef)
│   └── build_duckdb_passlog.sh# Standalone CMake+Ninja Release build script for duckdb-passlog
├── data/                      # 16 bundled verified JSON datasets (~13 MB)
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
│   ├── dqp_multitable_control.json    # SQLancer patched multi-table DQP ablation (seed 424242)
│   ├── gcov_heldout_validation.json   # Independent MySQL 9.4.0 gcov blind validation (72 cells)
│   ├── strong_baseline_comparison.json# Mozi/432-cell/30-cell Trace-First/cluster CIs/unblocking tiers
│   └── trace_validation_overhead.json # Source/EXPLAIN ANALYZE validation & overhead breakdown
├── vendor/                    # Vendored sqlglot==30.37.0 (zero external pip/network dependency for --selftest)
│   ├── sqlglot/
│   └── sqlglot-30.37.0.dist-info/
└── scripts/                   # Self-contained deterministic scripts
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
1. `--selftest` on all 13 core/evaluation scripts plus `audit_zero_llm.py` (14 suites total).
2. `gen_numbers_v4.py --data-dir "$ART/data"` and `gen_figures_v4.py --data-dir "$ART/data"` into an isolated staging directory, followed by `diff -u` byte-for-byte parity checks against `../numbers_v4.tex` and `../figures/*.tex` (when present).
3. `../build.sh --clean` (when present), verifying `11.50 <= body_pages <= 12.00`, `warnings=0`, `overfull=0`, `leaks=0`, and BibTeX `warning$ -- 0`.
4. `audit_zero_llm.py --check` and `sha256sum -c SHA256SUMS`.

*(Note: If running `--from-json` standalone without the parent manuscript directory, `gen_numbers_v4.py` and `gen_figures_v4.py` still regenerate `out/numbers_v4.tex` and the 3 TikZ figures under `out/figures/` directly from `data/`.)*

### 2.2 Ephemeral Live Smoke Verification (`--live-smoke`, ~35–45s)

```bash
bash ./reproduce_tables.sh --live-smoke
```

This launches **strictly ephemeral `paper-a-smoke-*` containers** from pinned local Docker images (`mysql:9.7.4`, `mariadb:12.3.3`, plus `eval_bug_recovery.py` ephemeral containers with `--smoke-prefix paper-a-smoke-`), verifies:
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
- **MySQL 9.4.0 `gcov` Validation Image (`patches/Dockerfile.mysql94-gcov`)**: To re-run the §4.1 blind C++ source-level `gcov` validation live, build the `gcov`-instrumented MySQL 9.4.0 image (`mysql94-gcov:latest`) and pass `--gcov-image mysql94-gcov:latest` (or set `MYSQL94_GCOV_IMAGE`):
  ```bash
  docker build -f patches/Dockerfile.mysql94-gcov -t mysql94-gcov:latest patches/
  python3 scripts/validate_gcov_heldout.py --run --gcov-image mysql94-gcov:latest
  ```
- **Pinned Upstream SQLancer Control (`--sqlancer-dir`)**: To re-run the §5.1 patched multi-table SQLancer DQP ablation (`scripts/audit_dqp_multitable_control.py --run`) from a standalone checkout, clone `https://github.com/sqlancer/sqlancer.git` at pinned commit `6a198da9856d2a099b5fa6e2cb5367751aa9d4bb` and pass `--sqlancer-dir <PATH>` (or set `SQLANCER_DIR`).
- **Optional Full Upstream Raw Rebuilds (Outside `--from-json`)**: The frozen outputs in `data/` (`raw_corpus_reconciliation.json`, `real_fuzzer_summary.json`, `witness_repair_results.json`) were generated from raw experiment logs and the `duckdb-passlog` binary. When those raw logs are supplied locally, `certify_pass_v4.py --reconcile --runs-dir <RUNS_DIR>`, `build_real_fuzzer_summary.py --evidence-dir <EVIDENCE_DIR> --vendor-dir <VENDOR_DIR>`, and `DUCKDB_PASSLOG_BIN=<BIN> SQLANCER_LOGS_TAR=<TAR> python3 scripts/witness_repair_v4.py --evaluate` re-derive them deterministically.

---

## 4. Paper-to-Artifact Mapping (Tables 1–14 & Figures 1–4)

Every numerical claim in `paper_a_v4` is emitted deterministically from `data/*.json` via `scripts/gen_numbers_v4.py` (`numbers_v4.tex`) and `scripts/gen_figures_v4.py` (`figures/*.tex`).

| Paper Element | Section | Primary Data File(s) (`data/`) | Generator / Experimental Script (`scripts/`) | Reproduction Mode |
|---|---|---|---|---|
| **Fig. 1 (`fig:case`)** | §2.1 | — (diagram) | `gen_figures_v4.py` | `--from-json` |
| **Fig. 2 (`fig:overview`)** | §2.3 | — (architecture TikZ in §2) | `../sections/02_motivation.tex` | `--from-json` |
| **Table 1 (`tab:prior_work`)** | §2.3 | `real_fuzzer_summary.json` | `gen_numbers_v4.py` | `--from-json` |
| **Table 2 (`tab:surfaces`)** | §3.2 | `real_fuzzer_summary.json` (TiDB boundary) | `gen_numbers_v4.py`, `build_real_fuzzer_summary.py` | `--from-json` |
| **Table 3 (`tab:baselines_ho`)** | §4.1 | `gcov_heldout_validation.json`, `strong_baseline_comparison.json`, `trace_validation_overhead.json` | `validate_gcov_heldout.py`, `eval_strong_baselines.py`, `validate_trace_and_overhead.py`, `gen_numbers_v4.py` | `--from-json`, live `--run` |
| **Table 4 (`tab:calibration`)** | §4.1–4.2 | `scaled_clean_calibration.json` | `certify_pass_v4.py --calibrate --grid scaled`, `gen_numbers_v4.py` | `--from-json`, `--live-smoke` (`R04:base`, `R03:order1`, leak audit) |
| **Fig. 3 (`fig:visibility`)** | §4.2, §5.2 | `scaled_clean_calibration.json`, `real_fuzzer_summary.json`, `strong_baseline_comparison.json` | `gen_figures_v4.py` | `--from-json` |
| **Table 5 (`tab:fp_decomp`)** | §4.3 | `scaled_clean_calibration.json`, `strong_baseline_comparison.json` | `certify_pass_v4.py --calibrate --grid scaled`, `eval_strong_baselines.py`, `gen_numbers_v4.py` | `--from-json`, `--live-smoke` |
| **Table 6 (`tab:sqlancer`)** | §5.1 | `real_fuzzer_summary.json`, `dqp_full_switch_audit.json`, `dqp_multitable_control.json` | `build_real_fuzzer_summary.py`, `audit_dqp_full_switches.py`, `audit_dqp_multitable_control.py`, `gen_numbers_v4.py` | `--from-json`, live `--run` |
| **Table 7 (`tab:mozi`)** | §5.2 | `real_fuzzer_summary.json`, `strong_baseline_comparison.json` | `build_real_fuzzer_summary.py`, `eval_strong_baselines.py`, `gen_numbers_v4.py` | `--from-json` |
| **Table 8 (`tab:duckdb`)** | §5.3 | `real_fuzzer_summary.json` | `build_real_fuzzer_summary.py`, `patches/build_duckdb_passlog.sh` | `--from-json`, `--live-smoke` (DuckDB 1.5.6) |
| **Table 9 (`tab:corpora`)** | §5.4 | `raw_corpus_reconciliation.json` | `certify_pass_v4.py --reconcile`, `gen_numbers_v4.py` | `--from-json` |
| **Table 10 (`tab:stability`)** | §5.4 | `mysql_load.json`, `substrate_epoch.json`, `mysql_epoch.json` | `gen_numbers_v4.py` | `--from-json` |
| **Table 11 (`tab:role_a`)** | §6.1 | `bug_recovery_results.json`, `qualifying_bugs.json`, `third_party_bugs.json`, `strong_baseline_comparison.json` | `eval_bug_recovery.py`, `probe_bugs.py`, `eval_strong_baselines.py`, `gen_numbers_v4.py` | `--from-json`, `--live-smoke` |
| **Table 12 (`tab:unblock_routing`)** | §6.2 | `witness_repair_results.json` | `witness_repair_v4.py`, `gen_numbers_v4.py` | `--from-json` |
| **Table 13 (`tab:actionability`)** | §6.2 | `witness_repair_results.json`, `strong_baseline_comparison.json` | `witness_repair_v4.py --evaluate --pools 1,2,3 --budget 6`, `eval_strong_baselines.py`, `gen_numbers_v4.py` | `--from-json` |
| **Fig. 4 (`fig:repair`)** | §6.2 | `witness_repair_results.json` | `gen_figures_v4.py` | `--from-json` |
| **Table 14 (`tab:bug_recovery`)** | §6.3 | `bug_recovery_results.json`, `mariadb_lts_regressions.json` | `eval_bug_recovery.py`, `eval_mariadb_lts_bugs.py`, `gen_numbers_v4.py` | `--from-json`, `--live-smoke` (`Bug#37308710`, `Bug#35634714`) |

---

## 5. PVLDB Vol. 20 Reproducibility Specifications

- **(a) Code Compilation & Container Setup**:
  - Build the evaluation environment with `docker build -t paper-a-artifact .` (optional `--build-arg BUILD_DUCKDB_PASSLOG=1` compiles the read-only `duckdb-passlog` binary from DuckDB `v1.5.6` via `patches/build_duckdb_passlog.sh`, taking ~10–15 min depending on CPU cores).
  - Running inside the container:
    - To run `--from-json` and rebuild the parent manuscript PDF, mount the parent paper directory: `docker run --rm -v "$PWD/..:/paper_a_v4" -w /paper_a_v4/artifact paper-a-artifact bash ./reproduce_tables.sh --from-json`.
    - To run `--live-smoke` from inside the container, pass the host Docker socket and host networking: `docker run --rm -v /var/run/docker.sock:/var/run/docker.sock --network host -v "$PWD:/artifact" -w /artifact paper-a-artifact bash ./reproduce_tables.sh --live-smoke`.
- **(b) Input Data & Bundled Datasets**:
  - All `certify_pass_v4.py` and `eval_bug_recovery.py` schemas, substrates, and SQL fixtures are deterministically synthesized in Python with zero external downloads.
  - Pre-collected empirical datasets and raw-corpus aggregates (~13 MB total across 16 JSON files) are bundled in `data/*.json` and verified by `SHA256SUMS`.
- **(c) Execution Protocol & Expected Runtimes**:
  - `bash ./reproduce_tables.sh --from-json`: ~10–15 s (runs all 14 `--selftest` suites, byte-for-byte JSON-to-TeX parity checks, full `pdflatex`/`bibtex` build if the parent manuscript tree is present, zero-LLM AST audit, and `sha256sum -c SHA256SUMS`).
  - `bash ./reproduce_tables.sh --live-smoke`: ~35–45 s (ephemeral MySQL 9.7.4/9.7.1/8.0.32/8.4.10 and MariaDB 12.3.3 Docker checks + DuckDB 1.5.6 check; automatic cleanup).
  - Additional live evaluations (`validate_gcov_heldout.py --run --gcov-image mysql94-gcov:latest` on `mysql:9.4.0` + `mysql94-gcov:latest`, `audit_dqp_multitable_control.py --run --sqlancer-dir <PATH>` at pinned `sqlancer/sqlancer` commit `6a198da9856d2a099b5fa6e2cb5367751aa9d4bb` with `--random-seed 424242`, `eval_strong_baselines.py --run` with bootstrap seed `202604` + live 30-cell `Trace-First` check on `mysql:9.7.4`) run in ephemeral containers and complete in ~2–8 min depending on warm container startup.
  - Full 432-cell live calibration (`certify_pass_v4.py --calibrate --grid scaled --engines mysql974,mysql8410,mariadb1233 --repeats 3`) and full upstream bug suite (`eval_bug_recovery.py`) take ~10–25 min depending on container cold-start speed.
- **(d) Hardware & OS Requirements**:
  - Evaluation host used for all experiments: `amd64/linux` (`x86_64`), 128 vCPUs, 503 GiB RAM, Docker Engine 28.0.2, Python 3.10+/3.11, and TeX Live 2026 (`pdfTeX` + `BibTeX` + `poppler-utils` `pdftotext`), executing against stock container images (`mysql:9.4.0`, `mysql:9.7.1`, `mysql:9.7.4`, `mariadb:12.3.3`, `postgres:18.6`, plus `mysql94-gcov:latest` built from `patches/Dockerfile.mysql94-gcov` for §4.1 blind `gcov` source validation; `data/gcov_heldout_validation.json` retains the historical local build tag provenance from the original run).
  - Minimum recommended resources: 4 CPU cores, 8 GB RAM, ~2 GB free disk for `--from-json` + `--live-smoke` core images (or ~15–20 GB disk if pulling all 28 historical DBMS tags in `docker_pins.json`; `--innodb-use-native-aio=0` is used on MySQL containers to avoid Linux host AIO slot exhaustion).
- **(e) Software Dependencies, Licenses & Zero-LLM Guarantee**:
  - Only unmodified open-source DBMS Docker images (`mysql`, `mariadb`, `postgres`, `pingcap/tidb`) plus `duckdb==1.5.6` and vendored `sqlglot==30.37.0` (`vendor/`) are used; no commercial or restricted-access software is required.
  - Zero LLM APIs, model weights, or network-client calls exist anywhere in the runtime or build pipeline (`ZERO_LLM_AUDIT.md`).
  - License: MIT for scripts, patches, and documentation; CC BY 4.0 for `data/*.json` (see [`LICENSE`](LICENSE)).
