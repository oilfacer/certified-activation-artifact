# Zero-LLM Static AST & Keyword Audit

- **Overall Verdict**: `PASS` (`0` failures)
- **Methodology**: Python `ast.parse` import inspection (`ast.Import` / `ast.ImportFrom`) + regex scan for LLM API endpoints/env-keys and shell network clients (`curl`/`wget`/etc.), excluding third-party `vendor/sqlglot/`.

## 1. Artifact Runtime & QA Scripts (`scripts/`)

| File | Status | LLM Imports | Network Imports | Endpoints | SHA-256 (prefix) |
|---|---|---|---|---|---|
| `scripts/audit_dqp_full_switches.py` | `PASS` | `0` | `0` | `0` | `ab95bf699375` |
| `scripts/audit_dqp_multitable_control.py` | `PASS` | `0` | `0` | `0` | `495e1dc4c8d6` |
| `scripts/audit_zero_llm.py` | `PASS` | `0` | `0` | `0` | `89444cd110ed` |
| `scripts/build_real_fuzzer_summary.py` | `PASS` | `0` | `0` | `0` | `46d6e208cbba` |
| `scripts/certify_pass_v4.py` | `PASS` | `0` | `0` | `0` | `ec15728030c5` |
| `scripts/docker_pins.py` | `PASS` | `0` | `0` | `0` | `714e384fd911` |
| `scripts/eval_bug_recovery.py` | `PASS` | `0` | `0` | `0` | `e680676e5507` |
| `scripts/eval_ci_gating.py` | `PASS` | `0` | `0` | `0` | `42d70a1c469e` |
| `scripts/eval_mariadb_lts_bugs.py` | `PASS` | `0` | `0` | `0` | `7c2e1beb4573` |
| `scripts/eval_real_workload_probe.py` | `PASS` | `0` | `0` | `0` | `5e96e0cb150c` |
| `scripts/eval_strong_baselines.py` | `PASS` | `0` | `0` | `0` | `f84393275a77` |
| `scripts/freeze_real_workload_corpus.py` | `PASS` | `0` | `0` | `0` | `2d7a61278ecc` |
| `scripts/gen_figures_v4.py` | `PASS` | `0` | `0` | `0` | `810f47235fbd` |
| `scripts/gen_numbers_v4.py` | `PASS` | `0` | `0` | `0` | `927c6206c2ce` |
| `scripts/probe_bugs.py` | `PASS` | `0` | `0` | `0` | `1fdfd46451d3` |
| `scripts/validate_gcov_heldout.py` | `PASS` | `0` | `0` | `0` | `94fb1d9ced11` |
| `scripts/validate_trace_and_overhead.py` | `PASS` | `0` | `0` | `0` | `06dc5f7eb3b0` |
| `scripts/witness_repair_v4.py` | `PASS` | `0` | `0` | `0` | `d454f60f08f4` |

## 2. Manuscript Generation Tools (`../tools/`, when present)

| File | Status | LLM Imports | Network Imports | Endpoints | SHA-256 (prefix) |
|---|---|---|---|---|---|
| `../tools/gen_figures_v4.py` | `PASS` | `0` | `0` | `0` | `0ff2d094cfab` |
| `../tools/gen_numbers_v4.py` | `PASS` | `0` | `0` | `0` | `29075297997a` |

## 3. Shell Scripts & LaTeX Sources (`*.sh`, `*.tex`)

| File | Status | Endpoints | Shell Net Calls | Prose `LLM` Mentions | SHA-256 (prefix) |
|---|---|---|---|---|---|
| `patches/build_duckdb_passlog.sh` | `PASS` | `0` | `0` | 0 | `3f3c96225e54` |
| `reproduce_tables.sh` | `PASS` | `0` | `0` | 3 | `0126e85ae56f` |
| `../build.sh` | `PASS` | `0` | `0` | 0 | `e3db0d3c055c` |
| `../figures/fig_case.tex` | `PASS` | `0` | `0` | 0 | `562a8c16219a` |
| `../figures/fig_repair.tex` | `PASS` | `0` | `0` | 0 | `cfd317d14e0f` |
| `../figures/fig_visibility.tex` | `PASS` | `0` | `0` | 0 | `267f78649a77` |
| `../macros.tex` | `PASS` | `0` | `0` | 0 | `312e5789a0d3` |
| `../main.tex` | `PASS` | `0` | `0` | 0 | `cf9a62184c99` |
| `../numbers_v4.tex` | `PASS` | `0` | `0` | 0 | `bd4f6c08f132` |
| `../preamble.tex` | `PASS` | `0` | `0` | 0 | `857b5adf476c` |
| `../sections/00_abstract.tex` | `PASS` | `0` | `0` | 1 | `5d5b0f9dde4c` |
| `../sections/01_intro.tex` | `PASS` | `0` | `0` | 1 | `4b1aaa63d628` |
| `../sections/02_motivation.tex` | `PASS` | `0` | `0` | 0 | `b73d73a81ea2` |
| `../sections/03_certify.tex` | `PASS` | `0` | `0` | 0 | `d3144ff70bb5` |
| `../sections/04_empirical_study.tex` | `PASS` | `0` | `0` | 0 | `ff23c0273789` |
| `../sections/05_fuzzer_study.tex` | `PASS` | `0` | `0` | 0 | `d63f4ff6a99c` |
| `../sections/06_eval_repair.tex` | `PASS` | `0` | `0` | 0 | `4b4ff9c9da5e` |
| `../sections/07_discussion_related_conclusion.tex` | `PASS` | `0` | `0` | 1 | `a3af628889db` |

_Prose `LLM` mentions in `.tex` files are strictly zero-LLM methodology statements and a single related-work citation (`\cite{mang2026argus}`)._
