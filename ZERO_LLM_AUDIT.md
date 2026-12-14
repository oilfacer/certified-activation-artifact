# Zero-LLM Static AST & Keyword Audit

- **Overall Verdict**: `PASS` (`0` failures)
- **Methodology**: Python `ast.parse` import inspection (`ast.Import` / `ast.ImportFrom`) + regex scan for LLM API endpoints/env-keys and shell network clients (`curl`/`wget`/etc.), excluding third-party `vendor/sqlglot/`.

## 1. Artifact Runtime & QA Scripts (`scripts/`)

| File | Status | LLM Imports | Network Imports | Endpoints | SHA-256 (prefix) |
|---|---|---|---|---|---|
| `scripts/audit_dqp_full_switches.py` | `PASS` | `0` | `0` | `0` | `770d4ed5b6d4` |
| `scripts/audit_dqp_multitable_control.py` | `PASS` | `0` | `0` | `0` | `26f7e2f4524d` |
| `scripts/audit_zero_llm.py` | `PASS` | `0` | `0` | `0` | `89444cd110ed` |
| `scripts/build_real_fuzzer_summary.py` | `PASS` | `0` | `0` | `0` | `f8c04378e17c` |
| `scripts/certify_pass_v4.py` | `PASS` | `0` | `0` | `0` | `a73463d9add2` |
| `scripts/eval_bug_recovery.py` | `PASS` | `0` | `0` | `0` | `aabd951f8a31` |
| `scripts/eval_mariadb_lts_bugs.py` | `PASS` | `0` | `0` | `0` | `38e581368db8` |
| `scripts/eval_strong_baselines.py` | `PASS` | `0` | `0` | `0` | `7d60904f48af` |
| `scripts/gen_figures_v4.py` | `PASS` | `0` | `0` | `0` | `04e9b99fca54` |
| `scripts/gen_numbers_v4.py` | `PASS` | `0` | `0` | `0` | `ec777bdd69fc` |
| `scripts/probe_bugs.py` | `PASS` | `0` | `0` | `0` | `4854858f7745` |
| `scripts/validate_gcov_heldout.py` | `PASS` | `0` | `0` | `0` | `d4e33526fce4` |
| `scripts/validate_trace_and_overhead.py` | `PASS` | `0` | `0` | `0` | `aabf3f6d2a75` |
| `scripts/witness_repair_v4.py` | `PASS` | `0` | `0` | `0` | `d454f60f08f4` |

## 2. Manuscript Generation Tools (`../tools/`, when present)

| File | Status | LLM Imports | Network Imports | Endpoints | SHA-256 (prefix) |
|---|---|---|---|---|---|
| `../tools/gen_figures_v4.py` | `PASS` | `0` | `0` | `0` | `4935aebe59da` |
| `../tools/gen_numbers_v4.py` | `PASS` | `0` | `0` | `0` | `578630013a00` |

## 3. Shell Scripts & LaTeX Sources (`*.sh`, `*.tex`)

| File | Status | Endpoints | Shell Net Calls | Prose `LLM` Mentions | SHA-256 (prefix) |
|---|---|---|---|---|---|
| `patches/build_duckdb_passlog.sh` | `PASS` | `0` | `0` | 0 | `3f3c96225e54` |
| `reproduce_tables.sh` | `PASS` | `0` | `0` | 3 | `490982aee097` |
| `../build.sh` | `PASS` | `0` | `0` | 0 | `e3db0d3c055c` |
| `../figures/fig_case.tex` | `PASS` | `0` | `0` | 0 | `5e1a62a3a147` |
| `../figures/fig_repair.tex` | `PASS` | `0` | `0` | 0 | `cfd317d14e0f` |
| `../figures/fig_visibility.tex` | `PASS` | `0` | `0` | 0 | `bc1716d49dd7` |
| `../macros.tex` | `PASS` | `0` | `0` | 0 | `312e5789a0d3` |
| `../main.tex` | `PASS` | `0` | `0` | 0 | `1e52c7d4c675` |
| `../numbers_v4.tex` | `PASS` | `0` | `0` | 0 | `15d1b2970c51` |
| `../preamble.tex` | `PASS` | `0` | `0` | 0 | `857b5adf476c` |
| `../sections/00_abstract.tex` | `PASS` | `0` | `0` | 0 | `aec524ceadc0` |
| `../sections/01_intro.tex` | `PASS` | `0` | `0` | 1 | `ef0c6d29697f` |
| `../sections/02_motivation.tex` | `PASS` | `0` | `0` | 0 | `fa3595168f35` |
| `../sections/03_certify.tex` | `PASS` | `0` | `0` | 0 | `685509e8b200` |
| `../sections/04_empirical_study.tex` | `PASS` | `0` | `0` | 0 | `7dbcb7fb93bd` |
| `../sections/05_fuzzer_study.tex` | `PASS` | `0` | `0` | 0 | `f15f727cee61` |
| `../sections/06_eval_repair.tex` | `PASS` | `0` | `0` | 0 | `e6e594ed4d61` |
| `../sections/07_discussion_related_conclusion.tex` | `PASS` | `0` | `0` | 1 | `5685e9a5b075` |

_Prose `LLM` mentions in `.tex` files are strictly zero-LLM methodology statements and a single related-work citation (`\cite{mang2026argus}`)._
