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
| `scripts/eval_ci_gating.py` | `PASS` | `0` | `0` | `0` | `57de1e1d6599` |
| `scripts/eval_mariadb_lts_bugs.py` | `PASS` | `0` | `0` | `0` | `7c2e1beb4573` |
| `scripts/eval_real_workload_probe.py` | `PASS` | `0` | `0` | `0` | `09ee5f1d52cb` |
| `scripts/eval_strong_baselines.py` | `PASS` | `0` | `0` | `0` | `f84393275a77` |
| `scripts/freeze_real_workload_corpus.py` | `PASS` | `0` | `0` | `0` | `1ac0d374bc52` |
| `scripts/gen_figures_v4.py` | `PASS` | `0` | `0` | `0` | `810f47235fbd` |
| `scripts/gen_numbers_v4.py` | `PASS` | `0` | `0` | `0` | `c847eeb4c4b8` |
| `scripts/probe_bugs.py` | `PASS` | `0` | `0` | `0` | `1fdfd46451d3` |
| `scripts/validate_gcov_heldout.py` | `PASS` | `0` | `0` | `0` | `94fb1d9ced11` |
| `scripts/validate_trace_and_overhead.py` | `PASS` | `0` | `0` | `0` | `06dc5f7eb3b0` |
| `scripts/witness_repair_v4.py` | `PASS` | `0` | `0` | `0` | `d454f60f08f4` |

## 2. Manuscript Generation Tools (`../tools/`, when present)

| File | Status | LLM Imports | Network Imports | Endpoints | SHA-256 (prefix) |
|---|---|---|---|---|---|
| `../tools/gen_figures_v4.py` | `PASS` | `0` | `0` | `0` | `0ff2d094cfab` |
| `../tools/gen_numbers_v4.py` | `PASS` | `0` | `0` | `0` | `14756b93e845` |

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
| `../numbers_v4.tex` | `PASS` | `0` | `0` | 0 | `0e75b08c4ff3` |
| `../preamble.tex` | `PASS` | `0` | `0` | 0 | `857b5adf476c` |
| `../sections/00_abstract.tex` | `PASS` | `0` | `0` | 1 | `2de698bbda21` |
| `../sections/01_intro.tex` | `PASS` | `0` | `0` | 1 | `dc9992fd3dcf` |
| `../sections/02_motivation.tex` | `PASS` | `0` | `0` | 0 | `1cd8f09e4877` |
| `../sections/03_certify.tex` | `PASS` | `0` | `0` | 0 | `d3144ff70bb5` |
| `../sections/04_empirical_study.tex` | `PASS` | `0` | `0` | 0 | `456d3e455c3b` |
| `../sections/05_fuzzer_study.tex` | `PASS` | `0` | `0` | 0 | `004433910ad5` |
| `../sections/06_eval_repair.tex` | `PASS` | `0` | `0` | 0 | `b5b05a94f17c` |
| `../sections/07_discussion_related_conclusion.tex` | `PASS` | `0` | `0` | 1 | `13a452d62421` |

_Prose `LLM` mentions in `.tex` files are strictly zero-LLM methodology statements and a single related-work citation (`\cite{mang2026argus}`)._
