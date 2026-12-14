# FINDINGS v2 + v3 — 规则激活观测闭环（structure / annotation / physical / result 分层）

- 状态：v2 结论（2026-11-14）。取代 v1 FINDINGS（v1 在 git 历史 `aff92db` 前后；旧数字只允许在本文明确标注 **pre-v2 / historical** 的地方出现）。
- 分支：`explore/observability-closure`；隔离基线 `183977d`；`main` = `6e8349f3f7027c0a3f5f538a600cc421d7b77e1c`（未动）。
- v3 addendum（2026-11-14）：t5 补做 **E2 500-query 消融**（§3.3）；t9 独立复核全部 v3 数字（`verify/report_v3.md`，211/211 checks；t14 后；t9 原 214/214）；t1–t3 完成 **M0 搜索闭环设计、M1 2k 特征交叉、M2 零触发 LLM 冷启动**；t4 完成 **5 个 MySQL EXISTS+LIMIT 候选裁决**；t6–t8 完成 **P1 写面/高危族规格、实现与首轮矩阵**。v3 结果集中在 §12；P1 已由 t14 修复重跑并给出最终矩阵（§12.5）。v2 正文数字与既有验收不变。
- 数据/报告口径：本文每个数字都能追到 `fuzz/data/`、`mine/data/`、`meta/data/`、`harness/data/`、`search/data/`、`surface/data/` 的报告或 JSONL；独立复核见 `verify/report.md`（v2）与 `verify/report_v3.md`（v3）。
- 结论：**0 个新 bug、0 个 prevalence 声明**；DuckDB 与 PostgreSQL 轨道 0 个未解释候选；MySQL 的 5 个 EXISTS+LIMIT 候选已裁决为同一已知家族 `known_family`（docs/02 G / #121019，§5.2/§12.4），**不是 5 个独立 bug、也不是 stable_bug**。v2 修复的是观测语义与覆盖缺口；v2/v3 的阴性结果是“在固定语料上未发现可复现缺陷”，不是“优化器无缺陷”。

## 0. 结论摘要

1. **PassLog 语义已拆开**：`structure_changed`（逻辑计划结构变化，fired 的 v2 定义）与 `annotation_changed`（只改基数/估算注释）不再混在 `changed` 里；`changed` 仅作为 legacy 别名。E1 上 structure-fired 72,547 个 `(query, rule)` 对；annotation-only 19,996 对，且全部是 `JOIN_ORDER`。
2. **“fired 但 plan 不变”的比例为 11.61%**：8,423/72,547（Wilson 95% [11.38, 11.85]）。旧 `changed` 口径把 annotation 变化也算成 fired，该口径已整体作废；v2 只把 `structure_changed` 当 fired。physical-silent 14,053/72,547 = 19.37%。
3. **结果差异没有升级为缺陷**：E1 587 个 `(query, rule)` result_diff 对（0.809%），其中 584 落在 order-sensitive 查询；3 个非 order-sensitive 对全部是 `b11629`/`b18781` 的 `BUILD_SIDE_PROBE_SIDE`，属于已知 tie/顺序边界，经复核没有形成候选。E3 oracle 1,727 对全部等价、0 unexplained；targeted 10k 的 431 个 result-diff entries 经 triage 为 0 candidates；DuckDB combo 24,000 arms 为 0 candidates。
4. **两个覆盖缺口已补掉**：`COMMON_AGGREGATE` 与 `UNNEST_REWRITER` 从 0 fired 变为可触发（targeted 10k 中分别为 664/666 行、667/667 行）；`TOP_N` 的常量 OFFSET 族也补上（667/667）。另有 12 条规则在 20k 上仍 0 fired。
5. **三个引擎轨道分开表述**：DuckDB rule-pair 是 plan-only 阴性；MySQL 是 switch/trace/plan/result 四平面的阴性（5 个 EXISTS+LIMIT 候选已裁决为同一 `known_family`，不是 5 个 bug，见 §12.4）；PostgreSQL 是 ROLLUP/HAVING 的语义一致率研究（99.8%，不是 bug oracle）。三者不能合并成一个“跨引擎结论”。
6. **验收**：A1′–A8′ 全部 PASS（t14 时 359/359 个非文档硬检查；t15 重写文档后全量复跑 362/362，A10 由 HANDOFF 转为 PASS 3/3）。独立 replay：targeted 19/20 与归档一致（1 条 tie 类 flaky，0 unexplained）；combo 20/20 canonical plan/result 一致；MySQL 20/20 为归档结果（未独立重放，明确标注）。
7. **E2 500-query 消融（v3 补，§3.3）**：500 条按 generation batch 分层（5/batch × 100），与 trigger 训练集零重叠（`e2_holdout_qids.txt` sha256 `15c9f526…`）。no-family headline 与 family-included 均为 11/14 条 learned（lift≥2 且 recall≥0.5）；family one-hot 仅改变 129/7,000（1.84%）预测、最大 |Δlift| 3.29。逐 family LOMO 168 个单元中 112 个预测完全不变；9 个单元 lift 相对下降 ≥20%（分散在 8 family / 7 rule），只有 `TOP_N_WINDOW_ELIMINATION`×`sc_limit1` 出现 ≥50% 的硬依赖（删除该 family 后该规则在 500 条上预测正例 0，Δlift −12.22）。特征组消融只有 3/14 条规则达到 ≥50% 相对下降，E2 字面验收（≥5 条）未满足。
8. **搜索闭环（v3，M0–M2，§12.1–§12.3）**：M0 的闭世界证据把 153 对规则空间划成 113 观测 / 17 结构性阻断 / 23 可达未观测，R1×R2 在 v2 三语料上 0 共触发；M1 用触发图特征交叉在 2,000 条上首次补齐 **5 对从未共触发规则对**（CTE_INLINING×FILTER_PULLUP 584、CTE_INLINING×LATE_MATERIALIZATION 256、BUILD_SIDE_PROBE_SIDE×LATE_MATERIALIZATION 22、FILTER_PULLUP×LATE_MATERIALIZATION 22、CTE_INLINING×EMPTY_RESULT_PULLUP 20），证伪“v2 不相交是优化器约束”；M2 真实 LLM 冷启动闭合 **7/12（A black-box）+ 2/5（B gray-box）**，9 条模板在新进程 9/9 重放。C1 的 JOIN_FILTER_PUSHDOWN 与 C3 的 `has_agg=0` 形状仍未闭合，作为反例保留。
9. **MySQL 5 候选（v3，t4，§12.4）**：全部归约到同一最小核（`SELECT t0.id FROM t0 WHERE EXISTS(SELECT 1 FROM t1 WHERE t1.t0_id = t0.id LIMIT 1)`），16 臂中恰 4 臂（s2d=1 & semijoin=0）返回 1 行 vs 正确 2 行；2 个独立实例 + 逆序插入 + 5 repeats/arm 零抖动；MySQL 9.7.4/26.7.0/26.10.0 复现，MariaDB/PG 正确；只读事务内仍复现，写计数器与 checksum 不变。机制与 docs/02 G #121019 的 materialized derived table + `Limit table size: 1 unique row(s)` 一致，裁决 `known_family`，不是新 stable bug。
10. **P1 写面（v3，t6–t8 + t13/t14）**：规格/实现已完成（W1–W12 + H1–H6、S1–S12、fail-closed 状态检查）；t9 发现 **F1/F2/F3** 三个实现级问题，t13 修复、t14 全量重跑，最终矩阵 9,152 cells、candidates `[]`（§12.5）。首轮矩阵不作最终结论，也不把 `0 candidate` 读成写面无 bug 率。

## 1. 观测架构：S / W1L·W1P / R / W5 与两套语义

| 面 | 本轮实现 | 能回答 | 不能回答 |
|---|---|---|---|
| **S（pass log 真值）** | instrumented DuckDB（`sensor/duckdb/`），`runs/bin/duckdb-passlog`；每条语句的 pass 组：`ran`、`structure_changed`、`annotation_changed`、`changed`（legacy） | 规则是否被调用、是否改变逻辑计划结构 | 规则是否被执行到、是否改变最终计划、是否改变结果 |
| **W1L / W1P（disabled 反事实）** | 对每条 structure-fired 规则跑一次逐规则 disabled 臂，比较 canonical logical / physical plan | fired 是否影响最终计划（influenced） | 是否影响语义 |
| **R（tie-normalized result）** | 默认臂 vs disabled 臂的结果 multiset hash；仅全序 ORDER BY 且 `order_sensitive` 时按序 | 结果是否变化（候选入口） | 变化是否为 bug |
| **W5（MySQL optimizer_trace）** | `harness/mysql_combo.py`：16 个 optimizer_switch 组合，TREE+JSON plan、trace events、errno、tie-normalized result | MySQL 侧“事件是否出现”与开关组合差分 | MySQL 没有 S 层 pass log；事件出现 ≠ 规则被选择/执行 |

**两套语义（v2 的核心修正）**：

- `fired(r)`（S 层，v2）= `ran(r)` ∧ `structure_changed(r)=true`。`structure_changed` 是 pass 内逻辑计划结构 hash 变化；`annotation_changed` 只表示计划文本里的基数/估算注释变化。旧字段 `changed` 保留为 legacy 别名（等价于 v1 的 `changed`），只用于历史重建。
- `influenced(r)`（W1L 层）= 默认 canonical logical plan ≠ disabled 臂 canonical logical plan；`physical_influenced(r)` 同理。两者是不同问题：fired 是 pass-local，influenced 是“最终计划是否受影响”；gap mining 用 influenced，不能把 plan 变化叫 bug。
- `annotation_only(r)` = `annotation_changed(r)` ∧ ¬`structure_changed(r)`；`plan_silent(r)` = fired ∧ ¬logical plan changed；`physical_silent(r)` = fired ∧ ¬physical plan changed；`result_diff(r)` = tie-normalized 结果不同（候选，不是结论）。
- 基线/分母纪律：所有率的分母是实际执行的查询/规则对，不是生成 SQL 数；逐规则率仅在 n≥30 报 Wilson 95% CI。`pilot/` 只作校准先验，不作 prevalence。

## 2. E1 v2：20k 语料与结构/注释分离

语料：`fuzz/data/e1_20k.jsonl`，20,000 条，constrained+feedback，seed 7，`s_base`，0 error；sha256 `817d747b72e25adf18c67089504d161fe35514be35c4d836962d63e33fc3c09d`；117.3 MiB；生成用时 962.9 s（batch）/1,621.0 s（wall）。

### 2.1 headline

| 指标 | v2 值 | 口径 |
|---|---|---|
| structure-fired pairs | **72,547** | `fired = ran ∧ structure_changed` |
| annotation-only pairs | **19,996** | 全部 `JOIN_ORDER`；占 ran pairs 的 3.33% |
| legacy pairs（changed ∪ annotation） | **92,543** | 仅用于和旧 artifact 对账 |
| plan-silent | **8,423 / 72,547 = 11.61%**，Wilson [11.38, 11.85] | fired 但 logical plan 不变 |
| physical-silent | **14,053 / 72,547 = 19.37%**，Wilson [19.08, 19.66] | fired 但 physical plan 不变 |
| result_diff pairs | **587 / 72,547 = 0.809%**，Wilson [0.747, 0.877] | tie-normalized |
| 其中 order-sensitive | **584** | 587 中的 584 |
| 非 order-sensitive | **3** | `b11629`/`b18781` 的 `BUILD_SIDE_PROBE_SIDE`，见 §7 |
| 有 result_diff 的 cells | **427 / 20,000 = 2.14%** | 至少一个规则 result_diff=true |
| order-sensitive cells | **16,962 / 20,000 = 84.81%** | 查询级 |
| 完全无变化 cells | **6** | 无 fired/plan/physical/result |
| 平均 structure-fired rules/cell | **3.6273** | 72,547/20,000 |

历史对照（**pre-v2 / historical，不可当作现行值**）：旧 artifact 的 fired 对数与 v2 legacy 差 **+15**（v2 92,543；旧语料 sha `df268746…`，commit `f68e88d`），来自语料重生成（同生成器/种子下的样本漂移），不是规则行为变化；v2 一律以 72,547 为 fired 分母。

### 2.2 逐规则（structure-fired；annotation 单列）

| 规则 | structure | annotation | legacy | plan-silent v2 |
|---|---:|---:|---:|---:|
| STATISTICS_PROPAGATION | 16,335 | 0 | 16,335 | 0 |
| FILTER_PUSHDOWN | 16,292 | 0 | 16,292 | 1,566 (9.61%) |
| EXPRESSION_REWRITER | 11,524 | 0 | 11,524 | 5,911 (51.29%) |
| TOP_N | 7,048 | 0 | 7,048 | 10 (0.14%) |
| UNUSED_COLUMNS | 4,594 | 0 | 4,594 | 133 (2.90%) |
| JOIN_FILTER_PUSHDOWN | 3,119 | 0 | 3,119 | 0 |
| BUILD_SIDE_PROBE_SIDE | 3,064 | 0 | 3,064 | 2 (0.07%) |
| IN_CLAUSE | 2,860 | 0 | 2,860 | 301 (10.52%) |
| CTE_INLINING | 2,582 | 0 | 2,582 | 0 |
| TOP_N_WINDOW_ELIMINATION | 1,637 | 0 | 1,637 | 0 |
| LATE_MATERIALIZATION | 1,390 | 0 | 1,390 | 3 (0.22%) |
| DELIMINATOR | 749 | 0 | 749 | 1 (0.13%) |
| REORDER_FILTER | 530 | 0 | 530 | 0 |
| FILTER_PULLUP | 449 | 0 | 449 | 449 (100%) |
| LIMIT_PUSHDOWN | 358 | 0 | 358 | 46 (12.85%) |
| COMMON_AGGREGATE | 8 | 0 | 8 | 0 |
| EMPTY_RESULT_PULLUP | 4 | 0 | 4 | 0 |
| JOIN_ORDER | 4 | **19,996** | 20,000 | 1/4 |

注：`JOIN_ORDER` 的 19,996 是 annotation-only，不能算进 fired；这也是旧 `changed` 口径与 v2 11.61% 差异的主要来源。逐规则完整 CI 见 `mine/data/lag_map.md` §2–§3。

### 2.3 E5 基线与采样口径

| 语料 | structure-fired | annotation-only | legacy | plan-silent（v2 口径） |
|---|---:|---:|---:|---:|
| random 2k | 6,173 | 2,000 | 8,173 | 17.16% |
| feedback 2k | 6,318 | 2,000 | 8,318 | 16.87% |
| e5 constrained 2k | 7,266 | 1,999 | 9,265 | 11.09% |

`pilot2k` 与 e5 是重复集（同 SQL/constraint/features/pass 结构，只有 ts/batch/部分 result_diff 不同），**排除**，不进入对照。E5 的结论只是“约束轴在本语料上 plan-silent 更低”，不是“约束搜索更好”的普适结论。

## 3. lag map 与 trigger map

### 3.1 lag map（`mine/data/lag_map.md`，HEAD `0cf52eb`）

- 30 条规则在 E1 上 `ran`；18 条有 structure-fired；12 条从未 structure-fired（每规则跑满 20,000 次）。
- structure→plan 变化率 88.39% [88.15, 88.62]；structure→physical 变化率 80.63% [80.34, 80.92]；structure→result 变化率 0.809%。
- `FILTER_PULLUP` 是唯一 plan-silent 100% 的规则（449/449）；`EXPRESSION_REWRITER` 51.29%（5,911/11,524）次之；其余规则 ≤12.85%。
- 家族条件表（§6）显示 `sc_having_no_group` 41.21%、`sc_empty_agg` 35.39%、`sc_group_card` 15.20% 是 plan-silent 最高的三个家族；`sc_limit1` 3.21% 最低。
- 约束：JSONL 无法识别“未 fired 但影响了计划”的反向情况；这部分由 blindspot probe（§6.3）用 forced-disabled 臂估计。

### 3.2 trigger map（`mine/data/trigger_map.md/.json`，commit `63af08a`）

- headline 是 **no-family** 模型：33 个特征（13 atoms + 20 structural）；family 只作 §3.3 的 E2 消融（family-included 48 维 + 逐 family LOMO），避免 family one-hot 泄漏。
- 14 条规则 eligible（≥50 fired 且 ≥50 unfired），11 条 learned（lift≥2）；4 条 degenerate：`LIMIT_PUSHDOWN`（base 1.79% <2%，n=358）、`COMMON_AGGREGATE`（n=8）、`EMPTY_RESULT_PULLUP`（n=4）、`JOIN_ORDER`（structure n=4；19,996 是 annotation，不建模）。
- `FILTER_PULLUP`：lift **20.50×**，block-bootstrap 95% CI **[17.85, 23.11]**，precision 46.03%，recall 98.64%，base 2.25%，BH q=2.6e-143。
- BH m=14，14 条全部显著（α=.05）；LOMO 123 个 rule-family 对（14 规则 × 至多 12 个 present family，500 held-out queries/family）。
- **4 条 phi 反例仍成立**：`IN_CLAUSE` 的 `has_in_subquery` 不可达（n=0；IN (SELECT) 在 binder 变成 mark join，不走 InClauseRewriter）；`TOP_N` 的 `has_offset` 在语料中从未出现（n=0；常量 OFFSET 族由 T3a 补在生成器侧）；`COMMON_AGGREGATE` fired 8 次但 0 次落在 phi 内；`UNNEST_REWRITER` 在 E1 上 zero-fired（E1 用 T3a 之前的 pinned 生成器）。
- 注册表只覆盖 30 条运行规则中的 **5/30**（3 aligned_top_feature：FILTER_PUSHDOWN/IN_CLAUSE/TOP_N；2 not_fitted：COMMON_AGGREGATE/UNNEST_REWRITER）；其余 25 条没有 phi 可比，不能读成“一致”。
- `mine/check_maps.py` 独立重算 264 项检查全部 PASS；lag sanity 20 个 seeded cells 0 mismatch。
- v3 的 **E2 500-query 消融**见 §3.3；它只新增 500 条子集上的 headline / family-included / 逐 family LOMO，不改变本节 v2 的 6,030 条 held-out 数字。

### 3.3 E2 500-query held-out 消融（v3 补，`mine/data/e2_ablation.md/.json`）

- **目的**：回答“headline 的 33 维特征引导是否只是 family 标签的代理”，并补 I2 的 E2 缺口；全部数字由 v3 脚本重算，不引用 v1。
- **500 集合可复现**：只从 trigger 的 6,030 条 held-out 池抽取（与 13,970 条训练集零重叠），每个 generation batch 抽 5 条（100 batch × 5），批内按 `sha1(f"{seed}:e2:{qid}")` 前 8 字节排序；qid 列表排序后 sha256 = `15c9f5266b04de07e02eab4523f383ec4179234b1622702c5e95b11f75cc83f4`（500 条，见报告附录 A）。seed=7；脚本 `mine/e2_ablation.py` sha256 `0528a70ccdfe660bac85da7f94487faab6463d89b55819cbe7acbad402229f885`。
- **四种口径同集合**：headline（33 = 13 atoms + 20 structural）、family-included（48 = +15 family one-hot）、逐 family LOMO（训练集删除该 family 的全部行后重训 family-included，在**完整 500 条**上评估；另报 500∩family 的 v2 兼容视图）、特征组消融（−atoms 只留 structural、−structural 只留 atoms）。CART 超参与 v2 相同（depth 4、min_leaf 30、balanced）；precision/recall 用 Wilson 95%，lift = precision / 全语料 base，lift CI 用 100 个 batch 作 block 的 1000 次 bootstrap。
- 复现校验：headline 在 6,030 条 held-out 上对 trigger_map v2 的 precision/recall/lift/predicted_positives 逐规则 0 差；500 条 lift≥2 的规则数 11，与 6,030 的 11 一致，逐规则 lift Spearman 0.991（max |Δlift| 1.52，LATE_MATERIALIZATION 8.18 vs 9.70）。

| 规则 | headline lift（500） | family lift（500） | Δlift | LOMO 最差 family Δlift（完整 500） | LOMO ≥20%↓单元 |
|---|---:|---:|---:|---|---:|
| `BUILD_SIDE_PROBE_SIDE` | 4.73× | 4.73× | +0.00 | sc_exists_limit −1.03 | 1 |
| `CTE_INLINING` | 7.75× | 7.75× | +0.00 | sc_derived_group +0.00 | 0 |
| `DELIMINATOR` | 7.16× | 7.73× | +0.57 | sc_limit1 −3.71 | 3 |
| `EXPRESSION_REWRITER` | 1.51× | 1.51× | +0.00 | sc_rollup −0.14 | 0 |
| `FILTER_PULLUP` | 20.42× | 20.42× | +0.00 | sc_rollup −3.45 | 0 |
| `FILTER_PUSHDOWN` | 1.23× | 1.23× | +0.00 | sc_leftjoin_null −0.06 | 0 |
| `IN_CLAUSE` | 5.00× | 6.51× | +1.52 | sc_not_in −1.52 | 1 |
| `JOIN_FILTER_PUSHDOWN` | 6.41× | 6.41× | +0.00 | sc_leftjoin_null −0.79 | 0 |
| `LATE_MATERIALIZATION` | 8.18× | 7.87× | −0.31 | sc_topn −3.38 | 1 |
| `REORDER_FILTER` | 5.01× | 4.68× | −0.33 | sc_rollup −1.98 | 1 |
| `STATISTICS_PROPAGATION` | 1.20× | 1.18× | −0.02 | sc_in_list +0.00 | 0 |
| `TOP_N` | 2.38× | 2.41× | +0.04 | sc_exists_limit −0.34 | 0 |
| `TOP_N_WINDOW_ELIMINATION` | 8.93× | 12.22× | +3.29 | sc_limit1 −12.22 | 1 |
| `UNUSED_COLUMNS` | 3.41× | 3.39× | −0.02 | sc_having_no_group −0.74 | 1 |

- **结论 1（特征引导有效）**：11/14 条 learned；中位 lift 5.01×，最高 FILTER_PULLUP 20.42×，最低 STATISTICS_PROPAGATION 1.20×；recall 63.46%–100%。
- **结论 2（family one-hot 不是驱动力）**：family-included 与 headline 的 learned 集合相同（11/14）；预测不同的查询 129/7,000（1.84%），最大 |Δrecall| 11.76pp；只有 3 条规则 |Δlift|≥0.5（TOP_N_WINDOW_ELIMINATION +3.29、IN_CLAUSE +1.52、DELIMINATOR +0.57），其余 ≤0.33。headline 的 no-family 口径成立。
- **结论 3（不是“效果集中在少数 family”）**：168 个 rule×family LOMO 单元中 112 个预测完全不变；9 个单元 lift 相对下降 ≥20%，分散在 8 个 family / 7 条规则。唯一 ≥50% 的硬依赖是 `TOP_N_WINDOW_ELIMINATION`×`sc_limit1`（删除 sc_limit1 后该规则在 500 条上预测正例 0，Δlift −12.22，38 条预测翻转；训练少 1,182 行）；`sc_limit1` 也是唯一命中 ≥2 个下降单元的 family（2/9）。下降更多落在稀有规则（DELIMINATOR 3/9）。最大绝对变化 24.13× 出现在 FILTER_PULLUP×sc_empty_agg，且方向为**上升**，不是下降。
- **结论 4（E2 字面验收未满足）**：−atoms 2/14、−structural 1/14、任一特征组 3/14 条规则 lift 相对下降 ≥50%（<5）；应写成“引导力主要来自 atoms+structural 的组合，没有单一特征组可独立支撑全部规则”，不能写“特征组消融通过”。
- **限制**：500 条按 batch 分层但未按 family 分层（每 family 32–54 条）；稀有规则（DELIMINATOR 与 FILTER_PULLUP 各 11 个正例）CI 很宽；in-family 视图（每家族 32–54 条、逐规则正例常 0/1）噪声更大，只作方向核对；LOMO 是训练分布扰动，不是因果识别。

## 4. Oracle（E3）：multi-bad 校准与 data-defined 灵敏度

`meta/data/e3_pairs.jsonl` / `e3_report.md`（commit `71ce3d7`；hash 见 §11）。

- 1,727 pairs = 1,710 corpus（来自 1,481 条 distinct fired 查询，`--cap 200 --k 3`）+ 17 calibration；**equal 1,727，explained/unexplained/errors 均 0**；`plan_changed` 1,484。
- relation-level：17/17 relations 各有 2 个 calibration bad variant（B1 CALIB + B2 CALIB_SECOND），**34/34 全部被检出**。
- instance-level 主指标：**all-admitted 1,166/1,631 = 71.5%**；**data-defined（`bad.exercised` 且结果非空）978/1,014 = 96.4%**（验收线 ≥90%）；600 条 data-insensitive 被排除并标注，0 ungated。
- 逐关系实例灵敏度（detected/admitted）：`r_anti` 74/74、`r_dcp` 48/48、`r_in_clause` 32/32、`r_top_n` 1/1、`r_semijoin` 92/100、`r_s2d` 67/88、`r_derived_merge` 20/21、`r_common_aggregate` 54/59；`m_in_list` 57/57、`m_exists_in` 67/67、`m_scalar_agg` 53/53、`m_rollup` 182/182、`m_anti` 117/117、`m_derived_merge` 20/21、`m_empty_agg` 94/94；`r_unnest`/`m_topn` 只有校准、无 corpus 实例。
- 解释：96.4% 是 **data-defined 子集**，不是全局保证；all-admitted 71.5% 仍受数据不可区分（600 条）影响。E3 的 0 unexplained 只说明“在本语料/关系目录上没发现不一致”，不是“oracle 完备”。
- 15 个已知控制（8 clean、3 no_probe、4 contradicts）与 `e4_one_subquery.json` 的静态控制保持；每次 oracle 改动后回放。

## 5. 三个引擎轨道（分开写，不合并结论）

### 5.1 DuckDB rule-pair combination（`meta/data/combo_report.md`，commit `4c1bab9`）

- 设计：3 个不相交规则对 p1=`FILTER_PUSHDOWN×STATISTICS_PROPAGATION`、p2=`EXPRESSION_REWRITER×TOP_N`、p3=`JOIN_FILTER_PUSHDOWN×UNUSED_COLUMNS`；每对 2,000 条分层查询（both 1,200 / a_only 300 / b_only 300 / neither 200）→ 6,000 个 `(pair, qid)` 实例（**distinct E1 qid 5,439**，同一 qid 可被两个 pair 采到），4 臂（default/min_a/min_b/min_ab）→ **24,000 arms**。
- 完整性：harness/engine/control/missing 均为 0；default 对 pinned E1 复现 6,000/6,000；ordered hash 在 32 条非全序查询上不可比（其余检查照做）。
- plan 交互：p1 1,797（additive 1,788 / emergent 9 / none 203）；p2 1,639（1,639/0/361）；p3 1,947（1,947/0/53）。**9 个 emergent qid**：`b01282 b01351 b03187 b05090 b07564 b07890 b09631 b13454 b17187`（pattern 001，仅 combination 出现）。
- 结果：result raw 6/22/5，tie/order 复核后 **trusted 0**；triage 20,091 条 diff，unclassified 0，**candidates 0**；类目 13,379 plan-rule-effect / 5,880 fire-cascade / 667 plan-off-stratum-effect / 95 order-only-tie / 55 tie-risk / 8 order-only-irrelevant / 7 window-order-risk。归档 replay 20/20。
- 结论边界：plan-only 阴性；emergent 是“规则对组合改变了计划”，不是“结果错误”。

### 5.2 MySQL optimizer_switch combination（`harness/data/mysql_combo_report.md`，MySQL 9.7.4）

- 查询集 876（15 control + 12 seed + 8 high-risk + 841 E1 stride-22 去重）；16 臂（`subquery_to_derived/semijoin/derived_merge/derived_condition_pushdown`）→ **14,016 cells**；348 个 SQL-error cells 全部归类；harness error 0；switch readback 14,016/14,016（16 states）；transpile failures 0。
- gate **869/876 = 99.2%**，Wilson [0.983598, 0.996124] → **CONFIRMATORY**（≥500）；7 个 all-arm-error qids 已列出。
- three-plane（每个累计开关集内按 query 取 plan/tree/json/trace/result/errno 的不同状态）：S2 **246/242/246/214/78/59**；S3 **323/317/323/292/78/59**；S4 **438/432/438/426/78/59**；order-only 0。plan diff 只描述，不是 bug。
- detector：`semijoin` 968/1.000、`derived_merge` 720/1.000、`derived_condition_pushdown` 1,570/1.000（352 fired-but-plan-same）均 VALIDATED；`subquery_to_derived` 1,020/0 FP/sensitivity **0.791** 为 **VALIDATED_PARTIAL**；narrow scalar witness 768/0 FP/0.592 也为 VALIDATED_PARTIAL；broad s2d witness 与 materialization 混淆（已记录）。
- docs/02 的 8 个已知缺陷（A,B,D,E,F,H,I；C 无 DDL）在 9.7.4 全部按文档复现：A/B/D/E/F/H/I 在 8 个 s2d=on 臂错，G 只在 s2d=on+semijoin=off 的 4 臂错。
- E1 triage：69 条 result-diff query；27 tie/order risk；58 已知类；**5 个候选**：`e1/b07928`、`e1/b08258`、`e1/b11492`、`e1/b14682`、`e1/b19852`。v3/t4 已把 5 个全部裁决为 **`known_family`**（docs/02 G / #121019，materialized derived table + `Limit table size: 1 unique row(s)`；最小 SQL 与 16 臂见 `harness/data/mysql_candidates_adjudication.md`、§12.4）；**不是 stable_bug，也不是 5 个独立家族**。报告未把“0 candidates”外推到 MySQL。
- 稳定性：78 条 diff query × 2 新连接，0 unstable；replay 20/20（fresh process，归档；t14 未独立重放 MySQL）。
- **MySQL 没有 S 层 pass log**：`optimizer_trace` 只能说明“优化器记录了该 transformation”，不能说明规则被选择/执行/产生行；不能与 DuckDB 的 fired 真值直接比较。仅 4 个 switch 被扫，其余保持服务器默认。

### 5.3 PostgreSQL ROLLUP/HAVING agreement（`meta/data/pg_agreement.md`，commit `2c6ffd8`）

- 选择 E1 中全部含 ROLLUP/GROUPING SETS/HAVING 的 3,863 条（grouping_sets 203、having 1,684、rollup 1,976）；DuckDB 1.5.6 / PostgreSQL 17.11；3,863 条全部 transpile+execute，0 error。
- 一致率 **3,856/3,863 = 99.8%**；7 条 tie/frame 差异（5 limit tie + 2 window effect），**0 unexplained**；按形状：grouping_sets 197 ordered + 6 multiset；having 1,677 + 7 numeric；rollup 1,843 + 109 multiset + 17 numeric + 5 limit tie + 2 window。
- 对照：300 条 plain GROUP BY，295/300=98.3%（4 numeric + 5 tie），0 unexplained；replay 20 条分层样本：class match 19/20、rows 20/20，差异仍是 tie/window。
- 结论边界：这是 **semantic agreement study，不是 bug oracle**；行序不参与语义，tolerance 1e-9，counts 可因 tie/frame 移动；“99.8%”只适用于该 3,863 条子集，不是全局一致率。

## 6. E5 / substrate / blindspot

### 6.1 substrate（`fuzz/data/substrate_probe.md`，commit `d246de1`）

- 4 个真实物化库：`s_base`（0 stmt，t0/t1/t2=4/4/3）、`s_null_heavy`（2，7/7/3）、`s_dup_heavy`（3，7/7/5）、`s_empty_t1`（1，4/0/3）；`s_base` 与 `obs.duckdb` 20/20 结果一致。
- 固定 500 查询 × 4 库 = 2,000 records；每库 500/500 fired、0 error；mean fired rules 3.62/3.59/3.62/3.63；`pass.lines`=32；result_diff records 10/6/15/5；输出 sha1 `6305410930a3bd524a15f7203eb288a110456b1f`。
- 结论：数据分布对 firing 的影响 ≤2.4pp（`STATISTICS_PROPAGATION` 83.2→81.2/82.6；`BUILD_SIDE_PROBE_SIDE` 14.6→13.2/14.8/15.8）；不能外推到更大 schema。

### 6.2 blindspot（`fuzz/data/blindspot_probe.md`，commit `d246de1`）

- 2,000 条 E1 查询，13,270 arms = 7,270 fired arms + **6,000 forced-disabled arms**（每查询对 3 条未 fired 规则强制禁用）。
- forced silent arms 真正发生变化：**82 plan / 296 physical / 26 result**；其中 never-fired（全局 0 fired）子集 2,000 arms：20/84/7；其余 silent 4,000 arms：62/212/19。
- fired 参考：plan 变化 **6,440/7,270 = 88.58%** [87.83,89.29]；physical 5,842/7,270=80.36%；result 49/7,270=0.67%。
- `JOIN_ORDER`：271 个 silent arms，49 个 plan 变化（18.08%），另一部分 physical；说明“未 fired”不等于“无影响”，反向盲点存在但量级小。
- integrity PASS（2,000 records、0 error、6,000 forced、arm sets equal）；sha1 `9e5a02df857157b4954da6eb51ce7a2ab79f8236`；scan 107.1 s、sensor 178.3 s。
- 结论：这是 **采样估计**（2,000/20,000），不是全量；forced arm 的 plan 变化率 1.37% [1.10,1.69] 是对“fired 但未记录”的估计。

## 7. 已知缺陷控制、tie 纪律与仪器盲点

- **已知控制**：E3 的 15 个控制（8 clean / 3 no_probe / 4 contradicts）与 `e4_one_subquery.json` 的两条静态控制保持；MySQL docs/02 8 个缺陷在 9.7.4 精确复现；这些是“仪器能看见已知 bug”的 positive control，不是新发现。
- **tie 纪律**：combo/MySQL/targeted 的 result diff 一律先 tie-normalize（multiset；全序 ORDER BY 才按序；LIMIT/tie/window 风险单独归类）；32 条 combo 查询的 ordered hash 不可比；MySQL 27 条 tie-risk；targeted 431 entries 的归档 triage 为 238 not_reproduced / 122 order_tie / 51 limit_tie / 15 nondeterministic / 5 window_tie（tie/limit 类随重跑漂移；0 candidates/431 entries/304 rows 不变）。
- **3 个非 order-sensitive 的 E1 result_diff**：`b11629`/`b18781` 的 `BUILD_SIDE_PROBE_SIDE`，复核后仍属已知的执行上下文/顺序边界；没有形成 2× 可复现候选。
- **仪器盲点**：
  1. pass log 只覆盖 `Optimizer::RunOptimizer` 调用点；未记录的 plan 变化只能靠 disabled 臂发现；`changed` 是结构 hash，不是语义差分。
  2. 只有 DuckDB 有 S 层；MySQL 只有 W5 trace，且事件 ≠ 选择/执行；PostgreSQL 只有结果一致率。
  3. 单一 DuckDB 1.5.6 构建（T1 的 patch）；换构建需重跑全部 S 数字。
  4. corpus 只有 t0/t1/t2（小 schema），substrate 轴受限；主语料只有 `s_base`。
  5. 12 条规则在 20k 上 0 fired；其中 `UNNEST_REWRITER` 的 0 是生成器版本（E1 pinned pre-T3a）而非“不可触发”，T3a/T3b 已补族。
  6. 决策树学的是相关不是因果；LOMO（v2 的 123 对 / v3 §3.3 的 168 个 rule×family 单元）只说明训练分布对 family 的依赖，不是因果消融。

## 8. 验收 A1′–A8′（v2）

> t14 的审计脚本用 A1′–A11′ 编号；本节按 8 个验收域归并，括号内是 t14 节号。全部 PASS；A10（文档）在 t14 时是 PARTIAL-HANDOFF，t15 重写本文档后关闭。

| # | 验收域 | 状态 | 证据 |
|---|---|---|---|
| A1′ | E1 + lag（t14 A1′） | **PASS** | 64/64；72,547 / 8,423 / 14,053 / 587 / 19,996 / 92,543 全部从 JSONL 重算 |
| A2′ | trigger（t14 A2′） | **PASS** | 52/52；11 learned、20.504×、BH 14/14、LOMO 123、4 phi、check_maps 264；v3 E2 见 §3.3（500 qid sha、三模型同口径、LOMO 168 单元） |
| A3′ | substrate + blindspot + E5 基线（t14 A3′+A4′） | **PASS** | 27/27 + 23/23；2,000 records/4 DB；82/296/26；6,440/7,270 |
| A4′ | targeted 10k（t14 A5′） | **PASS** | 23/23；10,000 fired、431 entries/304 rows、0 candidates、15 families |
| A5′ | oracle（t14 A6′） | **PASS** | 18/18；1,727 全等、34/34、978/1,014、0 unexplained |
| A6′ | cross-engine（t14 A7′） | **PASS** | 21/21；SQLite 1000/1000、PG 970/1000+30 numeric、within-engine 2/827 |
| A7′ | 引擎轨道：DuckDB combo + MySQL + PG（t14 A8′+A9′+t13） | **PASS** | 97/97 + 26/26；24,000 arms/0 candidates；14,016 cells/438-426-78-59；3,863/99.8% |
| A8′ | 隔离 + 文档卫生（t14 A10′+A11′） | **PASS** | 8/8 + 3/3；main 未动、obs 外 diff 空；文档 49 处 v1 旧值已重写（t15） |

隔离/写作用域（t16 最终审计）：`git rev-parse main` = `6e8349f3f7027c0a3f5f538a600cc421d7b77e1c`；`git diff --stat 183977d..HEAD -- . ':(exclude)observability_closure'` 为空；`git ls-files observability_closure | wc -l` = 111（t16 最终），全部在 `observability_closure/` 内；无生成 JSONL 被 tracked。

## 9. 限制（必须和结论一起读）

1. **0 bug 是阴性结果**：没有 2× 可复现、已 minimize、已 triage 的缺陷；不等于优化器正确，也不等于“无缺陷”。
2. **无 prevalence**：所有比例只针对固定语料/固定构建/固定 seed；不能外推为缺陷率、触发率或跨版本行为。
3. **MySQL 未插桩**：没有 S 层 pass log；W5 trace 是“事件存在性”，不是 fired/执行真值。5 个 EXISTS+LIMIT 候选已在 v3 裁决为同一 `known_family`（§12.4），没有 stable_bug；这仍不能算作 MySQL 轨道的 0 candidates 外推。
4. **single build**：DuckDB 1.5.6 instrumented build；MySQL 9.7.4；PostgreSQL 17.11；换版本/构建必须重跑。
5. **tie replay 方差**：targeted 的 20 条复核在独立重跑中 19/20 与归档一致，1 条 tie/limit 行出现 flaky（rp010，UNUSED_COLUMNS）；没有 unexplained。不要把 “20/20 identical” 写成所有 tie 行的性质。
6. **文档口径**：`mine/data/lag_map.md`/`trigger_map.md` 中保留的旧数值都标 HISTORICAL；README/DESIGN/FINDINGS/REVIEW 的 v2 现行值不再使用旧口径。
7. **targeted 计数**：431 是 `(query, rule)` result-diff **entries**，只有 304 行含至少一个 true；不要把 431 读成 431 条查询。
8. **combo 计数**：6,000 是 `(pair, qid)` **query instances**，distinct E1 qid 5,439；每 pair 独立 2,000。
9. **PG 不是 bug oracle**：99.8% 是一致率研究，7 条 tie/frame 差异已归因，0 unexplained；不能升级为“PostgreSQL 有/无缺陷”。
10. **review 遗留**：I4（feedback 未接 lag/trigger 信号）仍存在；I2 仍为 PARTIAL——E2 的 500-query 消融已在 v3 §3.3 补做，但 multi-bad 覆盖（每 relation×guard ≥3）仍未达 DESIGN §4.3 的线；I7 代码小问题仍在；见 REVIEW.md。
11. **v1 `verify/check_counts.py` 已删除**：它按旧 `pass.changed` 与旧硬编码数字检查，对 v2 数据必然失败；现已由 `verify/v2_audit.py`（362/362）取代（见 §11 复现命令）。

## 10. 非目标（本轮不做）

- 不恢复 cell matrix 主线；不报 bug 率/prevalence/覆盖率；不声称“已确认 bug”。
- v2 不做写面/DDL/并发/权限；v3 的写面/高危语义只隔离在 `surface/`（§12.5，P1 t14 最终矩阵），不回流 v2 结论；不做任意 AST 重写。
- v2 不用 LLM 生成 SQL；v3 的 M2 只在 `search/` 内用 LLM 做规则冷启动提案，生成器/主矩阵未接入 LLM（§12.3）。
- 不做 MySQL/MariaDB pass log（本轮只有 DuckDB S 真值）；跨引擎只作 oracle/一致率补充。
- 不修改 `paper*`、不 push、不把 plan 变化/pass fired/单次结果差当 bug。
- 不把 pilot 数字当 prevalence；pilot 只读。

## 11. 复现命令、hash 与提交

以下命令 cwd=`observability_closure`，Python 用 `runs/venv/bin/python`。完整命令表/退出码见 `verify/report.md` §2。

| 目的 | 命令 | 输出/说明 |
|---|---|---|
| 独立复核全部 v2 数字 | `runs/venv/bin/python verify/v2_audit.py --json /tmp/v2verify/audit.json` | 362/362 硬检查 PASS（t15 后；t14 时为 359/359 + A10 HANDOFF） |
| 独立 replay | `runs/venv/bin/python verify/v2_replay.py` | targeted 19/20、combo 20/20、MySQL ARCHIVED |
| T3b 10k triage | `runs/venv/bin/python fuzz/triage_10k.py --input fuzz/data/targeted_10k.jsonl --out /tmp/v2verify/triage` | 431 entries / 304 rows / 0 candidates；tie/limit 类随重跑漂移 |
| T3b 10k replay | `runs/venv/bin/python fuzz/replay_10k.py --triage-dir /tmp/v2verify/triage --out /tmp/v2verify/triage` | 20 条；16–19 reproduced，其余 flaky，0 candidates |
| 重算 lag/trigger | `runs/venv/bin/python mine/check_maps.py` | `PASS: 264 checks` |
| E1 语料 | `runs/venv/bin/python fuzz/campaign.py --n 20000 --mode constrained --seed 7 --out fuzz/data/e1_20k.jsonl`（pinned snapshot） | sha 见下 |
| lag map | `runs/venv/bin/python mine/lag.py --probe --sanity --baselines fuzz/data/e1_random_2k.jsonl fuzz/data/e1_feedback_2k.jsonl fuzz/data/e5_constrained_2k.jsonl --prev mine/data/prev_v1.json` | `mine/data/lag_map.md` |
| trigger map | `runs/venv/bin/python mine/trigger.py` | `mine/data/trigger_map.md` |
| E2 500-query 消融（v3） | `runs/venv/bin/python mine/e2_ablation.py` | `mine/data/e2_ablation.md/.json`、`e2_holdout_qids.txt` |
| M1 2k 特征交叉（v3） | `runs/venv/bin/python search/compositional.py --stage all` | `search/data/compositional_report.md/.json`（生成型 JSONL gitignore） |
| M2 冷启动（v3） | `runs/venv/bin/python search/coldstart.py`（A/B 分阶段；见 `COLDSTART_PROTOCOL.md`） | 9 templates、`coldstart_report.{md,json}`、`template_replay.json` |
| T4 MySQL 裁决（v3） | `runs/venv/bin/python harness/mysql_adjudicate.py all --outdir harness/data` | `mysql_candidates_adjudication.{md,json}`、`mysql_min_sql/` |
| v3 独立复核（stdlib） | `python3 verify/v3_audit.py --json /tmp/v3verify/audit.json` | 211/211 checks（t14 后）；不 import 实现者模块 |
| P1 矩阵（v3，最终） | `runs/venv/bin/python surface/matrix.py`（见 `surface/data/report.md` §复现） | 9,152 cells；candidates `[]`；见 §12.5 |
| oracle | `runs/venv/bin/python meta/oracle.py --in fuzz/data/e1_20k.jsonl --cap 200 --k 3 --out meta/data/e3_pairs.jsonl --report meta/data/e3_report.md` | 1,727 pairs |
| cross-engine | `runs/venv/bin/python meta/cross_engine.py` | `meta/data/cross_engine.md` |
| DuckDB combo | `runs/venv/bin/python fuzz/combo_probe.py run ...`（见 `combo_report.md` §12） | 24,000 arms |
| MySQL combo | `runs/venv/bin/python harness/mysql_combo.py run --e1-sample 900 --workers 4 --outdir harness/data` | 14,016 cells |
| PG agreement | `runs/venv/bin/python meta/pg_agreement.py` | 3,863 条 |

> `verify/check_counts.py`（v1 硬编码检查器）已由 `verify/v2_audit.py` 取代并删除；引用该旧命令的文档均已改指 v2 audit。

关键 artifact sha256（v2 为 t14 复核、v3 为 t9 复核时计算；完整表见 `verify/report.md` §8 与 `verify/report_v3.md` §9）：

| 文件 | sha256 |
|---|---|
| `fuzz/data/e1_20k.jsonl` | `817d747b72e25adf18c67089504d161fe35514be35c4d836962d63e33fc3c09d` |
| `fuzz/data/targeted_10k.jsonl` | `4c9396c84bc756582f9f13d81eff97d1d69732064f5c49ab682fbff98ae6d7f6` |
| `meta/data/e3_pairs.jsonl` | `78654958c997dc23335e6ad4a9b2be85226afd1d1c616caafbe167f7ead45255` |
| `meta/data/cross_engine.jsonl` | `3d9e027051f44556e24b5f79989b6cef8a9293e744513af662166b864183fff8` |
| `meta/data/combo_cells.jsonl` | `e39af109f1603844b4745aad5a14bf07dc46f3cc0ad0b3932d45910e349025a4` |
| `meta/data/combo_diffs.jsonl` | `41979d17b5e15d6c0c8ec480f7158f268d3f2a0affbe0b2364e22af0ce0a5cd2` |
| `harness/data/mysql_combo_cells.jsonl` | `29b84e8fcaf8c676b63d00d0c2bf8c2268962cf6d2671ed75d9c9328914bf721` |
| `harness/data/mysql_combo_summary.json` | `63d11cf5fd747db1f84a9f87aca109e684eb75bb07eaea10dbc322e819023e5a` |
| `mine/data/e2_ablation.json`（v3） | `98ea4da804e673269df5fea9fc20a7fc29f8472ab20b48866c3a4e7299af8da9` |
| `mine/data/e2_ablation.md`（v3） | `844e93d8b55b48933ec434b148840e4b7f1257fa95716d5b0aba4c120b8dd11a` |
| `mine/data/e2_holdout_qids.txt`（v3） | `15c9f5266b04de07e02eab4523f383ec4179234b1622702c5e95b11f75cc83f4` |
| `harness/data/mysql_candidates_adjudication.md`（v3） | `a517ac8c1fe2f1328daf601abceac01344c6b3a662efe16a9dc1a6a90d29f68a` |
| `harness/data/mysql_candidates_adjudication.json`（v3） | `45ebf71c6345a01723284cfd6407ae336c3f63b6bcf06b93a52d3659f823379b` |
| `search/data/compositional_report.md`（v3） | `5107b1ad8206ad46b4f668cb5d721565113a026acfa54c4aa9f50738d4e09a38` |
| `search/data/coldstart_report.md`（v3） | `966760fcb8b9c63da2049f3d74a54ca96e1ad7fbfe271359f8cc36ce5437836b` |
| `verify/report_v3.md`（v3） | `7b8ce1ad1ee372efa273ab9e4eec1c6cb261e739d5731fd8cfda32bee3cb5e26` |

报告类 hash：`e1_stats.md` `8c40dcd6…`、`lag_map.md` `2c667a7d…`、`trigger_map.md` `d6ce924c…`、`substrate_probe.md` `0d6eca5c…`、`blindspot_probe.md` `f154d7c4…`、`targeted_10k_stats.md` `f71db1a2…`、`e3_report.md` `c0dd85cb…`、`cross_engine.md` `0f66c821…`、`combo_report.md` `6343cfd8…`、`mysql_combo_report.md` `d571f3e6…`、`pg_agreement.md`（t13，commit 2c6ffd8）、`e2_ablation.md`（v3，`844e93d8…`）。

提交（分支 `explore/observability-closure`，均不触 `main`）：`d24694e` T1 PassLog split；`1ceb945` T2a E1；`f187f53` T2b lag/trigger；`0b8ed9f` T2d oracle/cross subset；`a4b738f` T3a generator closure；`0cf52eb` T3b 10k；`d246de1` T4 substrate/blindspot；`4c1bab9` T4a combo；`71ce3d7` T5b oracle；`2cdd707` T5c rename；`63af08a` T5a trigger；`2c6ffd8` T4c PG；`1bcfc91` T16 harness/triage/verify；docs 提交为 t16 第二提交（本文件所在 HEAD）。

> 旧口径（pre-v2）只保留在 `mine/data/lag_map.md` 的历史对照和本文件 §2.1 的明确标注处；现行结论一律用 v2 数字。

## 12. v3 增补结果（M0–M2 / T4 / P1）

> 本节只记录 v3 新增、且已由 `verify/report_v3.md` 独立复核的结果；v2 正文不变。P1 的 H5/W7 数字在 t14 修复重跑前不写入结论（§12.5）。

### 12.1 M0：搜索闭环设计（`search/SEARCH_CLOSURE.md`）

- 闭世界边界：v2 三语料并集覆盖 **117/171** 个规则对（19 条运行规则的两两组合），其中 113 对观测到共触发、17 对结构性阻断、23 对可达但未观测；54 对从未共触发。`R1=FILTER_PULLUP` 与 `R2=LATE_MATERIALIZATION` 在 v2 三语料上共触发 **0** 次（独立期望 31.2），这是 M1 的首要目标。
- 设计要点：R1/R2 叶子位向量合取 + 可翻转表 + 5 步拼装算子 + 6 cell/2,000 条预注册配额（C0–C6）+ 三层去重 + 110–125 s 预算；M2 的 rule card/API/提示/PassLog 裁决/模板 schema 也已固定。该文件只设计和只读复算，不生成 SQL；是 M1/M2 的输入合同。
- artifact：`search/SEARCH_CLOSURE.md` sha256 `fecca3d334c54fa2e1ced97f48fcdfa5bcc74bc73963ec10da847fd0fb3a4785`；下游 M1/M2 命令见 §11 和 `search/data/*_report.md`。

### 12.2 M1：Trigger-Guided Compositional Search（`search/compositional.py`）

- 规模与保真：2,000 条，C0 5 / C1 400 / C2 400 / C3 600 / C4 400 / C5 195；0 error、0 预检拒绝。C0 的 5 条 replay 对 T10 源记录 fired 集合 5/5 完全一致（不是“相似”）。A6：2,000/2,000 `sha1(sql)==sql_hash`；`--stage generate` 重跑 corpus sha256 不变；A8：13 个 atom 在 2,000 + 20,000 条上标签 0 mismatch。
- **A1（头号目标）通过**：相对 v2 三语料并集新增 5 对从未共触发规则对，且每对 ≥3 条支撑：`CTE_INLINING×FILTER_PULLUP` 584、`CTE_INLINING×LATE_MATERIALIZATION` 256、`BUILD_SIDE_PROBE_SIDE×LATE_MATERIALIZATION` 22、`FILTER_PULLUP×LATE_MATERIALIZATION` 22、`CTE_INLINING×EMPTY_RESULT_PULLUP` 20。C2 中 R1×R2 共触发 22/400：把聚合放到 `LIMIT` 之下即可；v2 的不相交是**语料属性**，不是优化器约束。
- **未闭合的负例**：C1 的 `JOIN_FILTER_PUSHDOWN` 在 M1 全域 2k 中 0 触发；C3 的 600 条 `has_agg=0` 形状 `FILTER_PULLUP`/`LATE_MATERIALIZATION` 均 0——叶级谓词满足≠触发（P1b 叶在 E1 上 79/79 行 `has_agg=1`，family-confounded）；C5/C6 的 195 条非相关 `EXISTS+LIMIT` 上 `DELIMINATOR` 0，与源码预测一致（A3）。这些是“搜索空间有边界”的证据，不是失败被隐藏。
- triage/novelty/成本：result_diff 118 条全部 tie 类（unexplained 0）；相对 v2 新增 features 12 / fired_set 45 / rule_combo 45 / plan_shape 989；端到端 177.4 s（65.9 ms/query，E5 2k 基线 55 ms/query）。
- artifact：`search/data/compositional_report.md` sha256 `5107b1ad8206ad46b4f668cb5d721565113a026acfa54c4aa9f50738d4e09a38`；`.json` `8cc73f175f7b862ffd95f4c35518c6547265b9f2704de6ab9fbacb4334778b37`；语料 `search/data/compositional_2k.jsonl` sha256 `76138db5158b90639231000336486f731d0a7774f739ff18ae2bed57d3572299`（生成型，gitignore）。

### 12.3 M2：零触发规则 LLM 冷启动（`search/coldstart.py`）

- Phase A（black-box：只给规则名/`no public doc`/schema/约束/n_ran·n_fired）闭合 **7/12**：`COMMON_SUBEXPRESSIONS`、`COMMON_SUBPLAN`、`JOIN_ELIMINATION`、`CTE_FILTER_PUSHER`、`DUPLICATE_GROUPS`、`SAMPLING_PUSHDOWN`、`WINDOW_SELF_JOIN`（Wilson 95% [0.3195,0.8067]）。Phase B（gray-box，只对 A 未闭合的 5 条加 registration/source refs/upstream tests/docstring）额外闭合 **2/5**：`SUM_REWRITER`、`UNNEST_REWRITER`。未闭合 `COLUMN_LIFETIME`、`REGEX_RANGE`、`ROW_GROUP_PRUNER` 的逐条失败机制在报告 §5。
- 接受口径：目标规则 ∈ `pass.structure_changed` 且新进程/新 qid 独立重跑复现；0 flaky；9 条模板全部 `confirm_rerun=true`，本次独立重放 9/9 命中且 fired 集合与归档完全一致。模板是“最小单 fixture 形状”，**不能**外推为规则的完整触发条件。
- 用量与边界：A 29 calls / 224,175 tokens；B 12 calls / 108,923 tokens；合计 41 calls / 333,098 tokens；模型 `deepseek-v4.1-flash`，endpoint `https://opencode.ai/inference/go/v1`，temperature 0.7，max_tokens 16384；cost 0.0 是 provider 报告值。A/B 信息条件不同，不能合并成“9/12”的单一比例；原始 prompt 不落盘（只有 sha256），API 模型漂移会使结果变化；41 个 round JSON 中无 Authorization/Bearer/key 字符串。
- artifact：`search/data/coldstart_report.md` sha256 `966760fcb8b9c63da2049f3d74a54ca96e1ad7fbfe271359f8cc36ce5437836b`；`.json` `6c00888713eb62b4ee162341bb8b0cac6b96a61ccbb7bf53ecc84fb0e8348f1d`；`template_replay.json` `5025b7142303e28eab7c30c32c8c8da82dfd0f560f162bc85e3d19b545bdab60`；`COLDSTART_PROTOCOL.md` `6566ba49c44c4bb4bdcc7bf40d1a582746dd2936701d73d09c93d3f7893e4184`。

### 12.4 T4：5 个 MySQL EXISTS+LIMIT 候选裁决

- 5 个候选（`e1/b07928`、`b08258`、`b11492`、`b14682`、`b19852`）经 sqlglot AST ddmin 全部归约到同一最小核：
  - SQL：`SELECT t0.id FROM t0 WHERE EXISTS(SELECT 1 FROM t1 WHERE t1.t0_id = t0.id LIMIT 1)`；全序 witness 加 `ORDER BY t0.id`。
  - DDL：`t0(id INT PRIMARY KEY)`、`t1(id INT PRIMARY KEY, t0_id INT)`；数据 `t0=(1),(2)`、`t1=(11,1),(12,2)`。
- 触发面：16 臂中恰 **4 臂**（`subquery_to_derived=on` 且 `semijoin=off`；`derived_merge`/`derived_with_keys` 任意）返回 1 行（正确 2 行，静默丢行），其余 12 臂与 `s2d=off` 基线一致；16/16 哈希与 T4b `mysql_combo_cells.jsonl` 对齐。
- 机制：`optimizer_trace` 显示 `IN (SELECT)`→joined derived table、`derived_1_2` materialized；TREE 含 `Materialize → Limit: 1 row(s) → Temporary table with deduplication → Limit table size: 1 unique row(s)`，重写子查询为 `select distinct 1 AS Name_exp_1, t1.t0_id AS Name_exp_2 from t1 limit 1`。即 docs/02 G / #121019 原文机制。
- 复现/闭合：两个独立实例 `obs-mysql974`/`obs-mysql974b` + 逆序插入 + 5 repeats/arm 零抖动；MySQL 9.7.4 / 26.7.0 / 26.10.0 复现 `1x4;2x12`，MariaDB 12.3.3 = 2x16 正确（无 s2d），PostgreSQL 17.11 = 2 行正确。全部 16 臂 data-mutating 计数器 0、`CHECKSUM TABLE` before==after；`START TRANSACTION READ ONLY` 内仍返回错误 1 行；`Handler_write=2` 仅为物化临时表写。
- 裁决：**5/5 `known_family`（docs/02 G / #121019），0 stable_bug，0 tie_fp**。这是 1 个已知家族在 5 条查询上的复现，不是 5 个独立 bug；需要非默认会话开关（s2d=on + semijoin=off）才能触发，不能当作默认配置的 prevalence。
- artifact：`harness/data/mysql_candidates_adjudication.md` sha256 `a517ac8c1fe2f1328daf601abceac01344c6b3a662efe16a9dc1a6a90d29f68a`；`.json` `45ebf71c6345a01723284cfd6407ae336c3f63b6bcf06b93a52d3659f823379b`；最小 SQL 在 `harness/data/mysql_min_sql/`。

### 12.5 P1：写面/高危语义（t13/t14 修复后的最终矩阵）

t6 交付 `surface/SPEC.md`（W1–W12 + H1–H6、fixture DDL、JSONL schema、S1–S12）；t7 交付 `surface/{transform,run}.py`；t13 修复 t9 发现的 F1–F3；t14 用修复后的 `run.py` 全量重跑。**最终矩阵 9,152 cells**：main 7,956（mysql 3,290 / mariadb 3,186 / duckdb 1,480）+ control 1,196（mysql267 / mysql2610 各 598）。verdict：**equal 4,592 / explained 4,512 / known_positive 20 / known_read_positive 7 / unsupported 21**；`unexplained`、`state_pre_mismatch`、`arm_apply_mismatch`、`template_error`、`crash` 全 0；`candidates.json=[]`。

- **F1（H5 arm 未应用）修复后**：H5 非默认臂 64 cells，`observed.optimizer_switch_readback` 非 None **64/64**、与请求 switch 逐项一致 **64/64**；12 个 `s2d_on_sj_off` correct cells 判为 `known_positive`，`q_rows 1` vs `expected 2`。相对首轮：equal −12、known_positive +12。
- **F2（W7 control_clean 的 q_ok=false）修复后**：W7 correct verdicts `{equal 48, known_positive 7, known_read_positive 7, unsupported 4}`；`control_clean + q_ok=false` = **0**（首轮 7）。ORDER 只把 DML 路由到 classic executor（`<not executable by iterator executor>`），不修复 SELECT；读面仍按 #121019 记为 `known_read_positive`。
- **F3（H 分支状态构造性 true）修复后**：H cells 646，`state_check=not_applicable_readonly` **641**；`rollback_ok`/`canonical_ok`/`pre_matches_canonical`/`post_rollback_sha256` 各 641 为 null；违反只读状态契约 **0**。

**边界**：`candidates=[]` 是“F1–F3 修复后的默认+非默认臂矩阵”的结果，**不是写面无 bug 率**；PG 未进主分母；`unsupported` 21 条按能力矩阵列出；H5 的 12 个 `known_positive` 是 #121019 的读面表现，不构成新 bug。产物 `surface/data/report.md`、`surface/data/t8/{summary.json,verify.json,candidates.json}`；raw matrix jsonl 由 `surface/data/t8/.gitignore` 排除。

### 12.6 v3 证据索引

| 主题 | 报告/脚本 | 关键 artifact sha256 |
|---|---|---|
| M0 设计 | `search/SEARCH_CLOSURE.md` | `fecca3d3…` |
| M1 2k | `search/compositional.py`、`search/data/compositional_report.{md,json}` | md `5107b1ad…`、json `8cc73f17…`、语料 `76138db5…` |
| M2 冷启动 | `search/coldstart.py`、`search/data/coldstart_report.{md,json}`、9 templates | md `966760fc…`、json `6c008887…`、template `5025b714…` |
| E2 500 | `mine/e2_ablation.py`、`mine/data/e2_ablation.{md,json}`、`e2_holdout_qids.txt` | md `844e93d8…`、json `98ea4da8…`、qids `15c9f526…` |
| T4 裁决 | `harness/mysql_adjudicate.py`、`harness/data/mysql_candidates_adjudication.{md,json}` | md `a517ac8c…`、json `45ebf71c…` |
| P1 最终矩阵 | `surface/SPEC.md`、`surface/{transform,run,matrix}.py`、`surface/data/report.md`、`surface/data/t8/{summary,verify,candidates}.json` | SPEC `44332f0c…`；report/metrics 见 §12.5 |
| 独立复核 | `verify/report_v3.md`、`verify/v3_audit.py` | report `7b8ce1ad…`、audit `3a1aa498…` |

> v3 的 Threats to Validity 见 `DESIGN.md` §12；`verify/report_v3.md` §10 给出逐条威胁与边界。P1 只引用 §12.5 的 t14 最终矩阵；t8 首轮矩阵与 F1–F3 修复前数字不再引用。
