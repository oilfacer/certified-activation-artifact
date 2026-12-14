# 89. E-M1：Mozi 式计划引导选择的残留假激活标定（MySQL + MariaDB 双腿）

> 探针：`code/20_mozi/mozi_selection_probe.py`（复用 `optimizer_trace_gate` 全套管线）
> 数据：本目录 `mozi_calib_{mysql,mariadb}_full.json` + `records_*_full.json`（逐 cell 可复核）
> 环境：MySQL 9.7.1（:3321）/ MariaDB 12.3.2（docker，:3322）——与 evidence/53 标定版本一致
> 立项：docs/34 §34.3 E-M1 ｜ 日期：2026-09-14

---

## 89.1 问题与判定模型

Mozi（ICSE'24）的推断链（其 Algorithm 1 原文确认，**翻完开关后无任何复查步骤**）：

> 计划含算子 O → 翻开关 S(O) ⇒（隐含相信）差分有意义。

本实验把该信念当待标定仪器：

| 判定 | 定义 | 对应 |
|---|---|---|
| **BM1** | baseline 计划含 O 的签名 ∧ 翻 S(O) ⇒ 认为已激活 | Mozi 原样信念 |
| **BM2** | BM1 前提 + 两侧 EXPLAIN 归一化文本不同 | 宽容强化（= evidence/53 的 gate） |
| **真值** | trace 显示目标 rewrite 恰好一侧 TRACE_APPLIED | 8/8 检测器本矩阵内正面验证 |

语料：`sc_corpus`(51) + `DERIVED_CORPUS`(12) × 3 载体（plain/idx/wide_idx）× 8 开关
= **1512 cell**（有效 1479，查询报错剔除 33）——与 evidence/62 §62.4 正面对照同构。

## 89.2 签名规则（忠实重建 + 两处实测修正）

Mozi 未公布逐开关映射表；按其 §3.2"计划算子在 场判定"重建，分两类：

- **plan-text（正向标记）**：firstmatch/loosescan/duplicateweedout（Extra 策略名）、
  materialization（`<subquery` 表名）
- **shape-inference（缺席/形状推断）**：semijoin、derived_merge、dcp、s2d
  ——这些开关在计划里**没有正向标记**，任何基于计划的判读（包括 Mozi 自己）都必须做某种推断

**两处重建 bug（实测发现并修正，过程本身入档）**：
1. 本引擎 `explain_text` 输出 tree 风格——**物化派生表不出现 `<derivedN>`**
   （传统格式记法），初版 derived_merge 签名把 24 个"物化"误判为"合并"（FP 72.7%→25%）
2. semijoin 宽松条款（"子查询未被显示为 DEPENDENT ⇒ semijoin 在用"）在子查询走
   materialization 路径时误报——已用**严格/宽松拆分**透明化（§89.3）

## 89.3 结果

**总体**（176 个 Mozi 会选择的 cell）：

| 信念模型 | 相信已激活 | 其中真切换 | 假激活率 |
|---|---|---|---|
| **BM1（Mozi 原样，混合签名）** | 176 | 65 | **63.1%** |
| **BM1（仅正向标记，51 cell）** | 51 | 48 | **5.9%** |
| **BM2（+EXPLAIN 复查）** | 65 | 65 | **0.0%** |

**锚点复现**：全扫 gate（不限 Mozi 前提）FP = 3/108 = **2.78%** ——与 evidence/53 的
MySQL 标定值**逐位一致**，端到端验证了本管线与历史标定的同构性。

**规避有效性（Mozi 做对的事）**：未被选择的 1282 cell 真切换率仅 **3.1%**，
被选择 cell 真切换率 **36.9%**——计划分析把产出浓度提高 **~12×**。

**逐开关**：duplicateweedout/loosescan/materialization/firstmatch BM1 FP=0；
derived_merge 25%（缺席推断原理性含糊）；dcp 50%（形状启发）；semijoin 宽松 81.6%
vs 严格 0%（19 cell）。

## 89.4 发现（诚实版）

- **F1（Mozi 的功劳，必须写）**：计划引导的规避真实有效（12× 浓度）。
- **F2**：在**有正向计划标记**的开关上，Mozi 的判读在 MySQL 上基本可靠（~5.9%）。
  ——docs/34 地雷 5 的预案生效：结论转向"**可靠性本身不可见**"。
- **F3（核心）**：**没有正向标记的开关（dcp/s2d/merged 派生表），任何基于计划的判读
  被迫走形状推断，假激活 25–82%**。Mozi 的 26 个 MySQL 配置清单含此类开关
  （其 Figure 2 列有 derived_merge）——它对这些开关的激活宣称**在 MySQL 上就不可靠**，
  而其输出中没有任何东西能反映这一点。
- **F4**：补一道 EXPLAIN 复查（BM2）即可在 MySQL 上清零（0/65）——但同一复查在
  MariaDB 上的 gate FP 是 **21.05%**（evidence/53）。**决定性问题在 MariaDB 腿**：
  若 BM1/BM2 在那里同时失效，则"逐引擎标定不可省略"从 gate 层上升到选择层。

## 89.5 MariaDB 腿（2026-09-14，docker mariadb:12.3.2 @ :3322）

**第二个锚点复现**：全扫 gate FP = 12/57 = **21.05%**——与 evidence/53 的 MariaDB 标定值
**逐位一致**（MySQL 腿已复现 2.78%）。双引擎锚点均命中，管线与历史标定完全同构。

| 信念模型 | MariaDB | MySQL |
|---|---|---|
| BM1 · 仅正向计划标记 | 45 相信 / 0 假 ⇒ **FP = 0%** | 51 / 3 ⇒ **5.9%** |
| BM1 · 混合签名（+形状推断） | 92 / 47 ⇒ 51.1% | 176 / 111 ⇒ 63.1% |
| BM2 · +EXPLAIN 复查 | 45 / 0 ⇒ **0%** | 65 / 0 ⇒ 0% |
| 全扫 gate（无 Mozi 前提） | 57 / 12 ⇒ **21.05%** | 108 / 3 ⇒ 2.78% |
| 规避浓度（被选 vs 未选真切换率） | 48.9% vs 1.3%（**38×**） | 36.9% vs 3.1%（12×） |

### ★ 关键发现：21.05% 的 gate 假激活与 Mozi 的选择集**完美分离**

MariaDB 全扫 57 个"EXPLAIN 变了"的 cell 中 12 个是假激活；这 **12 个全部落在 Mozi
不会选择的 cell 上**（其选择集内 BM2 FP = 0/45）。MySQL 同构（3 个 FP 也全在集外）。
**"算子在计划中"这一前置条件本身就是一道强大的假激活过滤器**——Mozi 的规避比
任何人知道的都更有效，这是第一次被测量出来。

### ⚠️ 对自家文档的勘误（纪律：结论改了别处跟着改）

- docs/27 §27.2.5b 原句"我们实测这个推断在 MariaDB 上有 21.05% 的假激活率"——
  **归因错误**：21.05% 是全扫 gate 的 FP，不是 Mozi 推断的 FP（后者实测 ≈0%）。
  已在 docs/27 加勘误框；§8/related 的相应让位句按本报告口径改写。
- 该勘误**不削弱**"规避 ≠ 测量"论点，反而精化了它的边界（见 §89.6）。

## 89.6 双腿合成后的结论（精化版）

1. **Mozi 的正向标记判读在两个引擎上都可靠**（FP 0–5.9%）——且这正好是
   "可靠性本身不可见"的最干净例证：在测量之前，我们自己也把它归因错了（§89.5 勘误）。
2. **可靠性的边界被精确刻画**：只对"计划有正向标记"的开关成立。无标记开关
   （derived_merge/dcp/s2d——Mozi 的 26 配置清单含此类）被迫形状推断，FP 25–82%。
3. **gate 层的引擎异质性（2.78% vs 21.05%）在无 Mozi 前提时依旧**——任何不做
   计划前置检查的差分（如我方早期差集法、DQP 的开关扫描 98.64% 空转）仍暴露其中。
   **规避与标定是互补的两层，不是竞争关系。**
4. **Mozi 依然给不出关于自身的任何一句话**：它的输出不能说明 1/2/3 中任何一条
   ——这正是测量装置的空位，也是本文的位置。

## 89.7 局限（双腿版）

1. 签名为忠实重建（严格/宽松拆分已透明化；两处重建 bug 的修正过程入档 §89.2）。
2. 共享语料（非 Mozi 生成器）——测的是判读逻辑，不作端到端或 bug 数对比。
3. MariaDB 腿 `in_to_exists` 与 `condition_pushdown_for_derived` 检测器未在本矩阵
   正面验证（按纪律剔除，不进分母）；firstmatch/s2d/dw 在部分语料选择面为空。
4. 两引擎；Mozi 还测 ClickHouse/PG（后者 enable_* 映射最机械，预期更可靠）。

## 89.8 复现

```bash
# 1a. MySQL 9.7.1 :3321（AIO 配额 → --innodb-use-native-aio=0，见 SUPERVISOR 备案）
# 1b. MariaDB 12.3.2 :3322（docker run -d --name mozi-mariadb -p 127.0.0.1:3322:3306 \
#     -e MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=yes -e MARIADB_ROOT_HOST=% mariadb:12.3.2）
# 2. 跑
cd code/20_mozi
SCIT_MYSQL_PORT=3321  python3 mozi_selection_probe.py --engine mysql
SCIT_MARIADB_PORT=3322 python3 mozi_selection_probe.py --engine mariadb
```
