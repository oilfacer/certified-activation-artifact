# 62. RQ7 进攻版：五个既有 oracle 的**有效覆盖率**实测

> 探针：`code/19_rq7/oracle_reach_probe.py`
> 数据：`control.json`、`collect_meta.json`、`replay_raw.json`、`rq7_oracle_reach.json`、`dqp_sweep.json`
> 语料：`logs/<ORACLE>/*-cur.log`（SQLancer 自己写的语句日志，1325 个文件全部留档）
> 归档：`logs.tar.gz`（16MB）是**入库的那一份**；解包后的 `logs/` 有 197MB，已 gitignore。
> 复现前先 `tar xzf logs.tar.gz`。
> 环境：MySQL 9.7.1、SQLancer 2.0.0（`/tmp/sqlancer`，两处环境补丁见 §62.7）
> 日期 2026-08-06｜论文落位：**docs/26 §7.4（RQ7，2026-08-07 已写入正文）**、
> §1.2 第 4 条 contribution、Abstract 第 ⑤ 句、§9 RQ7 四条威胁、§10 Related Work 末框；
> docs/28 §28.2 卖点①的「对外」一面 + §28.3 E-A（已标记完成）。
> 可照抄的英文原句见 docs/29 §29.6.4 ②。

---

## 62.1 结论先行

在 MySQL 9.7.1 上真的把 SQLancer 的五个 oracle 跑起来（各 180 秒，固定 seed），
把它们**自己生成并据以判定**的语句原序重放、逐条采 `optimizer_trace`，
用 evidence/53 已标定的同一套检测器判定 8 个已知脆弱 rewrite 是否真的跑过：

| oracle | 采到 trace | 重放报错率 | 到达 rewrite | **非退化到达** | 激活密度 | 表子查询(非 FROM 位) |
|---|---|---|---|---|---|---|
| PQS | 4000 | 12.7% | 3/8 | **3/8** | 18.42% | **0** |
| TLP_WHERE | 4000 | 0.7% | 1/8 | **0/8** | 5.80% | **0** |
| DQP | 4000 | 3.8% | **0/8** | **0/8** | 0% | **0** |
| DQE | 3986 | 1.6% | **0/8** | **0/8** | 0% | **0** |
| EET | 4000 | 21.0% | 1/8 | **0/8** | 10.90% | **0** |

三个可以直接写进论文的事实：

1. **19986 条被判定语句里，出现在谓词或投影位的「带表子查询」是 0 条。**
   而 `semijoin`、`materialization` 与三个 semijoin 策略
   （`loosescan` / `firstmatch` / `duplicateweedout`）这 **5** 个 rewrite 的**必要条件**恰恰是它。
   实测：这 5 个在五个 oracle 上**一次都没跑过**（8 个里被任一 oracle 碰到的只有 3 个，
   全是派生表系）——不是"测了没发现问题"，而是"从来没走到"。
   > **口径纪律**：分母是"我们标定过检测器的 8 个开关"，
   > `in_to_exists` **不在这 8 个之内**（它在 MariaDB 的开关表里），因此本报告对它**不作任何主张**。
2. **DQP 的 `optimizer_switch` 差分在 8 个 rewrite 上空转率 98.64%**（1310/1328 有效对）。
   其中 7 个开关**逐对 100% 空转**（各 166/166）。DQP 是这五个里唯一系统扫开关轴的，
   它的"结果一致"因此不构成这 8 个 rewrite 的任何阴性证据——**而它的输出里没有任何东西能说明这一点。**
3. **PQS 唯一够得着的 3 个 rewrite，是被它自己的判据外壳带进来的，不是它的生成器。**
   PQS 的包含性检查形如 `SELECT * FROM (<原查询>) as result WHERE result.ref0 = <值>`，
   这个外壳本身是一个派生表，于是 `subquery_to_derived` / `derived_merge` /
   `derived_condition_pushdown` 三个**派生表系** rewrite 真的跑了（455 / 140 / 167 条）。
   它的**查询生成器**一条带表子查询都没造出来。

**这正是本文卖点①的正面证据**：这五个 oracle 报告的都是"我找到了 N 个 bug"，
没有一个能回答"这 8 个 rewrite 我测过没有"。加上一台标定过的测量装置，这个问题第一次有了数字答案。

---

## 62.2 为什么必须做这个实验（它替换掉一段越界论证）

evidence/55 已经把 DQE 的**判据**实现出来实测过，但它对**生成器可达性**只做了
"照论文读语法空间"的**静态判定**，并在 §55.5 自陈：

> 生成器可达性是按其论文做的**静态判定**，必须由 RQ7 的实际运行（附 B #1）来验证。

本实验就是那次验证。**静态判定不能写进论文**——只有把工具真的跑起来、
把它自己生成的语句逐条放到显微镜下，才能说"它没走到这里"。

必须始终分开的两个维度（混为一谈就是稻草人，evidence/55 §55.1 已立此规矩）：

- **判据维度**：把用例**人工喂给**它，它的判据会不会报警？——evidence/55 已答（DQE 会）。
- **生成器维度**：它**自己造不造得出**这种用例？——**本实验答的是这个**。

本实验**不主张**这五个 oracle 的判据弱。它主张的是：在 MySQL 9.7.1 上，
它们的生成器到不了这 8 个 rewrite，因此它们在这 8 个 rewrite 上的沉默**没有信息量**。

---

## 62.3 方法

1. **采集**：`--collect`，每个 oracle 一次独立运行，`--random-seed 424242`、
   `--num-threads 1`、`--timeout-seconds 180`，SQLancer 自己的 `-cur.log` 全部留档。
2. **重放**：把日志里的语句**原序**灌进一个独立库（`rq7r_<oracle>`），逐条执行；
   对每一条会触发优化器的语句（`SELECT`/`UPDATE`/`DELETE`/`INSERT…SELECT` 等）
   立即读 `information_schema.OPTIMIZER_TRACE`。
3. **判定**：用 `optimizer_trace_gate.py` 里 evidence/53 已标定的 `DETECTORS`
   给出三元判定（`TRACE_APPLIED` / `TRACE_REJECTED` / `TRACE_ABSENT`）。
   该判据在 MySQL 9.7.1 上的误差已知：**假激活 2.78%、漏激活 0%**。
4. **DQP 专项**：DQP 的 75 条 `SET optimizer_switch` **不写日志**（§62.6），
   按 `MySQLSetGenerator.getAllOptimizer()` 原文重建其开关差分，逐 (查询, 开关) 对判空转。

### 采集规模

| oracle | 秒 | 生成的库 | 可用库（跑到 oracle 阶段） | 每库采样上限 |
|---|---|---|---|---|
| PQS | 181.9 | 683 | 675 | 50 |
| TLP_WHERE | 181.8 | 6 | 5 | 800 |
| DQP | 181.3 | 19 | 19 | 211 |
| DQE | 181.4 | 7 | 7 | 572 |
| EET | 181.3 | 610 | 608 | 50 |

各 oracle 每条查询的开销差一个数量级（DQP 每条查询要扫 75 个开关），库数因此从 6 到 683 不等。
**采样预算按库数自适应摊平**（`per_log = max(50, 4000/可用库数)`），
否则慢的 oracle 会被系统性少采、五个数字不可比。上限 4000 是**声明过的采样**，不是静默截断。

---

## 62.4 正面对照：8 个检测器全部验证通过（**这是本报告成立的前提**）

evidence/53 教训 L5：**一个从未正面命中过的检测器，它给出的 `ABSENT` 没有信息量**——
无法区分"字段名写错了"和"这个 rewrite 真没跑"。因此 §62.1 里那些 0 只有在
检测器被正面验证过之后才能读作阴性。

用本项目语料（`sc_corpus` 51 条 + `DERIVED_CORPUS` 12 条）× 3 个载体变体
（`plain`/`idx`/`wide_idx`）× 12 个 `optimizer_switch` 侧，走**完全相同**的重放+检测代码路径，
共 **2346** 次观测：

| 检测器 | 对照中 APPLIED 次数 |
|---|---|
| `subquery_to_derived` | 453 |
| `semijoin` | 252 |
| `materialization` | 33 |
| `derived_merge` | 99 |
| `derived_condition_pushdown` | 207 |
| `loosescan` | 37 |
| `firstmatch` | 6 |
| `duplicateweedout` | 194 |

**8/8 全部正面命中，未验证检测器 0 个**，分母因此是 8 而不是 7。

一条过程记录（值得留作方法学证据）：`loosescan` 在 `plain` 单一载体上**从未命中**，
必须同时具备 (a) `idx`/`wide_idx` 载体和 (b) 把其余三种 semijoin 策略全关掉的配置侧
才现形——LooseScan 是四种策略里 cost 上最少被选中的一个。
**"检测器不亮"与"rewrite 没跑"在排除掉载体与配置两个因素之前不可区分。**

---

## 62.5 逐 oracle 的语法构件覆盖（"它到底生成了什么"）

每格是**含该构件的被判定语句条数**（分母见 §62.1 的"采到 trace"）：

| 构件 | PQS | TLP_WHERE | DQP | DQE | EET |
|---|---|---|---|---|---|
| **带表子查询（任意位置）** | 1629 | **0** | **0** | **0** | **0** |
| **带表子查询（非 FROM 位）** | **0** | **0** | **0** | **0** | **0** |
| 无表常量子查询（`EXISTS(SELECT 1)`） | 1946 | 438 | 432 | 8 | 1300 |
| 派生表 | 1629 | 0 | 0 | 0 | 0 |
| `IN (SELECT …)` | **0** | **0** | **0** | **0** | **0** |
| 窗口函数 | **0** | **0** | **0** | **0** | **0** |
| CTE | **0** | **0** | **0** | **0** | **0** |
| 集合运算 | 0 | 1389 | 0 | 0 | 0 |
| `GROUP BY` | 1666 | 0 | 1733 | 0 | 0 |
| `HAVING` | **0** | **0** | **0** | **0** | **0** |
| `WITH ROLLUP` | **0** | **0** | **0** | **0** | **0** |
| 外连接 | **0** | **0** | **0** | **0** | **0** |
| 聚合函数 | **0** | **0** | **0** | **0** | **0** |
| `DISTINCT` | 1071 | 0 | 1426 | 0 | 0 |
| optimizer hint | 0 | 0 | 1308 | 0 | 0 |

### 关键读法

**`EXISTS` 子查询全部是无表常量。** `exists_subquery` 与 `const_subquery_no_from`
两行**逐格相等**，因为 `MySQLExpressionGenerator.getExists()`（:134-138）只会产出两种形态：
`EXISTS (SELECT 1)` 和 `EXISTS (SELECT 1 wHERE FALSE)`。没有表引用，也就没有相关性。

**"rewrite 跑过了"仍然不够——这是本实验发现的第三层空转。**
`EXISTS (SELECT 1)` 上 `subquery_to_derived` 确实 `TRACE_APPLIED`
（TLP_WHERE 232 条、EET 436 条），trace 是 ground truth，这不是检测器误判。
但这种形态不可能暴露 s2d 在**真子查询**上的缺陷。因此表里"非退化到达"一栏
（要求该 rewrite 至少在一条**带表子查询**的语句上跑过）把 TLP_WHERE 与 EET 从 1/8 降为 **0/8**。

> 空转是分层的：① 配置没生效 ② 计划变了但 rewrite 没跑（evidence/53 标定：2.78%/21.05%）
> ③ **rewrite 跑了，但跑在退化输入上**。第三层是本实验新增的，
> 它说明"以 trace 为 ground truth"也还不是终点。

**DQP 的结构上限可以从源码读出，并被实测证实。** `MySQLDQPOracle.check()`（:38-102）
只组装单块查询：投影列、可选 `WHERE`、可选 `GROUP BY`（按投影列分组）、可选 `HAVING`、
随机 `JOIN`、`FROM` 列表——**没有任何一处会生成子查询或派生表**。
实测与之一致：带表子查询 0、派生表 0、`HAVING` 0、聚合 0。

---

## 62.6 DQP 的开关差分空转率：98.64%

DQP 的判据是"翻 25 个 `optimizer_switch` × {on,off,default}，结果必须不变"。
把它的开关差分按源码原文重建，取 **190 条原查询 × 8 个开关 = 1520 对**，
剔除报错/无 trace 的 192 对，**有效 1328 对**：

| 开关 | 有效对 | **空转** | 已激活 | 仅被考虑 |
|---|---|---|---|---|
| `subquery_to_derived` | 166 | 148 | **18** | 0 |
| `semijoin` | 166 | **166** | 0 | 0 |
| `materialization` | 166 | **166** | 0 | 0 |
| `derived_merge` | 166 | **166** | 0 | 0 |
| `derived_condition_pushdown` | 166 | **166** | 0 | 0 |
| `loosescan` | 166 | **166** | 0 | 0 |
| `firstmatch` | 166 | **166** | 0 | 0 |
| `duplicateweedout` | 166 | **166** | 0 | 0 |
| **合计** | **1328** | **1310** | 18 | 0 |

**空转率 = 1310/1328 = 98.64%**；8 个开关里 **7 个逐对 100% 空转**。
唯一非零的 18 对全部落在 `subquery_to_derived`，且 190 条查询里
**带表子查询 0 条**——那 18 次激活同样是 `EXISTS (SELECT 1)` 上的退化激活。

"空转"的判据是：**基线侧与翻转侧的 trace 都没有该 rewrite 的痕迹**
（两侧皆 `TRACE_ABSENT`）。这时无论结果是否一致，都与该 rewrite 无关。

---

## 62.7 三处必须如实交代的保真度问题（都不影响结论方向）

本实验的三个坑全部属于同一族——**日志与工具链本身就是测量装置，而它们会静默丢数据**。
这与 §0.3 的四个脚手架 bug 是同一条教训，只不过这次出在别人的工具和我们的重放路径上。

### (a) `-cur.log` 会被静默截断（**曾使前两轮采集全部作废**）

`Main.java:186` 用 `new FileWriter(curFile, false)` 打开 `<库名>-cur.log`，而每生成一个库
就新建一个 `StateLogger`。因此 `--max-generated-databases > 1` 时，**同一个 try 里的第二个库
会把第一个库的日志截断重写**。第一轮采集因此只拿到最后一个库的 7 行残片，
表面上却是"运行了 300 秒、生成了 683 个库"。
修正：`--max-generated-databases 1`，每个 try 一个库一个日志文件。

### (b) DQE 的辅助列 DDL **不写日志**（曾使 97.6% 语句报错）

`MySQLDQEOracle.addAuxiliaryColumns()`（:522-537）建 `rowId VARCHAR(36)` 与
`updated INT DEFAULT 0` 两列时，只 `log()` 进 `getLocalState()`，**没有进 `-cur.log`**。
照日志重放时，所有引用这两列的语句一律 `Unknown column`——首轮 DQE
10934 条语句里 **10676 条报错**，只采到 55 条 trace，若照此发表就会把
**我们自己重放路径的缺陷**误报成"DQE 生成不出可测语句"。
修正：按源码原文补齐这三条语句（DDL 与 SQLancer 完全一致，不是我们发明的形态），
DQE 的有效 trace 从 55 条恢复到 **3986** 条，结论（0/8）不变但**现在有数据支撑**。

### (c) DQP 的 75 条 `SET optimizer_switch` **不写日志**

19 个 DQP 日志里 `optimizer_switch` 合计只出现 **1 次**，而它的 hint 差分是写日志的
（`/*+` 出现 40 万次以上）。因此照日志重放只能看到 DQP 的**一半**。
修正：§62.6 按源码重建开关差分。**§62.1 表里 DQP 的 0/8 只覆盖其 hint 那一半，
开关那一半的结论在 §62.6 单独给出**，两者不可混引。

### (d) 环境补丁：InnoDB 页压缩在本机不可用

本机 APFS 不支持 punch hole，`COMPRESSION='LZ4'|'ZLIB'` 必然报 errno 4029
（已单独实测确认，与 SQLancer 无关）。而 `ALTER TABLE … COMPRESSION 'LZ4'`
是**元数据操作、可以成功**，此后任何重建表的操作（`TRUNCATE`、
`ALTER … ALGORITHM COPY`）都会失败——于是几乎每个库都在生成阶段就死掉，
oracle 阶段根本轮不到（首轮 478 个库中 0 个跑到 oracle）。
补丁把两个生成点的压缩取值**钉死为 `'NONE'`**，保留语句形态：
`sqlancer_env_patch.diff`（54 行）。

**这处改动只限制存储选项，不触碰任何查询生成能力，因此不会削弱任何 oracle 的判据强度。**
但它确实是对基线工具的改动，必须写进论文的 threats。

---

## 62.8 可以写进论文的话（与不能写的）

**可以写：**

> 我们在 MySQL 9.7.1 上运行 SQLancer 2.0.0 的五个 oracle（PQS / TLP_WHERE / DQP / DQE / EET），
> 各 180 秒，并把它们自己生成并据以判定的 19986 条语句逐条采 `optimizer_trace`，
> 用一套经 8/8 正面验证的检测器判定 8 个已知脆弱的 MySQL 重写是否真的被执行。
> 结果：出现在谓词或投影位的带表子查询 **0 条**，因此 `semijoin`、`materialization`
> 与三个 semijoin 策略这 **5** 个重写在五个 oracle 上一次都没被执行过；
> DQP 的 `optimizer_switch` 差分在这 8 个重写上的空转率为 **98.64%**，其中 7 个开关 100% 空转。
> 这些工具的输出中没有任何一项能把上述情形与"已测且正确"区分开。

**不可以写：**

- ❌ "这五个 oracle 的判据弱" —— 本实验只测生成器可达性，判据维度见 evidence/55（DQE 的判据**够得着**我们的 S1）。
- ❌ "SQLancer 覆盖率低" —— 结论**限定在 MySQL provider**。五个 oracle 的判据实现
  （`TLPWhereOracle`/`EETOracle`/`CERTOracle`）是跨 DBMS 共享的，
  差别在**各 provider 自己的查询生成器**。本实验测的是 MySQL provider 的生成器。
- ❌ 把 §62.1 的 DQP 0/8 与 §62.6 的 98.64% 混着引用 —— 前者只覆盖 hint 差分（见 §62.7c）。
- ❌ 对 `in_to_exists` 作任何主张 —— 它不在本实验标定过的 8 个开关里（见 §62.1 口径纪律）。
- ❌ 说"5 个 rewrite 原理上不可达" —— 实测口径是"**在本次预算内一次都没跑过**"，
  加上源码证据（`getExists()` 只产常量子查询）可以说"结构性不可达"，但**不能说"原理上不可能"**。

---

## 62.9 自陈局限

1. **只在 MySQL 上做**。8 个 rewrite 的 ground truth 依赖 `optimizer_trace`，
   而它只存在于 MySQL/MariaDB。SQLancer 在 SQLite/DuckDB/PostgreSQL 上的生成器更成熟，
   那里的可达性**很可能更高**，我们没有测，**不得外推**。
   这是最容易被审稿人攻击的一点，必须在正文主动声明。
2. **预算是 180 秒 / oracle、采样上限 4000 条**。这不是"跑到收敛"。
   更长的预算可能碰上更罕见的形态；但"带表子查询 0 条"是**生成器的结构性质**
   （`getExists()` 只产出常量子查询），不是采样不足——源码与实测两条独立证据一致。
3. **8 个 rewrite 不等于 MySQL 优化器全部**。分母是"我们标定过检测器的 8 个"，
   不是"所有重写"。表头必须写成 `x/8` 而不是"覆盖率 x%"。
4. **重放 ≠ 原运行**。同一条语句流在同一引擎上重放，数据与统计都能复现，
   但 cost 决策仍可能与原运行有细微差别。逐 oracle 的重放报错率已列在 §62.1
   （0.7%–21.0%），报错语句不采 trace、不进任何分母。
5. **DQE 的辅助列由我们按源码补齐**（§62.7b），不是日志原文。
6. `--num-tries` 放大到 10^6 只是让 SQLancer 在环境错误后继续换库，
   **不是在忽略缺陷**；这些错误是 APFS 的能力限制，不是 MySQL 的缺陷。
