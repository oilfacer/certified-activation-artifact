# 88. G18：RQ7 加预算长跑——到达分析报告（回答外审 W2/Q2）

> 探针：`code/19_rq7/g18_arrival_analysis.py`（复用 `oracle_reach_probe.features()` 句法分类器，
> 与 evidence/62 同一判据）｜数据：`arrival_analysis.json`（紧凑聚合）；
> 原始日志：`logs/{r1,r2}/`（93,751 文件 / 24G，**不入 git**，磁盘留存本目录）
> 日期：2026-09-16 ｜ 监督全程与三次事故档案见 SUPERVISOR.md

## 88.1 结论先行（W2 的答案）

外审 W2/Q2：*"180 秒预算测的是热身不是可达性；跑 24 小时也许就到达了。"*

**24 小时 × 2 种子 × 267,225,804 条日志语句，五个从未跑到的 rewrite 的必要输入
（谓词/投影位的带表子查询）出现次数：**

## **0——十腿全零。**

| 腿 | 库数 | 语句数 | 非 FROM 位带表子查询 |
|---|---:|---:|---:|
| r1/PQS | 14,574 | 5,842,020 | **0** |
| r1/TLP_WHERE | 20,707 | 33,254,161 | **0** |
| r1/DQP | 1,388 | 94,984,725 | **0** |
| r1/DQE | 765 | 1,036,023 | **0** |
| r1/EET | 18,616 | 12,551,914 | **0** |
| r2/PQS | 11,081 | 4,425,782 | **0** |
| r2/TLP_WHERE | 8,769 | 14,070,882 | **0** |
| r2/DQP | 1,281 | 87,649,846 | **0** |
| r2/DQE | 4,608 | 5,245,208 | **0** |
| r2/EET | 12,112 | 8,165,243 | **0** |

对照 180s 基线（evidence/62：0/19,986）：**预算放大 ~13,000 倍（语句级）、480 倍（时间级），
必要条件的到达次数纹丝不动**。结合源码级证据（`getExists()` 只产出常量子查询），
"结构性不可达"主张现在带满预算背书——`semijoin`、`materialization` 与三个 semijoin
策略共 5 个 rewrite 在任何测试预算下都不会被这五个 oracle 的生成器触及。

## 88.2 特征矩阵（10 腿 × 关键特征计数）

与 evidence/62 §62.5 的 180s 矩阵**逐格一致**（零的格全零、非零的族同构）：

- **恒零族（24h 也不出现）**：window_function / CTE / HAVING / WITH ROLLUP / 外连接 /
  `IN (SELECT …)` / 聚合函数（TLP 除外——其分区判据产出 1150 万条聚合语句）——
  全部与 180s 基线相同
- **EXISTS 全部常量**：每腿 `exists_subquery ≡ const_subquery_no_from`（逐格相等），
  267M 语句无一例外——`getExists()` 的结构上限在任意预算下成立
- **PQS 的派生表外壳**：`subquery_over_table` ≡ `derived_table`（PQS 2.55M/1.93M 条，
  全部来自其包含性检查外壳 FROM 位，与 62 的解读一致）
- **首达时刻**：可达特征全部在**首个 15 分钟桶**（t=0）出现——可达集从启动即满，
  不存在"慢到达"的中间形态

## 88.3 数据账本（诚实记录：有效预算与事故）

| 腿 | 名义 | 有效 | 事件 |
|---|---|---|---|
| r1 PQS/TLP/EET | 24h | 24h ✓ | 健康 |
| r1 DQP | 24h | **5.4h** | mysqld SIGSEGV（redo 耗尽，见 SUPERVISOR 事故档案） |
| r1 DQE | 24h | **3.2h** | 同上 |
| r2 PQS/TLP/EET | 24h | 24h ✓ | 健康（监督器原生腿） |
| r2 DQP | 24h | ~5.3h | 19:45 三崩；**主流日志（g18r2dqpNNN，5.4h）被补发实例启动清理误删**，现存 h3(~5h)+h1(15min) 流 |
| r2 DQE | 24h | ~17h | 10:28 四崩；主腿 4,608 库保留 + 早段流隔离（SUPERVISOR） |

DQP/DQE 的多崩本身是**附赠证据**：DQP 两次 live 崩溃同落 ~5.4h 考点（redo 压力假说
最强旁证），mysqld 段错误候选升级为"可复现时间模式"（G18 后做最小复现评估）。

## 88.4 方法与限定

1. **扫描对象 = cur.log 落盘语句**（267M 条）。已知 cur.log 非完整记录（§62.7：
   DQE 建列 DDL、DQP 的 75 条 SET 不写日志）——因此本扫描是**日志口径的下界证据**；
   evidence/62 的 trace 级重放（19,986 条被判定语句）仍是"被判定语句"口径的原始证据，
   两者互补不互代。
2. 句法分类器与 evidence/62 完全同一（`oracle_reach_probe.features()`），
   非 FROM 位带表子查询 = semijoin/materialization/in_to_exists 家族的必要条件。
3. 时间维度 = 文件头 `-- Time:`（库生成时刻），15 分钟分桶。
4. **不主张**五个 oracle 的判据弱（evidence/55 已实测 DQE 判据够得着 S1）；
   本实验只回答生成器可达性随预算的演化。

## 88.5 复现

```bash
python3 code/19_rq7/g18_arrival_analysis.py --rounds r1,r2 --workers 48
# 原始日志:code/evidence/88_g18_long_run/logs/{r1,r2}/(磁盘留存,gitignore;
# 监督器/守卫/分析全链路脚本:code/19_rq7/g18_{long_run,guardian,arrival_analysis}.py)
```
