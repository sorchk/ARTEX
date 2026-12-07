# 端到端演算示例 — 一个 H2 任务是怎么走完的

本文件用真实形态的数据，把 §2 的 signals 判定、§4 的 requires 求值、
§5 的挂起与激活完整走一遍。**这不是执行日志，是设计演算**，
用来在写代码之前确认格式和语义是否自洽。

---

## 场景

目标 `10.0.0.5` 开放 9092 端口，是一个 Java 应用。worker 探索后陆续写下
三条事实。资产 id 为 7，主机 id 为 `10.0.0.5`。

---

## 第 1 轮：拿到指纹

worker 写入事实：

```json
{
  "summary": "H2 1.4.200 数据库暴露，9092 端口开放可连接",
  "detail": "对 10.0.0.5:9092 完成 JDBC 握手，握手响应带 Server: H2；应用接口 /api/query 接受 SQL",
  "evidence": "nmap -sV: 9092/tcp open  h2 1.4.200; HTTP/1.1 200 Server: H2",
  "confidence": "observed",
  "asset_ids": [7]
}
```

### signals 判定过程

按顺序匹配 `signals.yaml`：

| 规则 | match 命中片段 | 授予 |
|---|---|---|
| `sig_net_tcp_open` | `端口\s*开放` 命中「9092 端口开放可连接」 | `net.tcp_open@asset:7` |
| `sig_info_version` | `版本\s*[:：]?\s*[0-9]` — evidence 里 `h2 1.4.200` | `info.version@asset:7` |
| `sig_svc_jdbc_exposed` | `JDBC\s*(端口\|服务\|端点)\s*(暴露\|开放\|可连接)` — detail 里「JDBC 握手」不匹配，但 summary 无「JDBC 端口」… | **未命中** |

同时 `techs` 规则 `h2` 的 `name_patterns` 中 `(?i)\bh2\b` 命中 summary
→ 认出产品 = h2；`version_patterns` 中 `(?i)\bh2\s*v?(\d+\.\d+(?:\.\d+)?)\b`
命中「H2 1.4.200」→ 版本 = **1.4.200**。

`techs[].grants` 额外授予 `info.banner@asset:7` 和 `info.version@asset:7`。

### 当前能力集（资产 7）

```
net.tcp_open      @asset:7
info.banner       @asset:7
info.version      @asset:7
```

指纹：**h2 1.4.200**，落在 `sample.jsonl` 里 CVE-2021-42392
（`>=1.1.0 <=2.0.204`）的受影响区间内。

---

## 第 2 轮：拿到 SQL 执行权

worker 写入：

```json
{
  "summary": "在 /api/query 注入点执行 SELECT 1 成功，已获取 SQL 执行权限",
  "detail": "POST /api/query {\"q\":\"SELECT 1\"} 返回 {\"rows\":[{\"1\":1}]}；H2VERSION() 返回 1.4.200",
  "evidence": "HTTP/1.1 200 {\"rows\":[{\"1\":1}]} — SQL 语句被数据库接受",
  "confidence": "observed",
  "asset_ids": [7]
}
```

`sig_db_query_read` 命中「SQL 执行权限」「语句被数据库接受」→ 授予
`db.query_read@asset:7`。`exclude` 未命中（没有「注入点不存在」这类表述）。

### 当前能力集（资产 7）

```
net.tcp_open      @asset:7
info.banner       @asset:7
info.version      @asset:7
db.query_read     @asset:7
```

---

## 第 3 轮：调度器求值

对 h2 的 3 个 entry 分别求值（资产 7，主机 `10.0.0.5`）：

### entry `sql_alias_exec`

```yaml
requires:
  all_of:  [{cap: db.query_read, scope: asset}]
  any_of:  []
  none_of: []
```

- `db.query_read` 的授予记录 scope=asset，scope_ref=7 == 候选资产 id → **满足**
- `implies` 闭包：`db.query_read` 无 implies
- 结论：**armed**

版本检查（surface 区间）：`1.4.200` 落在 `requires.version.ranges = [">=1.4.197"]` → 利用面存在 → TRUE。

版本检查（CVE 区间）：`1.4.200` 落在 `CVE-2018-10054` 的 `["=1.4.197"]` → 不在区间 → FALSE。这条 CVE 对 1.4.200 不适用（它只针对 1.4.197 那个版本）；报告里就不写这个编号，但探测照做——利用面本身存在。

→ 生成意图，payload 带 `surface_id: h2/sql_alias_exec` 与 entry 的 4 个 probe 步骤。
worker 原样看到 payload：

```
【你领到的意图】：
{"surface_id":"h2/sql_alias_exec","surface":"rce","cves":["CVE-2018-10054"],
 "probe":[{"id":"s1","title":"确认 SQL 执行通道","action":"执行 SELECT 1 确认通道可用，并读取 H2VERSION() 拿到版本",...}, ...]}
```

### entry `jdbc_url_init_runscript`

```yaml
requires:
  all_of:  []
  any_of:  [[{cap: input.jdbc_url, scope: asset}], [{cap: exec.cmd, scope: host}]]
  none_of: []
  version: {product: h2, ranges: [">=1.4.197"]}
```

- `all_of`：空 → 直接满足
- `any_of`：`input.jdbc_url` 未授予；`exec.cmd@host` 未授予 → **两组都不满足**
- 结论：**parked**，`missing = [input.jdbc_url@asset, exec.cmd@host]`

版本检查：`1.4.200` 落在 `>=1.4.197` → TRUE（是有效候选，只是前置不齐）。

> 注：版本不是靠 `all_of` 里的 `info.version` 表达的，而是靠独立的 `requires.version` 条件
> （见 `README.md` §5「条件分两类」）。所以这里 `all_of` 为空 —— `info.version@asset:7`
> 虽然在本轮已被授予，但它不参与 cap 条件的合取。

### entry `sql_file_access`

```yaml
requires:
  all_of:  [{cap: db.query_read, scope: asset}]
  any_of:  []
  none_of: []
```

→ **armed**（与 sql_alias_exec 同时就绪——同一个指纹确认激活多条利用面）

### 状态汇总

| surface_id | 状态 | 缺什么 |
|---|---|---|
| `h2/sql_alias_exec` | armed | — |
| `h2/sql_file_access` | armed | — |
| `h2/jdbc_url_init_runscript` | parked | `input.jdbc_url@asset`、`exec.cmd@host` |

parked 的 missing 被注入 planner 态势：它现在知道「H2 的 INIT=RUNSCRIPT 路径还差
一个可控 JDBC 连接串」，于是会去别处找 JDBC URL 的注入点。

---

## 第 4 轮：worker 测成，闭环解锁

worker 完成了 `sql_alias_exec` 的 probe s2：

```
CREATE ALIAS SHELLEXEC AS $$ ... $$;
CALL SHELLEXEC('id')
→ uid=0(root) gid=0(root)
```

`success_criteria`（「命令输出真实回显到会话」）满足 → 允许 `report_finding`。
同时 entry 的 `grants` 生效：

```yaml
grants:
  - {cap: exec.cmd, scope: host}
```

授予 `exec.cmd@host:10.0.0.5`。

### 重算

`h2/jdbc_url_init_runscript` 的 `any_of` 第二组 `{cap: exec.cmd, scope: host}`：
授予记录 scope=host，scope_ref=`10.0.0.5` == 候选资产所属主机 → **满足**
→ 由 parked 转 **armed**。

这条链正是「凑齐攻击面后再激活」的机制：A 产品的利用面测成 → 授予能力 →
B 产品的候选从挂起转为就绪。

---

## 这个演算暴露的几个设计约束

**1. scope=host 的映射缺失必须判为不满足。**
若不知道资产 7 属于哪台主机，`exec.cmd@host` 就无法比较。此时宁可保持
parked，也不误激活——这在 `README.md` §5 求值算法第 3 步写明了。

**2. `db.query_read@asset:7` 不能满足资产 8 的需求。**
同一台机器上两个 H2 实例时，作用域隔离是必需的。

**3. `sig_svc_jdbc_exposed` 在第 1 轮没命中。**
这不是 bug——summary 写的是「9092 端口开放可连接」，没出现「JDBC 端口」这种
措辞。这说明 signals 的正则天然会有漏判，于是：

- 漏判 → 候选保持 parked，等下一条事实补上（不误激活）
- 后续 worker 若写下「9092 上 JDBC 握手成功」，规则会命中并授予

**4. 同一个指纹同时激活多条利用面。**
这是「触发单位是产品 × 利用面」的意义——不是挑一条最著名的 CVE 就完事。

**5. `inferred` 事实全程不参与。**
如果 worker 把「这是 Spring Boot，可能有 file.write」写成 inferred，
它只会出现在 planner 的态势里提示补齐，不会解锁任何候选。

**6. 漏判的代价是「覆盖率」，误判的代价是「一轮浪费」。**
第 3 条的漏判让候选多等一轮，但因为旁路设计——模型自己想到 JDBC 路径照样会测，
损失的是自动化覆盖率，不是「能不能测」。反方向的误判（正则过宽）会让候选被
错误排队，多花一次探测，但 `success_criteria` 仍然把关，不会产生假漏洞报告。
这个不对称是「宁可漏判不可误判」这条原则的代价评估依据。

**7. 版本区间写错的危害被 `success_criteria` 兜住。**
第 3 轮演算里 `1.4.200` 不在 `CVE-2018-10054` 的区间内——如果区间写错，
最坏情况是候选被错误排队并浪费一次探测，而不是报出一个不存在的漏洞。
版本判定的作用是**决定要不要归因某个编号**，不是决定要不要测试。
