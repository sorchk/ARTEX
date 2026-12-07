#!/usr/bin/env python3
"""校验 knowledge/vuln 知识包的内部一致性。

用法:
    python3 knowledge/vuln/validate.py [--dir knowledge/vuln] [--strict]

判定口径的唯一定义在同目录的 CHECKS.md；本文件是它的实现。口径变更先改
CHECKS.md，再改本实现与数据。

检查项（1–13 为既有检查，语义与编号不变；14–21 为新增）:
     1. capabilities.yaml 自身的引用完整性（implies 指向存在的 id）
     2. implies 无环
     3. 能力 id 格式合法（domain.lowercase）
     4. scopes 取值合法
     5. playbook 中引用的每个 cap 都存在于能力词表
     6. playbook 的 clause scope 必须在被引用能力的 scopes 内
     7. grants 里的 cap/scope 同样校验
     8. playbook entry_id 在产品内唯一、surface 取值合法
     9. requires.version 必须存在（product + 非空 ranges）且每条 range 可解析；
        entry 级 affected_versions 若存在则告警「已废弃」
    10. signals.yaml：引用的 cap 存在、scope 合法、正则可编译
    11. signals.yaml：techs 的 grants 同样校验
    12. vulns/*.jsonl：每行合法 JSON、必填字段齐、affected_versions 可解析、CVE 不重复登记
    13. 交叉引用：vulns 的 playbook_entry（字符串或字符串数组）非空时必须在对应
        产品 playbook 里存在；playbook entry 引用的每个 CVE 必须在 vulns 里登记且
        product 一致；该 CVE 的 affected_versions 与 entry 的 requires.version.ranges
        必须有交集
    14. 每条能力至少有一个授予来源（signals 规则或任一 entry.grants）        [error]
    15. entry 的 requires 前置悬空（无任何来源）或**直接**循环（唯一来源是自身
        grants）。语义循环（该能力有 signal 来源但业务上仍是循环前置）机器检不出，
        只能靠 SKILL 的禁止清单约束。详见 CHECKS.md §2                      [error]
    16. signals 每条 caps 规则必须有非空 exclude                              [error]
    17. 否定守卫覆盖：match 含触发词时 exclude 必须覆盖对应否定词             [warn]
    18. techs[].version_patterns 必须能产出三段版本                          [warn]
    19. entry.grants 每条能力必须能在该 entry 的 probe/success_criteria/detect
        文本中找到支撑词（关键词表见 CHECKS.md §6）                          [error]
    20. 区间问题：20a 同 entry 内区间重叠 [error]；20b 同 product 在 vulns 里混用
        <X 与 <=X [warn]；20c 同 product 多 entry 区间重叠 [warn]；
        区间含非数字后缀 [warn]
    21. probe_group 引用必须存在                                              [error]

退出码: 0 = 全通过；1 = 有错误（--strict 时有警告也算）；2 = 用法/环境问题。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import traceback
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    print("需要 PyYAML: pip install pyyaml", file=sys.stderr)
    sys.exit(2)

VALID_SCOPES = {"asset", "host", "network", "origin"}
VALID_SURFACES = {
    "rce",
    "sqli",
    "file_read",
    "file_write",
    "auth_bypass",
    "info_leak",
    "deser",
    "dos",
    "ssrf",
    "other",
}
ID_RE = re.compile(r"^[a-z][a-z0-9]*\.[a-z0-9_]+$")
# 宽松的 semver 区间：">=1.4.197 <2.0.206" / "<2.1.215" / ">=1.4.197" / "=1.4.197"
# 分支内多个条件是 AND；列表里多个分支是 OR（见 README「两条版本线」）。
RANGE_RE = re.compile(
    r"^\s*(?:(?:[<>]=?|=)\s*\d[\w.\-+]*)"
    r"(?:\s+(?:[<>]=?|=)\s*\d[\w.\-+]*)*\s*$"
)
VER_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
# _parse_range 里「无上界」的哨兵值；用于区分「无界宽区间」与「有明确上界」。
_UNBOUNDED_HI = (10**6, 0, 0)

# 新增检查（14–21）的计数键，顺序与 CHECKS.md §10 的汇总行一致。
NEW_CHECK_COUNTERS = (
    "grant_source_missing",  # 14 授予来源缺失
    "precond_dangling",  # 15 前置悬空
    "precond_cycle",  # 15 前置循环
    "exclude_missing",  # 16 缺 exclude
    "negative_guard_weak",  # 17 否定守卫不足
    "version_pattern_two_seg",  # 18 版本正则两段
    "grant_unsupported",  # 19 grants 无支撑
    "range_problem",  # 20 区间问题
    "probe_group_broken",  # 21 probe_group 失效
)


class Report:
    def __init__(self, strict: bool = False) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.strict = strict
        # 新增检查的命中计数：只统计「命中条数」，与 errors/warnings 的级别无关，
        # 用于汇总行输出，供数据侧（并行流）核对修到哪一步。
        self.counts: dict[str, int] = dict.fromkeys(NEW_CHECK_COUNTERS, 0)

    def error(self, where: str, msg: str) -> None:
        self.errors.append(f"{where}: {msg}")

    def warn(self, where: str, msg: str) -> None:
        self.warnings.append(f"{where}: {msg}")

    def count(self, key: str, n: int = 1) -> None:
        """给某条新检查的命中计数 +n（key 不在白名单里直接忽略，避免拼错静默污染）。"""
        if key in self.counts:
            self.counts[key] += n


def load_yaml(path: Path, rep: Report) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        rep.error(str(path), f"YAML 解析失败: {exc}")
        return {}
    if not isinstance(data, dict):
        rep.error(str(path), "顶层必须是 mapping")
        return {}
    return data


def check_capabilities(path: Path, rep: Report) -> dict[str, dict]:
    data = load_yaml(path, rep)
    caps: dict[str, dict] = {}
    raw_caps = data.get("capabilities")
    if raw_caps is not None and not isinstance(raw_caps, list):
        rep.error(f"{path.name}#capabilities", "capabilities 必须是列表")
        raw_caps = []
    for idx, cap in enumerate(raw_caps or []):
        where = f"{path.name}#capabilities[{idx}]"
        if not isinstance(cap, dict):
            rep.error(where, f"每条能力必须是 mapping，得到 {type(cap).__name__}")
            continue
        cid = cap.get("id")
        if not cid:
            rep.error(where, "缺少 id")
            continue
        if not isinstance(cid, str) or not ID_RE.match(cid):
            rep.error(where, f"id 格式非法: {cid!r}（应形如 db.exec_cmd）")
        if cid in caps:
            rep.error(where, f"id 重复: {cid}")
        scopes = cap.get("scopes") or []
        if not isinstance(scopes, list):
            rep.error(where, "scopes 必须是列表")
            scopes = []
        for sc in scopes:
            if sc not in VALID_SCOPES:
                rep.error(where, f"scope 取值非法: {sc!r}（允许 {sorted(VALID_SCOPES)}）")
        if not cap.get("granted_by"):
            rep.warn(where, "缺少 granted_by（无法判定该能力如何被观察到）")
        caps[cid] = cap

    # implies 引用完整性 + 无环
    graph: dict[str, list[str]] = {}
    for cid, cap in caps.items():
        targets = cap.get("implies") or []
        if not isinstance(targets, list):
            rep.error(f"{path.name}#{cid}", "implies 必须是列表")
            targets = []
        graph[cid] = list(targets)
        for t in targets:
            if t not in caps:
                rep.error(f"{path.name}#{cid}", f"implies 指向不存在的能力: {t}")
    _detect_cycle(graph, rep, path.name)
    return caps


def _detect_cycle(graph: dict[str, list[str]], rep: Report, label: str) -> None:
    WHITE, GREY, BLACK = 0, 1, 2
    color = {n: WHITE for n in graph}

    def visit(node: str, stack: list[str]) -> None:
        color[node] = GREY
        for nxt in graph.get(node, []):
            if nxt not in color:
                continue
            if color[nxt] == GREY:
                rep.error(label, "implies 存在环: " + " -> ".join(stack + [nxt]))
                continue
            if color[nxt] == WHITE:
                visit(nxt, stack + [nxt])
        color[node] = BLACK

    for node in list(graph):
        if color.get(node) == WHITE:
            visit(node, [node])


def _iter_clauses(expr: dict, where: str):
    """产出 (clause, path描述) —— 覆盖 all_of/any_of/none_of 三种位置。"""
    if not isinstance(expr, dict):
        return
    all_of = expr.get("all_of") or []
    if isinstance(all_of, list):
        for i, cl in enumerate(all_of):
            yield cl, f"{where}.all_of[{i}]"
    any_of = expr.get("any_of") or []
    if isinstance(any_of, list):
        for i, group in enumerate(any_of):
            if isinstance(group, list):
                for j, cl in enumerate(group):
                    yield cl, f"{where}.any_of[{i}][{j}]"
            else:
                yield group, f"{where}.any_of[{i}]"
    none_of = expr.get("none_of") or []
    if isinstance(none_of, list):
        for i, cl in enumerate(none_of):
            yield cl, f"{where}.none_of[{i}]"


def check_clause(cl, where: str, caps: dict, rep: Report) -> None:
    if not isinstance(cl, dict):
        rep.error(where, f"clause 必须是 mapping，得到 {type(cl).__name__}")
        return
    cid = cl.get("cap")
    if not cid:
        rep.error(where, "缺少 cap")
        return
    cap = caps.get(cid)
    if cap is None:
        rep.error(where, f"引用了词表中不存在的能力: {cid}")
        return
    scope = cl.get("scope")
    if scope is not None:
        if scope not in VALID_SCOPES:
            rep.error(where, f"scope 取值非法: {scope!r}")
        elif scope not in (cap.get("scopes") or []):
            rep.error(
                where,
                f"能力 {cid} 不授予作用域 {scope!r}（该能力可授予: {cap.get('scopes')}）",
            )


def check_playbook(path: Path, caps: dict, rep: Report) -> None:
    data = load_yaml(path, rep)
    if not data:
        return
    product = data.get("product")
    if not product:
        rep.error(path.name, "缺少 product")
    entries = data.get("entries") or []
    if not isinstance(entries, list):
        rep.error(path.name, "entries 必须是列表")
        entries = []
    if not entries:
        rep.warn(path.name, "没有任何 entries")
    seen: set[str] = set()
    for idx, entry in enumerate(entries):
        where = f"{path.name}#entries[{idx}]"
        if not isinstance(entry, dict):
            rep.error(where, f"每个 entry 必须是 mapping，得到 {type(entry).__name__}")
            continue
        eid = entry.get("entry")
        if not eid:
            rep.error(where, "缺少 entry id")
            continue
        if eid in seen:
            rep.error(where, f"entry id 在产品内重复: {eid}")
        seen.add(eid)

        surface = entry.get("surface")
        if surface and surface not in VALID_SURFACES:
            rep.error(where, f"surface 取值非法: {surface!r}（允许 {sorted(VALID_SURFACES)}）")

        # 旧字段：entry 级 affected_versions 已被 requires.version 取代
        # （CVE 区间改由 vulns/*.jsonl 按 CVE 逐条维护，见 README「两条版本线」）。
        if entry.get("affected_versions"):
            rep.warn(
                where,
                "entry 级 affected_versions 已废弃：改用 requires.version.ranges（利用面存在区间），"
                "CVE 受影响区间写在 vulns/*.jsonl 里",
            )

        # 版本条件：requires.version = {product: ..., ranges: [...]}
        requires = entry.get("requires") or {}
        if not isinstance(requires, dict):
            rep.error(where, "requires 必须是 mapping")
            requires = {}
        ver_block = requires.get("version")
        if ver_block is None:
            rep.error(where, "缺少 requires.version（利用面在哪些版本存在必须显式声明）")
        elif not isinstance(ver_block, dict):
            rep.error(where, "requires.version 必须是 mapping")
        else:
            if not ver_block.get("product"):
                rep.error(where, "requires.version 缺少 product")
            ranges = ver_block.get("ranges") or []
            if not isinstance(ranges, list):
                rep.error(where, "requires.version.ranges 必须是列表")
                ranges = []
            if not ranges:
                rep.error(where, "requires.version.ranges 为空")
            for j, rng in enumerate(ranges):
                if not RANGE_RE.match(str(rng)):
                    rep.error(where, f"requires.version.ranges[{j}] 无法解析: {rng!r}")

        for cl, cl_where in _iter_clauses(requires, f"{where}.requires"):
            check_clause(cl, cl_where, caps, rep)

        grants = entry.get("grants") or []
        if not isinstance(grants, list):
            rep.error(where, "grants 必须是列表")
            grants = []
        for gidx, grant in enumerate(grants):
            g_where = f"{where}.grants[{gidx}]"
            if not isinstance(grant, dict):
                rep.error(g_where, "grant 必须是 mapping")
                continue
            check_clause({"cap": grant.get("cap"), "scope": grant.get("scope")}, g_where, caps, rep)

        if not entry.get("success_criteria"):
            rep.error(where, "缺少 success_criteria（没有判定标准就不能 report_finding）")
        if not entry.get("probe"):
            rep.warn(where, "缺少 probe 步骤")


def _compile_pattern(pat: str, where: str, rep: Report) -> None:
    """校验正则可编译，且不含 Go RE2 不支持的语法（环视/反向引用）。"""
    if not isinstance(pat, str) or not pat:
        rep.error(where, "正则为空或不是字符串")
        return
    try:
        re.compile(pat)
    except re.error as exc:
        rep.error(where, f"正则无法编译: {exc}")
        return
    # Go RE2 不支持 lookaround 与反向引用
    for bad, label in (
        (r"\(\?=.*?\)", "环视 (?=)"),
        (r"\(\?!.*?\)", "环视 (?!)"),
        (r"\(\?<=.*?\)", "环视 (?<=)"),
        (r"\(\?<!.*?\)", "环视 (?<!)"),
    ):
        if re.search(bad, pat):
            rep.error(where, f"使用了 Go RE2 不支持的{label}")
            return
    if re.search(r"\\[1-9]", pat):
        rep.error(where, "使用了 Go RE2 不支持的反向引用")


def check_signals(path: Path, caps: dict, rep: Report) -> set[str]:
    """校验 signals.yaml。返回它覆盖到的产品集合。"""
    if not path.exists():
        rep.warn(str(path), "找不到 signals.yaml（将无法从事实判定能力）")
        return set()
    data = load_yaml(path, rep)
    if not data:
        return set()

    products: set[str] = set()

    for idx, tech in enumerate(data.get("techs") or []):
        where = f"{path.name}#techs[{idx}]"
        if not isinstance(tech, dict):
            rep.error(where, "必须是 mapping")
            continue
        product = tech.get("product")
        if not product:
            rep.error(where, "缺少 product")
            continue
        products.add(product)
        if not tech.get("name_patterns"):
            rep.error(where, "缺少 name_patterns（没有它就认不出这个产品）")
        for j, pat in enumerate(tech.get("name_patterns") or []):
            _compile_pattern(pat, f"{where}.name_patterns[{j}]", rep)
        for j, pat in enumerate(tech.get("version_patterns") or []):
            _compile_pattern(pat, f"{where}.version_patterns[{j}]", rep)
        for gidx, grant in enumerate(tech.get("grants") or []):
            g_where = f"{where}.grants[{gidx}]"
            if not isinstance(grant, dict):
                rep.error(g_where, "grant 必须是 mapping")
                continue
            check_clause(
                {"cap": grant.get("cap"), "scope": grant.get("scope")}, g_where, caps, rep
            )

    for idx, rule in enumerate(data.get("caps") or []):
        where = f"{path.name}#caps[{idx}]"
        if not isinstance(rule, dict):
            rep.error(where, "必须是 mapping")
            continue
        if not rule.get("id"):
            rep.warn(where, "缺少 id（仅影响报错定位）")
        check_clause(
            {"cap": rule.get("cap"), "scope": rule.get("scope")}, where, caps, rep
        )
        _compile_pattern(rule.get("match"), f"{where}.match", rep)
        if rule.get("exclude"):
            _compile_pattern(rule["exclude"], f"{where}.exclude", rep)
        fields = rule.get("fields") or []
        if not isinstance(fields, list):
            rep.error(where, "fields 必须是列表")
            fields = []
        for fname in fields:
            if fname not in {"summary", "detail", "evidence"}:
                rep.error(where, f"fields 含非法字段: {fname!r}（允许 summary/detail/evidence）")
        if rule.get("evidence_required") and "evidence" not in (
            fields or ["summary", "detail", "evidence"]
        ):
            rep.error(
                where,
                "evidence_required 为 true，但 fields 不含 evidence（永远不可能满足）",
            )

    return products


# =====================================================================
# 新增检查 14–21（口径见 CHECKS.md）
# =====================================================================

# CHECKS.md §4：match 中出现这些词时，exclude 必须覆盖对应否定词之一。
# 逐字照用该表，不要自行增删。
NEGATIVE_GUARD_TABLE: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("可访问", ("未", "不", "无法", "不可")),
    ("收到", ("未", "不", "没", "无")),
    ("成功", ("未", "不", "没", "无")),
    ("下载到", ("未", "不", "没", "无法", "未能")),
    ("读到", ("未", "不", "没", "无法", "未能")),
    ("拿到", ("未", "不", "没", "无法", "未能")),
)

# CHECKS.md §6：能力 id → 命中任一即算有支撑。逐字照用该表。
GRANT_SUPPORT_KEYWORDS: dict[str, tuple[str, ...]] = {
    "exec.cmd": ("执行", "命令", "cmd", "whoami", "id", "回显"),
    "exec.jvm_reflection": ("反射", "reflection", "invoke"),
    "exec.jvm_deser": ("反序列化", "deserialize"),
    "exec.script_eval": ("脚本", "表达式", "eval"),
    "file.read": ("读取", "文件", "内容", "cat"),
    "file.write": ("写入", "落盘", "文件", "outfile"),
    "file.upload": ("上传", "文件"),
    "file.exec": ("执行", "命令"),
    "file.list_dir": ("目录", "列目录"),
    "db.query_read": ("查询", "select", "注入", "sql"),
    "db.query_write": ("写入", "insert", "update", "sql"),
    "db.ddl": ("ddl", "create", "表", "alter"),
    "db.create_function": ("create function", "函数"),
    "db.exec_cmd": ("命令", "执行"),
    "db.file_read": ("load_file", "文件"),
    "db.file_write": ("into outfile", "写入", "文件"),
    "db.list_tables": ("表名", "库表"),
    "auth.session_user": ("登录", "普通用户", "用户态"),
    "auth.session_admin": ("管理员", "admin", "管理"),
    "auth.api_key": ("api key", "apikey", "key"),
    "auth.password_known": ("凭据", "密码", "口令"),
    "auth.jwt_sign_key": ("jwt", "sign", "签名密钥", "密钥"),
    "info.version": ("版本", "version"),
    "info.banner": ("banner", "标志", "标题"),
    "info.source_code": ("源码", "source"),
    "info.config_file": ("配置", "config", "配置文件"),
    "info.env": ("环境变量", "env"),
    "info.db_schema": ("表结构", "schema", "库表结构"),
    "info.error_trace": ("报错", "堆栈", "trace", "异常栈"),
    "input.query_param": ("参数", "param", "query"),
    "input.path_param": ("路径参数", "path"),
    "input.header": ("头", "header"),
    "input.cookie": ("cookie",),
    "input.json_body": ("json", "请求体"),
    "input.xml_body": ("xml",),
    "input.file_upload": ("上传", "文件"),
    "input.jdbc_url": ("jdbc", "连接串"),
    "input.expression": ("表达式", "expression"),
    "input.template": ("模板", "template"),
    "input.log_message": ("日志", "log"),
    "net.tcp_open": ("端口", "开放", "tcp"),
    "net.http_service": ("http", "响应", "200", "页面"),
    "net.outbound_http": ("外带", "回连", "我方收到", "主动"),
    "net.internal_reach": ("内网", "内网地址", "内网可达"),
    "net.no_egress": ("出网", "出网受限", "无法出网"),
    "net.dns_resolve": ("dns", "解析"),
    "net.dns_control": ("dns", "解析"),
    "svc.jdbc_exposed": ("jdbc", "数据库端口"),
    "svc.admin_console": ("控制台", "console", "后台"),
    "svc.debug_port": ("调试端口", "debug"),
    "crypto.key_material": ("密钥", "私钥", "salt", "材料"),
    "crypto.hash_crackable": ("哈希", "hash", "md5", "sha1"),
}



def _load_yaml_or_empty(path: Path, rep: Report) -> dict:
    """读 yaml；缺失/损坏时已由 load_yaml 报过 error，这里返回 {} 让后续检查跳过。"""
    if not path.exists():
        return {}
    data = load_yaml(path, rep)
    return data if isinstance(data, dict) else {}


def _signal_caps(sig: dict) -> set[str]:
    """signals.yaml 里被授予的能力 id 集合。

    两个来源都要算（否则 `info.banner` 这类只在 techs 段授予的能力会被误报成
    死词表）：
        - `caps[]` 规则授予的能力（能力判定规则）
        - `techs[].grants` 授予的能力（认出产品即授予，如 info.banner/info.version）
    """
    out: set[str] = set()
    rules = sig.get("caps") or []
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict) and rule.get("cap"):
                out.add(str(rule["cap"]))
    techs = sig.get("techs") or []
    if isinstance(techs, list):
        for tech in techs:
            if not isinstance(tech, dict):
                continue
            grants = tech.get("grants") or []
            if not isinstance(grants, list):
                continue
            for grant in grants:
                if isinstance(grant, dict) and grant.get("cap"):
                    out.add(str(grant["cap"]))
    return out


def _grant_caps(playbooks: list[dict]) -> dict[str, set[str]]:
    """cap id → 授予它的 entry 集合（key 形如 "product/entry"）。"""
    out: dict[str, set[str]] = {}
    for pb in playbooks:
        if not isinstance(pb, dict):
            continue
        product = str(pb.get("product") or "?")
        entries = pb.get("entries") or []
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            eid = str(entry.get("entry") or "?")
            grants = entry.get("grants") or []
            if not isinstance(grants, list):
                continue
            for grant in grants:
                if not isinstance(grant, dict):
                    continue
                cap = grant.get("cap")
                if cap:
                    out.setdefault(str(cap), set()).add(f"{product}/{eid}")
    return out


def check_grant_sources(
    cap_path: Path, caps: dict, sig: dict, playbooks: list[dict], rep: Report
) -> None:
    """检查 14：每条能力至少有一个授予来源（signals 规则或任一 entry.grants）。

    口径见 CHECKS.md §1。只判定「有没有来源」，来源是否合理由 15 / 19 把关。
    """
    try:
        from_signals = _signal_caps(sig)
        from_grants = _grant_caps(playbooks)
        missing: dict[str, list[str]] = {}
        for cid, cap in caps.items():
            if cid in from_signals or cid in from_grants:
                continue
            category = str((cap or {}).get("category") or "未分类")
            missing.setdefault(category, []).append(cid)
        for category in sorted(missing):
            ids = sorted(missing[category])
            rep.error(
                f"{cap_path.name}:capabilities[{category}]",
                "以下能力没有任何授予来源（既无 signals 规则，也无任一 entry.grants），"
                f"引用它们的 requires 永远判不满足: {', '.join(ids)}",
            )
            rep.count("grant_source_missing", len(ids))
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{cap_path.name}:check_grant_sources", f"检查执行异常: {exc}")


def check_entry_preconditions(playbooks: list[dict], sig: dict, rep: Report) -> None:
    """检查 15：entry 的 requires 前置悬空或**直接**循环。

    口径见 CHECKS.md §2。只看 all_of / any_of；none_of 是排除项，不参与。

    能力边界（重要）：本检查只能抓「直接循环」——即某能力的唯一授予来源是某个
    entry 的 grants，而该 entry 的 requires 又引用这个能力。像
    `bladex_jwt_signkey_forge` 要求 `auth.jwt_sign_key` 这种**语义循环**（该能力
    其实有 signal 来源，按规则不算循环，但业务上仍是循环前置）机器检不出来，
    只能靠 SKILL 的禁止清单约束。
    """
    try:
        from_signals = _signal_caps(sig)
        from_grants = _grant_caps(playbooks)
        for pb in playbooks:
            if not isinstance(pb, dict):
                continue
            product = str(pb.get("product") or "?")
            entries = pb.get("entries") or []
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                eid = str(entry.get("entry") or "?")
                where = f"{product}#{eid}"
                self_key = f"{product}/{eid}"
                requires = entry.get("requires") or {}
                if not isinstance(requires, dict):
                    continue
                for cl, cl_where in _iter_clauses(requires, f"{where}.requires"):
                    if not isinstance(cl, dict):
                        continue
                    cap = cl.get("cap")
                    if not cap:
                        continue
                    cap = str(cap)
                    # none_of 不参与：它是排除项，不是前置
                    if ".none_of" in cl_where:
                        continue
                    sig_has = cap in from_signals
                    grant_sources = from_grants.get(cap, set())
                    if not sig_has and not grant_sources:
                        rep.error(
                            cl_where,
                            f"前置 {cap} 悬空：既无 signals 规则授予，也无任何 entry.grants 授予，"
                            "该 entry 永远 parked",
                        )
                        rep.count("precond_dangling")
                        continue
                    if not sig_has and grant_sources == {self_key}:
                        rep.error(
                            cl_where,
                            f"前置 {cap} 直接循环：唯一授予来源是本 entry 自己的 grants"
                            f"（{self_key}），要求一个只有测成之后才有的能力。"
                            "注意：本检查只能抓直接循环；若该能力另有 signal 来源，"
                            "语义上的循环前置机器检不出，需靠 SKILL 禁止清单约束",
                        )
                        rep.count("precond_cycle")
    except Exception as exc:  # noqa: BLE001
        rep.error("playbooks:check_entry_preconditions", f"检查执行异常: {exc}")


def check_exclude_present(sig_path: Path, sig: dict, rep: Report) -> None:
    """检查 16：signals 每条 caps 规则必须有非空 exclude。口径见 CHECKS.md §3。"""
    try:
        rules = sig.get("caps") or []
        if not isinstance(rules, list):
            return
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id") or f"#{idx}")
            exclude = rule.get("exclude")
            if not exclude or (isinstance(exclude, str) and not exclude.strip()):
                rep.error(
                    f"{sig_path.name}:caps[{rid}].exclude",
                    "缺少 exclude：只写 match 不写 exclude 的规则遇到否定结论"
                    "（「未收到」「控制台不可访问」）会误授能力",
                )
                rep.count("exclude_missing")
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{sig_path.name}:check_exclude_present", f"检查执行异常: {exc}")


def check_negative_guard(sig_path: Path, sig: dict, rep: Report) -> None:
    """检查 17：match 含触发词时 exclude 必须覆盖对应否定词。口径见 CHECKS.md §4。

    这是运行时否定守卫的静态近似 —— 静态只能提示，运行时才真正拦截。
    """
    try:
        rules = sig.get("caps") or []
        if not isinstance(rules, list):
            return
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id") or f"#{idx}")
            match = rule.get("match")
            if not isinstance(match, str) or not match:
                continue
            exclude = rule.get("exclude")
            exclude_text = exclude if isinstance(exclude, str) else ""
            for trigger, negations in NEGATIVE_GUARD_TABLE:
                if trigger not in match:
                    continue
                if any(neg in exclude_text for neg in negations):
                    continue
                rep.warn(
                    f"{sig_path.name}:caps[{rid}].exclude",
                    f"否定守卫不足：match 含触发词「{trigger}」，但 exclude 未覆盖"
                    f"任一对应否定词（{'/'.join(negations)}）",
                )
                rep.count("negative_guard_weak")
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{sig_path.name}:check_negative_guard", f"检查执行异常: {exc}")


def _capture_groups(pat: str) -> list[str]:
    r"""把正则按「最外层捕获组」切开，返回每个捕获组的源码文本。

    不依赖 re 的 groupindex（那拿不到源码），自己扫一遍并正确处理转义与字符类：
        (?:...)  非捕获组，不计入
        (?i)     内联标志，不计入
        (?=...)  环视，不计入
        [()]     字符类里的括号不是分组
        \(       转义括号不是分组
    嵌套的括号原样保留在所属组的文本里（用于判断三段是否必需）。
    """
    groups: list[str] = []
    stack: list[int] = []  # 每个元素是该组在 pat 里的起始下标
    i = 0
    n = len(pat)
    in_class = False
    while i < n:
        ch = pat[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "(":
            # 判断是否非捕获/内联标志/环视：(?...
            # 这些组必须**压栈**（否则它们的右括号会被当成外层捕获组的结束），
            # 只是不计入 groups 结果。
            if pat.startswith("(?", i):
                close = pat.find(")", i)
                is_inline_flag = close != -1 and all(
                    c in "imsxU-" for c in pat[i + 2 : close]
                )
                if is_inline_flag:
                    # 内联标志 (?i) / (?im)：整体跳过，不压栈
                    i = close + 1
                    continue
                # (?:...) / (?=...) / (?!...) 等：压栈但不计入结果
                stack.append(-1)
                i += 1
                continue
            stack.append(i)
        elif ch == ")":
            if stack:
                start = stack.pop()
                if not stack and start >= 0:  # 最外层**捕获**组结束
                    groups.append(pat[start : i + 1])
        i += 1
    return groups


def _group_yields_three_segments(group: str) -> bool:
    """捕获组文本是否**必须**产出三段版本。

    判据（CHECKS.md §5）：三段数字必须全部必需，即形如 `\\d+\\.\\d+\\.\\d+`。
    以下写法都不合格：
        (\\d+\\.\\d+(?:\\.\\d+)?)   第三段可选 → 可能只产出 1.4
        (\\d+(?:\\.\\d+)*)          段数不定
        (\\d+\\.\\d+)                只有两段
    实现：把组内的转义点与 \\d 序列扫出来，要求「恰好三段且第三段不在可选/重复量词里」。
    """
    body = group
    if body.startswith("(") and body.endswith(")"):
        body = body[1:-1]
    # 剥掉最外层的非捕获包裹，如 (?:...)，但保留内部结构用于判断可选性
    # 逐字符扫：记录每个 \d 段所在的位置，以及它后面紧跟的量词/可选标记
    segments: list[tuple[int, bool]] = []  # (段序号, 是否必需)
    i = 0
    n = len(body)
    # 先粗粒度标记「可选区间」：被 (?:...?)、(...)?、(...)* 包住的区段
    optional_spans: list[tuple[int, int]] = []
    depth_stack: list[tuple[int, bool]] = []  # (起始下标, 是否可选容器)
    in_class = False
    j = 0
    while j < n:
        c = body[j]
        if c == "\\":
            j += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
            j += 1
            continue
        if c == "[":
            in_class = True
            j += 1
            continue
        if c == "(":
            is_opt = body.startswith("(?:", j) or body.startswith("(?=", j)
            depth_stack.append((j, is_opt))
        elif c == ")":
            if depth_stack:
                start, is_opt = depth_stack.pop()
                # 看这个组后面紧跟的量词
                k = j + 1
                quant = ""
                if k < n and body[k] in "?*+":
                    quant = body[k]
                if is_opt or quant in ("?", "*"):
                    optional_spans.append((start, j + 1 + len(quant)))
        j += 1

    def in_optional(pos: int) -> bool:
        return any(s <= pos < e for s, e in optional_spans)

    # 扫 \d 段
    i = 0
    while i < n:
        if body.startswith("\\d", i):
            pos = i
            # 吃掉紧跟的量词
            k = i + 2
            while k < n and body[k] in "+*?{":
                if body[k] == "{":
                    end = body.find("}", k)
                    k = end + 1 if end != -1 else k + 1
                else:
                    k += 1
                break
            segments.append((pos, not in_optional(pos)))
            i = k
            continue
        i += 1

    if len(segments) != 3:
        return False
    return all(required for _, required in segments)


def check_version_pattern(sig_path: Path, sig: dict, rep: Report) -> None:
    """检查 18：techs[].version_patterns 的捕获组必须是三段必需。口径见 CHECKS.md §5。

    判定的是**捕获组结构**，不是「拿样本串去 search」：所有 version_patterns 都
    要求产品名前缀（`\\bh2\\s*v?`、`tomcat `、`blade-…\\.jar`），裸版本串永远搜不到，
    拿样本 search 会把所有 pattern 误报成两段。

    两段版本被补 0（1.4 → 1.4.0）后与 >=1.4.197 比较会得出假阴性 —— 这是 v1
    附录 B 记录过的真实错误。
    """
    try:
        techs = sig.get("techs") or []
        if not isinstance(techs, list):
            return
        for idx, tech in enumerate(techs):
            if not isinstance(tech, dict):
                continue
            product = str(tech.get("product") or f"#{idx}")
            patterns = tech.get("version_patterns") or []
            if not isinstance(patterns, list):
                continue
            for j, pat in enumerate(patterns):
                if not isinstance(pat, str) or not pat:
                    continue
                where = f"{sig_path.name}:techs[{product}].version_patterns[{j}]"
                try:
                    re.compile(pat)
                except re.error:
                    continue  # 语法错误已由检查 10 报过
                groups = _capture_groups(pat)
                if not groups:
                    rep.warn(
                        where,
                        "版本正则没有捕获组：引擎按捕获组 1 取版本号，没有捕获组就拿不到版本",
                    )
                    rep.count("version_pattern_two_seg")
                    continue
                # 引擎取捕获组 1 作为版本号，所以只看第 1 组
                if not _group_yields_three_segments(groups[0]):
                    rep.warn(
                        where,
                        f"版本正则的捕获组 1 无法保证三段必需: {groups[0]!r}。"
                        "两段版本会被补 0（1.4 → 1.4.0），与 >=1.4.197 比较得出假阴性；"
                        "请写成 (\\d+\\.\\d+\\.\\d+) 这种三段全部必需的形态",
                    )
                    rep.count("version_pattern_two_seg")
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{sig_path.name}:check_version_pattern", f"检查执行异常: {exc}")


def _entry_support_text(entry: dict) -> str:
    """把 entry 的 probe / success_criteria / detect 文本拼成一个小写语料。"""
    parts: list[str] = []
    probe = entry.get("probe")
    if isinstance(probe, list):
        for step in probe:
            if isinstance(step, dict):
                for key in ("title", "action", "expect"):
                    val = step.get(key)
                    if isinstance(val, str):
                        parts.append(val)
    for key in ("success_criteria", "detect"):
        val = entry.get(key)
        if isinstance(val, list):
            parts.extend(str(x) for x in val if isinstance(x, str))
        elif isinstance(val, str):
            parts.append(val)
    return "\n".join(parts).lower()


def check_grants_support(playbooks: list[dict], rep: Report) -> None:
    """检查 19：entry.grants 每条能力必须能在该 entry 的文本里找到支撑词。

    口径见 CHECKS.md §6，关键词表逐字取自该节。这是「过度授予」的主闸门。
    """
    try:
        for pb in playbooks:
            if not isinstance(pb, dict):
                continue
            product = str(pb.get("product") or "?")
            entries = pb.get("entries") or []
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                eid = str(entry.get("entry") or "?")
                grants = entry.get("grants") or []
                if not isinstance(grants, list) or not grants:
                    continue
                corpus = _entry_support_text(entry)
                for gidx, grant in enumerate(grants):
                    if not isinstance(grant, dict):
                        continue
                    cap = grant.get("cap")
                    if not cap:
                        continue
                    cap = str(cap)
                    keywords = GRANT_SUPPORT_KEYWORDS.get(cap)
                    where = f"{product}#{eid}.grants[{gidx}]"
                    if keywords is None:
                        rep.warn(
                            where,
                            f"能力 {cap} 不在 CHECKS.md §6 的关键词表里，无法静态判定是否有支撑；"
                            "请补关键词表或改用表内能力",
                        )
                        continue
                    if not any(kw.lower() in corpus for kw in keywords):
                        rep.error(
                            where,
                            f"授予 {cap} 但该 entry 的 probe/success_criteria/detect 文本里"
                            f"找不到任何支撑词（{'/'.join(keywords)}）——过度授予会让下游"
                            "把没拿到的东西当成拿到了",
                        )
                        rep.count("grant_unsupported")
    except Exception as exc:  # noqa: BLE001
        rep.error("playbooks:check_grants_support", f"检查执行异常: {exc}")


def check_version_ranges(playbooks: list[dict], cve_index: dict, rep: Report) -> None:
    """检查 20：区间重叠与开闭区间混用。口径见 CHECKS.md §7。

    20a 同 entry 内区间重叠 → error
    20b 同 product 在 vulns 里混用 <X 与 <=X → warn
    20c 同 product 多 entry 区间重叠 → warn
    非数字后缀区间 → warn（且不参与重叠判定）
    """
    try:

        def _warn_suffix(where: str, ranges: list) -> None:
            for rng in ranges:
                p = _parse_range(str(rng))
                if p is not None and p["has_suffix"]:
                    rep.warn(
                        where,
                        f"区间 {str(rng)!r} 含非数字后缀，三段比较器无法精确比较，"
                        "已排除出重叠判定",
                    )
                    rep.count("range_problem")

        entry_ranges: dict[str, list[tuple[str, list]]] = {}
        for pb in playbooks:
            if not isinstance(pb, dict):
                continue
            product = str(pb.get("product") or "?")
            entries = pb.get("entries") or []
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                eid = str(entry.get("entry") or "?")
                where = f"{product}#{eid}"
                requires = entry.get("requires") or {}
                ver = requires.get("version") if isinstance(requires, dict) else None
                ranges = ver.get("ranges") if isinstance(ver, dict) else None
                ranges = list(ranges) if isinstance(ranges, list) else []
                _warn_suffix(f"{where}.requires.version.ranges", ranges)
                entry_ranges.setdefault(product, []).append((eid, ranges))

                # 20a：同 entry 内 ranges 互相重叠
                parsed = [(_parse_range(str(r)), str(r)) for r in ranges]
                usable = [
                    (p, raw) for p, raw in parsed if p is not None and not p["has_suffix"]
                ]
                for i in range(len(usable)):
                    for k in range(i + 1, len(usable)):
                        pa, ra = usable[i]
                        pb2, rb = usable[k]
                        if not _parsed_ranges_overlap(pa, pb2):
                            continue
                        # CHECKS.md §7 的 20a 只针对「同一利用面声称覆盖两段相交版本」。
                        # 但 ranges 是 OR 语义：一条无上界的宽区间（>=1.0.0）包住另一条
                        # 窄区间（>=2.0.0 <3.0.0）是常见的「兜底 + 特例」写法，语义上
                        # 完全成立（前者已经覆盖了后者的全部版本），不是矛盾。
                        # 只有「两条都有明确上界且彼此相交」才是真的自相矛盾。
                        unbounded_a = pa["hi"] == _UNBOUNDED_HI
                        unbounded_b = pb2["hi"] == _UNBOUNDED_HI
                        if unbounded_a or unbounded_b:
                            rep.warn(
                                f"{where}.requires.version.ranges",
                                f"区间 {ra!r} 与 {rb!r} 相交且其中一条无上界：OR 语义下"
                                "宽区间已覆盖窄区间，冗余但合法；若本意是互斥版本线，"
                                "请给宽区间补上界",
                            )
                            rep.count("range_problem")
                            continue
                        rep.error(
                            f"{where}.requires.version.ranges",
                            f"同 entry 内区间重叠: {ra!r} 与 {rb!r} —— 同一利用面"
                            "不可能同时声称覆盖两段相交版本",
                        )
                        rep.count("range_problem")

        # 20b：同 product 在 vulns 里混用 <X 与 <=X
        style_by_product: dict[str, set[str]] = {}
        for cve, rec in cve_index.items():
            if not isinstance(rec, dict):
                continue
            product = str(rec.get("product") or "")
            if not product:
                continue
            affected = rec.get("affected_versions") or []
            if not isinstance(affected, list):
                continue
            for rng in affected:
                _warn_suffix(f"vulns:{cve}.affected_versions", [rng])
                text = str(rng)
                if "<=" in text:
                    style_by_product.setdefault(product, set()).add("<=")
                elif re.search(r"(?<![<>=])<(?![<=])", text):
                    style_by_product.setdefault(product, set()).add("<")
        for product, styles in sorted(style_by_product.items()):
            if len(styles) > 1:
                rep.warn(
                    f"vulns:{product}",
                    "同一 product 混用 <X 与 <=X 两种边界风格：边界版本到底在不在区间内"
                    "靠约定而不是靠格式，建议统一",
                )
                rep.count("range_problem")

        # 20c：同 product 多 entry 区间重叠（合法，仅提示用 probe_group 区分）
        for product, items in sorted(entry_ranges.items()):
            for i in range(len(items)):
                for k in range(i + 1, len(items)):
                    eid_a, ranges_a = items[i]
                    eid_b, ranges_b = items[k]
                    pa_list = [_parse_range(str(r)) for r in ranges_a]
                    pb_list = [_parse_range(str(r)) for r in ranges_b]
                    pa_list = [
                        p for p in pa_list if p is not None and not p["has_suffix"]
                    ]
                    pb_list = [
                        p for p in pb_list if p is not None and not p["has_suffix"]
                    ]
                    if not pa_list or not pb_list:
                        continue
                    hit = None
                    for pa in pa_list:
                        for pb2 in pb_list:
                            if _parsed_ranges_overlap(pa, pb2):
                                hit = (pa["raw"], pb2["raw"])
                                break
                        if hit:
                            break
                    if hit:
                        rep.warn(
                            f"{product}#{eid_a}|{eid_b}",
                            f"两个 entry 的 surface 区间重叠（{hit[0]!r} 与 {hit[1]!r}）："
                            "合法（一个版本可同时受多个利用面影响），但会导致重复探测，"
                            "建议用 probe_group 区分",
                        )
                        rep.count("range_problem")
    except Exception as exc:  # noqa: BLE001
        rep.error("playbooks:check_version_ranges", f"检查执行异常: {exc}")


def check_probe_group(playbooks: list[dict], rep: Report) -> None:
    """检查 21：probe_group 引用必须存在。口径见 CHECKS.md §8。

    列表形式：每个被引用 entry id 必须存在于同一 playbook 文件。
    命名形式：文件有 probe_groups: 映射时，组名必须是其中一个键；没有映射则视为合法。
    """
    try:
        for pb in playbooks:
            if not isinstance(pb, dict):
                continue
            product = str(pb.get("product") or "?")
            entries = pb.get("entries") or []
            if not isinstance(entries, list):
                continue
            entry_ids = {
                str(e.get("entry"))
                for e in entries
                if isinstance(e, dict) and e.get("entry")
            }
            groups_map = pb.get("probe_groups")
            known_groups = (
                set(groups_map.keys()) if isinstance(groups_map, dict) else None
            )
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                eid = str(entry.get("entry") or "?")
                where = f"{product}#{eid}.probe_group"
                group = entry.get("probe_group")
                if group is None:
                    continue
                if isinstance(group, list):
                    for ref in group:
                        if str(ref) not in entry_ids:
                            rep.error(
                                where,
                                f"probe_group 引用的 entry {str(ref)!r} 在本 playbook 文件中不存在"
                                f"（已有: {', '.join(sorted(entry_ids)) or '无'}）——"
                                "去重会静默失效",
                            )
                            rep.count("probe_group_broken")
                elif isinstance(group, str):
                    if known_groups is not None and group not in known_groups:
                        rep.error(
                            where,
                            f"probe_group 组名 {group!r} 不在本文件的 probe_groups 映射里"
                            f"（已有: {', '.join(sorted(known_groups)) or '无'}）",
                        )
                        rep.count("probe_group_broken")
                else:
                    rep.error(
                        where,
                        f"probe_group 必须是列表或字符串，得到 {type(group).__name__}",
                    )
                    rep.count("probe_group_broken")
    except Exception as exc:  # noqa: BLE001
        rep.error("playbooks:check_probe_group", f"检查执行异常: {exc}")


# =====================================================================
# 版本区间解析（区分开闭区间，见 CHECKS.md §7）
# =====================================================================


def _ver_tuple(v: str) -> tuple[int, int, int]:
    """把版本串解析成 (major, minor, patch)。无法解析时返回 (0,0,0)。"""
    m = VER_RE.match(v.strip())
    if not m:
        return (0, 0, 0)
    return tuple(int(x or 0) for x in m.groups())  # type: ignore[return-value]


def _has_nondigit_suffix(num: str) -> bool:
    """版本 token 是否带非数字后缀（如 1.4.197.Final / 2.0-beta9）。

    这类区间能被人读懂，但三段比较器无法精确处理，按 CHECKS.md §7 单独告警、
    且不参与重叠判定。判据：数字前缀之后还有残留字符。
    """
    s = num.strip()
    m = VER_RE.match(s)
    if not m:
        return False
    return bool(s[m.end():])


def _parse_range(rng: str) -> dict | None:
    """把单个区间串解析成 {lo, lo_closed, hi, hi_closed, has_suffix, raw}。

    支持 ">=1.4.197 <2.0.206" / "<2.1.215" / ">=1.4.197" / "=1.4.197" / ">1.0 <2.0"。
    语义严格区分开闭（CHECKS.md §7）：
        <X   开上界（不含 X）
        <=X  闭上界（含 X）
        >X   开下界（不含 X）
        >=X  闭下界（含 X）
        =X   闭单点 [X, X]
    返回 None 表示无法解析。
    """
    lo: tuple[int, int, int] = (0, 0, 0)
    lo_closed = True  # 缺省下界是「>=0.0.0」，闭
    hi: tuple[int, int, int] = _UNBOUNDED_HI
    hi_closed = True  # 缺省上界是「<=极大值」，闭
    has_suffix = False
    saw = False
    for tok in str(rng).split():
        if not tok:
            continue
        if tok[:2] in (">=", "<="):
            op, num = tok[:2], tok[2:].strip()
        elif tok[0] in "<>=":
            op, num = tok[0], tok[1:].strip()
        else:
            op, num = "=", tok
        if not VER_RE.match(num):
            return None
        if _has_nondigit_suffix(num):
            has_suffix = True
        v = _ver_tuple(num)
        saw = True
        if op == ">":
            # 开下界：只有严格更大的下界才收窄；等于时把闭下界改成开
            if v > lo or (v == lo and lo_closed):
                lo, lo_closed = v, False
        elif op == ">=":
            if v > lo:
                lo, lo_closed = v, True
        elif op == "<":
            # 开上界：只有严格更小的上界才收窄；等于时把闭上界改成开
            if v < hi or (v == hi and hi_closed):
                hi, hi_closed = v, False
        elif op == "<=":
            if v < hi:
                hi, hi_closed = v, True
        else:  # "=" 闭单点
            lo, lo_closed = max(lo, v), True
            hi, hi_closed = min(hi, v), True
    if not saw:
        return None
    return {
        "lo": lo,
        "lo_closed": lo_closed,
        "hi": hi,
        "hi_closed": hi_closed,
        "has_suffix": has_suffix,
        "raw": str(rng),
    }


def _range_bounds(rng: str) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    """向后兼容的 (下界, 上界) 视图；开闭信息在 _parse_range 里。

    既有 13 项检查里的交叉引用区间交集经由 _ranges_overlap 调用，现在统一走
    _parse_range 的开闭语义，本函数仅保留给外部/调试使用。
    """
    p = _parse_range(rng)
    if p is None:
        return None
    return p["lo"], p["hi"]


def _parsed_ranges_overlap(a: dict, b: dict) -> bool:
    """两个已解析区间是否真的有公共版本。

    判定基于开闭标记，而非简单的 lo<=hi：
        max(lo) < min(hi)                → 重叠（公共部分是一个非空区间）
        max(lo) == min(hi)               → 公共部分至多一个点，需两边边界都闭
        max(lo) > min(hi)                → 不重叠
    特例：<2.0.206 与 >=2.0.206 不相交（开上界 vs 闭下界，同一点但前者不含）。
    """
    if a["lo"] > b["lo"]:
        lo, lo_closed = a["lo"], a["lo_closed"]
    elif b["lo"] > a["lo"]:
        lo, lo_closed = b["lo"], b["lo_closed"]
    else:  # 下界相同：只有两边都闭时该点才同时属于两者
        lo, lo_closed = a["lo"], a["lo_closed"] and b["lo_closed"]

    if a["hi"] < b["hi"]:
        hi, hi_closed = a["hi"], a["hi_closed"]
    elif b["hi"] < a["hi"]:
        hi, hi_closed = b["hi"], b["hi_closed"]
    else:  # 上界相同：只有两边都闭时该点才同时属于两者
        hi, hi_closed = a["hi"], a["hi_closed"] and b["hi_closed"]

    if lo < hi:
        return True
    if lo > hi:
        return False
    return lo_closed and hi_closed


def _ranges_overlap(a: list, b: list) -> bool | None:
    """两组区间（各自内部 OR）是否有交集。无法精确比较时返回 None。

    带非数字后缀的区间（如 >=1.4.197.Final）按 CHECKS.md §7 **不参与**重叠判定：
    三段比较器处理不了它们，勉强比较会给出假结论。这类区间由 check_version_ranges
    单独告警。
    """
    if not isinstance(a, list) or not isinstance(b, list):
        return None
    bounds_a = [_parse_range(str(r)) for r in a]
    bounds_b = [_parse_range(str(r)) for r in b]
    if any(x is None for x in bounds_a) or any(x is None for x in bounds_b):
        return None
    usable_a = [x for x in bounds_a if not x["has_suffix"]]  # type: ignore[index]
    usable_b = [x for x in bounds_b if not x["has_suffix"]]  # type: ignore[index]
    if not usable_a or not usable_b:
        return None
    for pa in usable_a:
        for pb in usable_b:
            if _parsed_ranges_overlap(pa, pb):
                return True
    return False


def _normalize_playbook_entry(raw) -> list[str]:
    """把 vulns/*.jsonl 的 playbook_entry 归一化成 entry id 列表。

    支持两种写法（CHECKS.md §9）：
        "playbook_entry": "sql_alias_exec"           # 单条，字符串
        "playbook_entry": ["entry_a", "entry_b"]     # 多条，字符串数组
    null / 空串 / 空数组 → []（表示「尚未编写利用面」）。
    数组里的 null / 空串会被丢弃；重复 id 去重但保持出现顺序。
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        s = raw.strip()
        return [s] if s else []
    if isinstance(raw, list):
        out: list[str] = []
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, str):
                continue
            s = item.strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out
    return []


def check_vulns(vuln_dir: Path, rep: Report) -> tuple[dict[str, set[str]], set[str], dict]:
    """校验 vulns/*.jsonl。

    返回 (product -> 已登记的 entry 集合, 出现过的所有 product 集合, cve -> 记录)。
    """
    entries_by_product: dict[str, set[str]] = {}
    all_products: set[str] = set()
    cve_index: dict[str, dict] = {}
    if not vuln_dir.exists():
        rep.warn(str(vuln_dir), "找不到 vulns 目录（将无法做已知漏洞召回）")
        return entries_by_product, all_products, cve_index
    files = sorted(vuln_dir.glob("*.jsonl"))
    if not files:
        rep.warn(str(vuln_dir), "vulns 目录里没有 jsonl 文件")
        return entries_by_product, all_products, cve_index

    for f in files:
        try:
            lines = f.read_text(encoding="utf-8").splitlines()
        except Exception as exc:  # noqa: BLE001
            rep.error(str(f), f"读取失败: {exc}")
            continue
        for lineno, line in enumerate(lines, 1):
            line = line.strip()
            if not line:
                continue
            where = f"{f.name}:{lineno}"
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                rep.error(where, f"JSON 解析失败: {exc}")
                continue
            if not isinstance(rec, dict):
                rep.error(where, "每行必须是 JSON 对象")
                continue
            cve = rec.get("cve")
            if not cve or not str(cve).startswith("CVE-"):
                rep.error(where, f"cve 字段缺失或格式非法: {cve!r}")
            else:
                if cve in cve_index:
                    rep.error(where, f"CVE 重复登记: {cve}")
                cve_index[str(cve)] = rec
            product = rec.get("product")
            if not product:
                rep.error(where, "缺少 product")
                continue
            all_products.add(product)
            affected = rec.get("affected_versions") or []
            if not isinstance(affected, list):
                rep.error(where, "affected_versions 必须是列表")
                affected = []
            for j, ver in enumerate(affected):
                if not RANGE_RE.match(str(ver)):
                    rep.error(where, f"affected_versions[{j}] 无法解析: {ver!r}")
            entry = rec.get("playbook_entry")
            # playbook_entry 同时接受字符串与字符串数组（一个 CVE 可对应多条
            # 利用面，如一条 entry 拆成「未授权写入」+「导入即提权」）。解析成
            # 集合去重，下游的交叉引用检查按集合语义走。
            if entry is not None and not isinstance(entry, (str, list)):
                rep.error(
                    where,
                    f"playbook_entry 必须是字符串、字符串数组或 null，得到 {type(entry).__name__}",
                )
            elif isinstance(entry, list) and any(
                not isinstance(x, str) for x in entry
            ):
                rep.error(
                    where,
                    f"playbook_entry 数组元素必须都是字符串: {entry!r}",
                )
            for eid in _normalize_playbook_entry(entry):
                entries_by_product.setdefault(product, set()).add(eid)
    return entries_by_product, all_products, cve_index


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="knowledge/vuln")
    ap.add_argument("--strict", action="store_true", help="把 warning 也当错误")
    args = ap.parse_args()

    base = Path(args.dir)
    cap_path = base / "capabilities.yaml"
    if not cap_path.exists():
        print(f"找不到 {cap_path}", file=sys.stderr)
        return 2

    rep = Report(strict=args.strict)
    caps = check_capabilities(cap_path, rep)

    pb_dir = base / "playbooks"
    playbook_paths = sorted(pb_dir.glob("*.yaml")) + sorted(pb_dir.glob("*.yml"))
    if not playbook_paths:
        rep.warn(str(pb_dir), "没有找到任何 playbook")
    pb_entries: dict[str, set[str]] = {}
    pb_entry_info: dict[tuple[str, str], dict] = {}
    playbook_objs: list[dict] = []
    for pb in playbook_paths:
        check_playbook(pb, caps, rep)
        try:
            data = yaml.safe_load(pb.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(data, dict):
            continue
        playbook_objs.append(data)
        prod = data.get("product")
        if prod:
            pb_entries[prod] = {
                str(e.get("entry"))
                for e in (data.get("entries") or [])
                if isinstance(e, dict) and e.get("entry")
            }
            for e in data.get("entries") or []:
                if isinstance(e, dict) and e.get("entry"):
                    pb_entry_info[(prod, str(e["entry"]))] = e

    sig_path = base / "signals.yaml"
    sig_products = check_signals(sig_path, caps, rep)
    vuln_entries, vuln_products, cve_index = check_vulns(base / "vulns", rep)

    # 交叉引用：vulns 里声明的 playbook_entry 必须真实存在
    for product, entries in vuln_entries.items():
        known = pb_entries.get(product)
        if known is None:
            rep.warn(
                "vulns",
                f"产品 {product!r} 有漏洞记录但没有对应 playbook 文件（将被标记 playbook_missing）",
            )
            continue
        for entry in sorted(entries - known):
            rep.error(
                "vulns",
                f"产品 {product!r} 的 playbook_entry {entry!r} 在 playbook 文件中不存在",
            )

    # 交叉引用：playbook entry 引用的 CVE 必须在 vulns 里登记，且产品一致
    for (product, eid), entry in sorted(pb_entry_info.items()):
        requires = entry.get("requires")
        if not isinstance(requires, dict):
            requires = {}  # 形态错误已由 check_playbook 报过，这里不让它把校验器带崩
        ver_block = requires.get("version")
        surface_ranges = (
            ver_block.get("ranges") if isinstance(ver_block, dict) else None
        ) or []
        for cve in entry.get("cves") or []:
            rec = cve_index.get(str(cve))
            if rec is None:
                rep.error(
                    f"{product}#{eid}",
                    f"引用了 vulns 里未登记的 CVE: {cve}（区间只在 vulns/*.jsonl 维护）",
                )
                continue
            if rec.get("product") != product:
                rep.error(
                    f"{product}#{eid}",
                    f"CVE {cve} 在 vulns 里登记的产品是 {rec.get('product')!r}，与本 playbook 的 {product!r} 不一致",
                )
                continue
            # CVE 区间应与利用面存在区间有交集：没有交集说明区间写错或该 CVE 不适用
            overlap = _ranges_overlap(rec.get("affected_versions") or [], surface_ranges)
            if overlap is False:
                rep.error(
                    f"{product}#{eid}",
                    f"CVE {cve} 的受影响区间 {rec.get('affected_versions')} 与利用面存在区间 "
                    f"{surface_ranges} 无交集（区间写错，或该 CVE 与本利用面无关）",
                )

    # 有指纹规则但没有漏洞记录的产品
    for product in sorted(sig_products - vuln_products):
        rep.warn("signals", f"产品 {product!r} 有指纹规则但 vulns 里没有它的漏洞记录")

    # ---- 新增检查 14–21（口径见 CHECKS.md）----
    sig_data = _load_yaml_or_empty(sig_path, rep)
    check_grant_sources(cap_path, caps, sig_data, playbook_objs, rep)  # 14
    check_entry_preconditions(playbook_objs, sig_data, rep)  # 15
    check_exclude_present(sig_path, sig_data, rep)  # 16
    check_negative_guard(sig_path, sig_data, rep)  # 17
    check_version_pattern(sig_path, sig_data, rep)  # 18
    check_grants_support(playbook_objs, rep)  # 19
    check_version_ranges(playbook_objs, cve_index, rep)  # 20
    check_probe_group(playbook_objs, rep)  # 21

    for w in rep.warnings:
        print(f"WARN  {w}")
    for e in rep.errors:
        print(f"ERROR {e}")

    total_caps = len(caps)
    total_entries = 0
    for data in playbook_objs:
        total_entries += len(data.get("entries") or [])

    print(
        f"\n能力 {total_caps} 条 / playbook {len(playbook_paths)} 个 / 利用面 {total_entries} 个 / "
        f"错误 {len(rep.errors)} / 警告 {len(rep.warnings)}"
    )
    c = rep.counts
    print(
        f"授予来源缺失 {c['grant_source_missing']} 条 / 前置悬空 {c['precond_dangling']} 条 / "
        f"前置循环（仅直接循环）{c['precond_cycle']} 条 / 缺 exclude {c['exclude_missing']} 条 / "
        f"否定守卫不足 {c['negative_guard_weak']} 条 / 版本正则两段 {c['version_pattern_two_seg']} 条 / "
        f"grants 无支撑 {c['grant_unsupported']} 条 / 区间问题 {c['range_problem']} 条 / "
        f"probe_group 失效 {c['probe_group_broken']} 条"
    )
    if c["precond_cycle"] == 0:
        print(
            "提示：检查 15 只能抓「直接循环」（唯一授予来源是自身 grants）；"
            "语义循环（该能力另有 signal 来源但业务上仍是循环前置，如 "
            "bladex_jwt_signkey_forge 之于 auth.jwt_sign_key）机器检不出，"
            "需靠 SKILL 的禁止清单约束。"
        )
    if rep.errors:
        return 1
    if args.strict and rep.warnings:
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        # 兜底：任何未预料的异常都转成可读输出，不向调用方抛栈。
        # 校验器是 CI/数据侧的守门人，崩在栈上比报一条 error 难定位得多。
        print("ERROR validate.py: 未预料的异常，校验中断：", file=sys.stderr)
        traceback.print_exc()
        sys.exit(1)
