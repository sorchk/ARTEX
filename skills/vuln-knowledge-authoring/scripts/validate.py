#!/usr/bin/env python3
"""校验 knowledge/vuln 知识包的内部一致性。

用法:
    python3 knowledge/vuln/validate.py [--dir knowledge/vuln] [--base DIR]
                                       [--layout auto|legacy|layered] [--strict]

    --dir     知识包根目录（分层布局下＝各产品目录的父目录）
    --base    基线词表所在目录（capabilities.yaml / signals.yaml）；默认同 --dir
    --layout  auto＝按目录嗅探（一级子目录里有 playbook.yaml 即分层）；默认 auto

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

分层布局（`<product>/playbook.yaml` 存在即启用）另有 9 项（22–30），只在分层模式下运行：
    22. 覆盖声明缺失：产品覆盖文件里与基线不同的条目必须在 overrides 里声明 id +
        非空 reason；未声明＝手滑漂移，报错并拒绝该产品包                    [error]
    23. 覆盖影响面：被覆盖的能力若被声明方以外的产品引用（entry.requires/grants、
        implies 链、granted_by→signal、techs.grants），必须 allow_cross_product:
        true 且 reason 非空才放行                                          [error]
    24. 私有能力跨产品引用：产品私有能力（基线没有的 id）只允许被声明它的产品引用
                                                                          [error]
    25. 产品身份唯一口径：产品目录名必须与 playbook 的 product 字段完全一致
        （大小写敏感、不归一化），不一致＝报错并拒绝该产品包              [error]
    26. entry 证据字段（sources）：entry 至少 1 条证据来源；每条 source 的 url 非空、
        kind 在 vendor_advisory/cve_db/blog/poc_repo 之内、fetched_at 可解析为
        ISO8601；缺 verified: true 只告警（待核）。完全没写 sources 键只告警
        （迁移期口径：存量基线 entry 还没有这个字段）                       [error/warn]
    27. 覆盖文件内部结构：同一文件里 capabilities[] 出现重复 id                [error]
    28. 跨产品口径冲突：同一 id 被两个产品改成不同内容                      [error]
    29. 技术规则越界声明：<product>/signals.yaml 的 techs[] 里显式写了别的产品
        （省略 product 时按属主产品补齐，不算越界）                          [error]
    30. 覆盖声明悬空（signals 侧）：<product>/signals.yaml 的 overrides[] 声明了
        某个 id，但同一文件的 caps[] 里没有这条条目（基线 signals.yaml 不查）  [error]
老布局（`--layout legacy`）不跑 22–30，输出与引入分层支持之前逐字节一致。

两侧口径差距（Go-only / Python-only 诊断）见 CHECKS.md §20；跨引擎对账用共享期望清单
（tests/data/*_expected.json，见 §21）。

退出码: 0 = 全通过；1 = 有错误（--strict 时有警告也算）；2 = 用法/环境问题。
"""

from __future__ import annotations

import argparse
import datetime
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

# 容器目录白名单：知识包里「装东西」而不是「装产品」的一级目录名。
#
# 这份名单必须与 Go 侧 surface/packlayer.go 的 packContainerDirs 同名同内容
# （两种语言没法共享代码，靠 knowledge/vuln/tests/test_layered_layout.py 里
# 的跨语言比对测试锁住一致）。
#
# 漏掉它的后果：容器目录里的 playbook.yaml / capabilities.yaml 会被当成产品，
# 于是老布局包被误判成分层包（老布局的 playbooks/*.yaml 全部不可见），或者
# 容器目录里的覆盖文件把真实产品打成跨产品冲突并连带作废它的利用面。
PACK_CONTAINER_DIRS = frozenset(
    {"playbooks", "vulns", "tests", "examples", "__pycache__"}
)


def is_pack_container_dir(name: str) -> bool:
    """报告目录名是否属于容器目录白名单（不是产品）。"""
    return name in PACK_CONTAINER_DIRS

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

# 分层布局新增（22–24）的计数键。老布局下恒为 0，也不进老布局的汇总行
# （R2c：`--layout legacy` 的输出必须与加入分层支持之前逐字节一致）。
LAYERED_CHECK_COUNTERS = (
    "override_undeclared",  # 22 覆盖声明缺失（也是 29 技术规则越界声明）
    "override_impact",  # 23 覆盖影响面
    "private_cap_shared",  # 24 私有能力跨产品引用
    "missing_evidence",  # 26 entry 证据字段（sources）证据不足
    "override_malformed",  # 27 覆盖文件内部结构（同一文件里重复 id）
    "override_cross_product",  # 28 跨产品口径冲突
)

# 检查 26：证据来源类型白名单。必须与 Go 侧 `EntrySource.Kind` 的取值同口径
# （surface/knowledge 的 EntrySource 定义里也是这四个值）。
SOURCE_KINDS = ("vendor_advisory", "cve_db", "blog", "poc_repo")

# 检查 26：`fetched_at` 必须是 ISO8601。刻意只认 `YYYY-MM-DD` 与带时间的写法 ——
# Python 3.11+ 的 `date.fromisoformat` 会接受 `20260115` 这类基本格式，所以这里
# 自己卡正则，再交给 `date.fromisoformat` 验「日历上真的存在这一天」。
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_TIME_RE = re.compile(
    r"^(?P<h>\d{2}):(?P<m>\d{2})(?::(?P<s>\d{2})(?:\.\d+)?)?"
    r"(?P<tz>Z|z|[+-]\d{2}:?\d{2})?$"
)


class Report:
    def __init__(self, strict: bool = False) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.strict = strict
        # 新增检查的命中计数：只统计「命中条数」，与 errors/warnings 的级别无关，
        # 用于汇总行输出，供数据侧（并行流）核对修到哪一步。
        self.counts: dict[str, int] = dict.fromkeys(
            NEW_CHECK_COUNTERS + LAYERED_CHECK_COUNTERS, 0
        )
        # 汇总行的规模统计（分层模式下按产品累加，老布局下与以前一致）。
        self.totals: dict[str, int] = {"caps": 0, "playbooks": 0, "entries": 0}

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
        rep.error(f"{_where(path)}#capabilities", "capabilities 必须是列表")
        raw_caps = []
    for idx, cap in enumerate(raw_caps or []):
        where = f"{_where(path)}#capabilities[{idx}]"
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
            rep.error(f"{_where(path)}#{cid}", "implies 必须是列表")
            targets = []
        graph[cid] = list(targets)
        for t in targets:
            if t not in caps:
                rep.error(f"{_where(path)}#{cid}", f"implies 指向不存在的能力: {t}")
    _detect_cycle(graph, rep, _where(path))
    return caps


def _collect_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    """按 _detect_cycle 完全相同的遍历顺序收集 implies 环（节点序列）。"""
    WHITE, GREY, BLACK = 0, 1, 2
    color = {n: WHITE for n in graph}
    cycles: list[list[str]] = []

    def visit(node: str, stack: list[str]) -> None:
        color[node] = GREY
        for nxt in graph.get(node, []):
            if nxt not in color:
                continue
            if color[nxt] == GREY:
                cycles.append(stack + [nxt])
                continue
            if color[nxt] == WHITE:
                visit(nxt, stack + [nxt])
        color[node] = BLACK

    for node in list(graph):
        if color.get(node) == WHITE:
            visit(node, [node])
    return cycles


def _graph_of(caps: dict) -> dict[str, list[str]]:
    return {
        cid: sorted(_str_set(cap.get("implies")))
        for cid, cap in caps.items()
        if isinstance(cap, dict)
    }


def _report_new_cycles(
    global_graph: dict[str, list[str]],
    base_graph: dict[str, list[str]],
    rep: Report,
    label: str,
) -> None:
    """只报「基线图里没有的」环。

    分层模式会把基线与各产品有效词表合成一张图再查一次，基线自身的环已经由
    check_capabilities 报过，重复报会把错误计数翻倍（I3）；而覆盖新增的边引入的
    新环必须照报，所以按「环的节点集合」而不是「节点是否属于基线」去重。
    """
    known = {frozenset(cycle) for cycle in _collect_cycles(base_graph)}
    for cycle in _collect_cycles(global_graph):
        if frozenset(cycle) in known:
            continue
        rep.error(label, "implies 存在环: " + " -> ".join(cycle))


def _detect_cycle(graph: dict[str, list[str]], rep: Report, label: str) -> None:
    for cycle in _collect_cycles(graph):
        rep.error(label, "implies 存在环: " + " -> ".join(cycle))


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


def check_playbook(
    path: Path, caps: dict, rep: Report, dir_name: str | None = None
) -> None:
    """校验一个 playbook 文件。

    dir_name 给出时（分层布局下＝产品目录名）额外强制硬纪律「目录名 == playbook
    的 product 字段值」（大小写敏感、不归一化）：不一致时利用面归属、覆盖文件
    查找、CVE 归属会各按各的口径走，必须显式报错而不是各说各话。
    """
    data = load_yaml(path, rep)
    if not data:
        return
    product = data.get("product")
    if not product:
        rep.error(_where(path), "缺少 product")
    elif dir_name is not None and str(product) != dir_name:
        rep.error(
            _where(path),
            f"product 字段 {product!r} 与产品目录名 {dir_name!r} 不一致"
            "（目录名必须与 playbook 的 product 字段完全一致，大小写敏感、不归一化）",
        )
    entries = data.get("entries") or []
    if not isinstance(entries, list):
        rep.error(_where(path), "entries 必须是列表")
        entries = []
    if not entries:
        rep.warn(_where(path), "没有任何 entries")
    seen: set[str] = set()
    for idx, entry in enumerate(entries):
        where = f"{_where(path)}#entries[{idx}]"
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


def check_signals(
    path: Path, caps: dict, rep: Report, default_product: str | None = None
) -> set[str]:
    """校验 signals.yaml。返回它覆盖到的产品集合。

    default_product 用于产品目录内的 signals.yaml：省略 product 是合法写法，按所属
    产品补齐（与 Go 侧 `if t.Product == "" { t.Product = product }` 一致，I4）。
    基线 signals.yaml 不传该参数，仍要求显式写 product。
    """
    if not path.exists():
        rep.warn(str(path), "找不到 signals.yaml（将无法从事实判定能力）")
        return set()
    data = load_yaml(path, rep)
    if not data:
        return set()

    products: set[str] = set()

    for idx, tech in enumerate(data.get("techs") or []):
        where = f"{_where(path)}#techs[{idx}]"
        if not isinstance(tech, dict):
            rep.error(where, "必须是 mapping")
            continue
        product = tech.get("product") or default_product
        if not product:
            rep.error(where, "缺少 product")
            continue
        # 检查 29：产品目录里的 signals.yaml 只许写自己产品的 tech。这条必须排在
        # 具体字段检查**之前** —— Go 侧 surface/packsignal.go 在编译规则前就
        # continue，一个抄错产品名的 tech 在那边只会报「越界声明」；如果这里先报
        # 「缺少 name_patterns」，真正的错因就被掩盖了（评审在 fixture 18b 撞到过）。
        if default_product is not None and str(product).strip().lower() != str(
            default_product
        ).strip().lower():
            rep.error(
                where,
                f"产品 {default_product} 的 signals.yaml 里出现了产品 {product} 的 tech 规则："
                "tech 只能由属主产品自己覆盖（加载期会丢弃这条规则）",
            )
            rep.count("override_undeclared")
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
        where = f"{_where(path)}#caps[{idx}]"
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

    # 检查 22（signals 侧）：overrides 声明了却没有对应的 caps 条目 —— 与 Go 侧
    # surface/packsignal.go 的 mergeSignalOverrides 同口径。继承的表达方式是
    # 「别写」，不是「声明一条空的」；声明与条目必须一一对应。
    #
    # 只在**产品目录内**的 signals.yaml 上查（default_product 不为 None）：基线
    # signals.yaml 里的 overrides 不是「产品覆盖声明」，Go 侧对基线根本不跑
    # mergeSignalOverrides（那个函数只处理产品覆盖文件），两边必须一致。
    #
    # 两条精度要求（照 Go 侧）：
    #   (a) reason 为空的声明**也要**算进来（Go 的 declaredIDs 收全部非空 id）；
    #   (b) 参考集只取 **caps** 的 id（Go 的 inFile 来自 f.Caps），不掺 techs 的 id。
    if default_product is not None:
        decl_ids = sorted(
            {
                str(d.get("id") or "").strip()
                for d in (data.get("overrides") or [])
                if isinstance(d, dict) and str(d.get("id") or "").strip()
            }
        )
        cap_ids = {
            str(cap.get("id") or "").strip()
            for cap in (data.get("caps") or [])
            if isinstance(cap, dict) and str(cap.get("id") or "").strip()
        }
        for cid in decl_ids:
            if cid not in cap_ids:
                rep.error(
                    f"{_where(path)}:overrides",
                    f"overrides 声明了 {cid}，但 signals.yaml 里没有该条目",
                )
                rep.count("override_undeclared")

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
                f"{_where(cap_path)}:capabilities[{category}]",
                "以下能力没有任何授予来源（既无 signals 规则，也无任一 entry.grants），"
                f"引用它们的 requires 永远判不满足: {', '.join(ids)}",
            )
            rep.count("grant_source_missing", len(ids))
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{_where(cap_path)}:check_grant_sources", f"检查执行异常: {exc}")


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
                    f"{_where(sig_path)}:caps[{rid}].exclude",
                    "缺少 exclude：只写 match 不写 exclude 的规则遇到否定结论"
                    "（「未收到」「控制台不可访问」）会误授能力",
                )
                rep.count("exclude_missing")
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{_where(sig_path)}:check_exclude_present", f"检查执行异常: {exc}")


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
                    f"{_where(sig_path)}:caps[{rid}].exclude",
                    f"否定守卫不足：match 含触发词「{trigger}」，但 exclude 未覆盖"
                    f"任一对应否定词（{'/'.join(negations)}）",
                )
                rep.count("negative_guard_weak")
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{_where(sig_path)}:check_negative_guard", f"检查执行异常: {exc}")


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
                where = f"{_where(sig_path)}:techs[{product}].version_patterns[{j}]"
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
        rep.error(f"{_where(sig_path)}:check_version_pattern", f"检查执行异常: {exc}")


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


def _is_iso8601(value: object) -> bool:
    """能否解析为 ISO8601 日期/日期时间。

    接受：`2026-01-15`、`2026-01-15T10:00:00Z`、`2026-01-15T10:00:00+08:00`、
    `2026-01-15 10:00:00.123`。拒绝：`2026/01/15`、`20260115`、`2026-13-45`、
    `昨天`、空串、非字符串。
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    parts = re.split(r"[T ]", text, maxsplit=1)
    date_part = parts[0]
    if not _ISO_DATE_RE.match(date_part):
        return False
    try:
        datetime.date.fromisoformat(date_part)
    except ValueError:
        return False
    if len(parts) == 1:
        return True
    m = _ISO_TIME_RE.match(parts[1])
    if not m:
        return False
    if int(m.group("h")) > 23 or int(m.group("m")) > 59:
        return False
    if m.group("s") is not None and int(m.group("s")) > 59:
        return False
    return True


def check_entry_sources(scoped_playbooks: list[tuple[Path, dict]], rep: Report) -> None:
    """检查 26：entry 证据字段（sources）。口径见 CHECKS.md §15。

    分层布局下每条 entry 都应给出可核对的证据来源（Go 侧 `Entry.Sources []EntrySource`）：

      - `sources` 至少 1 条。**完全没写 `sources` 键** ⇒ 告警（迁移期口径：存量
        基线包里的 entry 都还没有这个字段，判错会把基线包判为不合法）；写了
        `sources` 却是空列表 / 非列表 ⇒ 错误。
      - 每条 source 的 `url` 必须非空 ⇒ 错误。
      - `kind` 必须在 vendor_advisory / cve_db / blog / poc_repo 之内 ⇒ 错误。
      - `fetched_at` 必须能解析为 ISO8601 ⇒ 错误。
      - 缺 `verified: true` ⇒ 告警（待核），不报错 —— 证据在，但还没核对过。

    计数键 `missing_evidence`：**每条 entry 记一次**（一条 entry 里多个字段同时
    不合规也只记 1），用于数据侧核对「还差多少条证据」。
    """
    try:
        for path, data in scoped_playbooks:
            if not isinstance(data, dict):
                continue
            entries = data.get("entries")
            if not isinstance(entries, list):
                continue
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                where = f"{_where(path)}#entries[{idx}]"
                if "sources" not in entry:
                    rep.warn(
                        where,
                        "缺少证据来源（sources）：entry 必须给出可核对的来源 URL 与检索日期",
                    )
                    rep.count("missing_evidence")
                    continue
                sources = entry.get("sources")
                if not isinstance(sources, list) or not sources:
                    rep.error(
                        where,
                        "sources 必须是非空列表（至少 1 条证据来源：url / kind / "
                        "fetched_at / verified）",
                    )
                    rep.count("missing_evidence")
                    continue
                broken = False
                for sidx, source in enumerate(sources):
                    sw = f"{where}.sources[{sidx}]"
                    if not isinstance(source, dict):
                        rep.error(sw, "每条证据来源必须是 mapping")
                        broken = True
                        continue
                    url = source.get("url")
                    if not isinstance(url, str) or not url.strip():
                        rep.error(sw, "证据来源缺少 url（或 url 为空）")
                        broken = True
                    kind = source.get("kind")
                    if kind not in SOURCE_KINDS:
                        rep.error(
                            sw,
                            f"证据来源 kind 必须是 {' / '.join(SOURCE_KINDS)} 之一，"
                            f"得到 {kind!r}",
                        )
                        broken = True
                    fetched_at = source.get("fetched_at")
                    if not _is_iso8601(fetched_at):
                        rep.error(
                            sw,
                            f"证据来源 fetched_at 必须是 ISO8601 时间，得到 {fetched_at!r}",
                        )
                        broken = True
                    if source.get("verified") is not True:
                        rep.warn(
                            sw,
                            "证据来源尚未核验（缺 verified: true）—— 待核，"
                            "采纳前请人工核对来源与检索日期",
                        )
                        broken = True
                if broken:
                    rep.count("missing_evidence")
    except Exception as exc:  # noqa: BLE001
        rep.error("playbooks:check_entry_sources", f"检查执行异常: {exc}")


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
            where = f"{_where(f)}:{lineno}"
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


# =====================================================================
# 分层布局：根基线词表 + 每产品一个目录 + 可选的产品覆盖文件（检查 22–24）
#
# 语义以 Go 侧（surface/packmerge.go、packimpact.go、packsignal.go）为准：
#   * 能力定义在运行时是全局查表，无法只对一个产品生效；
#   * 因此允许覆盖，但「改基线条目」必须在 overrides 里声明（未声明＝手滑漂移），
#     且被覆盖的能力若被别的产品引用（影响面），必须显式 allow_cross_product 放行；
#   * 产品私有能力（基线没有的新 id）允许，但只允许被声明它的产品引用。
#
# 校验器只报错，不执行「跳过该产品包」这个动作（那是加载器/聚合器的职责，R28）。
# =====================================================================

# 分层模式下报错位置的「根」：非空时 where 用相对该根的路径（alpha/playbook.yaml），
# 老布局保持 path.name（R2c：输出逐字节不变）。由 _validate_layered 绑定并复位。
_WHERE_ROOTS: tuple[Path, ...] = ()


def _where(path: Path) -> str:
    """报错位置（I2）：分层模式下带产品目录前缀，能区分「哪一家的 playbook.yaml」。"""
    for root in _WHERE_ROOTS:
        try:
            return str(path.relative_to(root))
        except ValueError:
            continue
    return path.name


# 检查 23/24 需要的跨产品视野；由 _validate_layered 在校验期间绑定。
# 未绑定时 check_overrides 直接返回：单函数调用没有跨产品视野，不该瞎报。
_LAYERED_CONTEXT: dict | None = None


class _PackRootMissing(Exception):
    """老布局下缺少 capabilities.yaml（保持历史退出码 2 的行为）。"""


def sniff_layout(root: Path) -> str:
    """布局嗅探（R2d）：任一非点开头的一级子目录含 playbook.yaml → layered。

    点开头的目录（如草稿区 .drafts/）永远不是产品；容器目录（playbooks/ vulns/
    tests/ examples/ __pycache__/，见 PACK_CONTAINER_DIRS）同样不是产品——容器里
    的 playbook.yaml 不代表这个包是分层布局。
    """
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return "legacy"
    for entry in entries:
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if is_pack_container_dir(entry.name):
            continue
        if (entry / "playbook.yaml").exists():
            return "layered"
    return "legacy"


def _product_dirs(root: Path) -> list[str]:
    """分层布局下的产品目录名（跳过点开头目录与容器目录，排序保证输出稳定）。"""
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return []
    return [
        entry.name
        for entry in entries
        if entry.is_dir()
        and not entry.name.startswith(".")
        and not is_pack_container_dir(entry.name)
        and (entry / "playbook.yaml").exists()
    ]


def _read_yaml_quiet(path: Path) -> dict:
    """读 yaml；坏文件返回 {}（错误已由 check_* 报过，这里不再重复报）。"""
    if not path.exists():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    return data if isinstance(data, dict) else {}


def _str_set(values) -> set[str]:
    """把 yaml 里的字符串列表读成集合（去首尾空格，忽略空串与重复项）。"""
    if not isinstance(values, (list, tuple)):
        return set()
    return {str(v).strip() for v in values if str(v).strip()}


def _as_bool(value) -> bool:
    return value is True or str(value).strip().lower() in {"true", "yes", "on", "1"}


def capability_content_equal(a: dict, b: dict) -> bool:
    """逐字段比对两条能力定义，口径与 Go 侧 capabilityContentEqual 一致（R25）。

    9 个字段：id/name/category/negative/deprecated 精确比；granted_by/grants 去空白后
    比；scopes/implies 按集合比（顺序无关、重复不计）。所以 scopes 纯换序不算漂移。
    """
    a = a if isinstance(a, dict) else {}
    b = b if isinstance(b, dict) else {}
    for field in ("id", "name", "category"):
        if str(a.get(field) or "") != str(b.get(field) or ""):
            return False
    for field in ("negative", "deprecated"):
        if _as_bool(a.get(field)) != _as_bool(b.get(field)):
            return False
    for field in ("granted_by", "grants"):
        if str(a.get(field) or "").strip() != str(b.get(field) or "").strip():
            return False
    return _str_set(a.get("scopes")) == _str_set(b.get("scopes")) and _str_set(
        a.get("implies")
    ) == _str_set(b.get("implies"))


def _valid_decls(raw_decls) -> dict[str, dict]:
    """只取 id 与 reason 都非空的声明（不报错：错误由 merge_capabilities 统一报）。"""
    out: dict[str, dict] = {}
    if not isinstance(raw_decls, list):
        return out
    for raw in raw_decls:
        if not isinstance(raw, dict):
            continue
        cid = str(raw.get("id") or "").strip()
        if not cid or not str(raw.get("reason") or "").strip():
            continue
        out[cid] = raw
    return out


def _read_override_decls(
    raw_decls: list, product: str, rep: Report
) -> tuple[dict[str, dict], set[str]]:
    """解析 overrides 声明：只有 id 非空且 reason 非空的声明才算「声明过」。

    返回 (有效声明 id -> 声明体, 因 reason 为空被作废的 id 集合)。被作废的 id 记在
    rejected 里，避免它的漂移条目再报一条同类错误（同一个根因只报一次）。
    """
    declared: dict[str, dict] = {}
    rejected: set[str] = set()
    where_file = f"{product}/capabilities.yaml"
    for idx, raw in enumerate(raw_decls):
        where = f"{where_file}:overrides[{idx}]"
        if not isinstance(raw, dict):
            rep.error(where, "覆盖声明必须是 mapping（{id, reason}）")
            continue
        cid = str(raw.get("id") or "").strip()
        if not cid:
            rep.error(where, "覆盖声明缺少 id，视为无效声明")
            continue
        if not str(raw.get("reason") or "").strip():
            rep.error(where, f"覆盖声明 {cid} 缺少 reason（非空说明文字是声明的必要条件），视为未在 overrides 中声明")
            rep.count("override_undeclared")
            rejected.add(cid)
            continue
        declared[cid] = raw
    return declared, rejected


def merge_capabilities(
    base: dict, product: str, over: dict, rep: Report
) -> tuple[dict, bool]:
    """合并一个产品的覆盖文件，返回 (有效能力表, 该产品包是否可以继续)。

    六状态判定顺序（与 Go 侧 mergeCapabilityOverrides 一致，顺序本身是语义）：

      1. 基线没有的 id           → 产品私有能力，直接进有效表（不需要声明）
      2. 与基线逐字段相同        → 等同继承（不需要声明，不算漂移）
      3. 不同且已在 overrides 声明 → 显式覆盖，用产品版本
      4. 不同且未声明            → 未声明漂移：error + 该产品包不可继续
      5. 声明了但文件里没条目    → error + 该产品包不可继续

    有效表 = 基线全集 + 产品私有 id + 显式覆盖 id；继承语义下没写覆盖文件的产品
    直接用整份基线（见 product_effective_table）。返回 ({}, False) 表示该产品包必须
    被拒绝（此时没有有效表可言，与 Go 侧返回 nil 同义）。
    """
    where_file = f"{product}/capabilities.yaml"
    try:
        raw_caps = over.get("capabilities")
        raw_decls = over.get("overrides")
        if raw_caps is not None and not isinstance(raw_caps, list):
            rep.error(where_file, "capabilities 必须是列表")
            return {}, False
        if raw_decls is not None and not isinstance(raw_decls, list):
            rep.error(where_file, "overrides 必须是列表（[{id, reason}]）")
            return {}, False

        declared, rejected = _read_override_decls(raw_decls or [], product, rep)
        effective: dict[str, dict] = dict(base)
        ok = True
        file_ids: set[str] = set()
        for idx, raw in enumerate(raw_caps or []):
            where = f"{where_file}:capabilities[{idx}]"
            if not isinstance(raw, dict):
                rep.error(where, "能力条目必须是 mapping")
                ok = False
                continue
            cid = str(raw.get("id") or "").strip()
            if not cid:
                rep.error(where, "能力条目缺少 id")
                ok = False
                continue
            if cid in file_ids:
                # 检查 27：同一个覆盖文件里重复写同一个 id。后一条会静默盖掉前一条，
                # 作者以为两条都在，实际只剩一条 —— 与 Go 侧同义（那边现在是
                # override_malformed issue，只报告不改合并结果）。
                rep.error(
                    where,
                    f"能力 id {cid} 在同一个覆盖文件里出现了多次；"
                    "同一个 id 只能有一条定义（后一条会静默盖掉前一条）",
                )
                rep.count("override_malformed")
                ok = False
                continue
            file_ids.add(cid)
            base_cap = base.get(cid)
            if base_cap is None:
                effective[cid] = raw  # 1 产品私有能力
            elif capability_content_equal(base_cap, raw):
                effective[cid] = base_cap  # 2 等同继承（用基线定义）
            elif cid in declared:
                effective[cid] = raw  # 3 显式覆盖
            else:  # 4 未声明漂移
                if cid not in rejected:
                    rep.error(
                        where,
                        f"覆盖条目 {cid} 与基线不同却未在 overrides 中声明；"
                        "改动基线已有条目必须在 overrides 里声明 id + 非空 reason（否则等于手滑漂移）",
                    )
                    rep.count("override_undeclared")
                ok = False

        for cid in sorted(declared):  # 5 声明缺失
            if cid not in file_ids:
                rep.error(
                    f"{where_file}:overrides",
                    f"overrides 声明了 {cid}，但文件里没有该条目（声明与条目必须一一对应）",
                )
                rep.count("override_undeclared")
                ok = False
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{where_file}:merge_capabilities", f"合并执行异常: {exc}")
        return {}, False

    if not ok:
        return {}, False
    return effective, True


def product_effective_table(
    base: dict, product: str, over_path: Path, rep: Report
) -> tuple[dict, bool]:
    """算出某产品的有效能力表。

    覆盖文件不存在 ＝ 整份继承基线（R2f：此时不适用检查 22–24，有效表就是基线）。
    """
    if not over_path.exists():
        return dict(base), True
    return merge_capabilities(base, product, load_yaml(over_path, rep), rep)


def check_effective_capabilities(
    base: dict, effective: dict, product: str, rep: Report
) -> None:
    """检查产品层新增/改写的能力（检查 1/3/4 在分层布局下的落地）。

    基线条目已由 check_capabilities 查过，这里只查本产品带来的差异 —— 否则同一个
    基线问题会按产品数重复报 N 次。
    """
    where_file = f"{product}/capabilities.yaml"
    try:
        for cid in sorted(effective):
            cap = effective[cid]
            if not isinstance(cap, dict):
                rep.error(f"{where_file}#{cid}", "能力条目必须是 mapping")
                continue
            if cid in base and capability_content_equal(base[cid], cap):
                continue  # 原样继承的基线条目，不在本产品里重复校验
            where = f"{where_file}#{cid}"
            if not ID_RE.match(cid):
                rep.error(where, f"能力 id 格式非法: {cid!r}（应为 domain.lowercase）")
            scopes = cap.get("scopes")
            if not isinstance(scopes, list) or not scopes:
                rep.error(where, "scopes 必须是非空列表")
            else:
                for scope in scopes:
                    if scope not in VALID_SCOPES:
                        rep.error(where, f"scope 取值非法: {scope!r}（允许 {sorted(VALID_SCOPES)}）")
            if not str(cap.get("granted_by") or "").strip():
                rep.warn(where, "能力没有写 granted_by（判定依据），后续 fact 无法落回能力")
            for implied in sorted(_str_set(cap.get("implies"))):
                if implied not in effective:
                    rep.error(where, f"implies 指向不存在的能力: {implied}")
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{where_file}:check_effective_capabilities", f"检查执行异常: {exc}")


def _mentions_identifier(text: str, ident: str) -> bool:
    """ident 是否作为独立标识出现在 text 里（sig_a 不应匹配到 sig_ab）。"""
    if not ident:
        return False
    pattern = r"(?<![0-9A-Za-z_])" + re.escape(ident) + r"(?![0-9A-Za-z_])"
    return re.search(pattern, text) is not None


def _def_refs(cid: str, cap: dict, sig_rules: dict[str, str]) -> set[str]:
    """能力定义里的出边：implies + granted_by 里点到的那条 signal 授予的能力。"""
    refs = _str_set(cap.get("implies"))
    granted_by = str(cap.get("granted_by") or "")
    for sig_id, target in sig_rules.items():
        if target == cid:
            continue
        if _mentions_identifier(granted_by, sig_id):
            refs.add(target)
    return refs


def _capability_closure(
    cap_id: str, tables: list[dict], sig_rules: dict[str, str]
) -> set[str]:
    """cap_id 的上游闭包：它自己 + 所有（传递地）能推出它的能力。

    与 Go 侧 capabilityClosure 同义：改一个能力定义会连带影响所有更强的上游能力，
    于是引用这些上游能力的产品也在影响面里。
    """
    reverse: dict[str, set[str]] = {}
    for table in tables:
        for cid, cap in table.items():
            if not isinstance(cap, dict):
                continue
            for target in _def_refs(cid, cap, sig_rules):
                reverse.setdefault(target, set()).add(cid)
    seen: set[str] = set()
    stack = [cap_id]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        stack.extend(sorted(reverse.get(cur, ())))
    return seen


def _playbook_cap_refs(pb: dict) -> set[str]:
    """一个 playbook 直接引用到的能力 id（entry.requires 三处 + entry.grants）。"""
    refs: set[str] = set()
    for entry in pb.get("entries") or []:
        if not isinstance(entry, dict):
            continue
        requires = entry.get("requires")
        if isinstance(requires, dict):
            for clause, _where in _iter_clauses(requires, "requires"):
                if isinstance(clause, dict) and clause.get("cap"):
                    refs.add(str(clause["cap"]))
        for grant in entry.get("grants") or []:
            if isinstance(grant, dict) and grant.get("cap"):
                refs.add(str(grant["cap"]))
    return refs


def _tech_cap_refs(sig: dict, owner: str | None = None) -> dict[str, set[str]]:
    """techs 规则按其 product 归属，返回 product -> 被授予（＝被引用）的能力 id。

    owner 是该 signals 文件所属的产品：产品目录内的 signals 省略 product 时按 Go 侧
    语义回落到所属产品（I4）；基线 signals.yaml 没有 owner，必须显式写 product。
    """
    out: dict[str, set[str]] = {}
    for tech in sig.get("techs") or []:
        if not isinstance(tech, dict):
            continue
        product = str(tech.get("product") or owner or "").strip()
        for grant in tech.get("grants") or []:
            if isinstance(grant, dict) and grant.get("cap"):
                out.setdefault(product, set()).add(str(grant["cap"]))
    return out


def _with_owner_product(data: dict, owner: str) -> dict:
    """techs 里省略 product 的条目补成所属产品（I4）；其余原样返回副本。"""
    techs = []
    for tech in data.get("techs") or []:
        if isinstance(tech, dict) and not str(tech.get("product") or "").strip():
            tech = {**tech, "product": owner}
        techs.append(tech)
    return {**data, "techs": techs}


def _changed_override_entries(base: dict, over: dict) -> dict[str, dict]:
    """本产品真的改写了的基线能力 id -> 覆盖体（与基线逐字段相同的不算）。"""
    changed: dict[str, dict] = {}
    for raw in over.get("capabilities") or []:
        if not isinstance(raw, dict):
            continue
        cid = str(raw.get("id") or "").strip()
        if not cid or cid not in base:
            continue
        if capability_content_equal(base[cid], raw):
            continue
        changed[cid] = raw
    return changed


def check_cross_product_conflicts(
    base: dict, root: Path, products: list[str], merged_ok: set[str], rep: Report
) -> None:
    """检查 28：同一个 id 被两个以上产品改成不同内容。

    与 Go 侧 surface/packimpact.go 的 `skipCrossProductConflicts` 同义，也是这条
    规则唯一的实现口径：一条能力只能有一个定义，改出第二种口径时**这几个产品包
    在加载期会被一并作废**。校验器不红，作者就会踩着绿色报告采纳，然后发现活包里
    少了几个产品 —— 那正是 Task 11 要避免的事。

    `allow_cross_product` **不能**豁免这一条：它豁免的是检查 23（覆盖会影响别的
    产品，我知情），而这里的问题不是「影响面」，是「同一个 id 有两个定义」，没有
    谁能替作者选，只能让作者二选一。Go 侧同样不看这个标志。
    """
    # id -> 产品 -> 覆盖条目（只算「真的改写了基线」的那些，与 Go 侧 changed 同义）
    by_id: dict[str, dict[str, dict]] = {}
    for product in products:
        if product not in merged_ok:
            continue  # 合并已被拒的产品包不参与：22 已经报过根因
        over_path = root / product / "capabilities.yaml"
        if not over_path.exists():
            continue
        for cid, entry in _changed_override_entries(
            base, _read_yaml_quiet(over_path)
        ).items():
            by_id.setdefault(cid, {})[product] = entry

    for cid in sorted(by_id):
        owners = by_id[cid]
        if len(owners) < 2:
            continue
        ordered = sorted(owners)
        first = owners[ordered[0]]
        if all(capability_content_equal(first, owners[p]) for p in ordered[1:]):
            continue
        for product in ordered:
            others = "、".join(p for p in ordered if p != product)
            rep.error(
                f"{product}/capabilities.yaml#{cid}",
                f"覆盖 {cid} 与产品 {others} 的覆盖内容不同：同一能力只能有一个口径，"
                "加载期会把这几份产品包一并作废（allow_cross_product 也不能豁免这一条）",
            )
            rep.count("override_cross_product")


def check_overrides(base: dict, product: str, over: dict, rep: Report) -> None:
    """检查 23 覆盖影响面 / 24 私有能力跨产品引用（检查 22 由 merge_capabilities 报）。

    over 是该产品的覆盖文件内容（没有覆盖文件时传 {}）。检查 23 只对「本产品真的
    改写了的基线能力」生效；检查 24 对引用方生效 —— 引用方可能根本没有覆盖文件，
    所以每个产品都要调一次。跨产品视野来自 _validate_layered 绑定的
    _LAYERED_CONTEXT；未绑定时直接返回。
    """
    ctx = _LAYERED_CONTEXT
    if ctx is None:
        return
    try:
        tables: dict[str, dict] = ctx["tables"]
        refs: dict[str, set[str]] = ctx["refs"]
        tech_refs: dict[str, set[str]] = ctx.get("tech_refs") or {}
        sig_rules: dict[str, str] = ctx["sig_rules"]
        # 已经作废的产品包（合并失败）不再牵连别人 —— 与 Go 侧 capabilityImpactSet
        # 传入 frozen = skippedProducts() 同义：坏包不打挂全局（I1）。
        valid: set[str] | None = ctx.get("valid_products")
        all_tables = list(tables.values())

        def _refs_of(prod: str) -> set[str]:
            return (refs.get(prod) or set()) | (tech_refs.get(prod) or set())

        # 23 覆盖影响面：被覆盖的能力出现在声明方以外的产品引用里 → 必须显式放行
        declared = _valid_decls(over.get("overrides"))
        for cid in sorted(_changed_override_entries(base, over)):
            closure = _capability_closure(cid, all_tables, sig_rules)
            others = sorted(
                p
                for p in set(refs) | set(tech_refs)
                if p != product
                and (valid is None or p in valid)
                and (_refs_of(p) & closure)
            )
            if not others:
                continue
            decl = declared.get(cid) or {}
            if _as_bool(decl.get("allow_cross_product")) and str(decl.get("reason") or "").strip():
                continue
            rep.error(
                f"{product}/capabilities.yaml:overrides",
                f"覆盖能力 {cid} 会影响产品 {', '.join(others)} 对它的引用"
                "（能力定义是全局查表，改一处对所有产品生效）；确认要覆盖必须在 overrides 里"
                f"为 {cid} 显式声明 allow_cross_product: true 且 reason 非空",
            )
            rep.count("override_impact")

        # 24 私有能力跨产品引用：私有能力只允许被声明它的产品引用
        declarers: dict[str, list[str]] = {}
        for p, table in tables.items():
            for cid in table:
                if cid not in base:
                    declarers.setdefault(cid, []).append(p)
        mine = _refs_of(product)
        for cid in sorted(declarers):
            owners = sorted(declarers[cid])
            if product in owners or cid not in mine:
                continue
            where = (
                f"{product}/playbook.yaml"
                if cid in (refs.get(product) or set())
                else f"{product}/signals.yaml"
            )
            rep.error(
                where,
                f"引用了产品 {', '.join(owners)} 的私有能力 {cid}；私有能力只允许被声明它的产品引用",
            )
            rep.count("private_cap_shared")
    except Exception as exc:  # noqa: BLE001
        rep.error(f"{product}:check_overrides", f"检查执行异常: {exc}")


def _validate_legacy(root: Path, strict: bool = False) -> Report:
    """老布局（单包）校验：行为与加入分层支持之前逐字节一致（R2c）。"""
    cap_path = root / "capabilities.yaml"
    if not cap_path.exists():
        raise _PackRootMissing(f"找不到 {cap_path}")

    rep = Report(strict=strict)
    caps = check_capabilities(cap_path, rep)

    pb_dir = root / "playbooks"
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

    sig_path = root / "signals.yaml"
    sig_products = check_signals(sig_path, caps, rep)
    vuln_entries, vuln_products, cve_index = check_vulns(root / "vulns", rep)

    _check_cross_references(pb_entries, pb_entry_info, vuln_entries, cve_index, rep)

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

    total_entries = 0
    for data in playbook_objs:
        total_entries += len(data.get("entries") or [])
    rep.totals = {
        "caps": len(caps),
        "playbooks": len(playbook_paths),
        "entries": total_entries,
    }
    return rep


def _check_cross_references(
    pb_entries: dict[str, set[str]],
    pb_entry_info: dict[tuple[str, str], dict],
    vuln_entries: dict[str, set[str]],
    cve_index: dict,
    rep: Report,
) -> None:
    """检查 13 的交叉引用部分（老布局与分层布局共用；分层下天然按产品生效）。"""
    # vulns 里声明的 playbook_entry 必须真实存在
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

    # playbook entry 引用的 CVE 必须在 vulns 里登记，且产品一致
    for (product, eid), entry in sorted(pb_entry_info.items()):
        requires = entry.get("requires")
        if not isinstance(requires, dict):
            requires = {}  # 形态错误已由 check_playbook 报过，这里不让校验器带崩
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


def _validate_layered(root: Path, base_root: Path, strict: bool = False) -> Report:
    """分层布局的整包校验。

    R2b：检查 1–21 按产品跑，能力存在性用该产品的有效词表；跨产品交叉检查
    （CVE 的 playbook_entry 是否存在、CVE 产品一致性）逐产品成立。
    R2e：根目录缺 capabilities.yaml / signals.yaml 不算错，视为空基线。
    """
    global _LAYERED_CONTEXT, _WHERE_ROOTS
    rep = Report(strict=strict)
    # 报错定位带上相对 PACK_ROOT（或基线目录）的路径（I2）；老布局不动这个变量。
    _WHERE_ROOTS = (root, base_root)

    base_cap_path = base_root / "capabilities.yaml"
    base_caps = check_capabilities(base_cap_path, rep) if base_cap_path.exists() else {}

    products = _product_dirs(root)
    if not products:
        rep.warn(str(root), "没有找到任何产品目录（子目录里有 playbook.yaml 才算产品）")

    tables: dict[str, dict] = {}
    merged_ok: set[str] = set()
    # 每个产品直接引用到的能力 id：playbook 侧（entry.requires/grants）与技术指纹侧
    # （techs.grants）。分开存是为了检查 24 能把错误定位到具体文件。
    refs: dict[str, set[str]] = {product: set() for product in products}
    tech_refs: dict[str, set[str]] = {product: set() for product in products}
    playbook_objs: list[dict] = []
    # 检查 26 要按 entry 定位（`<产品>/playbook.yaml#entries[i].sources[j]`），
    # 所以额外留一份「路径 + playbook 数据」；与 playbook_objs 走同一批对象，
    # 不再单独扫一遍目录。
    pb_scoped: list[tuple[Path, dict]] = []
    pb_entries: dict[str, set[str]] = {}
    pb_entry_info: dict[tuple[str, str], dict] = {}
    sig_files: list[tuple[Path, dict]] = []
    sig_products: set[str] = set()
    vuln_entries: dict[str, set[str]] = {}
    vuln_products: set[str] = set()
    cve_index: dict = {}
    total_entries = 0

    def _register_playbook(product: str, data: dict, path: Path | None = None) -> None:
        nonlocal total_entries
        playbook_objs.append(data)
        if path is not None:
            pb_scoped.append((path, data))
        total_entries += len(data.get("entries") or [])
        inner = data.get("product") or product
        pb_entries.setdefault(inner, set())
        for entry in data.get("entries") or []:
            if isinstance(entry, dict) and entry.get("entry"):
                pb_entries[inner].add(str(entry["entry"]))
                pb_entry_info[(inner, str(entry["entry"]))] = entry
        refs[product] |= _playbook_cap_refs(data)

    def _register_signals(path: Path, caps: dict, owner: str | None = None) -> None:
        """校验并登记一份 signals.yaml。

        owner 非空表示这是 `<owner>/signals.yaml`：其中的 techs 省略 product 时按所属
        产品补齐（I4）。补齐后的副本进入 sig_files，保证检查 14–21 看到的是补齐后的
        归属，而不是空归属。
        """
        nonlocal sig_products
        if not path.exists():
            return
        sig_products |= check_signals(path, caps, rep, default_product=owner)
        data = _read_yaml_quiet(path)
        if not data:
            return
        if owner:
            data = _with_owner_product(data, owner)
        sig_files.append((path, data))
        for product, caps_ref in _tech_cap_refs(data, owner).items():
            if product in tech_refs:
                tech_refs[product] |= caps_ref

    # 基线 signals.yaml：无产品维度，被所有产品共同消费（R2e：缺失不算错）
    _register_signals(base_root / "signals.yaml", base_caps)

    for product in products:
        prod_dir = root / product
        effective, ok = product_effective_table(
            base_caps, product, prod_dir / "capabilities.yaml", rep
        )
        if ok:
            check_effective_capabilities(base_caps, effective, product, rep)
            tables[product] = effective
            merged_ok.add(product)
            caps_for_product = effective
        else:
            # 合并失败已经报过致命错误；后续检查退回基线词表，避免一条错炸出一屏
            # 「引用了词表中不存在的能力」这种连锁误报。
            tables[product] = dict(base_caps)
            caps_for_product = dict(base_caps)

        pb_path = prod_dir / "playbook.yaml"
        check_playbook(pb_path, caps_for_product, rep, dir_name=prod_dir.name)
        pb_data = _read_yaml_quiet(pb_path)
        if pb_data:
            _register_playbook(product, pb_data, pb_path)

        _register_signals(prod_dir / "signals.yaml", caps_for_product, owner=product)

        if sorted(prod_dir.glob("*.jsonl")):
            entries, products_seen, cve_map = check_vulns(prod_dir, rep)
            for prod, ids in entries.items():
                vuln_entries.setdefault(prod, set()).update(ids)
            vuln_products |= products_seen
            cve_index.update(cve_map)
        else:
            rep.warn(product, "产品目录里没有 vulns.jsonl（将无法做已知漏洞召回）")

    _check_cross_references(pb_entries, pb_entry_info, vuln_entries, cve_index, rep)

    for product in sorted(sig_products - vuln_products):
        rep.warn("signals", f"产品 {product!r} 有指纹规则但 vulns 里没有它的漏洞记录")

    # ---- 检查 14–21：运行时全局词表＝基线 ∪ 各产品有效词表（覆盖/私有都生效）----
    merged_sig = {"techs": [], "caps": []}
    for _path, data in sig_files:
        merged_sig["techs"].extend(data.get("techs") or [])
        merged_sig["caps"].extend(data.get("caps") or [])
    global_caps = dict(base_caps)
    for table in tables.values():
        global_caps.update(table)

    check_grant_sources(base_cap_path, global_caps, merged_sig, playbook_objs, rep)  # 14
    check_entry_preconditions(playbook_objs, merged_sig, rep)  # 15
    for path, data in sig_files:
        check_exclude_present(path, data, rep)  # 16
        check_negative_guard(path, data, rep)  # 17
        check_version_pattern(path, data, rep)  # 18
    check_grants_support(playbook_objs, rep)  # 19
    check_version_ranges(playbook_objs, cve_index, rep)  # 20
    check_probe_group(playbook_objs, rep)  # 21
    # 检查 26：entry 证据字段（sources）—— 与 14–21 走同一批 playbook 对象，
    # 只在这里再按 entry 走一遍，不再单独扫目录。
    check_entry_sources(pb_scoped, rep)  # 26

    # implies 环在合表后一次性查，但只报「基线图里没有的」环：基线自身的环已经由
    # check_capabilities 报过，这里再报一遍会把错误计数翻倍（I3）。
    _report_new_cycles(
        _graph_of(global_caps), _graph_of(base_caps), rep, _where(base_cap_path)
    )

    # ---- 检查 22–24：覆盖声明 / 影响面 / 私有能力跨产品 ----
    sig_rules: dict[str, str] = {}
    for sig in merged_sig["caps"]:
        if isinstance(sig, dict) and sig.get("id") and sig.get("cap"):
            sig_rules[str(sig["id"])] = str(sig["cap"])
    _LAYERED_CONTEXT = {
        "tables": tables,
        "refs": refs,
        "tech_refs": tech_refs,
        "sig_rules": sig_rules,
        # 有效产品＝合并成功、未被判作废的产品；检查 23 的影响面只在它们里面算（I1）。
        "valid_products": merged_ok,
    }
    try:
        for product in products:
            over_path = root / product / "capabilities.yaml"
            # 合并已被拒绝的产品包不再跑 23：22 已经报过根因，别在同一个文件上叠错。
            over = (
                _read_yaml_quiet(over_path)
                if product in merged_ok and over_path.exists()
                else {}
            )
            check_overrides(base_caps, product, over, rep)
    finally:
        _LAYERED_CONTEXT = None
        _WHERE_ROOTS = ()

    # ---- 检查 27/28：覆盖文件的内部结构 与 跨产品口径冲突 ----
    # 27 的「重复 id」由 merge_capabilities 报（它才看得见文件里的重复）；
    # 「空 id 条目」「id 形状非法」分别由检查 22 与 check_effective_capabilities 覆盖。
    check_cross_product_conflicts(base_caps, root, products, merged_ok, rep)

    rep.totals = {
        "caps": len(global_caps),
        "playbooks": len(products),
        "entries": total_entries,
    }
    return rep


def validate_pack(
    root: Path,
    base_root: Path | None = None,
    layout: str = "auto",
    strict: bool = False,
) -> Report:
    """校验整个知识包。

    layout="auto" 时按 sniff_layout 嗅探；"layered" 走分层校验（1–21 按产品 +
    22–24 跨产品）；"legacy" 走老单包校验（输出与历史一致）。base_root 默认同 root。
    """
    root = Path(root)
    base_root = Path(base_root) if base_root else root
    mode = sniff_layout(root) if layout == "auto" else layout
    if mode == "layered":
        return _validate_layered(root, base_root, strict=strict)
    return _validate_legacy(root, strict=strict)


def _print_report(rep: Report, layered: bool) -> None:
    """打印报告。layered=False 时的输出与加入分层支持之前逐字节一致（R2c）。"""
    for w in rep.warnings:
        print(f"WARN  {w}")
    for e in rep.errors:
        print(f"ERROR {e}")

    t = rep.totals
    print(
        f"\n能力 {t['caps']} 条 / playbook {t['playbooks']} 个 / 利用面 {t['entries']} 个 / "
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
    if layered:
        print(
            f"覆盖未声明 {c['override_undeclared']} 条 / 覆盖影响面 {c['override_impact']} 条 / "
            f"私有能力跨产品 {c['private_cap_shared']} 条 / "
            f"覆盖结构无效 {c['override_malformed']} 条 / "
            f"跨产品口径冲突 {c['override_cross_product']} 条"
        )
        print(f"证据不足（检查 26） {c['missing_evidence']} 条")
    if c["precond_cycle"] == 0:
        print(
            "提示：检查 15 只能抓「直接循环」（唯一授予来源是自身 grants）；"
            "语义循环（该能力另有 signal 来源但业务上仍是循环前置，如 "
            "bladex_jwt_signkey_forge 之于 auth.jwt_sign_key）机器检不出，"
            "需靠 SKILL 的禁止清单约束。"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="knowledge/vuln")
    ap.add_argument(
        "--base",
        default=None,
        help="基线词表所在目录（capabilities.yaml / signals.yaml 在这里）；默认与 --dir 相同",
    )
    ap.add_argument(
        "--layout",
        choices=("auto", "legacy", "layered"),
        default="auto",
        help="布局：auto＝嗅探（一级子目录里有 playbook.yaml 即分层）；legacy＝单包老布局",
    )
    ap.add_argument("--strict", action="store_true", help="把 warning 也当错误")
    args = ap.parse_args()

    root = Path(args.dir)
    base_dir = Path(args.base) if args.base else root
    mode = sniff_layout(root) if args.layout == "auto" else args.layout

    try:
        rep = validate_pack(root, base_root=base_dir, layout=mode, strict=args.strict)
    except _PackRootMissing as exc:
        print(str(exc), file=sys.stderr)
        return 2

    _print_report(rep, layered=(mode == "layered"))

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
