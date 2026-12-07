#!/usr/bin/env python3
"""校验 knowledge/vuln 知识包的内部一致性。

用法:
    python3 knowledge/vuln/validate.py [--dir knowledge/vuln] [--strict]

检查项:
    1. capabilities.yaml 自身的引用完整性（implies 指向存在的 id）
    2. implies 无环
    3. 能力 id 格式合法（domain.lowercase）
    4. scopes 取值合法
    5. playbook 中引用的每个 cap 都存在于能力词表
    6. playbook 的 clause scope 必须在被引用能力的 scopes 内
    7. grants 里的 cap/scope 同样校验
    8. playbook entry_id 在产品内唯一、surface 取值合法
    9. affected_versions 能被 semver 区间解析
   10. signals.yaml：引用的 cap 存在、scope 合法、正则可编译
   11. signals.yaml：techs 的 grants 校验
   12. vulns/*.jsonl：每行合法 JSON、必填字段齐、affected_versions 可解析
   13. 交叉引用：vulns 的 playbook_entry 非空时必须在对应产品 playbook 里存在

退出码: 0 = 全通过；1 = 有错误；2 = 用法/环境问题。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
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


class Report:
    def __init__(self, strict: bool = False) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.strict = strict

    def error(self, where: str, msg: str) -> None:
        self.errors.append(f"{where}: {msg}")

    def warn(self, where: str, msg: str) -> None:
        self.warnings.append(f"{where}: {msg}")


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
    for idx, cap in enumerate(data.get("capabilities") or []):
        where = f"{path.name}#capabilities[{idx}]"
        cid = cap.get("id")
        if not cid:
            rep.error(where, "缺少 id")
            continue
        if not isinstance(cid, str) or not ID_RE.match(cid):
            rep.error(where, f"id 格式非法: {cid!r}（应形如 db.exec_cmd）")
        if cid in caps:
            rep.error(where, f"id 重复: {cid}")
        scopes = cap.get("scopes") or []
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
    for i, cl in enumerate(all_of):
        yield cl, f"{where}.all_of[{i}]"
    for i, group in enumerate(expr.get("any_of") or []):
        if isinstance(group, list):
            for j, cl in enumerate(group):
                yield cl, f"{where}.any_of[{i}][{j}]"
        else:
            yield group, f"{where}.any_of[{i}]"
    for i, cl in enumerate(expr.get("none_of") or []):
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
    if not entries:
        rep.warn(path.name, "没有任何 entries")
    seen: set[str] = set()
    for idx, entry in enumerate(entries):
        where = f"{path.name}#entries[{idx}]"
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
        ver_block = requires.get("version")
        if ver_block is None:
            rep.error(where, "缺少 requires.version（利用面在哪些版本存在必须显式声明）")
        elif not isinstance(ver_block, dict):
            rep.error(where, "requires.version 必须是 mapping")
        else:
            if not ver_block.get("product"):
                rep.error(where, "requires.version 缺少 product")
            ranges = ver_block.get("ranges") or []
            if not ranges:
                rep.error(where, "requires.version.ranges 为空")
            for j, rng in enumerate(ranges):
                if not RANGE_RE.match(str(rng)):
                    rep.error(where, f"requires.version.ranges[{j}] 无法解析: {rng!r}")

        for cl, cl_where in _iter_clauses(requires, f"{where}.requires"):
            check_clause(cl, cl_where, caps, rep)

        for gidx, grant in enumerate(entry.get("grants") or []):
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
        for fname in rule.get("fields") or []:
            if fname not in {"summary", "detail", "evidence"}:
                rep.error(where, f"fields 含非法字段: {fname!r}（允许 summary/detail/evidence）")
        if rule.get("evidence_required") and "evidence" not in (
            rule.get("fields") or ["summary", "detail", "evidence"]
        ):
            rep.error(
                where,
                "evidence_required 为 true，但 fields 不含 evidence（永远不可能满足）",
            )

    return products


def _ver_tuple(v: str) -> tuple[int, int, int]:
    """把版本串解析成 (major, minor, patch)。无法解析时返回 (0,0,0)。"""
    m = VER_RE.match(v.strip())
    if not m:
        return (0, 0, 0)
    return tuple(int(x or 0) for x in m.groups())  # type: ignore[return-value]


def _range_bounds(rng: str) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    """把单个区间串解析成 (下界, 上界)。

    支持 ">=1.4.197 <2.0.206" / "<2.1.215" / ">=1.4.197" / "=1.4.197"。
    返回 None 表示无法解析。
    """
    lo = (0, 0, 0)
    hi = (10**6, 0, 0)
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
        v = _ver_tuple(num)
        if op in (">", ">="):
            if v > lo:
                lo = v
        elif op in ("<", "<="):
            if v < hi:
                hi = v
        else:  # "="
            lo = max(lo, v)
            hi = min(hi, v)
    return lo, hi


def _ranges_overlap(a: list, b: list) -> bool | None:
    """两组区间（各自内部 OR）是否有交集。无法解析时返回 None。"""
    bounds_a = [_range_bounds(str(r)) for r in a]
    bounds_b = [_range_bounds(str(r)) for r in b]
    if any(x is None for x in bounds_a) or any(x is None for x in bounds_b):
        return None
    for lo_a, hi_a in bounds_a:  # type: ignore[misc]
        for lo_b, hi_b in bounds_b:  # type: ignore[misc]
            lo = max(lo_a, lo_b)
            hi = min(hi_a, hi_b)
            if lo <= hi:
                return True
    return False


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
        for lineno, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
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
            for j, ver in enumerate(rec.get("affected_versions") or []):
                if not RANGE_RE.match(str(ver)):
                    rep.error(where, f"affected_versions[{j}] 无法解析: {ver!r}")
            entry = rec.get("playbook_entry")
            if entry:
                entries_by_product.setdefault(product, set()).add(entry)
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
    playbooks = sorted(pb_dir.glob("*.yaml")) + sorted(pb_dir.glob("*.yml"))
    if not playbooks:
        rep.warn(str(pb_dir), "没有找到任何 playbook")
    pb_entries: dict[str, set[str]] = {}
    pb_entry_info: dict[tuple[str, str], dict] = {}
    for pb in playbooks:
        check_playbook(pb, caps, rep)
        try:
            data = yaml.safe_load(pb.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            continue
        prod = data.get("product")
        if prod:
            pb_entries[prod] = {
                str(e.get("entry")) for e in (data.get("entries") or []) if e.get("entry")
            }
            for e in data.get("entries") or []:
                if e.get("entry"):
                    pb_entry_info[(prod, str(e["entry"]))] = e

    sig_products = check_signals(base / "signals.yaml", caps, rep)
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
        surface_ranges = (
            ((entry.get("requires") or {}).get("version") or {}).get("ranges") or []
        )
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

    for w in rep.warnings:
        print(f"WARN  {w}")
    for e in rep.errors:
        print(f"ERROR {e}")

    total_caps = len(caps)
    total_entries = 0
    for pb in playbooks:
        try:
            data = yaml.safe_load(pb.read_text(encoding="utf-8")) or {}
            total_entries += len(data.get("entries") or [])
        except Exception:  # noqa: BLE001
            pass

    print(
        f"\n能力 {total_caps} 条 / playbook {len(playbooks)} 个 / 利用面 {total_entries} 个 / "
        f"错误 {len(rep.errors)} / 警告 {len(rep.warnings)}"
    )
    if rep.errors:
        return 1
    if args.strict and rep.warnings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
