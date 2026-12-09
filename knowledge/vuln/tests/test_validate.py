"""knowledge/vuln/validate.py 的单元测试（标准库 unittest）。

只调用函数级 API（`merge_capabilities` / `check_overrides` / `validate_pack` /
`product_effective_table`），不跑 CLI，也不依赖工作区里的真实知识包数据 ——
每个用例都在临时目录里自己铺一份最小知识包，避免和数据迁移互相牵连。

口径说明见 knowledge/vuln/CHECKS.md §11–§13。
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import validate  # noqa: E402  （路径插入之后再导入）


# =====================================================================
# 夹具：一份最小的合法知识包（一条能力 + 一条 signal + 一条 entry + 一条 CVE）
# =====================================================================

BASE_CAPS = """\
version: 1
capabilities:
  - id: net.tcp_open
    name: 端口开放
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_net_tcp_open
    grants: 端口探测结论
"""

BASE_SIGNALS = """\
version: 1
techs:
  - product: alpha
    name_patterns: ["alpha"]
    version_patterns: ['alpha (\d+\.\d+\.\d+)']
    grants:
      - cap: net.tcp_open
        scope: network
caps:
  - id: sig_net_tcp_open
    cap: net.tcp_open
    scope: network
    match: 端口开放
    exclude: 未开放/不可达
    fields: [summary, detail, evidence]
    evidence_required: false
"""


def _playbook(product: str, cap: str, entry: str, cve: str) -> str:
    """生成一份单 entry 的 playbook；entry 的 requires 引用 cap。"""
    return f"""\
product: {product}
entries:
  - entry: {entry}
    name: 演示用利用面
    surface: info_leak
    cves: [{cve}]
    severity_hint: low
    requires:
      version:
        product: {product}
        ranges: [">=1.0.0 <2.0.0"]
      all_of:
        - cap: {cap}
          scope: network
    probe:
      - title: 探测端口
        action: 对目标端口发 HTTP 请求
        expect: 端口开放
    success_criteria:
      - 端口开放且响应 200
"""


def _vuln(product: str, cve: str, entry: str) -> str:
    """生成一行 vulns.jsonl 记录。"""
    import json

    return json.dumps(
        {
            "cve": cve,
            "product": product,
            "aliases": [product],
            "affected_versions": [">=1.0.0 <2.0.0"],
            "severity": "low",
            "surface": "info_leak",
            "summary": "演示用记录",
            "playbook_entry": entry,
        },
        ensure_ascii=False,
    )


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _cap(
    cid: str,
    name: str = "能力名",
    scopes: tuple = ("network",),
    implies: tuple = (),
    granted_by: str = "判定规则：sig_demo",
) -> dict:
    """函数级 API 用的能力条目（与 capabilities.yaml 的条目同形）。"""
    return {
        "id": cid,
        "name": name,
        "category": "network",
        "scopes": list(scopes),
        "implies": list(implies),
        "granted_by": granted_by,
        "grants": "说明文本",
    }


class _TempPack(unittest.TestCase):
    """带一个临时目录的测试基类。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write(self, rel: str, text: str) -> Path:
        return _write(self.root, rel, text)


# =====================================================================
# 合并语义（检查 22 的实现载体）
# =====================================================================


class MergeCapabilitiesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.rep = validate.Report()
        self.base = {"net.tcp_open": _cap("net.tcp_open", "端口开放")}

    def test_override_undeclared_is_error(self) -> None:
        """与基线不同又没在 overrides 里声明 → 一条 error + 该产品包不可继续。"""
        over = {"capabilities": [_cap("net.tcp_open", "端口开放（本产品口径）")]}

        effective, ok = validate.merge_capabilities(self.base, "alpha", over, self.rep)

        self.assertFalse(ok, "未声明漂移必须让该产品包被拒绝")
        self.assertEqual(len(self.rep.errors), 1, self.rep.errors)
        self.assertIn("未在 overrides 中声明", self.rep.errors[0])
        self.assertEqual(self.rep.counts["override_undeclared"], 1)
        # 合并没通过就没有「有效表」可言（与 Go 侧返回 nil 同义）
        self.assertEqual(effective, {})

    def test_declared_override_passes(self) -> None:
        """同样改动但 overrides 里声明了 id + reason → 放行，有效表用产品版本。"""
        over = {
            "overrides": [{"id": "net.tcp_open", "reason": "本产品口径不同"}],
            "capabilities": [_cap("net.tcp_open", "端口开放（本产品口径）")],
        }

        effective, ok = validate.merge_capabilities(self.base, "alpha", over, self.rep)

        self.assertTrue(ok)
        self.assertEqual(self.rep.errors, [])
        self.assertEqual(self.rep.counts["override_undeclared"], 0)
        self.assertEqual(effective["net.tcp_open"]["name"], "端口开放（本产品口径）")
        self.assertEqual(len(effective), len(self.base))

    def test_identical_entry_is_inheritance_not_drift(self) -> None:
        """条目与基线逐字段相同（scopes 只是换了个顺序）→ 等同继承，不报漂移。"""
        over = {"capabilities": [_cap("net.tcp_open", "端口开放", scopes=("network",))]}
        over["capabilities"][0]["scopes"] = ["network"]  # 与基线一致
        self.assertTrue(validate.merge_capabilities(self.base, "alpha", over, self.rep)[1])

        self.rep2 = validate.Report()
        base_multi = {"net.tcp_open": _cap("net.tcp_open", "端口开放", scopes=("asset", "network"))}
        over_multi = {"capabilities": [_cap("net.tcp_open", "端口开放", scopes=("network", "asset"))]}
        _, ok = validate.merge_capabilities(base_multi, "alpha", over_multi, self.rep2)

        self.assertTrue(ok, "scopes 纯换序不是漂移")
        self.assertEqual(self.rep2.errors, [])

    def test_private_capability_is_allowed(self) -> None:
        """基线没有的 id ＝ 产品私有能力：直接进有效表，不需要 overrides 声明。"""
        over = {"capabilities": [_cap("alpha.private_exec")]}

        effective, ok = validate.merge_capabilities(self.base, "alpha", over, self.rep)

        self.assertTrue(ok)
        self.assertIn("alpha.private_exec", effective)
        self.assertIn("net.tcp_open", effective)
        self.assertEqual(self.rep.errors, [])

    def test_declared_but_absent_is_error(self) -> None:
        """声明了 id 但文件里没有该条目（删条目忘了删声明）→ error。"""
        over = {"overrides": [{"id": "net.tcp_open", "reason": "改了但没写条目"}], "capabilities": []}

        _, ok = validate.merge_capabilities(self.base, "alpha", over, self.rep)

        self.assertFalse(ok)
        self.assertEqual(len(self.rep.errors), 1, self.rep.errors)
        self.assertIn("没有该条目", self.rep.errors[0])
        self.assertEqual(self.rep.counts["override_undeclared"], 1)

    def test_empty_reason_declaration_is_invalid(self) -> None:
        """reason 为空的声明等于没声明，不能靠它把漂移「合法化」。"""
        over = {
            "overrides": [{"id": "net.tcp_open", "reason": "   "}],
            "capabilities": [_cap("net.tcp_open", "端口开放（本产品口径）")],
        }

        _, ok = validate.merge_capabilities(self.base, "alpha", over, self.rep)

        self.assertFalse(ok)
        self.assertEqual(len(self.rep.errors), 1, self.rep.errors)
        self.assertIn("未在 overrides 中声明", self.rep.errors[0])
        self.assertEqual(self.rep.counts["override_undeclared"], 1)


# =====================================================================
# 检查 23 / 24：需要跨产品视野，走整包校验
# =====================================================================

OVERRIDE_TCP_RENAMED = """\
version: 1
overrides:
  - id: net.tcp_open
    reason: 本产品的端口开放口径不同
capabilities:
  - id: net.tcp_open
    name: 端口开放（本产品口径）
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_net_tcp_open
    grants: 端口探测结论
"""

OVERRIDE_TCP_RENAMED_ALLOWED = """\
version: 1
overrides:
  - id: net.tcp_open
    reason: 本产品的端口开放口径不同，且已确认会影响 beta
    allow_cross_product: true
capabilities:
  - id: net.tcp_open
    name: 端口开放（本产品口径）
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_net_tcp_open
    grants: 端口探测结论
"""

OVERRIDE_PRIVATE = """\
version: 1
capabilities:
  - id: alpha.private_exec
    name: alpha 专属命令执行
    category: exec
    scopes: [host]
    implies: []
    granted_by: 判定规则：sig_alpha_private
    grants: 说明文本
"""


class LayeredPackTest(_TempPack):
    """分层布局：整包校验（validate_pack）。"""

    def build(self, alpha_override: str | None, beta_requires: str = "net.tcp_open") -> Path:
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("alpha/playbook.yaml", _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"))
        self.write("vulns_placeholder.txt", "")  # 占位，避免空目录干扰
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")
        if alpha_override is not None:
            self.write("alpha/capabilities.yaml", alpha_override)
        self.write("beta/playbook.yaml", _playbook("beta", beta_requires, "beta_entry", "CVE-2020-0002"))
        self.write("beta/vulns.jsonl", _vuln("beta", "CVE-2020-0002", "beta_entry") + "\n")
        (self.root / "vulns_placeholder.txt").unlink()
        return self.root

    def test_layout_sniff(self) -> None:
        self.build(None)
        self.assertEqual(validate.sniff_layout(self.root), "layered")

    def test_override_impact_across_products(self) -> None:
        """alpha 覆盖 net.tcp_open，beta 的 entry 引用它 → 覆盖影响面 1 条。"""
        root = self.build(OVERRIDE_TCP_RENAMED)

        rep = validate.validate_pack(root)

        self.assertEqual(rep.counts["override_impact"], 1, rep.errors)
        self.assertTrue(
            any("会影响产品" in e and "beta" in e for e in rep.errors),
            rep.errors,
        )
        self.assertEqual(rep.counts["override_undeclared"], 0)

    def test_override_impact_allowed_with_declaration(self) -> None:
        """覆盖头写了 allow_cross_product + reason → 放行，计数为 0。"""
        root = self.build(OVERRIDE_TCP_RENAMED_ALLOWED)

        rep = validate.validate_pack(root)

        self.assertEqual(rep.counts["override_impact"], 0, rep.errors)

    def test_private_capability_cross_product_rejected(self) -> None:
        """alpha 私有 alpha.private_exec，beta 引用它 → 私有能力跨产品 1 条。"""
        root = self.build(OVERRIDE_PRIVATE, beta_requires="alpha.private_exec")

        rep = validate.validate_pack(root)

        self.assertEqual(rep.counts["private_cap_shared"], 1, rep.errors)
        self.assertTrue(
            any("私有能力" in e and "alpha.private_exec" in e for e in rep.errors),
            rep.errors,
        )


# =====================================================================
# 布局兼容：老布局行为不变；新布局缺覆盖文件＝整份继承基线
# =====================================================================


class LayoutCompatTest(_TempPack):
    def test_legacy_layout_still_validates(self) -> None:
        """老布局（根 capabilities.yaml + playbooks/*.yaml + vulns/*.jsonl）无新增错误。"""
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("playbooks/alpha.yaml", _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"))
        self.write("vulns/alpha.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")

        self.assertEqual(validate.sniff_layout(self.root), "legacy")

        rep = validate.validate_pack(self.root, layout="legacy")

        self.assertEqual(rep.errors, [], rep.errors)
        for key in ("override_undeclared", "override_impact", "private_cap_shared"):
            self.assertEqual(rep.counts[key], 0)

    def test_legacy_layout_ignores_overrides(self) -> None:
        """--layout legacy 时不跑 22–24：即便有覆盖文件也不该新报错。"""
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("playbooks/alpha.yaml", _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"))
        self.write("vulns/alpha.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")
        self.write("alpha/capabilities.yaml", OVERRIDE_TCP_RENAMED)

        rep = validate.validate_pack(self.root, layout="legacy")

        self.assertEqual(rep.counts["override_impact"], 0)
        self.assertEqual(rep.counts["override_undeclared"], 0)

    def test_layered_layout_inherits_base(self) -> None:
        """产品目录没有覆盖文件 → 有效词表＝基线，条目数相同。"""
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("alpha/playbook.yaml", _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"))
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")

        rep = validate.Report()
        base_caps = validate.check_capabilities(self.root / "capabilities.yaml", rep)
        effective, ok = validate.product_effective_table(
            base_caps, "alpha", self.root / "alpha" / "capabilities.yaml", rep
        )

        self.assertTrue(ok)
        self.assertEqual(set(effective), set(base_caps))
        self.assertEqual(len(effective), len(base_caps))
        self.assertEqual(rep.errors, [])

        whole = validate.validate_pack(self.root)
        self.assertEqual(whole.counts["override_undeclared"], 0)
        self.assertEqual(whole.errors, [], whole.errors)


PRODUCT_SIGNALS_ALPHA = """\
version: 1
caps:
  - id: sig_alpha_private
    cap: alpha.private_exec
    scope: host
    match: 命令执行成功
    exclude: 未执行/执行失败
    fields: [summary, detail, evidence]
    evidence_required: false
"""


class LayeredProductTableTest(_TempPack):
    """R2b：分层下能力存在性检查必须用「该产品的有效词表」。"""

    def test_layered_uses_product_effective_table(self) -> None:
        """alpha 的私有能力被 alpha 自己的 entry 引用 → 合法，不报私有能力跨产品。"""
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("alpha/capabilities.yaml", OVERRIDE_PRIVATE)
        self.write("alpha/signals.yaml", PRODUCT_SIGNALS_ALPHA)
        self.write(
            "alpha/playbook.yaml",
            _playbook("alpha", "alpha.private_exec", "alpha_entry", "CVE-2020-0001"),
        )
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")

        rep = validate.validate_pack(self.root)

        self.assertFalse(
            [e for e in rep.errors if "不存在的能力" in e],
            rep.errors,
        )
        self.assertEqual(rep.counts["private_cap_shared"], 0, rep.errors)
        self.assertEqual(rep.counts["override_undeclared"], 0, rep.errors)

    def test_base_dir_separate_from_pack_root(self) -> None:
        """--base 指向别处的基线词表时，产品目录只带 playbook / vulns 也能校验。"""
        base = self.root / "baseline"
        _write(base, "capabilities.yaml", BASE_CAPS)
        _write(base, "signals.yaml", BASE_SIGNALS)
        pack = self.root / "pack"
        _write(pack, "alpha/playbook.yaml", _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"))
        _write(pack, "alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")

        self.assertEqual(validate.sniff_layout(pack), "layered")

        rep = validate.validate_pack(pack, base_root=base)

        self.assertEqual(rep.errors, [], rep.errors)
        self.assertEqual(rep.totals["caps"], 1)



# 双能力基线：用于「作废产品不该牵连别人」的用例
BASE_CAPS_TWO = """\
version: 1
capabilities:
  - id: net.tcp_open
    name: 端口开放
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_net_tcp_open
    grants: 端口探测结论
  - id: net.http_open
    name: HTTP 服务开放
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_net_http_open
    grants: HTTP 服务结论
"""

SIGNALS_CAPS_ONLY = """\
version: 1
caps:
  - id: sig_net_tcp_open
    cap: net.tcp_open
    scope: network
    match: 端口开放
    exclude: 未开放/不可达
    fields: [summary, detail, evidence]
    evidence_required: false
"""

OVERRIDE_HTTP_RENAMED = """\
version: 1
overrides:
  - id: net.http_open
    reason: 本产品把 HTTP 服务开放并入端口开放判定
capabilities:
  - id: net.http_open
    name: HTTP 服务开放（本产品口径）
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_net_http_open
    grants: HTTP 服务结论
"""

SIGNALS_TECH_NO_PRODUCT = """\
version: 1
techs:
  - name_patterns: ["alpha"]
    version_patterns: ['alpha (\d+\.\d+\.\d+)']
    grants:
      - cap: net.tcp_open
        scope: network
caps:
  - id: sig_net_tcp_open
    cap: net.tcp_open
    scope: network
    match: 端口开放
    exclude: 未开放/不可达
    fields: [summary, detail, evidence]
    evidence_required: false
"""

BASE_CAPS_CYCLE = """\
version: 1
capabilities:
  - id: a.one
    name: 甲
    category: network
    scopes: [network]
    implies: [b.two]
    granted_by: 判定规则：sig_a_one
    grants: 甲结论
  - id: b.two
    name: 乙
    category: network
    scopes: [network]
    implies: [a.one]
    granted_by: 判定规则：sig_b_two
    grants: 乙结论
"""


BASE_CAPS_ACYCLE = """\
version: 1
capabilities:
  - id: a.one
    name: 甲
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_a_one
    grants: 甲结论
  - id: b.two
    name: 乙
    category: network
    scopes: [network]
    implies: [a.one]
    granted_by: 判定规则：sig_b_two
    grants: 乙结论
"""

# 只在覆盖里给 a.one 加上 implies: [b.two] —— 与基线的 b.two -> a.one 组成新环
OVERRIDE_MAKES_CYCLE = """\
version: 1
overrides:
  - id: a.one
    reason: 本产品认为甲能力蕴含乙能力
capabilities:
  - id: a.one
    name: 甲
    category: network
    scopes: [network]
    implies: [b.two]
    granted_by: 判定规则：sig_a_one
    grants: 甲结论
"""


class FixRound1Test(_TempPack):
    """评审修复轮 1 的四个回归点。"""

    # --- I1：作废的产品不该把健康产品的覆盖判错 -------------------------
    def test_rejected_product_does_not_taint_others(self) -> None:
        """alpha 未声明漂移作废；beta 合法覆盖只被 alpha 引用的能力 → 不报影响面。"""
        self.write("capabilities.yaml", BASE_CAPS_TWO)
        self.write("signals.yaml", SIGNALS_CAPS_ONLY)
        # alpha：覆盖 net.tcp_open 但没在 overrides 里声明 → 整个 alpha 包作废
        self.write(
            "alpha/capabilities.yaml",
            OVERRIDE_TCP_RENAMED.replace(
                "overrides:\n  - id: net.tcp_open\n    reason: 本产品的端口开放口径不同\n",
                "",
            ),
        )
        self.write(
            "alpha/playbook.yaml",
            _playbook("alpha", "net.http_open", "alpha_entry", "CVE-2020-0001"),
        )
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")
        # beta：合法覆盖 net.http_open（只有 alpha 引用它）
        self.write("beta/capabilities.yaml", OVERRIDE_HTTP_RENAMED)
        self.write(
            "beta/playbook.yaml",
            _playbook("beta", "net.tcp_open", "beta_entry", "CVE-2020-0002"),
        )
        self.write("beta/vulns.jsonl", _vuln("beta", "CVE-2020-0002", "beta_entry") + "\n")

        rep = validate.validate_pack(self.root)

        self.assertEqual(rep.counts["override_undeclared"], 1, rep.errors)  # alpha 作废
        self.assertEqual(
            rep.counts["override_impact"],
            0,
            "作废的 alpha 不该再牵连 beta 的合法覆盖",
        )
        self.assertFalse(
            [e for e in rep.errors if "会影响产品" in e and "alpha" in e],
            rep.errors,
        )
        # beta 自己的合并是通过的：它的覆盖文件不该被报错
        self.assertFalse([e for e in rep.errors if "beta/capabilities.yaml" in e], rep.errors)

    # --- I2：分层模式的报错位置必须能定位到产品 -------------------------
    def test_error_locations_include_product_prefix(self) -> None:
        """两个产品各引用一个不存在的能力 → 两条报错的 where 各自带产品前缀。"""
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", SIGNALS_CAPS_ONLY)
        for product, cve in (("alpha", "CVE-2020-0001"), ("beta", "CVE-2020-0002")):
            self.write(
                f"{product}/playbook.yaml",
                _playbook(product, f"{product}.missing_cap", f"{product}_entry", cve),
            )
            self.write(
                f"{product}/vulns.jsonl",
                _vuln(product, cve, f"{product}_entry") + "\n",
            )

        rep = validate.validate_pack(self.root)

        missing = [e for e in rep.errors if "不存在的能力" in e]
        self.assertEqual(len(missing), 2, rep.errors)
        wheres = sorted(e.split(":", 1)[0] for e in missing)
        self.assertEqual(
            wheres,
            ["alpha/playbook.yaml#entries[0].requires.all_of[0]",
             "beta/playbook.yaml#entries[0].requires.all_of[0]"],
        )

    # --- I3：基线 implies 环只报一次 -----------------------------------
    def test_baseline_implies_cycle_reported_once(self) -> None:
        """根 capabilities.yaml 有环 → 分层模式只报一条，不能翻倍。"""
        self.write("capabilities.yaml", BASE_CAPS_CYCLE)
        self.write("signals.yaml", SIGNALS_CAPS_ONLY)
        self.write("alpha/playbook.yaml", _playbook("alpha", "a.one", "alpha_entry", "CVE-2020-0001"))
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")

        rep = validate.validate_pack(self.root)

        cycles = [e for e in rep.errors if "implies 存在环" in e]
        self.assertEqual(len(cycles), 1, rep.errors)

    # --- I4：产品级 signals 的 tech 省略 product 时回落到所属产品 --------
    def test_tech_without_product_defaults_to_owner(self) -> None:
        """alpha/signals.yaml 的 tech 没写 product → 合法，且其 grants 计入影响面。"""
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", SIGNALS_CAPS_ONLY)
        self.write("alpha/signals.yaml", SIGNALS_TECH_NO_PRODUCT)
        self.write("alpha/playbook.yaml", _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"))
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")
        self.write("beta/capabilities.yaml", OVERRIDE_TCP_RENAMED)
        self.write("beta/playbook.yaml", _playbook("beta", "net.tcp_open", "beta_entry", "CVE-2020-0002"))
        self.write("beta/vulns.jsonl", _vuln("beta", "CVE-2020-0002", "beta_entry") + "\n")

        rep = validate.validate_pack(self.root)

        self.assertFalse([e for e in rep.errors if "缺少 product" in e], rep.errors)
        self.assertEqual(
            rep.counts["override_impact"],
            1,
            "tech 省略 product 时归属到 alpha，影响面必须有 alpha",
        )

    # --- I3 反面：覆盖引入的新环必须照报（不能因为节点属于基线就漏）---------
    def test_override_introduced_cycle_still_reported(self) -> None:
        """基线无环；覆盖给 a.one 加上 implies: [b.two] 造出新环 → 必须报一条。"""
        self.write("capabilities.yaml", BASE_CAPS_ACYCLE)
        self.write("signals.yaml", SIGNALS_CAPS_ONLY)
        self.write("alpha/capabilities.yaml", OVERRIDE_MAKES_CYCLE)
        self.write("alpha/playbook.yaml", _playbook("alpha", "a.one", "alpha_entry", "CVE-2020-0001"))
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")

        rep = validate.validate_pack(self.root)

        cycles = [e for e in rep.errors if "implies 存在环" in e]
        self.assertEqual(len(cycles), 1, rep.errors)
        self.assertIn("a.one", cycles[0])
        self.assertIn("b.two", cycles[0])


# =====================================================================
# 检查 27/28/29：覆盖文件内部结构、跨产品口径冲突、技术规则越界声明
#
# 这三项都是「同一个 id 只能有一个定义」的门禁：加载器（Go）对它们要么容忍、
# 要么丢弃并跳过整个产品包，校验器必须在作者采纳之前就红。
# =====================================================================

# beta 对 net.tcp_open 的口径与 alpha（OVERRIDE_TCP_RENAMED_ALLOWED）不同。
OVERRIDE_TCP_RENAMED_BETA = """\
version: 1
overrides:
  - id: net.tcp_open
    reason: beta 的端口开放口径不同，且已确认会影响 alpha
    allow_cross_product: true
capabilities:
  - id: net.tcp_open
    name: 端口开放（beta 口径）
    category: network
    scopes: [network]
    implies: []
    granted_by: 判定规则：sig_net_tcp_open
    grants: 端口探测结论
"""

# 产品目录里的 signals.yaml 写了**别的产品**的 tech，且故意不写 name_patterns：
# 越界声明必须排在 name_patterns 之前报出来，不能被「缺少 name_patterns」掩盖。
SIGNALS_TECH_FOREIGN = """\
version: 1
techs:
  - product: beta
    grants:
      - cap: net.tcp_open
        scope: network
"""

# 同一个 tech，product 写成本产品（合法对照）。
SIGNALS_TECH_OWN = """\
version: 1
techs:
  - product: alpha
    name_patterns: ["alpha-extra"]
    grants:
      - cap: net.tcp_open
        scope: network
"""


class OverrideFileStructureTest(unittest.TestCase):
    """检查 27：同一个覆盖文件里重复写同一个 id。"""

    def setUp(self) -> None:
        self.rep = validate.Report()
        self.base = {"net.tcp_open": _cap("net.tcp_open", "端口开放")}

    def test_duplicate_ids_in_one_override_file_rejected(self) -> None:
        """同一个 id 出现两次 → 一条 error + 该产品包被拒绝。"""
        over = {
            "capabilities": [
                _cap("alpha.dup", "第一次"),
                _cap("alpha.dup", "第二次"),
            ]
        }

        effective, ok = validate.merge_capabilities(self.base, "alpha", over, self.rep)

        self.assertFalse(ok, "重复 id 必须让该产品包被拒绝")
        self.assertEqual(len(self.rep.errors), 1, self.rep.errors)
        self.assertIn("出现了多次", self.rep.errors[0])
        self.assertIn("alpha.dup", self.rep.errors[0])
        self.assertEqual(self.rep.counts["override_malformed"], 1)
        self.assertEqual(effective, {})

    def test_distinct_private_ids_pass(self) -> None:
        """不同 id 的多条私有能力：照常放行（别把门守成见多就红）。"""
        over = {
            "capabilities": [
                _cap("alpha.one", "一"),
                _cap("alpha.two", "二"),
            ]
        }

        effective, ok = validate.merge_capabilities(self.base, "alpha", over, self.rep)

        self.assertTrue(ok, self.rep.errors)
        self.assertEqual(self.rep.counts["override_malformed"], 0)
        self.assertIn("alpha.one", effective)
        self.assertIn("alpha.two", effective)


class CrossProductConflictTest(_TempPack):
    """检查 28：同一 id 被两个产品改成不同内容。"""

    def _build(self, alpha_over: str, beta_over: str) -> Path:
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("alpha/capabilities.yaml", alpha_over)
        self.write(
            "alpha/playbook.yaml",
            _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"),
        )
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")
        self.write("beta/capabilities.yaml", beta_over)
        self.write(
            "beta/playbook.yaml",
            _playbook("beta", "net.tcp_open", "beta_entry", "CVE-2020-0002"),
        )
        self.write("beta/vulns.jsonl", _vuln("beta", "CVE-2020-0002", "beta_entry") + "\n")
        return self.root

    def test_conflicting_content_in_two_products_rejected(self) -> None:
        """两个产品把 net.tcp_open 改成不同内容 → 每个产品各一条 error。"""
        root = self._build(OVERRIDE_TCP_RENAMED_ALLOWED, OVERRIDE_TCP_RENAMED_BETA)

        rep = validate.validate_pack(root)

        self.assertEqual(rep.counts["override_cross_product"], 2, rep.errors)
        self.assertTrue(
            any(e.startswith("alpha/capabilities.yaml#net.tcp_open") for e in rep.errors),
            rep.errors,
        )
        self.assertTrue(
            any(e.startswith("beta/capabilities.yaml#net.tcp_open") for e in rep.errors),
            rep.errors,
        )
        # allow_cross_product 只豁免检查 23，不能豁免口径冲突
        self.assertTrue(
            any("allow_cross_product 也不能豁免" in e for e in rep.errors),
            rep.errors,
        )
        self.assertEqual(rep.counts["override_impact"], 0, "影响面已声明放行，不应再报")

    def test_identical_override_in_two_products_allowed(self) -> None:
        """两个产品改成完全相同的内容 → 没有二义性，不报。"""
        root = self._build(OVERRIDE_TCP_RENAMED_ALLOWED, OVERRIDE_TCP_RENAMED_ALLOWED)

        rep = validate.validate_pack(root)

        self.assertEqual(rep.counts["override_cross_product"], 0, rep.errors)
        self.assertEqual(rep.errors, [])

    def test_single_product_override_not_a_conflict(self) -> None:
        """只有一个产品改基线条目 → 不算跨产品冲突（检查 23 已放行）。"""
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("alpha/capabilities.yaml", OVERRIDE_TCP_RENAMED_ALLOWED)
        self.write(
            "alpha/playbook.yaml",
            _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"),
        )
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")

        rep = validate.validate_pack(self.root)

        self.assertEqual(rep.counts["override_cross_product"], 0, rep.errors)


class ForeignTechRuleTest(_TempPack):
    """检查 29：产品目录的 signals.yaml 写了别的产品的 tech。"""

    def _build(self, product_signals: str) -> Path:
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("alpha/signals.yaml", product_signals)
        self.write(
            "alpha/playbook.yaml",
            _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"),
        )
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")
        return self.root

    def test_foreign_product_tech_rejected(self) -> None:
        """alpha/signals.yaml 里写 product: beta → error，且不被 name_patterns 掩盖。"""
        root = self._build(SIGNALS_TECH_FOREIGN)

        rep = validate.validate_pack(root)

        sig_errors = [e for e in rep.errors if "signals.yaml" in e]
        self.assertEqual(len(sig_errors), 1, rep.errors)
        self.assertIn("tech 只能由属主产品自己覆盖", sig_errors[0])
        self.assertIn("beta", sig_errors[0])
        self.assertNotIn(
            "name_patterns",
            sig_errors[0],
            "越界声明必须排在字段检查之前，否则真错因被掩盖（fixture 18b 的历史坑）",
        )
        self.assertEqual(rep.counts["override_undeclared"], 1)

    def test_own_product_tech_accepted(self) -> None:
        """product 写成本产品 → 合法，不报越界。"""
        root = self._build(SIGNALS_TECH_OWN)

        rep = validate.validate_pack(root)

        self.assertFalse(
            [e for e in rep.errors if "tech 只能由属主产品自己覆盖" in e], rep.errors
        )
        self.assertEqual(rep.counts["override_undeclared"], 0, rep.errors)


class SignalOverrideDeclarationTest(_TempPack):
    """检查 22 的 signals 侧：overrides 声明了却没有对应的 caps 条目。

    Go 侧 surface/packsignal.go 的 mergeSignalOverrides 会把「声明了却没条目」
    报成 override_undeclared（并因此判废该产品包）。早先 Python 侧完全没读
    signals.yaml 的 overrides，于是同一个包在 Go 眼里 2 条问题、在 Python 眼里
    1 条 —— fixture 18b 上暴露出来的口径分歧。

    这里把两侧钉在同一口径上：声明必须与 caps 条目一一对应。
    """

    # 产品自己的 signals.yaml：声明了 t_probe，但 caps 里没有这条 ⇒ 悬空声明。
    DANGLING = """\
version: 1
overrides:
  - id: t_probe
    reason: 探针
techs:
  - id: t_alpha
    product: alpha
    name_patterns: ["alpha"]
    version_patterns: ['alpha (\\d+\\.\\d+\\.\\d+)']
    grants:
      - cap: net.tcp_open
        scope: network
caps:
  - id: sig_net_tcp_open
    cap: net.tcp_open
    scope: network
    match: 端口开放
    exclude: 未开放/不可达
    fields: [summary, detail, evidence]
    evidence_required: false
"""

    # fixture 18b 的原样：越界 tech（另一个产品）＋ 由它造成的悬空声明。
    # Go 侧这两条都会报（2 条 issue），Python 侧必须同样是 2 条。
    FOREIGN_PLUS_DANGLING = """\
version: 1
overrides:
  - id: t_probe
    reason: 探针
techs:
  - id: t_probe
    product: log4j2
    name: 探针技术
    grants:
      - cap: net.tcp_open
"""

    def _build(self, product_signals: str) -> Path:
        self.write("capabilities.yaml", BASE_CAPS)
        self.write("signals.yaml", BASE_SIGNALS)
        self.write("alpha/signals.yaml", product_signals)
        self.write(
            "alpha/playbook.yaml",
            _playbook("alpha", "net.tcp_open", "alpha_entry", "CVE-2020-0001"),
        )
        self.write("alpha/vulns.jsonl", _vuln("alpha", "CVE-2020-0001", "alpha_entry") + "\n")
        return self.root

    def test_dangling_declaration_is_error(self) -> None:
        """声明了 t_probe 却没写这条规则 ⇒ 必须报错，并点名 t_probe。"""
        root = self._build(self.DANGLING)

        rep = validate.validate_pack(root)

        dangling = [e for e in rep.errors if "t_probe" in e]
        self.assertEqual(len(dangling), 1, rep.errors)
        self.assertIn("overrides 声明了 t_probe", dangling[0])
        self.assertIn("没有该条目", dangling[0])
        self.assertEqual(rep.counts["override_undeclared"], 1, rep.errors)

    def test_matching_declaration_is_clean(self) -> None:
        """声明与 caps 条目一一对应 ⇒ 不报这条。"""
        root = self._build(
            """\
version: 1
overrides:
  - id: sig_net_tcp_open
    reason: 覆盖这条判定规则
techs:
  - id: t_alpha
    product: alpha
    name_patterns: ["alpha"]
    grants:
      - cap: net.tcp_open
        scope: network
caps:
  - id: sig_net_tcp_open
    cap: net.tcp_open
    scope: network
    match: 端口开放
    exclude: 未开放/不可达
    fields: [summary, detail, evidence]
    evidence_required: false
"""
        )

        rep = validate.validate_pack(root)

        self.assertFalse([e for e in rep.errors if "t_probe" in e], rep.errors)
        self.assertFalse(
            [e for e in rep.errors if "但 signals.yaml 里没有该条目" in e], rep.errors
        )

    def test_base_signals_overrides_not_treated_as_declaration(self) -> None:
        """基线 signals.yaml 里的 overrides 不是「产品覆盖声明」，不许因此报错。

        Go 侧对基线根本不跑 mergeSignalOverrides（那个函数只处理产品覆盖文件），
        Python 侧若在这里也查，两边就会因为同一个包红成不同的样子。
        """
        root = self._build(self.DANGLING)
        self.write(
            "signals.yaml",
            BASE_SIGNALS
            + """\
overrides:
  - id: sig_base_thing
    reason: 基线里的声明不是产品覆盖声明
""",
        )

        rep = validate.validate_pack(root)

        self.assertFalse(
            [e for e in rep.errors if "sig_base_thing" in e], rep.errors
        )


if __name__ == "__main__":
    unittest.main()
