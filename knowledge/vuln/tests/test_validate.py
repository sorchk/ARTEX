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



if __name__ == "__main__":
    unittest.main()
