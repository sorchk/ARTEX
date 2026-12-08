"""检查 26：entry 证据字段（sources）。

口径见 knowledge/vuln/CHECKS.md §15。

本文件守住三件事：

  1. **规则本身**：url 非空、kind 在白名单内、fetched_at 可解析为 ISO8601 都是
     error；缺 `verified: true` 只告警（待核），不报错。
  2. **迁移期口径**：**完全没有 sources 键**的存量 entry 只告警不报错 ——
     分层基线包里 25 条存量 entry 都没有 sources（那是 Go 侧刚加的字段），
     若判 error 会把基线包判为不合法。
  3. **作用域**：检查 26 只在分层布局下运行；老布局（`playbooks/*.yaml`）不受影响，
     老布局输出必须与引入分层支持之前逐字节一致（R2c）。

夹具是自带的最小分层包，不读仓库里的真实知识包数据 —— 只有最后一个用例
（基线包不回归）会去读真实数据。
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import validate  # noqa: E402  （路径插入之后再导入）

PACK_ROOT = Path(__file__).resolve().parents[1]

# 一条最小能力词表：只留够用的两条规则，够跑通 14–21 又不制造噪声。
BASE_CAPS = """\
version: 1
capabilities:
  - id: info.banner
    name: 横幅信息
    category: info
    scopes: [asset]
    implies: []
    granted_by: 判定规则：sig_demo_banner
    grants: 横幅结论
"""

BASE_SIGNALS = """\
version: 1
techs:
  - product: alpha
    name_patterns: ["alpha"]
    version_patterns: ['alpha (\\d+\\.\\d+\\.\\d+)']
    grants:
      - cap: info.banner
        scope: asset
caps:
  - id: sig_demo_banner
    cap: info.banner
    scope: asset
    match: 响应含 alpha 标识
    exclude: 未含 alpha 标识
    fields: [summary, detail, evidence]
    evidence_required: false
"""

# 一条合法的最小利用面；sources 段由用例拼进去。
PLAYBOOK_TEMPLATE = """\
product: alpha
entries:
  - entry: alpha-1
    name: 演示用利用面
    surface: info_leak
    requires:
      all_of: []
      any_of:
        - [{cap: info.banner, scope: asset}]
      none_of: []
      version:
        product: alpha
        ranges: [">=1.0.0"]
    detect:
      - "响应头里有 alpha 标识"
    probe:
      - id: p1
        title: 确认 alpha 标识
        action: "抓 HTTP 响应头"
        expect: "看到 alpha 标识"
    success_criteria:
      - "响应头含 alpha 标识"
    grants: []
@@SOURCES@@"""

# 一条完整合法的证据：url + kind + fetched_at + verified。
GOOD_SOURCE = """\
    sources:
      - url: "https://example.com/advisory"
        fetched_at: "2026-01-15"
        kind: vendor_advisory
        verified: true
"""


def _write(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


class _TempLayeredPack(unittest.TestCase):
    """带一个临时目录的测试基类：铺一份最小分层知识包。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write_pack(self, sources: str) -> None:
        """铺一份分层包；sources 是 playbook 里 sources 段的原文（空串＝不写该段）。"""
        _write(self.root / "capabilities.yaml", BASE_CAPS)
        _write(self.root / "signals.yaml", BASE_SIGNALS)
        _write(
            self.root / "alpha" / "playbook.yaml",
            PLAYBOOK_TEMPLATE.replace("@@SOURCES@@", sources),
        )

    def validate(self, layout: str = "auto"):
        return validate.validate_pack(self.root, base_root=self.root, layout=layout)

    def evidence_errors(self, rep) -> list[str]:
        """只挑检查 26 相关的 error（别的检查的噪声不算）。"""
        return [e for e in rep.errors if "sources" in e or "证据" in e]

    def evidence_warnings(self, rep) -> list[str]:
        return [w for w in rep.warnings if "sources" in w or "证据" in w or "待核" in w]


class Check26CountsTest(unittest.TestCase):
    """counts 必须有 missing_evidence 这个键（服务端/数据侧按它核对修到哪一步）。"""

    def test_counts_key_registered(self) -> None:
        self.assertIn("missing_evidence", validate.Report().counts)


class Check26ValidSourcesTest(_TempLayeredPack):
    """合法证据：既不报错也不告警。"""

    def test_valid_sources_pass(self) -> None:
        self.write_pack(GOOD_SOURCE)

        rep = self.validate()

        self.assertEqual([], self.evidence_errors(rep), rep.errors)
        self.assertEqual([], self.evidence_warnings(rep), rep.warnings)
        self.assertEqual(0, rep.counts["missing_evidence"])

    def test_source_may_be_unverified_and_still_pass(self) -> None:
        """verified: false 是「待核」，只告警不报错。"""
        self.write_pack(
            '    sources:\n'
            '      - url: "https://example.com/advisory"\n'
            '        fetched_at: "2026-01-15"\n'
            '        kind: vendor_advisory\n'
            '        verified: false\n'
        )

        rep = self.validate()

        self.assertEqual([], self.evidence_errors(rep), rep.errors)
        self.assertEqual(1, len(self.evidence_warnings(rep)), rep.warnings)
        self.assertTrue(
            any("待核" in w for w in self.evidence_warnings(rep)),
            rep.warnings,
        )


class Check26MissingEvidenceTest(_TempLayeredPack):
    """迁移期口径：存量 entry 没有 sources 键 ⇒ 只告警，不报错。"""

    def test_entry_without_sources_is_warning_not_error(self) -> None:
        self.write_pack("")

        rep = self.validate()

        self.assertEqual([], self.evidence_errors(rep), rep.errors)
        self.assertEqual(1, len(self.evidence_warnings(rep)), rep.warnings)
        self.assertTrue(
            any("证据" in w for w in self.evidence_warnings(rep)),
            rep.warnings,
        )
        self.assertEqual(1, rep.counts["missing_evidence"])

    def test_empty_sources_list_is_error(self) -> None:
        """声明了 sources 却一条都没有 ⇒ 硬错误（已声明就不能是空的）。"""
        self.write_pack("    sources: []\n")

        rep = self.validate()

        self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)
        self.assertTrue(
            any("sources" in e for e in self.evidence_errors(rep)),
            rep.errors,
        )
        self.assertEqual(1, rep.counts["missing_evidence"])

    def test_sources_must_be_a_list(self) -> None:
        self.write_pack('    sources: "https://example.com/advisory"\n')

        rep = self.validate()

        self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)
        self.assertEqual(1, rep.counts["missing_evidence"])


class Check26SourceFieldsTest(_TempLayeredPack):
    """每条 source 的字段规则：url 非空、kind 白名单、fetched_at 可解析。"""

    def test_source_without_url_is_error(self) -> None:
        self.write_pack(
            "    sources:\n"
            "      - fetched_at: \"2026-01-15\"\n"
            "        kind: vendor_advisory\n"
            "        verified: true\n"
        )

        rep = self.validate()

        self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)
        self.assertTrue(any("url" in e for e in self.evidence_errors(rep)), rep.errors)
        self.assertEqual(1, rep.counts["missing_evidence"])

    def test_source_with_blank_url_is_error(self) -> None:
        self.write_pack(
            "    sources:\n"
            "      - url: \"   \"\n"
            "        fetched_at: \"2026-01-15\"\n"
            "        kind: vendor_advisory\n"
            "        verified: true\n"
        )

        rep = self.validate()

        self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)
        self.assertEqual(1, rep.counts["missing_evidence"])

    def test_source_with_unknown_kind_is_error(self) -> None:
        self.write_pack(
            "    sources:\n"
            "      - url: \"https://example.com/advisory\"\n"
            "        fetched_at: \"2026-01-15\"\n"
            "        kind: 论坛帖子\n"
            "        verified: true\n"
        )

        rep = self.validate()

        self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)
        self.assertTrue(any("kind" in e for e in self.evidence_errors(rep)), rep.errors)
        self.assertEqual(1, rep.counts["missing_evidence"])

    def test_source_with_unparsable_fetched_at_is_error(self) -> None:
        self.write_pack(
            "    sources:\n"
            "      - url: \"https://example.com/advisory\"\n"
            "        fetched_at: \"2026/01/15\"\n"
            "        kind: vendor_advisory\n"
            "        verified: true\n"
        )

        rep = self.validate()

        self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)
        self.assertTrue(
            any("fetched_at" in e for e in self.evidence_errors(rep)), rep.errors
        )
        self.assertEqual(1, rep.counts["missing_evidence"])

    def test_source_not_a_mapping_is_error(self) -> None:
        self.write_pack('    sources:\n      - "https://example.com/advisory"\n')

        rep = self.validate()

        self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)
        self.assertEqual(1, rep.counts["missing_evidence"])

    def test_all_four_source_kinds_are_accepted(self) -> None:
        for kind in ("vendor_advisory", "cve_db", "blog", "poc_repo"):
            with self.subTest(kind=kind):
                self.setUp()
                self.write_pack(
                    "    sources:\n"
                    "      - url: \"https://example.com/x\"\n"
                    "        fetched_at: \"2026-01-15\"\n"
                    f"        kind: {kind}\n"
                    "        verified: true\n"
                )

                rep = self.validate()

                self.assertEqual([], self.evidence_errors(rep), rep.errors)

    def test_iso8601_variants_are_accepted(self) -> None:
        for stamp in (
            "2026-01-15",
            "2026-01-15T10:00:00Z",
            "2026-01-15T10:00:00+08:00",
            "2026-01-15T10:00:00.123Z",
        ):
            with self.subTest(stamp=stamp):
                self.setUp()
                self.write_pack(
                    "    sources:\n"
                    "      - url: \"https://example.com/x\"\n"
                    f"        fetched_at: \"{stamp}\"\n"
                    "        kind: blog\n"
                    "        verified: true\n"
                )

                rep = self.validate()

                self.assertEqual([], self.evidence_errors(rep), rep.errors)

    def test_non_iso8601_dates_are_rejected(self) -> None:
        for stamp in ("2026/01/15", "2026-13-45", "昨天", "20260115", ""):
            with self.subTest(stamp=stamp):
                self.setUp()
                self.write_pack(
                    "    sources:\n"
                    "      - url: \"https://example.com/x\"\n"
                    f"        fetched_at: \"{stamp}\"\n"
                    "        kind: blog\n"
                    "        verified: true\n"
                )

                rep = self.validate()

                self.assertEqual(1, len(self.evidence_errors(rep)), rep.errors)


class Check26ScopeTest(_TempLayeredPack):
    """作用域：检查 26 只在分层布局下运行，老布局不受影响（R2c）。"""

    def test_legacy_layout_entries_are_not_checked(self) -> None:
        _write(self.root / "capabilities.yaml", BASE_CAPS)
        _write(self.root / "signals.yaml", BASE_SIGNALS)
        _write(
            self.root / "playbooks" / "alpha.yaml",
            PLAYBOOK_TEMPLATE.replace("@@SOURCES@@", ""),
        )

        self.assertEqual("legacy", validate.sniff_layout(self.root))

        rep = self.validate(layout="legacy")

        self.assertEqual(0, rep.counts["missing_evidence"])
        self.assertEqual([], self.evidence_errors(rep), rep.errors)
        self.assertEqual([], self.evidence_warnings(rep), rep.warnings)


class Check26BaselinePackTest(unittest.TestCase):
    """基线包不能被检查 26 判为不合法（否则整包校验失去意义）。"""

    def test_repo_pack_has_no_errors(self) -> None:
        rep = validate.validate_pack(PACK_ROOT, base_root=PACK_ROOT, layout="auto")

        self.assertEqual([], rep.errors, rep.errors)

    def test_repo_pack_entry_count_matches_missing_evidence(self) -> None:
        """计数＝包里「没有 sources 键的 entry 条数」（存量 entry 都还没有这个字段）。"""
        rep = validate.validate_pack(PACK_ROOT, base_root=PACK_ROOT, layout="auto")

        import yaml

        without = 0
        for pb_path in sorted(PACK_ROOT.glob("*/playbook.yaml")):
            data = yaml.safe_load(pb_path.read_text(encoding="utf-8")) or {}
            for entry in data.get("entries") or []:
                if isinstance(entry, dict) and "sources" not in entry:
                    without += 1

        self.assertGreater(without, 0, "基线包里应当仍有没写 sources 的存量 entry")
        self.assertEqual(without, rep.counts["missing_evidence"])


if __name__ == "__main__":
    unittest.main()
