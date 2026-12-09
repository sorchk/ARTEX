"""Go 与 Python 校验器的口径对齐测试（共享期望清单）。

期望清单在 `tests/data/*_expected.json`，Go 侧的 `surface/packparity_test.go`
读同一份文件。两个引擎各认一半责任：谁改了口径、或者两个引擎对同一个夹具
给出不同结论，都有一边会红。口径说明见 knowledge/vuln/CHECKS.md §13。
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import validate  # noqa: E402  （路径插入之后再导入）

DATA_DIR = Path(__file__).resolve().parent / "data"


class ParityWithGoTest(unittest.TestCase):
    """按共享期望清单核对 Python 校验器的结论。"""

    def _cases(self) -> list[dict]:
        oracle = DATA_DIR / "18b_expected.json"
        doc = json.loads(oracle.read_text(encoding="utf-8"))
        cases = doc.get("cases") or []
        self.assertTrue(cases, f"期望清单 {oracle} 里一个用例都没有")
        return cases

    def test_expected_issues_are_reported(self) -> None:
        for case in self._cases():
            with self.subTest(case=case["name"]):
                pack = DATA_DIR / case["dir"]
                report = validate.validate_pack(pack, base_root=pack, layout="auto")
                for want in case["issues"]:
                    product = want["product"]
                    needle = want["message_contains"]
                    hits = [
                        e
                        for e in report.errors
                        if needle in e and (not product or f"{product}/" in e)
                    ]
                    self.assertEqual(
                        1,
                        len(hits),
                        f"期望恰好 1 条含 {needle!r} 的错误，实得 {len(hits)} 条：{hits}",
                    )

    def test_kind_totals_match(self) -> None:
        for case in self._cases():
            with self.subTest(case=case["name"]):
                pack = DATA_DIR / case["dir"]
                report = validate.validate_pack(pack, base_root=pack, layout="auto")
                for kind, total in (case.get("kind_totals") or {}).items():
                    self.assertEqual(
                        total,
                        report.counts.get(kind, 0),
                        f"kind={kind} 的命中数应为 {total}",
                    )


if __name__ == "__main__":
    unittest.main()
