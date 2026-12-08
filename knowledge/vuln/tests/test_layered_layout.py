"""分层布局的容器目录白名单与产品身份纪律（Task 6 修复轮 R2）。

两件事被钉在这里：

  1. **容器目录不是产品**：`playbooks/` `vulns/` `tests/` `examples/`
     `__pycache__/` 是知识包里放容器的目录，不是产品目录。校验器的布局嗅探与
     产品目录枚举都必须跳过它们——否则容器目录里的 playbook.yaml 会把老布局包
     翻成分层布局，老布局的 `playbooks/*.yaml` 全部不可见（静默丢包）。
     Go 侧（`surface/packlayer.go` 的 `packContainerDirs`）与 Python 侧是两份
     独立实现，名单内容必须一致，所以这里直接读 Go 源码做交叉校验。
  2. **产品身份只有一个口径**：分层布局里产品身份 = 产品目录名。playbook 的
     `product` 字段必须与目录名完全一致（大小写敏感、不归一化），不一致必须
     显式报错，不许静默按 playbook 字段归属性。
"""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import validate  # noqa: E402  （路径插入之后再导入）

PACK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
GO_PACKLAYER = REPO_ROOT / "surface" / "packlayer.go"

# 夹具用的基线直接取仓库里的真基线（capabilities.yaml / signals.yaml），
# 免得在测试里维护一份会漂移的副本。
BASE_CAPS = (PACK_ROOT / "capabilities.yaml").read_text(encoding="utf-8")
BASE_SIGNALS = (PACK_ROOT / "signals.yaml").read_text(encoding="utf-8")

# 一个合法的最小利用面：版本区间、探测、判定标准齐全，引用真实词表里的能力。
PLAYBOOK_ALPHA = """\
product: alpha
entries:
  - entry: alpha-1
    name: A1 临时利用面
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
"""

# 容器目录里的 playbook.yaml：产品目录之外的 playbook，不是产品。
STUB_PLAYBOOK = """\
product: stub
entries: []
"""


def _write(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def _base(root: Path) -> None:
    _write(root / "capabilities.yaml", BASE_CAPS)
    _write(root / "signals.yaml", BASE_SIGNALS)


class ContainerDirWhitelistTest(unittest.TestCase):
    """容器目录白名单：Go 与 Python 两份实现必须一致。"""

    def test_go_and_python_container_dir_lists_match(self):
        self.assertTrue(GO_PACKLAYER.exists(), f"找不到 Go 侧容器目录白名单：{GO_PACKLAYER}")
        src = GO_PACKLAYER.read_text(encoding="utf-8")
        block = re.search(r"var packContainerDirs = map\[string\]bool\{(.*?)\n\}", src, re.S)
        self.assertIsNotNone(block, "Go 侧找不到 packContainerDirs 白名单定义")
        go_dirs = set(re.findall(r'"([^"]+)"\s*:', block.group(1)))
        self.assertTrue(go_dirs, "Go 侧容器目录白名单解析为空")
        self.assertEqual(
            go_dirs,
            set(validate.PACK_CONTAINER_DIRS),
            "Go 与 Python 的容器目录白名单不一致（两份实现必须同名同内容）",
        )

    def test_python_whitelist_covers_the_known_containers(self):
        for name in ("playbooks", "vulns", "tests", "examples", "__pycache__"):
            self.assertIn(name, validate.PACK_CONTAINER_DIRS)
            self.assertTrue(validate.is_pack_container_dir(name))


class LegacyLayoutSniffTest(unittest.TestCase):
    """老布局包：容器目录里的 playbook.yaml 不能把布局翻成分层。"""

    def test_legacy_pack_with_container_playbook_is_still_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _base(root)
            _write(root / "playbooks" / "alpha.yaml", PLAYBOOK_ALPHA)
            # 容器目录里的 playbook.yaml：曾经把老布局包翻成分层布局，
            # 于是老布局的 playbooks/*.yaml 全部不可见（静默丢包）。
            _write(root / "tests" / "playbook.yaml", STUB_PLAYBOOK)

            self.assertEqual(
                "legacy",
                validate.sniff_layout(root),
                "容器目录里的 playbook.yaml 不该翻转布局判定",
            )
            rep = validate.validate_pack(root, base_root=root, layout="auto")
            self.assertEqual(
                1,
                rep.totals.get("entries"),
                f"老布局的利用面必须可见（曾被静默丢弃）:\n{rep.errors}\n{rep.warnings}",
            )
            self.assertEqual(1, rep.totals.get("playbooks"))


class LayeredProductDirTest(unittest.TestCase):
    """分层布局：容器目录不是产品。"""

    def test_layered_pack_ignores_container_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _base(root)
            _write(root / "alpha" / "playbook.yaml", PLAYBOOK_ALPHA)
            _write(root / "tests" / "playbook.yaml", STUB_PLAYBOOK)
            _write(root / "examples" / "playbook.yaml", STUB_PLAYBOOK)

            self.assertEqual("layered", validate.sniff_layout(root))
            self.assertEqual(
                ["alpha"],
                validate._product_dirs(root),
                "容器目录（tests/ examples/）不是产品目录",
            )
            rep = validate.validate_pack(root, base_root=root, layout="auto")
            self.assertEqual(1, rep.totals.get("playbooks"))
            self.assertEqual(1, rep.totals.get("entries"))


class ProductIdentityTest(unittest.TestCase):
    """「目录名 == playbook 的 product 字段」必须被显式校验。"""

    def test_product_field_must_equal_dir_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _base(root)
            _write(
                root / "alpha" / "playbook.yaml",
                PLAYBOOK_ALPHA.replace("product: alpha", "product: Alpha"),
            )

            rep = validate.validate_pack(root, base_root=root, layout="auto")
            self.assertTrue(
                any("不一致" in e for e in rep.errors),
                f"目录名与 product 字段不一致必须报错，实际 errors={rep.errors}",
            )

    def test_matching_product_field_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _base(root)
            _write(root / "alpha" / "playbook.yaml", PLAYBOOK_ALPHA)

            rep = validate.validate_pack(root, base_root=root, layout="auto")
            self.assertEqual(
                [],
                [e for e in rep.errors if "不一致" in e],
                f"一致时不该报错，实际 errors={rep.errors}",
            )


if __name__ == "__main__":
    unittest.main()
