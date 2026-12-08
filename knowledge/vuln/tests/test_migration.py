"""知识包目录迁移（老布局 → 分层布局）的等价性与幂等性测试。

任务书：.superpowers/sdd/PLAN-A-backend/task-6-brief.md Step 1。

两件事：
  1. test_migrated_layout_loads_same_data —— 把分层布局在临时目录里还原成
     老布局视图，断言两边的 entry id 集合、CVE 集合、基线能力 id 集合、
     signal id 集合完全相等（数据零丢失）。
  2. test_migration_script_is_idempotent —— 迁移脚本跑两次，第二次输出
     「跳过」且目录结构不变。

路径不写死：包根由本文件位置推出（knowledge/vuln/tests/test_migration.py →
包根是 knowledge/vuln，仓库根是它上面三层）。
"""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

# knowledge/vuln/tests/test_migration.py
#   parents[0] = tests
#   parents[1] = knowledge/vuln   ← 包根
#   parents[2] = knowledge
#   parents[3] = 仓库根
PACK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
MIGRATE_SCRIPT = REPO_ROOT / "scripts" / "migrate_knowledge_layout.sh"

# 迁移前后必须守住的条目数（数据零丢失的硬指标）：
#   利用面：bladex 19 + h2 3 + log4j2 3 = 25
#   CVE：bladex 18 + sample 9 = 27
EXPECTED_ENTRIES = 25
EXPECTED_CVES = 27


def _read_yaml(path):
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def _product_dirs(root):
    """分层布局下的产品目录名（含 playbook.yaml 的一级子目录）。"""
    return sorted(
        p.name
        for p in root.iterdir()
        if p.is_dir() and not p.name.startswith(".") and (p / "playbook.yaml").exists()
    )


def _collect(root, layered):
    """读一个知识包目录，返回 entry/CVE/能力/信号 的 id 集合。

    layered=True 按分层布局读，layered=False 按老布局读。两种布局用同一套
    「读出来是什么」的规则，但产品归属的取法不同：分层布局用目录名，老布局
    用 playbook 里的 product 字段——两者相等才说明映射规则没被破坏。
    """
    entries = set()
    entry_products = set()
    cves = set()
    caps = set()
    sigs = set()

    for cap in _read_yaml(root / "capabilities.yaml").get("capabilities") or []:
        if cap.get("id"):
            caps.add(str(cap["id"]))
    for sig in _read_yaml(root / "signals.yaml").get("caps") or []:
        if sig.get("id"):
            sigs.add(str(sig["id"]))

    if layered:
        playbooks = []
        for name in _product_dirs(root):
            playbooks.append((name, root / name / "playbook.yaml"))
        vuln_files = [
            root / name / "vulns.jsonl"
            for name in _product_dirs(root)
            if (root / name / "vulns.jsonl").exists()
        ]
    else:
        playbooks = []
        for path in sorted((root / "playbooks").glob("*.yaml")):
            playbooks.append((None, path))
        vuln_files = sorted((root / "vulns").glob("*.jsonl"))

    for product, path in playbooks:
        data = _read_yaml(path)
        owner = product if product is not None else str(data.get("product") or "")
        for entry in data.get("entries") or []:
            if entry.get("entry"):
                entries.add(str(entry["entry"]))
                entry_products.add(f"{owner}/{entry['entry']}")

    for path in vuln_files:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if rec.get("cve"):
                cves.add(str(rec["cve"]))

    return {
        "entries": entries,
        "entry_products": entry_products,
        "cves": cves,
        "caps": caps,
        "sigs": sigs,
    }


def _build_legacy_view(layered_root, dest):
    """把分层布局还原成老布局视图：<product>/playbook.yaml →
    playbooks/<product>.yaml，<product>/vulns.jsonl → vulns/<product>.jsonl，
    根层基线词表照抄。"""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "playbooks").mkdir(exist_ok=True)
    (dest / "vulns").mkdir(exist_ok=True)
    for name in ("capabilities.yaml", "signals.yaml"):
        shutil.copyfile(layered_root / name, dest / name)
    for product in _product_dirs(layered_root):
        shutil.copyfile(
            layered_root / product / "playbook.yaml",
            dest / "playbooks" / f"{product}.yaml",
        )
        vulns = layered_root / product / "vulns.jsonl"
        if vulns.exists():
            shutil.copyfile(vulns, dest / "vulns" / f"{product}.jsonl")
    return dest


class MigrationLayoutTest(unittest.TestCase):
    """迁移前后数据等价。"""

    def test_migrated_layout_loads_same_data(self):
        self.assertTrue(
            _product_dirs(PACK_ROOT),
            f"{PACK_ROOT} 里没有任何 <product>/playbook.yaml：知识包还没迁到分层布局",
        )
        with tempfile.TemporaryDirectory() as tmp:
            legacy_view = _build_legacy_view(PACK_ROOT, Path(tmp) / "legacy")
            new_view = _collect(PACK_ROOT, layered=True)
            old_view = _collect(legacy_view, layered=False)

        self.assertEqual(old_view["entries"], new_view["entries"])
        self.assertEqual(old_view["cves"], new_view["cves"])
        self.assertEqual(old_view["caps"], new_view["caps"])
        self.assertEqual(old_view["sigs"], new_view["sigs"])
        # 归属也必须一致：分层布局的目录名 == 老布局 playbook 里的 product。
        self.assertEqual(old_view["entry_products"], new_view["entry_products"])

        self.assertEqual(EXPECTED_ENTRIES, len(new_view["entries"]))
        self.assertEqual(EXPECTED_CVES, len(new_view["cves"]))

    def test_migrated_pack_has_no_legacy_containers(self):
        """迁移完成后老布局的两个容器目录不该还留在包里。"""
        self.assertFalse(
            (PACK_ROOT / "playbooks").exists(),
            "老布局容器 playbooks/ 还留在包里，迁移没有收尾",
        )
        self.assertFalse(
            (PACK_ROOT / "vulns").exists(),
            "老布局容器 vulns/ 还留在包里，迁移没有收尾",
        )


class MigrationScriptTest(unittest.TestCase):
    """迁移脚本的契约：幂等、拆分、补 stub、冲突不覆盖。"""

    def _run(self, root):
        return subprocess.run(
            ["bash", str(MIGRATE_SCRIPT), str(root)],
            capture_output=True,
            text=True,
        )

    def _make_legacy_pack(self, root):
        root = Path(root)
        (root / "playbooks").mkdir(parents=True)
        (root / "vulns").mkdir(parents=True)
        (root / "capabilities.yaml").write_text(
            "version: 1\ncapabilities:\n  - id: c1\n    name: 基线能力\n    scopes: [web]\n",
            encoding="utf-8",
        )
        (root / "signals.yaml").write_text(
            "version: 1\ntechs: []\ncaps: []\n", encoding="utf-8"
        )
        (root / "playbooks" / "alpha.yaml").write_text(
            "product: alpha\nentries:\n  - entry: alpha-1\n    name: A1\n    surface: web\n",
            encoding="utf-8",
        )
        (root / "vulns" / "alpha.jsonl").write_text(
            '{"cve":"CVE-2020-0001","product":"alpha"}\n', encoding="utf-8"
        )
        return root

    @staticmethod
    def _snapshot(root):
        root = Path(root)
        out = {}
        for path in sorted(root.rglob("*")):
            if path.is_file():
                out[str(path.relative_to(root))] = path.read_bytes()
        return out

    def test_migration_script_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_legacy_pack(Path(tmp) / "pack")

            first = self._run(root)
            self.assertEqual(0, first.returncode, f"首次迁移失败:\n{first.stdout}\n{first.stderr}")
            self.assertTrue((root / "alpha" / "playbook.yaml").exists())
            self.assertTrue((root / "alpha" / "vulns.jsonl").exists())
            self.assertFalse((root / "playbooks").exists())
            self.assertFalse((root / "vulns").exists())

            before = self._snapshot(root)
            second = self._run(root)
            self.assertEqual(0, second.returncode, f"第二次迁移失败:\n{second.stdout}\n{second.stderr}")
            self.assertIn("跳过", second.stdout)
            self.assertEqual(before, self._snapshot(root), "重复执行改变了目录结构")

    def test_migration_splits_vulns_by_product_and_adds_stub(self):
        """按记录的 product 字段拆分 vulns.jsonl；只有 CVE 记录的产品补一份
        空的 stub playbook（不编造 entry）。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_legacy_pack(Path(tmp) / "pack")
            (root / "vulns" / "sample.jsonl").write_text(
                '{"cve":"CVE-2021-0002","product":"beta"}\n'
                '{"cve":"CVE-2021-0003","product":"gamma"}\n'
                '{"cve":"CVE-2020-0001","product":"alpha"}\n',
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertEqual(0, result.returncode, f"迁移失败:\n{result.stdout}\n{result.stderr}")

            beta = (root / "beta" / "vulns.jsonl").read_text(encoding="utf-8")
            self.assertIn("CVE-2021-0002", beta)
            self.assertNotIn("CVE-2021-0003", beta)
            self.assertNotIn("CVE-2020-0001", beta)

            for product in ("beta", "gamma"):
                stub = (root / product / "playbook.yaml").read_text(encoding="utf-8")
                self.assertIn(f"product: {product}", stub)
                self.assertIn("entries: []", stub)
                self.assertNotIn("entry:", stub)

            # alpha 的原文件仍在：它的记录应该并进 alpha/vulns.jsonl。
            alpha = (root / "alpha" / "vulns.jsonl").read_text(encoding="utf-8")
            self.assertIn("CVE-2020-0001", alpha)
            self.assertIn("CVE-2021-0003" if False else "CVE-2020-0001", alpha)

    def test_migration_refuses_to_overwrite_conflicting_target(self):
        """目标已存在且内容不同 → 退出码非 0，且目标内容一个字节都不改。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = self._make_legacy_pack(Path(tmp) / "pack")
            (root / "alpha").mkdir()
            target = root / "alpha" / "playbook.yaml"
            target.write_text("product: alpha\nentries: []\n", encoding="utf-8")
            original = target.read_bytes()

            result = self._run(root)
            self.assertNotEqual(0, result.returncode, "冲突时必须以非 0 退出")
            self.assertIn("冲突", result.stdout + result.stderr)
            self.assertEqual(original, target.read_bytes(), "冲突时目标文件被改动了")
            self.assertTrue((root / "playbooks" / "alpha.yaml").exists(), "冲突时源文件被删了")


if __name__ == "__main__":
    unittest.main()
