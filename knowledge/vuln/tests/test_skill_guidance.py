"""技能文档与技能副本必须跟着知识包布局走（防「静默丢包」回归）。

任务书：.superpowers/sdd/PLAN-A-backend/task-6-brief.md 修复轮 I1。

背景（真实踩过的坑）：知识包从老布局（`playbooks/*.yaml` + `vulns/*.jsonl`）
迁到分层布局（`<产品>/playbook.yaml` + `<产品>/vulns.jsonl`）之后，
`skills/vuln-knowledge-authoring/SKILL.md` 仍教人写老路径。照它写的新知识
**既不被加载器加载、也不被校验器报错**——校验器照样 exit 0、汇总行照样
「利用面 25 个」，新增的那几条凭空消失。静默丢失是最难发现的一类回归。

本文件把这件事钉住：
  1. SKILL.md 里不再出现老布局路径模板；
  2. SKILL.md 里出现分层布局路径；
  3. 技能内的校验器副本与规范源逐字节一致（副本漂移 = 副本读不懂分层布局）；
  4. 技能内的校验器副本跑在分层包上，报出的利用面数与规范源一致（不是 0）。

第 3、4 条是这段历史里最贵的一课：副本漂移过一次（副本比分层支持早一个版本），
后果是副本在分层包上「找不到任何 playbook」，把好包判成 1 个 error。
"""

import re
import subprocess
import sys
import unittest
from pathlib import Path

# knowledge/vuln/tests/test_skill_guidance.py
#   parents[0] = tests
#   parents[1] = knowledge/vuln   ← 包根
#   parents[2] = knowledge
#   parents[3] = 仓库根
PACK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
SKILL_DIR = REPO_ROOT / "skills" / "vuln-knowledge-authoring"
SKILL_MD = SKILL_DIR / "SKILL.md"
SKILL_VALIDATOR = SKILL_DIR / "scripts" / "validate.py"
CANON_VALIDATOR = PACK_ROOT / "validate.py"

# 老布局路径模板：出现即说明文档还在教人写老路径。
# 注意 `playbooks/`、`vulns/` 这两个词本身允许出现（说明老布局的历史、
# 容器目录白名单、老布局兼容路径都需要提），禁的是「照着写」的模板形态。
LEGACY_PATH_PATTERNS = [
    r"knowledge/vuln/playbooks/",
    r"knowledge/vuln/vulns/",
    r"playbooks/<product>",
    r"vulns/<product>",
    r"playbooks/\{product\}",
    r"vulns/\{product\}",
]

# 分层布局路径：文档必须至少提到这些形态，否则作者不知道往哪写。
LAYERED_PATH_MARKERS = [
    "<产品>/playbook.yaml",
    "<产品>/vulns.jsonl",
]


class SkillGuidanceTest(unittest.TestCase):
    """SKILL.md 的路径指引必须与知识包实际布局一致。"""

    def setUp(self):
        self.text = SKILL_MD.read_text(encoding="utf-8")

    def test_skill_md_has_no_legacy_path_templates(self):
        hits = []
        for pattern in LEGACY_PATH_PATTERNS:
            for match in re.finditer(pattern, self.text):
                line_no = self.text.count("\n", 0, match.start()) + 1
                hits.append(f"{pattern} @ 行 {line_no}")
        self.assertEqual(
            [],
            hits,
            "SKILL.md 仍在教老布局路径（写进去的知识会被静默丢弃）：" + "；".join(hits),
        )

    def test_skill_md_points_at_layered_layout(self):
        missing = [m for m in LAYERED_PATH_MARKERS if m not in self.text]
        self.assertEqual(
            [],
            missing,
            f"SKILL.md 没写分层布局路径 {missing}：作者会不知道往哪写",
        )

    def test_skill_validator_copy_matches_canonical_source(self):
        """副本漂移 = 副本读不懂分层布局（历史踩过一次）。"""
        self.assertTrue(
            SKILL_VALIDATOR.exists(),
            f"技能内没有校验器副本：{SKILL_VALIDATOR}",
        )
        self.assertEqual(
            CANON_VALIDATOR.read_bytes(),
            SKILL_VALIDATOR.read_bytes(),
            "技能内的校验器副本与规范源漂移，跑 sync_pack.sh 刷新",
        )


class SkillValidatorSeesLayeredPackTest(unittest.TestCase):
    """技能内的校验器副本跑在分层包上，必须看得见全部利用面。"""

    def test_skill_validator_reports_all_entries(self):
        proc = subprocess.run(
            [sys.executable, str(SKILL_VALIDATOR), "--dir", str(PACK_ROOT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            0,
            proc.returncode,
            f"技能副本校验分层包失败:\n{proc.stdout}\n{proc.stderr}",
        )
        out = proc.stdout
        self.assertNotIn(
            "没有找到任何 playbook",
            out,
            "技能副本没读到分层布局的 playbook：副本与规范源漂移了",
        )
        # 利用面数必须与规范源一致（当前包 25 条）。用「利用面 N 个」抓。
        match = re.search(r"利用面 (\d+) 个", out)
        self.assertIsNotNone(match, f"汇总行里没有利用面计数:\n{out}")
        self.assertEqual(
            25,
            int(match.group(1)),
            "技能副本看到的利用面数与预期不符（副本可能漏读分层目录）",
        )


if __name__ == "__main__":
    unittest.main()
