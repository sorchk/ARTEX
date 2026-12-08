"""技能文档与技能副本必须跟着知识包布局走（防「静默丢包」回归）。

任务书：.superpowers/sdd/PLAN-A-backend/task-6-brief.md 修复轮 I1、修复轮 R2（N3/N4）。

背景（真实踩过的坑）：知识包从老布局（`playbooks/*.yaml` + `vulns/*.jsonl`）
迁到分层布局（`<产品>/playbook.yaml` + `<产品>/vulns.jsonl`）之后，
`skills/vuln-knowledge-authoring/SKILL.md` 仍教人写老路径。照它写的新知识
**既不被加载器加载、也不被校验器报错**——校验器照样 exit 0、汇总行照样
「利用面 25 个」，新增的那几条凭空消失。静默丢失是最难发现的一类回归。

本文件把这件事钉住：
  1. SKILL.md 里不再出现老布局路径模板（含不带尾斜杠、带具体文件名、写成
     目录名的各种形态），而提到老容器目录名的地方必须落在「否定 / 历史」
     语境里（禁止语、老布局兼容说明），不是「照着写」的模板；
  2. SKILL.md 里出现分层布局路径；
  3. 技能内的校验器副本与规范源逐字节一致（副本漂移 = 副本读不懂分层布局）；
  4. 技能内的校验器副本跑在分层包上，报出的利用面数与规范源一致（不是 0，
     也不写死绝对值——写死会在每次新增利用面时误报成「副本漏读」）。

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

# 老布局容器目录名（`playbooks/`、`vulns/`）。
#
# 注意 `vulns.jsonl` 是分层布局里的文件名（`playbook.yaml` 同理），不是老布局
# 容器——所以 `vulns` 后面紧跟 `.jsonl` 时不算命中。
LEGACY_CONTAINER_RE = re.compile(r"\bplaybooks\b|\bvulns\b(?!\.jsonl)")

# 老布局路径模板：出现即说明文档在教人写老路径，任何语境都不允许。
LEGACY_PATH_TEMPLATES = [
    r"knowledge/vuln/playbooks",
    r"knowledge/vuln/vulns",
    r"playbooks/<产品>",
    r"playbooks/<product>",
    r"playbooks/\{[^}]*\}",
    r"vulns/<产品>",
    r"vulns/<product>",
    r"vulns/\{[^}]*\}",
]

# 允许的否定 / 历史语境标记。
#
# 老容器目录名在 SKILL.md 里是被需要的：要说清「不要新建它们」这条硬纪律，
# 也要说清「老布局只作为兼容读取路径存在」这段历史。这两种语境放行，其余
# （尤其「把知识写在 playbooks/tomcat.yaml」这种照着写的形态）一律报错。
ALLOWED_LEGACY_CONTEXTS = (
    # 否定 / 禁止
    "不要",
    "禁止",
    "不得",
    "不能",
    "不可",
    "不会",
    "不含",
    "不是",
    "勿",
    "别",
    # 历史 / 兼容
    "老布局",
    "老路径",
    "老目录",
    "兼容",
    "遗留",
    "历史",
)

# 句子切分：换行与中文句读都算一句话的边界。
_SENTENCE_SPLIT_RE = re.compile(r"[\n。；！？]")

# 分层布局路径：文档必须至少提到这些形态，否则作者不知道往哪写。
LAYERED_PATH_MARKERS = [
    "<产品>/playbook.yaml",
    "<产品>/vulns.jsonl",
]


def _sentence_at(text: str, pos: int) -> str:
    """返回 text 中 pos 位置所在的那句话。"""
    start = 0
    for match in _SENTENCE_SPLIT_RE.finditer(text, 0, pos):
        start = match.end()
    end = len(text)
    match = _SENTENCE_SPLIT_RE.search(text, pos)
    if match:
        end = match.start()
    return text[start:end]


def find_legacy_path_violations(text: str) -> list[str]:
    """返回文档里所有「教人写老路径」的位置（空列表＝干净）。"""
    violations: list[str] = []
    for pattern in LEGACY_PATH_TEMPLATES:
        for match in re.finditer(pattern, text):
            line_no = text.count("\n", 0, match.start()) + 1
            violations.append(f"老路径模板 {pattern} @ 行 {line_no}")
    for match in LEGACY_CONTAINER_RE.finditer(text):
        line_no = text.count("\n", 0, match.start()) + 1
        sentence = _sentence_at(text, match.start())
        if not any(ctx in sentence for ctx in ALLOWED_LEGACY_CONTEXTS):
            violations.append(
                f"老容器目录名 {match.group(0)!r} @ 行 {line_no}"
                f"（既不是禁止语境也不是历史语境：{sentence.strip()[:60]}）"
            )
    return violations


def _run_validator(path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(path), "--dir", str(PACK_ROOT)],
        capture_output=True,
        text=True,
    )


def _entries_count(out: str) -> int:
    match = re.search(r"利用面 (\d+) 个", out)
    if match is None:
        raise AssertionError(f"汇总行里没有利用面计数:\n{out}")
    return int(match.group(1))


class SkillGuidanceTest(unittest.TestCase):
    """SKILL.md 的路径指引必须与知识包实际布局一致。"""

    def setUp(self):
        self.text = SKILL_MD.read_text(encoding="utf-8")

    def test_skill_md_has_no_legacy_path_templates(self):
        hits = find_legacy_path_violations(self.text)
        self.assertEqual(
            [],
            hits,
            "SKILL.md 仍在教老布局路径（写进去的知识会被静默丢弃）：" + "；".join(hits),
        )

    def test_legacy_path_template_is_detected(self):
        """反向用例：把标题改成老路径模板，检查器必须报出来。"""
        anchor = "### 8.3 利用面（`tomcat/playbook.yaml`）"
        self.assertIn(
            anchor,
            self.text,
            "夹具锚点失效：SKILL.md 的 §8.3 标题不是预期的样子，本用例失去意义",
        )
        mutated = self.text.replace(anchor, "### 8.3 利用面（playbooks/tomcat.yaml）")
        hits = find_legacy_path_violations(mutated)
        self.assertTrue(
            hits,
            "把 §8.3 标题改成 playbooks/tomcat.yaml 后仍应报错（检查器漏网）",
        )

    def test_legacy_container_mentions_are_negative_or_historical(self):
        """老容器目录名可以出现，但只许出现在否定 / 历史语境里。"""
        sentences = []
        for match in LEGACY_CONTAINER_RE.finditer(self.text):
            sentence = _sentence_at(self.text, match.start()).strip()
            if sentence and sentence not in sentences:
                sentences.append(sentence)
        for sentence in sentences:
            self.assertTrue(
                any(ctx in sentence for ctx in ALLOWED_LEGACY_CONTEXTS),
                f"SKILL.md 提到老容器目录名的这句话不是否定 / 历史语境：{sentence}",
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
        """副本看到的利用面数必须与规范源一致。

        不写死绝对值（写死会在每次新增利用面时误报成「副本漏读」）：只比
        两份校验器各自跑出来的计数。
        """
        copy_proc = _run_validator(SKILL_VALIDATOR)
        canon_proc = _run_validator(CANON_VALIDATOR)
        self.assertEqual(
            0,
            copy_proc.returncode,
            f"技能副本校验分层包失败:\n{copy_proc.stdout}\n{copy_proc.stderr}",
        )
        self.assertEqual(
            0,
            canon_proc.returncode,
            f"规范源校验分层包失败:\n{canon_proc.stdout}\n{canon_proc.stderr}",
        )
        self.assertNotIn(
            "没有找到任何 playbook",
            copy_proc.stdout,
            "技能副本没读到分层布局的 playbook：副本与规范源漂移了",
        )
        copy_count = _entries_count(copy_proc.stdout)
        canon_count = _entries_count(canon_proc.stdout)
        self.assertGreater(
            canon_count,
            0,
            f"规范源在分层包上读到 0 条利用面:\n{canon_proc.stdout}",
        )
        self.assertEqual(
            canon_count,
            copy_count,
            "技能副本看到的利用面数与规范源不一致（副本漏读分层目录）",
        )


if __name__ == "__main__":
    unittest.main()
