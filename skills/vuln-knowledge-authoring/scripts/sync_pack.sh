#!/usr/bin/env bash
# 把规范源 knowledge/vuln/ 的 CHECKS.md 与 validate.py 同步到本技能目录内的只读副本。
#
#   bash scripts/sync_pack.sh            # 同步（用规范源覆盖副本）
#   bash scripts/sync_pack.sh --check    # 只检查漂移，不写入；有漂移时 exit 1
#
# 副本存在的唯一目的：让本技能可以脱离 ARTEX 源码树单独分发。
# 副本是**只读快照**，不参与口径定义：
#   · 口径的唯一定义仍是 <PACK_ROOT>/CHECKS.md
#   · 校验逻辑的唯一定义仍是 <PACK_ROOT>/validate.py
# 改口径或改校验器语义时，先改规范源，再跑本脚本刷新副本；**不要直接手改副本**。
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(dirname -- "$SCRIPT_DIR")"
# shellcheck source=pack_root.sh
. "$SCRIPT_DIR/pack_root.sh"

CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

if ! PACK_ROOT="$(_artex_pack_root)"; then
  echo "未找到漏洞知识包（PACK_ROOT 为空），无法同步。" >&2
  echo "  解析顺序：\$ARTEX_KNOWLEDGE_DIR > config.json 的 knowledge_dir > <BaseDir>/knowledge/vuln" >&2
  exit 2
fi

DRIFT=0

sync_one() {
  local src="$1" dst="$2"
  if [ ! -f "$src" ]; then
    echo "缺失规范源：$src" >&2
    return 2
  fi
  if [ ! -f "$dst" ]; then
    echo "缺失副本：$dst" >&2
    return 1
  fi
  if cmp -s "$src" "$dst"; then
    echo "一致   $dst"
    return 0
  fi
  echo "漂移   $dst  ←  $src"
  return 1
}

sync_one "$PACK_ROOT/CHECKS.md"   "$SKILL_DIR/references/CHECKS.md"   || DRIFT=1
sync_one "$PACK_ROOT/validate.py" "$SKILL_DIR/scripts/validate.py"    || DRIFT=1

if [ "$DRIFT" -eq 0 ]; then
  echo "副本与规范源完全一致。"
  exit 0
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "存在漂移（--check 模式，未写入）。修完规范源后跑：bash scripts/sync_pack.sh" >&2
  exit 1
fi

cp -f "$PACK_ROOT/CHECKS.md"   "$SKILL_DIR/references/CHECKS.md"
cp -f "$PACK_ROOT/validate.py" "$SKILL_DIR/scripts/validate.py"
chmod 644 "$SKILL_DIR/references/CHECKS.md" "$SKILL_DIR/scripts/validate.py"

# 同步后必须逐字节复核，避免「抄了个错的」。
sync_one "$PACK_ROOT/CHECKS.md"   "$SKILL_DIR/references/CHECKS.md"   || exit 1
sync_one "$PACK_ROOT/validate.py" "$SKILL_DIR/scripts/validate.py"    || exit 1
echo "已同步。"
