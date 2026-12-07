#!/usr/bin/env bash
# 用技能目录内的校验器副本校验漏洞知识包。
#
# 副本来源：<PACK_ROOT>/validate.py（规范源），由 scripts/sync_pack.sh 同步；
# 本脚本不复制、不改写任何校验逻辑，只负责定位知识包根目录并显式传 --dir
# （validate.py 的 --dir 默认值是 CWD 相对的 "knowledge/vuln"，不在仓库根执行会 exit=2）。
#
# 用法：
#   bash "${SKILL_DIR}/scripts/validate_pack.sh" [额外参数透传给 validate.py]
#   bash "${SKILL_DIR}/scripts/validate_pack.sh" --no-strict   # 不把 warn 升级为 error
#
# 退出码与 validate.py 一致：0 = 全通过；1 = 有 error（--strict 下 warn 也算）；2 = 用法/环境问题。
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(dirname -- "$SCRIPT_DIR")"
# shellcheck source=pack_root.sh
. "$SCRIPT_DIR/pack_root.sh"

# --strict 默认开启；--no-strict 关闭。两者都不透传给 validate.py。
STRICT=1
PASSTHRU=()
for arg in "$@"; do
  case "$arg" in
    --strict)    STRICT=1 ;;
    --no-strict) STRICT=0 ;;
    *)           PASSTHRU+=("$arg") ;;
  esac
done

VALIDATOR="$SKILL_DIR/scripts/validate.py"
if [ ! -f "$VALIDATOR" ]; then
  echo "找不到校验器副本：$VALIDATOR" >&2
  exit 2
fi

if ! PACK_ROOT="$(_artex_pack_root)"; then
  echo "未找到漏洞知识包（PACK_ROOT 为空）。" >&2
  echo "  解析顺序：\$ARTEX_KNOWLEDGE_DIR > config.json 的 knowledge_dir > <BaseDir>/knowledge/vuln" >&2
  echo "  处理方式：设置 ARTEX_KNOWLEDGE_DIR，或在 config.json 里写 knowledge_dir；" >&2
  echo "            都没有说明本环境未安装知识包 —— 停止并报告，不要猜路径、不要改校验器。" >&2
  exit 2
fi

if [ ! -f "$PACK_ROOT/capabilities.yaml" ]; then
  echo "PACK_ROOT 存在但缺少 capabilities.yaml：$PACK_ROOT" >&2
  echo "  这不是一个完整的知识包根目录（可能是只拷了校验器）。" >&2
  exit 2
fi

if [ "$STRICT" -eq 1 ]; then
  exec python3 "$VALIDATOR" --dir "$PACK_ROOT" --strict "${PASSTHRU[@]+"${PASSTHRU[@]}"}"
fi
exec python3 "$VALIDATOR" --dir "$PACK_ROOT" "${PASSTHRU[@]+"${PASSTHRU[@]}"}"
