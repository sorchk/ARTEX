#!/usr/bin/env bash
# 解析漏洞知识包根目录 <PACK_ROOT>。
#
# 解析顺序与 Go 侧 config.KnowledgeDir()（config/config.go:140）严格一致：
#   1. 环境变量 ARTEX_KNOWLEDGE_DIR
#   2. config.json 的 knowledge_dir 字段
#      （config 路径顺序与 config.Path() 一致：$ARTEX_CONFIG > $PWD/config.json > <BaseDir>/config.json）
#   3. <BaseDir>/knowledge/vuln —— BaseDir 由技能目录上溯推断（<BaseDir>/skills/<skill>/）
#
# 用法：source 本文件后调用 _artex_pack_root，成功时输出 PACK_ROOT 绝对路径，
# 找不到知识包时返回 1（对应 Go 侧「未安装 → 空串 → 上层保持 no-op」）。
#
# 注意：这里不做任何创建动作。知识包是数据，空目录会看起来像「已安装但为空」。

_artex_skill_dir() {
  local script_dir
  script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
  dirname -- "$script_dir"
}

# 从技能目录上溯，逐级找 <祖先>/knowledge/vuln（最多 5 级）。
# 技能目录在 <BaseDir>/skills/<name>/ 时，BaseDir 就是第 2 级祖先。
_artex_pack_root_by_walk() {
  local skill_dir="$1" dir cand
  dir="$skill_dir"
  local depth=0
  while [ "$depth" -lt 5 ]; do
    cand="$dir/knowledge/vuln"
    if [ -d "$cand" ]; then
      (cd -- "$cand" && pwd)
      return 0
    fi
    [ "$dir" = "/" ] && break
    dir=$(dirname -- "$dir")
    depth=$((depth + 1))
  done
  return 1
}

_artex_pack_root() {
  local root="" cfg val base skill_dir
  skill_dir=$(_artex_skill_dir)
  base=$(dirname -- "$skill_dir")

  # 1. 环境变量
  if [ -n "${ARTEX_KNOWLEDGE_DIR:-}" ]; then
    root="$ARTEX_KNOWLEDGE_DIR"
  fi

  # 2. config.json 的 knowledge_dir
  if [ -z "$root" ]; then
    for cfg in "${ARTEX_CONFIG:-}" "$PWD/config.json" "$base/../config.json"; do
      [ -n "$cfg" ] && [ -f "$cfg" ] || continue
      val=$(python3 -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        print(json.load(fh).get("knowledge_dir") or "")
except Exception:
    pass
' "$cfg" 2>/dev/null || true)
      if [ -n "$val" ]; then
        root="$val"
        break
      fi
    done
  fi

  # 3. <BaseDir>/knowledge/vuln（BaseDir = 技能目录的第 2 级祖先）
  if [ -z "$root" ]; then
    root="$base/../knowledge/vuln"
  fi

  if [ -d "$root" ]; then
    (cd -- "$root" && pwd)
    return 0
  fi

  # 4. 兜底：从技能目录上溯找 knowledge/vuln
  _artex_pack_root_by_walk "$skill_dir"
}
