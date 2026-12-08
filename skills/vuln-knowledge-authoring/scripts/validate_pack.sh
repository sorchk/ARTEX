#!/usr/bin/env bash
# 校验漏洞知识包（草稿或整包）。
#
# 两条路径，优先级固定：
#
#   1) 优先走服务端接口 POST /api/knowledge/drafts/{id}/validate
#      —— 无 shell 的 agent（no_shell 门控）只能用这条：它自己不能执行任何命令，
#         校验能力必须由服务端提供（server/knowledge_validate.go）。
#
#   2) 拿不到 JWT / 接口未就绪（服务没起、路由不存在、连接失败）时，回退到本地校验器：
#         python3 <PACK_ROOT>/validate.py --dir <draft> --base <PACK_ROOT> --strict
#
# 为什么保留回退分支：服务端校验接口是后续任务才落地的能力，脚本要能在这之前
# 以及离线 / 本地环境（开发机上手工跑一遍、CI 里跑一遍）独立可用。回退分支跑的是
# **同一个**校验器（规范源 <PACK_ROOT>/validate.py，规范源不在时才用技能内的只读副本），
# 判定口径不会因此分叉。
#
# 用法：
#   bash "${SKILL_DIR}/scripts/validate_pack.sh"                       # 校验整包（回退路径）
#   bash "${SKILL_DIR}/scripts/validate_pack.sh" --draft <草稿目录>     # 校验某份草稿
#   bash "${SKILL_DIR}/scripts/validate_pack.sh" --draft-id <草稿id> \
#        --server http://127.0.0.1:8787 --jwt <token>                  # 走服务端接口
#
# 环境变量：
#   ARTEX_API_URL  服务端地址，默认 http://127.0.0.1:8787
#   ARTEX_JWT      服务端 JWT（也可用 --jwt 显式传；优先级：--jwt > ARTEX_JWT）
#
# 退出码与校验器一致：0 = 全通过；1 = 有 error（--strict 时 warn 也算）；2 = 用法/环境问题。
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SKILL_DIR="$(dirname -- "$SCRIPT_DIR")"
# shellcheck source=pack_root.sh
. "$SCRIPT_DIR/pack_root.sh"

usage() {
  cat <<'EOF'
用法：validate_pack.sh [选项]

  --draft <目录>      要校验的草稿目录（缺省＝整个知识包 PACK_ROOT）
  --draft-id <id>     草稿 id（给了就优先走服务端校验接口）
  --server <url>      服务端地址（默认 $ARTEX_API_URL 或 http://127.0.0.1:8787）
  --jwt <token>       服务端 JWT（默认取 $ARTEX_JWT）
  --strict            把 warning 也当错误（默认开）
  --no-strict         不把 warning 升级为 error
  -h, --help          显示本帮助

其余参数原样透传给 validate.py。
EOF
}

DRAFT_DIR=""
DRAFT_ID=""
SERVER_URL="${ARTEX_API_URL:-http://127.0.0.1:8787}"
JWT="${ARTEX_JWT:-}"
STRICT=1
PASSTHRU=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --draft)      DRAFT_DIR="${2:-}"; shift 2 || true ;;
    --draft=*)    DRAFT_DIR="${1#*=}"; shift ;;
    --draft-id)   DRAFT_ID="${2:-}"; shift 2 || true ;;
    --draft-id=*) DRAFT_ID="${1#*=}"; shift ;;
    --server)     SERVER_URL="${2:-}"; shift 2 || true ;;
    --server=*)   SERVER_URL="${1#*=}"; shift ;;
    --jwt)        JWT="${2:-}"; shift 2 || true ;;
    --jwt=*)      JWT="${1#*=}"; shift ;;
    --strict)     STRICT=1; shift ;;
    --no-strict)  STRICT=0; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            PASSTHRU+=("$1"); shift ;;
  esac
done

if ! PACK_ROOT="$(_artex_pack_root)"; then
  echo "未找到漏洞知识包（PACK_ROOT 为空）。" >&2
  echo "  解析顺序：\$ARTEX_KNOWLEDGE_DIR > config.json 的 knowledge_dir > <BaseDir>/knowledge/vuln" >&2
  echo "  处理方式：设置 ARTEX_KNOWLEDGE_DIR，或在 config.json 里写 knowledge_dir；" >&2
  echo "            都没有说明本环境未安装知识包 —— 停止并报告，不要猜路径、不要改校验器。" >&2
  exit 2
fi

# 校验器：规范源优先，知识包没装时才用技能内的只读副本。
VALIDATOR="$PACK_ROOT/validate.py"
if [ ! -f "$VALIDATOR" ]; then
  VALIDATOR="$SKILL_DIR/scripts/validate.py"
  if [ ! -f "$VALIDATOR" ]; then
    echo "找不到校验器：既没有 $PACK_ROOT/validate.py，也没有 $SKILL_DIR/scripts/validate.py" >&2
    exit 2
  fi
fi

# ------------------------------------------------------------------
# 分支 1：服务端接口（优先）
#
# server_validate 的返回值只表示「拿到了报告」与否：
#   0 = 拿到报告（校验结论在 SERVER_RC 里）
#   1 = 接口不可用（没 JWT / 没 id / 没 curl / 连不上 / 非 200 / 报告解析不了）
# 报告里的错误结论由 SERVER_RC 带出（0 = 通过，1 = 有 error）。
# ------------------------------------------------------------------
SERVER_RC=1

server_validate() {
  [ -n "$DRAFT_ID" ] || return 1
  [ -n "$JWT" ] || return 1
  command -v curl >/dev/null 2>&1 || return 1

  local body_file http_code rc
  body_file="$(mktemp)"

  if ! http_code="$(curl -sS -o "$body_file" -w '%{http_code}' \
        -X POST "$SERVER_URL/api/knowledge/drafts/$DRAFT_ID/validate" \
        -H "Authorization: Bearer $JWT" \
        -H 'Content-Type: application/json' \
        -d '{}' 2>/dev/null)"; then
    echo "服务端校验接口不可达（$SERVER_URL），回退到本地校验器。" >&2
    rm -f "$body_file"
    return 1
  fi

  if [ "$http_code" != "200" ]; then
    echo "服务端校验接口未就绪（HTTP $http_code），回退到本地校验器。" >&2
    rm -f "$body_file"
    return 1
  fi

  # 服务端返回 {ok, exit_code, errors[], warnings[], output, truncated}：
  # errors / warnings 已剥掉 "ERROR " / "WARN " 前缀，这里补回前缀 —— 输出格式与
  # 直接跑 validate.py 一致（服务端按行前缀解析 errors/warnings，格式不能变）。
  set +e
  python3 - "$body_file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    try:
        data = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        print(f"服务端返回的校验报告无法解析：{exc}", file=sys.stderr)
        sys.exit(2)

for w in data.get("warnings") or []:
    print(f"WARN  {w}")
for e in data.get("errors") or []:
    print(f"ERROR {e}")
out = (data.get("output") or "").strip()
if out:
    print(out)
if data.get("truncated"):
    print("（服务端输出已截断）", file=sys.stderr)

sys.exit(0 if data.get("ok") else int(data.get("exit_code") or 1))
PY
  rc=$?
  set -e
  rm -f "$body_file"

  if [ "$rc" -eq 2 ]; then
    return 1
  fi
  SERVER_RC="$rc"
  return 0
}

if [ -n "$DRAFT_ID" ]; then
  if [ -z "$JWT" ]; then
    echo "未提供 JWT（--jwt / \$ARTEX_JWT），无法调用服务端校验接口，回退到本地校验器。" >&2
  elif server_validate; then
    exit "$SERVER_RC"
  fi
fi

# ------------------------------------------------------------------
# 分支 2：本地校验器（回退）
# ------------------------------------------------------------------
TARGET_DIR="$DRAFT_DIR"
if [ -z "$TARGET_DIR" ]; then
  TARGET_DIR="$PACK_ROOT"
elif [ ! -d "$TARGET_DIR" ]; then
  echo "草稿目录不存在：$TARGET_DIR" >&2
  exit 2
fi

if [ "$STRICT" -eq 1 ]; then
  exec python3 "$VALIDATOR" --dir "$TARGET_DIR" --base "$PACK_ROOT" --strict "${PASSTHRU[@]+"${PASSTHRU[@]}"}"
fi
exec python3 "$VALIDATOR" --dir "$TARGET_DIR" --base "$PACK_ROOT" "${PASSTHRU[@]+"${PASSTHRU[@]}"}"
