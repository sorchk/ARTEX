#!/usr/bin/env bash
# 构建 ARTEX 本地派生镜像（默认 artex-deps:<tag>）：
# 在官方发布镜像之上补齐 python3 / python3-yaml（漏洞知识包校验器 validate.py 的运行时依赖），
# 并把 knowledge/vuln 打进镜像。
#
# 为什么不用 `docker compose build artex`：
#   compose 在**插值阶段**就会校验整份文件的必填变量（POSTGRES_PASSWORD /
#   ARTEX_DOCKER_PROXY_TOKEN / ARTEX_HOST_DATA_DIR）。.env 没补全时，连 build 都会
#   直接报错退出 —— 但构建派生镜像本身根本不需要这些变量。这里直接调 docker build，
#   不依赖 .env 是否齐全。
#
# 用法：
#   ./scripts/build-derived-image.sh                     # 用 .env 或默认值构建
#   BASE_IMAGE=ruoji6/artex:v0.3.39 ./scripts/build-derived-image.sh
#   OUT_IMAGE=artex-deps:local ./scripts/build-derived-image.sh
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

# 从 .env 读变量（文件不存在就跳过），去掉可能带的引号。
env_get(){
  local file="$1" key="$2" v=""
  [ -f "$file" ] || return 0
  v="$(grep -E "^${key}=" "$file" | tail -n1 | cut -d= -f2- | sed -e "s/^[\"']//" -e "s/[\"']$//" || true)"
  printf '%s' "$v"
}

ARTEX_IMAGE="${ARTEX_IMAGE:-$(env_get .env ARTEX_IMAGE)}"
ARTEX_IMAGE="${ARTEX_IMAGE:-ruoji6/artex}"
ARTEX_TAG="${ARTEX_TAG:-$(env_get .env ARTEX_TAG)}"
ARTEX_TAG="${ARTEX_TAG:-latest}"
ARTEX_DERIVED_IMAGE="${ARTEX_DERIVED_IMAGE:-$(env_get .env ARTEX_DERIVED_IMAGE)}"
ARTEX_DERIVED_IMAGE="${ARTEX_DERIVED_IMAGE:-artex-deps}"

BASE_IMAGE="${BASE_IMAGE:-${ARTEX_IMAGE}:${ARTEX_TAG}}"
OUT_IMAGE="${OUT_IMAGE:-${ARTEX_DERIVED_IMAGE}:${ARTEX_TAG}}"

# 少数环境（HOME 只读、$HOME/.docker 不可写）下 buildx 写 activity 文件会失败：
# 把 BUILDX_CONFIG 指到临时可写目录即可，不影响构建结果。
if [ -z "${BUILDX_CONFIG:-}" ]; then
  _home="${HOME:-/root}"
  if ! ( mkdir -p "${_home}/.docker" 2>/dev/null \
         && touch "${_home}/.docker/.artex-write-test" 2>/dev/null \
         && rm -f "${_home}/.docker/.artex-write-test" 2>/dev/null ); then
    export BUILDX_CONFIG="$(mktemp -d)/buildx"
    echo "提示：${_home}/.docker 不可写，BUILDX_CONFIG=${BUILDX_CONFIG}"
  fi
fi

echo "基础镜像（BASE_IMAGE）：${BASE_IMAGE}"
echo "派生镜像（OUT_IMAGE） ：${OUT_IMAGE}"
docker build \
  -f Dockerfile.artex-deps \
  --build-arg "BASE_IMAGE=${BASE_IMAGE}" \
  -t "${OUT_IMAGE}" \
  .
echo "完成：${OUT_IMAGE}（部署时 compose 的 artex 服务用的就是这个本地 tag）"
