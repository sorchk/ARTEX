#!/usr/bin/env bash
# 把漏洞知识包从老布局迁到分层布局。
#
# 老布局（playbooks/*.yaml + vulns/*.jsonl）：
#     <PACK_ROOT>/playbooks/<任意名>.yaml
#     <PACK_ROOT>/vulns/<任意名>.jsonl
#
# 分层布局（每产品一个目录）：
#     <PACK_ROOT>/<product>/playbook.yaml   必需
#     <PACK_ROOT>/<product>/vulns.jsonl     可选
#
# 归位规则（按文件内容里的 product 字段，不按文件名）：
#   - playbooks/*.yaml → <product>/playbook.yaml，product 取该 playbook 的
#     product: 字段；字段缺失 → 报错退出。
#   - vulns/*.jsonl → 按每条记录的 product 字段拆进 <product>/vulns.jsonl；
#     记录缺 product 字段 → 报错退出（指出文件与行号）。
#   - 目录名 == product 字段值，大小写敏感、不做归一化。
#   - 只有 CVE 记录、没有 playbook 的产品，生成一份 stub playbook（不编造 entry）。
#
# 契约：
#   - 幂等：已是分层布局（包根没有 playbooks/ 与 vulns/）→ 打印「跳过」并 exit 0；
#     重复执行时逐个文件打印「跳过」，目录结构不变。
#   - 每个迁移动作打印一行「源 → 目标」。
#   - 冲突：目标已存在且内容与将要写入的不一致 → 打印冲突明细并以非 0 退出，
#     绝不覆盖；此时磁盘上不改动任何文件。
#   - 源文件迁移成功后删除；playbooks/ vulns/ 空了则删除，非空则报错退出。
#   - 不执行任何 git 命令，也不修改包内其他文件。
#
# 用法：bash scripts/migrate_knowledge_layout.sh <PACK_ROOT>
set -euo pipefail

PACK_ROOT="${1:-}"
if [ -z "$PACK_ROOT" ] || [ ! -d "$PACK_ROOT" ]; then
    echo "用法: $0 <PACK_ROOT>" >&2
    exit 2
fi
PACK_ROOT="$(cd "$PACK_ROOT" && pwd)"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
PLAN_FILE="$WORK_DIR/plan.tsv"
CONTENT_DIR="$WORK_DIR/content"
mkdir -p "$CONTENT_DIR"

# ---- 已是分层布局 → 跳过 ----------------------------------------------------
# 判据：包根既没有 playbooks/ 也没有 vulns/。此时逐个文件打印「跳过」，
# 让重复执行的输出与首次迁移一样可读。
if [ ! -d "$PACK_ROOT/playbooks" ] && [ ! -d "$PACK_ROOT/vulns" ]; then
    echo "跳过: $PACK_ROOT 已是分层布局（没有 playbooks/ 与 vulns/）"
    for dir in "$PACK_ROOT"/*/; do
        [ -d "$dir" ] || continue
        name="$(basename "$dir")"
        case "$name" in
            .*) continue ;;
        esac
        if [ -f "$dir/playbook.yaml" ]; then
            echo "跳过: $name/playbook.yaml（已是分层布局）"
            if [ -f "$dir/vulns.jsonl" ]; then
                echo "跳过: $name/vulns.jsonl（已是分层布局）"
            fi
        fi
    done
    exit 0
fi

# ---- 规划：解析源文件，算出每个目标文件的确切内容 ----------------------------
# 解析用内嵌 python3（YAML/JSON 不在 bash 里手搓）；bash 只负责搬运。
if ! python3 - "$PACK_ROOT" "$PLAN_FILE" "$CONTENT_DIR" <<'PY'
import json
import os
import sys

import yaml

root, plan_path, content_dir = sys.argv[1], sys.argv[2], sys.argv[3]


def fail(msg):
    print("错误: " + msg, file=sys.stderr)
    sys.exit(1)


def check_product(product, where):
    """product 字段直接当目录名，所以必须能安全地当路径用。"""
    if not product:
        fail("%s 缺少 product 字段" % where)
    if product in (".", "..") or product.startswith("."):
        fail("%s 的 product 字段 %r 不能当目录名（点开头的目录是草稿区）" % (where, product))
    if "/" in product or "\\" in product or os.sep in product:
        fail("%s 的 product 字段 %r 含路径分隔符，不能当目录名" % (where, product))
    return product


def write_content(idx, text):
    path = os.path.join(content_dir, "f%04d" % idx)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


rows = []          # (kind, 源文件列表, 目标相对路径, 内容文件)
leftovers = []     # playbooks/ vulns/ 里搬不走的残留
playbook_target = {}  # product -> 源 playbook 文件（检测同产品两份 playbook）

# ---- playbooks/*.yaml → <product>/playbook.yaml ----
pb_dir = os.path.join(root, "playbooks")
if os.path.isdir(pb_dir):
    for name in sorted(os.listdir(pb_dir)):
        src = os.path.join(pb_dir, name)
        if os.path.isdir(src) or not (name.endswith(".yaml") or name.endswith(".yml")):
            leftovers.append("playbooks/" + name)
            continue
        with open(src, encoding="utf-8") as fh:
            raw = fh.read()
        try:
            data = yaml.safe_load(raw) or {}
        except Exception as exc:  # noqa: BLE001 - YAML 解析失败要指到文件
            fail("playbooks/%s 不是合法 YAML: %s" % (name, exc))
        if not isinstance(data, dict):
            fail("playbooks/%s 的顶层不是 mapping" % name)
        product = check_product(str(data.get("product") or "").strip(), "playbooks/" + name)
        if product in playbook_target:
            fail(
                "playbooks/%s 与 playbooks/%s 的 product 都是 %r，同一产品不能有两份 playbook"
                % (playbook_target[product], name, product)
            )
        playbook_target[product] = name
        rows.append(
            ("move", ["playbooks/" + name], product + "/playbook.yaml", write_content(len(rows), raw))
        )

# ---- vulns/*.jsonl → <product>/vulns.jsonl（按记录的 product 字段拆）----
buckets = {}  # product -> [(源相对路径, 原始行文本)]
vuln_dir = os.path.join(root, "vulns")
if os.path.isdir(vuln_dir):
    for name in sorted(os.listdir(vuln_dir)):
        src = os.path.join(vuln_dir, name)
        if os.path.isdir(src) or not name.endswith(".jsonl"):
            leftovers.append("vulns/" + name)
            continue
        with open(src, encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                body = line.strip()
                if not body:
                    continue
                try:
                    rec = json.loads(body)
                except Exception as exc:  # noqa: BLE001
                    fail("vulns/%s:%d 不是合法 JSON: %s" % (name, lineno, exc))
                if not isinstance(rec, dict):
                    fail("vulns/%s:%d 记录不是 mapping" % (name, lineno))
                product = check_product(
                    str(rec.get("product") or "").strip(), "vulns/%s:%d" % (name, lineno)
                )
                buckets.setdefault(product, []).append(("vulns/" + name, line.rstrip("\r\n")))

for product in sorted(buckets):
    lines = buckets[product]
    text = "\n".join(body for _, body in lines) + "\n"
    sources = []
    for src, _ in lines:
        if src not in sources:
            sources.append(src)
    rows.append(("move", sources, product + "/vulns.jsonl", write_content(len(rows), text)))

# ---- 只有 CVE 记录的产品：补一份 stub playbook ----
for product in sorted(set(buckets) - set(playbook_target)):
    text = (
        "# 由迁移脚本生成：%s 目前只有已知漏洞记录，暂无利用面条目。\n"
        "product: %s\n"
        "entries: []\n" % (product, product)
    )
    rows.append(("stub", [], product + "/playbook.yaml", write_content(len(rows), text)))

if leftovers:
    for item in leftovers:
        print("残留: %s 不是可迁移的源文件（迁移后容器目录必须为空）" % item, file=sys.stderr)
    sys.exit(1)

with open(plan_path, "w", encoding="utf-8", newline="\n") as fh:
    for kind, sources, dst, content in rows:
        # 用 \x1f 分隔：制表符属于 IFS 空白，空字段会被折叠掉。
        fh.write("%s\x1f%s\x1f%s\x1f%s\n" % (kind, ",".join(sources), dst, content))
PY
then
    echo "错误: 迁移规划失败（详见上面的错误信息）" >&2
    exit 1
fi

# ---- 冲突预检：任何冲突都先报出来，绝不覆盖，也绝不先改一半磁盘 ----
conflict=0
while IFS=$'\x1f' read -r kind sources dst content; do
    target="$PACK_ROOT/$dst"
    if [ -e "$target" ]; then
        if cmp -s "$target" "$content"; then
            continue
        fi
        echo "冲突: $dst 已存在且内容与迁移结果不同，拒绝覆盖（源: ${sources:-由迁移脚本生成}）" >&2
        conflict=1
    fi
done < "$PLAN_FILE"
if [ "$conflict" -ne 0 ]; then
    echo "错误: 存在冲突，迁移未执行（磁盘未改动）" >&2
    exit 1
fi

# ---- 执行搬运 ----
while IFS=$'\x1f' read -r kind sources dst content; do
    target="$PACK_ROOT/$dst"
    if [ -e "$target" ]; then
        echo "跳过: $dst（内容已一致）"
    else
        mkdir -p "$(dirname "$target")"
        cp "$content" "$target"
        if [ "$kind" = "stub" ]; then
            echo "生成: $dst（stub playbook：该产品只有已知漏洞记录）"
        else
            IFS=',' read -r -a src_list <<< "$sources"
            for src in "${src_list[@]}"; do
                echo "迁移: $src → $dst"
            done
        fi
    fi
    if [ -n "$sources" ]; then
        IFS=',' read -r -a src_list <<< "$sources"
        for src in "${src_list[@]}"; do
            if [ -n "$src" ]; then
                rm -f "$PACK_ROOT/$src"
            fi
        done
    fi
done < "$PLAN_FILE"

# ---- 收尾：容器目录空了删掉，非空报错退出 ----
for container in playbooks vulns; do
    dir="$PACK_ROOT/$container"
    [ -d "$dir" ] || continue
    if [ -z "$(ls -A "$dir" 2>/dev/null)" ]; then
        rmdir "$dir"
        echo "清理: 删除空容器目录 $container/"
    else
        echo "错误: $container/ 迁移后仍非空，请人工处理" >&2
        ls -A "$dir" >&2
        exit 1
    fi
done

echo "完成: $PACK_ROOT 已迁移到分层布局"
