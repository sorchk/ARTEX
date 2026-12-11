"use client";

import { PackageSearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import type { KnowledgeIssue, KnowledgePack } from "@/lib/types";

import { SeverityBar } from "./severity-bar";

// 产品包列表（Task 3）。
//
// 三件事必须在这里做对，且都有渲染级测试（pack-table.test.cjs）：
//
// 1. 严重度列**直接复用** Task 2 的 SeverityBar（传 pack.severity）。它已经处理了
//    critical 档、词表外键聚合与「分母 = severity 所有值之和」；这里另写一个简化版
//    必然会漏档/自算分母，两套口径迟早分家。
// 2. 有 issue 的产品**整行标红**（text-rose-600 落在 <tr> 上，不是某一格）。
//    状态列同时列出 issue 的 message：整行红色只说明「有事」，说明不了「什么事」。
// 3. overrides 可能是 null。wire 上确实出现过（后端 knowledgeProductOverrides 用
//    切片字面量，但同包的 overridden 值走的是 append([]string(nil), …)，null 会
//    顺着 JSON 传下来），而 types.ts 的 `string[]` 只是**归一化后**的契约。所以这里
//    用 Array.isArray 兜底再取长度，而不是直接 .length。

export interface PackTableProps {
  packs: KnowledgePack[];
  onOpen: (product: string) => void;
  generating: string | null;
  onGenerate: (product: string) => void;
  /**
   * 启用 / 停用某个产品知识包。传进来的 enabled 是**目标状态**（不是当前状态）：
   * 调用方已经知道当前状态，传反了就会出现「点停用结果启用了」这种倒错。
   */
  onToggleEnabled?: (product: string, enabled: boolean) => void;
  /** 正在切换的产品：切换中禁掉那一行的两个按钮（全部禁会让用户以为页面卡死）。 */
  togglingProduct?: string | null;
}

// 状态列最多列几条 issue 的 message：再多就会把行高撑到看不出是哪一行。
const MAX_VISIBLE_ISSUES = 3;

// 「—」：停用的产品没有数据可显示。它是**没有数据**，不是「0 个」，
// 所以用破折号而不是 0（0 会被读成「这个产品是空的」）。
const DASH = "—";

// 覆盖能力数：null / 非数组一律 0（不许崩，也不许把 null 说成「1 条」）。
function overrideCount(pack: KnowledgePack): number {
  return Array.isArray(pack.overrides) ? pack.overrides.length : 0;
}

// 'null' 的兜底同样适用于 issues/entries/vulns：它们都在 api.ts 里归一化成数组，
// 但组件不依赖「上游永远归一化」——少一个字段就整页白屏的代价太大。
function listOf<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

function packIssues(pack: KnowledgePack): KnowledgeIssue[] {
  return listOf(pack.issues);
}

function totalOf<T>(value: T[] | null | undefined): number {
  return listOf(value).length;
}

export function PackTable({
  packs,
  onOpen,
  generating,
  onGenerate,
  onToggleEnabled,
  togglingProduct = null,
}: PackTableProps) {
  const { t: translate } = useLiveTranslation();
  const rows = listOf(packs);

  if (rows.length === 0) {
    return (
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <PackageSearchIcon />
          </EmptyMedia>
          <EmptyTitle>{translate("knowledge.packs.empty")}</EmptyTitle>
          <EmptyDescription>{translate("knowledge.packs.title")}</EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  return (
    <Card size="sm" className="gap-2">
      <CardHeader>
        <CardTitle className="text-sm">{translate("knowledge.packs.title")}</CardTitle>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{translate("knowledge.packs.column.product")}</TableHead>
              <TableHead className="text-right">{translate("knowledge.packs.column.entries")}</TableHead>
              <TableHead className="text-right">{translate("knowledge.packs.column.vulns")}</TableHead>
              <TableHead className="min-w-40">{translate("knowledge.packs.column.severity")}</TableHead>
              <TableHead className="text-right">{translate("knowledge.packs.column.overrides")}</TableHead>
              <TableHead>{translate("knowledge.packs.column.status")}</TableHead>
              <TableHead className="text-right">{translate("knowledge.packs.column.actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((pack) => {
              const issues = packIssues(pack);
              const hidden = Math.max(0, issues.length - MAX_VISIBLE_ISSUES);
              // 停用的包不加载：数字列没有意义，显示「—」。
              //
              // 不能显示 0：0 会被读成「这个产品既没有利用面也没有 CVE」，而真相是
              // 「它根本没被加载」。停用状态要说在状态列，不能靠数字暗示。
              const enabled = pack.enabled !== false;
              const toggling = togglingProduct === pack.product;
              return (
                // 有 issue ⇒ 整行红。无条件加这个类名会让「没问题」也被读成告警，
                // 所以它必须由 issues.length 决定（反向断言在测试里）。
                <TableRow key={pack.product} className={issues.length > 0 ? "text-rose-600" : undefined}>
                  <TableCell className="font-medium">{pack.product}</TableCell>
                  <TableCell className="text-right tabular-nums">
                    {enabled ? String(totalOf(pack.entries)) : DASH}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {enabled ? String(totalOf(pack.vulns)) : DASH}
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    {/* 传入的是该产品自己的 severity；组件是**同一个** SeverityBar。 */}
                    {enabled ? <SeverityBar severity={pack.severity ?? {}} /> : <span>{DASH}</span>}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {enabled ? String(overrideCount(pack)) : DASH}
                  </TableCell>
                  <TableCell className="max-w-80 whitespace-normal">
                    {/* 停用是一等状态：状态列必须直接说「已停用」，而不是靠数字暗示。
                        issue 与停用状态**并存**：状态文件坏了的产品既停用、也有 issue，
                        只显示其中一个会把另一个事实藏起来。 */}
                    <div className="grid gap-1">
                      {!enabled ? (
                        <>
                          <Badge variant="secondary" className="w-fit">
                            {translate("knowledge.packs.disabled")}
                          </Badge>
                          <span className="text-xs">{translate("knowledge.packs.disabledHint")}</span>
                        </>
                      ) : null}
                      {issues.length === 0 ? (
                        // 空白会被读成「没检查」，正常也要有明确的「正常」。
                        enabled ? (
                          <span className="text-muted-foreground text-xs">{translate("knowledge.packs.ok")}</span>
                        ) : null
                      ) : (
                        <>
                          <Badge variant="destructive" className="w-fit">
                            {translate("knowledge.packs.issueCount", { count: issues.length })}
                          </Badge>
                          <ul className="grid gap-0.5 text-xs">
                            {issues.slice(0, MAX_VISIBLE_ISSUES).map((issue) => (
                              // key 用 issue 自身的身份（产品 + 文件 + 文案）：数组下标在
                              // 列表内容变化时会让 React 复用错节点；这里没有唯一 id，
                              // 三者拼起来足以区分同一产品下的不同 issue。
                              <li key={`${issue.product}\u0000${issue.ref}\u0000${issue.message}`}>{issue.message}</li>
                            ))}
                          </ul>
                          {hidden > 0 ? (
                            <span className="text-xs">
                              {translate("knowledge.packs.moreIssues", { count: hidden })}
                            </span>
                          ) : null}
                        </>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex justify-end gap-2">
                      {onToggleEnabled ? (
                        <Button
                          variant="outline"
                          size="sm"
                          // 只禁正在切换的那一行：全部禁掉会让用户以为整个列表卡死。
                          disabled={toggling}
                          onClick={() => onToggleEnabled(pack.product, !enabled)}
                        >
                          {enabled ? translate("knowledge.packs.disable") : translate("knowledge.packs.enable")}
                        </Button>
                      ) : null}
                      <Button variant="outline" size="sm" onClick={() => onOpen(pack.product)}>
                        {translate("knowledge.packs.view")}
                      </Button>
                      <Button
                        size="sm"
                        // 生成中只禁**正在生成的那一行**：全部禁掉会让用户以为整个列表卡死。
                        disabled={generating === pack.product}
                        onClick={() => onGenerate(pack.product)}
                      >
                        {translate("knowledge.packs.generate")}
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}
