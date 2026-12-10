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
}

// 状态列最多列几条 issue 的 message：再多就会把行高撑到看不出是哪一行。
const MAX_VISIBLE_ISSUES = 3;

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

export function PackTable({ packs, onOpen, generating, onGenerate }: PackTableProps) {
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
              return (
                // 有 issue ⇒ 整行红。无条件加这个类名会让「没问题」也被读成告警，
                // 所以它必须由 issues.length 决定（反向断言在测试里）。
                <TableRow key={pack.product} className={issues.length > 0 ? "text-rose-600" : undefined}>
                  <TableCell className="font-medium">{pack.product}</TableCell>
                  <TableCell className="text-right tabular-nums">{String(totalOf(pack.entries))}</TableCell>
                  <TableCell className="text-right tabular-nums">{String(totalOf(pack.vulns))}</TableCell>
                  <TableCell className="whitespace-normal">
                    {/* 传入的是该产品自己的 severity；组件是**同一个** SeverityBar。 */}
                    <SeverityBar severity={pack.severity ?? {}} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{String(overrideCount(pack))}</TableCell>
                  <TableCell className="max-w-80 whitespace-normal">
                    {issues.length === 0 ? (
                      // 空白会被读成「没检查」，正常也要有明确的「正常」。
                      <span className="text-muted-foreground text-xs">{translate("knowledge.packs.ok")}</span>
                    ) : (
                      <div className="grid gap-1">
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
                          <span className="text-xs">{translate("knowledge.packs.moreIssues", { count: hidden })}</span>
                        ) : null}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex justify-end gap-2">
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
