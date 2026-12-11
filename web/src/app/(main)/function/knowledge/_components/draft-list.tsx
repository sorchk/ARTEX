"use client";

import * as React from "react";

import { AlertTriangleIcon, ClipboardListIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { knowledgeError } from "@/lib/knowledge-error";
import type { KnowledgeDraft, KnowledgeValidationResult } from "@/lib/types";

// 草稿列表（Task 6）：把「校验 → 采纳 / 丢弃」这条闭环画出来。
//
// 四件事必须在这里做对，且都有渲染级测试（draft-list.test.cjs）：
//
// 1. **「采纳」只在 status === "validated" 时可用**。后端（server/knowledge_validate.go）
//    要求 status === "validated" **且**库里的校验报告 ok=true，否则 409。前端若把
//    按钮一律放开，用户点下去只会收到一个 409；所以这里 disabled + adoptHint 说明原因。
// 2. **校验结果要逐条展开**，而不是只说「校验未通过」。错误一条一发（destructive），
//    警告另列一栏。并且 **ok=false 但 errors 为空是可能的**（校验器非零退出却没
//    产出错误行，res.OK = len(errors)==0 && exit_code==0）——那时不能渲染
//    「校验未通过：0 个错误」，要单独说「校验器没有给出具体错误」。
//    后端（新版）会把失败原因提升成一条 error 填进 errors，所以正常情况下
//    errors 一定非空；但**旧服务端**仍可能给空数组，这里两件事都要做：
//    ① 空数组时照样渲染原因（退出码 + 校验器输出）；② 无论有没有 errors，
//    都把 report.output（校验器原文：超时提示、退出码 2 的环境问题、汇总行）
//    渲染出来——那才是「为什么失败」的真身，丢掉它就只剩一句没有细节的断言。
// 3. **采纳的 backup 可能是空串**。后端只在产品目录已存在时才备份，所以
//    「备份在 {{backup}}」在 backup==="" 时会渲染成一句残句，改用 adoptedSimple。
//
// 4. **取数失败 ≠「没有草稿」**（Task 8 Medium 1）。页面在 catch 里把 drafts 清成 []
//    并记下 error；若这里只按 rows.length 渲染，失败会显示「还没有草稿。」这句假陈述。
//    所以 error 有值时优先渲染错误提示 + 重试按钮（文案用 loadFailed，不复用 empty）。
//
// 丢弃是**删行**（后端 204 无响应体），所以这里不读返回值，成功后只刷新列表。

// 三态徽章。Badge 的 variant 只有 default/secondary/destructive/outline/ghost/link
// （components/ui/badge.tsx），**没有**颜色类，所以颜色落在 className 上。
// key 一律写成静态字面量：模板键（`knowledge.drafts.status.${status}`）在删键时
// 无人报红，i18n.test.cjs 只校验字面量。
const STATUS_STYLES: Record<KnowledgeDraft["status"], { labelKey: string; className: string }> = {
  editing: { labelKey: "knowledge.drafts.status.editing", className: "text-muted-foreground" },
  validated: { labelKey: "knowledge.drafts.status.validated", className: "text-emerald-600" },
  adopted: { labelKey: "knowledge.drafts.status.adopted", className: "text-blue-600" },
};

// updated_at 是后端的 ISO 字符串（types.ts 的 KnowledgeDraft.updated_at）。
// 认得出就本地化，认不出就原样展示——不在这里编一个时间出来。
function formatUpdated(raw: string): string {
  const at = new Date(raw);
  if (Number.isNaN(at.getTime())) return raw;
  return at.toLocaleString();
}

export interface DraftListProps {
  drafts: KnowledgeDraft[];
  /**
   * 草稿列表**取数失败**时页面记下的原始错误（Task 8 Medium 1）。
   * 有值时必须渲染错误提示 + 重试，**不能**落到「还没有草稿。」——
   * 那是把「取不到」说成「本来就没有」，与产品列表的 packsError 口径相矛盾。
   */
  error: unknown | null;
  /** 错误态的重试入口（页面传 load）。 */
  onRetry: () => void;
  /** 任何一次状态变更（校验 / 采纳 / 丢弃）之后刷新列表。 */
  onChanged: () => void;
  /** 打开该草稿的会话抽屉。 */
  onOpenChat: (draft: KnowledgeDraft) => void;
}

export function DraftList({ drafts, error, onRetry, onChanged, onOpenChat }: DraftListProps) {
  const { t: translate } = useLiveTranslation();
  // 校验结果按草稿 id 存：一次校验只影响那一行，刷新列表不该把别人的报告清掉。
  const [reports, setReports] = React.useState<Record<string, KnowledgeValidationResult>>({});
  // 正在进行的动作（草稿 id）：同一条草稿上的按钮在请求返回前禁用，避免重复点。
  const [busy, setBusy] = React.useState<string | null>(null);
  const rows = Array.isArray(drafts) ? drafts : [];

  const validate = async (draft: KnowledgeDraft): Promise<void> => {
    setBusy(draft.id);
    try {
      const result = await api.knowledgeValidateDraft(draft.id);
      setReports((current) => ({ ...current, [draft.id]: result }));
      // 后端拿 ok 会把 status 改成 validated（或把曾经 validated 的降回 editing），
      // 所以校验完必须刷新列表，否则徽章与按钮的可点状态都是旧的。
      onChanged();
    } catch (error: unknown) {
      toast.error(translate("knowledge.drafts.validateFailedToast", { message: localizedError(error, translate) }));
    } finally {
      setBusy(null);
    }
  };

  const adopt = async (draft: KnowledgeDraft): Promise<void> => {
    setBusy(draft.id);
    try {
      const result = await api.knowledgeAdoptDraft(draft.id);
      // backup 可能是空串（产品目录原本不存在 ⇒ 后端不备份），见文件头 3。
      const backup = String(result?.backup ?? "").trim();
      toast.success(
        backup === "" ? translate("knowledge.drafts.adoptedSimple") : translate("knowledge.drafts.adopted", { backup }),
      );
      onChanged();
    } catch (error: unknown) {
      toast.error(translate("knowledge.drafts.adoptFailed", { message: localizedError(error, translate) }));
    } finally {
      setBusy(null);
    }
  };

  const discard = async (draft: KnowledgeDraft): Promise<void> => {
    setBusy(draft.id);
    try {
      // 后端返回 204 无响应体（api.knowledgeDiscardDraft 是 post<void>），不读返回值。
      await api.knowledgeDiscardDraft(draft.id);
      onChanged();
    } catch (error: unknown) {
      toast.error(translate("knowledge.drafts.discardFailed", { message: localizedError(error, translate) }));
    } finally {
      setBusy(null);
    }
  };

  // 取数失败 vs「本来就没有草稿」是两个**不同的事实**，必须渲染成两句不同的话
  // （Task 8 Medium 1）。失败分支必须在前：失败时页面会把 drafts 清成 []，只按
  // rows.length 判断就会把「取不到」说成「还没有草稿。」——一句看着正常、实则假的陈述。
  // 文案不复用 knowledge.drafts.empty，重试入口照产品列表的 onRetry 范式。
  if (error !== null && error !== undefined) {
    return (
      <Card size="sm" className="gap-2">
        <CardHeader>
          <CardTitle className="text-sm">{translate("knowledge.drafts.title")}</CardTitle>
        </CardHeader>
        <CardContent>
          <Alert variant="destructive">
            <AlertTriangleIcon />
            <AlertTitle>
              {translate("knowledge.drafts.loadFailed", { message: knowledgeError(error, translate) })}
            </AlertTitle>
            <AlertDescription>
              <Button variant="outline" size="sm" className="w-fit" onClick={onRetry}>
                <RefreshCwIcon />
                {translate("common.retry")}
              </Button>
            </AlertDescription>
          </Alert>
        </CardContent>
      </Card>
    );
  }

  if (rows.length === 0) {
    return (
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <ClipboardListIcon />
          </EmptyMedia>
          <EmptyTitle>{translate("knowledge.drafts.empty")}</EmptyTitle>
          <EmptyDescription>{translate("knowledge.drafts.title")}</EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  return (
    <Card size="sm" className="gap-2">
      <CardHeader>
        <CardTitle className="text-sm">{translate("knowledge.drafts.title")}</CardTitle>
      </CardHeader>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{translate("knowledge.drafts.column.product")}</TableHead>
              <TableHead>{translate("knowledge.drafts.column.status")}</TableHead>
              <TableHead>{translate("knowledge.drafts.column.updated")}</TableHead>
              <TableHead className="text-right">{translate("knowledge.drafts.column.actions")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((draft) => {
              const style = STATUS_STYLES[draft.status];
              const report = reports[draft.id];
              const pending = busy === draft.id;
              // 采纳的门槛：后端只接受 status === "validated"（见文件头 1）。
              const canAdopt = draft.status === "validated";
              return (
                <React.Fragment key={draft.id}>
                  <TableRow>
                    <TableCell className="font-medium">{draft.product}</TableCell>
                    <TableCell>
                      {style === undefined ? (
                        // 词表外的状态（后端将来新增的档）：原样展示，不吞掉数据。
                        <Badge variant="outline">{draft.status}</Badge>
                      ) : (
                        <Badge variant="outline" className={style.className}>
                          {translate(style.labelKey)}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs tabular-nums">
                      {formatUpdated(draft.updated_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex flex-wrap justify-end gap-2">
                        <Button variant="outline" size="sm" disabled={pending} onClick={() => void validate(draft)}>
                          {translate("knowledge.drafts.validate")}
                        </Button>
                        <AlertDialog>
                          <AlertDialogTrigger asChild>
                            {/* 门槛不满足时按钮禁用，并把「为什么」写进 title + 下方的说明文案。 */}
                            <Button
                              size="sm"
                              disabled={pending || !canAdopt}
                              title={canAdopt ? undefined : translate("knowledge.drafts.adoptHint")}
                            >
                              {translate("knowledge.drafts.adopt")}
                            </Button>
                          </AlertDialogTrigger>
                          <AlertDialogContent>
                            <AlertDialogHeader>
                              <AlertDialogTitle>{translate("knowledge.drafts.adoptConfirmTitle")}</AlertDialogTitle>
                              <AlertDialogDescription>
                                {translate("knowledge.drafts.adoptConfirmBody")}
                              </AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogCancel>{translate("common.cancel")}</AlertDialogCancel>
                              <AlertDialogAction onClick={() => void adopt(draft)}>
                                {translate("knowledge.drafts.adopt")}
                              </AlertDialogAction>
                            </AlertDialogFooter>
                          </AlertDialogContent>
                        </AlertDialog>
                        <AlertDialog>
                          <AlertDialogTrigger asChild>
                            <Button variant="destructive" size="sm" disabled={pending}>
                              {translate("knowledge.drafts.discard")}
                            </Button>
                          </AlertDialogTrigger>
                          <AlertDialogContent>
                            <AlertDialogHeader>
                              <AlertDialogTitle>{translate("knowledge.drafts.discardConfirmTitle")}</AlertDialogTitle>
                              <AlertDialogDescription>
                                {translate("knowledge.drafts.discardConfirmBody")}
                              </AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogCancel>{translate("common.cancel")}</AlertDialogCancel>
                              <AlertDialogAction onClick={() => void discard(draft)}>
                                {translate("knowledge.drafts.discard")}
                              </AlertDialogAction>
                            </AlertDialogFooter>
                          </AlertDialogContent>
                        </AlertDialog>
                        <Button variant="outline" size="sm" onClick={() => onOpenChat(draft)}>
                          {translate("knowledge.drafts.chat")}
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                  {report === undefined ? null : (
                    <TableRow>
                      <TableCell colSpan={4} className="whitespace-normal">
                        <ValidationReport report={report} />
                      </TableCell>
                    </TableRow>
                  )}
                </React.Fragment>
              );
            })}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

// 校验报告：ok ⇒ 一行绿字；失败 ⇒ 错误清单（destructive）+ 警告清单（次要色）。
// errors 为空但 ok=false 是真实存在的分支，见文件头 2。
function ValidationReport({ report }: { report: KnowledgeValidationResult }) {
  const { t: translate } = useLiveTranslation();
  const errors = Array.isArray(report.errors) ? report.errors : [];
  const warnings = Array.isArray(report.warnings) ? report.warnings : [];
  // report.output 是校验器的**原文**（去掉 ERROR/WARN 行之后的剩余部分）：
  // 超时提示、退出码 2 的环境问题（缺 PyYAML 时校验器打印的原文）、汇总行都在
  // 里面。它才是「为什么失败」的真身，必须渲染出来。
  const output = typeof report.output === "string" ? report.output.trim() : "";
  const exitCode = typeof report.exit_code === "number" ? report.exit_code : null;
  // 三态用变量拆开：ok / 失败但没细则 / 失败带错误列表。三者文案完全不同，
  // 尤其「失败但没有可显示的错误」不能渲染成一片空白（用户会以为校验通过了），
  // 也不能渲染成「0 个错误」。
  let verdict: React.ReactNode;
  if (report.ok) {
    verdict = <p className="text-emerald-600 text-sm">{translate("knowledge.drafts.validateOk")}</p>;
  } else if (errors.length === 0) {
    verdict = (
      <Alert variant="destructive">
        <AlertTitle>{translate("knowledge.drafts.validateFailedNoDetail")}</AlertTitle>
        <AlertDescription>
          {/* 没有错误明细时，退出码 + 校验器原文就是全部原因，必须显示出来，
              否则用户看到的仍是一句「没有给出具体错误」的空话。 */}
          <div className="grid gap-1 text-xs">
            {exitCode === null ? null : <p>{translate("knowledge.drafts.validateExitCode", { code: exitCode })}</p>}
            {output === "" ? null : <p className="whitespace-pre-wrap">{output}</p>}
          </div>
        </AlertDescription>
      </Alert>
    );
  } else {
    verdict = (
      <Alert variant="destructive">
        {/* 传 count：这条键是复数键（基键 + _one + _other）。 */}
        <AlertTitle>{translate("knowledge.drafts.validateFailed", { count: errors.length })}</AlertTitle>
        <AlertDescription>
          <div className="grid gap-1">
            {exitCode === null ? null : (
              <p className="text-xs">{translate("knowledge.drafts.validateExitCode", { code: exitCode })}</p>
            )}
            <ul className="grid gap-0.5 text-xs">
              {errors.map((message, index) => (
                // 校验器的错误行没有唯一 id，可能重复（同一句话报两次），
                // 所以下标参与 key：纯内容 key 会在重复时报冲突。
                <li key={`${index}:${message}`}>{message}</li>
              ))}
            </ul>
          </div>
        </AlertDescription>
      </Alert>
    );
  }

  return (
    <div className="grid gap-2">
      {verdict}
      {warnings.length === 0 ? null : (
        <div className="text-muted-foreground text-sm">
          <p>{translate("knowledge.drafts.warnings", { count: warnings.length })}</p>
          <ul className="grid gap-0.5 text-xs">
            {warnings.map((message, index) => (
              <li key={`${index}:${message}`}>{message}</li>
            ))}
          </ul>
        </div>
      )}
      {/* 校验器原文：折叠起来但**在**页面上。它常是唯一能解释失败的东西
          （退出码 2 的环境提示、汇总行、被截断前的最后几行）。 */}
      {output === "" ? null : (
        <details className="text-muted-foreground text-xs">
          <summary className="cursor-pointer">{translate("knowledge.drafts.validateOutputTitle")}</summary>
          <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded border p-2 text-[11px]">
            {output}
          </pre>
        </details>
      )}
      {report.truncated ? (
        <p className="text-amber-600 text-xs">{translate("knowledge.drafts.validateTruncated")}</p>
      ) : null}
    </div>
  );
}
