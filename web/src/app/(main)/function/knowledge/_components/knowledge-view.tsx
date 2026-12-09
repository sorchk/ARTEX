"use client";

import { PackageSearchIcon, RefreshCwIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Spinner } from "@/components/ui/spinner";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { knowledgeError } from "@/lib/knowledge-error";
import type { KnowledgeOverview } from "@/lib/types";

import type { KnowledgeLoadError } from "./knowledge-load-error";
import { SeverityBar } from "./severity-bar";
import { StatTile } from "./stat-tile";

// 失败快照的类型与构造都在 knowledge-load-error.ts（纯函数，可在生产位置被测试
// 直接钉住）。这里只消费它，不重新定义。
//
// `notInstalled` 已经由 toLoadError 基于**原始 error** 判好，view 直接用：
// 它不重新判一次，也不拿映射后的文案反判——那会把「校验器不可用」这类被排除的
// 503 误升级成「未安装知识包」。错误**文案**仍然在这里（渲染期）才调
// knowledgeError，所以语言切换会跟着换。
//
// 页面状态 → 渲染的纯函数部分。抽出来是为了让测试能用 props 直接驱动每一个状态：
// 页面组件的 loading 初值是 true，renderToStaticMarkup 又不跑 useEffect，
// 整页在测试里只会渲染出标题 + Spinner，统计卡/空态/错误分支全是零覆盖。
//
// 这里**不持有任何状态**，`load` 属于页面；通知/重试一律走 onRetry。
// 两个派生判断（notInstalled、isEmptyPack）留在渲染期计算：它们是**渲染语义**，
// 不是取数副作用，page 的 catch 只负责把原始 error 存下来。
export interface KnowledgeViewProps {
  overview: KnowledgeOverview | null;
  loading: boolean;
  error: KnowledgeLoadError | null;
  onRetry: () => void;
}

// 后端只吐两种布局（surface/packlayer.go 的 LayoutLayered / LayoutLegacy）。
// 认不出来的值按原文展示——不能悄悄显示成「分层」，那会把未知状态说成正常状态。
function layoutLabel(layout: string, translate: (key: string) => string): string {
  if (layout === "layered") return translate("knowledge.layout.layered");
  if (layout === "legacy") return translate("knowledge.layout.legacy");
  return layout;
}

// 本页只做骨架：统计卡 + 严重度分布 + 布局标记 + 空态。
// 产品列表在 Task 3、产品明细在 Task 4、实战度量在 Task 5。
export function KnowledgeView({ overview, loading, error, onRetry }: KnowledgeViewProps) {
  const { t: translate } = useLiveTranslation();

  // 503「未安装知识包」是明确状态，不能当成「0 个产品」的空数据。
  // 判据由 toLoadError 基于**原始 error** 算好，这里只读，不重判、不看文案。
  const notInstalled = error?.notInstalled ?? false;
  // 「装了包但一个产品都没有」也要落到空态：api.knowledgeOverview() 永远返回对象，
  // 所以单靠 overview === null 判断的话这条分支永远走不到。
  const isEmptyPack = overview !== null && overview.products_total === 0;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{translate("knowledge.title")}</h1>
        <p className="text-muted-foreground text-sm">{translate("knowledge.description")}</p>
      </div>

      {loading ? (
        <div className="text-muted-foreground flex items-center gap-2 py-4 text-sm">
          <Spinner />
          <span>{translate("knowledge.loading")}</span>
        </div>
      ) : null}

      {!loading && notInstalled ? (
        <Alert>
          <PackageSearchIcon />
          <AlertTitle>{translate("knowledge.notInstalled")}</AlertTitle>
          <AlertDescription className="grid gap-2">
            <span>{translate("knowledge.empty.description")}</span>
            <Button variant="outline" size="sm" className="w-fit" onClick={onRetry}>
              <RefreshCwIcon />
              {translate("common.retry")}
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      {!loading && error && !notInstalled ? (
        <Alert variant="destructive">
          <PackageSearchIcon />
          <AlertTitle>
            {translate("knowledge.loadFailed", { message: knowledgeError(error.err, translate) })}
          </AlertTitle>
          <AlertDescription>
            <Button variant="outline" size="sm" className="w-fit" onClick={onRetry}>
              <RefreshCwIcon />
              {translate("common.retry")}
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      {!loading && !error && (overview === null || isEmptyPack) ? (
        <Empty>
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <PackageSearchIcon />
            </EmptyMedia>
            <EmptyTitle>{translate("knowledge.empty.title")}</EmptyTitle>
            <EmptyDescription>{translate("knowledge.empty.description")}</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : null}

      {!loading && !error && overview !== null && !isEmptyPack ? (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <StatTile
              label={translate("knowledge.stats.products")}
              value={String(overview.products_loaded)}
              hint={translate("knowledge.stats.productsHint", {
                loaded: overview.products_loaded,
                total: overview.products_total,
              })}
              // 有产品包没能加载时，产品数与总数不一致本身就是告警。
              tone={overview.products_loaded < overview.products_total ? "red" : undefined}
            />
            <StatTile label={translate("knowledge.stats.entries")} value={String(overview.entries)} />
            <StatTile label={translate("knowledge.stats.capabilities")} value={String(overview.capabilities)} />
            <StatTile label={translate("knowledge.stats.signals")} value={String(overview.signals)} />
            <StatTile label={translate("knowledge.stats.vulns")} value={String(overview.vulns)} />
            <StatTile label={translate("knowledge.stats.techs")} value={String(overview.techs)} />
          </div>

          <Card size="sm" className="gap-2">
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
                {translate("knowledge.severity.title")}
                {overview.layout ? (
                  <Badge variant="outline" className="font-normal">
                    {translate("knowledge.layout")}: {layoutLabel(overview.layout, translate)}
                  </Badge>
                ) : null}
              </CardTitle>
            </CardHeader>
            <CardContent>
              <SeverityBar severity={overview.severity} />
            </CardContent>
          </Card>
        </>
      ) : null}
    </div>
  );
}
