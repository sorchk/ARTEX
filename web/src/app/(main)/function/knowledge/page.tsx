"use client";

import * as React from "react";

import { PackageSearchIcon, RefreshCwIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Spinner } from "@/components/ui/spinner";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { isKnowledgeNotInstalled, knowledgeError } from "@/lib/knowledge-error";
import type { KnowledgeOverview } from "@/lib/types";

import { SeverityBar } from "./_components/severity-bar";
import { StatTile } from "./_components/stat-tile";

// 失败快照。**保留原始 error**：
//   - notInstalled 用原始 error 判（isKnowledgeNotInstalled），不能用映射后的文案反判
//     —— 那会把「校验器不可用」这类被排除的 503 误升级成「未安装知识包」；
//   - 文案在**渲染时**才调 knowledgeError，catch 时不固化字符串，语言切换后
//     错误提示才会跟着换。
type LoadError = { err: unknown; notInstalled: boolean };

// 后端只吐两种布局（surface/packlayer.go 的 LayoutLayered / LayoutLegacy）。
// 认不出来的值按原文展示——不能悄悄显示成「分层」，那会把未知状态说成正常状态。
function layoutLabel(layout: string, translate: (key: string) => string): string {
  if (layout === "layered") return translate("knowledge.layout.layered");
  if (layout === "legacy") return translate("knowledge.layout.legacy");
  return layout;
}

// 本页只做骨架：统计卡 + 严重度分布 + 布局标记 + 空态。
// 产品列表在 Task 3、产品明细在 Task 4、实战度量在 Task 5。
export default function KnowledgePage() {
  const { t: translate } = useLiveTranslation();
  const [overview, setOverview] = React.useState<KnowledgeOverview | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<LoadError | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .knowledgeOverview()
      .then((o) => {
        setOverview(o);
        setError(null);
      })
      .catch((e: unknown) => {
        // 失败时清掉旧数据：否则 503 之后页面会继续展示上一次的统计卡，
        // 用户会以为当前知识包就是这个样子。
        setOverview(null);
        setError({ err: e, notInstalled: isKnowledgeNotInstalled(e) });
      })
      .finally(() => setLoading(false));
    // 依赖为空：错误文案改到渲染时才翻译（见 LoadError 注释），load 里已经不再
    // 读 liveT；语言切换靠渲染期重算，不需要重新请求。
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  // 503「未安装知识包」是明确状态，不能当成「0 个产品」的空数据。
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
            <Button variant="outline" size="sm" className="w-fit" onClick={load}>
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
            <Button variant="outline" size="sm" className="w-fit" onClick={load}>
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
