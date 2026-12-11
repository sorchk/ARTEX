"use client";

import { AlertTriangleIcon, PackageSearchIcon, PlusIcon, RefreshCwIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Spinner } from "@/components/ui/spinner";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { knowledgeError } from "@/lib/knowledge-error";
import type { KnowledgeIssue, KnowledgeOverview, KnowledgePack } from "@/lib/types";

import type { KnowledgeLoadError } from "./knowledge-load-error";
import { MetricsPanel } from "./metrics-panel";
import { PackTable } from "./pack-table";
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
  /** 产品包列表（Task 3）。取数失败时 packsError 有值，列表区改展错误而不是空态。 */
  packs: KnowledgePack[];
  packsError: unknown | null;
  generating: string | null;
  onOpen: (product: string) => void;
  onGenerate: (product: string) => void;
  /**
   * 实战度量区「带缺口生成知识包」：打开生成弹窗（产品名留空）。
   * 放在 view 层而不是 page 层，是因为度区块本身住在 view 里（page 的 overview
   * 可能是 null，若由 page 取 metrics 会在错误分支里丢字段）。
   */
  onFillGap: (product: string) => void;
  /**
   * 页面标题旁的「新建知识包」：**新建一个产品**的知识包（产品名在弹窗里填）。
   *
   * 它与两个已有入口的区别是「产品名从哪来」：
   *   - 行内「生成知识包」：产品名 = 该行已有产品（重生成一份草稿）；
   *   - 度量区「带缺口生成知识包」：产品名留空，但那个按钮**只在有漏判候选时**
   *     才出现（没缺口时给这个按钮等于鼓励用户重复生成一份没问题的知识包）；
   *   - 本按钮：恒显示，是「我就是要新建一个产品包」的唯一稳定入口。
   * 所以它挂在页头（恒可见），而不是挂在任何一个会消失的分支里。
   */
  onCreateNew: () => void;
  /**
   * 启用 / 停用一个产品知识包（PLAN-C）。enabled 是**目标状态**。
   * 不传时列表不显示开关（列表自己降级，不假装能做这件事）。
   */
  onToggleEnabled?: (product: string, enabled: boolean) => void;
  /** 正在切换的产品（切换中禁掉那一行的开关）。 */
  togglingProduct?: string | null;
}

// 后端只吐两种布局（surface/packlayer.go 的 LayoutLayered / LayoutLegacy）。
// 认不出来的值按原文展示——不能悄悄显示成「分层」，那会把未知状态说成正常状态。
function layoutLabel(layout: string, translate: (key: string) => string): string {
  if (layout === "layered") return translate("knowledge.layout.layered");
  if (layout === "legacy") return translate("knowledge.layout.legacy");
  return layout;
}

// 「全部产品加载失败」时最多列几条 issue 的说明：再多的说明就不再是提示，而是噪音；
// 剩下的用「还有 N 条」如实交代（与产品列表状态列同一口径）。
const MAX_FAILURE_ISSUES = 5;

export function KnowledgeView({
  overview,
  loading,
  error,
  onRetry,
  packs,
  packsError,
  generating,
  onOpen,
  onGenerate,
  onFillGap,
  onCreateNew,
  onToggleEnabled,
  togglingProduct = null,
}: KnowledgeViewProps) {
  const { t: translate } = useLiveTranslation();

  // 503「未安装知识包」是明确状态，不能当成「0 个产品」的空数据。
  // 判据由 toLoadError 基于**原始 error** 算好，这里只读，不重判、不看文案。
  const notInstalled = error?.notInstalled ?? false;
  // 「装了包但一个产品都没有」也要落到空态：api.knowledgeOverview() 永远返回对象，
  // 所以单靠 overview === null 判断的话这条分支永远走不到。
  const isEmptyPack = overview !== null && overview.products_total === 0;
  // N6：装载成功、但**一个产品都没装进来**。这时 severity 是空对象，SeverityBar 会
  // 打「暂时没有利用面」——而真相是「产品全都加载失败了」。两句都在描述「没有数据」，
  // 一句是真话、一句是假话，所以这个状态必须单独说：红色提示 + 具体 issue 列表。
  const allProductsFailed = overview !== null && overview.products_loaded === 0 && overview.products_total > 0;
  // 停用的产品数：组件不依赖「上游一定归一化过」（少一个字段就整页崩的代价太大），
  // 老服务端没有这个字段时按 0 处理（没有停用的产品）。
  const disabledCount = overview?.products_disabled ?? 0;
  const failureIssues: KnowledgeIssue[] = allProductsFailed ? (overview.issues ?? []) : [];
  const hiddenFailureIssues = Math.max(0, failureIssues.length - MAX_FAILURE_ISSUES);

  return (
    // flex-1 已移除：外层 page.tsx 现在是一个 flex 容器（见那里的 gap），
    // 这里若还留 flex-1，视图会被拉满整屏高度，把草稿区顶到首屏之外。
    <div className="flex flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{translate("knowledge.title")}</h1>
          <p className="text-muted-foreground text-sm">{translate("knowledge.description")}</p>
        </div>
        {/* 新建产品知识包：恒显示。挂在页头而不是产品列表里，是为了让
            「一个产品都还没有」时也看得见入口。 */}
        <Button size="sm" onClick={onCreateNew}>
          <PlusIcon />
          {translate("knowledge.packs.create")}
        </Button>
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
              // 停用的产品是**主动**关掉的，不是加载失败，所以要单独说，
              // 不能混进「共 N 个，已加载 M 个」的差额里让人以为坏了。
              hint={
                disabledCount > 0
                  ? translate("knowledge.stats.productsHintDisabled", {
                      loaded: overview.products_loaded,
                      total: overview.products_total,
                      disabled: disabledCount,
                    })
                  : translate("knowledge.stats.productsHint", {
                      loaded: overview.products_loaded,
                      total: overview.products_total,
                    })
              }
              // 只有「该加载却没加载」才是告警；停用的产品不算。
              tone={
                overview.products_loaded < overview.products_total - disabledCount ? "red" : undefined
              }
            />
            <StatTile label={translate("knowledge.stats.entries")} value={String(overview.entries)} />
            <StatTile label={translate("knowledge.stats.capabilities")} value={String(overview.capabilities)} />
            <StatTile label={translate("knowledge.stats.signals")} value={String(overview.signals)} />
            <StatTile label={translate("knowledge.stats.vulns")} value={String(overview.vulns)} />
            <StatTile label={translate("knowledge.stats.techs")} value={String(overview.techs)} />
          </div>

          {/* 实战度量区：紧跟统计卡（同一个「这个知识包现在什么样」的语境）。
              它自己取对比数据，所以这里只传 metrics + 打开弹窗的回调。 */}
          <MetricsPanel metrics={overview.metrics} onFillGap={onFillGap} />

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
              {allProductsFailed ? (
                // N6：不画 SeverityBar。空条形图 + 「暂时没有利用面」会把「加载失败」
                // 说成「这个包本来就没有利用面」，是假陈述；这里如实说失败并列出原因。
                <Alert variant="destructive">
                  <AlertTriangleIcon />
                  <AlertTitle>{translate("knowledge.packs.allFailed")}</AlertTitle>
                  {failureIssues.length > 0 ? (
                    <AlertDescription>
                      <ul className="grid gap-1 text-xs">
                        {failureIssues.slice(0, MAX_FAILURE_ISSUES).map((issue) => (
                          // 同 pack-table：key 取 issue 自身身份，不用数组下标。
                          <li key={`${issue.product}\u0000${issue.ref}\u0000${issue.message}`}>
                            {translate("knowledge.packs.issueRef", {
                              product: issue.product,
                              message: issue.message,
                            })}
                          </li>
                        ))}
                      </ul>
                      {hiddenFailureIssues > 0 ? (
                        <span className="text-xs">
                          {translate("knowledge.packs.moreIssues", { count: hiddenFailureIssues })}
                        </span>
                      ) : null}
                    </AlertDescription>
                  ) : null}
                </Alert>
              ) : (
                <SeverityBar severity={overview.severity} />
              )}
            </CardContent>
          </Card>

          {/* 产品列表取数失败时不能落到「还没有任何产品知识包」——那会把取数失败
              说成「本来就没有」，与 N6 同一个假陈述问题。 */}
          {packsError ? (
            <Alert variant="destructive">
              <AlertTriangleIcon />
              <AlertTitle>
                {translate("knowledge.packs.loadFailed", { message: knowledgeError(packsError, translate) })}
              </AlertTitle>
              <AlertDescription>
                <Button variant="outline" size="sm" className="w-fit" onClick={onRetry}>
                  <RefreshCwIcon />
                  {translate("common.retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : (
            <PackTable
              packs={packs}
              onOpen={onOpen}
              generating={generating}
              onGenerate={onGenerate}
              onToggleEnabled={onToggleEnabled}
              togglingProduct={togglingProduct}
            />
          )}
        </>
      ) : null}
    </div>
  );
}
