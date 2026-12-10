"use client";

import * as React from "react";

import type { TFunction } from "i18next";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type {
  KnowledgeComparison,
  KnowledgeComparisonGroup,
  KnowledgeOverview,
  KnowledgeWindowMetrics,
} from "@/lib/types";

// 实战度量区（Task 5）。
//
// 三件事必须在这里做对，都有渲染级测试（metrics-panel.test.cjs）：
//
// 1. 对比数据**自己取**（`api.knowledgeComparison()`）。父层 KnowledgeView 拿的是
//    `/knowledge/overview`，里面没有 comparison；而 page 层的 overview 可能是 null，
//    在那里取数会让「度区块」跟着整页错误分支一起消失。
// 2. 取不到对比数据就**说取不到**（`knowledge.metrics.comparisonFailed`），绝不画一串
//    0：`total_missed_signals = 0` 是「没有漏判」这个结论，而「请求失败」根本不是
//    这个结论。静默归零等于用假数据做了一次安全陈述。
// 3. 漏判候选（`missed_signals`）> 0 的单元格才标红。无条件标红会让「0 漏判」也
//    长成告警色，反过来漏标就把真正的缺口埋了；两个方向在测试里都有反向断言。
//
// 数值格式化只有一条规则：`avg_*` 保留 2 位小数并去掉尾随 0（1.5 / 0 / 2.25），
// 计数原样取整。后端给的是 float64，直接 `{String(value)}` 会渲染出
// `1.5000000000000002` 这种把用户当解析器的东西。

export interface MetricsPanelProps {
  metrics: KnowledgeOverview["metrics"];
  /** 「带缺口生成知识包」：本任务只把弹窗打开（产品名留空，由用户在弹窗里填）。 */
  onFillGap: (product: string) => void;
}

// 两个窗口的行顺序固定为 7 → 30：行标签来自 `knowledge.metrics.window` 的 {{days}}，
// 顺序变了文案就会对不上数据。
const WINDOWS = [
  { key: "window_7d", days: 7 },
  { key: "window_30d", days: 30 },
] as const;

type WindowKey = (typeof WINDOWS)[number]["key"];

type NumberFormat = "count" | "avg";

interface WindowColumn {
  label: string;
  pick: (window: KnowledgeWindowMetrics) => number;
  format: NumberFormat;
  /** 该列的 0 是「没问题」，> 0 才是缺口 ⇒ 只有这些列会标红。 */
  alertWhenPositive?: boolean;
}

const WINDOW_COLUMNS: readonly WindowColumn[] = [
  { label: "knowledge.metrics.column.taskCount", pick: (w) => w.tasks, format: "count" },
  { label: "knowledge.metrics.column.rounds", pick: (w) => w.rounds, format: "count" },
  { label: "knowledge.metrics.column.armed", pick: (w) => w.avg_armed, format: "avg" },
  { label: "knowledge.metrics.column.parked", pick: (w) => w.avg_parked, format: "avg" },
  { label: "knowledge.metrics.column.na", pick: (w) => w.avg_na, format: "avg" },
  { label: "knowledge.metrics.column.missed", pick: (w) => w.missed_signals, format: "count", alertWhenPositive: true },
  { label: "knowledge.metrics.column.orphan", pick: (w) => w.orphan_grants, format: "count" },
  { label: "knowledge.metrics.column.revoked", pick: (w) => w.revoked_grants, format: "count" },
];

interface ComparisonColumn {
  label: string;
  pick: (group: KnowledgeComparisonGroup) => number;
  format: NumberFormat;
}

// 对比表的 5 列：任务数、平均 armed、平均漏洞数、漏判候选合计、过授候选合计。
// 「平均漏洞数」取 `avg_findings`（后端 knowledge_comparison 的口径），不是
// `avg_confirmed_findings`——后者只会出现在「已确认」的场景里，用在这里会低报。
const COMPARISON_COLUMNS: readonly ComparisonColumn[] = [
  { label: "knowledge.metrics.column.taskCount", pick: (g) => g.tasks, format: "count" },
  { label: "knowledge.metrics.column.armed", pick: (g) => g.avg_armed, format: "avg" },
  { label: "knowledge.metrics.column.findings", pick: (g) => g.avg_findings, format: "avg" },
  { label: "knowledge.metrics.column.missed", pick: (g) => g.total_missed_signals, format: "count" },
  { label: "knowledge.metrics.column.orphan", pick: (g) => g.total_orphan_grants, format: "count" },
];

const COMPARISON_ROWS = [
  { key: "enabled", label: "knowledge.metrics.comparison.enabled" },
  { key: "disabled", label: "knowledge.metrics.comparison.disabled" },
] as const;

// 上游变了也不白屏：非数字一律按 0 处理（字段缺失时 `undefined` 会被格式化成
// "NaN" 或 "undefined"，那比 0 更像乱码）。
function toNumber(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

// props 的类型是完整契约，但组件不依赖「上游永远完整」：现有测试夹具就用
// `metrics: {}` 渲染过整个页面，少一个 window 就整页白屏的代价太大。
function readWindow(metrics: MetricsPanelProps["metrics"] | null | undefined, key: WindowKey): KnowledgeWindowMetrics {
  const raw: Partial<KnowledgeWindowMetrics> | null | undefined = metrics?.[key];
  return {
    tasks: toNumber(raw?.tasks),
    rounds: toNumber(raw?.rounds),
    avg_armed: toNumber(raw?.avg_armed),
    avg_parked: toNumber(raw?.avg_parked),
    avg_na: toNumber(raw?.avg_na),
    missed_signals: toNumber(raw?.missed_signals),
    orphan_grants: toNumber(raw?.orphan_grants),
    revoked_grants: toNumber(raw?.revoked_grants),
  };
}

function formatValue(value: number, format: NumberFormat): string {
  const safe = toNumber(value);
  // 计数取整；avg 保留两位并去掉尾随 0（String(1.5) === "1.5"、String(0) === "0"）。
  if (format === "count") return String(Math.round(safe));
  return String(Math.round(safe * 100) / 100);
}

type ComparisonState =
  | { status: "loading"; data: null; error: null }
  | { status: "ready"; data: KnowledgeComparison; error: null }
  | { status: "error"; data: null; error: unknown };

export function MetricsPanel({ metrics, onFillGap }: MetricsPanelProps) {
  const { t: translate } = useLiveTranslation();
  const [comparison, setComparison] = React.useState<ComparisonState>({
    status: "loading",
    data: null,
    error: null,
  });

  // 对比数据与本组件挂载同寿：它不随 metrics 变化（服务端按全部任务统计），
  // 所以依赖数组恒为空。失败落进 error 分支，不重试、不静默归零。
  React.useEffect(() => {
    let cancelled = false;
    api
      .knowledgeComparison()
      .then((data) => {
        if (!cancelled) setComparison({ status: "ready", data, error: null });
      })
      .catch((error: unknown) => {
        if (!cancelled) setComparison({ status: "error", data: null, error });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const windows = WINDOWS.map((window) => ({ ...window, numbers: readWindow(metrics, window.key) }));
  const measured = windows.some((window) => window.numbers.tasks > 0 || window.numbers.rounds > 0);
  // 缺口 = 任一窗口的漏判候选 > 0。「带缺口生成知识包」只在这个前提下出现：
  // 没有缺口时给这个按钮，等于鼓励用户重复生成一份没问题的知识包。
  const hasGap = windows.some((window) => window.numbers.missed_signals > 0);

  const title = (
    <CardHeader>
      <CardTitle className="text-sm">{translate("knowledge.metrics.title")}</CardTitle>
    </CardHeader>
  );

  // 空态：两个窗口既没任务也没轮次 ⇒ 这里没有任何可说的数字。不画表头、不画一行 0。
  if (!measured) {
    return (
      <Card size="sm" className="gap-2">
        {title}
        <CardContent>
          <div className="text-muted-foreground text-sm">{translate("knowledge.metrics.empty")}</div>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card size="sm" className="gap-2">
      {title}
      <CardContent className="grid gap-4">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead />
              {WINDOW_COLUMNS.map((column) => (
                <TableHead key={column.label} className="text-right">
                  {translate(column.label)}
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {windows.map((window) => (
              <TableRow key={window.key}>
                <TableCell className="font-medium">
                  {translate("knowledge.metrics.window", { days: window.days })}
                </TableCell>
                {WINDOW_COLUMNS.map((column) => {
                  const value = column.pick(window.numbers);
                  return (
                    // 标红由数值决定，不无条件加：0 漏判也是这同一套单元格。
                    <TableCell
                      key={column.label}
                      className={
                        column.alertWhenPositive && value > 0
                          ? "text-right text-rose-600 tabular-nums"
                          : "text-right tabular-nums"
                      }
                    >
                      {formatValue(value, column.format)}
                    </TableCell>
                  );
                })}
              </TableRow>
            ))}
          </TableBody>
        </Table>

        {hasGap ? (
          <Button variant="outline" size="sm" className="w-fit" onClick={() => onFillGap("")}>
            {translate("knowledge.metrics.fillGap")}
          </Button>
        ) : null}

        <div className="grid gap-2">
          <div className="font-medium text-sm">{translate("knowledge.metrics.comparison")}</div>
          {comparisonBody(comparison, translate)}
        </div>
      </CardContent>
    </Card>
  );
}

// 三个状态各自整块渲染（不用嵌套三元：三个分支的条件完全不同，嵌套会让人以为
// 「error 是 loading 的子情形」）。
//   - 加载中**不**占位数字：先显示 0 再跳成真实值，用户会把那个 0 读成结论；
//   - 失败 ⇒ `comparisonFailed`，不静默归零；
//   - ready ⇒ `api.knowledgeComparison()` 没有 null 兜底（api.ts 直接返回 wire），
//     所以分组缺失也按「取不到」处理（见 ComparisonTable）。
function comparisonBody(comparison: ComparisonState, translate: TFunction): React.ReactNode {
  if (comparison.status === "loading") return <Spinner />;
  if (comparison.status === "error") {
    return (
      <div className="text-rose-600 text-xs">
        {translate("knowledge.metrics.comparisonFailed", {
          message: localizedError(comparison.error, translate),
        })}
      </div>
    );
  }
  return <ComparisonTable data={comparison.data} translate={translate} />;
}

function ComparisonTable({ data, translate }: { data: KnowledgeComparison | null | undefined; translate: TFunction }) {
  const enabled = data?.enabled;
  const disabled = data?.disabled;
  if (!enabled || !disabled) {
    return (
      <div className="text-rose-600 text-xs">{translate("knowledge.metrics.comparisonFailed", { message: "" })}</div>
    );
  }
  const groups: { key: string; label: string; group: KnowledgeComparisonGroup }[] = COMPARISON_ROWS.map((row) => ({
    ...row,
    group: row.key === "enabled" ? enabled : disabled,
  }));
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead />
          {COMPARISON_COLUMNS.map((column) => (
            <TableHead key={column.label} className="text-right">
              {translate(column.label)}
            </TableHead>
          ))}
        </TableRow>
      </TableHeader>
      <TableBody>
        {groups.map((row) => (
          <TableRow key={row.key}>
            <TableCell className="font-medium">{translate(row.label)}</TableCell>
            {COMPARISON_COLUMNS.map((column) => (
              <TableCell key={column.label} className="text-right tabular-nums">
                {formatValue(column.pick(row.group), column.format)}
              </TableCell>
            ))}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
