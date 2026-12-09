"use client";

import { Badge } from "@/components/ui/badge";
import { useLiveTranslation } from "@/i18n/use-live-translation";

// 后端的 severity 键是 `severity_hint` 的原文（server/knowledge_packs.go 的
// knowledgeSeverityCounts：空串归 "unknown"）。这些是**数据**，不是文案，所以显示前
// 一律过 `knowledge.severity.*` i18n 键；不在下表里的键按约定忽略（后端只产出这几种）。
// 顺序即展示顺序：严重 → 轻微。
const SEVERITIES = [
  { key: "high", className: "bg-rose-500" },
  { key: "medium", className: "bg-amber-500" },
  { key: "low", className: "bg-sky-500" },
  { key: "info", className: "bg-slate-400" },
  { key: "unknown", className: "bg-muted-foreground/40" },
] as const;

// 一条按比例绘制的横向堆叠条 + 下面的数量徽标。只有一条，不需要图表库：
// 每段是 span + 百分比宽度，SSR 也能直接出结果。
// 组件自己不出标题——标题由使用方给（本页放在 CardHeader，Task 3 的表格列头同理）。
export function SeverityBar({ severity }: { severity: Record<string, number> }) {
  const { t: translate } = useLiveTranslation();
  const rows = SEVERITIES.map((entry) => ({ ...entry, count: severity[entry.key] ?? 0 }));
  const total = rows.reduce((sum, row) => sum + row.count, 0);
  const present = rows.filter((row) => row.count > 0);

  if (total === 0) {
    return <p className="text-muted-foreground text-sm">{translate("knowledge.severity.empty")}</p>;
  }

  return (
    <div className="grid gap-2">
      <div className="bg-muted flex h-2.5 w-full overflow-hidden rounded-full" aria-hidden="true">
        {present.map((row) => (
          <span
            key={row.key}
            className={row.className}
            // 宽度按占比给；末段可能因四舍五入留一道细缝，视觉上无所谓。
            style={{ width: `${(row.count / total) * 100}%` }}
            title={`${translate(`knowledge.severity.${row.key}`)}: ${row.count}`}
          />
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {present.map((row) => (
          <Badge key={row.key} variant="outline" className="gap-1.5">
            <span className={`size-2 rounded-full ${row.className}`} aria-hidden="true" />
            <span>{translate(`knowledge.severity.${row.key}`)}</span>
            <span className="tabular-nums">{row.count}</span>
          </Badge>
        ))}
      </div>
    </div>
  );
}
