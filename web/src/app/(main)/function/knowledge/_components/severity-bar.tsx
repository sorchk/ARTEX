"use client";

import { Badge } from "@/components/ui/badge";
import { useLiveTranslation } from "@/i18n/use-live-translation";

// 后端的 severity 键是 `severity_hint` 的原文（server/knowledge_packs.go 的
// knowledgeSeverityCounts：空串归 "unknown"）。这些是**数据**，不是文案，所以显示前
// 一律过 `knowledge.severity.*` i18n 键。
//
// critical 必须在表里：仓库自带的知识包实际就有 9 条 critical
// （knowledge/vuln/*/playbook.yaml：12 high + 9 critical + 4 medium）。它漏在表外时
// 既不进条也不进徽标，还不进分母，于是「全是 critical 的产品」会被报成
// 「暂无数据」——一句假陈述。
//
// labelKey 写成**静态字面量**而不是 `knowledge.severity.${key}` 模板：i18n.test.cjs
// 只检查字面量键，模板拼出来的键删掉了也没人报红。顺带这也让「每个档都有对应
// 资源」这件事被静态检查守住。
//
// 顺序即展示顺序：严重 → 轻微。
const SEVERITY_STYLES = [
  { key: "critical", className: "bg-red-600", labelKey: "knowledge.severity.critical" },
  { key: "high", className: "bg-rose-500", labelKey: "knowledge.severity.high" },
  { key: "medium", className: "bg-amber-500", labelKey: "knowledge.severity.medium" },
  { key: "low", className: "bg-sky-500", labelKey: "knowledge.severity.low" },
  { key: "info", className: "bg-slate-400", labelKey: "knowledge.severity.info" },
  { key: "unknown", className: "bg-muted-foreground/40", labelKey: "knowledge.severity.unknown" },
] as const;

// 词表里的键（用于把「有文案的档」和「词表外的档」分开）。声明成 readonly string[]
// 而不是从字面量元组推导：调用方拿到的 severity 键是任意 string，includes 需要能接。
export const SEVERITY_LEVELS: readonly string[] = SEVERITY_STYLES.map((level) => level.key);

export interface SeverityRow {
  key: string;
  count: number;
  className: string;
  labelKey: string;
}

export interface SeveritySummary {
  rows: SeverityRow[];
  /** 分母：severity 里**所有**值之和（含词表外的键）。 */
  total: number;
  /** 词表外键的数量合计：不计入 rows（没有文案），但一定要进 total。 */
  unknownCount: number;
  /** total > 0 才是「有数据」；页面/组件据此决定是否走空态。 */
  hasData: boolean;
}

// 计数折算：**先判有限性再钳零**。
//   - `Number.isFinite("3")` 是 false ⇒ 非法类型折算成 0（不会变成 3，也不会产生 NaN）；
//   - 负数钳到 0 ⇒ 「分母 ≥ 各段之和」成为结构不变量。
// 后端 `knowledgeSeverityCounts` 只做 `out[key]++`，负数/字符串在现实里不可达；
// 但渲染层不该依赖上游永远正确——一个负数就能让 total 变负、让 hasData 判错，
// 或者让宽度算出 -36%。所以在**唯一一处**折算入口上做守门。
function safeCount(value: number): number {
  return Number.isFinite(value) ? Math.max(0, value) : 0;
}

// 严重度分布的纯逻辑，组件与测试共用同一份（避免测试测的是副本）。
// 不依赖 React / i18n，可以直接按对象断言。
export function severitySummary(severity: Record<string, number>): SeveritySummary {
  // 所有值先折算一次，后面 rows / total / unknownCount 都从这份折算结果求和，
  // 于是 `rows 之和 + unknownCount === total` 恒成立，不需要各自再守门。
  const counts = new Map(Object.entries(severity).map(([key, value]) => [key, safeCount(value)]));
  const rows: SeverityRow[] = SEVERITY_STYLES.map((level) => ({
    key: level.key,
    count: counts.get(level.key) ?? 0,
    className: level.className,
    labelKey: level.labelKey,
  }));
  // 分母直接对对象求和，而不是对 rows 求和：词表外的键（后端新增档位、写错的
  // severity_hint）必须计入总数，否则会出现「有数据却报没数据」。
  const total = [...counts.values()].reduce((sum, value) => sum + value, 0);
  const unknownCount = [...counts.entries()]
    .filter(([key]) => !SEVERITY_LEVELS.includes(key))
    .reduce((sum, [, value]) => sum + value, 0);
  return { rows, total, unknownCount, hasData: total > 0 };
}

// 一条按比例绘制的横向堆叠条 + 下面的数量徽标。只有一条，不需要图表库：
// 每段是 span + 百分比宽度，SSR 也能直接出结果。
// 组件自己不出标题——标题由使用方给（本页放在 CardHeader，Task 3 的表格列头同理）。
export function SeverityBar({ severity }: { severity: Record<string, number> }) {
  const { t: translate } = useLiveTranslation();
  const { rows, total, unknownCount, hasData } = severitySummary(severity);
  const present = rows.filter((row) => row.count > 0);

  if (!hasData) {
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
            title={`${translate(row.labelKey)}: ${row.count}`}
          />
        ))}
        {/* 词表外的档没有文案、也不单独出徽标，但条上不能留空：给它一段中性灰，
            视觉上「还有一部分数据」与徽标里的「其它」保持一致。 */}
        {unknownCount > 0 ? (
          <span
            className="bg-muted-foreground/25"
            style={{ width: `${(unknownCount / total) * 100}%` }}
            title={`${translate("knowledge.severity.other")}: ${unknownCount}`}
          />
        ) : null}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {present.map((row) => (
          <Badge key={row.key} variant="outline" className="gap-1.5">
            <span className={`size-2 rounded-full ${row.className}`} aria-hidden="true" />
            <span>{translate(row.labelKey)}</span>
            <span className="tabular-nums">{row.count}</span>
          </Badge>
        ))}
        {unknownCount > 0 ? (
          <Badge variant="outline" className="gap-1.5">
            <span className="bg-muted-foreground/25 size-2 rounded-full" aria-hidden="true" />
            <span>{translate("knowledge.severity.other")}</span>
            <span className="tabular-nums">{unknownCount}</span>
          </Badge>
        ) : null}
      </div>
    </div>
  );
}
