import { Card, CardContent } from "@/components/ui/card";

// 与 /system/notify 的 StatTile 同构（同一个设计语言），但**不跨功能域复用**：
// 功能页依赖系统页的私有 _components 目录会让两页的演进互相牵制。两个同名
// 文件不同目录在本仓库是既有惯例。
export function StatTile({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: string }) {
  return (
    <Card size="sm" className="gap-1">
      <CardContent>
        <p className="text-muted-foreground text-xs">{label}</p>
        <p className={`text-lg font-semibold ${tone === "red" ? "text-rose-600" : ""}`}>{value}</p>
        {hint && <p className={`text-xs ${tone === "red" ? "text-rose-600" : "text-muted-foreground"}`}>{hint}</p>}
      </CardContent>
    </Card>
  );
}
