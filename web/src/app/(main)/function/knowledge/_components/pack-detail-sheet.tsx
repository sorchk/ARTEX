"use client";

import * as React from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { knowledgeError } from "@/lib/knowledge-error";
import type { KnowledgeEntry, KnowledgeOverview, KnowledgePack, KnowledgeVuln } from "@/lib/types";

import { SeverityBar } from "./severity-bar";

// 产品明细抽屉（Task 4）：点「查看」后从右侧滑出，按利用面 / CVE 快照 / 覆盖与影响面
// 三个分页展示后端返回的**真实字段**（web/src/lib/types.ts:2373-2390）——后端的
// 利用面没有 requires / grants / evidence_template / references / sources，这里就
// 一个都不画。
//
// 覆盖与影响面是唯一需要自己算的地方，口径容易写错，见 OverridesPane 的注释。

export interface PackDetailSheetProps {
  product: string | null;
  onOpenChange: (open: boolean) => void;
}

// 严重度文案表。severity_hint / severity 是**数据**（"critical"、"high"…，也可能是
// 空串或后端将来新增的档），必须换上本地化文案才展示。labelKey 一律写成静态字面量
// 而不是 `knowledge.severity.${hint}` 模板键：模板键在删/改 i18n 资源时无人报红
// （i18n.test.cjs 只校验字面量），与 severity-bar.tsx 的做法一致。
const SEVERITY_LABEL_KEYS: Record<string, string> = {
  critical: "knowledge.severity.critical",
  high: "knowledge.severity.high",
  medium: "knowledge.severity.medium",
  low: "knowledge.severity.low",
  info: "knowledge.severity.info",
  unknown: "knowledge.severity.unknown",
};

type Translate = ReturnType<typeof useLiveTranslation>["t"];

// 空串按「未标严重度」处理（后端对没写 severity_hint 的利用面就是给空串）；
// 词表外的档（写错的 hint、后端以后加的档）原样展示，不吞掉数据。
function severityLabel(raw: string, translate: Translate): string {
  const key = raw === "" ? SEVERITY_LABEL_KEYS.unknown : SEVERITY_LABEL_KEYS[raw];
  return key === undefined ? raw : String(translate(key));
}

type DetailState =
  | { status: "loading" }
  | { status: "failed"; err: unknown }
  | { status: "ready"; pack: KnowledgePack };

export function PackDetailSheet({ product, onOpenChange }: PackDetailSheetProps) {
  const { t: translate } = useLiveTranslation();
  const [detail, setDetail] = React.useState<DetailState>({ status: "loading" });
  const [overview, setOverview] = React.useState<KnowledgeOverview | null>(null);

  React.useEffect(() => {
    // 抽屉关着（product 为 null）时一个请求都不发：父组件用 null 表示关闭。
    if (product === null) return;
    let cancelled = false;
    setDetail({ status: "loading" });
    setOverview(null);
    void api
      .knowledgePack(product)
      .then((pack) => {
        if (!cancelled) setDetail({ status: "ready", pack });
      })
      .catch((err: unknown) => {
        if (!cancelled) setDetail({ status: "failed", err });
      });
    // 概览只用来给「覆盖与影响面」补一句「被 N 个产品覆盖」。取不到就不显示这个
    // 数字（见 OverridesPane），不因此把整个明细判成失败——明细本身已经够用。
    void api
      .knowledgeOverview()
      .then((next) => {
        if (!cancelled) setOverview(next);
      })
      .catch(() => {
        if (!cancelled) setOverview(null);
      });
    return () => {
      cancelled = true;
    };
  }, [product]);

  if (product === null) return <Sheet open={false} />;

  return (
    <Sheet open onOpenChange={onOpenChange}>
      {/* 宽度取屏幕的 1/3（sm 以上）：知识包里一屏要放利用面列表 + CVE 表 +
          覆盖能力表，36rem 那种窄宽度会把表头挤成两行、卡片文字断成竖排。

          为什么必须写 `!`（important）：SheetContent 的底类里有
          `data-[side=right]:sm:max-w-sm`（24rem）和 `data-[side=right]:w-3/4`。
          带 data 变体的选择器特异性比普通 `sm:max-w-1/3` 高，所以**只写
          sm:max-w-1/3 是无效的**——抽屉仍然只有 384px（这正是之前「怎么改都
          不变宽」的原因）。important 的声明不受特异性影响，能稳稳压过底类那两
          条。同项目其它抽屉（任务分类、命令、资产）也是用 `sm:w-…!` 这种写法
          覆盖底类的。

          sm 以下仍然全宽：w-full! 覆盖底类的 w-3/4。 */}
      <SheetContent side="right" className="w-full! sm:w-1/3! sm:max-w-1/3!">
        <SheetHeader>
          <SheetTitle>{product}</SheetTitle>
          <SheetDescription>{translate("knowledge.description")}</SheetDescription>
        </SheetHeader>
        <ScrollArea className="min-h-0 flex-1">
          <div className="grid gap-3 px-4 pb-4">
            {detail.status === "loading" ? (
              <p className="flex items-center gap-2 py-8 text-muted-foreground text-sm">
                <Spinner />
                <span>{translate("knowledge.loading")}</span>
              </p>
            ) : null}
            {detail.status === "failed" ? <AlertFailed err={detail.err} /> : null}
            {detail.status === "ready" ? <PackDetailBody pack={detail.pack} overview={overview} /> : null}
          </div>
        </ScrollArea>
      </SheetContent>
    </Sheet>
  );
}

function AlertFailed({ err }: { err: unknown }) {
  const { t: translate } = useLiveTranslation();
  return (
    <Alert variant="destructive">
      <AlertTitle>{translate("knowledge.detail.loadFailed", { message: knowledgeError(err, translate) })}</AlertTitle>
    </Alert>
  );
}

function PackDetailBody({ pack, overview }: { pack: KnowledgePack; overview: KnowledgeOverview | null }) {
  const { t: translate } = useLiveTranslation();
  // 停用的包不加载：抽屉里全是 0 与空列表。不说一声，用户会把「停用」读成
  // 「这个产品本来就没有利用面」——两句都在描述「没有数据」，一句真一句假。
  const disabled = pack.enabled === false;
  return (
    <div className="grid gap-3">
      {disabled ? (
        <Alert>
          <AlertTitle>{translate("knowledge.packs.disabled")}</AlertTitle>
          <AlertDescription>{translate("knowledge.detail.disabledHint")}</AlertDescription>
        </Alert>
      ) : null}
      <div className="grid grid-cols-2 gap-2">
        <div className="rounded-lg border p-2">
          <p className="text-muted-foreground text-xs">{translate("knowledge.detail.entries")}</p>
          <p className="font-semibold text-lg">{pack.entries.length}</p>
        </div>
        <div className="rounded-lg border p-2">
          <p className="text-muted-foreground text-xs">{translate("knowledge.packs.column.vulns")}</p>
          <p className="font-semibold text-lg">{pack.vulns.length}</p>
        </div>
      </div>
      <Card size="sm">
        <CardHeader>
          <CardTitle className="text-sm">{translate("knowledge.severity.title")}</CardTitle>
        </CardHeader>
        <CardContent>
          {/* api.knowledgePack 已把 severity 兜成对象（可能为空 {}），这里再兜一次
              与 pack-table.tsx 同口径：SeverityBar 拿到 undefined 会直接崩。 */}
          <SeverityBar severity={pack.severity ?? {}} />
        </CardContent>
      </Card>
      <Tabs defaultValue="entries">
        <TabsList>
          <TabsTrigger value="entries">{translate("knowledge.detail.tab.entries")}</TabsTrigger>
          <TabsTrigger value="vulns">{translate("knowledge.detail.tab.vulns")}</TabsTrigger>
          <TabsTrigger value="overrides">{translate("knowledge.detail.tab.overrides")}</TabsTrigger>
        </TabsList>
        <TabsContent value="entries">
          <EntriesPane entries={pack.entries} />
        </TabsContent>
        <TabsContent value="vulns">
          <VulnsPane vulns={pack.vulns} />
        </TabsContent>
        <TabsContent value="overrides">
          <OverridesPane overrides={pack.overrides} overview={overview} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function EntriesPane({ entries }: { entries: KnowledgeEntry[] }) {
  const { t: translate } = useLiveTranslation();
  if (entries.length === 0) {
    return <p className="text-muted-foreground text-sm">{translate("knowledge.detail.entriesEmpty")}</p>;
  }
  return (
    <div className="grid gap-2">
      {entries.map((entry) => (
        <Card key={`${entry.product}:${entry.entry}`} size="sm">
          <CardHeader>
            <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
              <span>{entry.name}</span>
              <Badge variant="outline">{severityLabel(entry.severity_hint, translate)}</Badge>
              <Badge variant="secondary">{entry.surface}</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="grid gap-1">
            {entry.cves.length > 0 ? (
              <div className="flex flex-wrap gap-1">
                {entry.cves.map((cve) => (
                  <Badge key={cve} variant="ghost">
                    {cve}
                  </Badge>
                ))}
              </div>
            ) : null}
            {/* 后端的 source_file 是产品目录里的相对路径，本身就是标识，不再加标签。 */}
            <code className="truncate text-muted-foreground text-xs">{entry.source_file}</code>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

function VulnsPane({ vulns }: { vulns: KnowledgeVuln[] }) {
  const { t: translate } = useLiveTranslation();
  if (vulns.length === 0) {
    return <p className="text-muted-foreground text-sm">{translate("knowledge.detail.vulnsEmpty")}</p>;
  }
  return (
    <div className="overflow-x-auto rounded-lg border">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{translate("knowledge.packs.column.vulns")}</TableHead>
            <TableHead>{translate("knowledge.packs.column.severity")}</TableHead>
            <TableHead>{translate("knowledge.packs.column.entries")}</TableHead>
            <TableHead>{translate("knowledge.detail.column.summary")}</TableHead>
            <TableHead>{translate("knowledge.detail.column.affectedVersions")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {vulns.map((vuln) => (
            <TableRow key={`${vuln.product}:${vuln.cve}`}>
              <TableCell className="font-medium">{vuln.cve}</TableCell>
              <TableCell>
                <Badge variant="outline">{severityLabel(vuln.severity, translate)}</Badge>
              </TableCell>
              <TableCell>{vuln.surface}</TableCell>
              <TableCell className="whitespace-normal text-xs">{vuln.summary}</TableCell>
              <TableCell className="text-xs">
                {vuln.affected_versions.length > 0 ? vuln.affected_versions.join(", ") : "—"}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

function OverridesPane({ overrides, overview }: { overrides: string[]; overview: KnowledgeOverview | null }) {
  const { t: translate } = useLiveTranslation();
  if (overrides.length === 0) {
    return <p className="text-muted-foreground text-sm">{translate("knowledge.detail.overridesEmpty")}</p>;
  }
  return (
    <ul className="grid gap-2">
      {overrides.map((capability) => {
        // ⚠️ overview.overridden 的 key 是**基线能力 id**，不是产品名：
        // surface/pack.go:260-262「Overridden maps a baseline capability id to the
        // products that override it」，surface/packmerge.go:252 写的是
        // `p.Overridden[id] = append(p.Overridden[id], product)`，server/knowledge_packs.go
        // 原样序列化；而 `pack.overrides` 正是**本产品覆盖的基线能力 id 列表**。
        // 所以必须用能力 id 取数。若写成 overview.overridden[product]，几乎必然是
        // undefined ⇒ 抽屉永远显示「被 0 个产品覆盖」——一个看着正常、实则假陈述的数字。
        //
        // `?? []`：无人覆盖的能力在 map 里根本没有这个 key（mapValues 只兜值，
        // 不会补 key），不兜底会直接崩在 .length 上。
        const covering = overview === null ? null : (overview.overridden[capability] ?? []);
        return (
          <li key={capability} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-2">
            <code className="text-xs">{capability}</code>
            {/* overview 取不到时宁可不显示这一句，也不编一个「被 0 个产品覆盖」。 */}
            {covering === null ? null : (
              <span className="text-muted-foreground text-xs">
                {translate("knowledge.detail.overriddenBy", { count: covering.length })}
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}
