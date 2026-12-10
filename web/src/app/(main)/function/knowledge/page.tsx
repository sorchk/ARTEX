"use client";

import * as React from "react";

import { toast } from "sonner";

import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { knowledgeError } from "@/lib/knowledge-error";
import type { KnowledgeOverview, KnowledgePack } from "@/lib/types";

import { GenerateDialog } from "./_components/generate-dialog";
import type { KnowledgeLoadError } from "./_components/knowledge-load-error";
import { toLoadError } from "./_components/knowledge-load-error";
import { KnowledgeView } from "./_components/knowledge-view";
import { PackDetailSheet } from "./_components/pack-detail-sheet";

// 页面只负责取数：所有渲染分支在 KnowledgeView 里（纯 props 驱动，可单独测试）。
// 失败路径一律走 toLoadError（纯函数）：
//   - err 存**原始 error 对象**（引用不变），不在这里调 knowledgeError 固化文案；
//   - notInstalled 也由它基于原始 error 判定，不用映射后的文案反判
//     —— 那会把「校验器不可用」这类被排除的 503 误升级成「未安装知识包」。
// 文案在渲染期才映射，所以语言切换后错误提示会跟着换。
//
// 产品列表（Task 3）与统计概览**并行**取数，两条失败路径互不牵连：
//   - 概览失败 ⇒ 整页错误分支（error），这是页面的主状态；
//   - 列表失败 ⇒ 只记录 packsError（列表区展示它 + 重试按钮）+ toast，页面其余
//     部分照常渲染。否则一次 /knowledge/packs 抖动会把已经拿到的统计卡全部抹掉。
//
// 列表失败**不清 overview**，但列表数据要清空：留着上一轮的列表会让人以为那些
// 产品是当前的真实状态。

export default function KnowledgePage() {
  const { liveT } = useLiveTranslation();
  // 声明顺序即状态槽位下标（测试垫片按顺序接管 useState）：前三个保持
  // 0=overview / 1=loading / 2=error 不变，新增的两个排在后面。
  const [overview, setOverview] = React.useState<KnowledgeOverview | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<KnowledgeLoadError | null>(null);
  const [packs, setPacks] = React.useState<KnowledgePack[]>([]);
  const [packsError, setPacksError] = React.useState<unknown | null>(null);
  // 明细抽屉选中的产品：null = 关着（抽屉在 null 时渲染 <Sheet open={false}> 且不发请求）。
  const [detailProduct, setDetailProduct] = React.useState<string | null>(null);
  // 生成弹窗（Task 5）：generateOpen 是开合，generateProduct 是打开时预填的产品名
  // （产品列表行内「生成」= 该行产品名，度量区的「带缺口生成」= 空串，由用户填）。
  // 两个都排在 detailProduct 之后，既有槽位下标不变。
  const [generateOpen, setGenerateOpen] = React.useState(false);
  const [generateProduct, setGenerateProduct] = React.useState("");
  // 列表行的「生成中」状态：生成动作已经搬进弹窗（pending 在弹窗内部），页面不再
  // 需要跟踪某一行的进度。留常量而不是 useState，稳定引用、不假装做了事。
  const generating: string | null = null;

  // toast 文案是**一次性**提示（不是渲染输出），它需要「此刻」的语言；而错误文案
  // 仍然在渲染期映射（见上面注释）。两者都要求 load 不去依赖 liveT 的**引用**：
  //   - deps 里放 liveT，会让 load 的引用随语言变，切语言重拉一次；
  //   - 更糟的是任何「每帧重建」的依赖都会让 `useEffect(..., [load])` 每帧重跑
  //     ——Task 2 建立的挂载循环当场就会以
  //     「exceeded N frames without reaching a stable state」失败（已实测）。
  // 所以 deps 恒为空，最新语言通过 ref 在每次渲染后写入。
  const liveTRef = React.useRef(liveT);
  React.useEffect(() => {
    liveTRef.current = liveT;
  });
  const load = React.useCallback(() => {
    setLoading(true);

    // 列表单独兜住：失败只置 packsError + toast，不进整页 error。
    const packsRequest = api
      .knowledgePacks()
      .then((r) => {
        // api.knowledgePacks() 返回对象 {loaded, total, products}，列表取 products。
        setPacks(r.products ?? []);
        setPacksError(null);
      })
      .catch((e: unknown) => {
        setPacks([]);
        setPacksError(e);
        const current = liveTRef.current;
        toast.error(current("knowledge.packs.loadFailed", { message: knowledgeError(e, current) }));
      });

    const overviewRequest = api
      .knowledgeOverview()
      .then((o) => {
        setOverview(o);
        setError(null);
      })
      .catch((e: unknown) => {
        // 失败时清掉旧数据：否则 503 之后页面会继续展示上一次的统计卡，
        // 用户会以为当前知识包就是这个样子。
        setOverview(null);
        setError(toLoadError(e));
      });

    // 两条并行；等两边都落定再解除 loading，避免列表晚到时光闪半页。
    // 两条请求各自已有 catch（不会 reject），所以 finally 的产物不需要再兜；
    // 用 void 显式表示「这个 promise 的结局不参与本函数的返回」。
    void Promise.all([overviewRequest, packsRequest]).finally(() => setLoading(false));
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  return (
    <>
      <KnowledgeView
        overview={overview}
        loading={loading}
        error={error}
        onRetry={load}
        packs={packs}
        packsError={packsError}
        generating={generating}
        onOpen={setDetailProduct}
        // 行内「生成」：把该行产品名预填进弹窗。两个回调都是内联箭头而不是
        // useCallback —— 页面里**只有一个** useCallback（load）是有意为之：
        // 测试垫片按调用顺序接管 useCallback，多一个就会覆盖 load 的槽位。
        onGenerate={(product) => {
          setGenerateProduct(product);
          setGenerateOpen(true);
        }}
        onFillGap={() => {
          setGenerateProduct("");
          setGenerateOpen(true);
        }}
      />
      <PackDetailSheet
        product={detailProduct}
        onOpenChange={(open) => {
          if (!open) setDetailProduct(null);
        }}
      />
      <GenerateDialog
        open={generateOpen}
        initialProduct={generateProduct}
        onOpenChange={setGenerateOpen}
        // 本任务只刷新列表（草稿是否真被 agent 写出来，下一轮刷新才看得到）。
        onCreated={() => {
          load();
        }}
      />
    </>
  );
}
