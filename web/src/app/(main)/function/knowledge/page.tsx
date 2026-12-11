"use client";

import * as React from "react";

import { toast } from "sonner";

import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import { knowledgeError } from "@/lib/knowledge-error";
import type { KnowledgeDraft, KnowledgeOverview, KnowledgePack } from "@/lib/types";

import { DraftList } from "./_components/draft-list";
import { GenerateDialog } from "./_components/generate-dialog";
import { KnowledgeAuthorChat } from "./_components/knowledge-author-chat";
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
//
// 草稿列表（Task 8 Medium 1）走同一口径：失败记录 draftsError（草稿区渲染错误提示 +
// 重试按钮）+ toast，**不能**用一个空数组冒充「本来就没有草稿」。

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
  // 草稿区（Task 6）：drafts 是 /knowledge/drafts 的列表，chatDraft 是会话抽屉里
  // 正在看的那份草稿（null = 抽屉关着）。两个槽位排在最后，既有下标不变。
  const [drafts, setDrafts] = React.useState<KnowledgeDraft[]>([]);
  const [chatDraft, setChatDraft] = React.useState<KnowledgeDraft | null>(null);
  // 草稿取数的**持久**错误态（Task 8 终审 Medium 1）：原实现 catch 里只 `setDrafts([])`
  // + 一次 toast，于是 DraftList 因 rows.length === 0 渲染「还没有草稿。」——把「取不到」
  // 说成「本来就没有」，与本页产品列表（packsError ⇒ 错误提示 + 重试）的口径自相矛盾。
  // toast 是一次性的、会消失；错误必须留在页面上，直到重试成功。
  // 槽位排在最后（10），既有下标不变。
  const [draftsError, setDraftsError] = React.useState<unknown | null>(null);
  // 正在切换启用/停用的产品（PLAN-C）：切换中禁掉那一行的开关。
  // 槽位排在最后（10），既有下标不变——测试垫片按声明顺序接管 useState，
  // 中间插槽会让后面所有槽位错位。
  const [togglingProduct, setTogglingProduct] = React.useState<string | null>(null);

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
  // 返回值是**本次取到的草稿列表**：onCreated 需要它去把 product+conversationId
  // 换回真实草稿对象（见下面 onCreated 的注释），这样不用多发一次请求。
  const load = React.useCallback((): Promise<KnowledgeDraft[]> => {
    setLoading(true);

    // 草稿列表也单独兜住：失败只记录 draftsError（草稿区展示它 + 重试按钮）+ toast，
    // 不进整页 error —— 草稿是附带信息，它挂了不该把统计卡和产品列表一起抹掉。
    // 注意失败**不能**只留一个空数组：那样草稿区会显示「还没有草稿。」这句假陈述。
    const draftsRequest = api
      .knowledgeDrafts()
      .then((rows) => {
        // api.knowledgeDrafts() 已经把 null 归一化成数组，这里再兜一层防御。
        const list = Array.isArray(rows) ? rows : [];
        setDrafts(list);
        setDraftsError(null);
        return list;
      })
      .catch((e: unknown) => {
        // 数据要清空（留着上一轮的列表会被当成当前真实状态），但错误必须持久保留。
        setDrafts([]);
        setDraftsError(e);
        const current = liveTRef.current;
        toast.error(current("knowledge.drafts.loadFailed", { message: knowledgeError(e, current) }));
        return [] as KnowledgeDraft[];
      });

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

    // 三条并行；等它们都落定再解除 loading，避免列表晚到时光闪半页。
    // 三条请求各自已有 catch（不会 reject），所以 finally 的产物不需要再兜。
    return Promise.all([overviewRequest, packsRequest, draftsRequest])
      .finally(() => setLoading(false))
      .then(([, , draftList]) => draftList);
  }, []);
  React.useEffect(() => {
    // 自动取数：结局由 load 内部的 catch 兜住，这里显式 void 表示不等待。
    void load();
  }, [load]);

  return (
    <>
      <div className="flex flex-col gap-4 md:gap-6">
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
          // 启用 / 停用：切完重拉整页——概览里的 loaded / disabled 计数和产品列表
          // 都变了，只改本地那一行会让两个地方显示不同的真相。
          // 失败只 toast：状态没切成功，页面上的内容仍是上一次的真相，不动它。
          onToggleEnabled={(product, enabled) => {
            setTogglingProduct(product);
            api
              .knowledgeSetPackEnabled(product, enabled)
              .then(() => {
                void load();
              })
              .catch((e: unknown) => {
                const current = liveTRef.current;
                toast.error(current("knowledge.packs.statusFailed", { message: knowledgeError(e, current) }));
              })
              .finally(() => {
                setTogglingProduct(null);
              });
          }}
          togglingProduct={togglingProduct}
          // 页头「新建知识包」：产品名留空，由用户在弹窗里填 —— 这是新建一个
          // **新**产品知识包的入口（行内「生成」只能重生成已有产品）。
          onCreateNew={() => {
            setGenerateProduct("");
            setGenerateOpen(true);
          }}
        />
        <DraftList
          drafts={drafts}
          // 取数失败时的**持久**错误：草稿区据此渲染错误提示 + 重试，而不是空态。
          error={draftsError}
          onRetry={() => {
            // 内联箭头（不是 useCallback）：页面里只有一个 useCallback（load），
            // 测试垫片按调用顺序接管它，多一个就会覆盖 load 的槽位。
            void load();
          }}
          // 校验 / 采纳 / 丢弃都会改草稿状态（后端把 validated 降回 editing 也算），
          // 所以统一重拉整页：概览里的缺口也可能随之变化。
          onChanged={() => {
            void load();
          }}
          onOpenChat={setChatDraft}
        />
      </div>
      <KnowledgeAuthorChat
        draft={chatDraft}
        onOpenChange={(open) => {
          if (!open) setChatDraft(null);
        }}
        onValidated={() => {
          void load();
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
        // onCreated 只给 product + conversationId，**没有 draft id**（Task 5 的接口）。
        // 抽屉要的是真实草稿对象，所以刷新一次列表，再用
        // `product === product && conversation_id === conversationId` 把它找回来。
        // 找不到（草稿还没落库）= 不打开抽屉：绝不临时拼半个 KnowledgeDraft 去糊住。
        onCreated={(product, conversationId) => {
          void load().then((list) => {
            const found = list.find((d) => d.product === product && d.conversation_id === conversationId);
            if (found === undefined) return;
            setChatDraft(found);
          });
        }}
      />
    </>
  );
}
