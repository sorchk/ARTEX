"use client";

import * as React from "react";

import { api } from "@/lib/api";
import type { KnowledgeOverview } from "@/lib/types";

import type { KnowledgeLoadError } from "./_components/knowledge-load-error";
import { toLoadError } from "./_components/knowledge-load-error";
import { KnowledgeView } from "./_components/knowledge-view";

// 页面只负责取数：所有渲染分支在 KnowledgeView 里（纯 props 驱动，可单独测试）。
// 失败路径一律走 toLoadError（纯函数）：
//   - err 存**原始 error 对象**（引用不变），不在这里调 knowledgeError 固化文案；
//   - notInstalled 也由它基于原始 error 判定，不用映射后的文案反判
//     —— 那会把「校验器不可用」这类被排除的 503 误升级成「未安装知识包」。
// 文案在渲染期才映射，所以语言切换后错误提示会跟着换。
export default function KnowledgePage() {
  const [overview, setOverview] = React.useState<KnowledgeOverview | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<KnowledgeLoadError | null>(null);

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
        setError(toLoadError(e));
      })
      .finally(() => setLoading(false));
    // 依赖为空：错误文案改到渲染时才翻译（见上面的注释），load 里已经不再
    // 读 liveT；语言切换靠渲染期重算，不需要重新请求。
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  return <KnowledgeView overview={overview} loading={loading} error={error} onRetry={load} />;
}
