import { isKnowledgeNotInstalled } from "@/lib/knowledge-error";

// 失败快照：页面的 catch 唯一需要的产物。
//
// `err` 必须是**原始 error 对象**（引用不变），不能是 `{message, status}` 这类
// 映射后的包装：
//   - notInstalled 要基于原始 error 判定（isKnowledgeNotInstalled），用映射后的文案
//     反判会把「校验器不可用」这类被排除的 503 误升级成「未安装知识包」；
//   - 文案必须在**渲染期**才调 knowledgeError。catch 时固化成字符串的话，语言切换
//     后错误提示不会跟着换。
//
// 抽成纯函数是为了让这条口径在**生产位置**可测：page.tsx 的 catch 直接调它，
// 测试可以断言 `toLoadError(e).err === e`。之前的写法把对象字面量写在 catch 里，
// 测试只能测副本，忠实还原「catch 时固化文案」的缺陷时整套测试仍然全绿。
export interface KnowledgeLoadError {
  /** 原始 error 对象，未映射、未固化文案。 */
  err: unknown;
  /** 基于原始 error 判定：只有 503 且不属于被排除的那几类才算「未安装知识包」。 */
  notInstalled: boolean;
}

export function toLoadError(e: unknown): KnowledgeLoadError {
  return { err: e, notInstalled: isKnowledgeNotInstalled(e) };
}
