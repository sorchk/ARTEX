// 漏洞知识包（Knowledge Pack）的错误 → i18n 文案映射。
//
// Task 2 起的所有知识包页面都从 `@/lib/knowledge-error` 拿这段逻辑，
// 页面不许自己解析后端中文。
//
// 两条口径（与 knowledge/vuln/PLAN-B-frontend.md「错误处理口径」一致）：
//   - 503 ⇒ 知识包未安装 ⇒ `knowledge.notInstalled`（不能当成「0 个产品」的空数据）；
//   - 其它已知的后端原文 ⇒ 映射到对应的 i18n 键；映射不到 ⇒ 透传服务端原文
//     （沿用 `web/src/i18n/errors.ts` 的 `localizedError` 兜底惯例）。
//
// 表里的中文是**服务端返回的原文**，只作为查表用的匹配串（与
// `web/src/i18n/notify-runtime.ts` 同一套做法）；面向用户的中文一律来自
// i18n 资源，前端不另写一份中文常量。

import type { TFunction } from "i18next";

// 面向页面的翻译函数形状：Task 2 起的页面用 liveT（react-i18next 的 TFunction）
// 调它。
export type KnowledgeTranslate = (key: string, opts?: Record<string, unknown>) => string;

// 一条已知错误的匹配规则：状态码可选（省略 = 任意状态码都匹配），
// text 精确匹配服务端原文，prefix 匹配带变量的原文前缀。
interface KnownKnowledgeError {
  status?: number;
  text?: string;
  prefix?: string;
  key: string;
}

const knownErrors: KnownKnowledgeError[] = [
  // 草稿没通过校验 / 校验后又被改动 ⇒ 采纳必然失败。
  { status: 409, text: "草稿未通过校验，不能采纳", key: "knowledge.drafts.adoptFailed" },
  { status: 409, text: "草稿或知识包已变更，请重新校验", key: "knowledge.drafts.adoptFailed" },
  { status: 409, prefix: "草稿已变更（", key: "knowledge.drafts.adoptFailed" },
  // 草稿里没有 playbook.yaml ⇒ 校验器认不出这个产品目录。
  {
    status: 400,
    text: "草稿缺少 playbook.yaml：无法校验（没有 playbook.yaml 的产品目录不会被校验器识别）",
    key: "knowledge.drafts.validateFailedToast",
  },
];

function errorStatus(err: unknown): number | undefined {
  if (typeof err !== "object" || err === null) return undefined;
  const status = (err as { status?: unknown }).status;
  return typeof status === "number" ? status : undefined;
}

function errorText(err: unknown): string {
  if (typeof err === "string") return err;
  if (typeof err !== "object" || err === null) return "";
  const message = (err as { message?: unknown }).message;
  return typeof message === "string" ? message : "";
}

function errorCode(err: unknown): string | undefined {
  if (typeof err !== "object" || err === null) return undefined;
  const code = (err as { code?: unknown }).code;
  return typeof code === "string" && code ? code : undefined;
}

function errorParams(err: unknown): Record<string, unknown> {
  if (typeof err !== "object" || err === null) return {};
  const params = (err as { params?: unknown }).params;
  return typeof params === "object" && params !== null && !Array.isArray(params)
    ? (params as Record<string, unknown>)
    : {};
}

function matchKnownError(status: number | undefined, text: string): string | undefined {
  if (!text) return undefined;
  for (const known of knownErrors) {
    if (known.status !== undefined && known.status !== status) continue;
    if (known.text !== undefined && known.text !== text) continue;
    if (known.prefix !== undefined && !text.startsWith(known.prefix)) continue;
    return known.key;
  }
  return undefined;
}

/**
 * translateOrRaw 调 i18n；如果这个键还没被注册（i18next 会把键原样返回），
 * 就退回服务端原文，而不是把 "knowledge.drafts.adoptFailed" 这种键名甩给用户。
 */
function translateOrRaw(translate: KnowledgeTranslate, key: string, text: string): string {
  const value = translate(key, { message: text });
  if (!value || value === key) return text;
  return value;
}

/**
 * knowledgeError 把知识包接口的错误翻译成给用户看的一句话。
 *
 * @param err 后端抛出的错误（ApiError 带 status / message）
 * @param t   i18n 翻译函数（页面用 liveT，轮询回调里也不会锁死语言）
 */
export function knowledgeError(err: unknown, t: KnowledgeTranslate | TFunction): string {
  // react-i18next 的 TFunction 不是 (key, opts) => string 的子类型（它的第二
  // 个参数可以是 defaultValue 字符串），所以这里统一按 KnowledgeTranslate 调用。
  const translate = t as KnowledgeTranslate;
  const status = errorStatus(err);
  // 503 = 后端没装知识包。这是一个明确的状态，不是「空数据」。
  if (status === 503) return translate("knowledge.notInstalled");

  const text = errorText(err);
  const key = matchKnownError(status, text);
  if (key) return translateOrRaw(translate, key, text);

  const code = errorCode(err);
  if (code) return translate(`error.${code}`, { ...errorParams(err), defaultValue: text });

  if (!text) return translate("auth.backendUnavailable");
  // 认不出来的服务端原文：透传，不吞掉。
  return text;
}
