// 漏洞知识包（Knowledge Pack）的错误 → i18n 文案映射。
//
// Task 2 起的所有知识包页面都从 `@/lib/knowledge-error` 拿这段逻辑，
// 页面不许自己解析后端中文。
//
// 两条口径（与 knowledge/vuln/PLAN-B-frontend.md「错误处理口径」一致）：
//   - 503 ⇒ 知识包未安装 ⇒ `knowledge.notInstalled`（不能当成「0 个产品」的空数据）；
//     排除法：原文含「未找到可用的校验器」/「未找到校验器」/「数据库未启用」时
//     属另外几种 503，透传原文；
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

// 503 里**不属于**「未安装知识包」的三类原文：
//   - 装了包但校验器不可用（`server/knowledge_validate.go:100` 的
//     「未找到可用的校验器 %s：%s；…」与 `:96` 的「未找到校验器：…」两条措辞）；
//   - 「数据库未启用」——与知识包无关；
//   - 「管理后台数据源(PostgreSQL)未连接」——管理库没连上（终审 M5）：
//     原文见 `server/server_mgmt.go:71`（`writeErr(w, 503, "管理后台数据源(PostgreSQL)未连接")`，
//     由 s.pg(w) 发出，草稿列表 / 校验 / 采纳 / 生成都会撞上）。它同样与知识包无关，
//     漏在这里的后果是：管理库一断，草稿区就断言「未安装知识包」。
// 只在这里维护一份，`isKnowledgeNotInstalled` 与 `knowledgeError` 的 503 分支共用，
// 免得页面的「未安装」判定和文案映射各写一套口径。
const NOT_INSTALLED_EXCLUSIONS = [
  "未找到可用的校验器",
  "未找到校验器",
  "数据库未启用",
  "管理后台数据源(PostgreSQL)未连接",
] as const;

/**
 * isKnowledgeNotInstalled 判断一个错误是不是「知识包未安装」。
 *
 * 语义与 `knowledgeError` 的 503 分支**完全一致**：只有 `status === 503` 且原文
 * 不属于上面那几类无关 503（校验器不可用 / 数据库未启用 / 管理后台 PostgreSQL 未连接）
 * 时才算「未安装」。页面用它区分「未安装知识包」空态
 * 与其它加载失败——不能把 503 当成「0 个产品」的空数据展示。
 */
export function isKnowledgeNotInstalled(err: unknown): boolean {
  if (errorStatus(err) !== 503) return false;
  const text = errorText(err);
  return !NOT_INSTALLED_EXCLUSIONS.some((excluded) => text.includes(excluded));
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
  const text = errorText(err);
  // 503 = 后端没装知识包。这是一个明确的状态，不是「空数据」。
  //
  // 但后端有几种语义不同的 503：
  //   - 「未安装知识包」⇒ 真的没装（server/knowledge_validate.go:348）；
  //   - 「未找到可用的校验器 <path>：<原因>：…」⇒ 装了包但校验器不可用；
  //   - 「数据库未启用」⇒ 与知识包无关；
  //   - 「管理后台数据源(PostgreSQL)未连接」等 ⇒ 与知识包无关。
  // 所以用排除法：除「校验器不可用」「数据库未启用」「管理后台 PostgreSQL 未连接」这几种外，
  // 所有 503 都判「未安装知识包」。响应体不是 JSON 时 http() 的兜底文案
  // （GET /knowledge/overview: 503）也落在这个分支里。
  //
  // 排除串必须同时覆盖**后端两条**校验器措辞：
  //   - `server/knowledge_validate.go:100`「未找到可用的校验器 %s：%s；…」——
  //     HTTP 上**唯一可达**的一条（packRoot 非空时 resolveValidator 走 validatorTrustIssue 分支）；
  //   - `server/knowledge_validate.go:96`「未找到校验器：请把 validate.py 放到 …」——
  //     packRoot 为空时返回，但 HTTP 路径上走不到（:346-349 先返回「未安装知识包」）。
  // 只匹配后一条会因为「可用的」三个字被「未找到校验器」漏掉，
  // 把「装了包但校验器不可用」误报成「未安装知识包」。
  if (status === 503) {
    if (!isKnowledgeNotInstalled(err)) {
      return text;
    }
    return translate("knowledge.notInstalled");
  }

  const key = matchKnownError(status, text);
  if (key) return translateOrRaw(translate, key, text);

  const code = errorCode(err);
  if (code) return translate(`error.${code}`, { ...errorParams(err), defaultValue: text });

  if (!text) return translate("auth.backendUnavailable");
  // 认不出来的服务端原文：透传，不吞掉。
  return text;
}
