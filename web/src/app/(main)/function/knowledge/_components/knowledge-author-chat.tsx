"use client";

import * as React from "react";

import { toast } from "sonner";

import { MentionTextarea } from "@/components/mention-textarea";
import { Transcript } from "@/components/transcript";
import { Alert, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { mergeActivities } from "@/lib/activity-merge";
import { api } from "@/lib/api";
import type { Activity, KnowledgeDraft, LLMProfile } from "@/lib/types";

// 知识包作者会话抽屉（Task 6）：把一份草稿的会话读出来，并且能把校验错误**回灌**进
// 对话，让作者 agent 接着改草稿。
//
// 三个必须做对的点，都在 knowledge-author-chat.test.cjs 里有渲染级测试：
//
// 1. **conversation_id 是字符串，而 API 要 number**。`draft.conversation_id` 是后端的
//    字符串列（types.ts），`api.conversationMessages(id: number, ...)` /
//    `api.sendConversationMessage(id: number, ...)` 要数字。直接用 `Number()` 不行：
//    `Number("") === 0`、`Number("  ") === 0`、`Number("abc") === NaN`、`Number("-3")`
//    是负数——这些都必须判为「没有会话」，否则会打到 `/conversations/0/messages`。
//    判不出来时**一个请求都不发**，直接显示 missingSession。
// 2. **轮询用递归 setTimeout，不用 setInterval**。setInterval 在上一次请求还没回来时
//    会继续排队，慢网络下请求会堆起来；递归 setTimeout 保证「一次响应 → 一次下一拍」，
//    并且与 chat 页（app/(main)/chat/page.tsx）的写法保持一致。游标放 ref 里，
//    因为 setTimeout 的闭包读不到最新 state。
// 3. **新消息必须 mergeActivities 合并**，不能整体覆盖：轮询拿到的是增量（since=cursor），
//    覆盖会把历史消息丢掉；而 React 的 setState 批处理也可能让两条增量交错。

const POLL_INTERVAL_MS = 1000;

// 把 draft.conversation_id（string）判成可用的会话 id，判不出来返回 null。
// 注意 Number("") === 0：空格/空串必须先挡掉，否则会以 0 号会话发请求。
function parseConversationId(raw: string | undefined | null): number | null {
  const text = String(raw ?? "").trim();
  if (text === "") return null;
  const id = Number(text);
  if (!Number.isInteger(id) || id <= 0) return null;
  return id;
}

export interface KnowledgeAuthorChatProps {
  /** 要打开会话的草稿；null 表示抽屉关闭。 */
  draft: KnowledgeDraft | null;
  onOpenChange: (open: boolean) => void;
  /** 校验改了草稿状态时通知外层刷新列表。 */
  onValidated: () => void;
}

export function KnowledgeAuthorChat({ draft, onOpenChange, onValidated }: KnowledgeAuthorChatProps) {
  const { t: translate } = useLiveTranslation();
  const draftId = draft?.id ?? "";
  const conversationId = parseConversationId(draft?.conversation_id);
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [text, setText] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [validating, setValidating] = React.useState(false);
  const [hint, setHint] = React.useState<string | null>(null);
  // 轮询游标与「重启轮询」的序号。游标必须在 ref 里：递归 setTimeout 的闭包拿不到
  // 最新 state，用 state 会导致永远 since=0（每拍都把全量当增量重放）。
  const cursorRef = React.useRef(0);
  const [pollEpoch, setPollEpoch] = React.useState(0);
  // 模型（LLM 配置）选择器的三份状态。可选增强：拉不到配置就退化成「没有选择器」，
  // 但会话、发送、校验回灌一步都不能受影响。
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [profileId, setProfileId] = React.useState<number | null>(null);
  const [switching, setSwitching] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);

  // 换草稿（或关闭）就清场：消息、游标、输入框都归零，避免上一份草稿的内容串到下一份。
  // biome-ignore lint/correctness/useExhaustiveDependencies: 只有换草稿才该清场；setter 是稳定引用，把 conversationId 列进来反而漏掉「同一会话的新草稿」。
  React.useEffect(() => {
    cursorRef.current = 0;
    setMessages([]);
    setRunning(false);
    setText("");
    setHint(null);
    // 模型选择同样归零：换草稿就是换一个会话，上一份会话钉的模型不该被带过来。
    setProfiles([]);
    setProfileId(null);
  }, [draftId]);

  // 首屏 + 增量轮询。一次响应决定下一拍（running=false 就停），所以不是 setInterval。
  // biome-ignore lint/correctness/useExhaustiveDependencies: draftId/pollEpoch 是**重启信号**（换草稿、发送/回灌后立刻再取一次），不是 effect 体里读的值；去掉它们轮询就不会重启。
  React.useEffect(() => {
    if (conversationId === null) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async (): Promise<void> => {
      let keepPolling = true;
      try {
        const page = await api.conversationMessages(conversationId, cursorRef.current);
        if (!live) return;
        if (page.items.length > 0) setMessages((previous) => mergeActivities(previous, page.items));
        cursorRef.current = Math.max(cursorRef.current, page.cursor);
        setRunning(page.running);
        keepPolling = page.running;
      } catch {
        // 视为瞬时错误，继续轮询（与 chat 页一致）：网络抖动、后端重启都不该让抽屉
        // 永久停在空白上，而重试的唯一代价是一秒一次的增量请求。
        if (!live) return;
      } finally {
        if (live && keepPolling) timer = setTimeout(() => void tick(), POLL_INTERVAL_MS);
      }
    };
    void tick();
    return () => {
      live = false;
      if (timer !== undefined) clearTimeout(timer);
    };
    // deps 里不放 `translate`：这个 effect 已经不再用它，而 useLiveTranslation 的 t
    // 在多语言/热更新下引用会变——带上它只会让轮询被无谓重启（测试垫片下更是每帧
    // 重启，直接把挂载循环打死）。真正要重启的时机只有「换草稿」与「刚发过消息」。
  }, [conversationId, draftId, pollEpoch]);

  // 拉两样东西：**可选项**（LLM 配置列表）与**现值**（这个会话钉的是哪个配置）。
  // 两个来源都不在会话路径上，任何一个拉不到都只影响选择器的显示，不许影响
  // 会话本身——所以两处都单独兜住。
  //
  // 为什么必须要「现值」：抽屉只握着一个 conversation_id，没有列表可读。不读它，
  // 选择器就只能猜「当前是默认」，用户在别处（对话页）钉过的模型会被显示成默认，
  // 用户再点一次「默认」就把别人的选择悄悄抹掉了。
  React.useEffect(() => {
    if (conversationId === null) {
      setProfiles([]);
      setProfileId(null);
      return;
    }
    let live = true;
    void (async (): Promise<void> => {
      try {
        const list = await api.llmProfiles();
        if (!live) return;
        setProfiles(list);
      } catch {
        // 没有配置列表就没有选择器（会话照常）。
      }
      try {
        const conv = await api.conversation(conversationId);
        if (!live) return;
        setProfileId(conv.llm_profile_id ?? null);
      } catch {
        // 读不到现值就先按「默认」显示：用户改了照样会存下去。
      }
    })();
    return () => {
      live = false;
    };
  }, [conversationId]);

  // 切换会话用的模型。写库成功才算数：失败时选择器保持原样，不能出现「界面显示
  // 新模型、实际还在用旧模型」的错位。
  const switchProfile = async (next: number | null): Promise<void> => {
    if (conversationId === null || switching) return;
    setSwitching(true);
    try {
      await api.updateConversationProfile(conversationId, next);
      setProfileId(next);
    } catch (error: unknown) {
      toast.error(translate("knowledge.chat.modelSwitchFailed", { message: localizedError(error, translate) }));
    } finally {
      setSwitching(false);
    }
  };

  // 停止本次运行：中止这个会话正在跑的那一轮，队列里排着的任务不受影响。
  // running 会在下一拍轮询时翻 false（与对话页同一口径）。
  const stop = async (): Promise<void> => {
    if (conversationId === null || stopping) return;
    setStopping(true);
    try {
      await api.stopConversation(conversationId);
    } catch (error: unknown) {
      toast.error(translate("knowledge.chat.stopFailed", { message: localizedError(error, translate) }));
    } finally {
      setStopping(false);
    }
  };

  const send = async (): Promise<void> => {
    const body = text.trim();
    if (conversationId === null || body === "" || sending) return;
    setSending(true);
    try {
      await api.sendConversationMessage(conversationId, body);
      setText("");
      // 发完立刻把状态标成 running 并重启轮询：轮询可能已经因为上一轮 running=false
      // 停掉了，不重启就只能等用户手动做别的事才会看到回复。
      setRunning(true);
      setPollEpoch((epoch) => epoch + 1);
    } catch (error: unknown) {
      toast.error(translate("knowledge.chat.sendFailed", { message: localizedError(error, translate) }));
    } finally {
      setSending(false);
    }
  };

  const revalidate = async (): Promise<void> => {
    if (conversationId === null || draft === null || validating) return;
    setValidating(true);
    try {
      const result = await api.knowledgeValidateDraft(draft.id);
      const errors = Array.isArray(result.errors) ? result.errors : [];
      // 校验会改写草稿状态（editing ↔ validated），外层的徽章要跟着变。
      onValidated();
      if (errors.length === 0) {
        // ok=false 但零错误是可能的（校验器非零退出没产出错误行）：没有可回灌的东西，
        // 只提示一句，不发一条空消息。
        setHint(translate("knowledge.chat.noErrors"));
        return;
      }
      // 把校验器的错误原样回灌进对话——作者 agent 只有看到具体错误才能改对草稿。
      const message = [translate("knowledge.drafts.validateFailed", { count: errors.length }), ...errors].join("\n");
      await api.sendConversationMessage(conversationId, message);
      setRunning(true);
      setPollEpoch((epoch) => epoch + 1);
    } catch (error: unknown) {
      toast.error(translate("knowledge.drafts.validateFailedToast", { message: localizedError(error, translate) }));
    } finally {
      setValidating(false);
    }
  };

  // 抽屉正文三态：没有草稿（关着）/ 有草稿但判不出会话（不发请求，如实说明）/
  // 正常会话。用变量拆开而不是嵌套三元：这三种状态的文案与后果完全不同，
  // 「没有会话」这条尤其不能落成空白（用户会以为会话卡住了）。
  let body: React.ReactNode;
  if (draft === null) {
    body = null;
  } else if (conversationId === null) {
    body = (
      <div className="p-4">
        <Alert variant="destructive">
          <AlertTitle>{translate("knowledge.chat.missingSession")}</AlertTitle>
        </Alert>
      </div>
    );
  } else {
    body = (
      <>
        <div className="min-h-0 flex-1 overflow-y-auto p-4">
          {messages.length === 0 && !running ? (
            <p className="text-muted-foreground text-sm">{translate("knowledge.chat.empty")}</p>
          ) : (
            <Transcript
              activity={messages}
              live={running}
              chat={true}
              fetchDetail={(seq) => api.conversationMsgDetail(conversationId, seq)}
            />
          )}
        </div>
        <div className="grid gap-2 border-t p-4">
          <MentionTextarea
            value={text}
            onValueChange={setText}
            inputGroup={true}
            placeholder={translate("knowledge.chat.placeholder")}
            disabled={sending}
            onKeyDown={(event) => {
              // Enter 发送、Shift+Enter 换行（与 chat 页输入框一致）。
              if (event.key === "Enter" && !event.shiftKey) {
                event.preventDefault();
                void send();
              }
            }}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button onClick={() => void send()} disabled={sending || text.trim() === ""}>
              {translate("knowledge.chat.send")}
            </Button>
            <Button variant="outline" onClick={() => void revalidate()} disabled={validating}>
              {translate("knowledge.chat.revalidate")}
            </Button>
            {hint === null ? null : <span className="text-muted-foreground text-xs">{hint}</span>}
          </div>
        </div>
      </>
    );
  }

  return (
    <Sheet open={draft !== null} onOpenChange={onOpenChange}>
      {/* 与知识包详情抽屉同宽（屏幕的 1/3，sm 以上）：聊天里的 diff/文件卡片
          在 36rem 宽下几乎每行都要折行，读起来断断续续。

          同样必须写 `!`：SheetContent 底类里的 `data-[side=right]:sm:max-w-sm`
          （24rem）特异性高于普通 sm:max-w-1/3，不压过它抽屉就还是 384px。
          sm 以下仍然全宽。 */}
      <SheetContent side="right" className="flex w-full! flex-col gap-0 p-0 sm:w-1/3! sm:max-w-1/3!">
        <SheetHeader className="border-b">
          <SheetTitle>{translate("knowledge.chat.drawerTitle", { product: draft?.product ?? "" })}</SheetTitle>
          <SheetDescription>{draft?.dir ?? ""}</SheetDescription>
          {conversationId === null ? null : (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              {/* 模型选择器：只有存在可选配置时才画。没有配置时抽屉少一块东西，
                  但会话、发消息、停止都不受影响（那是「可选增强」的原则）。 */}
              {profiles.length > 0 ? (
                <>
                  <label htmlFor="knowledge-chat-model" className="text-muted-foreground text-xs">
                    {translate("knowledge.chat.model")}
                  </label>
                  <NativeSelect
                    id="knowledge-chat-model"
                    size="sm"
                    value={profileId === null ? "" : String(profileId)}
                    disabled={switching}
                    onChange={(event) => {
                      void switchProfile(event.target.value === "" ? null : Number(event.target.value));
                    }}
                  >
                    <NativeSelectOption value="">{translate("knowledge.chat.modelDefault")}</NativeSelectOption>
                    {/* 会话钉的配置可能已经不在列表里（被删/被改名）。这时不能让它
                        悄悄显示成「默认」——补一个占位项，用户看得出当前钉的是谁。 */}
                    {profileId !== null && !profiles.some((profile) => Number(profile.id) === profileId) ? (
                      <NativeSelectOption value={String(profileId)}>{`#${profileId}`}</NativeSelectOption>
                    ) : null}
                    {profiles
                      .filter((profile) => profile.format !== "jev")
                      .map((profile) => (
                        <NativeSelectOption key={profile.id} value={String(profile.id)}>
                          {`${profile.name} · ${profile.model}`}
                        </NativeSelectOption>
                      ))}
                  </NativeSelect>
                </>
              ) : null}
              {/* 停止：只在这一轮真的在跑的时候出现。没有在跑就没有「停」可言。 */}
              {running ? (
                <Button variant="outline" size="sm" onClick={() => void stop()} disabled={stopping}>
                  {translate("knowledge.chat.stop")}
                </Button>
              ) : null}
            </div>
          )}
        </SheetHeader>
        {body}
      </SheetContent>
    </Sheet>
  );
}
