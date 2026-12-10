"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";

// 生成知识包草稿弹窗（Task 5）。
//
// 两件必须做对的事，都有测试（generate-dialog.test.cjs）：
//
// 1. **产品名先在前端校验**，非法时一个请求都不发。
//    `server/knowledge_drafts.go:50-92` 用 `^[a-z0-9][a-z0-9._-]*$` + 长度 ≤ 64 校验
//    产品名，但校验发生在**建会话之后**。而本流程是「先建会话拿 id、再用 id 建草稿」
//    （后端没有更新 conversation_id 的接口），所以让后端拒绝产品名就会留下一个永远
//    不会被用到的孤儿会话。前端的规则必须与后端逐条一致：字符集、首字符、长度。
// 2. **顺序不能反**：`createConversation` ⇒ 取 `String(id)` ⇒ `knowledgeCreateDraft`。
//    反了就没有 id 可传，草稿会挂在一个空对话上（后端 createDraft 的
//    conversation_id 允许为空字符串，这个错**不会报错**，只会静默失败），所以顺序
//    在测试里是逐条断言调用序列的。
//
// 建会话失败与建草稿失败都走 `knowledge.generate.failed`：用户要做的事是同一件
// （重试或改产品名），把后端的调用阶段摊给用户看只是噪音。

/** 后端 agent_key（`db/db.go:224` 的种子数据）。 */
const AUTHOR_AGENT_KEY = "knowledge_author";

/** 与 `server/knowledge_drafts.go:59` 的 `draftProductRe` 逐字符一致。 */
export const PRODUCT_PATTERN = /^[a-z0-9][a-z0-9._-]*$/;

/** 与 `server/knowledge_drafts.go:50` 的 `draftMaxProductLen` 一致。 */
export const PRODUCT_MAX_LENGTH = 64;

/** 产品名是否合法。空串不合法（正则要求至少一个字符）。 */
export function isValidProduct(product: string): boolean {
  return product.length <= PRODUCT_MAX_LENGTH && PRODUCT_PATTERN.test(product);
}

export interface GenerateDialogProps {
  open: boolean;
  /** 打开时预填的产品名（产品列表行内「生成」按钮传该行产品名，度量区的「带缺口生成」传空串）。 */
  initialProduct: string;
  onOpenChange: (open: boolean) => void;
  /** 成功：草稿已建好。product 是本次提交的产品名，conversationId 是新建会话的 id 字符串。 */
  onCreated: (product: string, conversationId: string) => void;
}

export function GenerateDialog({ open, initialProduct, onOpenChange, onCreated }: GenerateDialogProps) {
  const { t: translate } = useLiveTranslation();
  const [product, setProduct] = React.useState(initialProduct);
  const [pending, setPending] = React.useState(false);
  const [invalid, setInvalid] = React.useState(false);

  // 每次（重新）打开都回到 initialProduct，并清掉上一次的报错：否则上一次打的字
  // 或上一次的红字会留在框里，用户看到的输入和他以为要提交的不是同一个。
  // biome-ignore lint/correctness/useExhaustiveDependencies: open 是刻意的重开触发依赖——重新打开时要丢掉上一次的输入与报错，而 initialProduct 可能没变。
  React.useEffect(() => {
    setProduct(initialProduct);
    setInvalid(false);
  }, [initialProduct, open]);

  const submit = async (): Promise<void> => {
    if (pending) return;
    // 前端先校验：非法时**一个请求都不发**（见文件头 1）。
    if (!isValidProduct(product)) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    setPending(true);
    try {
      // 顺序：会话 ⇒ id ⇒ 草稿（见文件头 2）。
      const conversation = await api.createConversation(
        AUTHOR_AGENT_KEY,
        translate("knowledge.chat.title", { product }),
      );
      const conversationId = String(conversation.id);
      await api.knowledgeCreateDraft(product, conversationId);
      onOpenChange(false);
      onCreated(product, conversationId);
      toast.success(translate("knowledge.generate.created", { product }));
    } catch (error: unknown) {
      toast.error(translate("knowledge.generate.failed", { message: localizedError(error, translate) }));
    } finally {
      setPending(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{translate("knowledge.generate.title")}</DialogTitle>
          <DialogDescription>{translate("knowledge.generate.description")}</DialogDescription>
        </DialogHeader>
        <Field data-invalid={invalid ? true : undefined}>
          <FieldLabel htmlFor="knowledge-generate-product">{translate("knowledge.generate.product")}</FieldLabel>
          <Input
            id="knowledge-generate-product"
            value={product}
            autoComplete="off"
            spellCheck={false}
            disabled={pending}
            aria-invalid={invalid ? true : undefined}
            onChange={(event) => {
              setProduct(event.target.value);
              // 一开始打字就把红字收掉：报错针对的是「刚才那个名字」，不是新名字。
              setInvalid(false);
            }}
            onKeyDown={(event) => {
              if (event.key === "Enter") void submit();
            }}
          />
          <FieldDescription>{translate("knowledge.generate.productHint")}</FieldDescription>
          {invalid ? <FieldError>{translate("knowledge.generate.invalidProduct")}</FieldError> : null}
        </Field>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline" disabled={pending}>
              {translate("common.cancel")}
            </Button>
          </DialogClose>
          {/* 提交期间禁掉按钮，避免双击建出两份会话 + 两份草稿。 */}
          <Button onClick={submit} disabled={pending}>
            {pending ? <Spinner /> : null}
            {translate("knowledge.generate.submit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
