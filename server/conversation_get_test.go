package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// GET /api/conversations/{id} 必须返回**单个**会话的当前状态：profile pin 与
// running 标志。
//
// 为什么要有这个端点：对话页从列表接口里读这两项，但知识包作者抽屉只握着一个
// conversation_id（草稿行里的那一列），没有列表可读——不读它就没法显示「这个
// 会话现在用哪个模型」，用户切换后也无从确认选择是否落库。
func TestConversationGetState(t *testing.T) {
	s, _ := newRetestServer(t)

	var profileID int64
	err := s.m.pg.QueryRow(
		`INSERT INTO llm_profiles (name, format, model) VALUES ($1, 'openai', 'conv-get-test-model') RETURNING id`,
		fmt.Sprintf("conv-get-test-%d", time.Now().UnixNano()),
	).Scan(&profileID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profileID)
	})

	c, err := s.m.pg.CreateConversation("auto", "conversation get test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.chatMu.Lock()
		delete(s.chatBusy, s.convBusyKey(c.ID))
		s.chatMu.Unlock()
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID)
	})

	if err := s.m.pg.UpdateConversationProfile(c.ID, &profileID); err != nil {
		t.Fatal(err)
	}

	var body struct {
		ID           int64  `json:"id"`
		AgentKey     string `json:"agent_key"`
		Title        string `json:"title"`
		LLMProfileID *int64 `json:"llm_profile_id"`
		Running      bool   `json:"running"`
	}
	w := retestRequest(s.pgGetConversation, http.MethodGet, c.ID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.ID != c.ID || body.AgentKey != "auto" || body.Title != "conversation get test" {
		t.Fatalf("unexpected conversation payload: %+v", body)
	}
	if body.LLMProfileID == nil || *body.LLMProfileID != profileID {
		t.Fatalf("llm_profile_id=%v want=%d", body.LLMProfileID, profileID)
	}
	if body.Running {
		t.Fatal("running=true want=false")
	}

	// 在跑的时候必须报 true——抽屉据此决定要不要显示「停止」按钮。
	s.chatMu.Lock()
	s.chatBusy[s.convBusyKey(c.ID)] = true
	s.chatMu.Unlock()
	w = retestRequest(s.pgGetConversation, http.MethodGet, c.ID, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Running {
		t.Fatal("running=false want=true")
	}
}
