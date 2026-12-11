package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// ---------- 响应体 ----------

// knowledgeStatusOverviewPayload 是概览里新增的那两个计数。
//
// 只取需要的字段：概览的整体形状由 knowledge_packs_test.go 那边验证。
type knowledgeStatusOverviewPayload struct {
	ProductsLoaded   int `json:"products_loaded"`
	ProductsTotal    int `json:"products_total"`
	ProductsDisabled int `json:"products_disabled"`
	Entries          int `json:"entries"`
}

// knowledgeStatusPackPayload 是产品列表里的一项（多了 enabled）。
type knowledgeStatusPackPayload struct {
	Product string `json:"product"`
	Enabled bool   `json:"enabled"`
	Entries []struct {
		Entry string `json:"entry"`
	} `json:"entries"`
}

// knowledgeStatusPacksPayload 是产品列表。
type knowledgeStatusPacksPayload struct {
	Loaded   int                          `json:"loaded"`
	Total    int                          `json:"total"`
	Products []knowledgeStatusPackPayload `json:"products"`
}

// knowledgeStatusPackDetail 是单个产品明细（切换接口的返回值）。
type knowledgeStatusPackDetail struct {
	Product string `json:"product"`
	Enabled bool   `json:"enabled"`
}

// ---------- 用例 ----------

// TestKnowledgePackStatusDisableAndEnable 停用与恢复启用。
//
// 关键口径：停用的产品**仍在列表里**（enabled=false），但不计入 loaded，
// 也不再贡献利用面；恢复启用后一切回到原样。
func TestKnowledgePackStatusDisableAndEnable(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
		"beta":  {Severity: "low"},
	})

	// 起点：两个产品都在、都加载了。
	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs", nil)
	if code != http.StatusOK {
		t.Fatalf("packs: status = %d, want 200 (body %s)", code, body)
	}
	var before knowledgeStatusPacksPayload
	if err := json.Unmarshal(body, &before); err != nil {
		t.Fatalf("packs 响应不是合法 JSON: %v (body %s)", err, body)
	}
	if before.Total != 2 || before.Loaded != 2 {
		t.Fatalf("起点 packs: total=%d loaded=%d, want 2/2", before.Total, before.Loaded)
	}

	// 停用 alpha。
	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/status",
		map[string]any{"enabled": false})
	if code != http.StatusOK {
		t.Fatalf("停用: status = %d, want 200 (body %s)", code, body)
	}
	var detail knowledgeStatusPackDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("停用响应不是合法 JSON: %v (body %s)", err, body)
	}
	if detail.Enabled {
		t.Errorf("停用后 enabled = true, want false")
	}
	// 状态文件落地：存在即停用。
	if _, err := os.Stat(filepath.Join(packRoot, "alpha", "status.yaml")); err != nil {
		t.Fatalf("停用后 status.yaml 不存在: %v", err)
	}

	// 列表：alpha 还在，但 enabled=false、没利用面、不计入 loaded。
	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/packs", nil)
	if code != http.StatusOK {
		t.Fatalf("packs(停用后): status = %d, want 200 (body %s)", code, body)
	}
	var after knowledgeStatusPacksPayload
	if err := json.Unmarshal(body, &after); err != nil {
		t.Fatalf("packs 响应不是合法 JSON: %v (body %s)", err, body)
	}
	if after.Total != 2 {
		t.Errorf("停用后 total = %d, want 2（停用的产品仍在列表里）", after.Total)
	}
	if after.Loaded != 1 {
		t.Errorf("停用后 loaded = %d, want 1", after.Loaded)
	}
	found := false
	for _, p := range after.Products {
		if p.Product != "alpha" {
			continue
		}
		found = true
		if p.Enabled {
			t.Errorf("列表里 alpha.enabled = true, want false")
		}
		if len(p.Entries) != 0 {
			t.Errorf("停用的 alpha 仍带 %d 条利用面, want 0", len(p.Entries))
		}
	}
	if !found {
		t.Fatal("列表里找不到 alpha：停用的产品必须仍在列表里，否则点不回来")
	}

	// 概览：disabled 计数与 loaded 计数都要对。
	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("overview: status = %d, want 200 (body %s)", code, body)
	}
	var ov knowledgeStatusOverviewPayload
	if err := json.Unmarshal(body, &ov); err != nil {
		t.Fatalf("overview 响应不是合法 JSON: %v (body %s)", err, body)
	}
	if ov.ProductsDisabled != 1 {
		t.Errorf("products_disabled = %d, want 1", ov.ProductsDisabled)
	}
	if ov.ProductsLoaded != 1 {
		t.Errorf("products_loaded = %d, want 1", ov.ProductsLoaded)
	}
	if ov.ProductsTotal != 2 {
		t.Errorf("products_total = %d, want 2", ov.ProductsTotal)
	}
	if ov.Entries != 1 {
		t.Errorf("entries = %d, want 1（停用产品的利用面不计入）", ov.Entries)
	}

	// 恢复启用：状态文件被删掉，一切回到原样。
	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/status",
		map[string]any{"enabled": true})
	if code != http.StatusOK {
		t.Fatalf("启用: status = %d, want 200 (body %s)", code, body)
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("启用响应不是合法 JSON: %v (body %s)", err, body)
	}
	if !detail.Enabled {
		t.Errorf("启用后 enabled = false, want true")
	}
	if _, err := os.Stat(filepath.Join(packRoot, "alpha", "status.yaml")); !os.IsNotExist(err) {
		t.Errorf("启用后 status.yaml 还在: %v", err)
	}

	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/packs", nil)
	if code != http.StatusOK {
		t.Fatalf("packs(启用后): status = %d, want 200 (body %s)", code, body)
	}
	var restored knowledgeStatusPacksPayload
	if err := json.Unmarshal(body, &restored); err != nil {
		t.Fatalf("packs 响应不是合法 JSON: %v (body %s)", err, body)
	}
	if restored.Loaded != 2 {
		t.Errorf("启用后 loaded = %d, want 2", restored.Loaded)
	}
}

// TestKnowledgePackStatusRejectsBadInput 输入不合法时必须报错。
func TestKnowledgePackStatusRejectsBadInput(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	// 缺 enabled 字段：不能当成"停用"（那会把用户的误操作变成真停用）。
	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/status",
		map[string]any{"enabled_state": false})
	if code != http.StatusBadRequest {
		t.Errorf("缺 enabled 字段: status = %d, want 400 (body %s)", code, body)
	}

	// 包里没有的产品。
	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/nope/status",
		map[string]any{"enabled": false})
	if code != http.StatusNotFound {
		t.Errorf("未知产品: status = %d, want 404 (body %s)", code, body)
	}

	// 非法产品名：ServeMux 会先把路径规范化掉（307 重定向），也可能直接
	// 落到 400/404；总之不能是 200，更不能写到包外。
	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/../etc/status",
		map[string]any{"enabled": false})
	if code == http.StatusOK {
		t.Errorf("非法产品名居然返回 200 (body %s)", body)
	}
	if code != http.StatusBadRequest && code != http.StatusNotFound &&
		code != http.StatusTemporaryRedirect && code != http.StatusMovedPermanently {
		t.Errorf("非法产品名: status = %d, want 307/400/404 (body %s)", code, body)
	}
}

// TestKnowledgePackStatusReplacesUnreadableStatus 坏掉的 status.yaml 也救得回来。
//
// 坏状态文件本身按停用处理（fail-safe），但用户点"启用"必须能把它清掉。
func TestKnowledgePackStatusReplacesUnreadableStatus(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})
	knowledgeFixtureWrite(t, filepath.Join(packRoot, "alpha", "status.yaml"), "这不是 YAML: [\n")

	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/status",
		map[string]any{"enabled": true})
	if code != http.StatusOK {
		t.Fatalf("启用(坏状态文件): status = %d, want 200 (body %s)", code, body)
	}
	var detail knowledgeStatusPackDetail
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("响应不是合法 JSON: %v (body %s)", err, body)
	}
	if !detail.Enabled {
		t.Errorf("启用后 enabled = false, want true")
	}
	if _, err := os.Stat(filepath.Join(packRoot, "alpha", "status.yaml")); !os.IsNotExist(err) {
		t.Errorf("坏状态文件没被清掉: %v", err)
	}
}
