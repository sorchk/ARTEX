package server

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// 拿**真实**知识包目录跑一遍启用 / 停用。
//
// 为什么要有这条：前面的用例用的是夹具目录（capabilities.yaml + signals.yaml +
// 每个产品一个 playbook.yaml），它证明的是「端点与状态机对」；而真实目录里还有
// vulns.jsonl、子目录、tests/ examples/ 这些包布局，只有真目录才能证明
// surface.Load 认得出停用状态、且停用后该产品的利用面真的不计入计数。
//
// 用**副本**做这件事：状态文件写进副本，仓库里的知识包目录一个字节都不动。
// 目录不存在时跳过（部署形态可能把知识包挂到别处）。
func TestRealKnowledgePackToggle(t *testing.T) {
	repo := "../knowledge/vuln"
	if _, err := os.Stat(filepath.Join(repo, "bladex")); err != nil {
		t.Skipf("真实知识包目录不可用: %v", err)
	}
	tmp := t.TempDir()
	out, err := exec.Command("cp", "-r", repo+"/.", tmp).CombinedOutput()
	if err != nil {
		t.Fatalf("拷贝知识包失败: %v (%s)", err, out)
	}
	h, tok, _ := draftTestEnv(t)
	t.Setenv("ARTEX_KNOWLEDGE_DIR", tmp)

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs", nil)
	if code != http.StatusOK {
		t.Fatalf("packs: status = %d, want 200 (body %s)", code, body)
	}
	t.Logf("packs: %s", body)

	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/bladex/status",
		map[string]any{"enabled": false})
	if code != http.StatusOK {
		t.Fatalf("停用 bladex: status = %d, want 200 (body %s)", code, body)
	}
	if _, err := os.Stat(filepath.Join(tmp, "bladex", "status.yaml")); err != nil {
		t.Fatalf("status.yaml 没落地: %v", err)
	}

	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("overview: status = %d, want 200 (body %s)", code, body)
	}
	var ov map[string]any
	if err := json.Unmarshal(body, &ov); err != nil {
		t.Fatalf("overview 不是合法 JSON: %v", err)
	}
	t.Logf("overview: disabled=%v loaded=%v total=%v entries=%v",
		ov["products_disabled"], ov["products_loaded"], ov["products_total"], ov["entries"])
	if ov["products_disabled"].(float64) != 1 {
		t.Fatalf("products_disabled = %v, want 1", ov["products_disabled"])
	}

	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/bladex/status",
		map[string]any{"enabled": true})
	if code != http.StatusOK {
		t.Fatalf("恢复启用 bladex: status = %d, want 200 (body %s)", code, body)
	}
	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("overview(恢复后): status = %d, want 200 (body %s)", code, body)
	}
	if err := json.Unmarshal(body, &ov); err != nil {
		t.Fatalf("overview 不是合法 JSON: %v", err)
	}
	t.Logf("overview(恢复后): disabled=%v loaded=%v entries=%v",
		ov["products_disabled"], ov["products_loaded"], ov["entries"])
	if ov["products_disabled"].(float64) != 0 {
		t.Fatalf("恢复后 products_disabled = %v, want 0", ov["products_disabled"])
	}
}
