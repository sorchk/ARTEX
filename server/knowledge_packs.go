package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/surface"
)

// 漏洞知识包 Task 12：知识包只读 API、统计卡与实战度量。
//
// 这一层是"给人看的"那一面：页面上要有一张统计卡（包里有多少产品、多少
// 利用面、严重度怎么分布）、一份产品清单（每个产品带自己的问题）、每个
// 产品的文件清单与文件内容，以及一页"实战度量"（近 7 天/30 天里开着知识包
// 的任务实际武装了多少利用面、漏判了多少信号）。
//
// 三条硬约束：
//   - 坏包不打挂接口：单个产品有问题只进 Pack.Issues，接口照常回答；只有
//     知识包目录本身不存在才算 503，整个包读不出来才算 500。
//   - 文件接口不许越界：产品目录之外的路径一律 400，文件名还有白名单。
//   - 写回先备份：整个产品目录挪进 .drafts/<product>.bak.<ts>/ 再写，
//     写坏了能退回去。备份走 Task 11 的 backupProductDir，不另写一份。

// errKnowledgePackNotInstalled 表示这台机器上没装知识包。
var errKnowledgePackNotInstalled = errors.New("未安装知识包")

// knowledgeWritableFiles 是允许读写的文件名白名单：知识包的产品级数据文件
// 就这四个，其它文件（README、笔记）不通过接口暴露。
var knowledgeWritableFiles = map[string]bool{
	"playbook.yaml":     true,
	"vulns.jsonl":       true,
	"capabilities.yaml": true,
	"signals.yaml":      true,
}

// knowledgeOverviewDTO 是统计卡。
type knowledgeOverviewDTO struct {
	Layout string `json:"layout"`
	// Products 是已加载（没被判作废）的产品数，ProductsTotal 是包里的产品总数。
	// 两者分开是因为"包里有 5 个产品、其中 1 个被标红"和"包里有 4 个产品"
	// 在页面上是两回事。
	Products      int                         `json:"products"`
	ProductsTotal int                         `json:"products_total"`
	Entries       int                         `json:"entries"`
	Capabilities  int                         `json:"capabilities"`
	Signals       int                         `json:"signals"`
	Vulns         int                         `json:"vulns"`
	Techs         int                         `json:"techs"`
	Severity      map[string]int              `json:"severity"`
	Overridden    map[string][]string         `json:"overridden"`
	Issues        []surface.PackIssue         `json:"issues"`
	Metrics       knowledgeOverviewMetricsDTO `json:"metrics"`
}

// knowledgePackDTO 是单个产品的明细。
type knowledgePackDTO struct {
	Product   string              `json:"product"`
	Entries   []surface.Entry     `json:"entries"`
	Vulns     []surface.Vuln      `json:"vulns"`
	Severity  map[string]int      `json:"severity"`
	Overrides []string            `json:"overrides"`
	Issues    []surface.PackIssue `json:"issues"`
}

// knowledgePacksDTO 是产品清单。
type knowledgePacksDTO struct {
	// Loaded 是已加载产品数，Total 是包里的产品总数。
	Loaded   int                `json:"loaded"`
	Total    int                `json:"total"`
	Products []knowledgePackDTO `json:"products"`
}

// knowledgeOverviewMetricsDTO 是实战度量：近 7 天与近 30 天各一组。
type knowledgeOverviewMetricsDTO struct {
	Window7  knowledgeWindowMetricsDTO `json:"window_7d"`
	Window30 knowledgeWindowMetricsDTO `json:"window_30d"`
}

// knowledgeWindowMetricsDTO 是一个时间窗的实战度量。
type knowledgeWindowMetricsDTO struct {
	// Tasks 是这个窗口里开着知识包、并且留下了轮次度量的任务数。
	Tasks  int `json:"tasks"`
	Rounds int `json:"rounds"`
	// AvgArmed / AvgParked / AvgNA 是每轮平均的可直接测试面数、待解锁面数
	// 与被判掉的面数。
	AvgArmed  float64 `json:"avg_armed"`
	AvgParked float64 `json:"avg_parked"`
	AvgNA     float64 `json:"avg_na"`
	// 下面三个是累计的缺口信号：漏判候选、过授候选、被收回的授权。
	MissedSignals int `json:"missed_signals"`
	OrphanGrants  int `json:"orphan_grants"`
	RevokedGrants int `json:"revoked_grants"`
}

// knowledgeFilesDTO 是产品目录的文件清单。
type knowledgeFilesDTO struct {
	Product string              `json:"product"`
	Files   []knowledgeFileItem `json:"files"`
}

// knowledgeFileItem 是清单里的一个文件。
type knowledgeFileItem struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Editable 表示这个文件名在可读写白名单里。
	Editable bool `json:"editable"`
}

// knowledgeFileContentDTO 是单文件内容。
type knowledgeFileContentDTO struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// knowledgeFileWriteDTO 是写回的请求体。
type knowledgeFileWriteDTO struct {
	Content string `json:"content"`
}

// knowledgeFileWriteResultDTO 是写回的结果。
type knowledgeFileWriteResultDTO struct {
	Path string `json:"path"`
	Size int    `json:"size"`
	// Backup 是这次写回之前的整个产品目录备份路径。
	Backup string `json:"backup"`
}

// ---------- 读包 ----------

// loadPackForAPI 读知识包。没装（目录不存在）返回 errKnowledgePackNotInstalled。
func loadPackForAPI() (*surface.Pack, error) {
	root := config.KnowledgeDir()
	if root == "" {
		return nil, errKnowledgePackNotInstalled
	}
	p, err := surface.Load(root)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// knowledgePackProducts 给出包里出现的全部产品名（升序）。
//
// Pack.Products 只在分层布局里有值，老布局里产品名来自利用面/CVE 的归属，
// 所以三处都扫一遍。
func knowledgePackProducts(p *surface.Pack) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, name := range p.Products {
		add(name)
	}
	for _, e := range p.Entries {
		add(e.Product)
	}
	for _, v := range p.Vulns {
		add(v.Product)
	}
	// 加载失败的产品没有利用面，只能从 issue 里认出来。
	for _, is := range p.Issues {
		add(is.Product)
	}
	sort.Strings(out)
	return out
}

// knowledgeSkippedProducts 用 issue 反推被整体作废的产品集合。
//
// 口径与 surface 内部一致：这些 issue 只在"整个产品包作废"时才记，
// 记了就说明它的 playbook / vulns / 词表都不该生效。
func knowledgeSkippedProducts(p *surface.Pack) map[string]bool {
	fatal := map[string]bool{
		surface.IssueLayout:                 true,
		surface.IssueOverrideUndeclared:     true,
		surface.IssueOverrideCrossProduct:   true,
		surface.IssueOverrideImpact:         true,
		surface.IssuePrivateCapShared:       true,
		surface.IssueSignalOverrideRejected: true,
		surface.IssueProductLoadFailed:      true,
	}
	out := map[string]bool{}
	for _, is := range p.Issues {
		if is.Product == "" || !fatal[is.Kind] {
			continue
		}
		out[is.Product] = true
	}
	return out
}

// knowledgeSeverityCounts 按 severity_hint 统计利用面数量（空串归 unknown）。
func knowledgeSeverityCounts(entries []surface.Entry) map[string]int {
	out := map[string]int{}
	for _, e := range entries {
		key := strings.TrimSpace(e.SeverityHint)
		if key == "" {
			key = "unknown"
		}
		out[key]++
	}
	return out
}

// knowledgeProductOverrides 给出该产品覆盖了哪些基线能力（能力 id 升序）。
func knowledgeProductOverrides(p *surface.Pack, product string) []string {
	out := []string{}
	for id, products := range p.Overridden {
		for _, prod := range products {
			if prod == product {
				out = append(out, id)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// knowledgeProductIssues 给出该产品相关的问题。
func knowledgeProductIssues(p *surface.Pack, product string) []surface.PackIssue {
	out := []surface.PackIssue{}
	for _, is := range p.Issues {
		if is.Product == product {
			out = append(out, is)
		}
	}
	return out
}

// ---------- 路由处理 ----------

// knowledgeOverview 是统计卡 + 实战度量。
func (s *Server) knowledgeOverview(w http.ResponseWriter, r *http.Request) {
	p, err := loadPackForAPI()
	if err != nil {
		knowledgeWriteLoadError(w, err)
		return
	}

	products := knowledgePackProducts(p)
	skipped := knowledgeSkippedProducts(p)
	loaded := 0
	for _, name := range products {
		if !skipped[name] {
			loaded++
		}
	}

	overridden := map[string][]string{}
	for id, list := range p.Overridden {
		cp := append([]string(nil), list...)
		sort.Strings(cp)
		overridden[id] = cp
	}

	writeJSON(w, http.StatusOK, knowledgeOverviewDTO{
		Layout:        string(p.Layout),
		Products:      loaded,
		ProductsTotal: len(products),
		Entries:       len(p.Entries),
		Capabilities:  len(p.Capabilities),
		Signals:       len(p.Signals),
		Vulns:         len(p.Vulns),
		Techs:         len(p.Techs),
		Severity:      knowledgeSeverityCounts(p.Entries),
		Overridden:    overridden,
		Issues:        p.Issues,
		Metrics:       s.knowledgeOverviewMetrics(),
	})
}

// knowledgePacks 是产品清单。
func (s *Server) knowledgePacks(w http.ResponseWriter, r *http.Request) {
	p, err := loadPackForAPI()
	if err != nil {
		knowledgeWriteLoadError(w, err)
		return
	}

	products := knowledgePackProducts(p)
	skipped := knowledgeSkippedProducts(p)
	loaded := 0
	out := make([]knowledgePackDTO, 0, len(products))
	for _, name := range products {
		if !skipped[name] {
			loaded++
		}
		out = append(out, knowledgePackDTOOf(p, name))
	}

	writeJSON(w, http.StatusOK, knowledgePacksDTO{
		Loaded:   loaded,
		Total:    len(products),
		Products: out,
	})
}

// knowledgePackDetail 是单个产品的明细。
func (s *Server) knowledgePackDetail(w http.ResponseWriter, r *http.Request) {
	p, err := loadPackForAPI()
	if err != nil {
		knowledgeWriteLoadError(w, err)
		return
	}

	product := r.PathValue("product")
	known := false
	for _, name := range knowledgePackProducts(p) {
		if name == product {
			known = true
			break
		}
	}
	if !known {
		writeErr(w, http.StatusNotFound, "产品 "+product+" 不在知识包里")
		return
	}
	writeJSON(w, http.StatusOK, knowledgePackDTOOf(p, product))
}

// knowledgePackDTOOf 切出单个产品的明细：利用面、CVE、严重度分布、覆盖的
// 能力 id 与该产品的问题。
func knowledgePackDTOOf(p *surface.Pack, product string) knowledgePackDTO {
	entries := []surface.Entry{}
	for _, e := range p.Entries {
		if e.Product == product {
			entries = append(entries, e)
		}
	}
	vulns := []surface.Vuln{}
	for _, v := range p.Vulns {
		if v.Product == product {
			vulns = append(vulns, v)
		}
	}
	return knowledgePackDTO{
		Product:   product,
		Entries:   entries,
		Vulns:     vulns,
		Severity:  knowledgeSeverityCounts(entries),
		Overrides: knowledgeProductOverrides(p, product),
		Issues:    knowledgeProductIssues(p, product),
	}
}

// knowledgeWriteLoadError 把读包失败翻译成状态码：没装是 503，读不动是 500。
func knowledgeWriteLoadError(w http.ResponseWriter, err error) {
	if errors.Is(err, errKnowledgePackNotInstalled) {
		writeErr(w, http.StatusServiceUnavailable, "未安装知识包")
		return
	}
	writeErr(w, http.StatusInternalServerError, "读取知识包失败: "+err.Error())
}

// ---------- 文件 ----------

// knowledgePackFiles 是产品目录的文件清单。
func (s *Server) knowledgePackFiles(w http.ResponseWriter, r *http.Request) {
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, http.StatusServiceUnavailable, "未安装知识包")
		return
	}
	product := r.PathValue("product")
	dir, err := knowledgeProductDir(packRoot, product)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeErr(w, http.StatusNotFound, "产品 "+product+" 没有目录")
		return
	}

	files := []knowledgeFileItem{}
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		files = append(files, knowledgeFileItem{
			Path:     e.Name(),
			Size:     info.Size(),
			Editable: knowledgeWritableFiles[e.Name()],
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	writeJSON(w, http.StatusOK, knowledgeFilesDTO{Product: product, Files: files})
}

// knowledgePackFileRead 读单个文件。
func (s *Server) knowledgePackFileRead(w http.ResponseWriter, r *http.Request) {
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, http.StatusServiceUnavailable, "未安装知识包")
		return
	}
	product := r.PathValue("product")
	name := r.PathValue("path")
	target, err := knowledgeResolvePackFile(packRoot, product, name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		writeErr(w, http.StatusNotFound, "文件 "+name+" 不存在")
		return
	}
	writeJSON(w, http.StatusOK, knowledgeFileContentDTO{Path: name, Content: string(raw)})
}

// knowledgePackFileWrite 写回产品目录里的一个文件。
//
// 顺序是硬约束：先备份整个产品目录（Task 11 的 backupProductDir），再把
// 备份原样拷回来，最后写新内容——备份是"改名"语义，不拷回来产品目录就没
// 了。写坏了用 rollbackProductDir 退回去。
func (s *Server) knowledgePackFileWrite(w http.ResponseWriter, r *http.Request) {
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, http.StatusServiceUnavailable, "未安装知识包")
		return
	}
	product := r.PathValue("product")
	name := r.PathValue("path")

	// 备份目录名走草稿区的产品名口径（draftDirFor），所以这里先按同一口径
	// 校验一次，把非法产品名挡在 400 而不是 500。
	if !draftProductRe.MatchString(product) {
		writeErr(w, http.StatusBadRequest, "产品名 "+product+" 非法")
		return
	}
	target, err := knowledgeResolvePackFile(packRoot, product, name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var in knowledgeFileWriteDTO
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}

	productDir := filepath.Join(packRoot, product)
	if info, serr := os.Stat(productDir); serr != nil || !info.IsDir() {
		writeErr(w, http.StatusNotFound, "产品 "+product+" 没有目录")
		return
	}

	backup, err := backupProductDir(packRoot, product)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "备份产品目录失败: "+err.Error())
		return
	}
	// 备份是改名语义：产品目录此刻在备份路径下，得原样拷回来再写。
	if err := copyKnowledgeTree(backup, productDir); err != nil {
		rollbackProductDir(productDir, backup)
		writeErr(w, http.StatusInternalServerError, "恢复产品目录失败: "+err.Error())
		return
	}
	if err := os.WriteFile(target, []byte(in.Content), 0o640); err != nil {
		rollbackProductDir(productDir, backup)
		writeErr(w, http.StatusInternalServerError, "写入文件失败: "+err.Error())
		return
	}

	// 写回之后要让下一轮规划看见新内容：签名缓存由 agent 那边统一失效。
	agent.InvalidateKnowledgeCache()

	writeJSON(w, http.StatusOK, knowledgeFileWriteResultDTO{
		Path:   name,
		Size:   len(in.Content),
		Backup: backup,
	})
}

// knowledgeProductNameOK 报告产品名是否合法：非空、不含路径分隔符、
// 不是 "." 开头（草稿区不是产品）。
func knowledgeProductNameOK(product string) bool {
	if product == "" || product == "." || product == ".." {
		return false
	}
	if strings.ContainsAny(product, `/\`) {
		return false
	}
	if strings.HasPrefix(product, ".") {
		return false
	}
	return true
}

// knowledgeProductDir 解析产品目录，并确认它落在包目录之内。
func knowledgeProductDir(packRoot, product string) (string, error) {
	if !knowledgeProductNameOK(product) {
		return "", fmt.Errorf("产品名 %q 非法", product)
	}
	dir := filepath.Join(packRoot, product)
	rel, err := filepath.Rel(packRoot, dir)
	if err != nil || rel != product || strings.ContainsRune(rel, filepath.Separator) {
		return "", fmt.Errorf("产品名 %q 越界", product)
	}
	return dir, nil
}

// knowledgeResolvePackFile 把请求里的路径解析成产品目录下的一个文件。
//
// 只接受白名单里的单个文件名：路径分隔符、".." 与非白名单名字一律拒绝。
// 路由把 %2F 解码过，所以这里拿到的可能已经是 "../../escape.yaml" 这种
// 形状，必须自己判。
func knowledgeResolvePackFile(packRoot, product, name string) (string, error) {
	dir, err := knowledgeProductDir(packRoot, product)
	if err != nil {
		return "", err
	}
	if name == "" {
		return "", fmt.Errorf("文件路径不能为空")
	}
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", fmt.Errorf("文件路径 %q 非法：只允许产品目录下的单个文件名", name)
	}
	if !knowledgeWritableFiles[name] {
		return "", fmt.Errorf("文件 %q 不在可读写白名单内（playbook.yaml / vulns.jsonl / capabilities.yaml / signals.yaml）", name)
	}
	return filepath.Join(dir, name), nil
}

// ---------- 实战度量 ----------

// knowledgeMetricsSQL 是实战度量的查询。窗口天数是常量，不是外部输入。
const knowledgeMetricsSQL = `SELECT count(DISTINCT t.id),
       count(m.id),
       COALESCE(avg(m.armed_count)::float8, 0),
       COALESCE(avg(m.parked_count)::float8, 0),
       COALESCE(avg(m.na_count)::float8, 0),
       COALESCE(sum(m.missed_signal_count), 0),
       COALESCE(sum(m.orphan_grant_count), 0),
       COALESCE(sum(m.revoked_grant_count), 0)
FROM knowledge_round_metrics m
JOIN tasks t ON t.id = m.task_id
WHERE t.vuln_knowledge_enabled = true
  AND t.deleted_at IS NULL
  AND m.created_at >= now() - interval '%d days'`

// knowledgeOverviewMetrics 是近 7 天 / 30 天两窗的实战度量。
//
// 没有 PG（pg == nil）或查询失败时返回零值：度量只是统计卡上的一块，
// 坏了不该把整张卡拖垮。
func (s *Server) knowledgeOverviewMetrics() knowledgeOverviewMetricsDTO {
	return knowledgeOverviewMetricsDTO{
		Window7:  s.knowledgeWindowMetrics(7),
		Window30: s.knowledgeWindowMetrics(30),
	}
}

// knowledgeWindowMetrics 查一个时间窗的度量。
func (s *Server) knowledgeWindowMetrics(days int) knowledgeWindowMetricsDTO {
	out := knowledgeWindowMetricsDTO{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	row := s.m.pg.QueryRow(fmt.Sprintf(knowledgeMetricsSQL, days))
	var tasks, rounds int
	var missed, orphan, revoked int
	if err := row.Scan(&tasks, &rounds, &out.AvgArmed, &out.AvgParked, &out.AvgNA,
		&missed, &orphan, &revoked); err != nil {
		log.Printf("[knowledge] 实战度量查询失败（%d 天窗口）: %v", days, err)
		return knowledgeWindowMetricsDTO{}
	}
	out.Tasks = tasks
	out.Rounds = rounds
	out.MissedSignals = missed
	out.OrphanGrants = orphan
	out.RevokedGrants = revoked
	return out
}
