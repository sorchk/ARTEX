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
	"gopkg.in/yaml.v3"
)

// 漏洞知识包 Task 12：知识包只读 API、统计卡与实战度量。
//
// 这一层是"给人看的"那一面：页面上要有一张统计卡（包里有多少产品、多少
// 利用面、严重度怎么分布）、一份产品清单（每个产品带自己的问题）、每个
// 产品的文件清单与文件内容，以及一页"实战度量"（近 7 天/30 天里开着知识包
// 的任务实际武装了多少利用面、漏判了多少信号）。
//
// 硬约束：
//   - 坏包不打挂接口：单个产品有问题只进 Pack.Issues，接口照常回答；只有
//     知识包目录本身不存在才算 503，整个包读不出来才算 500。
//   - 文件接口不许越界：产品目录之外的路径一律 400，文件名还有白名单。
//   - 只有**真实产品**才有文件接口：产品名走草稿区的 draftProductRe 口径
//     （大小写敏感、只允许小写），容器目录（playbooks/、vulns/、tests/ …）
//     与没有 playbook.yaml 的普通目录都不是产品（读侧 404、写侧 400）。
//     判定集中在 knowledgePackProductDir，读写共用一份，避免两边口径漂移。
//   - 产品目录与文件都不许是符号链接：软链会让包内路径读到（或写穿到）包外
//     文件，而这是"读服务器任意文件"级别的洞。闸门复用 Task 11 的
//     rejectSymlinkComponents / rejectSymlinkTarget，不另写一份。
//   - 写回先备份、再原子写、最后重载校验：备份走 Task 11 的
//     backupProductDir（整个产品目录挪进 .drafts/<product>.bak.<ts>/），
//     写入是同目录临时文件 + rename，写完 surface.Load 重载整包，该产品被判
//     废就整目录回滚。写回的体积上限复用一个包里的 knowledgeDraftMaxBytes。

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

// knowledgeIssueDTO / knowledgeEntryDTO / knowledgeVulnDTO 是 surface 结构的
// 线上投影。
//
// surface.PackIssue / Entry / Vuln 没有 json tag，直接编码出来是 Go 字段名
// （Product/Kind/Ref/Message、Entry/SeverityHint/…），而这几页是公开 API。
// surface 是判定层的类型（阶段 1–6 的评审都盯着），所以在这一层加薄 DTO，
// 不动 surface：响应体的 key 由 API 层自己定义。
type knowledgeIssueDTO struct {
	Product string `json:"product"`
	Kind    string `json:"kind"`
	Ref     string `json:"ref"`
	Message string `json:"message"`
}

// knowledgeEntryDTO 是一个利用面。
type knowledgeEntryDTO struct {
	Entry        string   `json:"entry"`
	Name         string   `json:"name"`
	Surface      string   `json:"surface"`
	CVEs         []string `json:"cves"`
	SeverityHint string   `json:"severity_hint"`
	Product      string   `json:"product"`
	SourceFile   string   `json:"source_file"`
}

// knowledgeVulnDTO 是一条 CVE。
type knowledgeVulnDTO struct {
	CVE              string   `json:"cve"`
	Product          string   `json:"product"`
	Severity         string   `json:"severity"`
	Surface          string   `json:"surface"`
	Summary          string   `json:"summary"`
	PlaybookEntry    string   `json:"playbook_entry"`
	AffectedVersions []string `json:"affected_versions"`
}

// knowledgeIssueDTOs 把 surface 的 issue 转成线上 DTO（nil 也返回空切片，
// 让 JSON 里是 [] 而不是 null）。
func knowledgeIssueDTOs(issues []surface.PackIssue) []knowledgeIssueDTO {
	out := make([]knowledgeIssueDTO, 0, len(issues))
	for _, is := range issues {
		out = append(out, knowledgeIssueDTO{
			Product: is.Product,
			Kind:    is.Kind,
			Ref:     is.Ref,
			Message: is.Message,
		})
	}
	return out
}

// knowledgeEntryDTOs 把 surface 的利用面转成线上 DTO。
func knowledgeEntryDTOs(entries []surface.Entry) []knowledgeEntryDTO {
	out := make([]knowledgeEntryDTO, 0, len(entries))
	for _, e := range entries {
		out = append(out, knowledgeEntryDTO{
			Entry:        e.Entry,
			Name:         e.Name,
			Surface:      e.Surface,
			CVEs:         e.CVEs,
			SeverityHint: e.SeverityHint,
			Product:      e.Product,
			SourceFile:   e.SourceFile,
		})
	}
	return out
}

// knowledgeVulnDTOs 把 surface 的 CVE 转成线上 DTO。
func knowledgeVulnDTOs(vulns []surface.Vuln) []knowledgeVulnDTO {
	out := make([]knowledgeVulnDTO, 0, len(vulns))
	for _, v := range vulns {
		out = append(out, knowledgeVulnDTO{
			CVE:              v.CVE,
			Product:          v.Product,
			Severity:         v.Severity,
			Surface:          v.Surface,
			Summary:          v.Summary,
			PlaybookEntry:    v.PlaybookEntry,
			AffectedVersions: v.AffectedVersions,
		})
	}
	return out
}

// knowledgeOverviewDTO 是统计卡。
type knowledgeOverviewDTO struct {
	Layout string `json:"layout"`
	// ProductsLoaded 是已加载（没被判作废）的产品数，ProductsTotal 是包里
	// 的产品总数。两者分开是因为"包里有 5 个产品、其中 1 个被标红"和
	// "包里有 4 个产品"在页面上是两回事；旧名字 products 会被读成总数，
	// 所以叫 products_loaded。
	ProductsLoaded int `json:"products_loaded"`
	ProductsTotal  int `json:"products_total"`
	// ProductsDisabled 是被用户停用的产品数。停用的产品不加载，但**仍在产品
	// 列表里**（否则没法点回来），所以它既不算 loaded 也不算作废。
	ProductsDisabled int                         `json:"products_disabled"`
	Entries          int                         `json:"entries"`
	Capabilities     int                         `json:"capabilities"`
	Signals          int                         `json:"signals"`
	Vulns            int                         `json:"vulns"`
	Techs            int                         `json:"techs"`
	Severity         map[string]int              `json:"severity"`
	Overridden       map[string][]string         `json:"overridden"`
	Issues           []knowledgeIssueDTO         `json:"issues"`
	Metrics          knowledgeOverviewMetricsDTO `json:"metrics"`
}

// knowledgePackDTO 是单个产品的明细。
type knowledgePackDTO struct {
	Product string `json:"product"`
	// Enabled 表示这个产品知识包当前是启用的还是停用的。停用的包不加载：
	// entries / vulns / severity / overrides 全是空，页面显示「—」。
	Enabled   bool                `json:"enabled"`
	Entries   []knowledgeEntryDTO `json:"entries"`
	Vulns     []knowledgeVulnDTO  `json:"vulns"`
	Severity  map[string]int      `json:"severity"`
	Overrides []string            `json:"overrides"`
	Issues    []knowledgeIssueDTO `json:"issues"`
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
	// Backup 是这次写回之前的整个产品目录备份的**目录名**
	// （<product>.bak.<时间戳>Z-<4hex>，位于知识包根目录下的 .drafts/）。
	// 只回名字，不回显服务器上的绝对路径。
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
	// 被停用的产品同样没有利用面（它压根没加载），但它**必须**出现在列表里：
	// 否则用户关掉一个产品之后就再也点不回来了（页面靠这一行把它点回来）。
	for _, product := range p.DisabledProducts {
		add(product)
	}
	sort.Strings(out)
	return out
}

// knowledgeSkippedProducts 取「被判作废的产品集合」。
//
// 口径在 surface 一处（Pack.SkippedProducts，由 Load 填好）：之前这里手抄了
// 一份「从 issue 反推」的算法，同一个概念两处定义，迟早分家（评审 N3）。
func knowledgeSkippedProducts(p *surface.Pack) map[string]bool {
	out := map[string]bool{}
	for _, product := range p.SkippedProducts {
		out[product] = true
	}
	return out
}

// knowledgeDisabledProducts 取「被用户停用的产品集合」。
//
// 口径在 surface 一处（Pack.DisabledProducts，由 Load 填好），与
// knowledgeSkippedProducts 同一手法：同一个概念不许两处定义。
func knowledgeDisabledProducts(p *surface.Pack) map[string]bool {
	out := map[string]bool{}
	for _, product := range p.DisabledProducts {
		out[product] = true
	}
	return out
}

// knowledgePackProductFatal 报告该产品在包里是否被判作废（出现了 fatal 类 issue）。
//
// 与 knowledgeSkippedProducts 同一口径（surface 的 SkippedProducts），只是针对
// 单个产品：写回之后的"这条写入有没有把这个产品写废"就是问这一个问题。
func knowledgePackProductFatal(p *surface.Pack, product string) bool {
	for _, skipped := range p.SkippedProducts {
		if skipped == product {
			return true
		}
	}
	return false
}

// knowledgeNewlySkipped 返回 after 里新出现、before 里没有的作废产品（升序）。
//
// 写回校验要问的是"这一笔写入有没有让**别的**产品消失"，所以比较写前写后的
// 作废集合，而不是只看被写的那个产品。
func knowledgeNewlySkipped(before, after map[string]bool) []string {
	var out []string
	for product := range after {
		if !before[product] {
			out = append(out, product)
		}
	}
	sort.Strings(out)
	return out
}

// knowledgeNewlySkippedMessage 说明"作废集合变大"的报错文案。
//
// baselineKnown=false 表示写前基线没能加载：此时报出的作废产品可能写前就那样，
// 不能一口咬定是这次写入造成的（评审 N2）。话要说准，否则用户会去查错的方向。
func knowledgeNewlySkippedMessage(added []string, baselineKnown bool) string {
	names := strings.Join(added, "、")
	if !baselineKnown {
		return "写回后有产品包被判作废（写前基线未能加载，无法判断是不是这次写入造成的）：" + names + "，已回滚"
	}
	return "写回后这些产品包被判作废：" + names + "，已回滚"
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
	disabled := knowledgeDisabledProducts(p)
	loaded := 0
	for _, name := range products {
		// 停用的产品不算"已加载"（它没加载），但也不算作废：它是第三种状态。
		if !skipped[name] && !disabled[name] {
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
		Layout:           string(p.Layout),
		ProductsLoaded:   loaded,
		ProductsTotal:    len(products),
		ProductsDisabled: len(disabled),
		Entries:          len(p.Entries),
		Capabilities:     len(p.Capabilities),
		Signals:          len(p.Signals),
		Vulns:            len(p.Vulns),
		Techs:            len(p.Techs),
		Severity:         knowledgeSeverityCounts(p.Entries),
		Overridden:       overridden,
		Issues:           knowledgeIssueDTOs(p.Issues),
		Metrics:          s.knowledgeOverviewMetrics(),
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
	disabled := knowledgeDisabledProducts(p)
	loaded := 0
	out := make([]knowledgePackDTO, 0, len(products))
	for _, name := range products {
		if !skipped[name] && !disabled[name] {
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
		Product: product,
		// 停用的产品不加载：enabled=false 时页面把数字列显示成「—」。
		Enabled:   !p.ProductDisabled(product),
		Entries:   knowledgeEntryDTOs(entries),
		Vulns:     knowledgeVulnDTOs(vulns),
		Severity:  knowledgeSeverityCounts(entries),
		Overrides: knowledgeProductOverrides(p, product),
		Issues:    knowledgeIssueDTOs(knowledgeProductIssues(p, product)),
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

// knowledgePackPathError 是产品目录 / 文件路径解析失败。
//
// 它带着该回给前端的 HTTP 状态码，以及一句**不含绝对路径**的文案：错误文案
// 会原样进入响应体，而响应体不许泄漏主机目录布局（软链闸门的原始错误里带
// filepath.Base 之外还可能带绝对路径，所以这里统一改写成自己的话）。
type knowledgePackPathError struct {
	status  int
	message string
}

func (e *knowledgePackPathError) Error() string { return e.message }

// knowledgePackBadPath 造一个 400 类的解析错误（请求本身非法）。
func knowledgePackBadPath(message string) error {
	return &knowledgePackPathError{status: http.StatusBadRequest, message: message}
}

// knowledgePackMissingPath 造一个 404 类的解析错误（产品不存在）。
func knowledgePackMissingPath(message string) error {
	return &knowledgePackPathError{status: http.StatusNotFound, message: message}
}

// knowledgeWritePathError 把路径解析错误翻译成响应。
func knowledgeWritePathError(w http.ResponseWriter, err error) {
	var pe *knowledgePackPathError
	if errors.As(err, &pe) {
		writeErr(w, pe.status, pe.message)
		return
	}
	// 兜底：不该发生（解析函数只返回上面那种类型），但别把 500 变成成功。
	log.Printf("[knowledge] 解析产品路径失败: %v", err)
	writeErr(w, http.StatusBadRequest, "产品路径非法")
}

// knowledgePackProductDir 解析包里的产品目录，读写两侧共用这一份判定。
//
// 判定顺序（每一条都是"更便宜的检查在前"）：
//  1. 产品名口径统一到写侧 draftProductRe：大写、空格、路径分隔符一律非法，
//     读侧不再接受 GET /packs/Alpha/files 这种写法（与 PUT 一致）。
//  2. 容器目录不是产品：playbooks/、vulns/、tests/、examples/、__pycache__
//     是包布局的一部分（名单在 surface，别在这儿抄第二份）。
//  3. 软链闸门：产品目录本身不能是软链，路径上任何一段也不能是软链，否则
//     一个 /packs/<link>/files/... 就能读到包外文件。
//  4. 目录真实存在且是目录：不存在 ⇒ 404，不是目录 ⇒ 400。
//  5. 是真实产品：目录里必须有 playbook.yaml（surface 判定"产品目录"的唯一
//     口径，见 surface/packlayer.go 的 holdsProductFile / detectLayout）。
//     没有 ⇒ 404（"产品不存在"），而不是 400。
func knowledgePackProductDir(packRoot, product string) (string, error) {
	if !draftProductRe.MatchString(product) {
		return "", knowledgePackBadPath("产品名 " + product + " 非法：只允许小写字母、数字与 . _ -，且首字符必须是字母或数字")
	}
	if surface.IsPackContainerDir(product) {
		return "", knowledgePackBadPath("目录 " + product + " 是知识包的容器目录，不是产品")
	}
	dir := filepath.Join(packRoot, product)
	// 软链两层都要挡：目标本身（产品目录）与路径各段（包根到产品之间）。
	if err := rejectSymlinkTarget(dir); err != nil {
		return "", knowledgePackBadPath("产品目录是符号链接或不可访问，拒绝访问: " + product)
	}
	if err := rejectSymlinkComponents(packRoot, product); err != nil {
		return "", knowledgePackBadPath(err.Error())
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", knowledgePackMissingPath("产品 " + product + " 不在知识包里")
		}
		log.Printf("[knowledge] 检查产品目录失败: %v", err)
		return "", knowledgePackBadPath("检查产品目录失败: " + product)
	}
	if !info.IsDir() {
		return "", knowledgePackBadPath("产品 " + product + " 不是目录")
	}
	// 产品身份的口径：目录里有 playbook.yaml。用 Lstat 而不是 Stat——
	// 一个指向包外的 playbook.yaml 软链不该被当成"产品存在"的证据。
	if _, err := os.Lstat(filepath.Join(dir, "playbook.yaml")); err != nil {
		return "", knowledgePackMissingPath("产品 " + product + " 不在知识包里：缺少 playbook.yaml")
	}
	return dir, nil
}

// knowledgePackFiles 是产品目录的文件清单。
func (s *Server) knowledgePackFiles(w http.ResponseWriter, r *http.Request) {
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, http.StatusServiceUnavailable, "未安装知识包")
		return
	}
	product := r.PathValue("product")
	dir, err := knowledgePackProductDir(packRoot, product)
	if err != nil {
		knowledgeWritePathError(w, err)
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		log.Printf("[knowledge] 列产品目录失败: %v", err)
		writeErr(w, http.StatusNotFound, "产品 "+product+" 没有目录")
		return
	}

	files := []knowledgeFileItem{}
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		// 软链不进清单：列出来就等于承认它可读，而它可能指向包外文件。
		if e.Type()&os.ModeSymlink != 0 {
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
		knowledgeWritePathError(w, err)
		return
	}
	// 目标本身也不能是软链：否则产品里的 playbook.yaml 可以是一个指向
	// /etc/passwd 的链接，接口就成了"读服务器任意文件"。
	if err := rejectSymlinkTarget(target); err != nil {
		writeErr(w, http.StatusBadRequest, "文件 "+name+" 是符号链接或不可访问，拒绝访问")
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
// 顺序是硬约束：
//  1. 解析产品目录与目标文件（与读侧同一份判定：真实产品 + 无软链）；
//  2. 解析请求体（1 MiB 上限，超限与解码失败都不动磁盘）；
//  3. 写前语法自检（YAML / jsonl / playbook 的 product 字段），坏内容不进磁盘；
//  4. 备份整个产品目录（Task 11 的 backupProductDir）；
//  5. 把备份原样拷回来（备份是"改名"语义，不拷回来产品目录就没了）；
//  6. 原子写新内容（同目录临时文件 + rename）；
//  7. 写后 surface.Load 重载整包，该产品被判废 ⇒ 回滚 + 422，且**不**失效缓存；
//  8. 校验通过 ⇒ 失效知识包缓存 ⇒ 200。
func (s *Server) knowledgePackFileWrite(w http.ResponseWriter, r *http.Request) {
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, http.StatusServiceUnavailable, "未安装知识包")
		return
	}
	product := r.PathValue("product")
	name := r.PathValue("path")

	// 1. 产品目录与目标文件。
	target, err := knowledgeResolvePackFile(packRoot, product, name)
	if err != nil {
		knowledgeWritePathError(w, err)
		return
	}
	// 目标已存在且是软链 ⇒ 400。os.Rename 换掉的是软链本身（不会写穿），
	// 但"写一个软链文件"本身是歧义请求，而且它还挡住"目标不可 Lstat"这类
	// 情况；文案只留文件名，不回显任何路径。
	if err := rejectSymlinkTarget(target); err != nil {
		writeErr(w, http.StatusBadRequest, "目标文件是符号链接，拒绝写入: "+name)
		return
	}
	productDir := filepath.Join(packRoot, product)

	// 2. 请求体：1 MiB 上限，复用同包常量（草稿写工具用的是同一个口径）。
	r.Body = http.MaxBytesReader(w, r.Body, knowledgeDraftMaxBytes)
	var in knowledgeFileWriteDTO
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("请求体超过 %d 字节上限", knowledgeDraftMaxBytes))
			return
		}
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}

	// 3. 写前语法自检：语法坏的内容不该有机会进磁盘。
	if err := knowledgeValidateWriteContent(name, product, in.Content); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// 3a. 产品级写锁：写回与采纳共用（见 knowledge_lock.go）。
	//
	// 锁从**写前基线采样之前**就开始持有：基线必须在锁内采样，否则另一个
	// 写者把产品目录改名走的窗口里，一次并发重载会把「产品不在了」判成
	// 作废，于是这次本来完好的写入被误报成 409。
	unlock := s.lockKnowledgeProduct(product)
	defer unlock()
	if s.knowledgeFaultHook != nil {
		s.knowledgeFaultHook("locked", product, productDir, "")
	}

	// 3b. 写前基线：记下当前被判作废的产品集合。写回之后要拿它比较，才能发现
	// "这笔写入把别的产品写废了"——只检查被写的产品会漏掉跨产品残留（例如
	// 给 alpha 加一条私有能力，beta 的利用面引用了它，于是 beta 被
	// private_cap_shared 判废，而 alpha 自己好端端的）。
	//
	// 读不动就当基线为空：写前读不动的包本来也写不进来（下面的写后重载同样
	// 会失败并回滚），这里不能因此拦下写入。
	//
	// 但基线读不到这件事必须记下来：基线为空时，"作废集合变大"可能是**写前
	// 就那样**，不能把锅扣在这次写入头上（评审 N2）。
	baselineKnown := true
	skippedBefore := map[string]bool{}
	if base, lerr := surface.Load(packRoot); lerr != nil {
		baselineKnown = false
		log.Printf("WARN [knowledge] 写回前读取知识包失败，无法比较作废产品集合（仍会校验被写产品自身）: %v", lerr)
	} else {
		skippedBefore = knowledgeSkippedProducts(base)
	}

	// 4./5. 备份整个产品目录，再把备份原样拷回来。
	backup, err := backupProductDir(packRoot, product)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "备份产品目录失败: "+err.Error())
		return
	}
	if err := copyKnowledgeTree(backup, productDir); err != nil {
		if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
			s.knowledgeRollbackFailed(w, product, backup, "恢复产品目录失败", rerr)
			return
		}
		// 回滚成功 ⇒ 备份已经被移回产品目录，那里**没有**备份可留；
		// 说「备份保留在 X」会让运维照着去找一个不存在的目录。
		writeErr(w, http.StatusInternalServerError, "恢复产品目录失败: "+err.Error()+"；产品目录已恢复到写回前的状态")
		return
	}

	// 6. 原子写。
	if err := knowledgeAtomicWrite(productDir, target, in.Content); err != nil {
		if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
			s.knowledgeRollbackFailed(w, product, backup, "写入文件失败", rerr)
			return
		}
		log.Printf("[knowledge] 写入 %s/%s 失败: %v", product, name, err)
		writeErr(w, http.StatusInternalServerError, "写入文件失败")
		return
	}

	// 7. 写后重载校验：整包读不动，或该产品被判作废，都回滚。
	p, err := surface.Load(packRoot)
	if err != nil {
		if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
			s.knowledgeRollbackFailed(w, product, backup, "写回后重载知识包失败", rerr)
			return
		}
		log.Printf("[knowledge] 写回后重载知识包失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "写回后重载知识包失败，已回滚")
		return
	}
	if knowledgePackProductFatal(p, product) {
		if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
			s.knowledgeRollbackFailed(w, product, backup, "写回后该产品包校验失败", rerr)
			return
		}
		// 注意：这里**不能**失效缓存——磁盘已经回到写前状态了。
		writeErr(w, http.StatusUnprocessableEntity, "写回后该产品包校验失败，已回滚")
		return
	}
	// 7b. 跨产品残留：写入不该把别的产品打成作废。作废集合变大就回滚——否则
	// 接口回 200，而那个产品悄悄从在线包里消失了。
	if added := knowledgeNewlySkipped(skippedBefore, knowledgeSkippedProducts(p)); len(added) > 0 {
		if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
			s.knowledgeRollbackFailed(w, product, backup, "写回后其它产品被判作废", rerr)
			return
		}
		log.Printf("[knowledge] 写回 %s/%s 让其它产品被判作废: %v", product, name, added)
		writeErr(w, http.StatusConflict, knowledgeNewlySkippedMessage(added, baselineKnown))
		return
	}

	// 8. 写回之后要让下一轮规划看见新内容：签名缓存由 agent 那边统一失效。
	agent.InvalidateKnowledgeCache()

	writeJSON(w, http.StatusOK, knowledgeFileWriteResultDTO{
		Path:   name,
		Size:   len(in.Content),
		Backup: filepath.Base(backup),
	})
}

// knowledgeValidateWriteContent 是写前的语法自检。
//
// 写回是"直接改产品目录"的捷径，没有草稿区那样的 validate 步骤，所以至少
// 挡住会让产品被 product_load_failed 判废的形状：语法错、playbook 的
// product 字段与目录名不一致、jsonl 行不是 JSON。挡住 = 400 且磁盘不动。
func knowledgeValidateWriteContent(name, product, content string) error {
	switch name {
	case "playbook.yaml", "capabilities.yaml", "signals.yaml":
		var doc any
		if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
			return fmt.Errorf("内容不是合法 YAML: %v", err)
		}
	case "vulns.jsonl":
		for i, line := range strings.Split(content, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var rec any
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				return fmt.Errorf("vulns.jsonl 第 %d 行不是合法 JSON: %v", i+1, err)
			}
		}
	}
	if name == "capabilities.yaml" {
		// 结构自检与加载期同源（surface.CheckCapabilityOverrideContent 就是
		// 加载器用的那个函数）：空 id 条目、同一文件里重复的 id、id 形状非法
		// 这三种，加载器静默容忍、校验器硬拒——写回接口必须先拦住，不能让
		// 它们进磁盘，否则作者在 validate.py 看到绿、写回之后条目却被丢了。
		issues, err := surface.CheckCapabilityOverrideContent(product, content)
		if err != nil {
			return err
		}
		if len(issues) > 0 {
			msgs := make([]string, 0, len(issues))
			for _, is := range issues {
				msgs = append(msgs, is.Message)
			}
			return fmt.Errorf("capabilities.yaml 结构不合规：%s", strings.Join(msgs, "；"))
		}
	}
	if name == "playbook.yaml" {
		// 产品身份只有一个口径：product 字段必须与目录名完全一致（大小写敏感、
		// 不归一化），与 surface/packlayer.go 的 loadProduct 一致。
		var pb struct {
			Product string `yaml:"product"`
		}
		if err := yaml.Unmarshal([]byte(content), &pb); err != nil {
			return fmt.Errorf("内容不是合法 YAML: %v", err)
		}
		if pb.Product != "" && pb.Product != product {
			return fmt.Errorf("playbook.yaml 的 product 字段 %q 与产品目录名 %q 不一致", pb.Product, product)
		}
	}
	return nil
}

// knowledgeAtomicWrite 用"同目录临时文件 + rename"把 content 写到 target。
//
// 为什么不直接 os.WriteFile：写到一半失败会在产品目录里留下半个文件，产品包
// 随即读不动；而同一文件系统内的 rename 是原子的，读者要么看见旧内容、要么
// 看见新内容。目标已存在时 rename 替换的是目录项本身，不会跟随软链写穿
// （软链目标的 400 仍由调用侧的 rejectSymlinkTarget 负责）。
func knowledgeAtomicWrite(dir, target, content string) error {
	tmp, err := os.CreateTemp(dir, ".tmp-knowledge-write-*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpPath := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}
	// 与原来的 os.WriteFile(…, 0o640) 保持一致的权限位（CreateTemp 是 0o600）。
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		return fmt.Errorf("设置文件权限失败: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("替换目标文件失败: %w", err)
	}
	done = true
	return nil
}

// knowledgeResolvePackFile 把请求里的路径解析成产品目录下的一个文件。
//
// 只接受白名单里的单个文件名：路径分隔符、".." 与非白名单名字一律拒绝。
// 路由把 %2F 解码过，所以这里拿到的可能已经是 "../../escape.yaml" 这种
// 形状，必须自己判。
func knowledgeResolvePackFile(packRoot, product, name string) (string, error) {
	dir, err := knowledgePackProductDir(packRoot, product)
	if err != nil {
		return "", err
	}
	if name == "" {
		return "", knowledgePackBadPath("文件路径不能为空")
	}
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", knowledgePackBadPath("文件路径 " + name + " 非法：只允许产品目录下的单个文件名")
	}
	if !knowledgeWritableFiles[name] {
		return "", knowledgePackBadPath("文件 " + name + " 不在可读写白名单内（playbook.yaml / vulns.jsonl / capabilities.yaml / signals.yaml）")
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
