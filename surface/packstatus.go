package surface

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// 产品知识包的启用 / 停用开关。
//
// 状态只有一个存储：<PACK_ROOT>/<产品>/status.yaml。
//
//	文件不存在                     ⇒ 启用（默认启用，零配置）
//	文件存在且 status: disabled    ⇒ 停用
//	文件存在但内容不可识别         ⇒ 按停用处理（fail-safe：读不出状态就不加载）
//	                                并记一条非致命 issue product_status_invalid
//
// 为什么是产品目录里的一个文件（而不是一张登记表）：
//   - 跟着产品目录走：备份 / 回滚整个目录时自动覆盖它；删掉产品目录，状态
//     自动消失，不留孤儿开关。
//   - 切换一个产品只写一个文件 ⇒ 没有"读-改-写整张表"的并发丢更新问题。
//
// 停用是**用户主动的选择**，不是坏包：所以它不进 fatalIssueKinds（页面不标红），
// 只在 DisabledProducts 里点名（页面显示「已停用」，还能点回来）。

// ProductStatusFileName 是产品目录里记录启用/停用状态的文件名。
const ProductStatusFileName = "status.yaml"

// IssueProductStatusInvalid 表示 status.yaml 存在但内容不可识别。
//
// 刻意**不是** fatal：停用本身不是问题（页面要显示「已停用」，不标红）；
// 这里只是要求"说出来"——读不出状态就按停用处理，但不能静默。
const IssueProductStatusInvalid = "product_status_invalid"

// productStatusFile 是 status.yaml 的内容。
//
// 只认 status 字段：值是 disabled 才算停用，其余一律按"读不出状态"处理。
type productStatusFile struct {
	Status string `yaml:"status"`
}

// readProductStatus 读 <root>/<product>/status.yaml。
//
// 返回三件事：
//   - disabled：这个产品是否停用。
//   - invalid：文件存在但内容不可识别（缺 status / 值不是 disabled / YAML 坏 /
//
// //     读不动）。调用方据此记一条 issue。
//   - err：不可识别的原因（invalid 为 false 时为 nil）。
//
// 文件不存在 = 启用（默认启用，零配置）。
func readProductStatus(root, product string) (disabled bool, invalid bool, err error) {
	path := filepath.Join(root, product, ProductStatusFileName)
	raw, readErr := os.ReadFile(path)
	if readErr != nil {
		if os.IsNotExist(readErr) {
			return false, false, nil
		}
		// 读不动（权限、目录被换掉……）：fail-safe ⇒ 按停用处理。
		return true, true, fmt.Errorf("surface: 读取 %s 失败: %w", path, readErr)
	}
	var doc productStatusFile
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return true, true, fmt.Errorf("surface: 解析 %s 失败: %w", path, err)
	}
	if strings.TrimSpace(doc.Status) != "disabled" {
		return true, true, fmt.Errorf(
			"surface: %s 的 status 字段是 %q，认不出来（只认 disabled）",
			path, doc.Status)
	}
	return true, false, nil
}

// disabledSet 返回被停用的产品集合（键是产品名）。
//
// 与 Pack.DisabledProducts 同一份数据，只换个查法。
func (p *Pack) disabledSet() map[string]bool {
	out := map[string]bool{}
	for _, product := range p.DisabledProducts {
		out[product] = true
	}
	return out
}

// ProductDisabled 报告该产品是否被停用（不参与加载、匹配与计数）。
//
// 口径与 Pack.DisabledProducts 一致：调用方直接用它，不要再从 status.yaml
// 或 issue 反推一份（同一个概念两处定义，迟早分家）。
func (p *Pack) ProductDisabled(product string) bool {
	for _, disabled := range p.DisabledProducts {
		if disabled == product {
			return true
		}
	}
	return false
}

// markDisabledProducts 扫产品目录，把带 status.yaml 的产品标成停用。
//
// 停用的产品**不调用 loadProduct**：它的利用面、CVE、tech 规则一条都不进包，
// 也不需要事后撤回（撤回只对"已经加载进来再作废"的产品才需要）。
//
// 返回停用的产品名（升序）。
func (p *Pack) markDisabledProducts(root string, products []string) []string {
	disabled := []string{}
	for _, product := range products {
		off, invalid, err := readProductStatus(root, product)
		if !off {
			continue
		}
		disabled = append(disabled, product)
		if invalid {
			// 内容不可识别：按停用处理（已经这么做了），但必须说出来。
			p.Issues = append(p.Issues, PackIssue{
				Product: product,
				Kind:    IssueProductStatusInvalid,
				Ref:     product + "/" + ProductStatusFileName,
				Message: err.Error(),
			})
		}
	}
	sort.Strings(disabled)
	// 集合落在 Pack.DisabledProducts 上：这是「被停用的产品集合」的唯一出口，
	// 调用方（含 server 层）只读它，不再自己读 status.yaml。
	p.DisabledProducts = disabled
	return disabled
}
