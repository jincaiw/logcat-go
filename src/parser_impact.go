package main

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

func businessField(key string) bool {
	switch key {
	case "event_time", "data_quality", "vendor", "severity_label":
		return false
	}
	return mappable(key)
}
func onlyMetadata(p ParserRule) bool {
	for _, s := range p.Steps {
		switch s.Op {
		case "ips", "system", "skyeye", "safeline":
			return false
		}
	}
	mapped := false
	for k, v := range p.Mapping {
		if businessField(k) && !strings.HasPrefix(v, "@") {
			mapped = true
		}
	}
	if !mapped {
		return true
	}
	if len(p.Match) == 0 {
		return false
	}
	for _, c := range p.Match {
		if !strings.HasPrefix(c.Field, "@") && c.Field != p.Mapping["event_time"] {
			return false
		}
	}
	return true
}

type impactRow struct {
	Before, After, OldID, NewID string
	Previous, Next, Lost, Added []string
	Changed                     []string
	Risk                        string
}
type impactReport struct {
	Rows                                          []impactRow
	Lost, Added, Switched, Conflicts, Regressions int
}

func decisionIDs(e *Engine, ev *Event) []string {
	if ev == nil {
		return nil
	}
	ids := map[string]bool{}
	for _, d := range e.Evaluate(*ev) {
		ids[d.RuleID] = true
	}
	return sortedKeys(ids)
}
func compareImpact(active, next *Engine, ip string, samples []string) impactReport {
	var out impactReport
	for _, line := range samples {
		packet := Packet{line, ip, time.Unix(1700000000, 0)}
		old, prev := active.Parse(packet)
		event, after := next.Parse(packet)
		row := impactRow{Before: prev, After: after, Previous: decisionIDs(active, old), Next: decisionIDs(next, event)}
		if old != nil {
			row.OldID = old.ParserID
		}
		if event != nil {
			row.NewID = event.ParserID
		}
		for _, k := range row.Previous {
			if !has(row.Next, k) {
				row.Lost = append(row.Lost, k)
				out.Lost++
			}
		}
		for _, k := range row.Next {
			if !has(row.Previous, k) {
				row.Added = append(row.Added, k)
				out.Added++
			}
		}
		if old != nil && row.OldID != row.NewID {
			out.Switched++
		}
		if after == "ambiguous" {
			out.Conflicts++
		}
		if old != nil && event != nil {
			for _, k := range strings.Fields("event_kind event_name event_id severity severity_rank src_ip dst_ip rule_id action data_quality") {
				if old.Fields[k] != event.Fields[k] {
					row.Changed = append(row.Changed, k)
				}
			}
		}
		switch {
		case prev == "partial" && after == "parsed":
			row.Risk = "原部分解析被标记为完整"
		case old != nil && event == nil:
			row.Risk = "原有事件丢失"
		case prev == "parsed" && after == "partial":
			row.Risk = "完整事件退化为部分解析"
		case after == "ambiguous" && prev != "ambiguous":
			row.Risk = "新增匹配冲突"
		case len(row.Lost) > 0:
			row.Risk = "原告警不再命中"
		}
		if row.Risk != "" {
			out.Regressions++
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}
func assessQuality(row *trialRow, line string, cp *compiledParser) {
	if row.Status != "parsed" {
		return
	}
	meaningful := false
	for k, v := range row.Fields {
		if v != "" && businessField(k) {
			meaningful = true
		}
	}
	switch {
	case !meaningful || len(row.Invalid) > 0 || onlyMetadata(cp.ParserRule):
		row.Quality = "缺少有效业务字段或存在无效值"
	case row.Fields["event_kind"] == "attack" && (row.Fields["event_name"] == "" || row.Fields["src_ip"] == "" || row.Fields["dst_ip"] == "" || row.Fields["severity_rank"] == ""):
		row.Quality = "攻击事件缺少名称、地址或风险数值"
	case cp.profile == "" && row.Fields["event_name"] == "" && row.Fields["event_id"] == "" && row.Fields["src_ip"] == "" && row.Fields["dst_ip"] == "" && row.Fields["cpu_percent"] == "" && row.Fields["memory_percent"] == "":
		row.Quality = "缺少事件标识、地址或指标"
	}
	if strings.HasSuffix(strings.TrimSpace(line), "…") {
		row.Quality = "疑似截断片段"
	}
	if cp.profile == "" {
		env, err := decodeEnvelope(line)
		if knownShape(line, env, err != nil).id != "" {
			row.Quality = "已知设备报文，请优先复用内置解析器"
		}
	}
}
func reuseRules(active *Engine, f url.Values, save bool) (RuleSet, error) {
	rs := active.Rules
	if f.Get("edit_revision") != revision(rs) {
		return rs, fmt.Errorf("配置已变化，请刷新重试")
	}
	id, device := f.Get("reuse_id"), f.Get("attach_device")
	cp := active.lookupParser(id)
	if cp == nil || !cp.Enabled {
		return rs, fmt.Errorf("解析器不存在或已停用，请先核对启用范围")
	}
	if device == "" {
		if save {
			return rs, fmt.Errorf("请先选择要关联的已登记设备")
		}
		return rs, nil
	}
	next, err := decodeRules([]byte(pretty(rs)))
	if err != nil {
		return rs, err
	}
	if err = attachParser(&next, id, device); err != nil {
		return rs, err
	}
	return next, nil
}
func previewIP(next *Engine, f url.Values) string {
	if d, ok := next.deviceIDs[f.Get("attach_device")]; ok {
		return d.IP
	}
	return canonicalIP(strings.TrimSpace(f.Get("test_ip")))
}

// Recompute on save with the current revision under the same writer lock.
// Only diagnostics travel in the response; templates and destinations stay private.
func checkLabSave(active *Engine, next RuleSet, f url.Values) error {
	reuse := f.Get("reuse_id") != ""
	sample := f.Get("sample")
	if strings.TrimSpace(sample) == "" && !reuse {
		previous := active.lookupParser(f.Get("original"))
		if (previous == nil || previous.FallbackOnly) && f.Get("fallback_only") == "false" {
			return fmt.Errorf("新建或切换到常规模式前请提供样本检查告警影响")
		}
		return nil
	}
	lines, err := sampleLines(sample)
	if err != nil {
		return err
	}
	draft, err := compileRules(next, active.c)
	if err != nil {
		return err
	}
	ip := previewIP(draft, f)
	if ip == "" {
		return fmt.Errorf("请填写有效测试来源")
	}
	impact := compareImpact(active, draft, ip, lines)
	if impact.Regressions > 0 {
		return fmt.Errorf("有 %d 条样本出现告警消失、匹配冲突或解析退化，请先调整关联和匹配条件", impact.Regressions)
	}
	if reuse {
		id := f.Get("reuse_id")
		if !has(draft.deviceIDs[f.Get("attach_device")].ParserIDs, id) {
			return fmt.Errorf("未关联")
		}
		for _, row := range impact.Rows {
			if row.NewID == id {
				return nil
			}
		}
		return fmt.Errorf("样本没有实际命中所选解析器，请检查关联或提供目标日志")
	}
	return nil
}
