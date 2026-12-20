package main

import (
	"fmt"
	"strings"
)

// The enable flag remains in legacy_alerts for backwards-compatible upgrades.
// All other built-in policy values are migrated into this editable structure.
type BuiltinAlertPolicy struct {
	Routes          []Route  `json:"routes,omitempty"`
	ID              string   `json:"id"`
	IPSMin          int      `json:"ips_min,omitempty"`
	SkyLevels       []string `json:"sky_levels,omitempty"`
	CPU             int      `json:"cpu,omitempty"`
	Mem             int      `json:"mem,omitempty"`
	ExcludeKeywords []string `json:"exclude_keywords,omitempty"`
	DedupLimit      int      `json:"dedup_limit"`
	TemplateID      string   `json:"template_id,omitempty"`
	AllowPartial    bool     `json:"allow_partial,omitempty"`
}

func (p BuiltinAlertPolicy) Name() string {
	return map[string]string{"ips": "IPS 安全事件", "skyeye": "天眼安全事件", "system": "系统资源阈值"}[p.ID]
}
func (p BuiltinAlertPolicy) Summary() string {
	switch p.ID {
	case "ips":
		return fmt.Sprintf("危险等级 ≥ %d", p.IPSMin)
	case "skyeye":
		if len(p.SkyLevels) == 0 {
			return "全部告警等级"
		}
		return strings.Join(p.SkyLevels, " / ")
	case "system":
		return fmt.Sprintf("CPU ≥ %d%% 或内存 ≥ %d%%", p.CPU, p.Mem)
	}
	return ""
}
func policiesFromConfig(c Config) []BuiltinAlertPolicy {
	out := []BuiltinAlertPolicy{
		{ID: "ips", IPSMin: c.IPSMin}, {ID: "skyeye", SkyLevels: append([]string(nil), c.SkyLevels...)}, {ID: "system", CPU: c.CPU, Mem: c.Mem},
	}
	for i := range out {
		out[i].ExcludeKeywords = uniqueKeywords(c.Exclude)
		out[i].DedupLimit = c.MD5Limit
	}
	return out
}
func (e *Engine) initBuiltinPolicies() error {
	if e.Rules.BuiltinPolicies == nil {
		e.Rules.BuiltinPolicies = policiesFromConfig(e.c)
	}
	if len(e.Rules.BuiltinPolicies) != 3 {
		return fmt.Errorf("必须保留三个内置告警策略")
	}
	seen := map[string]bool{}
	for _, p := range e.Rules.BuiltinPolicies {
		if seen[p.ID] || p.Name() == "" || p.DedupLimit < 0 || p.DedupLimit > 1000 || len(p.ExcludeKeywords) > 128 || len(p.SkyLevels) > 32 || (p.ID == "ips" && (p.IPSMin < 1 || p.IPSMin > 4)) || (p.ID == "system" && (p.CPU < 0 || p.CPU > 100 || p.Mem < 0 || p.Mem > 100)) || (p.AllowPartial && p.ID != "skyeye") {
			return fmt.Errorf("无效内置告警策略 %s", p.ID)
		}
		for _, kw := range p.ExcludeKeywords {
			if strings.TrimSpace(kw) == "" || len(kw) > 1024 {
				return fmt.Errorf("无效排除关键字")
			}
		}
		for _, l := range p.SkyLevels {
			if strings.TrimSpace(l) == "" || len(l) > 128 {
				return fmt.Errorf("无效告警等级")
			}
		}
		if p.TemplateID != "" {
			if _, ok := e.templates[p.TemplateID]; !ok {
				return fmt.Errorf("内置告警引用的通知模板不存在: %s", p.TemplateID)
			}
		}
		seen[p.ID] = true
	}
	return nil
}
func (e *Engine) builtinDecision(ev Event) *Decision {
	if !e.Rules.LegacyAlerts[ev.ParserID] {
		return nil
	}
	for _, p := range e.Rules.BuiltinPolicies {
		if p.ID != ev.ParserID {
			continue
		}
		f := ev.Fields
		// Historical direct Event users may not populate event_kind.
		if p.ID != "system" && f["event_kind"] != "" && f["event_kind"] != "attack" {
			return nil
		}
		if f["data_quality"] == "partial" && (!p.AllowPartial || !partialAlertReady(f)) {
			return nil
		}
		c := e.c
		c.IPSMin, c.SkyLevels, c.CPU, c.Mem = p.IPSMin, p.SkyLevels, p.CPU, p.Mem
		a := legacyAlert(ev, c)
		if a == nil {
			return nil
		}
		id := p.TemplateID

		if id == "" {
			id = "logcat_original"
		}
		// Preserve migrated keywords and count-based deduplication; also match the event name.
		return &Decision{routes: p.Routes, TemplateName: id, RuleID: "legacy_" + p.ID, Alert: a, ExcludeKeywords: p.ExcludeKeywords, CountDedup: p.DedupLimit, Builtin: true}
	}
	return nil
}
func partialAlertReady(f map[string]string) bool {
	return f["event_name"] != "" && validStandard("severity_rank", f["severity_rank"]) && validStandard("src_ip", f["src_ip"]) && validStandard("dst_ip", f["dst_ip"])
}

func builtinTemplates() []MessageTemplate {
	return []MessageTemplate{
		{ID: "logcat_ips_event", Title: "IPS 告警[{{.severity_label}}]：{{.event_name}}", Content: "设备：{{.device_name}} ({{.device_ip}})\n事件：{{.event_name}}\n等级：{{.severity_label}}\n时间：{{.event_time}}\n源：{{.src_ip}}:{{.src_port}}\n目的：{{.dst_ip}}:{{.dst_port}}\n协议：{{.protocol}}\n规则：{{.rule_id}}\n触发次数：{{.count}}\n处置：{{.action}}"},
		{ID: "logcat_skyeye_event", Title: "天眼告警[{{.severity}}]：{{.event_name}}", Content: "设备：{{.device_name}} ({{.device_ip}})\n事件：{{.event_name}}\n类型：{{.event_subtype}}\n等级：{{.severity}}\n时间：{{.event_time}}\n源：{{.src_ip}}:{{.src_port}}\n目的：{{.dst_ip}}:{{.dst_port}}\n协议：{{.protocol}}\n主机状态：{{.host_state}}\n数据质量：{{.data_quality}}"},
		{ID: "logcat_security_behavior", Title: "安全行为：{{.event_name}}", Content: "设备：{{.device_name}} ({{.device_ip}})\n事件：{{.event_name}}\n类型：{{.event_subtype}}\n时间：{{.event_time}}\n源：{{.src_ip}}\n目的：{{.dst_ip}}\n协议：{{.protocol}}\n结果：{{.result}}\n次数：{{.count}}"},
	}
}

// New behavior policies are opt-in to avoid turning high volume observations into alerts.
func behaviorPolicies() []AlertRule {
	return []AlertRule{
		{ID: "logcat_skyeye_brute_success", ParserID: "skyeye", Enabled: false, LocalFilter: true, Conditions: []Condition{{"event_subtype", "eq", "brute_crack"}, {"result", "eq", "暴破成功"}}, TemplateID: "logcat_security_behavior", DedupSeconds: 300, DedupFields: strings.Fields("event_subtype src_ip dst_ip result")},
		{ID: "logcat_skyeye_clear_password", ParserID: "skyeye", Enabled: false, LocalFilter: true, Conditions: []Condition{{"event_subtype", "eq", "clear_password"}}, TemplateID: "logcat_security_behavior", DedupSeconds: 300, DedupFields: strings.Fields("event_subtype src_ip dst_ip")},
	}
}

func (a AlertRule) DisplayName() string {
	if a.Name != "" {
		return a.Name
	}
	return map[string]string{
		safeLineRuleID:                 "雷池 WAF · 高危安全事件",
		"waf_high":                     "WAF 高危攻击（示例）",
		"logcat_skyeye_brute_success":  "天眼 · 暴力破解成功",
		"logcat_skyeye_clear_password": "天眼 · 明文口令风险",
	}[a.ID]
}
