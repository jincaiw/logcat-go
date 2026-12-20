package main

import (
	"fmt"
	"net"
	"strings"
)

// One directly connected IPv4 sender identifies one registered device. A group is
// a single optional label, not a second source of device identity.
type Device struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	IP        string   `json:"ip"`
	Type      string   `json:"type"`
	Vendor    string   `json:"vendor,omitempty"`
	Model     string   `json:"model,omitempty"`
	Group     string   `json:"group,omitempty"`
	ParserIDs []string `json:"parser_ids"`
}

func canonicalIP(s string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return ip.String()
}
func has(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
func (e *Engine) addDevices(r RuleSet) error {
	if r.SchemaVersion < 0 || r.SchemaVersion > 2 {
		return fmt.Errorf("不支持的规则版本")
	}
	if len(r.Devices) > 1000 {
		return fmt.Errorf("最多1000台设备")
	}
	e.devices = map[string]Device{}
	e.deviceIDs = map[string]Device{}
	e.groups = map[string]bool{}
	ids := map[string]bool{"skyeye": true, "ips": true, "system": true}
	if hasSafeLineAdapter(r) {
		ids[safeLineID] = true
	}
	for _, p := range r.Parsers {
		ids[p.ID] = true
	}
	for _, d := range r.Devices {
		ip := canonicalIP(d.IP)
		if !idRE.MatchString(d.ID) || d.Name == "" || len(d.Name) > 128 || ip == "" || net.ParseIP(ip).To4() == nil || d.Type == "" || len(d.Type) > 64 || len(d.Vendor) > 128 || len(d.Model) > 128 || len(d.Group) > 64 || len(d.ParserIDs) == 0 || len(d.ParserIDs) > 64 {
			return fmt.Errorf("设备配置无效 %s", d.ID)
		}
		if _, ok := e.devices[ip]; ok {
			return fmt.Errorf("重复设备来源IP %s", ip)
		}
		if _, ok := e.deviceIDs[d.ID]; ok {
			return fmt.Errorf("重复设备ID %s", d.ID)
		}
		seen := map[string]bool{}
		for _, p := range d.ParserIDs {
			if !ids[p] || seen[p] {
				return fmt.Errorf("设备 %s 引用无效或重复解析器 %s", d.ID, p)
			}
			seen[p] = true
		}
		e.devices[ip] = d
		e.deviceIDs[d.ID] = d
		if d.Group != "" {
			e.groups[d.Group] = true
		}
	}
	return nil
}
func (e *Engine) indexParsers() {
	e.candidates = map[string]parserSelection{}
	e.unrestricted = parserSelection{}
	entries := e.Rules.parserRegistry()
	for _, p := range entries {
		if !p.Enabled {
			continue
		}
		if p.Builtin && len(p.SourceIPs) == 0 {
			e.unrestricted.add(p)
		}
		for _, ip := range p.SourceIPs {
			key := canonicalIP(ip)
			if _, registered := e.devices[key]; registered {
				continue
			}
			selection := e.candidates[key]
			selection.add(p)
			e.candidates[key] = selection
		}
	}
	for ip, d := range e.devices {
		selection := parserSelection{}
		for _, p := range entries {
			if p.Enabled && has(d.ParserIDs, p.ID) {
				selection.add(p)
			}
		}
		e.candidates[ip] = selection
	}
}
func hasInt(xs []int, x int) bool {
	for _, n := range xs {
		if n == x {
			return true
		}
	}
	return false
}
func (e *Engine) decorate(ev *Event, ip string) {
	if d, ok := e.devices[canonicalIP(ip)]; ok {
		ev.Fields["device_id"] = d.ID
		ev.Fields["device_name"] = d.Name
		ev.Fields["device_group"] = d.Group
		ev.Fields["device_model"] = d.Model
		ev.Fields["device_type"] = d.Type
		if d.Vendor != "" {
			ev.Fields["vendor"] = d.Vendor
		}
	}
}
func scopeMatch(a AlertRule, ev Event) bool {
	f := ev.Fields
	return (a.ParserID == "" || a.ParserID == ev.ParserID) && (a.DeviceType == "" || strings.EqualFold(a.DeviceType, f["device_type"])) && (a.DeviceGroup == "" || a.DeviceGroup == f["device_group"]) && (a.DeviceID == "" || a.DeviceID == f["device_id"])
}
func scopeRank(a AlertRule) int {
	if a.DeviceID != "" {
		return 2
	}
	if a.DeviceGroup != "" {
		return 1
	}
	return 0
}
func deviceScopeMatch(a AlertRule, d Device) bool {
	return (a.DeviceType == "" || strings.EqualFold(a.DeviceType, d.Type)) && (a.ParserID == "" || has(d.ParserIDs, a.ParserID))
}
func scopeWarnings(r RuleSet) []string {
	var out []string
	for _, a := range r.Alerts {
		if a.DeviceGroup != "" {
			found := false
			for _, d := range r.Devices {
				if d.Group == a.DeviceGroup && deviceScopeMatch(a, d) {
					found = true
					break
				}
			}
			if !found {
				out = append(out, "规则 "+a.ID+"：分组内没有符合类型及解析器范围的设备")
			}
		}
	}
	return out
}
func validateScope(e *Engine, a AlertRule) error {
	if len(a.DeviceType) > 64 || len(a.DeviceGroup) > 64 || len(a.ExcludeKeywords) > 160 || (a.DeviceID != "" && a.DeviceGroup != "") {
		return fmt.Errorf("告警范围无效 %s", a.ID)
	}
	if a.DeviceID != "" {
		d, ok := e.deviceIDs[a.DeviceID]
		if !ok {
			return fmt.Errorf("未知设备 %s", a.DeviceID)
		}
		if !deviceScopeMatch(a, d) {
			return fmt.Errorf("告警 %s 的设备类型或解析器与设备 %s 不一致", a.ID, d.ID)
		}
	}
	if a.DeviceGroup != "" && !e.groups[a.DeviceGroup] {
		return fmt.Errorf("未知设备分组 %s", a.DeviceGroup)
	}
	if a.PolicyID != "" && !idRE.MatchString(a.PolicyID) {
		return fmt.Errorf("无效策略组 %s", a.PolicyID)
	}
	for _, k := range a.ExcludeKeywords {
		if strings.TrimSpace(k) == "" || len(k) > 1024 {
			return fmt.Errorf("无效排除关键字")
		}
	}
	return nil
}
func validatePolicies(r RuleSet) error {
	type family struct {
		parser, typ string
		scopes      map[string]bool
	}
	fs := map[string]family{}
	for _, a := range r.Alerts {
		if a.PolicyID == "" {
			continue
		}
		f, ok := fs[a.PolicyID]
		if !ok {
			f = family{a.ParserID, strings.ToLower(a.DeviceType), map[string]bool{}}
		}
		if f.parser != a.ParserID || f.typ != strings.ToLower(a.DeviceType) {
			return fmt.Errorf("策略组 %s 的解析器及设备类型范围必须一致", a.PolicyID)
		}
		key := fmt.Sprintf("%d:%s:%s", scopeRank(a), a.DeviceGroup, a.DeviceID)
		if f.scopes[key] {
			return fmt.Errorf("策略组 %s 同一范围重复", a.PolicyID)
		}
		f.scopes[key] = true
		fs[a.PolicyID] = f
	}
	return nil
}

// Choose applicable overrides BEFORE matching conditions. An exception with a
// higher threshold must not fall through to the lower global threshold.
func (e *Engine) applicable(ev Event) []AlertRule {
	winners := map[string]string{}
	ranks := map[string]int{}
	for _, a := range e.Rules.Alerts {
		if !a.Enabled || !scopeMatch(a, ev) || a.PolicyID == "" {
			continue
		}
		rank := scopeRank(a)
		if _, ok := winners[a.PolicyID]; !ok || rank > ranks[a.PolicyID] {
			winners[a.PolicyID] = a.ID
			ranks[a.PolicyID] = rank
		}
	}
	var out []AlertRule
	for _, a := range e.Rules.Alerts {
		if a.Enabled && scopeMatch(a, ev) && (a.PolicyID == "" || winners[a.PolicyID] == a.ID) {
			out = append(out, a)
		}
	}
	return out
}

func (e *Engine) isWAF(ev Event) bool {
	if ev.ParserID == safeLineID && hasSafeLineAdapter(e.Rules) || strings.EqualFold(ev.Fields["device_type"], "WAF") {
		return true
	}
	for _, p := range e.parsers {
		if p.ID == ev.ParserID {
			return strings.EqualFold(p.DeviceType, "WAF")
		}
	}
	return false
}
