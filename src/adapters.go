package main

import (
	"fmt"
	"net"
	"strings"
)

// Built-in decoding algorithms remain specialized; settings are stored with
// the rules and inherit the historical config only until first rule save.
type BuiltinAdapter struct {
	ID        string      `json:"id"`
	Enabled   bool        `json:"enabled"`
	Keyword   string      `json:"keyword,omitempty"`
	SourceIPs []string    `json:"source_ips,omitempty"`
	Rule      *ParserRule `json:"rule,omitempty"`
}

func builtinAdapters(c Config, r RuleSet) ([]BuiltinAdapter, error) {
	defaults := []BuiltinAdapter{
		{"skyeye", true, c.SkyKeyword, c.LegacySourceIPs, nil},
		{"ips", true, c.IPSKeyword, c.LegacySourceIPs, nil},
		{"system", true, "", c.LegacySourceIPs, nil},
	}
	if !safeLineIDConflict(r) {
		defaults = append(defaults, BuiltinAdapter{safeLineID, true, "safeline_event", c.LegacySourceIPs, nil})
	}
	if r.BuiltinAdapters == nil {
		return defaults, nil
	}
	if len(r.BuiltinAdapters) != 3 && len(r.BuiltinAdapters) != len(defaults) {
		return nil, fmt.Errorf("内置解析器数量无效")
	}
	seen := map[string]bool{}
	for _, a := range r.BuiltinAdapters {
		if a.ID != "skyeye" && a.ID != "ips" && a.ID != "system" && (a.ID != safeLineID || safeLineIDConflict(r)) || seen[a.ID] || len(a.SourceIPs) > 256 || len(a.Keyword) > 1024 || (a.ID != "system" && strings.TrimSpace(a.Keyword) == "") || (a.ID == "system" && a.Keyword != "") {
			return nil, fmt.Errorf("内置解析器配置无效: %s", a.ID)
		}
		seen[a.ID] = true
		for _, ip := range a.SourceIPs {
			if net.ParseIP(ip) == nil {
				return nil, fmt.Errorf("无效来源IP %s", ip)
			}
		}
		for i := range defaults {
			if defaults[i].ID == a.ID {
				defaults[i] = a
			}
		}
	}
	for _, id := range []string{"skyeye", "ips", "system"} {
		if !seen[id] {
			return nil, fmt.Errorf("缺少内置解析器 %s", id)
		}
	}
	return defaults, nil
}

// Index refers to the corresponding slice in RuleSet. Custom entries come
// first so the compiled parser index and registration order stay identical.
type parserEntry struct {
	ID, Name, DeviceType, Type     string
	Enabled, Builtin, FallbackOnly bool
	SourceIPs                      []string
	Priority, Index                int
}

func (rs RuleSet) parserRegistry() []parserEntry {
	entries := make([]parserEntry, 0, len(rs.Parsers)+len(rs.BuiltinAdapters))
	for i, p := range rs.Parsers {
		entries = append(entries, parserEntry{ID: p.ID, Name: p.ID, FallbackOnly: p.FallbackOnly, Enabled: p.Enabled, SourceIPs: p.SourceIPs, Priority: p.Priority, DeviceType: p.DeviceType, Type: p.Type, Index: i})
	}
	for i, a := range rs.BuiltinAdapters {
		p := a.parserRule()
		entries = append(entries, parserEntry{Type: p.Type, DeviceType: p.DeviceType, Priority: p.Priority, ID: a.ID, Name: a.Name(), Enabled: a.Enabled, SourceIPs: a.SourceIPs, Builtin: true, Index: i})
	}
	return entries
}

type parserSelection struct {
	custom  []int
	builtin map[string]bool
}

func (s *parserSelection) add(p parserEntry) {
	if p.Builtin {
		if s.builtin == nil {
			s.builtin = make(map[string]bool)
		}
		s.builtin[p.ID] = true
	} else if !hasInt(s.custom, p.Index) {
		s.custom = append(s.custom, p.Index)
	}
}
func (e *Engine) builtinAllowed(id, ip string, registered bool) bool {
	return (!registered && e.unrestricted.builtin[id]) || e.candidates[canonicalIP(ip)].builtin[id]
}

type FieldValue struct{ Key, Value string }

func (e *Engine) forSample(ip, id string) (*Engine, error) {
	key := canonicalIP(ip)
	d, registered := e.devices[key]
	if !registered && e.c.RegisteredOnly {
		return nil, fmt.Errorf("仅解析已登记设备，请使用已登记的设备IP地址")
	}
	if registered && !has(d.ParserIDs, id) {
		return nil, fmt.Errorf("设备未关联所选解析器")
	}
	selected := parserSelection{}
	if e.builtinAllowed(id, ip, registered) {
		selected.builtin = map[string]bool{id: true}
	} else {
		for _, i := range e.candidates[key].custom {
			if e.parsers[i].ID == id {
				selected.custom = []int{i}
				break
			}
		}
		if len(selected.custom) == 0 {
			return nil, fmt.Errorf("所选解析器未启用或来源不匹配")
		}
	}
	sample := *e
	sample.unrestricted = parserSelection{}
	sample.candidates = map[string]parserSelection{key: selected}
	return &sample, nil
}

// The adapter owns identity and scope, including when toggled from the list.
func (a BuiltinAdapter) parserRule() ParserRule {
	p := ParserRule{Type: "native", Priority: -1, Separator: ";", Assignment: "=", DeviceType: map[string]string{"skyeye": "SkyEye", "ips": "IPS", "system": "monitor", safeLineID: "WAF"}[a.ID]}
	if a.Rule != nil {
		p = *a.Rule
	}
	if p.Type == "native" {
		p.Type = "pipeline"
		p.Steps = presetSteps(a.ID, a.Keyword)
	}
	p.ID, p.Enabled, p.SourceIPs = a.ID, a.Enabled, a.SourceIPs
	return p
}
