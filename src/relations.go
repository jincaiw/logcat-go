package main

import "strings"

// Build both directions from one immutable snapshot. Disabled references
// still matter for editing and deletion, even when delivery is suspended.
type routeView struct {
	ChannelID, Channel, TemplateID, Template, Note string
	Disabled                                       bool
}
type reverseRef struct {
	Name, Link, Detail string
	Disabled           bool
}
type routeIndex struct {
	Rules               map[string][]routeView
	Channels, Templates map[string][]reverseRef
}

func (rs RuleSet) routeIndex(def Channel) routeIndex {
	idx := routeIndex{map[string][]routeView{}, map[string][]reverseRef{}, map[string][]reverseRef{}}
	channels := map[string]Channel{"default": def}
	for _, ch := range rs.Channels {
		channels[ch.ID] = ch
	}
	add := func(id, name, base string, on bool, routes []Route, legacyCard bool) {
		link := editLink("/alerts", id) + "#entity-editor"

		byTemplate := map[string][]string{}
		for _, r := range configuredRoutes(routes) {
			ch := channels[r.ChannelID]
			tid := r.resolveTemplate(base, "")
			note := ""
			if r.TemplateID == "" && len(rs.ModelTemplates) > 0 {
				note = "型号绑定优先"
			}
			if legacyCard {
				note = strings.TrimSpace(note + " 旧版卡片正文")
			}
			t := rs.TemplateName(tid)
			idx.Rules[id] = append(idx.Rules[id], routeView{ch.ID, ch.Name, tid, t, note, !ch.Enabled})
			detail := t
			if note != "" {
				detail += " · " + note
			}
			idx.Channels[ch.ID] = append(idx.Channels[ch.ID], reverseRef{name, link, detail, !on})
			target := ch.Name
			if !ch.Enabled {
				target += "（停用）"
			}
			if note != "" {
				target += "（默认）"
			}
			byTemplate[tid] = append(byTemplate[tid], target)
		}
		for tid, names := range byTemplate {
			idx.Templates[tid] = append(idx.Templates[tid], reverseRef{name, link, strings.Join(names, "、"), !on})
		}
	}
	for _, p := range rs.BuiltinPolicies {
		add("legacy:"+p.ID, p.Name(), fallback(p.TemplateID, "logcat_original"), rs.LegacyAlerts[p.ID], p.Routes, false)
	}
	waf := map[string]bool{safeLineID: true}
	for _, parser := range rs.Parsers {
		waf[parser.ID] = strings.EqualFold(parser.DeviceType, "WAF")
	}
	for _, a := range rs.Alerts {
		add(a.ID, fallback(a.DisplayName(), a.ID), a.TemplateID, a.Enabled, a.Routes, len(a.Routes) == 0 && (a.ParserID == "skyeye" || waf[a.ParserID] || strings.EqualFold(a.DeviceType, "WAF")))
	}
	for _, m := range rs.ModelTemplates {
		idx.Templates[m.TemplateID] = append(idx.Templates[m.TemplateID], reverseRef{"型号绑定", "/notifications?tab=models", strings.TrimSpace(m.Type + " " + m.Vendor + " " + m.Model), false})
	}
	return idx
}
