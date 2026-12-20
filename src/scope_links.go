package main

import "strings"

// Show configured scope independently of runtime thresholds. Keep disabled
// resources discoverable, including rules shadowed by a more specific policy.
type scopeLink struct{ Name, Link, State string }
type scopeLinks struct {
	DeviceParsers, DeviceRules, ParserDevices, ParserRules, RuleDevices, RuleParsers map[string][]scopeLink
}

func (rs RuleSet) scopeLinks() scopeLinks {
	links := func() map[string][]scopeLink { return map[string][]scopeLink{} }
	x := scopeLinks{links(), links(), links(), links(), links(), links()}
	parsers := rs.parserRegistry()
	ref := func(path, id, name string, on bool) scopeLink {
		state := ""
		if !on {
			state = "停用"
		}
		return scopeLink{name, editLink(path, id) + "#entity-editor", state}
	}
	parserRefs := map[string]scopeLink{}
	for _, p := range parsers {
		parserRefs[p.ID] = ref("/parsers", p.ID, p.Name, p.Enabled)
	}
	deviceRefs := map[string]scopeLink{}
	for _, d := range rs.Devices {
		deviceRefs[d.ID] = ref("/input", d.ID, d.Name+" · "+d.IP, true)
		for _, pid := range d.ParserIDs {
			x.DeviceParsers[d.ID] = append(x.DeviceParsers[d.ID], parserRefs[pid])
			x.ParserDevices[pid] = append(x.ParserDevices[pid], deviceRefs[d.ID])
		}
	}
	rules := append([]AlertRule(nil), rs.Alerts...)
	for _, b := range rs.BuiltinPolicies {
		rules = append(rules, AlertRule{ID: "legacy:" + b.ID, Name: b.Name(), ParserID: b.ID, Enabled: rs.LegacyAlerts[b.ID]})
	}
	for _, a := range rules {
		link := ref("/alerts", a.ID, fallback(a.DisplayName(), a.ID), a.Enabled)
		candidates := map[string]bool{}
		for _, d := range rs.Devices {
			ev := Event{ParserID: a.ParserID, Fields: map[string]string{"device_id": d.ID, "device_type": d.Type, "device_group": d.Group, "device_model": d.Model, "device_ip": d.IP, "device_name": d.Name}}
			if !scopeMatch(a, ev) {
				continue
			}
			eligible := false
			for _, pid := range d.ParserIDs {
				if a.ParserID != "" && pid != a.ParserID {
					continue
				}
				ev.Fields["parser_id"] = pid
				if !fixedMatch(a, ev.Fields) {
					continue
				}
				candidates[pid] = true
				eligible = true
			}
			if eligible {
				x.DeviceRules[d.ID] = append(x.DeviceRules[d.ID], link)
				x.RuleDevices[a.ID] = append(x.RuleDevices[a.ID], deviceRefs[d.ID])
			}
		}
		for _, p := range parsers {
			// Direct references remain visible even before a device is registered.
			if a.ParserID == p.ID || candidates[p.ID] || a.ParserID == "" && a.DeviceID == "" && a.DeviceGroup == "" && (a.DeviceType == "" || strings.EqualFold(a.DeviceType, p.DeviceType)) && fixedMatch(a, map[string]string{"parser_id": p.ID, "device_type": p.DeviceType}) {
				x.ParserRules[p.ID] = append(x.ParserRules[p.ID], link)
				x.RuleParsers[a.ID] = append(x.RuleParsers[a.ID], parserRefs[p.ID])
			}
		}
	}
	return x
}

func fixedMatch(a AlertRule, fields map[string]string) bool {
	for i, c := range a.Conditions {
		if _, known := fields[c.Field]; known && !matches(fields, a.Conditions[i:i+1]) {
			return false
		}
	}
	return true
}
