package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"strings"
)

type ModelTemplate struct {
	Type       string `json:"type"`
	Vendor     string `json:"vendor"`
	Model      string `json:"model"`
	TemplateID string `json:"template_id"`
}

func modelKey(typ, vendor, model string) string {
	b, _ := json.Marshal([]string{strings.ToLower(strings.TrimSpace(typ)), strings.ToLower(strings.TrimSpace(vendor)), strings.ToLower(strings.TrimSpace(model))})
	return string(b)
}
func (e *Engine) validateModelTemplates(r RuleSet) error {
	if len(r.ModelTemplates) > 512 {
		return fmt.Errorf("型号模板绑定数量超限")
	}
	seen := map[string]bool{}
	for _, m := range r.ModelTemplates {
		key := modelKey(m.Type, m.Vendor, m.Model)
		if strings.TrimSpace(m.Type) == "" || strings.TrimSpace(m.Model) == "" || len(m.Type) > 64 || len(m.Vendor) > 128 || len(m.Model) > 128 || seen[key] {
			return fmt.Errorf("无效或重复型号模板绑定: %s", m.Model)
		}
		if _, ok := e.templates[m.TemplateID]; !ok {
			return fmt.Errorf("型号 %s 引用未知模板 %s", m.Model, m.TemplateID)
		}
		seen[key] = true
	}
	return nil
}
func (e *Engine) modelTemplate(ev Event) string {
	if ev.Fields["device_id"] == "" || strings.TrimSpace(ev.Fields["device_model"]) == "" {
		return ""
	}
	d, ok := e.deviceIDs[ev.Fields["device_id"]]
	if !ok {
		return ""
	}
	key := modelKey(d.Type, d.Vendor, d.Model)
	for _, m := range e.Rules.ModelTemplates {
		if modelKey(m.Type, m.Vendor, m.Model) == key {
			return m.TemplateID
		}
	}
	return ""
}
func (e *Engine) renderWithOriginal(id string, ev Event, original *Alert) *Alert {
	t, ok := e.templates[id]
	if !ok {
		return nil
	}
	if t.original {
		if original == nil {
			c := e.c
			c.IPSMin = 1
			c.SkyLevels = nil
			c.CPU = 0
			c.Mem = 0
			original = legacyAlert(ev, c)
			if original == nil {
				original = &Alert{Title: ev.Fields["event_name"], Content: ev.Fields["event_name"]}
				if e.isWAF(ev) {
					original.Content = wafCard(ev.Fields)
				}
			}
		}
		fields := map[string]string{}
		for k, v := range ev.Fields {
			fields[k] = v
		}
		fields["original_title"], fields["original_content"] = original.Title, original.Content
		ev.Fields = fields
	}
	if raw := ev.Fields["event_time"]; raw != "" {
		ev.Fields = maps.Clone(ev.Fields)
		ev.Fields["event_time"] = eventDisplayTime(raw)
	}
	var title, content bytes.Buffer
	if t.title.Execute(&title, ev.Fields) != nil || t.content.Execute(&content, ev.Fields) != nil || title.Len() > 4096 || content.Len() > 32768 {
		return nil
	}
	return &Alert{title.String(), ev.Fields["event_name"], ev.Fields["src_ip"], ev.Fields["dst_ip"], content.String()}
}

type ModelRow struct {
	Key, Type, Vendor, Model, TemplateID string
	Count                                int
}

func modelRows(r RuleSet) []ModelRow {
	rows := []ModelRow{}
	indexes := map[string]int{}
	add := func(t, v, m string) int {
		key := modelKey(t, v, m)
		if i, ok := indexes[key]; ok {
			return i
		}
		i := len(rows)
		indexes[key] = i
		rows = append(rows, ModelRow{Key: key, Type: t, Vendor: v, Model: m})
		return i
	}
	for _, d := range r.Devices {
		if strings.TrimSpace(d.Model) != "" {
			i := add(d.Type, d.Vendor, d.Model)
			rows[i].Count++
		}
	}
	for _, b := range r.ModelTemplates {
		i := add(b.Type, b.Vendor, b.Model)
		rows[i].TemplateID = b.TemplateID
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Key < rows[j].Key })
	return rows
}
