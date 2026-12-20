package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

type parserCase struct {
	Sample string            `json:"sample"`
	Status string            `json:"status,omitempty"`
	Expect map[string]string `json:"expect,omitempty"`
}
type parserInfo struct {
	Version     string       `json:"version"`
	Vendor      string       `json:"vendor,omitempty"`
	Model       string       `json:"model,omitempty"`
	Description string       `json:"description,omitempty"`
	Cases       []parserCase `json:"cases,omitempty"`
}

func (i *parserInfo) validate() error {
	if i == nil {
		return nil
	}
	if strings.TrimSpace(i.Version) == "" || len(i.Version) > 64 || len(i.Vendor) > 128 || len(i.Model) > 128 || len(i.Description) > 1024 || len(i.Cases) > 16 || len(pretty(i)) > 64<<10 {
		return fmt.Errorf("请填写模板版本，最多 16 个用例，模板信息总计不超过 64 KiB")
	}
	for n, c := range i.Cases {
		if strings.TrimSpace(c.Sample) == "" || strings.ContainsAny(c.Sample, "\r\n") || len(c.Sample) > 65507 {
			return fmt.Errorf("用例 %d 需要单行样本", n+1)
		}
		switch c.Status {
		case "", "parsed", "partial":
			if len(c.Expect) == 0 {
				return fmt.Errorf("用例 %d 需要预期标准字段", n+1)
			}
		case "unmatched", "failed":
			if len(c.Expect) > 0 {
				return fmt.Errorf("负向用例不能要求输出字段")
			}
		default:
			return fmt.Errorf("无效预期状态")
		}
		for k := range c.Expect {
			if !mappable(k) {
				return fmt.Errorf("无效预期字段 %s", k)
			}
		}
	}
	return nil
}

func strictDecode(raw string, v any) error {
	if _, err := strictObject(raw); err != nil {
		return err
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

// Deliberately cannot represent device associations, switches, local IDs,
// priorities, alert actions, secrets or notification settings.
type parserPack struct {
	Schema   int                          `json:"schema"`
	Info     parserInfo                   `json:"info"`
	Device   string                       `json:"device_type"`
	Steps    []ParseStep                  `json:"steps"`
	Match    []Condition                  `json:"match,omitempty"`
	Mapping  map[string]string            `json:"mapping,omitempty"`
	Enums    map[string]map[string]string `json:"enums,omitempty"`
	Required []string                     `json:"required_fields,omitempty"`
}

func packFor(p ParserRule) parserPack {
	info := parserInfo{Version: "1"}
	if p.Info != nil {
		info = *p.Info
	}
	return parserPack{1, info, p.DeviceType, p.effectiveSteps(), p.Match, p.Mapping, p.Enums, p.Required}
}
func (p parserPack) form() map[string]string {
	return map[string]string{"device_type": p.Device, "steps": pretty(p.Steps), "mapping": mappingText(p.Mapping), "enums": enumText(p.Enums), "match": condText(p.Match), "required_fields": lines(p.Required), "parser_info": pretty(p.Info)}
}
func unpack(raw string) (parserPack, error) {
	var p parserPack
	if len(raw) > 128<<10 {
		return p, fmt.Errorf("模板包超过 128 KiB")
	}
	if err := strictDecode(raw, &p); err != nil {
		return p, err
	}
	if p.Schema != 1 {
		return p, fmt.Errorf("不支持的模板格式版本")
	}
	if err := p.Info.validate(); err != nil {
		return p, err
	}
	if len(pretty(p.Steps)) > 65536 || len(pretty(p)) > 128<<10 {
		return p, fmt.Errorf("模板或步骤过长")
	}
	// Round-trip through the same text representation used when publishing.
	form := p.form()
	m, e1 := parseMapping(form["mapping"])
	enums, e2 := parseEnums(form["enums"])
	match, e3 := parseConds(form["match"])
	if e1 != nil || e2 != nil || e3 != nil || strings.TrimSpace(p.Device) != p.Device ||
		len(p.Mapping) > 0 && !reflect.DeepEqual(m, p.Mapping) || len(p.Enums) > 0 && !reflect.DeepEqual(enums, p.Enums) ||
		len(p.Match) > 0 && !reflect.DeepEqual(match, p.Match) || len(p.Required) > 0 && !reflect.DeepEqual(listText(form["required_fields"]), p.Required) {
		return p, fmt.Errorf("模板含无法无损编辑的字段")
	}
	r := ParserRule{ID: "candidate", Type: "pipeline", DeviceType: p.Device, Steps: p.Steps, Info: &p.Info, Mapping: p.Mapping, Match: p.Match, Required: p.Required, Enums: p.Enums}
	eng, err := compileRules(RuleSet{Parsers: []ParserRule{r}}, defaults())
	if err != nil {
		return p, err
	}
	return p, eng.checkCases("candidate", &p.Info)
}
func (e *Engine) checkCases(id string, info *parserInfo) error {
	if info == nil {
		return nil
	}
	cp := e.lookupParser(id)
	if cp == nil {
		return fmt.Errorf("解析器不存在")
	}
	// Portable fixtures never depend on a site's device registry.
	isolated := *e
	isolated.devices = nil
	for i, c := range info.Cases {
		want := c.Status
		if want == "" {
			want = "parsed"
		}
		row := isolated.trial(cp, c.Sample, "192.0.2.1")
		if row.Status != want {
			return fmt.Errorf("回归用例 %d 期望 %s，实际 %s", i+1, want, row.Status)
		}
		for _, k := range sortedKeys(c.Expect) {
			if v, ok := row.Fields[k]; !ok || v != c.Expect[k] {
				return fmt.Errorf("回归用例 %d 字段 %s 不符合预期", i+1, k)
			}
		}
	}
	return nil
}

func parserLibrary() map[string]parserPack {
	out := map[string]parserPack{}
	for _, v := range []struct{ name, op, sample, key string }{
		{"通用 JSON", "json", `{"event":"login","src":"192.0.2.2"}`, "event"},
		{"通用 KV", "kv", "event=login;src=192.0.2.2", "event"},
		{"带引号 KV", "kv_quoted", `event="login" src=192.0.2.2`, "event"},
		{"通用 CEF", "cef", "CEF:0|Demo|App|1|42|login|5|src=192.0.2.2", "cef.name"},
		{"通用 LEEF", "leef", "LEEF:2.0|Demo|App|1|login|x5E|src=192.0.2.2", "leef.event_id"},
		{"文本 Grok", "grok", "login from 192.0.2.2", "event"},
	} {
		step := ParseStep{Op: v.op}
		switch v.op {
		case "kv":
			step.Arg = ";"
			step.Extra = "="
		case "kv_quoted":
			step.Arg = " "
			step.Extra = "="
		case "grok":
			step.Arg = "%{WORD:event} from %{IP:src}"
		}
		out[v.name] = parserPack{Schema: 1, Info: parserInfo{Version: "1", Description: v.name, Cases: []parserCase{{Sample: v.sample, Expect: map[string]string{"event_name": "login", "src_ip": "192.0.2.2"}}}}, Device: "通用", Steps: []ParseStep{step}, Mapping: map[string]string{"event_name": v.key, "src_ip": "src"}, Match: []Condition{{v.key, "exists", ""}}, Required: []string{"event_name"}}
	}
	return out
}
