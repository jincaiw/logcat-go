package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Empty input selects the Syslog body. Extracted fields remain available to later steps.
type ParseStep struct {
	Op     string `json:"op"`
	Input  string `json:"input,omitempty"`
	Output string `json:"output,omitempty"`
	Arg    string `json:"arg,omitempty"`
	Extra  string `json:"extra,omitempty"`
}
type compiledStep struct {
	ParseStep
	re     *regexp.Regexp
	decode stepDecoder
}

func presetSteps(id, keyword string) []ParseStep {
	steps := []ParseStep{{Op: "syslog"}}
	switch id {
	case "skyeye":
		steps = append(steps, ParseStep{Op: "header", Arg: keyword}, ParseStep{Op: "split", Arg: "|!", Output: "received,sender,category,payload"}, ParseStep{Op: "filter", Input: "category", Arg: "eq", Extra: "alarm"}, ParseStep{Op: "json_prefix", Input: "payload"}, ParseStep{Op: "skyeye"}, ParseStep{Op: "fallback", Input: "_origin.rule_name,_origin.vuln_name,_origin.rule_desc", Output: "event_name", Arg: "未知攻击"}, ParseStep{Op: "upper", Input: "protocol", Output: "protocol"})
	case "ips":
		steps = append(steps, ParseStep{Op: "header", Arg: keyword}, ParseStep{Op: "kv", Arg: ";", Extra: "="}, ParseStep{Op: "ips"}, ParseStep{Op: "regex_optional", Input: "event", Arg: `^[:：\s]*\[(?P<rule_id>[0-9]+)\]\s*(?P<event_name>.+)$`})
	case "system":
		steps = append(steps, ParseStep{Op: "kv", Arg: ";", Extra: "="}, ParseStep{Op: "system"}, ParseStep{Op: "number", Input: "cpu_percent", Output: "cpu_percent"})
	case safeLineID:
		steps = append(steps, ParseStep{Op: "tag", Arg: keyword}, ParseStep{Op: "json_prefix"}, ParseStep{Op: "safeline"}, ParseStep{Op: "enum", Input: "event_name", Output: "event_name", Arg: "信息泄露", Extra: "信息泄露攻击"})
	}
	return steps
}

func parseSteps(raw string) ([]ParseStep, error) {
	if len(raw) > 65536 {
		return nil, fmt.Errorf("步骤配置过长")
	}
	if _, err := strictObject(`{"steps":` + raw + "}"); err != nil {
		return nil, fmt.Errorf("步骤格式错误：%w", err)
	}
	var steps []ParseStep
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&steps); err != nil {
		return nil, err
	}
	return steps, nil
}
func (p *compiledParser) compileSteps() error {
	if len(p.Steps) == 0 || len(p.Steps) > 24 {
		return fmt.Errorf("需要 1 至 24 个解析步骤")
	}
	for i, s := range p.Steps {
		bad := func(msg string) error { return fmt.Errorf("步骤 %d：%s", i+1, msg) }
		if len(s.Input) > 512 || len(s.Output) > 512 || len(s.Arg) > 4096 || len(s.Extra) > 1024 {
			return bad("参数过长")
		}
		for _, k := range strings.Split(s.Output, ",") {
			if strings.HasPrefix(strings.TrimSpace(k), "@") {
				return bad("不可覆盖保留字段")
			}
		}
		c := compiledStep{ParseStep: s}
		switch s.Op {
		case "syslog":
			if i != 0 {
				return bad("Syslog 应放在第一步")
			}
		case "json", "json_prefix", "cef", "leef":
		case "header", "tag":
			if s.Arg == "" {
				return bad("需要识别关键字")
			}
		case "split":
			keys := strings.Split(s.Output, ",")
			if s.Arg == "" || len(keys) < 2 || len(keys) > 32 {
				return bad("需要分隔符和 2 至 32 个字段名")
			}
			seen := map[string]bool{}
			for _, k := range keys {
				k = strings.TrimSpace(k)
				if k == "" || seen[k] {
					return bad("字段名为空或重复")
				}
				seen[k] = true
			}
		case "filter":
			if err := validateCond(Condition{s.Input, s.Arg, s.Extra}, false); err != nil {
				return bad(err.Error())
			}
		case "kv", "kv_quoted":
			if s.Arg == "" || s.Extra == "" || s.Arg == s.Extra || len(s.Arg) > 8 || len(s.Extra) > 8 {
				return bad("请设置不同的 KV 分隔符")
			}
		case "regex", "regex_optional":
			re, err := regexp.Compile(s.Arg)
			if err != nil || re.NumSubexp() > 64 {
				return bad("无效正则或捕获组过多")
			}
			names := map[string]bool{}
			for _, n := range re.SubexpNames() {
				if n != "" {
					if names[n] {
						return bad("重复捕获组")
					}
					names[n] = true
				}
			}
			if len(names) == 0 {
				return bad("请使用命名捕获组")
			}
			c.re = re
		case "fallback", "upper", "lower", "number", "time", "trim", "enum":
			if s.Input == "" || s.Output == "" || strings.Contains(s.Output, ",") {
				return bad("需要输入字段与单个输出字段")
			}
		case "skyeye", "ips", "system", "safeline":
			if p.profile != "" {
				return bad("只能使用一次设备字段标准化")
			}
			p.profile = s.Op
		default:
			ext, ok := stepExtensions[s.Op]
			if !ok {
				return bad("未知步骤类型")
			}
			decode, err := ext.Compile(s)
			if err != nil {
				return bad(err.Error())
			}
			c.decode = decode
		}
		p.steps = append(p.steps, c)
	}
	if p.profile == "" && len(p.Mapping) == 0 {
		return fmt.Errorf("请添加字段映射或设备字段标准化步骤")
	}
	return nil
}

func (p *compiledParser) runSteps(raw string, env envelope, registered bool) (map[string]string, string) {
	return p.traceSteps(raw, env, registered, nil)
}
func (p *compiledParser) traceSteps(raw string, env envelope, registered bool, trace *[]stepTrace) (result map[string]string, status string) {
	if p.FallbackOnly && p.profile == "" {
		shape := knownShape(raw, env, false)
		if shape.id != "" || strings.HasSuffix(strings.TrimSpace(raw), "…") {
			return nil, "unmatched"
		}
	}
	m := map[string]string{"@syslog.format": env.Format}
	for k, v := range env.Fields {
		m[k] = v
	}
	status = "parsed"
	if trace != nil {
		defer func() {
			if result == nil && len(*trace) > 0 {
				(*trace)[len(*trace)-1].Status = status
			}
		}()
	}
	var normalized map[string]string
	for _, s := range p.steps {
		if trace != nil {
			*trace = append(*trace, stepTrace{Op: s.Op, Status: "ok"})
		}
		input := env.Body
		if s.Input != "" {
			input = m[s.Input]
		}
		var values map[string]string
		switch s.Op {
		case "syslog":
			if env.Format == "raw" && p.profile == "" && len(p.steps) == 1 {
				return nil, "unmatched"
			}
			m["message"] = env.Body
		case "header":
			if env.Format == "ips_audit" && p.profile == "ips" {
				continue
			}
			header := raw
			if p.profile == "skyeye" {
				header, _, _ = strings.Cut(raw, "|!")
			}
			if !strings.Contains(strings.ToLower(header), strings.ToLower(s.Arg)) && !(strings.EqualFold(s.Arg, "skyeye") && strings.Contains(strings.ToLower(header), "syslogclient[")) {
				return nil, "unmatched"
			}
		case "tag":
			if !safeLineTagged(env, s.Arg) {
				return nil, "unmatched"
			}
		case "filter":
			if !matches(m, []Condition{{s.Input, s.Arg, s.Extra}}) {
				return nil, "unmatched"
			}
		case "split":
			keys := strings.Split(s.Output, ",")
			parts := strings.SplitN(input, s.Arg, len(keys))
			if len(parts) != len(keys) {
				return nil, "unmatched"
			}
			for i, k := range keys {
				m[strings.TrimSpace(k)] = strings.TrimSpace(parts[i])
			}
		case "json", "json_prefix":
			body := strings.TrimSpace(input)
			obj, err := strictObject(body)
			if err != nil {
				if s.Op != "json_prefix" {
					return nil, "failed"
				}
				var ok bool
				if p.profile == "safeline" {
					if body == "Connectivity test requested." {
						m["@monitor"] = "1"
						continue
					}
					if safeLineNearLimit(raw) {
						if strings.HasPrefix(body, "{") {
							obj, ok = safeLinePrefix(body)
						} else if strings.HasPrefix(body, `"sync_safeline_detect_log"`) {
							obj, ok = safeLinePosition(body)
							m["@position"] = "42"
						}
					}
				} else if len(raw) >= 2000 && len(raw) <= 2100 || len(body) == 2048 {
					obj, ok = parseSkyPrefixObject(body, true)
				}
				if !ok {
					return nil, "failed"
				}
				status = "partial"
			}
			values = map[string]string{}
			if !flatten(values, obj, "", 0) {
				return nil, "failed"
			}
		case "kv", "kv_quoted", "regex", "regex_optional", "cef", "leef":
			if p.FallbackOnly && p.profile == "" && (s.Op == "kv" || s.Op == "kv_quoted") {
				body := strings.TrimSpace(input)
				if httpFragment.MatchString(body) || structuredKV(body, s.Arg, s.Extra) == nil {
					return nil, "unmatched"
				}
			}
			part := compiledParser{ParserRule: ParserRule{Type: s.Op, Separator: s.Arg, Assignment: s.Extra}, re: s.re}
			if s.Op == "regex_optional" {
				part.Type = "regex"
			}
			values = extract(part, envelope{Format: "raw", Body: input})
			if values == nil {
				if p.profile == "ips" && s.Op == "kv" && duplicateLegacyIPS(input) {
					return nil, "failed"
				}
				if s.Op == "regex_optional" {
					continue
				}
				return nil, "unmatched"
			}
		case "fallback":
			v := s.Arg
			for _, key := range strings.Split(s.Input, ",") {
				if x := strings.TrimSpace(m[strings.TrimSpace(key)]); x != "" {
					v = x
					break
				}
			}
			m[s.Output] = v
		case "upper":
			m[s.Output] = strings.ToUpper(input)
		case "lower":
			m[s.Output] = strings.ToLower(input)
		case "trim":
			m[s.Output] = strings.TrimSpace(input)
		case "enum":
			if input == s.Arg {
				m[s.Output] = s.Extra
			} else {
				m[s.Output] = input
			}
		case "time":
			m[s.Output] = wafTime(input)
		case "number":
			if input == "" {
				continue
			}
			n, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(input, "%")), 64)
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
				return nil, "failed"
			}
			m[s.Output] = strconv.FormatFloat(n, 'g', -1, 64)
		case "skyeye", "safeline", "ips", "system":
			ev, st := normalizeStep(s.Op, m, raw, env, status, registered)
			if ev == nil {
				return nil, st
			}
			status = st
			normalized = ev.Fields
			values = normalized
		default:
			if s.decode == nil {
				return nil, "failed"
			}
			values = s.decode(input)
			if values == nil {
				return nil, "unmatched"
			}
		}
		for k, v := range values {
			if strings.HasPrefix(k, "@") {
				return nil, "failed"
			}
			m[k] = v
		}
		if trace != nil {
			t := &(*trace)[len(*trace)-1]
			t.Fields = sortedKeys(values)
			if len(t.Fields) > 12 {
				t.Fields = t.Fields[:12]
			}
			for i, k := range t.Fields {
				t.Fields[i] = shortField(k)
			}
			if s.Output != "" {
				t.Fields = append(t.Fields, shortField(s.Output))
			}
			if s.Op == "syslog" {
				t.Fields = append(t.Fields, "message")
			}
			t.Status = status
		}
		if len(m) > 512 {
			return nil, "failed"
		}
	}
	// Only normalized or explicitly mapped fields may leave the pipeline.
	for k := range normalized {
		value := m[k]
		if value != normalized[k] {
			value = sanitize(k, value)
			if !validStandard(k, value) {
				return nil, "failed"
			}
		}
		m["@base."+k] = value
	}
	return m, status
}

func normalizeStep(kind string, m map[string]string, raw string, env envelope, status string, registered bool) (*Event, string) {
	switch kind {
	case "skyeye", "safeline":
		if kind == "safeline" && m["@monitor"] == "1" {
			return &Event{ParserID: safeLineID, Fields: safeLineMonitor()}, "parsed"
		}
		obj := map[string]any{}
		origin := map[string]any{}
		for k, v := range m {
			if strings.HasPrefix(k, "_origin.") {
				origin[strings.TrimPrefix(k, "_origin.")] = v
			} else {
				obj[k] = v
			}
		}
		if kind == "skyeye" {
			if net.ParseIP(m["sender"]) == nil {
				return nil, "failed"
			}
			obj["_origin"] = origin
			ev, st, _ := skyObject(obj, status)
			return ev, st
		}
		ev, st, _ := safeLineObject(obj, status == "partial", m["@position"] == "42")
		if ev != nil && ev.Fields["attack_type"] == "info_leak" {
			ev.Fields["event_name"] = "信息泄露"
		}
		return ev, st
	case "ips":
		if ev, st, ok := ipsOther(m, registered); ok {
			return ev, st
		}
		if m["event"] == "" {
			if len(raw) >= 2000 && len(raw) <= 2100 && m["pkt_data"] != "" {
				return legacyEvent(raw, Config{IPSKeyword: "device_type=IPS"})
			}
			return nil, "unmatched"
		}
		if m["cpu_ratio"] != "" || m["mem_heart_log"] != "" {
			return nil, "unmatched"
		}
	case "system":
		if strings.EqualFold(m["device_type"], "WAF") || strings.HasPrefix(strings.TrimSpace(env.Body), "{") {
			return nil, "unmatched"
		}
		if m["cpu_ratio"] == "" && m["mem_heart_log"] == "" {
			return nil, "unmatched"
		}
	}
	return standardKVEvent(kind, m)
}

// Old single-format rules retain their on-disk representation until edited.
func (p ParserRule) effectiveSteps() []ParseStep {
	if p.Type == "pipeline" {
		return p.Steps
	}
	step := ParseStep{Op: p.Type}
	switch p.Type {
	case "kv", "kv_quoted":
		step.Arg = p.Separator
		step.Extra = p.Assignment
	case "regex":
		step.Arg = p.Pattern
	case "json", "syslog", "cef", "leef":
	default:
		return nil
	}
	return []ParseStep{step}
}
