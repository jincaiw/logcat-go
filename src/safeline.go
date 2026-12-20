package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const safeLineID = "logcat_safeline"
const safeLineRuleID = "logcat_safeline_high"
const safeLineTemplateID = "logcat_safeline_event"

var safeLineIDPattern = regexp.MustCompile(`^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
var safeLineTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func safeLineText(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return x.String()
	}
	return ""
}
func safeLineRank(s string) string {
	return map[string]string{"info": "0", "low": "1", "medium": "2", "high": "3", "critical": "4"}[strings.ToLower(s)]
}
func safeLineLabel(s string) string {
	return map[string]string{"0": "信息", "1": "低危", "2": "中危", "3": "高危", "4": "严重"}[s]
}
func safeLineAction(s string) string {
	switch strings.ToLower(s) {
	case "deny", "block", "blocked":
		return "已阻断"
	case "allow", "detect", "log":
		return "未阻断"
	}
	return "未知"
}
func safeLineTimestamp(s string, millis bool) string {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return ""
	}
	if millis {
		n /= 1000
	}
	// Do not silently convert missing, impossible or out-of-range timestamps.
	if n < 946684800 || n > 4102444800 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}
func safeLineNearLimit(raw string) bool {
	n := len(strings.TrimRight(raw, "\r\n"))
	return n >= 2045 && n <= 2050
}

// Strictly collect complete root values before an observed end-of-input.
// A number at the exact cutoff cannot be trusted unless its delimiter arrived.
// Check duplicates for every decoded root/nested key; syntax errors fail closed.
func safeLinePrefix(body string) (map[string]any, bool) {
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	x, err := d.Token()
	if err != nil || x != json.Delim('{') {
		return nil, false
	}
	m := map[string]any{}
	for d.More() {
		// A datagram may end immediately after a complete member delimiter.
		if strings.TrimSpace(body[d.InputOffset():]) == "," && len(m) > 0 {
			return m, true
		}
		k, err := d.Token()
		if err != nil {
			return m, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		}
		key, ok := k.(string)
		if !ok {
			return nil, false
		}
		if _, exists := m[key]; exists {
			return nil, false
		}
		if strings.TrimSpace(body[d.InputOffset():]) == "" {
			return m, true
		}
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil {
			return m, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		}
		v, err := strictObject("{\"v\":" + string(raw) + "}")
		if err != nil {
			return nil, false
		}
		tail := strings.TrimLeft(body[d.InputOffset():], " \t\r\n")
		if tail == "" {
			return m, true
		}
		if tail[0] != ',' && tail[0] != '}' {
			return nil, false
		}
		m[key] = v["v"]
	}
	_, err = d.Token()
	return m, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// A version-42 positional export was checked against matching JSON event IDs.
// Only the validated prefix and observed info_leak variant is supported. The
// remainder may contain private headers/body and is deliberately not decoded.
func safeLinePosition(body string) (map[string]any, bool) {
	t := make([]string, 34)
	for i := range t {
		body = strings.TrimLeft(body, " \t")
		if body == "" {
			return nil, false
		}
		isNumber := i == 2 || i == 7 || i == 8
		isNull := i == 10 || i == 13 || i == 16 || i == 19 || i == 23 || i == 26 || i == 29
		if body[0] == '"' {
			if isNumber || isNull {
				return nil, false
			}
			d := json.NewDecoder(strings.NewReader(body))
			if err := d.Decode(&t[i]); err != nil {
				return nil, false
			}
			body = body[d.InputOffset():]
		} else {
			j := strings.IndexAny(body, " \t")
			if j < 0 {
				return nil, false
			}
			t[i] = body[:j]
			body = body[j:]
			if !(isNumber && digits.MatchString(t[i]) || isNull && t[i] == "null") {
				return nil, false
			}
		}
		if body == "" || (body[0] != ' ' && body[0] != '\t') {
			return nil, false
		}
	}
	if t[0] != "sync_safeline_detect_log" || t[1] != "42" || !safeLineIDPattern.MatchString(t[3]) || t[9] != "info_leak" || t[11] != t[9] || safeLineRank(t[12]) == "" || t[14] != t[12] || t[15] != "allow" || t[17] != t[15] || t[18] == "" || t[20] != t[18] {
		return nil, false
	}
	for _, i := range []int{10, 13, 16, 19} {
		if t[i] != "null" {
			return nil, false
		}
	}
	return map[string]any{"timestamp": t[2], "event_id": t[3], "scheme": t[4], "src_ip": t[5], "dst_ip": t[6], "src_port": t[7], "dst_port": t[8], "rsp_attack_type": t[9], "rsp_risk_level": t[12], "req_action": t[15], "rsp_rule_id": t[18], "method": t[31], "host": t[32], "url_path": t[33]}, true
}

func safeLineTagged(env envelope, keyword string) bool {
	return keyword != "" && (strings.EqualFold(env.Fields["@syslog.app_name"], keyword) || strings.EqualFold(env.Fields["@syslog.msg_id"], keyword))
}
func vendorSafeLine(raw string, env envelope, keyword string) (*Event, string, bool) {
	// Match the exact application/MSGID, not arbitrary payload/header text.
	if !safeLineTagged(env, keyword) {
		return nil, "", false
	}
	body := strings.TrimSpace(env.Body)
	if body == "Connectivity test requested." {
		return &Event{ParserID: safeLineID, Fields: safeLineMonitor()}, "parsed", true
	}
	position := false
	var m map[string]any
	partial := false
	if strings.HasPrefix(body, "{") {
		var err error
		m, err = strictObject(body)
		if err != nil {
			if !safeLineNearLimit(raw) {
				return nil, "failed", true
			}
			m, partial = safeLinePrefix(body)
			if m == nil || !partial {
				return nil, "failed", true
			}
		}
	} else if strings.HasPrefix(body, `"sync_safeline_detect_log"`) && safeLineNearLimit(raw) {
		var ok bool
		m, ok = safeLinePosition(body)
		if !ok {
			return nil, "failed", true
		}
		partial = true
		position = true
	} else {
		return nil, "failed", true
	}
	return safeLineObject(m, partial, position)
}
func safeLineMonitor() map[string]string {
	f := map[string]string{"device_type": "WAF", "vendor": "长亭", "event_kind": "observation", "event_subtype": "safeline_json", "event_name": "WAF 访问观测", "data_quality": "complete", "action": "未知"}
	f["event_kind"] = "monitor"
	f["event_name"] = "WAF 连接测试"
	f["event_subtype"] = "safeline_connectivity"
	return f
}
func safeLineObject(m map[string]any, partial, position bool) (*Event, string, bool) {
	f := map[string]string{"device_type": "WAF", "vendor": "长亭", "event_kind": "observation", "event_subtype": "safeline_json", "event_name": "WAF 访问观测", "data_quality": "complete", "action": "未知"}
	if position {
		f["event_subtype"] = "safeline_positional_42"
	}
	get := func(k string) string { return safeLineText(m[k]) }
	set := func(k, v string) {
		if v = sanitize(k, v); v != "" && validStandard(k, v) {
			f[k] = v
		}
	}
	scheme := strings.ToLower(get("scheme"))
	if (scheme != "http" && scheme != "https") || canonicalIP(get("src_ip")) == "" {
		return nil, "failed", true
	}
	if partial {
		f["data_quality"] = "partial"
		f["event_kind"] = "unknown"
		f["event_name"] = "WAF 报文截断（风险未知）"
	}
	set("protocol", scheme)
	set("src_ip", canonicalIP(get("src_ip")))
	set("src_port", get("src_port"))
	set("dst_ip", canonicalIP(get("dst_ip")))
	set("dst_port", get("dst_port"))
	// The documented newer schema can supply upstream_addr instead of dst_ip.
	if f["dst_ip"] == "" {
		if h, p, err := net.SplitHostPort(get("upstream_addr")); err == nil {
			set("dst_ip", canonicalIP(h))
			set("dst_port", p)
		}
	}
	if id := get("event_id"); safeLineIDPattern.MatchString(id) {
		set("event_id", strings.ToLower(id))
	}
	if t := safeLineTimestamp(get("timestamp"), false); t != "" {
		f["event_time"] = t
	} else {
		set("event_time", safeLineTimestamp(get("req_start_time"), true))
	}
	set("host", get("host"))
	set("method", get("method"))
	set("uri", get("url_path"))
	if code, err := strconv.Atoi(get("status_code")); err == nil && code >= 100 && code <= 599 {
		set("http_status", strconv.Itoa(code))
	}
	if get("req_action") != "" {
		set("request_action", safeLineAction(get("req_action")))
	}
	// Directional actions cannot be substituted for one another. A request
	// allow is not evidence that a flagged response was allowed or blocked.
	type candidate struct{ kind, risk, rule, action, dir string }
	candidates := []candidate{
		{get("req_attack_type"), get("req_risk_level"), get("req_rule_id"), get("req_action"), "request"},
		{get("rsp_attack_type"), get("rsp_risk_level"), get("rsp_rule_id"), get("rsp_action"), "response"},
		{get("attack_type"), get("risk_level"), get("rule_id"), get("action"), "unknown"},
	}
	best := -1
	rank := ""
	for i, c := range candidates {
		if !safeLineTypePattern.MatchString(c.kind) || c.kind == "null" || c.kind == "none" || c.kind == "unknown" {
			continue
		}
		n := safeLineRank(c.risk)
		if best < 0 || n > rank {
			best = i
			rank = n
		}
	}
	if best >= 0 {
		c := candidates[best]
		f["event_kind"] = "attack"
		name := map[string]string{"info_leak": "信息泄露攻击", "sqli": "SQL 注入", "xss": "跨站脚本"}[c.kind]
		if name == "" {
			name = "WAF 安全事件 (" + c.kind + ")"
		}
		f["event_name"] = name
		set("attack_type", c.kind)
		set("event_direction", c.dir)
		set("severity", strings.ToLower(c.risk))
		set("severity_rank", rank)
		set("severity_label", safeLineLabel(rank))
		set("rule_id", c.rule)
		f["action"] = safeLineAction(c.action)
		f["waf_action"] = fallback(c.action, fallback(get("action"), get("req_action")))
	} else if get("rsp_rule_id") != "" || get("req_rule_id") != "" || get("rule_id") != "" {
		f["event_kind"] = "unknown"
		f["event_name"] = "WAF 规则记录（风险未确认）"
		set("rule_id", fallback(get("rsp_rule_id"), fallback(get("req_rule_id"), get("rule_id"))))
	}
	st := "parsed"
	if partial {
		st = "partial"
	}
	return &Event{ParserID: safeLineID, Fields: f}, st, true
}

func safeLineTemplate() MessageTemplate {
	return MessageTemplate{ID: safeLineTemplateID, Title: "雷池 WAF [{{.severity_label}}] {{.event_name}}", Content: "设备：{{.device_name}} ({{.device_ip}})\n事件：{{.event_name}}\n事件 ID：{{.event_id}}\n风险：{{.severity_label}}\n时间：{{.event_time}}\n源：{{.src_ip}}:{{.src_port}}\n目的：{{.dst_ip}}:{{.dst_port}}\n站点：{{.host}}\n方法：{{.method}}\n方向：{{.event_direction}}\n请求处置：{{.request_action}}\n事件处置：{{.action}}\n规则：{{.rule_id}}\n数据质量：{{.data_quality}}"}
}
func safeLinePolicy() AlertRule {
	return AlertRule{ID: safeLineRuleID, ParserID: safeLineID, Enabled: false, LocalFilter: true, Conditions: []Condition{{"event_kind", "eq", "attack"}, {"severity_rank", "gte", "3"}, {"severity_rank", "lte", "4"}, {"event_id", "exists", ""}, {"src_ip", "exists", ""}, {"dst_ip", "exists", ""}, {"event_name", "exists", ""}}, TemplateID: safeLineTemplateID, DedupSeconds: 300, DedupFields: []string{"event_id"}}
}
func (a BuiltinAdapter) Name() string {
	if a.ID == safeLineID {
		return "雷池 SafeLine WAF"
	}
	return a.ID
}
func hasSafeLineAdapter(r RuleSet) bool {
	for _, a := range r.BuiltinAdapters {
		if a.ID == safeLineID {
			return true
		}
	}
	return false
}
func safeLineIDConflict(r RuleSet) bool {
	for _, p := range r.Parsers {
		if p.ID == safeLineID {
			return true
		}
	}
	return false
}
func addSafeLinePreset(r RuleSet) RuleSet {
	// Only seed on first adapter migration; never recreate a deliberately removed rule.
	if hasSafeLineAdapter(r) || safeLineIDConflict(r) {
		return r
	}
	available := false
	for _, t := range r.Templates {
		if t.ID == safeLineTemplateID {
			available = true
		}
	}
	if !available && len(r.Templates) < 64 {
		r.Templates = append(r.Templates, safeLineTemplate())
		available = true
	}
	if available && len(r.Alerts) < 128 {
		for _, a := range r.Alerts {
			if a.ID == safeLineRuleID {
				return r
			}
		}
		r.Alerts = append(r.Alerts, safeLinePolicy())
	}
	return r
}
func validateSafeLinePolicy(a AlertRule) error {
	if a.ParserID == safeLineID && !explicitWAFKind(a, "attack") && !explicitWAFKind(a, "monitor") && !explicitWAFKind(a, "fault") {
		return fmt.Errorf("WAF规则必须明确限定 event_kind=attack、monitor 或 fault")
	}
	return nil
}
