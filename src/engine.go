package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"
)

// Event is the only input to alert policy evaluation. Raw request payloads are never mapped by default.
type Event struct {
	ParserID   string            `json:"parser_id"`
	DeviceIP   string            `json:"device_ip"`
	ReceivedAt time.Time         `json:"received_at"`
	Fields     map[string]string `json:"fields"`
}
type Condition struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
}
type ParserRule struct {
	FallbackOnly bool                         `json:"fallback_only,omitempty"`
	Info         *parserInfo                  `json:"info,omitempty"`
	Steps        []ParseStep                  `json:"steps,omitempty"`
	ID           string                       `json:"id"`
	Enabled      bool                         `json:"enabled"`
	Priority     int                          `json:"priority"`
	DeviceType   string                       `json:"device_type"`
	SourceIPs    []string                     `json:"source_ips"`
	Type         string                       `json:"type"`
	Separator    string                       `json:"separator,omitempty"`
	Assignment   string                       `json:"assignment,omitempty"`
	Pattern      string                       `json:"pattern,omitempty"`
	Match        []Condition                  `json:"match"`
	Mapping      map[string]string            `json:"mapping"`
	Enums        map[string]map[string]string `json:"enums,omitempty"`
	Required     []string                     `json:"required_fields"`
}
type AlertRule struct {
	Name            string      `json:"name,omitempty"`
	Routes          []Route     `json:"routes,omitempty"`
	DeviceType      string      `json:"device_type,omitempty"`
	DeviceGroup     string      `json:"device_group,omitempty"`
	DeviceID        string      `json:"device_id,omitempty"`
	PolicyID        string      `json:"policy_id,omitempty"`
	ExcludeKeywords []string    `json:"exclude_keywords,omitempty"`
	LocalFilter     bool        `json:"local_filter,omitempty"` // legacy migration marker
	ContentOnly     bool        `json:"content_only,omitempty"`
	AllowPartial    bool        `json:"allow_partial,omitempty"`
	ID              string      `json:"id"`
	Enabled         bool        `json:"enabled"`
	ParserID        string      `json:"parser_id"`
	Conditions      []Condition `json:"conditions"`
	TemplateID      string      `json:"template_id"`
	DedupSeconds    int         `json:"dedup_seconds"`
	DedupFields     []string    `json:"dedup_fields"`
}
type MessageTemplate struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
}
type RuleSet struct {
	TemplateNames   map[string]string    `json:"template_names,omitempty"`
	Channels        []Channel            `json:"channels,omitempty"`
	BuiltinPolicies []BuiltinAlertPolicy `json:"builtin_alert_policies,omitempty"`
	BuiltinAdapters []BuiltinAdapter     `json:"builtin_adapters,omitempty"`
	ModelTemplates  []ModelTemplate      `json:"model_templates,omitempty"`
	SchemaVersion   int                  `json:"schema_version,omitempty"`
	Devices         []Device             `json:"devices,omitempty"`
	LegacyAlerts    map[string]bool      `json:"legacy_alerts"`
	Parsers         []ParserRule         `json:"parsers"`
	Alerts          []AlertRule          `json:"alerts"`
	Templates       []MessageTemplate    `json:"templates"`
}
type compiledParser struct {
	steps   []compiledStep
	profile string
	ParserRule
	re *regexp.Regexp
}
type compiledTemplate struct {
	title, content *template.Template
	original       bool
}
type Engine struct {
	channels     map[string]*Channel
	builtinRules map[string]*compiledParser

	devices      map[string]Device
	deviceIDs    map[string]Device
	groups       map[string]bool
	candidates   map[string]parserSelection
	unrestricted parserSelection
	Rules        RuleSet
	parsers      []compiledParser
	templates    map[string]compiledTemplate
	c            Config
}
type Decision struct {
	routes          []Route
	channel         *Channel
	ChannelName     string        `json:"channel_name,omitempty"`
	TemplateName    string        `json:"template_name,omitempty"`
	Builtin         bool          `json:"-"`
	CountDedup      int           `json:"-"`
	ContentOnly     bool          `json:"-"`
	ExcludeKeywords []string      `json:"-"`
	RuleID          string        `json:"rule_id"`
	Alert           *Alert        `json:"alert"`
	Key             string        `json:"-"`
	WAF             bool          `json:"-"`
	WAFTime         string        `json:"-"`
	Window          time.Duration `json:"-"`
	DeviceIP        string        `json:"-"`
}

var idRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var allowedFields = map[string]bool{}

func init() {
	for _, k := range strings.Fields("event_name event_kind event_subtype data_quality event_id http_status event_direction request_action result severity_label break_flag event_time device_type vendor severity severity_rank src_ip dst_ip src_port dst_port protocol attack_type rule_id host uri method action count vuln_type host_state cpu_percent memory_percent device_ip parser_id device_id device_name device_group device_model") {
		allowedFields[k] = true
	}
}
func defaultRules() RuleSet {
	return RuleSet{LegacyAlerts: map[string]bool{"skyeye": true, "ips": true, "system": true}, Parsers: []ParserRule{{ID: "waf_example", Enabled: false, Priority: 100, DeviceType: "WAF", SourceIPs: []string{"192.0.2.20"}, Type: "json", Match: []Condition{{"device_type", "eq", "WAF"}}, Mapping: map[string]string{"event_name": "attack_name", "event_kind": "log_type", "event_time": "timestamp", "severity": "risk_level", "severity_rank": "risk_level", "src_ip": "client_ip", "dst_ip": "server_ip", "dst_port": "server_port", "host": "domain", "uri": "request_uri", "method": "method", "action": "action", "rule_id": "rule_id"}, Enums: map[string]map[string]string{"severity_rank": {"low": "1", "medium": "2", "high": "3", "critical": "4"}, "action": {"block": "已阻断", "allow": "未阻断", "detect": "未阻断", "unknown": "未知"}}, Required: []string{"event_kind"}}}, Alerts: []AlertRule{{ID: "waf_high", Enabled: false, ParserID: "waf_example", Conditions: []Condition{{"event_kind", "eq", "attack"}, {"severity_rank", "gte", "3"}, {"severity_rank", "lte", "4"}, {"event_name", "exists", ""}, {"src_ip", "exists", ""}}, TemplateID: "waf", DedupSeconds: 300, DedupFields: strings.Fields("src_ip dst_ip dst_port host rule_id event_name uri severity_rank action")}}, Templates: []MessageTemplate{{ID: "waf", Title: "WAF告警[{{.severity}}]: {{.event_name}}", Content: "设备: {{.device_ip}}\n事件: {{.event_name}}\n等级: {{.severity}}\n时间: {{.event_time}}\n源IP: {{.src_ip}}\n目的IP: {{.dst_ip}}:{{.dst_port}}\n网站: {{.host}}\n路径: {{.uri}}\n方法: {{.method}}\n规则: {{.rule_id}}\n处置: {{.action}}"}}}
}
func decodeRules(b []byte) (RuleSet, error) {
	var r RuleSet
	if len(b) > rulesLimit {
		return r, fmt.Errorf("规则超过512KiB")
	}
	if _, err := strictObject(string(b)); err != nil {
		return r, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return r, err
	}
	if d.Decode(new(any)) != io.EOF {
		return r, fmt.Errorf("多余JSON内容")
	}
	return r, nil
}
func mappable(k string) bool {
	switch k {
	case "device_ip", "parser_id", "device_type", "device_id", "device_name", "device_group", "device_model":
		return false
	}
	return allowedFields[k]
}
func validateCond(c Condition, standard bool) error {
	if c.Field == "" || len(c.Field) > 128 || len(c.Value) > 1024 || standard && !allowedFields[c.Field] {
		return fmt.Errorf("无效条件字段 %q", c.Field)
	}
	switch c.Operator {
	case "eq", "ne", "contains", "exists":
	case "gte", "lte":
		v, e := strconv.ParseFloat(c.Value, 64)
		if e != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("无效数值条件")
		}
	default:
		return fmt.Errorf("不支持的操作符 %q", c.Operator)
	}
	return nil
}
func matches(f map[string]string, cs []Condition) bool {
	for _, c := range cs {
		v, ok := f[c.Field]
		if !ok || v == "" {
			return false
		}
		switch c.Operator {
		case "eq":
			if v != c.Value {
				return false
			}
		case "ne":
			if v == c.Value {
				return false
			}
		case "contains":
			if !strings.Contains(v, c.Value) {
				return false
			}
		case "gte", "lte":
			a, e := strconv.ParseFloat(v, 64)
			b, _ := strconv.ParseFloat(c.Value, 64)
			if e != nil || math.IsNaN(a) || math.IsInf(a, 0) || c.Operator == "gte" && a < b || c.Operator == "lte" && a > b {
				return false
			}
		}
	}
	return true
}
func uniqueKeywords(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, group := range groups {
		for _, kw := range group {
			if !seen[kw] {
				seen[kw] = true
				out = append(out, kw)
			}
		}
	}
	return out
}

func compileRules(r RuleSet, c Config) (*Engine, error) {
	if len(r.Parsers) > 64 || len(r.Alerts) > 128 || len(r.Templates) > 64 {
		return nil, fmt.Errorf("规则数量超限")
	}
	r.Alerts = append([]AlertRule(nil), r.Alerts...)
	r = addSafeLinePreset(r)
	adapters, err := builtinAdapters(c, r)
	if err != nil {
		return nil, err
	}
	r.BuiltinAdapters = adapters
	legacy := map[string]bool{"skyeye": true, "ips": true, "system": true}
	for k, v := range r.LegacyAlerts {
		legacy[k] = v
	}
	r.LegacyAlerts = legacy
	if r.BuiltinPolicies == nil {
		for _, t := range builtinTemplates() {
			found := false
			for _, x := range r.Templates {
				if x.ID == t.ID {
					found = true
				}
			}
			if !found && len(r.Templates) < 64 {
				r.Templates = append(r.Templates, t)
			}
		}
	}
	if r.BuiltinPolicies == nil {
		available := false
		for _, t := range r.Templates {
			if t.ID == "logcat_security_behavior" {
				available = true
			}
		}
		if available {
			for _, rule := range behaviorPolicies() {
				found := false
				for _, x := range r.Alerts {
					if x.ID == rule.ID {
						found = true
					}
				}
				if !found && len(r.Alerts) < 128 {
					r.Alerts = append(r.Alerts, rule)
				}
			}
		}
	}

	// Materialize inherited keywords once. Clearing the resulting list must survive reload.
	for i := range r.Alerts {
		a := &r.Alerts[i]
		if !a.LocalFilter {
			a.ExcludeKeywords = uniqueKeywords(c.Exclude, a.ExcludeKeywords)
			a.LocalFilter = true
			a.ContentOnly = true
		} else {
			a.ExcludeKeywords = uniqueKeywords(a.ExcludeKeywords)
		}
	}
	if r.BuiltinPolicies != nil {
		r.BuiltinPolicies = append([]BuiltinAlertPolicy{}, r.BuiltinPolicies...)
	}
	for i := range r.BuiltinPolicies {
		p := &r.BuiltinPolicies[i]
		p.ExcludeKeywords = uniqueKeywords(p.ExcludeKeywords)
	}
	e := &Engine{Rules: r, c: c, templates: map[string]compiledTemplate{}}
	if err := e.addDevices(r); err != nil {
		return nil, err
	}
	ids := map[string]bool{"skyeye": true, "ips": true, "system": true}
	for k := range r.LegacyAlerts {
		if !ids[k] {
			return nil, fmt.Errorf("未知内置告警 %s", k)
		}
	}
	if hasSafeLineAdapter(r) {
		ids[safeLineID] = true
	}
	e.builtinRules = make(map[string]*compiledParser)
	rules := append([]ParserRule(nil), r.Parsers...)
	for _, a := range adapters {
		rules = append(rules, a.parserRule())
	}
	for i, p := range rules {
		builtin := i >= len(r.Parsers)

		if !idRE.MatchString(p.ID) || (!builtin && ids[p.ID]) || (p.Type != "pipeline" && (len(p.Mapping) == 0 || len(p.Match) == 0)) || len(p.Match) > 16 || (!builtin && len(p.SourceIPs) > 128) || len(p.DeviceType) > 64 || p.DeviceType == "" || p.Priority > 10000 || p.Priority < 0 && !(builtin && p.Priority == -1) {
			return nil, fmt.Errorf("无效或重复解析器 %s，通用格式需要匹配条件和字段映射", p.ID)
		}
		ids[p.ID] = true
		if p.FallbackOnly && (builtin || onlyMetadata(p)) {
			return nil, fmt.Errorf("补充模式仅适用于具有业务字段和有效匹配条件的自定义解析器 %s", p.ID)
		}
		if err := p.Info.validate(); err != nil {
			return nil, err
		}
		cp := compiledParser{ParserRule: p}
		if !builtin && p.Enabled && len(p.SourceIPs) == 0 && !func() bool {
			for _, d := range r.Devices {
				if has(d.ParserIDs, p.ID) {
					return true
				}
			}
			return false
		}() {
			return nil, fmt.Errorf("解析器 %s 必须配置来源IP", p.ID)
		}
		for _, ip := range p.SourceIPs {
			if net.ParseIP(ip) == nil {
				return nil, fmt.Errorf("无效来源IP %s", ip)
			}
		}
		for _, m := range p.Match {
			if err := validateCond(m, false); err != nil {
				return nil, err
			}
		}
		for k, v := range p.Mapping {
			if !mappable(k) || v == "" || len(v) > 128 {
				return nil, fmt.Errorf("无效映射 %s", k)
			}
		}
		for k := range p.Enums {
			if _, ok := p.Mapping[k]; !ok {
				return nil, fmt.Errorf("枚举字段未映射 %s", k)
			}
		}
		for _, k := range p.Required {
			if _, ok := p.Mapping[k]; !ok {
				return nil, fmt.Errorf("必填字段未映射 %s", k)
			}
		}
		cp.Steps = p.effectiveSteps()
		if err := cp.compileSteps(); err != nil {
			return nil, fmt.Errorf("解析器 %s：%w", p.ID, err)
		}
		if builtin {
			e.builtinRules[p.ID] = &cp
		} else {
			e.parsers = append(e.parsers, cp)
		}
	}
	for _, t := range templateCatalog(r) {
		if !idRE.MatchString(t.ID) || len(t.Title) > 1024 || len(t.Content) > 8192 || t.Title == "" || t.Content == "" {
			return nil, fmt.Errorf("无效模板 %s", t.ID)
		}
		if _, ok := e.templates[t.ID]; ok {
			return nil, fmt.Errorf("重复模板 %s", t.ID)
		}
		a, err := safeTemplate(t.Title)
		if err != nil {
			return nil, err
		}
		b, err := safeTemplate(t.Content)
		if err != nil {
			return nil, err
		}
		e.templates[t.ID] = compiledTemplate{a, b, strings.Contains(t.Title+t.Content, "{{.original_")}
	}
	aids := map[string]bool{}
	for _, a := range r.Alerts {
		if !idRE.MatchString(a.ID) || aids[a.ID] || (a.ParserID != "" && !ids[a.ParserID]) || len(a.Conditions) == 0 || len(a.Conditions) > 16 || a.DedupSeconds < 0 || a.DedupSeconds > 86400 || len(a.DedupFields) > 16 {
			return nil, fmt.Errorf("无效告警规则 %s", a.ID)
		}
		aids[a.ID] = true
		if err := validateScope(e, a); err != nil {
			return nil, err
		}
		if _, ok := e.templates[a.TemplateID]; !ok {
			return nil, fmt.Errorf("未知模板 %s", a.TemplateID)
		}
		for _, x := range a.Conditions {
			if err := validateCond(x, true); err != nil {
				return nil, err
			}
		}
		for _, k := range a.DedupFields {
			if !allowedFields[k] {
				return nil, fmt.Errorf("无效去重字段 %s", k)
			}
		}
		if a.DedupSeconds > 0 && len(a.DedupFields) == 0 {
			return nil, fmt.Errorf("去重字段不能为空")
		}
		if hasSafeLineAdapter(r) {
			if err := validateSafeLinePolicy(a); err != nil {
				return nil, err
			}
		}
		for _, p := range r.Parsers {
			if p.ID == a.ParserID && strings.EqualFold(p.DeviceType, "WAF") {
				if !explicitWAFKind(a, "attack") && !explicitWAFKind(a, "monitor") && !explicitWAFKind(a, "fault") {
					return nil, fmt.Errorf("WAF规则必须明确限定 event_kind=attack、monitor 或 fault")
				}
			}
		}
	}
	if err := e.initBuiltinPolicies(); err != nil {
		return nil, err
	}
	if err := e.validateModelTemplates(r); err != nil {
		return nil, err
	}
	if err := validatePolicies(r); err != nil {
		return nil, err
	}
	if err := e.validateChannels(); err != nil {
		return nil, err
	}
	e.indexParsers()
	return e, nil
}

// Only direct, allowlisted placeholders are accepted: no loops, functions or arbitrary code.
var placeholder = regexp.MustCompile(`\{\{\.([a-z_]+)\}\}`)

func safeTemplate(s string) (*template.Template, error) {
	ms := placeholder.FindAllStringSubmatch(s, -1)
	if len(ms) > 64 {
		return nil, fmt.Errorf("模板占位符过多")
	}
	for _, m := range ms {
		if !allowedFields[m[1]] && m[1] != "original_title" && m[1] != "original_content" {
			return nil, fmt.Errorf("未知模板字段 %s", m[1])
		}
	}
	rest := placeholder.ReplaceAllString(s, "")
	if strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
		return nil, fmt.Errorf("模板仅支持 {{.field}}")
	}
	return template.New("message").Option("missingkey=zero").Parse(s)
}
func sourceIP(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}
func legacyEvent(s string, c Config) (*Event, string) {
	s = strings.TrimSpace(s)
	lo := strings.ToLower(s)
	env, err := decodeEnvelope(s)
	if err != nil {
		return nil, "failed"
	}
	if ev, status, recognized := vendorSky(s, c.SkyKeyword); recognized {
		return ev, status
	}
	m := kv(env.Body)
	if strings.Contains(lo, strings.ToLower(c.IPSKeyword)) {
		if ev, status, recognized := ipsOther(m, false); recognized {
			return ev, status
		}
		// A captured IPS packet is cut inside pkt_data before event/endpoints.
		// Keep only metadata completed before that payload and never alert on it.
		if len(s) >= 2000 && len(s) <= 2100 && strings.EqualFold(m["device_type"], "ips") && m["log_type"] == "ips" && m["event"] == "" && m["pkt_data"] != "" {
			head, _, _ := strings.Cut(env.Body, ";pkt_data=")
			h := kv(head)
			f := map[string]string{"device_type": "IPS", "event_kind": "attack", "event_subtype": "ips", "event_name": "IPS 安全报文截断", "data_quality": "partial", "event_time": h["time"], "vendor": h["manufacturers"], "severity": h["danger_degree"]}
			if validStandard("severity_rank", h["danger_degree"]) {
				f["severity_rank"] = h["danger_degree"]
			}
			return &Event{ParserID: "ips", Fields: f}, "partial"
		}
	}
	if strings.HasPrefix(env.Body, "{") {
		obj, err := strictObject(env.Body)
		if err != nil {
			if !(strings.Contains(env.Body, "|!") && strings.Contains(lo, strings.ToLower(c.SkyKeyword)) && strings.Contains(s, "access_time")) {
				return nil, "failed"
			}
			m = map[string]string{}
		} else {
			if strings.EqualFold(txt(obj["device_type"], ""), "WAF") {
				return nil, "unmatched"
			}
			if _, ok := obj["_origin"]; !ok {
				return nil, "unmatched"
			}
			m = map[string]string{}
		}
	}
	var id string

	switch {
	case strings.EqualFold(m["device_type"], "WAF"):
		return nil, "unmatched"
	case m["cpu_ratio"] != "" || m["mem_heart_log"] != "":
		id = "system"

	case strings.Contains(lo, strings.ToLower(c.IPSKeyword)) && m["event"] != "":
		id = "ips"
		if duplicateLegacyIPS(env.Body) {
			return nil, "failed"
		}

	default:
		return nil, "unmatched"
	}
	return standardKVEvent(id, m)
}
func standardKVEvent(id string, m map[string]string) (*Event, string) {
	var f map[string]string
	if id == "ips" {
		f = ipsFields(m)
	} else {
		f = systemFields(m)
	}
	if f == nil {
		return nil, "failed"
	}
	if f["device_type"] == "" {
		f["device_type"] = map[string]string{"skyeye": "SkyEye", "ips": "IPS", "system": "monitor"}[id]
	}
	if id == "ips" && validStandard("severity_rank", f["severity"]) {
		f["severity_rank"] = f["severity"]
		f["severity_label"] = map[string]string{"1": "低危", "2": "中危", "3": "高危", "4": "严重"}[f["severity"]]
		if n := field(m, "breaking_sighn"); len(n) <= 8 && digits.MatchString(n) {
			f["break_flag"] = n
		}
		f["action"] = "未知"
		f["event_subtype"] = "ips"
	}
	if id == "system" {
		f["event_kind"] = "monitor"
	} else {
		f["event_kind"] = "attack"
	}
	f["data_quality"] = "complete"
	return &Event{ParserID: id, Fields: f}, "parsed"
}

// Reject ambiguous duplicate object keys and excessive nesting before mapping.
func strictObject(s string) (map[string]any, error) {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 32 {
			return nil, fmt.Errorf("JSON nesting limit")
		}
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t {
		case json.Delim('{'):
			m := map[string]any{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, err
				}
				key, ok := k.(string)
				if !ok {
					return nil, fmt.Errorf("invalid key")
				}
				if _, ok = m[key]; ok {
					return nil, fmt.Errorf("duplicate key")
				}
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				m[key] = v
			}
			_, err = d.Token()
			return m, err
		case json.Delim('['):
			a := []any{}
			for d.More() {
				v, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			_, err = d.Token()
			return a, err
		default:
			return t, nil
		}
	}
	v, err := read(0)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("not object")
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON")
	}
	return m, nil
}
func flatten(m map[string]string, v any, path string, depth int) bool {
	if depth > 12 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			if !strings.Contains(k, ".") {
				p := k
				if path != "" {
					p = path + "." + k
				}
				if !flatten(m, y, p, depth+1) {
					return false
				}
			}
		}
	case string:
		m[path] = x
	case json.Number:
		m[path] = x.String()
	case bool:
		m[path] = strconv.FormatBool(x)
	}
	return len(m) <= 512
}
func extract(p compiledParser, env envelope) map[string]string {
	s := strings.TrimSpace(env.Body)
	m := map[string]string{}
	switch p.Type {
	case "json":
		v, err := strictObject(s)
		if err != nil || !flatten(m, v, "", 0) {
			return nil
		}
	case "kv_quoted":
		m = quotedKV(s, p.Separator, p.Assignment)
	case "cef":
		m = cefFields(s)
	case "leef":
		m = leefFields(s)
	case "syslog":
		if env.Format == "raw" {
			return nil
		}
		m["message"] = env.Body
	case "kv":
		for _, x := range strings.Split(s, p.Separator) {
			k, v, ok := strings.Cut(x, p.Assignment)
			if ok {
				k = strings.TrimSpace(k)
				if k == "" || len(m) >= 512 {
					return nil
				}
				if _, dup := m[k]; dup {
					return nil
				}
				m[k] = strings.TrimSpace(v)
			}
		}
	case "regex":
		a := p.re.FindStringSubmatch(s)
		if a == nil {
			return nil
		}
		for i, k := range p.re.SubexpNames() {
			if i > 0 && k != "" {
				m[k] = a[i]
			}
		}
	}
	if m == nil || ((p.Type == "kv" || p.Type == "kv_quoted") && len(m) == 0) {
		return nil
	}
	for k := range m {
		if strings.HasPrefix(k, "@syslog.") {
			return nil
		}
	}
	if env.Format != "raw" {
		if _, exists := m["@syslog.format"]; exists {
			return nil
		}
		m["@syslog.format"] = env.Format
	}
	for k, v := range env.Fields {
		if _, exists := m[k]; exists {
			return nil
		}
		m[k] = v
		if len(m) > 512 {
			return nil
		}
	}
	if len(m) > 512 {
		return nil
	}
	return m
}
func sanitize(k, v string) string {
	v = strings.TrimSpace(v)
	if k == "uri" {
		if i := strings.IndexAny(v, "?#"); i >= 0 {
			v = v[:i]
		}
		if u, e := url.Parse(v); e == nil && u.IsAbs() {
			v = u.EscapedPath()
		}
	}
	v = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, v)
	a := []rune(v)
	if len(a) > 512 {
		v = string(a[:512])
	}
	return v
}
func validStandard(k, v string) bool {
	switch k {
	case "src_ip", "dst_ip":
		return net.ParseIP(v) != nil
	case "src_port", "dst_port":
		n, e := strconv.Atoi(v)
		return e == nil && n >= 0 && n <= 65535
	case "severity_rank":
		n, e := strconv.Atoi(v)
		return e == nil && n >= 1 && n <= 4
	case "cpu_percent", "memory_percent":
		_, ok := metric(v, false)
		return ok
	}
	return true
}
func (e *Engine) Parse(p Packet) (*Event, string) {
	ip := sourceIP(p.addr)
	if n := canonicalIP(ip); n != "" {
		ip = n
	}
	if _, ok := e.devices[ip]; e.c.RegisteredOnly && !ok {
		return nil, "unmatched"
	}
	env, envErr := decodeEnvelope(p.text)
	if envErr != nil {
		// Certain IPS audit messages use vendor-specific PRI 255, not RFC Syslog.
		// Only allow that exact structured audit form from a registered IPS source.
		d, registered := e.devices[canonicalIP(ip)]
		if registered && has(d.ParserIDs, "ips") && e.builtinAllowed("ips", ip, true) && strings.HasPrefix(strings.TrimSpace(p.text), "<255>") {
			if ev, _, ok := ipsOther(kv(p.text), true); ok && ev.Fields["event_kind"] == "audit" {
				rule := e.builtinRules["ips"]
				if rule.profile != "ips" {
					return nil, "unmatched"
				}
				fields, status := rule.runSteps(p.text, envelope{Body: prefix.ReplaceAllString(strings.TrimSpace(p.text), ""), Format: "ips_audit"}, true)
				if fields == nil {
					return nil, status
				}
				if !matches(fields, rule.Match) {
					return nil, "unmatched"
				}
				return e.mapParser(p, ip, rule, fields, status)
			}
		}
		return nil, "failed"
	}
	key := canonicalIP(ip)
	_, registered := e.devices[key]
	var chosen *compiledParser
	var fields map[string]string
	status := "parsed"
	ambiguous, extracted := false, false
	consider := func(r *compiledParser, m map[string]string, st string) {
		if m == nil || !matches(m, r.Match) {
			return
		}
		if chosen == nil || r.Priority > chosen.Priority {
			chosen, fields, status, ambiguous = r, m, st, false
		} else if r.Priority == chosen.Priority {
			ambiguous = true
		}
	}
	failure := "unmatched"
	run := func(r *compiledParser) {
		m, st := r.runSteps(p.text, env, registered)
		if st == "failed" {
			failure = st
		}
		extracted = extracted || m != nil
		consider(r, m, st)
	}
	custom := e.candidates[key].custom
	// Preserve old custom-vs-built-in selection, including unregistered scope.
	fallbackBlocked, hasSupplement := false, false
	for _, i := range custom {
		if e.parsers[i].FallbackOnly {
			hasSupplement = true
			continue
		}
		if !registered {
			fallbackBlocked = true
		}
		run(&e.parsers[i])
	}

	for _, a := range e.Rules.BuiltinAdapters {
		r := e.builtinRules[a.ID]
		if !e.builtinAllowed(a.ID, ip, registered) || r.Priority < 0 && fallbackBlocked || chosen != nil && r.Priority < chosen.Priority {
			continue
		}
		run(r)
	}
	if chosen == nil && hasSupplement {
		priorFailure, priorExtracted := failure, extracted
		for _, i := range custom {
			if e.parsers[i].FallbackOnly {
				run(&e.parsers[i])
			}
		}
		if chosen == nil {
			failure, extracted = priorFailure, priorExtracted
		}
	}
	if ambiguous {
		return nil, "ambiguous"
	}
	if chosen == nil {
		if fallbackBlocked && !extracted {
			return nil, "failed"
		}
		return nil, failure
	}
	return e.mapParser(p, ip, chosen, fields, status)
}

func (e *Engine) mapParser(p Packet, ip string, chosen *compiledParser, fields map[string]string, status string) (*Event, string) {
	f := map[string]string{"device_type": chosen.DeviceType, "device_ip": ip, "parser_id": chosen.ID}
	if chosen.Type == "pipeline" {
		for k, v := range fields {
			if strings.HasPrefix(k, "@base.") {
				name := strings.TrimPrefix(k, "@base.")
				if _, override := chosen.Mapping[name]; !override && name != "device_type" {
					f[name] = v
				}
			}
		}
	}
	for k, v := range chosen.Mapping {
		if x := fields[v]; x != "" {
			if em, ok := chosen.Enums[k]; ok {
				x = em[x]
			}
			if x != "" {
				v := sanitize(k, x)
				if validStandard(k, v) {
					switch k {
					case "src_ip", "dst_ip":
						v = net.ParseIP(v).String()
					case "src_port", "dst_port", "severity_rank":
						n, _ := strconv.Atoi(v)
						v = strconv.Itoa(n)
					}
					f[k] = v
				}
			}
		}
	}
	if status == "partial" {
		f["data_quality"] = "partial"
	}
	if chosen.profile == "safeline" {
		if _, override := chosen.Mapping["action"]; override {
			delete(f, "waf_action")
		}
	}
	if strings.EqualFold(chosen.DeviceType, "WAF") && f["action"] == "" {
		f["action"] = "未知"
	}
	for _, k := range chosen.Required {
		if f[k] == "" {
			return nil, "failed"
		}
	}
	ev := &Event{chosen.ID, ip, p.at, f}
	e.decorate(ev, ip)
	return ev, status
}
func explicitWAFKind(a AlertRule, kind string) bool {
	for _, c := range a.Conditions {
		if c.Field == "event_kind" && c.Operator == "eq" && c.Value == kind {
			return true
		}
	}
	return false
}
func wafAllows(a AlertRule, kind string) bool {
	return kind == "attack" || ((kind == "monitor" || kind == "fault") && explicitWAFKind(a, kind))
}
func explicitQuality(r AlertRule, value string) bool {
	for _, c := range r.Conditions {
		if c.Field == "data_quality" && c.Operator == "eq" && c.Value == value {
			return true
		}
	}
	return false
}
func (e *Engine) Evaluate(ev Event) []Decision {
	out := []Decision{}
	if d := e.builtinDecision(ev); d != nil {
		out = append(out, *d)
	}
	for _, r := range e.applicable(ev) {
		if ev.Fields["data_quality"] == "partial" && (!partialAlertReady(ev.Fields) || (!r.AllowPartial && !explicitQuality(r, "partial"))) {
			continue
		}
		if !matches(ev.Fields, r.Conditions) || (e.isWAF(ev) && !wafAllows(r, ev.Fields["event_kind"])) {
			continue
		}
		id := r.TemplateID

		keyRule := r
		keyRule.Routes = nil // Adding a destination must not reset existing dedup windows.
		ruleBytes, _ := json.Marshal(keyRule)
		key := []string{fmt.Sprintf("%x", sha256.Sum256(ruleBytes)), r.ID, ev.ParserID, ev.DeviceIP}
		for _, k := range r.DedupFields {
			key = append(key, ev.Fields[k])
		}
		b, _ := json.Marshal(key)
		out = append(out, Decision{routes: r.Routes, TemplateName: id, RuleID: r.ID, ContentOnly: r.ContentOnly, ExcludeKeywords: r.ExcludeKeywords, Key: fmt.Sprintf("%x", sha256.Sum256(b)), Window: time.Duration(r.DedupSeconds) * time.Second})
	}
	if len(out) > 0 && e.isWAF(ev) && ev.Fields["event_kind"] == "attack" {
		for i := range out {
			d := &out[i]
			d.WAF = ev.Fields["event_time"] != ""
			d.WAFTime = wafTime(ev.Fields["event_time"])
			if id := ev.Fields["event_id"]; id != "" {
				d.Key = "waf:" + ev.DeviceIP + ":" + id
				if d.Window == 0 {
					d.Window = 5 * time.Minute
				}
			}
		}
	}
	return e.deliveries(ev, out)
}
