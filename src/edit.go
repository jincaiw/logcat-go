package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type Choice struct{ Value, Label string }
type EditField struct {
	Key, Label, Value, Kind, Hint string
	Choices                       []Choice
	Required                      bool
}
type Editor struct {
	Title, Original, Kind string
	Fields                []EditField
	NoDelete              bool
}

func editField(k, l, v, kind, h string, required bool) EditField {
	return EditField{Key: k, Label: l, Value: v, Kind: kind, Hint: h, Required: required}
}
func choice(k, l, v, h string, opts ...Choice) EditField {
	return EditField{Key: k, Label: l, Value: v, Kind: "select", Hint: h, Choices: opts}
}
func boolChoice(k, l string, v bool) EditField {
	return choice(k, l, strconv.FormatBool(v), "", Choice{"false", "停用"}, Choice{"true", "启用"})
}
func lines(xs []string) string { return strings.Join(xs, "\n") }
func listText(s string) []string {
	var out []string
	for _, x := range strings.Split(s, "\n") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
func condText(xs []Condition) string {
	var out []string
	for _, x := range xs {
		line := x.Field + " | " + x.Operator + " | " + x.Value
		if strings.ContainsAny(x.Field, "|\r\n") || strings.ContainsAny(x.Value, "\r\n") || strings.TrimSpace(x.Field) != x.Field || strings.TrimSpace(x.Value) != x.Value || strings.HasPrefix(x.Field, "{") {
			b, _ := json.Marshal(x)
			line = string(b)
		}
		out = append(out, line)
	}
	return lines(out)
}
func parseConds(s string) ([]Condition, error) {
	var out []Condition
	for _, l := range listText(s) {
		if strings.HasPrefix(l, "{") {
			if _, err := strictObject(l); err != nil {
				return nil, err
			}
			var c Condition
			d := json.NewDecoder(strings.NewReader(l))
			d.DisallowUnknownFields()
			if err := d.Decode(&c); err != nil {
				return nil, err
			}
			out = append(out, c)
			continue
		}
		p := strings.SplitN(l, "|", 3)
		if len(p) != 3 {
			return nil, fmt.Errorf("条件每行格式：字段 | 操作符 | 值")
		}
		out = append(out, Condition{strings.TrimSpace(p[0]), strings.TrimSpace(p[1]), strings.TrimSpace(p[2])})
	}
	return out, nil
}
func mappingText(m map[string]string) string {
	var out []string
	for _, k := range sortedKeys(m) {
		out = append(out, k+" = "+m[k])
	}
	return lines(out)
}
func enumText(m map[string]map[string]string) string {
	var out []string
	for _, k := range sortedKeys(m) {
		for _, v := range sortedKeys(m[k]) {
			out = append(out, k+" | "+v+" | "+m[k][v])
		}
	}
	return lines(out)
}
func parseMapping(s string) (map[string]string, error) {
	m := map[string]string{}
	for _, l := range listText(s) {
		k, v, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" || m[k] != "" || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("映射每行格式：标准字段 = 原始字段，不能重复")
		}
		m[k] = strings.TrimSpace(v)
	}
	return m, nil
}
func parseEnums(s string) (map[string]map[string]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	m := map[string]map[string]string{}
	for _, l := range listText(s) {
		p := strings.SplitN(l, "|", 3)
		if len(p) != 3 {
			return nil, fmt.Errorf("枚举每行格式：标准字段 | 原始值 | 标准值")
		}
		k, v, x := strings.TrimSpace(p[0]), strings.TrimSpace(p[1]), strings.TrimSpace(p[2])
		if k == "" || v == "" || x == "" {
			return nil, fmt.Errorf("枚举字段和值不能为空")
		}
		if m[k] == nil {
			m[k] = map[string]string{}
		}
		if _, ok := m[k][v]; ok {
			return nil, fmt.Errorf("重复枚举值")
		}
		m[k][v] = x
	}
	return m, nil
}
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
func parserChoices(rs RuleSet, all bool) []Choice {
	var a []Choice
	if all {
		a = append(a, Choice{"", "不限解析器"})
	}
	a = append(a, Choice{"skyeye", "skyeye · 内置"}, Choice{"ips", "ips · 内置"}, Choice{"system", "system · 内置"})
	if hasSafeLineAdapter(rs) {
		a = append(a, Choice{safeLineID, "雷池 SafeLine WAF · 内置"})
	}
	for _, p := range rs.Parsers {
		a = append(a, Choice{p.ID, p.ID + " · " + p.DeviceType})
	}
	return a
}
func makeEditor(rs RuleSet, path, id, mode string) (*Editor, error) {
	ed := &Editor{Original: id}
	copying := mode == "copy"
	if mode == "new" {
		id = ""
		ed.Original = ""
	}
	if copying {
		ed.Original = ""
	}
	title := "新增"
	if id != "" && !copying {
		title = "编辑"
	}
	if copying {
		title = "复制"
	}
	switch path {
	case "/input":
		ed.Kind = "device"
		ed.Title = title + "设备"
		d := Device{}
		if id != "" {
			found := false
			for _, x := range rs.Devices {
				if x.ID == id {
					d = x
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("设备不存在")
			}
		}
		if copying {
			d.ID = ""
			d.IP = ""
		}
		ed.Fields = []EditField{editField("id", "设备 ID", d.ID, "text", "唯一标识，英文、数字、下划线或横线；保存后不可修改", true), editField("name", "设备名称", d.Name, "text", "便于识别的名称", true), editField("ip", "设备IP地址", d.IP, "text", "填写实际发送 Syslog 的 IPv4 地址，不能重复", true), editField("type", "设备类型", d.Type, "text", "例如 WAF、IPS、firewall、switch", true), editField("vendor", "厂商", d.Vendor, "text", "可选", false), editField("model", "型号", d.Model, "text", "可选", false), editField("group", "设备分组", d.Group, "text", "同名分组自动归组；每台设备一个分组", false), {Key: "parser_ids", Label: "关联解析器（可多选）", Value: lines(d.ParserIDs), Kind: "multi", Hint: "可关联多个日志格式；只尝试关联的解析器", Choices: parserChoices(rs, false), Required: true}}
	case "/parsers":
		ed.Kind = "parser"
		ed.Title = title + "解析器"
		p := ParserRule{Priority: 100, Type: "json", Separator: ";", Assignment: "="}
		var builtin *BuiltinAdapter
		for i := range rs.BuiltinAdapters {
			if rs.BuiltinAdapters[i].ID == id {
				builtin = &rs.BuiltinAdapters[i]
				a := *builtin
				if mode == "defaults" {
					a.Rule = nil
					ed.Title = "恢复默认解析步骤（保存后生效）"
				}
				p = a.parserRule()
				ed.NoDelete = !copying
				if copying {
					p.Priority = 100
					builtin = nil
				}
				break
			}
		}
		if id != "" && builtin == nil && p.ID == "" {
			found := false
			for _, x := range rs.Parsers {
				if x.ID == id {
					p = x
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("解析器不存在")
			}
		}
		if copying {
			p.ID = ""
			p.Enabled = false
		}
		p.Steps = p.effectiveSteps()
		priorityHint := "0–10000，数值较大者优先，同级冲突不告警"
		sourceHint := "留空时仅匹配已关联设备"
		if builtin != nil {
			priorityHint = "-1 表示内置回退，0–10000 与自定义规则共同排序"
			sourceHint = "留空允许所有未登记来源"
		}
		ed.Fields = parserFields(p.ID, p.Enabled, editField("device_type", "设备类型", p.DeviceType, "text", "已登记设备使用登记类型", true), editField("priority", "匹配优先级", strconv.Itoa(p.Priority), "number", priorityHint, true), editField("steps", "解析步骤", pretty(p.Steps), "textarea", "按顺序执行，输入留空使用报文正文。设备标准化保留专用字段，其他流程需配置字段映射。", true), p.SourceIPs, sourceHint)
		ed.Fields = append(ed.Fields, editField("match", "匹配条件", condText(p.Match), "textarea", "每行：原始字段 | eq/ne/contains/exists/gte/lte | 值；全部满足。特殊空白值使用单行 JSON 条件（原样保留）", false), editField("mapping", "字段映射", mappingText(p.Mapping), "textarea", "每行：标准字段 = 原始字段，例如 event_name = attack_name；Syslog 元数据可选 @syslog.hostname 等", false), editField("enums", "枚举转换", enumText(p.Enums), "textarea", "每行：标准字段 | 原始值 | 标准值，例如 severity_rank | high | 3", false), editField("required_fields", "必填标准字段", lines(p.Required), "textarea", "每行一个，缺失则解析失败", false))
		if builtin == nil {
			role := choice("fallback_only", "匹配顺序", strconv.FormatBool(ed.Original == "" || p.FallbackOnly), "补充模式保留现有命中，优先级仅在补充解析器之间比较。常规模式可能改变已有关联告警。", Choice{"true", "补充 · 仅处理未命中日志"}, Choice{"false", "常规 · 按优先级选择"})
			ed.Fields = append(ed.Fields[:4:4], append([]EditField{role}, ed.Fields[4:]...)...)
		}
		ed.Fields = append(ed.Fields, editField("parser_info", "模板信息与脱敏回归用例", pretty(packFor(p).Info), "textarea", "仅填写可分享的测试数据。用例会写入规则文件并随模板导出。", false))
	case "/notifications":
		ed.Kind = "template"
		if (id == "standard_event" || id == "logcat_original") && !copying {
			ed.NoDelete = true
		}
		ed.Title = title + "通知模板"
		t := MessageTemplate{}
		if id != "" {
			found := false
			for _, x := range templateCatalog(rs) {
				if x.ID == id {
					t = x
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("模板不存在")
			}
		}
		if copying {
			t.ID = ""
		}
		ed.Fields = []EditField{editField("name", "模板名称", rs.TemplateName(t.ID), "text", "列表显示名称", false), editField("id", "模板 ID", t.ID, "text", "唯一标识；保存后不可修改", true), editField("title", "消息标题", t.Title, "text", "支持标准字段占位符，如 {{.event_name}}", true), editField("content", "消息正文", t.Content, "textarea", "支持 {{.device_model}}、{{.device_name}}、{{.src_ip}} 等标准字段", true)}
	case "/alerts":
		if strings.HasPrefix(id, "legacy:") {
			if copying {
				return nil, fmt.Errorf("内置策略不可复制")
			}
			for _, p := range rs.BuiltinPolicies {
				if "legacy:"+p.ID != id {
					continue
				}
				ed.Kind = "builtin_alert"
				ed.NoDelete = true
				ed.Title = "编辑内置策略 · " + p.Name()
				ed.Fields = []EditField{editField("id", "策略 ID", id, "text", "内置策略不可删除，支持停用", true), boolChoice("enabled", "状态", rs.LegacyAlerts[p.ID])}
				switch p.ID {
				case "ips":
					ed.Fields = append(ed.Fields, editField("ips_min", "最低危险等级", strconv.Itoa(p.IPSMin), "number", "1 低危 / 2 中危 / 3 高危 / 4 严重", true))
				case "skyeye":
					ed.Fields = append(ed.Fields, editField("sky_levels", "匹配告警等级", lines(p.SkyLevels), "textarea", "每行一个：低危、中危、高危、危急、严重；留空表示全部等级", false), choice("allow_partial", "截断报文处理", strconv.FormatBool(p.AllowPartial), "仅在事件名、等级及源/目的 IP 均完整时允许；通知标注部分解析", Choice{"false", "仅完整报文（推荐）"}, Choice{"true", "允许关键字段完整的部分报文"}))
				case "system":
					ed.Fields = append(ed.Fields, editField("cpu", "CPU 阈值 (%)", strconv.Itoa(p.CPU), "number", "0–100", true), editField("mem", "内存阈值 (%)", strconv.Itoa(p.Mem), "number", "0–100", true))
				}
				ts := []Choice{{"", "原始事件格式 · logcat_original"}, {"standard_event", "通用模板"}}
				for _, t := range templateCatalog(rs) {
					if t.ID != "standard_event" && (t.ID != "logcat_original" || p.TemplateID == t.ID) {
						ts = append(ts, Choice{t.ID, rs.TemplateName(t.ID)})
					}
				}
				ed.Fields = append(ed.Fields, choice("template_id", "通知模板", p.TemplateID, "设备型号绑定的模板优先", ts...), keywordField(p.ExcludeKeywords, false), editField("dedup_limit", "重复抑制缓存条数", strconv.Itoa(p.DedupLimit), "number", "0关闭；最多1000条，按策略及设备来源区分", true))
				ed.Fields = append(ed.Fields, routeFields(rs, p.Routes)...)
				return ed, nil
			}
			return nil, fmt.Errorf("内置策略不存在")
		}
		ed.Kind = "alert"
		ed.Title = title + "告警规则"
		a := AlertRule{TemplateID: "standard_event", LocalFilter: true, DedupSeconds: 300, DedupFields: strings.Fields("event_name src_ip dst_ip host rule_id severity_rank action"), Conditions: []Condition{{"event_kind", "eq", "attack"}, {"severity_rank", "gte", "3"}}}
		if id != "" {
			found := false
			for _, x := range rs.Alerts {
				if x.ID == id {
					a = x
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("告警规则不存在")
			}
		}
		if copying {
			a.ID = ""
			a.Enabled = false
			a.PolicyID = ""
		}
		groups := []Choice{{"", "不限分组"}}
		gm := map[string]bool{}
		ds := []Choice{{"", "不限设备"}}
		for _, d := range rs.Devices {
			if d.Group != "" {
				gm[d.Group] = true
			}
			ds = append(ds, Choice{d.ID, d.Name + " · " + d.IP})
		}
		for _, g := range sortedKeys(gm) {
			groups = append(groups, Choice{g, g})
		}
		ts := []Choice{{"standard_event", "standard_event · 通用内置模板"}}
		for _, t := range templateCatalog(rs) {
			if t.ID != "standard_event" {
				ts = append(ts, Choice{t.ID, rs.TemplateName(t.ID)})
			}
		}
		ed.Fields = []EditField{editField("name", "规则名称", a.DisplayName(), "text", "便于识别告警用途", false), editField("id", "告警规则 ID", a.ID, "text", "唯一标识，保存后不可修改", true), boolChoice("enabled", "状态", a.Enabled), choice("parser_id", "解析器范围", a.ParserID, "默认不限；跨厂商规则使用标准字段", parserChoices(rs, true)...), editField("device_type", "设备类型范围", a.DeviceType, "text", "空表示不限；例如 WAF", false), choice("device_group", "设备分组范围", a.DeviceGroup, "与指定设备二选一", groups...), choice("device_id", "指定设备", a.DeviceID, "与设备分组二选一", ds...), editField("policy_id", "覆盖策略组", a.PolicyID, "text", "同一策略组内指定设备 > 分组 > 通用；空为独立规则", false), editField("conditions", "告警条件", condText(a.Conditions), "textarea", "每行：标准字段 | eq/ne/contains/exists/gte/lte | 值；全部满足。特殊空白值使用单行 JSON 条件（原样保留）", true), choice("template_id", "通知模板", a.TemplateID, "先在通知管理创建模板", ts...), choice("allow_partial", "截断报文处理", strconv.FormatBool(a.AllowPartial), "仅事件、风险等级、源/目的IP完整时允许；通知标注部分解析", Choice{"false", "仅完整报文（推荐）"}, Choice{"true", "允许关键字段完整的部分报文"}), editField("dedup_seconds", "去重时间（秒）", strconv.Itoa(a.DedupSeconds), "number", "0 关闭；最大 86400", true), editField("dedup_fields", "去重字段", lines(a.DedupFields), "textarea", "每行一个标准字段，自动包含设备来源与规则", false), keywordField(a.ExcludeKeywords, a.ContentOnly && !copying)}
		ed.Fields = append(ed.Fields, routeFields(rs, a.Routes)...)
	default:
		return nil, fmt.Errorf("无效编辑页面")
	}
	if ed.Original == "" {
		for i := range ed.Fields {
			field := &ed.Fields[i]
			if field.Key == "id" {
				field.Value = nextEntityID(rs, path)
				field.Required = false
				field.Hint = "自动编号，可修改或留空自动生成。保存后不可修改。"
				break
			}
		}
	}
	return ed, nil
}

// Derive suggestions from the same revision checked on save. A suggestion
// is not reserved until the configuration is successfully published.
func nextEntityID(rs RuleSet, path string) string {
	prefix := map[string]string{"/input": "device_", "/parsers": "parser_", "/alerts": "alert_", "/notifications": "template_"}[path]
	if prefix == "" {
		return ""
	}
	used := map[string]bool{}
	var highest uint64
	consider := func(id string) {
		used[id] = true
		suffix, ok := strings.CutPrefix(id, prefix)
		if !ok || len(suffix) > 18 {
			return
		}
		if n, err := strconv.ParseUint(suffix, 10, 64); err == nil && n > highest {
			highest = n
		}
	}
	switch path {
	case "/input":
		for _, d := range rs.Devices {
			consider(d.ID)
		}
	case "/parsers":
		for _, p := range rs.parserRegistry() {
			consider(p.ID)
		}
	case "/alerts":
		for _, a := range rs.Alerts {
			consider(a.ID)
		}
	case "/notifications":
		for _, t := range templateCatalog(rs) {
			consider(t.ID)
		}
	}
	for n := highest + 1; ; n++ {
		candidate := fmt.Sprintf("%s%04d", prefix, n)
		if !used[candidate] {
			return candidate
		}
	}
}
func updateEntity(rs RuleSet, path string, f url.Values) (RuleSet, error) {
	if f.Get("edit_revision") != revision(rs) {
		return rs, fmt.Errorf("配置已变化，请刷新后重试")
	}
	next, err := decodeRules([]byte(pretty(rs)))
	if err != nil {
		return rs, err
	}
	id := strings.TrimSpace(f.Get("id"))
	orig := f.Get("original")
	if orig != "" && orig != id {
		return rs, fmt.Errorf("不能修改已有 ID")
	}
	del := f.Get("op") == "delete_entity"
	if !del && orig == "" && id == "" {
		id = nextEntityID(rs, path)
	}
	if del && orig == "" {
		return rs, fmt.Errorf("删除需要已有ID")
	}
	if !idRE.MatchString(id) && !(path == "/alerts" && strings.HasPrefix(id, "legacy:") && orig == id && !del) {
		return rs, fmt.Errorf("ID 无效")
	}
	next.SchemaVersion = 2
	get := func(k string) string { return strings.TrimSpace(f.Get(k)) }
	num := func(k string) (int, error) {
		n, e := strconv.Atoi(get(k))
		if e != nil {
			return 0, fmt.Errorf("%s 必须为整数", k)
		}
		return n, nil
	}
	boolean := func(k string) (bool, error) {
		v := get(k)
		if v != "true" && v != "false" {
			return false, fmt.Errorf("无效开关 %s", k)
		}
		return v == "true", nil
	}
	switch path {
	case "/input":
		i := -1
		for j, x := range next.Devices {
			if x.ID == id {
				i = j
			}
		}
		if (orig != "") != (i >= 0) {
			return rs, fmt.Errorf("设备ID重复或不存在")
		}
		if del {
			next.Devices = append(next.Devices[:i], next.Devices[i+1:]...)
			break
		}
		d := Device{ID: id, Name: get("name"), IP: get("ip"), Type: get("type"), Vendor: get("vendor"), Model: get("model"), Group: get("group"), ParserIDs: f["parser_ids"]}
		if i < 0 {
			next.Devices = append(next.Devices, d)
		} else {
			next.Devices[i] = d
		}
	case "/parsers":
		builtin := -1
		for j, a := range next.BuiltinAdapters {
			if a.ID != id {
				continue
			}
			if orig != id || del {
				return rs, fmt.Errorf("内置解析器不可删除或新增")
			}
			builtin = j
			if !f.Has("type") && !f.Has("steps") {
				on, err := boolean("enabled")
				if err != nil {
					return rs, err
				}
				a.Enabled = on
				if id != "system" {
					a.Keyword = get("keyword")
				}
				a.SourceIPs = listText(get("source_ips"))
				next.BuiltinAdapters[j] = a
				return next, nil
			}
		}
		i := -1
		for j, x := range next.Parsers {
			if x.ID == id {
				i = j
			}
		}
		if builtin < 0 && (orig != "") != (i >= 0) {
			return rs, fmt.Errorf("解析器ID重复或不存在")
		}
		if del {
			next.Parsers = append(next.Parsers[:i], next.Parsers[i+1:]...)
			break
		}
		n, e := num("priority")
		if e != nil {
			return rs, e
		}
		on, e := boolean("enabled")
		if e != nil {
			return rs, e
		}
		cs, e := parseConds(get("match"))
		if e != nil {
			return rs, e
		}
		m, e := parseMapping(get("mapping"))
		if e != nil {
			return rs, e
		}
		en, e := parseEnums(get("enums"))
		if e != nil {
			return rs, e
		}
		p := ParserRule{ID: id, Enabled: on, Priority: n, DeviceType: get("device_type"), Type: get("type"), SourceIPs: listText(get("source_ips")), Separator: f.Get("separator"), Assignment: f.Get("assignment"), Pattern: f.Get("pattern"), Match: cs, Mapping: m, Enums: en, Required: listText(get("required_fields"))}
		if f.Has("steps") {
			p.Type = "pipeline"
			p.Steps, e = parseSteps(f.Get("steps"))
			if e != nil {
				return rs, e
			}
		}
		if builtin < 0 {
			if f.Has("fallback_only") {
				p.FallbackOnly, e = boolean("fallback_only")
				if e != nil {
					return rs, e
				}
			} else if i >= 0 {
				p.FallbackOnly = next.Parsers[i].FallbackOnly
			}
			if p.FallbackOnly && onlyMetadata(p) {
				return rs, fmt.Errorf("需要业务字段和有效匹配条件，不能仅依赖 Syslog 元数据")
			}
		}
		if f.Has("parser_info") && get("parser_info") != "" {
			var info parserInfo
			if err := strictDecode(get("parser_info"), &info); err != nil {
				return rs, fmt.Errorf("模板信息错误：%w", err)
			}
			if err := info.validate(); err != nil {
				return rs, err
			}
			p.Info = &info
		} else if !f.Has("parser_info") {
			if builtin >= 0 {
				p.Info = next.BuiltinAdapters[builtin].parserRule().Info
			} else if i >= 0 {
				p.Info = next.Parsers[i].Info
			}
		}
		if err := attachParser(&next, id, f.Get("attach_device")); err != nil {
			return rs, err
		}
		if builtin >= 0 {
			a := &next.BuiltinAdapters[builtin]
			a.Enabled, a.SourceIPs = on, p.SourceIPs
			if id != "system" && f.Has("keyword") {
				a.Keyword = get("keyword")
			}
			p.ID, p.Enabled, p.SourceIPs = "", false, nil
			a.Rule = &p
			return next, nil
		}
		if i < 0 {
			next.Parsers = append(next.Parsers, p)
		} else {
			next.Parsers[i] = p
		}
	case "/notifications":
		if del && (id == "standard_event" || id == "logcat_original") {
			return rs, fmt.Errorf("系统通用模板不可删除")
		}
		i := -1
		for j, x := range next.Templates {
			if x.ID == id {
				i = j
			}
		}
		if (orig != "") != (i >= 0 || id == "standard_event" || id == "logcat_original") {
			return rs, fmt.Errorf("模板ID重复或不存在")
		}
		if del {
			delete(next.TemplateNames, id)
			next.Templates = append(next.Templates[:i], next.Templates[i+1:]...)
			break
		}
		if f.Has("name") {
			if next.TemplateNames == nil {
				next.TemplateNames = map[string]string{}
			}
			next.TemplateNames[id] = get("name")
		}
		t := MessageTemplate{ID: id, Title: f.Get("title"), Content: f.Get("content")}
		if i < 0 {
			next.Templates = append(next.Templates, t)
		} else {
			next.Templates[i] = t
		}
	case "/alerts":
		if strings.HasPrefix(id, "legacy:") {
			for i, p := range next.BuiltinPolicies {
				if "legacy:"+p.ID != id {
					continue
				}
				on, err := boolean("enabled")
				if err != nil {
					return rs, err
				}
				n, err := num("dedup_limit")
				if err != nil {
					return rs, err
				}
				p.DedupLimit = n
				p.TemplateID = get("template_id")
				p.Routes, err = readRoutes(next, f, p.Routes)
				if err != nil {
					return rs, err
				}
				p.ExcludeKeywords = listText(get("exclude_keywords"))
				switch p.ID {
				case "ips":
					p.IPSMin, err = num("ips_min")
				case "skyeye":
					p.SkyLevels = listText(get("sky_levels"))
					p.AllowPartial, err = boolean("allow_partial")
				case "system":
					p.CPU, err = num("cpu")
					if err == nil {
						p.Mem, err = num("mem")
					}
				}
				if err != nil {
					return rs, err
				}
				if explicitRoutes(p.Routes) {
					p.TemplateID = ""
				}
				next.BuiltinPolicies[i] = p
				next.LegacyAlerts[p.ID] = on
				return next, nil
			}
			return rs, fmt.Errorf("内置策略不存在")
		}
		i := -1
		for j, x := range next.Alerts {
			if x.ID == id {
				i = j
			}
		}
		if (orig != "") != (i >= 0) {
			return rs, fmt.Errorf("告警规则ID重复或不存在")
		}
		if del {
			next.Alerts = append(next.Alerts[:i], next.Alerts[i+1:]...)
			break
		}
		n, e := num("dedup_seconds")
		if e != nil {
			return rs, e
		}
		on, e := boolean("enabled")
		if e != nil {
			return rs, e
		}
		cs, e := parseConds(get("conditions"))
		if e != nil {
			return rs, e
		}
		partial := false
		if get("allow_partial") != "" {
			partial, e = boolean("allow_partial")
			if e != nil {
				return rs, e
			}
		}
		a := AlertRule{Name: get("name"), ID: id, AllowPartial: partial, Enabled: on, ParserID: get("parser_id"), DeviceType: get("device_type"), DeviceGroup: get("device_group"), DeviceID: get("device_id"), PolicyID: get("policy_id"), Conditions: cs, TemplateID: get("template_id"), DedupSeconds: n, DedupFields: listText(get("dedup_fields")), LocalFilter: true, ContentOnly: i >= 0 && next.Alerts[i].ContentOnly, ExcludeKeywords: listText(get("exclude_keywords"))}
		if i >= 0 {
			if !f.Has("name") {
				a.Name = next.Alerts[i].Name
			}
			a.Routes = next.Alerts[i].Routes
		}
		a.Routes, err = readRoutes(next, f, a.Routes)
		if err != nil {
			return rs, err
		}
		// An unrelated edit must preserve legacy vendor cards and model inheritance.
		if i >= 0 && len(next.Alerts[i].Routes) == 0 && a.TemplateID == next.Alerts[i].TemplateID && len(a.Routes) == 1 && a.Routes[0] == (Route{ChannelID: "default"}) {
			a.Routes = nil
		}
		if explicitRoutes(a.Routes) {
			a.TemplateID = "standard_event"
		}
		if i < 0 {
			next.Alerts = append(next.Alerts, a)
		} else {
			next.Alerts[i] = a
		}
	default:
		return rs, fmt.Errorf("无效编辑页面")
	}
	return next, nil
}

func parserFields(id string, enabled bool, device, priority, method EditField, sources []string, hint string) []EditField {
	return []EditField{
		editField("id", "解析器 ID", id, "text", "唯一标识，保存后不可修改", true),
		boolChoice("enabled", "状态", enabled), device, priority, method,
		editField("source_ips", "未登记设备来源 IP", lines(sources), "textarea", "每行一个 IP，已登记设备按关联关系匹配。"+hint, false),
	}
}

func keywordField(words []string, contentOnly bool) EditField {
	scope := "事件名称或通知正文"
	if contentOnly {
		scope = "通知正文"
	}
	return editField("exclude_keywords", "排除关键字（可选）", lines(words), "textarea", "每行一个。"+scope+"包含任一关键字时不推送，留空不过滤。", false)
}
