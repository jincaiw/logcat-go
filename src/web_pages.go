package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const versionName = "1.10.0"

type navItem struct{ Path, Title, Hint string }

var navigation = []navItem{
	{"/", "运行总览", "状态与统计"}, {"/input", "设备接入", "设备登记与解析器关联"},
	{"/parsers", "解析管理", "共享解析器与字段映射"}, {"/rules", "样本测试", "解析与告警预览"},
	{"/alerts", "告警管理", "触发条件与通知策略"}, {"/notifications", "通知管理", "推送渠道与通知模板"},
	{"/logs", "日志查看", "原始、服务与错误日志"}, {"/config", "系统设置", "Web、存储与性能"}, {"/account", "账号安全", "管理员凭据"},
}

type fieldSpec struct{ Key, Label, Kind, Hint string }
type formField struct {
	fieldSpec
	Value    string
	Min, Max string
}

var systemSections = []struct {
	Title string
	Specs []fieldSpec
}{
	{"Syslog 监听设置", []fieldSpec{{"udp_ip", "监听 IP（UDP 和 TCP 共用）", "text", "IPv4；0.0.0.0 表示所有接口"}, {"udp_port", "UDP 监听端口", "number", "1–65535；UDP 始终启用"}, {"tcp_enabled", "TCP 监听", "bool", "明文传输，仅限可信网络。支持换行及字节计数分帧"}, {"tcp_port", "TCP 监听端口", "number", "1–65535；可与 UDP 端口相同"}, {"registered_only", "仅解析已登记设备", "bool", "开启后，未登记设备只记录原文和诊断，不触发告警。关闭时允许按现有规则解析。"}}},
	{"时间设置", []fieldSpec{{"timezone", "系统时区", "text", "默认 Asia/Shanghai（北京时间）。支持 IANA 时区，重启后生效。"}}},
	{"Web 服务", []fieldSpec{{"web_addr", "Web 监听地址", "text", "默认 0.0.0.0:8080"}, {"tls_cert", "TLS 证书路径", "text", "留空为 HTTP"}, {"tls_key", "TLS 私钥路径", "text", "与证书同时配置"}}},
	{"日志与存储", []fieldSpec{{"log_dir", "日志保存目录", "text", "填写已有且可写的绝对路径，保存并重启服务后生效"}, {"log_level", "日志等级", "level", "服务日志等级"}, {"log_backup_count", "服务、诊断和通知记录保留 (天)", "number", "1–3650"}, {"raw_retention_days", "接收记录保留 (天)", "number", "0 表示不自动清理"}, {"log_max_bytes", "单个日志文件轮转大小 (字节)", "number", "1024–1073741824"}}},
	{"报文归档", []fieldSpec{
		{"store_original", "保存原始报文", "bool", "保留设备报文原始字节，不添加接收信息"},
		{"store_received", "保存接收记录", "bool", "包含接收时间、来源地址及原文。两种记录至少保留一种"},
		{"original_retention_days", "原始报文保留 (天)", "number", "0–3650；0 为永久。索引保留至最后一份数据过期"},
		{"compress_archives", "压缩归档文件", "bool", "后台压缩已封存的新格式报文和接收记录"},
		{"disk_warn_percent", "剩余空间预警 (%)", "number", "2–99"},
		{"disk_critical_percent", "剩余空间严重不足 (%)", "number", "1–98；必须小于预警值"},
	}},
	{"接收与处理", []fieldSpec{{"buffer_size", "UDP 缓冲大小 (字节)", "number", "65535–16777216"}, {"max_connections", "日志处理并发数", "number", "1–512"}, {"queue_size", "接收队列容量", "number", "1–16384"}}},
}

func systemSettingSpecs() []fieldSpec {
	var specs []fieldSpec
	for _, section := range systemSections {
		specs = append(specs, section.Specs...)
	}
	return specs
}

type configSection struct {
	Title  string
	Fields []formField
}

// Project only saved settings. Rejected form values must never enter this snapshot.
func systemPreview(c Config) string {
	values := configValues(c)
	out := make(map[string]json.RawMessage)
	for _, spec := range configGroups["/config"] {
		if value, ok := values[spec.Key]; ok {
			out[spec.Key] = value
		} else if spec.Key == "log_dir" {
			out[spec.Key] = json.RawMessage(`""`)
		}
	}
	return pretty(out)
}

var configGroups = map[string][]fieldSpec{
	"/notifications": {{"default_channel_disabled", "默认渠道停用", "bool", ""}, {"push_enabled", "真实告警推送", "bool", "确认接收人及接口后再启用"}, {"sendwbg_url", "微聊推送 URL", "text", "HTTP/HTTPS 接口"}, {"notes_ids", "接收人 ID", "list", "每行一个，至少一个"}, {"url_redirect", "消息跳转 URL", "text", "通知消息中的跳转地址"}, {"sendwbg_timeout", "请求超时 (秒)", "number", "1–300"}, {"retry_count", "重试参数", "number", "1–8；保留旧版语义"}},
	"/config":        systemSettingSpecs(),
}

func pretty(v any) string   { b, _ := json.MarshalIndent(v, "", "  "); return string(b) }
func revision(v any) string { b, _ := json.Marshal(v); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func configValues(c Config) map[string]json.RawMessage {
	b, _ := json.Marshal(c)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	return m
}
func fieldsFor(c Config, path string) []formField {
	m := configValues(c)
	out := []formField{}
	for _, f := range configGroups[path] {
		var v string
		switch f.Kind {
		case "list":
			var list []string
			_ = json.Unmarshal(m[f.Key], &list)
			v = strings.Join(list, "\n")
		case "text", "level":
			_ = json.Unmarshal(m[f.Key], &v)
		default:
			v = string(m[f.Key])
		}
		ff := formField{fieldSpec: f, Value: v}
		if f.Kind == "number" {
			// Numeric range is derived from the same documented hint, backend remains authoritative.
			rangeText := strings.SplitN(f.Hint, "；", 2)[0]
			if pair := strings.Split(rangeText, "–"); len(pair) == 2 {
				if _, e := strconv.Atoi(pair[0]); e == nil {
					if _, e := strconv.Atoi(pair[1]); e == nil {
						ff.Min, ff.Max = pair[0], pair[1]
					}
				}
			}
			if f.Key == "raw_retention_days" {
				ff.Min, ff.Max = "0", "3650"
			}
		}
		out = append(out, ff)
	}
	return out
}
func patchConfig(c Config, path string, f url.Values) (Config, error) {
	m := configValues(c)
	specs := configGroups[path]
	if len(specs) == 0 {
		return c, fmt.Errorf("无效配置页面")
	}
	if f.Get("revision") != revision(fieldsFor(c, path)) {
		return c, fmt.Errorf("该页面配置已变化，请核对当前值后重新提交")
	}
	for _, s := range specs {
		vals := f[s.Key]
		if len(vals) != 1 {
			return c, fmt.Errorf("缺失或重复字段 %s", s.Label)
		}
		v := vals[0]
		// Preserve the exact existing value when a browser resubmits it unchanged.
		if s.Kind == "list" {
			var old []string
			_ = json.Unmarshal(m[s.Key], &old)
			if strings.ReplaceAll(v, "\r\n", "\n") == strings.Join(old, "\n") {
				continue
			}
		}
		var x any
		switch s.Kind {
		case "list":
			a := []string{}
			for _, l := range strings.Split(v, "\n") {
				if l = strings.TrimSpace(l); l != "" {
					a = append(a, l)
				}
			}
			if len(a) == 0 { // preserve nil vs empty when unchanged
				var old []string
				_ = json.Unmarshal(m[s.Key], &old)
				if len(old) == 0 {
					continue
				}
			}
			x = a
		case "number":
			n, e := strconv.ParseInt(v, 10, 64)
			if e != nil {
				return c, fmt.Errorf("%s 必须为整数", s.Label)
			}
			x = n
		case "bool":
			if v != "true" && v != "false" {
				return c, fmt.Errorf("无效开关")
			}
			x = v == "true"
		default:
			x = v
		}
		b, _ := json.Marshal(x)
		m[s.Key] = b
	}
	b, _ := json.Marshal(m)
	return parseConfig(b)
}
func rulePart(rs RuleSet, path string) any {
	switch path {
	case "/parsers":
		return rs.Parsers
	case "/alerts":
		return struct {
			Legacy   map[string]bool      `json:"legacy_alerts"`
			Alerts   []AlertRule          `json:"alerts"`
			Policies []BuiltinAlertPolicy `json:"builtin_alert_policies"`
		}{rs.LegacyAlerts, rs.Alerts, rs.BuiltinPolicies}
	case "/notifications":
		return rs.Templates
	}
	return nil
}
func patchRules(rs RuleSet, path, body, rev string) (RuleSet, error) {
	if rev != revision(rulePart(rs, path)) {
		return rs, fmt.Errorf("该规则已变化，请核对当前值后重新提交")
	}
	if !json.Valid([]byte(body)) {
		return rs, fmt.Errorf("JSON 格式无效")
	}
	// Validate the reconstructed complete rule set with the existing strict decoder.
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal([]byte(pretty(rs)), &m)
	switch path {
	case "/parsers":
		m["parsers"] = json.RawMessage(body)
	case "/notifications":
		m["templates"] = json.RawMessage(body)
	case "/alerts":
		_, e := strictObject(body)
		if e != nil {
			return rs, e
		}
		var parts map[string]json.RawMessage
		if e = json.Unmarshal([]byte(body), &parts); e != nil {
			return rs, e
		}
		if len(parts) != 2 || parts["legacy_alerts"] == nil || parts["alerts"] == nil {
			return rs, fmt.Errorf("需要 legacy_alerts 和 alerts 两个字段")
		}
		m["legacy_alerts"] = parts["legacy_alerts"]
		m["alerts"] = parts["alerts"]
	default:
		return rs, fmt.Errorf("无效规则页面")
	}
	b, e := json.Marshal(m)
	if e != nil {
		return rs, e
	}
	return decodeRules(b)
}

// Keep raw counter keys stable for logs and regression tests; UI labels clarify units.
type statItem struct {
	Key, Name, Unit, Hint, Link string
	Value                       uint64
	Capacity                    uint64
	Warn                        bool
}
type statGroup struct {
	Title string
	Items []statItem
}

func dashboardStats(m map[string]uint64, ingestCap, notifyCap int) ([]statItem, []statGroup, []statItem) {
	item := func(key, name, unit, hint, link string, warn bool) statItem {
		var capacity uint64
		switch key {
		case "接收队列积压":
			capacity = uint64(ingestCap)
		case "通知队列积压":
			capacity = uint64(notifyCap)
		}
		return statItem{Capacity: capacity, Key: key, Name: name, Unit: unit, Hint: hint, Link: link, Value: m[key], Warn: warn && m[key] > 0}
	}
	core := []statItem{
		item("Syslog 接收", "Syslog 接收", "条", "UDP 数据报与 TCP 完整报文合计", "", false),
		item("解析成功", "解析成功", "条", "完整生成标准事件的日志（不含部分解析）", "", false),
		item("告警命中", "告警命中", "次", "所有设备的告警规则命中次数（过滤去重前）", "", false),
		item("推送成功", "全部接收人成功", "次", "整条告警的所有接收人均投递成功", "", false),
	}
	core[0].Value = m["UDP 接收"] + m["TCP 接收"]
	rx := statGroup{"接收与解析", []statItem{
		item("UDP 接收", "UDP 接收", "条", "应用层收到的数据报", "", false),
		item("TCP 接收", "TCP 接收", "条", "完整分帧的 TCP 日志", "", false),
		item("TCP 报文异常", "TCP 报文异常", "次", "无效帧或连接异常中断", "", true),
		item("TCP 连接拒绝", "TCP 连接拒绝", "次", "达到 256 个并发连接上限", "", true),
		item("未匹配", "未匹配", "条", "没有匹配启用且来源允许的解析规则；未必是错误", "/logs?kind=unidentified", false),
		item("解析失败", "解析失败", "条", "报文、字段格式或必填字段不符合规则", "/logs?kind=unidentified", true),
		item("匹配冲突", "匹配冲突", "条", "同优先级候选规则冲突；未生成事件", "/logs?kind=unidentified", true),
		item("接收队列积压", "接收队列", "条", "当前等待处理的日志（实时队列长度）", "", false),
		item("队列丢弃", "接收队列丢弃", "条", "应用接收队列满而丢弃；含原文未落盘", "/logs?kind=service", true),
		item("原始日志写入失败", "原始日志写入失败", "次", "文件写入或轮转失败，应检查磁盘与权限", "/logs?kind=error", true),
		item("部分解析", "部分解析", "条", "识别到设备报文截断；仅已完成字段可用，默认不告警", "/logs?kind=unidentified", true),
	}}

	alerts := statGroup{"告警处理", []statItem{
		item("已处理告警", "进入通知处理", "次", "工作线程已开始处理的告警任务（含过滤与未启用）", "", false),
		item("重复告警", "重复抑制", "次", "命中去重窗口或已存在待投递任务，避免重复推送", "", false),
		item("关键字过滤", "关键词过滤", "次", "因排除关键词被跳过的告警", "", false),
		item("推送未启用", "推送关闭跳过", "次", "开关关闭导致未投递；属于正常配置状态", "", false),
		item("去重容量溢出", "去重容量溢出", "次", "去重缓存已满，相关任务仍继续投递", "/logs?kind=service", true),
	}}
	tx := statGroup{"通知投递", []statItem{
		item("部分接收人成功", "部分接收人成功", "次", "一条告警仅部分接收人成功", "/logs?kind=service", true),
		item("推送失败", "全部接收人失败", "次", "一条告警的所有接收人投递失败", "/logs?kind=error", true),
		item("接收人成功", "接收人成功", "人次", "按接收人累计的最终成功次数，包含部分成功", "", false),
		item("接收人失败", "接收人失败", "人次", "按接收人累计的最终失败次数（不含重试次数）", "/logs?kind=error", true),
		item("通知队列积压", "通知队列", "任务", "当前等待通知处理的告警任务", "", false),
		item("通知队列丢弃", "通知队列丢弃", "次", "通知队列满而丢弃；不代表原始日志丢失", "/logs?kind=service", true),
	}}

	// WAF-specific and shutdown counters stay in service logs, not global health metrics.
	groups := []statGroup{rx, alerts, tx}
	exceptions := []statItem{}
	for _, g := range groups {
		for _, v := range g.Items {
			if v.Warn && v.Key != "接收人失败" {
				exceptions = append(exceptions, v)
			}
		}
	}
	return core, groups, exceptions
}

// Clone the active snapshot before editing; failed validation must never mutate it.
func toggleRule(rs RuleSet, path, id, enabled, rev string) (RuleSet, error) {
	part := rulePart(rs, path)
	if path == "/parsers" {
		for _, a := range rs.BuiltinAdapters {
			if a.ID == id {
				part = rs.BuiltinAdapters
				break
			}
		}
	}
	if rev != revision(part) {
		return rs, fmt.Errorf("该规则已变化，请刷新后重试")
	}
	if enabled != "true" && enabled != "false" {
		return rs, fmt.Errorf("无效状态")
	}
	copyRS, err := decodeRules([]byte(pretty(rs)))
	if err != nil {
		return rs, err
	}
	on := enabled == "true"
	switch path {
	case "/parsers":
		for _, p := range copyRS.parserRegistry() {
			if p.ID != id {
				continue
			}
			if p.Builtin {
				copyRS.BuiltinAdapters[p.Index].Enabled = on
			} else {
				copyRS.Parsers[p.Index].Enabled = on
			}
			return copyRS, nil
		}
	case "/alerts":
		if strings.HasPrefix(id, "legacy:") {
			key := strings.TrimPrefix(id, "legacy:")
			if _, ok := copyRS.LegacyAlerts[key]; ok {
				copyRS.LegacyAlerts[key] = on
				return copyRS, nil
			}
		}
		for i := range copyRS.Alerts {
			if copyRS.Alerts[i].ID == id {
				copyRS.Alerts[i].Enabled = on
				return copyRS, nil
			}
		}
	}
	return rs, fmt.Errorf("未找到可切换的规则")
}
