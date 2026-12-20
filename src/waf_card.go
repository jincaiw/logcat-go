package main

import (
	"net"
	"sort"
	"strings"
	"time"
)

func wafTime(s string) string {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.Local().Format(time.DateTime)
	}
	if len(s) == 10 || len(s) == 13 {
		if stamp := safeLineTimestamp(s, len(s) == 13); stamp != "" {
			return wafTime(stamp)
		}
	}
	if t, err := time.Parse(time.DateTime, parseTime(s)); err == nil {
		return t.Format(time.DateTime)
	}
	return ""
}

func wafCard(f map[string]string) string {
	name := f["event_name"]
	switch f["attack_type"] {
	case "info_leak":
		if name == "" || name == "信息泄露" || name == "info_leak" {
			name = "信息泄露攻击"
		}
	case "sqli":
		name = "SQL 注入攻击"
	case "xss":
		name = "跨站脚本攻击"
	}
	if name == "info_leak" {
		name = "信息泄露攻击"
	}
	level := map[string]string{"high": "高危", "medium": "中危", "low": "低危", "info": "信息", "critical": "高危", "严重": "高危"}[strings.ToLower(f["severity"])]
	if level == "" {
		level = fallback(f["severity_label"], f["severity"])
	}
	proto := strings.ToUpper(f["protocol"])
	if proto == "HTTP" || proto == "HTTPS" {
		proto = "TCP"
	}
	endpoint := func(ip, port string) string {
		if ip == "" {
			return "未知"
		}
		if port == "" {
			return ip
		}
		return net.JoinHostPort(ip, port)
	}
	vuln := fallback(f["vuln_type"], fallback(f["rule_id"], f["attack_type"]))
	if f["rule_id"] == "m_response" {
		vuln = "响应敏感信息泄露"
	}
	action := fallback(f["waf_action"], f["action"])
	switch strings.ToLower(action) {
	case "allow", "未阻断", "放行":
		action = "放行（仅告警）"
	case "block", "deny", "blocked", "已阻断":
		action = "阻断"
	case "detect", "log", "alert", "monitor":
		action = "仅告警"
	default:
		if action != "阻断" && action != "仅告警" {
			action = "未知"
		}
	}
	req := strings.TrimSpace(strings.ToUpper(f["method"]) + " " + sanitize("uri", f["uri"]))
	return strings.Join([]string{
		"事件名称：" + fallback(name, "WAF 安全事件"),
		"危险等级：" + fallback(level, "未知"),
		"告警时间：" + fallback(wafTime(f["event_time"]), "未知"),
		"协议：" + fallback(proto, "未知"),
		"源地址：" + endpoint(f["src_ip"], f["src_port"]),
		"目的地址：" + endpoint(f["dst_ip"], f["dst_port"]),
		"请求：" + fallback(req, "未知"),
		"漏洞类型：" + fallback(vuln, "未知"),
		"响应状态码：" + fallback(f["http_status"], "未知"),
		"处置动作：" + action,
	}, "\n")
}

func wafCards(events []*Event) string {
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i].Fields, events[j].Fields
		if wafTime(a["event_time"]) == wafTime(b["event_time"]) {
			return a["data_quality"] == "complete" && b["data_quality"] != "complete"
		}
		return wafTime(a["event_time"]) < wafTime(b["event_time"])
	})
	seen := map[string]bool{}
	var cards []string
	for _, ev := range events {
		id := ev.Fields["event_id"]
		if id != "" && seen[id] {
			continue
		}
		seen[id] = true
		cards = append(cards, wafCard(ev.Fields))
	}
	return strings.Join(cards, "\n\n")
}
