package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// parseSkyPrefix collects only fully decoded root fields; nested objects are
// independently checked for duplicate keys. Ordinary malformed JSON fails.
func parseSkyPrefixObject(body string, root bool) (map[string]any, bool) {
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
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
		start := d.InputOffset()
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil {
			if root && key == "_origin" && errors.Is(err, io.ErrUnexpectedEOF) {
				tail := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body[start:]), ":"))
				if strings.HasPrefix(tail, "{") {
					origin, ok := parseSkyPrefixObject(tail, false)
					if !ok {
						return nil, false
					}
					m[key] = origin
				}
			}
			return m, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		}
		// Use strictObject for both scalar values and nested duplicate validation.
		v, err := strictObject("{\"v\":" + string(raw) + "}")
		if err != nil {
			return nil, false
		}
		// A number ending exactly at the cut may still have more digits.
		if _, number := v["v"].(json.Number); number && int(d.InputOffset()) == len(body) {
			return m, true
		}
		m[key] = v["v"]
		if int(d.InputOffset()) == len(body) {
			return m, true
		}
	}
	_, err = d.Token()
	return m, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func vendorSky(s, keyword string) (*Event, string, bool) {
	parts := strings.SplitN(s, "|!", 4)
	if len(parts) != 4 || keyword == "" {
		return nil, "", false
	}
	header := strings.ToLower(parts[0])
	if !strings.Contains(header, strings.ToLower(keyword)) && !(strings.EqualFold(keyword, "skyeye") && strings.Contains(header, "syslogclient[")) {
		return nil, "", false
	}
	if strings.TrimSpace(parts[2]) != "alarm" {
		return nil, "unmatched", true
	}
	if net.ParseIP(strings.TrimSpace(parts[1])) == nil {
		return nil, "failed", true
	}
	body := strings.TrimSpace(parts[3])
	m, err := strictObject(body)
	status := "parsed"
	if err != nil {
		if (len(s) < 2000 || len(s) > 2100) && len(body) != 2048 {
			return nil, "failed", true
		}
		var ok bool
		m, ok = parseSkyPrefixObject(body, true)
		if !ok {
			return nil, "failed", true
		}
		status = "partial"
	}
	return skyObject(m, status)
}
func skyObject(m map[string]any, status string) (*Event, string, bool) {
	quality := "complete"
	if status == "partial" {
		quality = status
	}
	o, _ := m["_origin"].(map[string]any)
	get := func(obj map[string]any, keys ...string) string {
		for _, k := range keys {
			switch v := obj[k].(type) {
			case string:
				if x := strings.TrimSpace(v); x != "" {
					return strings.NewReplacer("\r", " ", "\n", " ").Replace(x)
				}
			case json.Number:
				return v.String()
			}
		}
		return ""
	}
	f := map[string]string{"device_type": "SkyEye", "event_kind": "attack", "event_subtype": "alarm", "data_quality": quality,
		"event_name": fallback(get(o, "rule_name", "vuln_name", "rule_desc"), "未知攻击"),
		"severity":   get(m, "hazard_rating"), "protocol": strings.ToUpper(get(o, "proto")),
		"src_ip": get(o, "sip"), "src_port": get(o, "sport"), "dst_ip": get(o, "dip"), "dst_port": get(o, "dport"),
		"attack_type": get(m, "attack_type", "type"), "vuln_type": fallback(get(m, "vuln_type"), get(o, "vuln_type")), "host_state": get(m, "host_state"),
		"rule_id": get(o, "rule_id"), "result": get(o, "attack_result"), "uri": get(o, "uri"), "count": get(m, "count", "access_times", "response_count")}
	f["severity_rank"] = map[string]string{"低危": "1", "中危": "2", "高危": "3", "严重": "4", "危急": "4"}[f["severity"]]
	when := get(m, "access_time")
	first := when == ""
	if first {
		when = get(m, "first_access_time")
	}
	if n, e := strconv.ParseInt(when, 10, 64); e == nil && (len(when) == 10 || len(when) == 13) {
		if len(when) == 10 {
			n *= 1000
		}
		when = time.UnixMilli(n).Format(time.DateTime)
	}
	if t, e := time.Parse(time.DateTime, parseTime(when)); e == nil {
		f["event_time"] = t.Format(time.DateTime)
		if first {
			f["event_time"] += "（首次访问）"
		}
	}
	if f["protocol"] == "" && (get(m, "is_web_attack") == "1" || get(o, "is_web_attack") == "1" || f["uri"] != "") {
		f["protocol"] = "TCP"
	}
	for _, key := range []string{"rsp_status", "hit_field", "hit_start", "hit_end", "dst_asset_name", "dip_asset_name", "dst_asset_group", "dip_asset_group", "dst_owner", "dip_owner", "asset_name", "asset_group", "asset_owner"} {
		f[key] = fallback(get(o, key), get(m, key))
	}
	return &Event{ParserID: "skyeye", Fields: f}, status, true
}

func skyLines(f map[string]string) []string {
	endpoint := func(ip, port string) string {
		if ip == "" {
			return "未知"
		}
		if port == "" {
			return ip
		}
		return net.JoinHostPort(ip, port)
	}
	src := endpoint(f["src_ip"], f["src_port"])
	if net.ParseIP(f["src_ip"]).IsPrivate() {
		src += "（内网）"
	}
	dst := endpoint(f["dst_ip"], f["dst_port"])
	asset := "资产：未知"
	for _, k := range []string{"dst_asset_name", "dip_asset_name", "dst_asset_group", "dip_asset_group", "dst_owner", "dip_owner", "asset_name", "asset_group", "asset_owner"} {
		if v := f[k]; v != "" && v != "未知" && v != "-" {
			asset = v
			break
		}
	}
	req := fallback(f["uri"], "无 URI 信息")
	if f["uri"] != "" {
		var parts []string
		if v := f["rsp_status"]; v != "" {
			parts = append(parts, "响应 "+v)
		}
		hit := f["hit_field"]
		if f["hit_start"] != "" && f["hit_end"] != "" {
			hit = strings.TrimSpace(hit + " " + f["hit_start"] + "-" + f["hit_end"])
		}
		if hit != "" {
			parts = append(parts, "命中 "+hit)
		}
		if len(parts) > 0 {
			req += "（" + strings.Join(parts, "，") + "）"
		}
	}
	return []string{"事件名称：" + fallback(f["event_name"], "未知攻击"), "危险等级：" + fallback(f["severity"], "未知"), "告警时间：" + fallback(f["event_time"], "未知"), "协议：" + fallback(f["protocol"], "未知协议"), "源地址：" + src, "目的地址：" + dst + "（" + asset + "）", "请求：" + req, "攻击类型：" + fallback(f["attack_type"], "未知攻击类型"), "漏洞类型：" + fallback(f["vuln_type"], "未知漏洞类型"), "主机状态：" + fallback(f["host_state"], "未知")}
}

func ipsOther(m map[string]string, trustedAudit bool) (*Event, string, bool) {
	if strings.EqualFold(m["device_type"], "ips") && m["toimsg_type"] != "" && m["msgtype"] != "" && m["msg"] != "" {
		return &Event{ParserID: "ips", Fields: map[string]string{"device_type": "IPS", "event_kind": "monitor", "event_subtype": "operation", "event_name": "设备运行事件", "event_time": m["time"], "severity": m["level"], "data_quality": "complete"}}, "parsed", true
	}
	if trustedAudit && m["log_type"] == "2" && m["loginip"] != "" && m["user"] != "" && m["msg"] != "" && m["time"] != "" {
		f := map[string]string{"device_type": "IPS", "event_kind": "audit", "event_subtype": "audit", "event_name": "设备审计事件", "event_time": m["time"], "data_quality": "complete"}
		if ip := canonicalIP(m["loginip"]); ip != "" {
			f["src_ip"] = ip
		}
		return &Event{ParserID: "ips", Fields: f}, "parsed", true
	}
	return nil, "", false
}
