package main

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Alert struct{ Title, Event, SIP, DIP, Content string }

var prefix = regexp.MustCompile(`^<\d{1,3}>\s*`)
var eventRE = regexp.MustCompile(`^[:：\s]*\[([^\]]*)\]\s*(.*)$`)
var digits = regexp.MustCompile(`^[0-9]+$`)

func kv(s string) map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split(prefix.ReplaceAllString(strings.TrimSpace(s), ""), ";") {
		k, v, ok := strings.Cut(p, "=")
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}
func field(m map[string]string, k string) string {
	v := strings.TrimSpace(m[k])
	switch strings.ToLower(v) {
	case "null", "none", "-":
		return ""
	}
	return v
}
func fallback(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
func txt(v any, d string) string {
	if v == nil {
		return d
	}
	return fallback(strings.TrimSpace(fmt.Sprint(v)), d)
}
func clean(s, d string) string {
	for _, p := range []string{"攻击行为:", "攻击行为：", "威胁行为:", "威胁行为："} {
		if strings.HasPrefix(s, p) {
			s = strings.TrimSpace(strings.TrimPrefix(s, p))
			break
		}
	}
	for _, p := range []string{" - ", "——"} {
		if a, _, ok := strings.Cut(s, p); ok {
			s = strings.TrimSpace(a)
			break
		}
	}
	return fallback(s, d)
}
func addr(ip, p string) string {
	if p != "" && p != "0" {
		return ip + ":" + p
	}
	return ip
}
func common(e, l, t, p, s, d string) []string {
	return []string{"事件名称: " + e, "危险等级: " + l, "告警时间: " + t, "协议: " + p, "源地址: " + s, "目的地址: " + d}
}
func alert(t, e, s, d string, l []string) *Alert { return &Alert{t, e, s, d, strings.Join(l, "\n")} }
func parseTime(s string) string {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999", "2006-01-02"} {
		if t, e := time.Parse(layout, s); e == nil {
			if layout == time.RFC3339Nano {
				t = t.Local()
			}
			return t.Format(time.DateTime)
		}
	}
	return s
}
func duplicateLegacyIPS(s string) bool {
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ";") {
		k, _, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		if !ok {
			continue
		}
		switch k {
		case "event", "src_addr", "dst_addr", "src_port", "dst_port", "danger_degree", "device_type", "time", "proto", "last_count", "manufacturers":
			if seen[k] {
				return true
			}
			seen[k] = true
		}
	}
	return false
}
func ipsFields(m map[string]string) map[string]string {
	e, sip, dip := field(m, "event"), field(m, "src_addr"), field(m, "dst_addr")
	if e == "" || !validStandard("src_ip", sip) || !validStandard("dst_ip", dip) {
		return nil
	}
	for _, k := range []string{"src_port", "dst_port"} {
		if v := field(m, k); v != "" && !validStandard(k, v) {
			return nil
		}
	}
	e = clean(e, "未知事件")
	id := ""
	if a := eventRE.FindStringSubmatch(e); a != nil {
		if digits.MatchString(a[1]) {
			id = a[1]
		}
		e = fallback(a[2], a[1])
	}
	return map[string]string{"event_name": e, "rule_id": id, "src_ip": sip, "dst_ip": dip, "src_port": field(m, "src_port"), "dst_port": field(m, "dst_port"), "severity": field(m, "danger_degree"), "event_time": field(m, "time"), "protocol": field(m, "proto"), "count": field(m, "last_count"), "vendor": field(m, "manufacturers"), "device_type": field(m, "device_type")}
}
func number(s string) float64 {
	v, e := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "%")), 64)
	if e != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}
func systemFields(m map[string]string) map[string]string {
	f := map[string]string{"device_type": m["device_type"], "vendor": m["manufacturers"], "event_time": m["date"], "event_name": "系统监控"}
	if v, ok := metric(m["cpu_ratio"], false); ok {
		f["cpu_percent"] = strconv.Itoa(int(v))
	}
	if v, ok := metric(m["mem_heart_log"], true); ok {
		f["memory_percent"] = strconv.FormatFloat(v, 'f', -1, 64)
	}
	if f["cpu_percent"] == "" && f["memory_percent"] == "" {
		return nil
	}
	return f
}
func metric(s string, memory bool) (float64, bool) {
	s = strings.TrimSpace(s)
	if memory {
		if a, b, ok := strings.Cut(s, "/"); ok {
			u, e := strconv.ParseFloat(a, 64)
			t, f := strconv.ParseFloat(b, 64)
			if e != nil || f != nil || t <= 0 || u < 0 || u > t {
				return 0, false
			}
			s = strconv.FormatFloat(math.Round(u/t*10000)/100, 'f', -1, 64)
		}
	}
	v, e := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "%")), 64)
	return v, e == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 100
}
func legacyAlert(ev Event, c Config) *Alert {
	f := ev.Fields
	g := func(k, d string) string { return fallback(f[k], d) }
	switch ev.ParserID {
	case "skyeye":
		if f["event_kind"] != "" && f["event_kind"] != "attack" {
			return nil
		}
		e, l := f["event_name"], g("severity", "未知")
		if len(c.SkyLevels) > 0 {
			ok := false
			for _, a := range c.SkyLevels {
				if strings.EqualFold(strings.TrimSpace(a), l) || ((a == "严重" || a == "危急") && (l == "严重" || l == "危急")) {
					ok = true
				}
			}
			if !ok {
				return nil
			}
		}
		sip, dip := g("src_ip", "未知源IP"), g("dst_ip", "未知目的IP")
		lines := skyLines(f)
		return alert("SkyEye告警["+l+"]: "+e, e, sip, dip, lines)
	case "ips":
		if f["event_kind"] != "" && f["event_kind"] != "attack" {
			return nil
		}
		degree := f["severity"]
		n, err := strconv.Atoi(degree)
		if err != nil || !digits.MatchString(degree) || n < c.IPSMin || n > 4 {
			return nil
		}
		l := fallback(map[string]string{"1": "低危", "2": "中危", "3": "高危", "4": "严重"}[degree], "未知")
		e := f["event_name"]
		name := e
		if f["rule_id"] != "" {
			name += " (规则ID: " + f["rule_id"] + ")"
		}
		sip, dip := f["src_ip"], f["dst_ip"]
		lines := common(name, l+"("+degree+")", eventDisplayTime(g("event_time", "未知时间")), g("protocol", "未知"), addr(sip, f["src_port"]), addr(dip, f["dst_port"]))
		lines = append(lines, "触发次数: "+g("count", "1"))
		if f["break_flag"] != "" {
			lines = append(lines, "处置: 未确认（设备标志 "+f["break_flag"]+"）")
		}
		if ev.DeviceIP != "" {
			lines = append(lines, "日志来源: "+ev.DeviceIP)
		}
		if d := strings.TrimSpace(f["vendor"] + " " + f["device_type"]); d != "" {
			lines = append(lines, "设备: "+d)
		}
		return alert("IPS告警["+l+"]: "+e, e, sip, dip, lines)
	case "system":
		cpu, mm := number(f["cpu_percent"]), number(f["memory_percent"])

		var typ, val string
		var th int
		if f["cpu_percent"] != "" && cpu >= float64(c.CPU) {
			typ = "CPU"
			val = strconv.Itoa(int(cpu)) + "%"
			th = c.CPU
		} else if f["memory_percent"] != "" && mm >= float64(c.Mem) {
			typ = "内存"
			val = strconv.FormatFloat(mm, 'f', -1, 64)
			if !strings.Contains(val, ".") {
				val += ".0"
			}
			val += "%"
			th = c.Mem
		} else {
			return nil
		}
		return alert("系统监控告警: "+typ+"使用率 "+val, typ+"使用率过高: "+val, "系统监控", "本地设备", []string{"设备类型: " + g("device_type", "未知"), "厂商: " + g("vendor", "未知"), typ + "使用率: " + val, fmt.Sprintf("告警阈值: %d%%", th), "监控时间: " + eventDisplayTime(g("event_time", "未知"))})
	}
	return nil
}
func parse(s string, c Config) *Alert {
	e, _ := legacyEvent(s, c)
	if e == nil {
		return nil
	}
	return legacyAlert(*e, c)
}
