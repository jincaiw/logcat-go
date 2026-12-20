package main

import (
	"fmt"
	"strings"
	"time"
)

type stepTrace struct {
	Op, Status string
	Fields     []string
}

func shortField(v string) string {
	if len(v) <= 96 {
		return v
	}
	return strings.ToValidUTF8(v[:96], "") + "…"
}

func sampleLines(s string) ([]string, error) {
	if len(s) > 256<<10 {
		return nil, fmt.Errorf("样本总计超过 256 KiB")
	}
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) > 65507 {
			return nil, fmt.Errorf("单条样本超过 65507 字节")
		}
		if len(out) >= 32 {
			return nil, fmt.Errorf("每次最多测试 32 条样本")
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("请先提供样本，每行一条")
	}
	return out, nil
}

var fieldAliases = map[string][]string{
	"src_ip":     {"src", "sip", "srcip", "source_ip", "source.ip", "client_ip", "client.ip", "src_addr", "src.ip", "sourceaddress", "src_address", "source_address", "clientip", "remote_addr", "源ip"},
	"dst_ip":     {"dst", "dip", "dstip", "destination_ip", "destination.ip", "server_ip", "server.ip", "dst_addr", "dst.ip", "dest_ip", "destinationaddress", "dst_address", "serverip", "目的ip"},
	"src_port":   {"sport", "spt", "srcport", "client_port", "source.port"},
	"dst_port":   {"dport", "dpt", "dstport", "server_port", "destination.port"},
	"event_name": {"attack_name", "event", "rule_name", "cef.name", "name", "attack_type", "title", "msg", "message", "leef.event_id", "signature", "alert_name", "threat_name", "vuln_name", "事件名称"},
	"event_id":   {"leef.event_id", "cef.event_id", "cef.signature_id", "alert_id"},
	"event_kind": {"log_type", "kind", "category", "event_type"},
	"severity":   {"level", "risk", "risk_level", "cef.severity", "sev", "hazard_rating", "danger_degree", "risklevel", "threat_level", "rsp_risk_level", "req_risk_level", "危险等级"},
	"protocol":   {"proto", "transport", "scheme"},
	"event_time": {"timestamp", "time", "datetime", "first_access_time", "access_time", "@syslog.timestamp"},
	"host":       {"domain", "hostname"}, "uri": {"url_path", "request_uri", "path", "url"},
	"action":  {"act", "disposition", "verdict", "处置"},
	"rule_id": {"signature_id", "ruleid", "rsp_rule_id", "req_rule_id"},
	"count":   {"last_count", "access_times", "response_count"}, "vendor": {"manufacturers", "cef.vendor"}, "http_status": {"status_code"}, "attack_type": {"rsp_attack_type", "req_attack_type"}, "break_flag": {"breaking_sighn"}, "request_action": {"req_action"},
}

func recommend(keys []string) map[string]string {
	m := map[string]string{}
	for _, target := range sortedKeys(allowedFields) {
		if !mappable(target) {
			continue
		}
		best := 1000
		for i, alias := range append([]string{target}, fieldAliases[target]...) {
			for _, key := range keys {
				if len(key) > 128 || strings.ContainsAny(key, "\r\n") || strings.TrimSpace(key) != key {
					continue
				}
				k := strings.ToLower(key)
				rank := i
				if k != alias {
					if strings.HasPrefix(k, "@") || !strings.HasSuffix(k, "."+alias) {
						continue
					}
					rank += 100
				}
				if rank < best {
					best = rank
					m[target] = key
				}
			}
		}
	}
	return m
}

type trialRow struct {
	Filtered                     bool
	Quality                      string
	Status, Auto, Winner, Reason string
	Trace                        []stepTrace
	Missing, Invalid             []string
	Fields                       map[string]string
}

func (e *Engine) lookupParser(id string) *compiledParser {
	if cp := e.builtinRules[id]; cp != nil {
		return cp
	}
	for i := range e.parsers {
		if e.parsers[i].ID == id {
			return &e.parsers[i]
		}
	}
	return nil
}

// A direct trial ignores scope and enablement. Routing is evaluated separately.
func (e *Engine) trial(cp *compiledParser, line, ip string) trialRow {
	row := trialRow{Status: "failed"}
	packet := Packet{line, ip, time.Now()}
	env, err := decodeEnvelope(line)
	d, registered := e.devices[ip]
	if err != nil {
		if cp.ID == "ips" && cp.profile == "ips" && registered && has(d.ParserIDs, "ips") && strings.HasPrefix(strings.TrimSpace(line), "<255>") {
			if ev, _, ok := ipsOther(kv(line), true); ok && ev.Fields["event_kind"] == "audit" {
				env = envelope{Format: "ips_audit", Body: prefix.ReplaceAllString(strings.TrimSpace(line), "")}
				err = nil
			}
		}
		if err != nil {
			row.Reason = err.Error()
			return row
		}
	}
	m, st := cp.traceSteps(line, env, registered, &row.Trace)
	row.Status = st
	if m == nil {
		if len(row.Trace) == 0 {
			row.Reason = "补充模式跳过已知厂商报文或截断片段"
		} else {
			row.Reason = fmt.Sprintf("步骤 %d 未通过", len(row.Trace))
		}
		return row
	}
	for _, c := range cp.Match {
		if !matches(m, []Condition{c}) {
			row.Status = "unmatched"
			row.Reason = "匹配条件未满足 · " + c.Field
			return row
		}
	}
	for _, k := range sortedKeys(cp.Mapping) {
		v := m[cp.Mapping[k]]
		if v == "" {
			row.Missing = append(row.Missing, k)
			continue
		}
		if enum, ok := cp.Enums[k]; ok {
			v = enum[v]
		}
		if v == "" || !validStandard(k, sanitize(k, v)) {
			row.Invalid = append(row.Invalid, k)
		}
	}
	ev, status := e.mapParser(packet, ip, cp, m, st)
	row.Status = status
	if ev == nil {
		row.Reason = "必填字段缺失或无效 · " + strings.Join(cp.Required, ", ")
		return row
	}
	row.Fields = ev.Fields
	return row
}

// Use the same automatic match for both the result row and the impact report.
func trialBatch(active, e *Engine, id, ip string, lines []string) ([]trialRow, impactReport, error) {
	ip = canonicalIP(ip)
	if ip == "" {
		return nil, impactReport{}, fmt.Errorf("请输入有效测试来源 IP")
	}
	cp := e.lookupParser(id)
	if cp == nil {
		return nil, impactReport{}, fmt.Errorf("未找到草稿")
	}
	impact := compareImpact(active, e, ip, lines)
	rows := make([]trialRow, len(lines))
	for i, line := range lines {
		row := e.trial(cp, line, ip)
		row.Auto, row.Winner = impact.Rows[i].After, impact.Rows[i].NewID
		if id == "skyeye" && row.Status == "unmatched" {
			row.Filtered = inspectSample(line).kind == "策略过滤"
		}
		assessQuality(&row, line, cp)
		rows[i] = row
	}
	return rows, impact, nil
}
