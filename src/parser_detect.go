package main

import (
	"fmt"
	"regexp"
	"strings"
)

type suggestion struct {
	Match                []Condition
	Step                 ParseStep
	Steps                []ParseStep
	Format, Body, Device string
	Matched, Total       int
	Missed               []int
	Keys                 []string
	Values, Mapping      map[string]string
	Enums                map[string]map[string]string
	Groups               []sampleGroup
}
type sampleGroup struct {
	Name, Category, Parser, Note string
	Rows                         []int
	Enabled                      bool
	Proposal                     *suggestion
}
type sampleShape struct {
	id, kind, note string
	steps          []ParseStep
	values         map[string]string
}

func knownShape(raw string, env envelope, bad bool) sampleShape {
	if bad {
		if strings.HasPrefix(strings.TrimSpace(raw), "<255>") {
			if ev, _, ok := ipsOther(kv(raw), true); ok && ev.Fields["event_kind"] == "audit" {
				return sampleShape{id: "ips", kind: "审计", note: "PRI 255 仅限已登记且已关联 IPS 的设备。"}
			}
		}
		return sampleShape{note: "报文头无效，无法推荐。"}
	}
	if safeLineTagged(env, "safeline_event") {
		kind, note := "访问", "雷池按请求和响应分别识别风险与处置。"
		if strings.HasPrefix(env.Body, `"sync_safeline_detect_log"`) {
			kind, note = "固定字段", "版本 42 报文，按部分解析校验。"
		} else if env.Body == "Connectivity test requested." {
			kind = "运行"
		} else if ev, st, _ := vendorSafeLine(raw, env, "safeline_event"); ev == nil || st == "partial" {
			kind, note = "截断或异常", "仅提取已完成字段，不能确认时按失败处理。"
		} else if ev.Fields["event_kind"] == "attack" {
			kind = "攻击"
		}
		return sampleShape{id: safeLineID, kind: kind, note: note}
	}
	if strings.EqualFold(env.Fields["@syslog.app_name"], "SyslogClient") || strings.Contains(strings.ToLower(strings.SplitN(raw, "|!", 2)[0]), "skyeye") {
		parts := strings.SplitN(env.Body, "|!", 4)
		if len(parts) == 4 {
			kind, note := "策略过滤", "非 alarm 类别，现有天眼策略不产生安全事件。"
			if strings.TrimSpace(parts[2]) == "alarm" {
				kind, note = "攻击", "按 |! 切分，提取 _origin。截断报文保留部分解析状态。"
			}
			return sampleShape{id: "skyeye", kind: kind, note: note}
		}
	}
	if strings.Contains(env.Body, "device_type=") {
		m := kv(env.Body)
		if strings.EqualFold(m["device_type"], "IPS") {
			if m["event"] != "" || m["pkt_data"] != "" {
				return sampleShape{id: "ips", kind: "攻击", note: "拆分事件编号与名称，使用 danger_degree、last_count 和阻断标记。"}
			}
			if m["toimsg_type"] != "" && m["msgtype"] != "" {
				return sampleShape{id: "ips", kind: "运行", note: "按设备运行事件处理。"}
			}
		}
	}
	return sampleShape{}
}

var kvName = regexp.MustCompile(`^[\p{L}_][\p{L}\p{N}_.-]{0,63}$`)
var httpFragment = regexp.MustCompile(`(?i)(?:^|[\s;])(?:set-cookie|cookie|authorization|content-type|user-agent)\s*:|(?:^|;\s*)(?:httponly|samesite|secure|expires|max-age)(?:[=;]|$)|^HTTP/\d|^(?:get|post|put|head|delete|patch|options)\s+/`)

// Reject embedded fragments even when they contain valid-looking fields.
func structuredKV(body, sep, assign string) map[string]string {
	if !strings.Contains(body, sep) || !strings.Contains(body, assign) {
		return nil
	}
	m := quotedKV(body, sep, assign)
	if len(m) < 2 {
		return nil
	}
	useful := 0
	cookie, business := false, false
	for k, v := range m {
		if !kvName.MatchString(k) {
			return nil
		}
		switch strings.ToLower(k) {
		case "path", "domain", "sid", "session", "sessionid", "jsessionid", "phpsessid", "cookie":
			cookie = true
		case "event", "name", "attack_name", "src", "dst", "src_ip", "dst_ip", "srcip", "dstip", "event_name", "client_ip", "method", "host", "action", "status", "level":
			business = true
		}
		if v != "" {
			useful++
		}
	}
	if useful == 0 || cookie && !business {
		return nil
	}
	return m
}
func extractObject(body string) map[string]string {
	return extract(compiledParser{ParserRule: ParserRule{Type: "json"}}, envelope{Body: body, Format: "raw"})
}
func inferSteps(body string) ([]ParseStep, map[string]string) {
	body = strings.TrimSpace(body)
	if body == "" || strings.HasSuffix(body, "…") {
		return nil, nil
	}
	for _, op := range []string{"cef", "leef"} {
		if strings.HasPrefix(body, strings.ToUpper(op)+":") {
			return []ParseStep{{Op: op}}, extract(compiledParser{ParserRule: ParserRule{Type: op}}, envelope{Body: body, Format: "raw"})
		}
	}
	if strings.HasPrefix(body, "{") {
		return []ParseStep{{Op: "json"}}, extractObject(body)
	}
	if strings.HasPrefix(body, "[") || strings.HasPrefix(body, "\"") {
		return nil, nil
	}
	if pos := strings.IndexByte(body, '{'); pos > 0 {
		prefix := strings.TrimRight(body[:pos], " \t")
		for _, sep := range []string{"|!", "||", "|", "\t", ";", ",", "#"} {
			if !strings.HasSuffix(prefix, sep) && !(sep == "\t" && strings.HasSuffix(body[:pos], sep)) {
				continue
			}
			n := strings.Count(body[:pos], sep)
			if n > 30 {
				continue
			}
			keys := []string{}
			for i := 1; i <= n; i++ {
				keys = append(keys, fmt.Sprintf("prefix_%d", i))
			}
			keys = append(keys, "payload")
			fields := extractObject(body[pos:])
			if fields == nil {
				return nil, nil
			}
			for i, v := range strings.SplitN(body, sep, n+1)[:n] {
				if _, dup := fields[keys[i]]; dup {
					return nil, nil
				}
				fields[keys[i]] = strings.TrimSpace(v)
			}
			return []ParseStep{{Op: "split", Arg: sep, Output: strings.Join(keys, ",")}, {Op: "json", Input: "payload"}}, fields
		}
		return nil, nil
	}
	var best map[string]string
	var steps []ParseStep
	if httpFragment.MatchString(body) {
		return nil, nil
	}
	for _, sep := range []string{";", " ", ",", "\t", "|", "&"} {
		for _, assign := range []string{"=", ":"} {
			m := structuredKV(body, sep, assign)
			if len(m) <= len(best) {
				continue
			}
			op := "kv"
			if strings.ContainsAny(body, "\"'") {
				op = "kv_quoted"
			}
			best = m
			steps = []ParseStep{{Op: op, Arg: sep, Extra: assign}}
		}
	}
	return steps, best
}

var kindAliases = map[string]string{"attack": "attack", "alarm": "attack", "intrusion": "attack", "攻击": "attack", "access": "access", "访问": "access", "monitor": "monitor", "operation": "monitor", "运行": "monitor", "audit": "audit", "审计": "audit", "fault": "fault", "故障": "fault"}
var enumHints = map[string]map[string]string{
	"severity_rank": {"low": "1", "medium": "2", "high": "3", "critical": "4", "低危": "1", "中危": "2", "高危": "3", "严重": "4", "危急": "4", "1": "1", "2": "2", "3": "3", "4": "4"},
	"action":        {"block": "已阻断", "deny": "已阻断", "blocked": "已阻断", "drop": "已阻断", "allow": "已放行", "accept": "已放行", "detect": "仅检测", "pass": "已放行"},
	"event_kind":    kindAliases,
}

func hintEnums(m map[string]string, rows []map[string]string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for key, dict := range enumHints {
		k := m[key]
		if key == "severity_rank" && k == "" {
			k = m["severity"]
		}
		if k == "" {
			continue
		}
		items := map[string]string{}
		for _, r := range rows {
			v := r[k]
			if v == "" {
				continue
			}
			to := dict[strings.ToLower(v)]
			if to == "" {
				items = nil
				break
			}
			items[v] = to
		}
		if len(items) > 0 {
			for a, b := range dict {
				items[a] = b
				items[strings.ToUpper(a)] = b
			}
			out[key] = items
		}
	}
	return out
}

var categoryKeys = []string{"event_kind", "log_type", "kind", "category", "type", "event_type"}

func groupMatch(rows []map[string]string) []Condition {
	for _, key := range categoryKeys {
		value := rows[0][key]
		if kindAliases[strings.ToLower(value)] == "" {
			continue
		}
		stable := true
		for _, row := range rows[1:] {
			if row[key] != value {
				stable = false
				break
			}
		}
		if stable {
			return []Condition{{key, "eq", value}}
		}
	}
	return nil
}
func inspectSample(raw string) sampleShape {
	env, err := decodeEnvelope(raw)
	known := knownShape(raw, env, err != nil)
	if known.id != "" || known.note != "" {
		return known
	}
	steps, values := inferSteps(env.Body)
	if len(values) == 0 {
		return sampleShape{kind: "未识别", note: "未找到可靠结构。请检查截断、HTTP 片段或手动标记文本。"}
	}
	for depth := 0; depth < 3; depth++ {
		added := false
		for _, key := range []string{"payload", "message", "data", "detail", "body", "log"} {
			text := strings.TrimSpace(values[key])
			if !strings.HasPrefix(text, "{") {
				continue
			}
			nested := extractObject(text)
			if len(nested) == 0 || len(nested)+len(values) > 500 {
				continue
			}
			for k, v := range nested {
				values[k] = v
			}
			steps = append(steps, ParseStep{Op: "json", Input: key})
			if values[key] == text {
				delete(values, key)
			}
			added = true
			break
		}
		if !added {
			break
		}
	}
	category := "通用"
	for _, key := range categoryKeys {
		if kind := kindAliases[strings.ToLower(values[key])]; kind != "" {
			category = map[string]string{"attack": "攻击", "access": "访问", "monitor": "运行", "audit": "审计", "fault": "故障"}[kind]
			break
		}
	}
	for k, v := range env.Fields {
		values[k] = v
	}
	return sampleShape{kind: category, steps: steps, values: values}
}

func detectFormat(lines []string) suggestion { return (*Engine)(nil).suggest(lines) }
func (e *Engine) suggest(lines []string) suggestion {
	result := suggestion{Total: len(lines)}
	groups := map[string]int{}
	values := map[int][]map[string]string{}
	for i, line := range lines {
		if i == 0 {
			env, _ := decodeEnvelope(line)
			result.Body = strings.TrimSpace(env.Body)
			result.Format = env.Format
		}
		shape := inspectSample(line)
		key := revision([]any{shape.id, shape.kind, shape.steps, shape.note})
		ix, exists := groups[key]
		if !exists {
			ix = len(result.Groups)
			groups[key] = ix
			g := sampleGroup{Category: shape.kind, Parser: shape.id, Note: shape.note}
			g.Name = map[string]string{"ips": "IPS", "skyeye": "天眼", safeLineID: "雷池 WAF"}[shape.id]
			if g.Parser != "" && e != nil {
				if cp := e.builtinRules[g.Parser]; cp != nil {
					g.Enabled = cp.Enabled
				} else {
					g.Note = "本机缺少该内置解析器。"
					g.Parser = ""
				}
			}
			if len(shape.steps) > 0 {
				ops := []string{}
				for _, s := range shape.steps {
					ops = append(ops, s.Op)
				}
				g.Name = strings.Join(ops, " → ")
				g.Proposal = &suggestion{Step: shape.steps[0], Steps: shape.steps, Values: map[string]string{}}
			}
			result.Groups = append(result.Groups, g)
		}
		g := &result.Groups[ix]
		g.Rows = append(g.Rows, i+1)
		if p := g.Proposal; p != nil {
			values[ix] = append(values[ix], shape.values)
			for _, k := range sortedKeys(shape.values) {
				v := shape.values[k]
				if len(k) > 128 || strings.ContainsAny(k, "\r\n") || strings.TrimSpace(k) != k || len(p.Values) >= 512 {
					continue
				}
				if p.Values[k] == "" {
					p.Values[k] = shortField(v)
				}
			}
		}
	}
	selected := -1
	for i := range result.Groups {
		g := &result.Groups[i]
		if e != nil && g.Parser == "" && g.Category != "策略过滤" {
			// Recommend only validated, enabled custom rules with business output.
			best := -1
			for j := range e.parsers {
				cp := &e.parsers[j]
				if !cp.Enabled || onlyMetadata(cp.ParserRule) {
					continue
				}
				if cp.FallbackOnly && best >= 0 && !e.parsers[best].FallbackOnly {
					continue
				}
				valid := true
				for _, row := range g.Rows {
					sample := lines[row-1]
					out := e.trial(cp, sample, "")
					assessQuality(&out, sample, cp)
					if out.Quality != "" || out.Status != "parsed" && out.Status != "partial" {
						valid = false
						break
					}
				}
				if valid && (best < 0 || e.parsers[best].FallbackOnly && !cp.FallbackOnly || e.parsers[best].Priority < cp.Priority) {
					best = j
				}
			}
			if best >= 0 {
				g.Parser = e.parsers[best].ID
				g.Enabled = true
				g.Note = "已有自定义解析器可处理该组，请核对输出和范围。"
			}
		}
		if g.Proposal == nil {
			continue
		}
		p := g.Proposal
		p.Keys = sortedKeys(p.Values)
		p.Mapping = recommend(p.Keys)
		p.Match = groupMatch(values[i])
		if len(p.Match) > 0 {
			p.Mapping["event_kind"] = p.Match[0].Field
		}
		if key := p.Mapping["event_name"]; key != "" {
			for k, v := range p.Mapping {
				if k != "event_name" && v == key {
					delete(p.Mapping, k)
				}
			}
		}
		p.Device = p.Values["device_type"]
		if len(p.Device) > 64 {
			p.Device = ""
		}
		p.Enums = hintEnums(p.Mapping, values[i])
		p.Matched = len(g.Rows)
		p.Total = len(lines)
		if selected < 0 || len(g.Rows) > len(result.Groups[selected].Rows) {
			selected = i
		}
	}
	if selected >= 0 {
		g := result.Groups[selected]
		p := *g.Proposal
		p.Body, p.Format, p.Groups = result.Body, result.Format, result.Groups
		for i := range lines {
			if !hasInt(g.Rows, i+1) {
				p.Missed = append(p.Missed, i+1)
			}
		}
		return p
	}
	return result
}
