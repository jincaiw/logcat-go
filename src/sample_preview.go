package main

import (
	"encoding/json"
	"strings"
	"time"
)

type samplePreview struct {
	Preview, PreviewStatus, PreviewParser string
	PreviewFormat, PreviewFormatError     string
	PreviewCount, PreviewReady            int
	PreviewFields                         []FieldValue
	PreviewDecisions                      []PreviewDecision
	PlainBlocks, SimulatedCard            string
	Batch                                 []sampleResult
}

type sampleResult struct {
	Row            int
	Status, Parser string
	Matches        int
}

// Match the receive path. A terminal newline belongs to the clipboard,
// not to a second datagram. Pretty-printed JSON stays a single document.
func (p *samplePreview) run(e *Engine, c Config, source, parser, raw string) string {
	sample := strings.TrimSpace(raw)
	if canonicalIP(source) == "" || sample == "" {
		return "请输入有效来源IP及非空样本"
	}
	if parser != "" {
		selected, err := e.forSample(source, parser)
		if err != nil {
			return "测试失败：" + err.Error()
		}
		e = selected
	}
	if len(raw) > 256<<10 {
		return "测试失败：样本总计超过 256 KiB"
	}
	if strings.Contains(sample, "\n") {
		lines := strings.Split(sample, "\n")
		if len(sample) > 65507 {
			var err error
			lines, err = sampleLines(raw)
			if err != nil {
				return "测试失败：" + err.Error()
			}
		}
		if p.batch(e, source, lines) {
			return "批量测试完成（未保存、不发送消息、不修改运行统计）"
		}
	}
	if len(sample) > 65507 {
		return "请输入不超过65507字节的单条样本"
	}
	ev, status := e.Parse(Packet{sample, source, time.Now()})
	p.PreviewStatus = previewLabel(status)
	env, err := decodeEnvelope(sample)
	p.PreviewFormat = envelopeLabel(env.Format)
	if err != nil {
		if ev != nil && ev.ParserID == "ips" && status == "parsed" && strings.HasPrefix(sample, "<255>") {
			p.PreviewFormat = "IPS 厂商兼容封装（非标准 PRI 255）"
		} else {
			p.PreviewFormatError = err.Error()
		}
	}
	var decisions []Decision
	if ev != nil {
		p.PreviewParser = ev.ParserID
		for _, key := range sortedKeys(ev.Fields) {
			val := ev.Fields[key]
			if key == "event_time" {
				val = eventDisplayTime(val)
			}
			p.PreviewFields = append(p.PreviewFields, FieldValue{key, val})
		}
		decisions = e.Evaluate(*ev)
		if len(decisions) == 0 {
			switch {
			case ev.ParserID == "skyeye":
				p.SimulatedCard = strings.Join(skyLines(ev.Fields), "\n")
			case e.isWAF(*ev) && (ev.Fields["event_kind"] == "observation" || ev.Fields["event_kind"] == "attack"):
				p.SimulatedCard = wafCard(ev.Fields)
			}
		}
	}
	p.PreviewCount = matchedRules(decisions)
	p.PreviewDecisions, p.PreviewReady = previewDecisions(c, decisions)
	b, _ := json.MarshalIndent(map[string]any{"status": status, "event": ev, "alerts": p.PreviewDecisions, "push_enabled": c.PushEnabled}, "", "  ")
	p.Preview = string(b)
	return "测试完成（未保存、不发送消息、不修改运行统计）"
}

func previewLabel(status string) string {
	if status == "partial" {
		return "部分解析（报文截断）"
	}
	return parseStatusLabel(status)
}

// Render results for independently framed records, retaining the original
// SkyEye card order and SafeLine event-ID deduplication.
func (p *samplePreview) batch(e *Engine, source string, lines []string) bool {
	var rows []sampleResult
	var waf []*Event
	var sky []string
	now := time.Now()
	_, registered := e.devices[canonicalIP(source)]
	skyAllowed := (!e.c.RegisteredOnly || registered) && e.builtinAllowed("skyeye", canonicalIP(source), registered)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		event, st := e.Parse(Packet{line, source, now})
		row := sampleResult{Row: len(rows) + 1, Status: previewLabel(st), Parser: "—"}
		if event == nil {
			// Preserve the single-packet path for multiline text and JSON.
			if !strings.HasPrefix(line, "<") && !strings.Contains(line, "SyslogClient[") {
				return false
			}
			if skyAllowed && st == "unmatched" && inspectSample(line).kind == "策略过滤" {
				row.Status = "策略过滤（非 alarm）"
			}
		} else {
			row.Parser = event.ParserID
			row.Matches = matchedRules(e.Evaluate(*event))
			switch {
			case event.ParserID == "skyeye":
				sky = append(sky, strings.Join(skyLines(event.Fields), "\n"))
			case e.isWAF(*event) && event.Fields["event_kind"] == "attack":
				waf = append(waf, event)
			}
		}
		rows = append(rows, row)
	}
	if len(rows) < 2 {
		return false
	}
	p.Batch = rows
	for _, r := range rows {
		p.PreviewCount += r.Matches
	}
	if len(waf) > 0 {
		sky = append(sky, wafCards(waf))
	}
	p.PlainBlocks = strings.Join(sky, "\n\n")
	return true
}
