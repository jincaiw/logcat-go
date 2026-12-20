package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPreviewClipboardAndScope(t *testing.T) {
	e := mustEngine(t, wafRules(), defaults())
	const addr = "192.0.2.20"
	var prettyJSON strings.Builder
	prettyJSON.WriteString("{\n")
	prettyJSON.WriteString(wafSample[1:])
	for _, raw := range []string{wafSample + "\r\n", prettyJSON.String()} {
		var p samplePreview
		p.run(e, e.c, addr, "waf_example", raw)
		if len(p.Batch) != 0 || p.PreviewParser != "waf_example" || !json.Valid([]byte(p.Preview)) || p.PreviewCount != 1 || p.PreviewReady != 0 {
			t.Fatalf("single preview: %q matches=%d", p.PreviewStatus, p.PreviewCount)
		}
	}
	registered := realEngine(t, realSources[0], "ips")
	for _, tc := range []struct {
		engine *Engine
		status string
	}{{registered, "未匹配"}, {e, "策略过滤（非 alarm）"}} {
		var p samplePreview
		line := "<30>Dec 14 15:01:00 demo SyslogClient[1]: t|!sender|!access|!{}"
		p.run(tc.engine, defaults(), realIP, "", line+"\r\n"+line)
		if len(p.Batch) != 2 || p.Batch[1].Status != tc.status {
			t.Fatal(p.Batch)
		}
	}
}

func TestPreviewBatchCountsAndCards(t *testing.T) {
	base := realEngine(t, realSources[2], safeLineID)
	e := mustEngine(t, setSafeRule(base.Rules, true, true), defaults())
	var p samplePreview
	// 32 real-size records exceed the single datagram limit. Decisions count
	// every record, while cards are grouped by WAF event ID.
	p.run(e, e.c, realIP, safeLineID, strings.Repeat(safePos()+"\r\n", 32))
	if len(p.Batch) != 32 || p.PreviewCount != 32 || strings.Count(p.PlainBlocks, "事件名称") != 1 {
		t.Fatalf("%d rows, %d hits", len(p.Batch), p.PreviewCount)
	}
	var invalid samplePreview
	if !strings.Contains(invalid.run(e, e.c, realIP, "", strings.Repeat(safePos()+"\n", 33)), "32") || len(invalid.Batch) > 0 {
		t.Fatal("oversized input")
	}
	var observations samplePreview
	observations.run(e, e.c, realIP, "", safeJSON("")+"\n"+safeJSON(""))
	if len(observations.Batch) != 2 || observations.PlainBlocks != "" || observations.PreviewCount != 0 {
		t.Fatal("access preview")
	}
}
