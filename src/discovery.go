package main

import (
	"strings"
	"sync"
	"time"
)

// Diagnostic entries contain a short summary and a reference to the raw log.
type Observation struct {
	Time         string
	IP           string
	Registration string
	Status       string
	Sample       string
	Raw          *rawRef `json:"raw,omitempty"`
}
type Observations struct {
	root  string
	limit int64
	mu    sync.Mutex
}

func (o *Observations) record(p Packet, registered bool, status string, ref *rawRef) {
	if registered && status == "parsed" {
		return
	}
	sample := diagnosticSummary(p.text)
	registration := "未登记"
	if registered {
		registration = "已登记"
	}
	x := Observation{p.at.Format(time.RFC3339), sourceIP(p.addr), registration, status, sample, ref}
	o.mu.Lock()
	defer o.mu.Unlock()
	writeEntry(o.root, "unidentified", x.Time[:10], x, o.limit)
}

func (o Observation) StatusLabel() string { return parseStatusLabel(o.Status) }

func parseStatusLabel(status string) string {
	switch status {
	case "parsed":
		return "解析成功"
	case "partial":
		return "部分解析"
	case "failed":
		return "解析失败"
	case "unmatched":
		return "未匹配"
	case "ambiguous":
		return "匹配冲突"
	}
	return status
}

func (x Observation) DisplayTime() string { return displayTime(x.Time) }

func diagnosticSummary(text string) string {
	text = strings.ToValidUTF8(text, "�")
	if len(text) <= 512 {
		return text
	}
	return strings.ToValidUTF8(text[:512], "�") + "…"
}
