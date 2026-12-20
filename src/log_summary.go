package main

import (
	"fmt"
	"maps"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Periodic snapshots retain cumulative counters, but omit zero-valued optional
// counters to keep routine service records short. Zero-valued optional fields
// are implicit; resource diagnostics use the live, complete counters.
var runtimeCore = []string{"UDP 接收", "解析成功", "告警命中", "推送成功"}
var runtimeFailures = []string{"解析失败", "未匹配", "匹配冲突", "原始日志写入失败", "队列丢弃", "通知队列丢弃", "去重容量溢出", "推送失败", "接收人失败", "部分接收人成功", "停止时未处理", "接收队列积压", "通知队列积压"}

func compactRuntimeStats(stats map[string]uint64) string {
	keys := make([]string, 0, len(stats))
	parts := make([]string, 0, len(stats))
	used := map[string]bool{}
	for _, k := range runtimeCore {
		parts = append(parts, fmt.Sprintf("%s=%d", k, stats[k]))
		used[k] = true
	}
	for _, k := range runtimeFailures {
		if stats[k] != 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", k, stats[k]))
		}
		used[k] = true
	}
	for k, v := range stats {
		if !used[k] && v > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, stats[k]))
	}
	return strings.Join(parts, " · ")
}

type runtimeLogReporter struct {
	lastCheck, lastWrite time.Time
	lastStats            map[string]uint64
}

func newRuntimeLogReporter(now time.Time, stats map[string]uint64) runtimeLogReporter {
	return runtimeLogReporter{now, now, maps.Clone(stats)}
}

// Called on the existing maintenance tick. A changing snapshot is emitted at
// most once every five minutes, and an unchanged one once every 30 minutes.
// Immediate operational warnings/errors and the final snapshot are unaffected.
func (r *runtimeLogReporter) due(now time.Time, stats map[string]uint64) bool {
	if now.Sub(r.lastCheck) < 5*time.Minute {
		return false
	}
	r.lastCheck = now
	if maps.Equal(r.lastStats, stats) && now.Sub(r.lastWrite) < 30*time.Minute {
		return false
	}
	r.lastWrite = now
	r.lastStats = maps.Clone(stats)
	return true
}

type ServiceLogRow struct {
	Time, Level, Class, Summary, Original string
}

var serviceRecord = regexp.MustCompile(`^(\S+) \[(DEBUG|INFO|WARNING|ERROR|CRITICAL)\] (.*)$`)
var runtimeCounter = func() *regexp.Regexp {
	keys := append(append([]string{}, runtimeCore...), runtimeFailures...)
	for i, k := range keys {
		keys[i] = regexp.QuoteMeta(k)
	}
	return regexp.MustCompile(`(?:^|[ ·])(` + strings.Join(keys, "|") + `)[:=]([0-9]+)(?:\b)`)
}()

// Only summarize recognized stats lines. Other historical records (including
// byte-page fragments) are displayed without guessing a timestamp or level.
func runtimeMessageSummary(msg string) string {
	prefix := ""
	switch {
	case strings.HasPrefix(msg, "运行统计: "):
		prefix = "运行统计"
	case strings.HasPrefix(msg, "LogCat 停止，最终运行统计: "):
		prefix = "停止 · 最终统计"
	default:
		return msg
	}
	body := strings.TrimPrefix(msg, "运行统计: ")
	if prefix != "运行统计" {
		body = strings.TrimPrefix(msg, "LogCat 停止，最终运行统计: ")
	}
	if strings.HasPrefix(body, "map[") {
		if !strings.HasSuffix(body, "]") {
			return msg
		}
		body = body[4 : len(body)-1]
	}
	values := map[string]uint64{}
	for _, m := range runtimeCounter.FindAllStringSubmatch(body, -1) {
		v, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil {
			return msg
		}
		values[m[1]] = v
	}
	for _, k := range runtimeCore {
		if _, ok := values[k]; !ok {
			return msg
		}
	}
	parts := []string{prefix}
	for _, k := range runtimeFailures {
		if values[k] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, values[k]))
		}
	}
	parts = append(parts, fmt.Sprintf("接收 %d", values["UDP 接收"]+values["TCP 接收"]), fmt.Sprintf("解析成功 %d", values["解析成功"]), fmt.Sprintf("告警命中 %d", values["告警命中"]), fmt.Sprintf("推送成功 %d", values["推送成功"]))
	return strings.Join(parts, " · ")
}

func serviceLogRows(text string) []ServiceLogRow {
	if text == "" {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	out := make([]ServiceLogRow, 0, len(lines))
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		row := ServiceLogRow{Time: "—", Level: "—", Class: "unknown", Summary: line, Original: line}
		if m := serviceRecord.FindStringSubmatch(line); len(m) == 4 {
			if tm, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
				row.Time = tm.Local().Format(time.DateTime)
				row.Level = m[2]
				row.Class = strings.ToLower(m[2])
				row.Summary = runtimeMessageSummary(m[3])
			}
		}
		if utf8.RuneCountInString(row.Summary) > 160 {
			row.Summary = string([]rune(row.Summary)[:160]) + "…"
		}
		if row.Summary == "" {
			row.Summary = "（空行）"
		}
		out = append(out, row)
	}
	return out
}
