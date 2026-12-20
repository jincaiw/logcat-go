package main

import (
	"strings"
	"testing"
	"time"
)

func TestV174RuntimeSnapshotCadence(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	stats := map[string]uint64{"UDP 接收": 0}
	r := newRuntimeLogReporter(t0, stats)
	for min := 1; min < 30; min++ {
		if r.due(t0.Add(time.Duration(min)*time.Minute), stats) {
			t.Fatalf("idle should not emit at %d minutes", min)
		}
	}
	if !r.due(t0.Add(30*time.Minute), stats) {
		t.Fatal("missing heartbeat")
	}
	stats["UDP 接收"] = 1
	if r.due(t0.Add(34*time.Minute), stats) {
		t.Fatal("too early")
	}
	if !r.due(t0.Add(35*time.Minute), stats) {
		t.Fatal("changed snapshot missed")
	}
	stats["UDP 接收"] = 2
	if !r.due(t0.Add(40*time.Minute), stats) {
		t.Fatal("snapshot alias ignored change")
	}
	if r.due(t0.Add(45*time.Minute), stats) {
		t.Fatal("unchanged stats should be quiet")
	}
	stats["接收队列积压"] = 1
	if !r.due(t0.Add(50*time.Minute), stats) {
		t.Fatal("gauge change missed")
	}
	stats["接收队列积压"] = 0
	if !r.due(t0.Add(55*time.Minute), stats) {
		t.Fatal("gauge recovery missed")
	}
}

func TestV174CompactStatsAndLegacyRows(t *testing.T) {
	stats := map[string]uint64{"UDP 接收": 20, "解析成功": 18, "告警命中": 2, "推送成功": 1, "解析失败": 2, "WAF 解析成功": 5, "重复告警": 0, "接收人失败": 1}
	compact := compactRuntimeStats(stats)
	for _, k := range []string{"UDP 接收=20", "解析成功=18", "告警命中=2", "推送成功=1", "解析失败=2", "WAF 解析成功=5", "接收人失败=1"} {
		if !strings.Contains(compact, k) {
			t.Fatalf("lost %s in %s", k, compact)
		}
	}
	if strings.Contains(compact, "重复告警") || compact != compactRuntimeStats(stats) {
		t.Fatal("zero/determinism", compact)
	}
	ts := "2026-12-16T15:25:08+08:00"
	legacy := ts + " [INFO] 运行统计: map[WAF 解析成功:5 UDP 接收:20 解析成功:18 解析失败:2 告警命中:2 推送成功:1 接收人失败:1]"
	fresh := ts + " [INFO] 运行统计: " + compact
	err := ts + " [ERROR] " + strings.Repeat("长", 200) + "<script>test</script>"
	unknown := "历史格式"
	rows := serviceLogRows(legacy + "\n" + fresh + "\n" + err + "\n" + unknown + "\n")
	if len(rows) != 4 || rows[0].Original != unknown || rows[0].Time != "—" || rows[1].Original != err || rows[1].Level != "ERROR" || !strings.HasSuffix(rows[1].Summary, "…") {
		t.Fatalf("%+v", rows)
	}
	for i := 2; i < 4; i++ {
		if rows[i].Time != "2026-12-16 15:25:08" || !strings.Contains(rows[i].Summary, "解析失败 2") || !strings.Contains(rows[i].Summary, "接收人失败 1") || !strings.Contains(rows[i].Summary, "接收 20") || strings.Contains(rows[i].Summary, "map[") {
			t.Fatalf("%+v", rows[i])
		}
	}
	if rows[2].Original != fresh || rows[3].Original != legacy {
		t.Fatal("lost originals")
	}
	if runtimeMessageSummary("运行统计: map[UDP 接收:2") != "运行统计: map[UDP 接收:2" {
		t.Fatal("summarized incomplete record")
	}
	if len(serviceLogRows("")) != 0 {
		t.Fatal("phantom row")
	}
}
