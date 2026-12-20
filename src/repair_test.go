package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRepairSkyEyeSegment(t *testing.T) {
	s := `{"device":"skyeye","access_time":"2026-12-15T01:02:03Z","hazard_rating":"严重","_origin":{"rule_name":"test","sip":"192.0.2.1","dip":"192.0.2.2"}}`
	e := mustEngine(t, defaultRules(), defaults())
	prefix := "skyeye|!192.0.2.12|!alarm|!"
	for _, body := range []string{s, strings.Replace(s, `"test"`, `"test|!text"`, 1)} {
		ev, st := e.Parse(Packet{prefix + body, "192.0.2.1", time.Now()})
		if st != "parsed" || ev == nil || ev.ParserID != "skyeye" || len(e.Evaluate(*ev)) != 1 {
			t.Fatal(st)
		}
	}
	for _, body := range []string{s, "skyeye|!" + s, "skyeye|!192.0.2.12|!audit|!" + s} {
		if ev, _ := e.Parse(Packet{body, "192.0.2.1", time.Now()}); ev != nil {
			t.Fatal("non-alarm accepted")
		}
	}
	dup := strings.Replace(s, `"hazard_rating":"严重"`, `"hazard_rating":"低危","hazard_rating":"严重"`, 1)
	if ev, st := e.Parse(Packet{prefix + dup, "192.0.2.1", time.Now()}); ev != nil || st != "failed" {
		t.Fatal("duplicate accepted", st)
	}
}
func TestRepairLegacyIPS(t *testing.T) {
	e := mustEngine(t, defaultRules(), defaults())
	s := "device_type=IPS;event=test;src_addr=192.0.2.1;dst_addr=192.0.2.2;danger_degree=4"
	for _, body := range []string{strings.Replace(s, "src_addr=192.0.2.1", "src_addr=not-an-ip", 1), strings.Replace(s, "dst_addr=192.0.2.2", "dst_addr=bad", 1), s + ";danger_degree=1", s + ";src_addr=192.0.2.5", s + ";src_port=65536", s + ";dst_port=-1"} {
		if ev, st := e.Parse(Packet{body, "192.0.2.1", time.Now()}); ev != nil || st != "failed" {
			t.Fatalf("invalid IPS accepted: %s %s", body, st)
		}
	}
	ev, st := e.Parse(Packet{s + ";src_port=0;dst_port=443", "192.0.2.1", time.Now()})
	if ev == nil || st != "parsed" || len(e.Evaluate(*ev)) != 1 {
		t.Fatal(st, ev)
	}
}
func TestRepairScope(t *testing.T) {
	for _, a := range []AlertRule{{ID: "bad", DeviceType: "IPS", DeviceID: "a"}, {ID: "bad", ParserID: "system", DeviceID: "a"}} {
		r := registeredRules()
		a.Enabled = true
		a.Conditions = []Condition{{"event_kind", "eq", "attack"}}
		a.TemplateID = "standard_event"
		r.Alerts = []AlertRule{a}
		if _, err := compileRules(r, defaults()); err == nil {
			t.Fatal("contradictory scope accepted", a)
		}
	}
	r := registeredRules()
	r.Alerts = []AlertRule{{ID: "group_empty", Enabled: true, DeviceType: "IPS", DeviceGroup: "core", Conditions: []Condition{{"event_kind", "eq", "attack"}}, TemplateID: "standard_event"}}
	mustEngine(t, r, defaults())
	if len(scopeWarnings(r)) != 1 {
		t.Fatal("missing group warning")
	}
	r = registeredRules()
	r.Alerts = []AlertRule{{ID: "valid", Enabled: true, DeviceType: "WAF", DeviceID: "a", ParserID: "waf_example", Conditions: []Condition{{"event_kind", "eq", "attack"}}, TemplateID: "standard_event"}}
	mustEngine(t, r, defaults())
	r.Devices[0].ParserIDs = []string{"waf_other"}
	if _, err := compileRules(r, defaults()); err == nil {
		t.Fatal("device edit broke scope without error")
	}
}
func TestRepairLegacyToggle(t *testing.T) {
	for _, m := range []map[string]bool{nil, {}, {"system": false}} {
		r := defaultRules()
		r.LegacyAlerts = m
		e := mustEngine(t, r, defaults())
		if len(e.Rules.LegacyAlerts) != 3 || !e.Rules.LegacyAlerts["ips"] {
			t.Fatal(e.Rules.LegacyAlerts)
		}
		if v, ok := m["system"]; ok && e.Rules.LegacyAlerts["system"] != v {
			t.Fatal("changed explicit value")
		}
		rs, err := toggleRule(e.Rules, "/alerts", "legacy:ips", "false", revision(rulePart(e.Rules, "/alerts")))
		if err != nil {
			t.Fatal(err)
		}
		e = mustEngine(t, rs, defaults())
		ev, _ := e.Parse(Packet{"device_type=IPS;event=test;src_addr=192.0.2.1;dst_addr=192.0.2.2;danger_degree=4", "192.0.2.1", time.Now()})
		if len(e.Evaluate(*ev)) != 0 {
			t.Fatal("disabled still alerts")
		}
		b, _ := json.Marshal(rs)
		decoded, err := decodeRules(b)
		if err != nil || mustEngine(t, decoded, defaults()).Rules.LegacyAlerts["ips"] {
			t.Fatal("disabled state not retained")
		}
	}
}
func TestRepairConditionRoundtrip(t *testing.T) {
	r := defaultRules()
	r.Parsers[0].Match = []Condition{{"key", "eq", " value "}, {"key|more", "contains", "line1\nline2"}, {"{key", "eq", " value|more "}, {"normal", "eq", "a|b"}}
	r.Parsers[0].Type = "regex"
	r.Parsers[0].Pattern = " (?P<name>.+) trailing "
	for _, mode := range []string{"edit", "copy"} {
		ed, err := makeEditor(r, "/parsers", "waf_example", mode)
		if err != nil {
			t.Fatal(err)
		}
		f := url.Values{"op": {"save_entity"}, "original": {ed.Original}, "edit_revision": {revision(r)}}
		for _, x := range ed.Fields {
			f.Set(x.Key, x.Value)
		}
		if mode == "copy" {
			f.Set("id", "copy")
		}
		n, err := updateEntity(r, "/parsers", f)
		if err != nil {
			t.Fatal(err)
		}
		p := n.Parsers[len(n.Parsers)-1]
		if !reflect.DeepEqual(p.Match, r.Parsers[0].Match) || len(p.Steps) != 1 || p.Steps[0].Arg != r.Parsers[0].Pattern {
			t.Fatalf("lost values: %+v", p)
		}
	}
}
func TestRepairWAFOperational(t *testing.T) {
	r := defaultRules()
	r.Parsers = []ParserRule{{ID: "waf_monitor", Enabled: true, DeviceType: "WAF", Type: "json", SourceIPs: []string{"192.0.2.1"}, Match: []Condition{{"kind", "exists", ""}}, Mapping: map[string]string{"event_kind": "kind", "cpu_percent": "cpu", "event_name": "name"}}}
	r.Alerts = []AlertRule{{ID: "cpu", Enabled: true, Conditions: []Condition{{"event_kind", "eq", "monitor"}, {"cpu_percent", "gte", "80"}}, TemplateID: "standard_event"}, {ID: "fault", Enabled: true, ParserID: "waf_monitor", Conditions: []Condition{{"event_kind", "eq", "fault"}}, TemplateID: "standard_event"}, {ID: "generic", Enabled: true, Conditions: []Condition{{"cpu_percent", "gte", "80"}}, TemplateID: "standard_event"}}
	e := mustEngine(t, r, defaults())
	for _, x := range []struct {
		kind  string
		count int
	}{{"monitor", 1}, {"fault", 1}, {"access", 0}, {"unknown", 0}, {"attack", 1}} {
		ev, st := e.Parse(Packet{`{"kind":"` + x.kind + `","cpu":95,"name":"demo"}`, "192.0.2.1", time.Now()})
		if ev == nil || st != "parsed" || len(e.Evaluate(*ev)) != x.count {
			t.Fatalf("%s %s %+v", x.kind, st, ev)
		}
	}
}
func TestRepairPreview(t *testing.T) {
	r := wafRules()
	r.Alerts[0].LocalFilter = true
	r.Alerts[0].ExcludeKeywords = []string{"SQL注入"}
	c := defaults()
	c.PushEnabled = true
	e := mustEngine(t, r, c)
	ev, _ := e.Parse(Packet{wafSample, "192.0.2.20", time.Now()})
	d := e.Evaluate(*ev)
	s := newService(c, t.TempDir())
	defer s.cancel()
	before := s.stats()
	p, n := previewDecisions(c, d)
	if n != 0 || len(p) != 1 || p[0].Status != "关键词过滤" || p[0].FilterKeyword != "SQL注入" || !reflect.DeepEqual(before, s.stats()) || len(s.pending) != 0 {
		t.Fatal(p, n)
	}
	s.processRule(d[0])
	if s.st.Filtered.Load() != 1 {
		t.Fatal("filter mismatch")
	}
	d[0].ExcludeKeywords = nil
	c.PushEnabled = false
	p, n = previewDecisions(c, d)
	if n != 0 || p[0].Status != "推送未启用" {
		t.Fatal(p)
	}
	c.PushEnabled = true
	p, n = previewDecisions(c, d)
	if n != 1 || p[0].Dedup != "不模拟实时去重" {
		t.Fatal(p, n)
	}
}
func TestRepairNotificationTest(t *testing.T) {
	var count atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		if json.NewDecoder(r.Body).Decode(&m) != nil || m["notesid"] != "recipient" || !strings.Contains(m["title"], "非真实告警") {
			t.Error(m)
		}
		count.Add(1)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer h.Close()
	c := defaults()
	c.SendURL = h.URL
	c.Notes = []string{"recipient"}
	c.PushEnabled = true
	s := newService(c, t.TempDir())
	defer s.cancel()
	w := &Web{s: s}
	before := s.stats()
	do := func(id, confirm string) string {
		r := httptest.NewRequest("POST", "/notifications", nil)
		r.PostForm = url.Values{"recipient": {id}, "confirm_send": {confirm}}
		return w.testNotification(r)
	}
	if !strings.Contains(do("recipient", ""), "失败") || !strings.Contains(do("other", "yes"), "失败") || count.Load() != 0 {
		t.Fatal("unconfirmed send")
	}
	if !strings.Contains(do("recipient", "yes"), "成功") || count.Load() != 1 {
		t.Fatal("test send failed")
	}
	if !strings.Contains(do("recipient", "yes"), "失败") || count.Load() != 1 || !reflect.DeepEqual(before, s.stats()) {
		t.Fatal("rate limit/stats")
	}
}
