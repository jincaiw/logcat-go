package main

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func registeredRules() RuleSet {
	r := wafRules()
	r.Alerts = nil
	r.Parsers[0].SourceIPs = nil
	p := r.Parsers[0]
	p.ID = "waf_other"
	p.Match = []Condition{{"device_type", "eq", "WAF2"}}
	r.Parsers = append(r.Parsers, p)
	r.Devices = []Device{{ID: "a", Name: "A", IP: "192.0.2.31", Type: "WAF", Group: "core", ParserIDs: []string{"waf_example", "waf_other"}}, {ID: "b", Name: "B", IP: "192.0.2.32", Type: "WAF", Group: "core", ParserIDs: []string{"waf_other"}}, {ID: "c", Name: "C", IP: "192.0.2.33", Type: "WAF", ParserIDs: []string{"waf_example"}}, {ID: "d", Name: "D", IP: "192.0.2.34", Type: "WAF", ParserIDs: []string{"waf_example"}}}
	a := AlertRule{ID: "global", Enabled: true, PolicyID: "attack", DeviceType: "WAF", Conditions: []Condition{{"event_kind", "eq", "attack"}, {"severity_rank", "gte", "3"}}, TemplateID: "standard_event", DedupSeconds: 300, DedupFields: []string{"event_name", "host"}, LocalFilter: true}
	g := a
	g.ID = "group"
	g.DeviceGroup = "core"
	g.Conditions = []Condition{{"event_kind", "eq", "attack"}, {"severity_rank", "gte", "4"}}
	d := a
	d.ID = "device"
	d.DeviceID = "a"
	d.Conditions = []Condition{{"event_kind", "eq", "attack"}, {"severity_rank", "gte", "2"}}
	r.Alerts = []AlertRule{a, g, d}
	return r
}
func TestDeviceScopesAndSharedParsers(t *testing.T) {
	r := registeredRules()
	e := mustEngine(t, r, defaults())
	cases := []struct{ ip, log, parser, alert string }{
		{"192.0.2.31", wafSample, "waf_example", "device"},
		{"192.0.2.31", strings.Replace(wafSample, `"WAF"`, `"WAF2"`, 1), "waf_other", "device"},
		{"192.0.2.32", strings.Replace(wafSample, `"WAF"`, `"WAF2"`, 1), "waf_other", ""},
		{"192.0.2.32", strings.Replace(strings.Replace(wafSample, `"WAF"`, `"WAF2"`, 1), `"high"`, `"critical"`, 1), "waf_other", "group"},
		{"192.0.2.33", wafSample, "waf_example", "global"},
		{"192.0.2.34", wafSample, "waf_example", "global"},
		{"192.0.2.32", wafSample, "", ""},
		{"192.0.2.99", wafSample, "", ""},
		{"192.0.2.31", strings.Replace(wafSample, `"attack"`, `"access"`, 1), "waf_example", ""},
	}
	keys := map[string]string{}
	for _, x := range cases {
		ev, st := e.Parse(Packet{x.log, x.ip + ":9999", time.Now()})
		if x.parser == "" {
			if ev != nil {
				t.Fatal("unassociated source", x.ip)
			}
			continue
		}
		if st != "parsed" || ev.ParserID != x.parser || ev.Fields["device_id"] == "" {
			t.Fatalf("parse %s: %s %+v", x.ip, st, ev)
		}
		alerts := e.Evaluate(*ev)
		if x.alert == "" {
			if len(alerts) != 0 {
				t.Fatal("incorrect fallback/access alert", x.ip, alerts)
			}
			continue
		}
		if len(alerts) != 1 || alerts[0].RuleID != x.alert {
			t.Fatal("incorrect scope", x.ip, alerts)
		}
		keys[x.ip] = alerts[0].Key
	}
	if keys["192.0.2.33"] == keys["192.0.2.34"] {
		t.Fatal("cross-device dedup collision")
	}
	// Two different parsers can apply the very same independent policy.
	r.Alerts = r.Alerts[:1]
	e = mustEngine(t, r, defaults())
	for _, x := range []string{wafSample, strings.Replace(wafSample, `"WAF"`, `"WAF2"`, 1)} {
		ev, _ := e.Parse(Packet{x, "192.0.2.31", time.Now()})
		if len(e.Evaluate(*ev)) != 1 {
			t.Fatal("cross-parser rule failed")
		}
	}
}
func TestDeviceValidationAndEdit(t *testing.T) {
	for _, mutate := range []func(*RuleSet){func(r *RuleSet) { r.Devices[1].IP = r.Devices[0].IP }, func(r *RuleSet) { r.Devices[0].ParserIDs = []string{"missing"} }, func(r *RuleSet) { r.Alerts[0].DeviceID = "missing" }, func(r *RuleSet) { r.Alerts[1].DeviceGroup = "missing" }, func(r *RuleSet) { a := r.Alerts[0]; a.ID = "duplicate"; r.Alerts = append(r.Alerts, a) }, func(r *RuleSet) { r.Alerts[1].ParserID = "waf_other" }} {
		r := registeredRules()
		mutate(&r)
		if _, err := compileRules(r, defaults()); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
	r := registeredRules()
	before := pretty(r)
	f := url.Values{"edit_revision": {revision(r)}, "id": {"a"}, "original": {"a"}, "op": {"delete_entity"}}
	next, err := updateEntity(r, "/input", f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileRules(next, defaults()); err == nil {
		t.Fatal("removed referenced device")
	}
	if pretty(r) != before {
		t.Fatal("mutated active snapshot")
	}
	f.Set("edit_revision", "stale")
	if _, err := updateEntity(r, "/input", f); err == nil {
		t.Fatal("stale accepted")
	}
	// No rules lost when editing a device, and old source lists are unchanged.
	f = url.Values{"edit_revision": {revision(r)}, "id": {"a"}, "original": {"a"}, "op": {"save_entity"}, "name": {"renamed"}, "ip": {"192.0.2.31"}, "type": {"WAF"}, "group": {"core"}, "parser_ids": {"waf_example", "waf_other"}}
	next, err = updateEntity(r, "/input", f)
	if err != nil {
		t.Fatal(err)
	}
	mustEngine(t, next, defaults())
	if next.Devices[0].Name != "renamed" || !reflect.DeepEqual(next.Alerts, r.Alerts) || !reflect.DeepEqual(next.Parsers, r.Parsers) {
		t.Fatal("edit changed unrelated rules")
	}
}
func TestObservationsBound(t *testing.T) {
	root := t.TempDir()
	if err := prepareCategories(root); err != nil {
		t.Fatal(err)
	}
	o := Observations{root: root, limit: 1 << 20}
	for i := 0; i < 200; i++ {
		o.record(Packet{strings.Repeat("中", 500), "192.0.2.1", time.Now()}, false, "unmatched", nil)
	}
	a := recentEntries[Observation](o.root, "unidentified", "", 128)
	if len(a) != 128 || len(a[0].Sample) > 518 {
		t.Fatal("unbounded diagnostic")
	}
	o.record(Packet{"private", "192.0.2.1", time.Now()}, true, "parsed", nil)
	if recentEntries[Observation](o.root, "unidentified", "", 128)[0].Sample == "private" {
		t.Fatal("successful registered log recorded")
	}
}
