package main

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWizardGrouping(t *testing.T) {
	for _, v := range []string{"Set-Cookie: id=1; Path=/; HttpOnly", "sid=redacted; Path=/", "HTTP/1.1 200 OK; a=x;b=y", `{"a":"level=high;action=deny"`, "event=bad;src=abc…", "GET /?src=x&dst=y HTTP/1.1"} {
		if detectFormat([]string{v}).Matched > 0 {
			t.Error("false positive", v)
		}
	}
	a := `date|!sensor|!log|!{"kind":"alarm","client":{"ip":"192.0.2.8"},"level":"high","action":"deny","name":"test","dst":"192.0.2.9"}`
	b := strings.Replace(a, "alarm", "access", 1)
	c := `{"payload":"{\"name\":\"test\",\"kind\":\"audit\"}"}`
	d := detectFormat([]string{a, b, c, a})
	if len(d.Groups) != 3 || d.Matched != 2 || d.Mapping["src_ip"] != "client.ip" || len(d.Match) != 1 || len(d.Steps) != 2 || d.Steps[1].Input != "payload" || d.Enums["severity_rank"]["high"] != "3" || d.Enums["event_kind"]["alarm"] != "attack" || d.Enums["action"]["deny"] != "已阻断" {
		t.Fatalf("suggestion %+v", d)
	}
	if d.Groups[2].Category != "审计" || len(d.Groups[2].Proposal.Steps) != 2 {
		t.Fatal("missing nested proposal")
	}
	d.Mapping["severity_rank"] = "level"
	r := defaultRules()
	r.Parsers = append(r.Parsers, ParserRule{ID: "nested", Type: "pipeline", DeviceType: "Firewall", Enabled: true, Steps: d.Steps, Match: d.Match, Mapping: d.Mapping, Enums: d.Enums, SourceIPs: []string{realIP}, FallbackOnly: true})
	e := mustEngine(t, r, defaults())
	trial, _, err := trialBatch(e, e, "nested", realIP, []string{a, b})
	if err != nil || trial[0].Quality != "" || trial[0].Winner != "nested" || trial[1].Winner != "" || trial[0].Fields["severity_rank"] != "3" {
		t.Fatalf("trial %+v %v", trial, err)
	}
	if e.suggest([]string{a}).Groups[0].Parser != "nested" {
		t.Fatal("reuse")
	}
	for _, p := range []ParserRule{{Mapping: map[string]string{"event_time": "time"}}, {Mapping: map[string]string{"event_name": "@syslog.timestamp"}}, {Mapping: d.Mapping, Match: []Condition{{"@syslog.timestamp", "exists", ""}}}} {
		if !onlyMetadata(p) {
			t.Error("metadata")
		}
	}
}
func TestDiagnosticRecovery(t *testing.T) {
	root := t.TempDir()
	if err := prepareCategories(root); err != nil {
		t.Fatal(err)
	}
	s := Service{dir: root, c: defaults()}
	s.c.ErrorBytes = 1024
	o := Observations{root: root, limit: 1 << 20}
	p := Packet{strings.Repeat("日", 245) + "A", realIP + ":1234", time.Now()}
	o.record(p, false, "failed", s.raw(p))
	original := recentEntries[Observation](o.root, "unidentified", "", 128)[0]
	o.record(p, false, "failed", nil)
	legacy := recentEntries[Observation](o.root, "unidentified", "", 128)[0]
	read := func(x Observation, want string) {
		t.Helper()
		got, ip, err := diagnosticSample(root, x.Day(), x.Key())
		if got != want || ip != realIP || (err == nil) != (want != "") {
			t.Fatalf("length %d want %d, err=%v", len(got), len(want), err)
		}
	}
	read(legacy, p.text)
	q := p
	q.text = p.text + "B"
	s.raw(q)
	read(original, p.text)
	read(legacy, "")
	for _, n := range logFiles(filepath.Join(root, "raw"), original.Day()+".log") {
		if err := os.Remove(filepath.Join(root, "raw", n)); err != nil {
			t.Fatal(err)
		}
	}
	// The original copy remains useful after received-record retention ends.
	read(original, p.text)
	for _, n := range logFiles(filepath.Join(root, "original"), original.Day()+".log") {
		if err := os.Remove(filepath.Join(root, "original", n)); err != nil {
			t.Fatal(err)
		}
	}
	read(original, "")
}
func wizardCopy(t *testing.T, active *Engine, id string, supplement bool) RuleSet {
	t.Helper()
	r, err := decodeRules([]byte(pretty(active.Rules)))
	if err != nil {
		t.Fatal(err)
	}
	p := active.lookupParser(id).ParserRule
	p.ID = "duplicate"
	p.Priority = 100
	p.FallbackOnly = supplement
	r.Parsers = append(r.Parsers, p)
	if err := attachParser(&r, p.ID, "demo"); err != nil {
		t.Fatal(err)
	}
	return r
}
func TestWizardRealBatches(t *testing.T) {
	for _, s := range realSources {
		t.Run(s.Name, func(t *testing.T) {
			active := realEngine(t, s, "system")
			f := url.Values{"edit_revision": {revision(active.Rules)}, "attach_device": {"demo"}, "reuse_id": {s.ID}}
			r, err := reuseRules(active, f, true)
			if err != nil || len(r.Parsers) != len(active.Rules.Parsers) || len(active.Rules.Devices[0].ParserIDs) != 1 {
				t.Fatal(err)
			}
			reuse := mustEngine(t, setSafeRule(r, true, true), defaults())
			base := realEngine(t, s, s.ID)
			base = mustEngine(t, setSafeRule(base.Rules, true, true), defaults())
			protected := mustEngine(t, wizardCopy(t, reuse, s.ID, true), defaults())
			stats := map[string]int{}
			var batch []string
			count, batches, alerts, filtered := 0, 0, 0, 0
			checkedSave, checkedLoss := false, false
			check := func() {
				if len(batch) == 0 {
					return
				}
				batches++
				seen := make([]int, len(batch))
				for _, g := range active.suggest(batch).Groups {
					stats[g.Category] += len(g.Rows)
					if g.Parser != s.ID || !g.Enabled || g.Proposal != nil {
						t.Fatalf("batch %d group %s expected %s got %s", batches, g.Category, s.ID, g.Parser)
					}
					for _, v := range g.Rows {
						seen[v-1]++
					}
				}
				rows, impact, err := trialBatch(active, reuse, s.ID, realIP, batch)
				if err != nil {
					t.Fatal(err)
				}
				if impact.Regressions != 0 {
					t.Fatal("unexpected regression", batches)
				}
				for i, line := range batch {
					count++
					if seen[i] != 1 {
						t.Fatalf("row %d not unique", count)
					}
					p := Packet{line, realIP, time.Unix(1700000000, 0)}
					orig, st := base.Parse(p)
					if rows[i].Auto != st || rows[i].Status != st {
						t.Fatalf("row %d direct=%s auto=%s baseline=%s", count, rows[i].Status, rows[i].Auto, st)
					}
					if rows[i].Filtered {
						filtered++
					}
					if rows[i].Quality != "" {
						stats["review"]++
					}
					for _, e := range []*Engine{reuse, protected} {
						got, status := e.Parse(p)
						if status != st || !reflect.DeepEqual(got, orig) {
							t.Fatalf("row %d expected %s got %s", count, st, status)
						}
						if got != nil && !reflect.DeepEqual(e.Evaluate(*got), base.Evaluate(*orig)) {
							t.Fatalf("alert changed at %d", count)
						}
					}
					if orig != nil {
						if !checkedSave {
							f.Set("sample", line)
							if err := checkLabSave(active, r, f); err != nil {
								t.Fatal(err)
							}
							checkedSave = true
						}
						n := len(base.Evaluate(*orig))
						alerts += n
						if n > 0 && !checkedLoss {
							candidate := wizardCopy(t, base, s.ID, false)
							danger := mustEngine(t, candidate, defaults())
							impact := compareImpact(base, danger, realIP, []string{line})
							edit := url.Values{"sample": {line}, "test_ip": {realIP}}
							if impact.Lost == 0 || checkLabSave(base, candidate, edit) == nil {
								t.Fatalf("row %d loss not blocked", count)
							}
							checkedLoss = true
						}
					}
				}
				batch = nil
			}
			eachReal(t, s.Name, func(line string) {
				batch = append(batch, strings.TrimSpace(strings.ToValidUTF8(line, "�")))
				if len(batch) == 32 {
					check()
				}
			})
			check()
			if count != s.Count || !checkedSave || alerts != map[string]int{"ips": 26, "waf": 128}[s.Name] || filtered != map[string]int{"SkyEye": 29634}[s.Name] {
				t.Errorf("unexpected %d decisions %d filtered %d", count, alerts, filtered)
			}
			t.Log(count, batches, alerts, stats)
		})
	}
}

func TestWizardMixedSourcesAndLoss(t *testing.T) {
	e := realEngine(t, realSources[2], safeLineID)
	e = mustEngine(t, setSafeRule(e.Rules, true, true), defaults())
	lines := []string{safePos(), "device_type=IPS;event=[1] test;danger_degree=3", "<30>Dec 14 15:01:00 test SyslogClient[1]: time|!src|!access|!{}", safeJSON("")}
	g := e.suggest(lines).Groups
	if len(g) != 4 || g[0].Parser != safeLineID || g[1].Parser != "ips" || g[2].Parser != "skyeye" || g[2].Category != "策略过滤" || g[3].Category != "访问" {
		t.Fatal("wrong groups", g)
	}
	for _, supplement := range []bool{false, true} {
		r := wizardCopy(t, e, safeLineID, supplement)
		candidate := mustEngine(t, r, defaults())
		impact := compareImpact(e, candidate, realIP, lines)
		err := checkLabSave(e, r, url.Values{"sample": {strings.Join(lines, "\n")}, "test_ip": {realIP}})
		if len(impact.Rows[0].Previous) != 1 || (err == nil) != supplement || (impact.Lost == 0) != supplement {
			t.Errorf("supplement %t impact %+v error %v", supplement, impact, err)
		}
	}
	f := url.Values{"reuse_id": {"ips"}, "edit_revision": {revision(e.Rules)}}
	if _, err := reuseRules(e, f, true); err == nil {
		t.Error("missing association")
	}
	f.Set("attach_device", "demo")
	f.Set("sample", safePos())
	r, err := reuseRules(e, f, true)
	if err != nil || checkLabSave(e, r, f) == nil {
		t.Error("unmatched association", err)
	}
	f.Set("edit_revision", "changed")
	if _, err := reuseRules(e, f, true); err == nil {
		t.Error("stale revision accepted")
	}
}

func TestWizardUnregisteredFallback(t *testing.T) {
	r := defaultRules()
	before := mustEngine(t, r, defaults())
	r.Parsers = append(r.Parsers, ParserRule{ID: "extra", Enabled: true, DeviceType: "Firewall", Priority: 100, Type: "pipeline", Steps: []ParseStep{{Op: "json"}}, Mapping: map[string]string{"event_name": "host"}, Match: []Condition{{"host", "exists", ""}}, SourceIPs: []string{realIP}, FallbackOnly: true})
	after := mustEngine(t, r, defaults())
	for _, line := range []string{safeJSON(""), safePos(), "unrelated"} {
		p := Packet{line, realIP, time.Unix(1700000000, 0)}
		a, st := before.Parse(p)
		b, got := after.Parse(p)
		if got != st || !reflect.DeepEqual(a, b) {
			t.Errorf("baseline %s vs %s", st, got)
		}
	}
}
