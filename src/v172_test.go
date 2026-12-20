package main

import (
	"archive/zip"
	"bufio"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV172RealReplay(t *testing.T) {
	dir := os.Getenv("LOGCAT_REAL_LOGS")
	if dir == "" {
		t.Skip("real logs not distributed; set LOGCAT_REAL_LOGS")
	}
	r := defaultRules()
	r.Devices = []Device{{ID: "ips_test", Name: "IPS replay", IP: "192.0.2.11", Type: "IPS", ParserIDs: []string{"ips"}}, {ID: "sky_test", Name: "SkyEye replay", IP: "192.0.2.12", Type: "SkyEye", ParserIDs: []string{"skyeye"}}}
	e := mustEngine(t, r, defaults())
	for _, spec := range []struct{ file, ip string }{{"ips-log.zip", "192.0.2.11"}, {"SkyEye-log.zip", "192.0.2.12"}} {
		z, err := zip.OpenReader(filepath.Join(dir, spec.file))
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		bad := map[string]int{}
		alerts, eligible := 0, 0
		behaviorHits := map[string]int{}
		for _, file := range z.File {
			if file.FileInfo().IsDir() {
				continue
			}
			f, err := file.Open()
			if err != nil {
				t.Fatal(err)
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 4096), 1024*1024)
			for sc.Scan() {
				s := strings.TrimSpace(sc.Text())
				if s == "" {
					continue
				}
				ev, st := e.Parse(Packet{s, spec.ip, time.Now()})
				category := ""
				if p := strings.SplitN(s, "|!", 4); len(p) == 4 {
					category = p[2]
					if spec.file == "SkyEye-log.zip" && category != "alarm" {
						if ev != nil || st != "unmatched" {
							t.Fatal("expected non-alarm skip")
						}
						counts["skipped"]++
						continue
					}
				}
				if ev != nil {
					category = ev.Fields["event_subtype"]
					if category == "" {
						category = ev.Fields["event_kind"]
					}
					for _, k := range []string{"passwd", "password", "account", "cookie", "pkt_data", "msg", "detail", "user"} {
						if _, ok := ev.Fields[k]; ok {
							t.Fatal("sensitive field exposed", k)
						}
					}
					ds := e.Evaluate(*ev)
					alerts += len(ds)
					if st == "partial" && partialAlertReady(ev.Fields) {
						eligible++
					}
					for _, a := range behaviorPolicies() {
						if matches(ev.Fields, a.Conditions) {
							behaviorHits[a.ID]++
						}
					}
					if (st == "partial" || ev.Fields["event_kind"] != "attack") && len(ds) > 0 {
						t.Fatal("unexpected default alarm", category)
					}
				} else {
					bad[category+"/"+st]++
				}
				counts[category+"/"+st]++
			}
			if err = sc.Err(); err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
		z.Close()
		t.Logf("%s counts=%v default policy matches=%d partial-key-fields-ready=%d opt-in-matches=%v failed=%v", spec.file, counts, alerts, eligible, behaviorHits, bad)
		if len(bad) > 0 {
			t.Errorf("unparsed categories: %v", bad)
		}
	}
}

func TestV172BuiltinEditing(t *testing.T) {
	c := defaults()
	c.IPSMin = 2
	c.MD5Limit = 42
	c.Exclude = []string{"legacy-filter"}
	e := mustEngine(t, defaultRules(), c)
	ed, err := makeEditor(e.Rules, "/alerts", "legacy:ips", "edit")
	if err != nil || !ed.NoDelete {
		t.Fatal(ed, err)
	}
	f := url.Values{"id": {"legacy:ips"}, "original": {"legacy:ips"}, "edit_revision": {revision(e.Rules)}, "enabled": {"true"}, "ips_min": {"4"}, "dedup_limit": {"0"}, "template_id": {"logcat_ips_event"}, "exclude_keywords": {"updated-filter"}}
	next, err := updateEntity(e.Rules, "/alerts", f)
	if err != nil {
		t.Fatal(err)
	}
	e2 := mustEngine(t, next, c)
	ev, st := e2.Parse(Packet{"<5>time=2026-12-16 00:00:00;device_type=IPS;manufacturers=nsfocus;log_type=ips;danger_degree=3;event=[123]Test attack;src_addr=192.0.2.10;dst_addr=192.0.2.20;proto=HTTP;breaking_sighn=0", "192.0.2.11", time.Now()})
	if st != "parsed" || len(e2.Evaluate(*ev)) != 0 {
		t.Fatal(st, ev)
	}
	ev.Fields["severity"] = "4"
	ev.Fields["severity_label"] = "严重"
	ds := e2.Evaluate(*ev)
	if len(ds) != 1 || ds[0].CountDedup != 0 || !strings.Contains(ds[0].Alert.Title, "严重") || ds[0].ExcludeKeywords[0] != "updated-filter" {
		t.Fatal(ds)
	}
	f.Set("op", "delete_entity")
	if _, err = updateEntity(e.Rules, "/alerts", f); err == nil {
		t.Fatal("deleted builtin")
	}
	f.Set("op", "save_entity")
	f.Set("ips_min", "9")
	next, err = updateEntity(e.Rules, "/alerts", f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = compileRules(next, c); err == nil {
		t.Fatal("invalid threshold accepted")
	}
}

func TestV172PartialControls(t *testing.T) {
	s := `<158>Dec 14 17:10:43 skyeye SyslogClient[1]: 2026-12-14 17:10:43|!192.0.2.12|!alarm|!{"hazard_rating":"高危","_origin":{"rule_name":"Test","sip":"192.0.2.1","dip":"192.0.2.2"},"uncompleted":"`
	s += strings.Repeat("x", 2048-len(s))
	e := mustEngine(t, defaultRules(), defaults())
	ev, st := e.Parse(Packet{s, "192.0.2.12", time.Now()})
	if st != "partial" || ev == nil || len(e.Evaluate(*ev)) != 0 {
		t.Fatal(st, ev)
	}
	for i := range e.Rules.BuiltinPolicies {
		if e.Rules.BuiltinPolicies[i].ID == "skyeye" {
			e.Rules.BuiltinPolicies[i].AllowPartial = true
		}
	}
	ds := e.Evaluate(*ev)
	if len(ds) != 1 || !strings.Contains(ds[0].Alert.Title, "部分解析") {
		t.Fatal(ds)
	}
	delete(ev.Fields, "dst_ip")
	if len(e.Evaluate(*ev)) > 0 {
		t.Fatal("incomplete endpoints allowed")
	}
	dup := strings.Replace(s, `"hazard_rating":"高危"`, `"hazard_rating":"高危","hazard_rating":"低危"`, 1)
	if _, st = e.Parse(Packet{dup, "192.0.2.12", time.Now()}); st != "failed" {
		t.Fatal("duplicate accepted", st)
	}
	if _, st = e.Parse(Packet{s[:200], "192.0.2.12", time.Now()}); st != "failed" {
		t.Fatal("short malformed accepted", st)
	}
	audit := "user=sample;loginip=192.0.2.1;time=2026-12-14 00:00:00;log_type=2;msg=sample"
	if _, st = e.Parse(Packet{audit, "192.0.2.12", time.Now()}); st != "unmatched" {
		t.Fatal("unregistered audit classified", st)
	}
	_ = fmt.Sprint(ds)
}
