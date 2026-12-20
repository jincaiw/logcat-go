package main

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalAcceptanceReplay(t *testing.T) {
	dir := os.Getenv("LOGCAT_QA_LOGS")
	if dir == "" {
		t.Skip("set LOGCAT_QA_LOGS")
	}
	rs := defaultRules()
	rs.Devices = []Device{{ID: "ips1", Name: "ips1", IP: "192.0.2.11", Type: "IPS", ParserIDs: []string{"ips"}}}
	e := mustEngine(t, rs, defaults())
	e = mustEngine(t, setSafeRule(e.Rules, true, true), defaults())
	for _, name := range []string{"SkyEye", "ips", "waf"} {
		z, err := zip.OpenReader(filepath.Join(dir, name+"-log.zip"))
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		ids := map[string]bool{}
		start := time.Now()
		for _, file := range z.File {
			if !strings.HasSuffix(file.Name, ".txt") {
				continue
			}
			r, err := file.Open()
			if err != nil {
				t.Fatal(err)
			}
			sc := bufio.NewScanner(r)
			for sc.Scan() {
				line := sc.Text()
				if line == "" {
					continue
				}
				ip := "192.0.2.30"
				if name == "ips" {
					ip = "192.0.2.11"
				}
				ev, status := e.Parse(Packet{line, ip, start})
				counts[status]++
				if name == "SkyEye" && !strings.Contains(line, "|!alarm|!") {
					if ev != nil {
						counts["wrong"]++
					}
					continue
				}
				if ev == nil {
					counts["missing"]++
					continue
				}
				f := ev.Fields
				counts[ev.ParserID]++
				if name == "SkyEye" {
					if len(skyLines(f)) != 10 || f["event_subtype"] != "alarm" {
						counts["wrong"]++
					}
					if f["src_ip"] != "" && f["dst_ip"] != "" {
						counts["endpoints"]++
					}
				}
				if name == "waf" && status == "parsed" {
					var m map[string]any
					if i := strings.Index(line, "{"); i >= 0 && json.Unmarshal([]byte(line[i:]), &m) == nil {
						for _, k := range []string{"src_ip", "dst_ip", "event_id", "method"} {
							if v, ok := m[k].(string); ok && v != f[k] {
								counts["diff_"+k]++
							}
						}
					}
				}
				for _, d := range e.Evaluate(*ev) {
					counts["decisions"]++
					if name == "waf" {
						ids[d.Key] = true
					}
					if name != "ips" && len(strings.Split(d.Alert.Content, "\n")) != 10 {
						counts["wrong"]++
					}
				}
			}
			if sc.Err() != nil {
				t.Fatal(sc.Err())
			}
			r.Close()
		}
		z.Close()
		t.Log(name, counts, len(ids), time.Since(start))
		for k, v := range counts {
			if strings.HasPrefix(k, "diff_") && v > 0 {
				t.Error(k, v)
			}
		}
		if counts["missing"]+counts["wrong"] > 0 {
			t.Fail()
		}
		if name == "SkyEye" && (counts["partial"] != 521 || counts["unmatched"] != 29634 || counts["endpoints"] != 521) {
			t.Fail()
		}
		if name == "ips" && (counts["parsed"] != 150 || counts["partial"] != 1) {
			t.Fail()
		}
		if name == "waf" && (counts["parsed"] != 6329 || counts["partial"] != 1299 || len(ids) != 126) {
			t.Fail()
		}
	}
}
