package main

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func eachReal(t *testing.T, name string, fn func(string)) {
	t.Helper()
	dir := os.Getenv("LOGCAT_QA_LOGS")
	if dir == "" {
		t.Skip("现场样本仅在本地显式提供")
	}
	z, err := zip.OpenReader(filepath.Join(dir, name+"-log.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	for _, f := range z.File {
		if !strings.HasSuffix(f.Name, ".txt") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if len(sc.Bytes()) > 0 {
				fn(sc.Text())
			}
		}
		r.Close()
		if sc.Err() != nil {
			t.Fatal(sc.Err())
		}
	}
}

type realSource struct {
	Name, ID, Device string
	Count            int
}

var realSources = []realSource{{"ips", "ips", "IPS", 151}, {"SkyEye", "skyeye", "SkyEye", 30155}, {"waf", safeLineID, "WAF", 7628}}

const realIP = "192.0.2.31"

func realEngine(t *testing.T, source realSource, ids ...string) *Engine {
	r := defaultRules()
	r.Devices = []Device{{ID: "demo", Name: "QA", IP: realIP, Type: source.Device, ParserIDs: ids}}
	return mustEngine(t, r, defaults())
}

// Compare all output including private decision flags and deduplication keys.
// Emit only a per-packet digest, never captured addresses or message bodies.
func TestRealFingerprint(t *testing.T) {
	for _, source := range realSources {
		base := realEngine(t, source, source.ID)
		engines := []*Engine{base, mustEngine(t, setSafeRule(base.Rules, true, false), defaults()), mustEngine(t, setSafeRule(base.Rules, true, true), defaults())}
		var report strings.Builder
		stats := map[string]int{}
		count := 0
		eachReal(t, source.Name, func(line string) {
			count++
			h := sha256.New()
			json.NewEncoder(h).Encode(line)
			for ix, input := range []string{line, strings.TrimSpace(strings.ToValidUTF8(line, "�"))} {
				ev, st := base.Parse(Packet{input, realIP, time.Unix(1700000000, 0).UTC()})
				fmt.Fprint(h, st)
				json.NewEncoder(h).Encode(ev)
				if ev == nil {
					continue
				}
				for i, e := range engines {
					decisions := e.Evaluate(*ev)
					json.NewEncoder(h).Encode(decisions)
					for _, d := range decisions {
						json.NewEncoder(h).Encode([]any{d.Key, d.Window, d.Builtin, d.CountDedup, d.ExcludeKeywords, d.ContentOnly, d.WAF, d.WAFTime, d.DeviceIP, d.routes})
					}
					if ix == 0 {
						stats[fmt.Sprint(i)] += len(decisions)
					}
				}
			}
			fmt.Fprintf(&report, "%x\n", h.Sum(nil))
		})
		if count != source.Count {
			t.Errorf("unexpected size %d", count)
		}
		if dir := os.Getenv("LOGCAT_COMPARE_DIR"); dir != "" {
			want, err := os.ReadFile(filepath.Join(dir, source.Name+".sha256"))
			if err != nil {
				t.Fatal(err)
			}
			if string(want) != report.String() {
				lines := strings.Split(report.String(), "\n")
				for i, v := range strings.Split(string(want), "\n") {
					if i >= len(lines) || v != lines[i] {
						t.Fatalf("%s 结果不同，第 %d 条", source.Name, i+1)
					}
				}
				t.Fatal("行数不同")
			}
		}
		if dir := os.Getenv("LOGCAT_DIGEST_DIR"); dir != "" {
			if err := os.WriteFile(filepath.Join(dir, source.Name+".sha256"), []byte(report.String()), 0600); err != nil {
				t.Fatal(err)
			}
		}
		t.Log(source.Name, count, stats)
	}
}

// Exercise the locally installed routing table without constructing a Service
// or opening notification transports. Never include state files in fixtures.
func TestInstalledRulesReplay(t *testing.T) {
	dir := os.Getenv("LOGCAT_QA_STATE")
	if dir == "" {
		t.Skip("set LOGCAT_QA_STATE for read-only local comparison")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	c, err := parseConfig(read("config.json"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := decodeRules(read("rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := mustEngine(t, r, c)
	ips := []string{realIP}
	for _, d := range r.Devices {
		ips = append(ips, d.IP)
	}
	for _, s := range realSources {
		var results strings.Builder
		count := 0
		eachReal(t, s.Name, func(line string) {
			count++
			h := sha256.New()
			for _, ip := range ips {
				p := Packet{strings.TrimSpace(strings.ToValidUTF8(line, "�")), ip, time.Unix(1700000000, 0).UTC()}
				ev, status := e.Parse(p)
				fmt.Fprint(h, status)
				json.NewEncoder(h).Encode(ev)
				if ev != nil {
					for _, d := range e.Evaluate(*ev) {
						json.NewEncoder(h).Encode([]any{d, d.Key, d.Window, d.Builtin, d.CountDedup, d.ExcludeKeywords, d.ContentOnly, d.WAF, d.WAFTime, d.DeviceIP, d.routes})
					}
				}
			}
			fmt.Fprintf(&results, "%x\n", h.Sum(nil))
		})
		name := "local-" + s.Name + ".sha256"
		if target := os.Getenv("LOGCAT_COMPARE_DIR"); target != "" {
			b, err := os.ReadFile(filepath.Join(target, name))
			if err != nil || string(b) != results.String() {
				t.Fatalf("本机配置与基准结果不一致 %s", s.Name)
			}
		}
		if target := os.Getenv("LOGCAT_DIGEST_DIR"); target != "" {
			if err := os.WriteFile(filepath.Join(target, name), []byte(results.String()), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if count != s.Count {
			t.Fatal(count)
		}
		t.Log(s.Name, count, len(ips), "sources")
	}
}
