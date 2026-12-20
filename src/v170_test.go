package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuiltinEditableMigration(t *testing.T) {
	c := defaults()
	c.IPSKeyword = "device_type=IPS"
	c.LegacySourceIPs = []string{"192.0.2.7"}
	e := mustEngine(t, defaultRules(), c)
	log := "device_type=IPS;event=[40688]ARP攻击;src_addr=192.0.2.9;dst_addr=198.51.100.8;danger_degree=3"
	p := Packet{log, "192.0.2.7", time.Now()}
	if ev, _ := e.Parse(p); ev == nil {
		t.Fatal("legacy config not migrated")
	}
	p.addr = "192.0.2.8"
	if ev, _ := e.Parse(p); ev != nil {
		t.Fatal("source scope lost")
	}
	r := e.Rules
	form := url.Values{"edit_revision": {revision(r)}, "id": {"ips"}, "original": {"ips"}, "op": {"save_entity"}, "enabled": {"true"}, "keyword": {"vendor=TEST"}, "source_ips": {"192.0.2.8"}}
	next, err := updateEntity(r, "/parsers", form)
	if err != nil {
		t.Fatal(err)
	}
	e = mustEngine(t, next, c)
	p.text += ";vendor=TEST"
	if ev, _ := e.Parse(p); ev == nil {
		t.Fatal("edit not applied")
	}
	form.Set("edit_revision", revision(e.Rules))
	form.Set("enabled", "false")
	next, err = updateEntity(e.Rules, "/parsers", form)
	if err != nil {
		t.Fatal(err)
	}
	if ev, _ := mustEngine(t, next, c).Parse(p); ev != nil {
		t.Fatal("disabled parsed")
	}
	form.Set("op", "delete_entity")
	if _, err = updateEntity(e.Rules, "/parsers", form); err == nil {
		t.Fatal("deleted builtin")
	}
}
func TestModelTemplateSharedAndFallback(t *testing.T) {
	r := wafRules()
	for i := 0; i < 3; i++ {
		model := "A"
		if i == 2 {
			model = "B"
		}
		r.Devices = append(r.Devices, Device{ID: fmt.Sprintf("d%d", i), Name: fmt.Sprintf("Device%d", i), IP: fmt.Sprintf("192.0.2.%d", 30+i), Type: "WAF", Vendor: "Vendor", Model: model, ParserIDs: []string{"waf_example"}})
	}
	r.Templates = append(r.Templates, MessageTemplate{"a_template", "A {{.device_name}}", "model {{.device_model}}"})
	r.ModelTemplates = []ModelTemplate{{"WAF", "Vendor", "A", "a_template"}}
	e := mustEngine(t, r, defaults())
	for i, d := range r.Devices {
		ev, st := e.Parse(Packet{wafSample, d.IP, time.Now()})
		if st != "parsed" {
			t.Fatal(st)
		}
		ds := e.Evaluate(*ev)
		if len(ds) != 1 {
			t.Fatal(ds)
		}
		if strings.HasPrefix(ds[0].Alert.Title, "A ") != (i < 2) {
			t.Fatal(ds[0].Alert.Title)
		}
	}
	rows := modelRows(r)
	if len(rows) != 2 || rows[0].Count != 2 {
		t.Fatal(rows)
	}
	r.Templates = r.Templates[:1]
	if _, err := compileRules(r, defaults()); err == nil {
		t.Fatal("dangling template accepted")
	}
}
func TestRotationAndPagination170(t *testing.T) {
	dir := t.TempDir()
	base := "logcat-2026-12-16.log"
	for i := 0; i < 30; i++ {
		if err := appendRotated(dir, base, []byte(fmt.Sprintf("%02d %s\n", i, strings.Repeat("x", 120))), 1024, false); err != nil {
			t.Fatal(err)
		}
	}
	files := logFiles(dir, base)
	if len(files) < 3 {
		t.Fatal(files)
	}
	all := ""
	for _, n := range files {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		if len(b) > 1024 {
			t.Fatal(n, len(b))
		}
		all += string(b)
	}
	for i := 0; i < 30; i++ {
		if !strings.Contains(all, fmt.Sprintf("%02d ", i)) {
			t.Fatal("missing", i)
		}
	}
	p := filepath.Join(dir, "page.log")
	var b strings.Builder
	for i := 0; i < 230; i++ {
		fmt.Fprintf(&b, "line-%03d\n", i)
	}
	os.WriteFile(p, []byte(b.String()), 0600)
	one, _ := readLogPage(p, -1, 100)
	two, _ := readLogPage(p, one.Start, 100)
	three, _ := readLogPage(p, two.Start, 100)
	if one.Text != b.String()[130*9:] || strings.Count(two.Text, "\n") != 100 || strings.Count(three.Text, "\n") != 30 || three.Older || newerLogEnd(p, two.End, 100) != one.End {
		t.Fatalf("%+v %+v", two, three)
	}
	c := defaults()
	c.RawDays = 1
	c.LogDays = 1
	s := newService(c, dir)
	defer s.cancel()
	old := filepath.Join(dir, "logcat-2000-01-01.log.1")
	os.WriteFile(old, []byte("old"), 0600)
	s.prune()
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("archive retention failed")
	}
}
