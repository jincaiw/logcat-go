package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const wafSample = `{"device_type":"WAF","log_type":"attack","attack_name":"SQL注入","risk_level":"high","client_ip":"192.0.2.9","server_ip":"10.0.0.8","server_port":443,"domain":"a.example.com","request_uri":"/login?token=secret","method":"POST","action":"allow","rule_id":"100","cookie":"secret"}`

func wafRules() RuleSet {
	r := defaultRules()
	r.Parsers[0].Enabled = true
	r.Alerts[0].Enabled = true
	return r
}
func mustEngine(t *testing.T, r RuleSet, c Config) *Engine {
	t.Helper()
	e, err := compileRules(r, c)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
func TestUnifiedWAF(t *testing.T) {
	c := defaults()
	e := mustEngine(t, wafRules(), c)
	p := Packet{wafSample, "192.0.2.20:1234", time.Now()}
	ev, status := e.Parse(p)
	if status != "parsed" || ev.Fields["uri"] != "/login" || ev.Fields["severity_rank"] != "3" || ev.Fields["action"] != "未阻断" {
		t.Fatalf("%s %+v", status, ev)
	}
	d := e.Evaluate(*ev)
	if len(d) != 1 || strings.Contains(d[0].Alert.Content, "secret") || !strings.Contains(d[0].Alert.Content, "处置动作：放行（仅告警）") {
		t.Fatal(d)
	}
	key := d[0].Key
	for _, pair := range [][2]string{{"a.example.com", "b.example.com"}, {`"allow"`, `"block"`}, {`"high"`, `"critical"`}} {
		q := p
		q.text = strings.Replace(q.text, pair[0], pair[1], 1)
		v, _ := e.Parse(q)
		x := e.Evaluate(*v)
		if len(x) != 1 || x[0].Key == key {
			t.Fatal("dedup collision", pair)
		}
	}
	for _, pair := range [][2]string{{`"attack"`, `"access"`}, {`"high"`, `"low"`}, {`"high"`, `"bogus"`}, {`"192.0.2.9"`, `"bad"`}} {
		q := p
		q.text = strings.Replace(q.text, pair[0], pair[1], 1)
		v, _ := e.Parse(q)
		if v == nil || len(e.Evaluate(*v)) != 0 {
			t.Fatal("unexpected alert", pair)
		}
	}
	p.addr = "192.0.2.21:1234"
	if v, _ := e.Parse(p); v != nil {
		t.Fatal("untrusted")
	}
	p.addr = "192.0.2.20:1234"
	p.text = "broken"
	if _, status := e.Parse(p); status != "failed" {
		t.Fatal(status)
	}
	e = mustEngine(t, defaultRules(), c)
	p.text = wafSample
	if v, _ := e.Parse(p); v != nil {
		t.Fatal("disabled WAF")
	}
}
func TestUnifiedFormats(t *testing.T) {
	c := defaults()
	r := wafRules()
	p := r.Parsers[0]
	p.ID = "kv"
	p.Type = "kv"
	p.Separator = ";"
	p.Assignment = "="
	p.SourceIPs = []string{"192.0.2.21"}
	r.Parsers = append(r.Parsers, p)
	p.ID = "regex"
	p.Type = "regex"
	p.Pattern = `^(?P<device_type>WAF) (?P<log_type>attack) (?P<attack_name>[^ ]+) (?P<risk_level>high) (?P<client_ip>[^ ]+)$`
	p.SourceIPs = []string{"192.0.2.22"}
	r.Parsers = append(r.Parsers, p)
	e := mustEngine(t, r, c)
	for _, x := range []Packet{{"<5>device_type=WAF;log_type=attack;attack_name=test;risk_level=high;client_ip=192.0.2.9", "192.0.2.21", time.Now()}, {"WAF attack test high 192.0.2.9", "192.0.2.22", time.Now()}, {"<134>1 2026-12-15T00:00:00Z host waf - - - " + wafSample, "192.0.2.20", time.Now()}} {
		ev, status := e.Parse(x)
		if status != "parsed" || ev.Fields["severity_rank"] != "3" {
			t.Fatalf("%s %+v", status, ev)
		}
	}
	p = r.Parsers[0]
	p.ID = "conflict"
	r.Parsers = append(r.Parsers, p)
	e = mustEngine(t, r, c)
	if _, status := e.Parse(Packet{wafSample, "192.0.2.20", time.Now()}); status != "ambiguous" {
		t.Fatal(status)
	}
	r.Parsers[3].Priority = 200
	e = mustEngine(t, r, c)
	if ev, status := e.Parse(Packet{wafSample, "192.0.2.20", time.Now()}); status != "parsed" || ev.ParserID != "conflict" {
		t.Fatal(status)
	}
}
func TestRuleValidation(t *testing.T) {
	c := defaults()
	for _, f := range []func(*RuleSet){func(r *RuleSet) { r.Parsers[0].SourceIPs = nil }, func(r *RuleSet) { r.Templates[0].Title = "{{range .}}x{{end}}" }, func(r *RuleSet) { r.Alerts[0].Conditions = nil }, func(r *RuleSet) { r.Alerts[0].Conditions = []Condition{{"severity_rank", "gte", "3"}} }, func(r *RuleSet) { r.Alerts[0].TemplateID = "missing" }, func(r *RuleSet) { r.Parsers[0].Type = "regex"; r.Parsers[0].Pattern = "[" }} {
		r := wafRules()
		f(&r)
		if _, err := compileRules(r, c); err == nil {
			t.Fatal("invalid rule accepted")
		}
	}
}
func TestIndependentAlerts(t *testing.T) {
	c := defaults()
	e := mustEngine(t, defaultRules(), c)
	ev, status := e.Parse(Packet{"cpu_ratio=10%;mem_heart_log=20/100", "192.0.2.9", time.Now()})
	if status != "parsed" || ev.Fields["cpu_percent"] != "10" || len(e.Evaluate(*ev)) != 0 {
		t.Fatal(status, ev)
	}
	ev, status = e.Parse(Packet{"cpu_ratio=invalid;mem_heart_log=-1", "192.0.2.9", time.Now()})
	if ev != nil || status != "failed" {
		t.Fatal(status, ev)
	}
	r := defaultRules()
	r.LegacyAlerts["ips"] = false
	r.Alerts = append(r.Alerts, AlertRule{ID: "custom_ips", Enabled: true, ParserID: "ips", Conditions: []Condition{{"severity_rank", "gte", "2"}}, TemplateID: "waf"})
	e = mustEngine(t, r, c)
	ev, status = e.Parse(Packet{"device_type=IPS;event=test;src_addr=10.0.0.1;dst_addr=10.0.0.2;danger_degree=2", "192.0.2.9", time.Now()})
	if status != "parsed" || len(e.Evaluate(*ev)) != 1 {
		t.Fatal(status)
	}
}
func TestRulePushUDP(t *testing.T) {
	var count atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		if json.NewDecoder(r.Body).Decode(&m) != nil || m["notesid"] != "test" || !strings.Contains(m["title"], "WAF") || strings.Contains(m["content"], "secret") {
			t.Error("bad payload", m)
		}
		count.Add(1)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer h.Close()
	c := defaults()
	c.SendURL = h.URL
	c.PushEnabled = true
	c.Notes = []string{"test"}
	c.Workers = 2
	s := newService(c, t.TempDir())
	defer s.cancel()
	r := wafRules()
	r.Parsers[0].SourceIPs = []string{"127.0.0.1"}
	s.engine.Store(mustEngine(t, r, c))
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s.startWorkers()
	done := make(chan struct{})
	go func() { s.runUDP(conn); close(done) }()
	client, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, v := range []string{wafSample, wafSample, strings.Replace(wafSample, "a.example.com", "b.example.com", 1), strings.Replace(wafSample, `"attack"`, `"access"`, 1)} {
		if _, err = client.Write([]byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.st.Received.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	conn.Close()
	<-done
	s.wg.Wait()
	if count.Load() != 2 || s.st.Duplicates.Load() != 1 || s.st.WAFParsed.Load() != 4 || s.st.WAFAlerts.Load() != 3 {
		t.Fatal(s.stats(), count.Load())
	}
}
