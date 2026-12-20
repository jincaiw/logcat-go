package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sampleChannel(id, endpoint string) Channel {
	return Channel{ID: id, Name: id, Enabled: true, URL: endpoint, Redirect: endpoint + "/detail", Notes: []string{id}, Retries: 1, Timeout: 2}
}
func TestChannelFanout(t *testing.T) {
	got := make(chan map[string]string, 12)
	mock := func(path string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Error("bad request")
			}
			body["server"] = path
			got <- body
			if path == "b" {
				w.WriteHeader(500)
				return
			}
			w.Write([]byte(`{"status":"ok"}`))
		}))
	}
	a, b := mock("a"), mock("b")
	defer a.Close()
	defer b.Close()
	c := defaults()
	c.SendURL = a.URL
	c.PushEnabled = true
	rs := mustEngine(t, defaultRules(), c).Rules
	rs.Channels = []Channel{sampleChannel("a", a.URL), sampleChannel("b", b.URL)}
	rs.Channels[0].Notes = []string{"alpha", "beta"}
	rs.Channels[1].Retries = 2
	rs.Templates = append(rs.Templates, MessageTemplate{"brief", "brief {{.event_name}}", "from {{.src_ip}}"})
	for i, p := range rs.BuiltinPolicies {
		if p.ID == "ips" {
			rs.BuiltinPolicies[i].Routes = []Route{{"a", "brief"}, {"b", "standard_event"}}
		}
	}
	rs, err := decodeRules([]byte(pretty(rs)))
	if err != nil {
		t.Fatal(err)
	}
	e := mustEngine(t, rs, c)
	ev, _ := e.Parse(Packet{"device_type=IPS;event=test;src_addr=10.0.0.1;dst_addr=10.0.0.2;danger_degree=4", "192.0.2.9", time.Now()})
	ds := e.Evaluate(*ev)
	if len(ds) != 2 {
		t.Fatal(ds)
	}
	s := newService(c, t.TempDir())
	defer s.cancel()
	_, ready := previewDecisions(c, ds)
	if ready != 2 || len(got) != 0 {
		t.Fatal("preview")
	}
	for _, d := range ds {
		s.processLegacy(d, d.RuleID, ev.DeviceIP)
	}
	if len(got) != 4 {
		t.Fatal(len(got))
	}
	for _, id := range []string{"alpha", "beta", "b", "b"} {
		m := <-got
		if m["notesid"] != id {
			t.Fatal(m)
		}
		if id == "b" {
			if m["server"] != "b" || m["url"] != b.URL+"/detail" || !strings.Contains(m["title"], "日志告警") {
				t.Fatal(m)
			}
		} else if m["server"] != "a" || m["url"] != a.URL+"/detail" || m["content"] != "from 10.0.0.1" {
			t.Fatal(m)
		}
	}
	s.processLegacy(ds[0], ds[0].RuleID, ev.DeviceIP)
	if len(got) != 0 || s.st.Duplicates.Load() != 1 || s.st.Failed.Load() != 1 || s.st.Sent.Load() != 1 {
		t.Fatal(s.stats())
	}
	rs.Channels[1].Enabled = false
	ds = mustEngine(t, rs, c).Evaluate(*ev)
	_, ready = previewDecisions(c, ds)
	if ready != 1 {
		t.Fatal(ready)
	}
	s.processLegacy(ds[1])
	s.c.PushEnabled = false
	s.processLegacy(ds[0])
	if len(got) != 0 || s.st.Disabled.Load() != 2 {
		t.Fatal(s.stats())
	}
}
func TestChannelValidation(t *testing.T) {
	c := defaults()
	for _, bad := range []string{"missing", "duplicate", "template", "url", "recipients", "reserved", "redirect", "retry"} {
		r := defaultRules()
		r.Channels = []Channel{sampleChannel("one", "http://127.0.0.1:1")}
		a := &r.Alerts[0]
		a.Routes = []Route{{"one", "standard_event"}}
		switch bad {
		case "missing":
			r.Channels = nil
		case "duplicate":
			a.Routes = append(a.Routes, a.Routes[0])
		case "template":
			a.Routes[0].TemplateID = "missing"
		case "url":
			r.Channels[0].URL = "file:///tmp"
		case "recipients":
			r.Channels[0].Notes = []string{"a", "a"}
		case "reserved":
			r.Channels[0].ID = "default"
		case "redirect":
			r.Channels[0].Redirect = "javascript:void(0)"
		case "retry":
			r.Channels[0].Retries = 0
		}
		if _, err := compileRules(r, c); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}
func TestChannelVendorTemplates(t *testing.T) {
	c := defaults()
	for _, parser := range []string{"skyeye", "waf_example"} {
		r := defaultRules()
		r.LegacyAlerts["skyeye"] = false
		r.Channels = []Channel{sampleChannel("one", "http://127.0.0.1:1")}
		r.Templates = append(r.Templates, MessageTemplate{"short", "Hello", "短消息 {{.event_name}}"})
		r.Alerts = []AlertRule{{ID: "custom", Enabled: true, ParserID: parser, Conditions: []Condition{{"event_kind", "eq", "attack"}}, TemplateID: "standard_event", Routes: []Route{{"default", ""}, {"one", "short"}}}}
		e := mustEngine(t, r, c)
		ev := Event{ParserID: parser, Fields: map[string]string{"event_name": "demo", "event_kind": "attack", "event_id": "1", "event_time": "2026-01-01 00:00:00"}}
		ds := e.Evaluate(ev)
		if len(ds) != 2 || ds[0].Key == ds[1].Key || ds[1].Alert.Content != "短消息 demo" || !strings.Contains(ds[0].Alert.Title, "日志告警") {
			t.Fatal(parser, ds)
		}
	}
}

func TestChannelUDP(t *testing.T) {
	hits := make(chan string, 8)
	mock := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var m map[string]string
			if json.NewDecoder(r.Body).Decode(&m) != nil || m["notesid"] != name || m["content"] != name+" SQL注入" || m["url"] != "http://"+r.Host+"/detail" {
				t.Errorf("wrong payload %s %v", name, m)
			}
			hits <- name
			w.Write([]byte(`{"status":"ok"}`))
		}))
	}
	a, b := mock("east"), mock("west")
	defer a.Close()
	defer b.Close()
	c := defaults()
	c.Workers = 2
	c.PushEnabled = true
	c.SendURL = "http://127.0.0.1:1/"
	s := newService(c, t.TempDir())
	defer s.cancel()
	r := wafRules()
	r.Parsers[0].SourceIPs = []string{"127.0.0.1"}
	for name, server := range map[string]*httptest.Server{"east": a, "west": b} {
		r.Channels = append(r.Channels, sampleChannel(name, server.URL))
		r.Templates = append(r.Templates, MessageTemplate{name, "事件", name + " {{.event_name}}"})
		r.Alerts[0].Routes = append(r.Alerts[0].Routes, Route{name, name})
	}
	s.engine.Store(mustEngine(t, r, c))
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s.startWorkers()
	done := make(chan struct{})
	go func() { s.runUDP(conn); close(done) }()
	for i := 0; i < 2; i++ {
		if _, err := client.Write([]byte(wafSample)); err != nil {
			t.Error(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.st.Received.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	conn.Close()
	<-done
	s.wg.Wait()
	if len(hits) != 2 || <-hits == <-hits || s.st.AlertMatched.Load() != 2 || s.st.Sent.Load() != 2 || s.st.Duplicates.Load() != 2 {
		t.Fatal(s.stats())
	}
}

func TestChannelDefaults(t *testing.T) {
	c := defaults()
	r := defaultRules()
	e := mustEngine(t, r, c)
	ev := Event{ParserID: "ips", Fields: map[string]string{"severity": "4", "event_name": "incident", "src_ip": "192.0.2.2", "dst_ip": "192.0.2.3"}}
	ds := e.Evaluate(ev)
	if len(ds) != 1 || ds[0].channel != nil || *ds[0].Alert != *legacyAlert(ev, c) {
		t.Fatal(ds)
	}
	r = e.Rules
	r.Channels = []Channel{sampleChannel("one", "http://127.0.0.1:1")}
	if rejectImplicitDelete(r, e.Rules) == nil {
		t.Fatal("implicit deletion allowed")
	}
	r.Templates = append(r.Templates, MessageTemplate{"logcat_original", "new title", "updated {{.original_title}}"})
	ds = mustEngine(t, r, c).Evaluate(ev)
	if len(ds) != 1 || ds[0].Alert.Title != "new title" || !strings.HasPrefix(ds[0].Alert.Content, "updated IPS") {
		t.Fatal(ds)
	}
}
