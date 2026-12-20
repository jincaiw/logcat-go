package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRFC5424StructuredAndDuplicateKeys(t *testing.T) {
	e := mustEngine(t, wafRules(), defaults())
	for _, h := range []string{`<134>1 2026-12-15T00:00:00Z host waf - - [example@32473 a="x\]y" b="a\"b"][meta x="v"] `, `<134>1 2026-12-15T00:00:00Z host waf - - - `, `<134>Dec 15 12:00:00 host waf[42]: `} {
		ev, status := e.Parse(Packet{h + wafSample, "192.0.2.20", time.Now()})
		if status != "parsed" || ev.Fields["event_name"] != "SQL注入" {
			t.Fatal(status, ev, h)
		}
	}
	for _, bad := range []string{strings.Replace(wafSample, `"log_type":"attack"`, `"log_type":"access","log_type":"attack"`, 1), strings.Replace(wafSample, `"cookie":"secret"`, `"extra":{"x":1,"x":2}`, 1), `<134>1 2026-12-15T00:00:00Z host waf - - [bad a="unclosed] ` + wafSample} {
		if ev, status := e.Parse(Packet{bad, "192.0.2.20", time.Now()}); ev != nil || status != "failed" {
			t.Fatal(status, ev)
		}
	}
	// A field-limit failure is deterministic, not dependent on Go map order.
	m := map[string]any{}
	_ = json.Unmarshal([]byte(wafSample), &m)
	for i := 0; i < 520; i++ {
		m[fmt.Sprintf("extra%d", i)] = i
	}
	b, _ := json.Marshal(m)
	for i := 0; i < 3; i++ {
		if ev, status := e.Parse(Packet{string(b), "192.0.2.20", time.Now()}); ev != nil || status != "failed" {
			t.Fatal(status)
		}
	}
}
func TestLegacyBounds(t *testing.T) {
	c := defaults()
	if parse("device_type=IPS;event=test;src_addr=10.0.0.1;dst_addr=10.0.0.2;danger_degree=99", c) != nil {
		t.Fatal("invalid severity alerted")
	}
	c.CPU = 0
	if parse("cpu_ratio=0", c) == nil {
		t.Fatal("configured zero threshold ignored")
	}
}
func TestRetryAfterTotalFailureAndSourceIsolation(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() {
			http.Error(w, "failure", 500)
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer h.Close()
	c := defaults()
	c.SendURL = h.URL
	c.PushEnabled = true
	c.Retries = 1
	c.Notes = []string{"test"}
	s := newService(c, t.TempDir())
	defer s.cancel()
	a := &Alert{"test", "e", "s", "d", "content"}
	s.process(a, "legacy_ips", "192.0.2.1")
	fail.Store(false)
	s.process(a, "legacy_ips", "192.0.2.1")
	s.process(a, "legacy_ips", "192.0.2.1")
	s.process(a, "legacy_ips", "192.0.2.2")
	if calls.Load() != 3 || s.st.Failed.Load() != 1 || s.st.Sent.Load() != 2 || s.st.Duplicates.Load() != 1 {
		t.Fatal(s.stats())
	}
	fail.Store(true)
	d := Decision{Alert: a, Key: "key", Window: time.Minute}
	s.processRule(d)
	fail.Store(false)
	s.processRule(d)
	s.processRule(d)
	if calls.Load() != 5 || s.st.Duplicates.Load() != 2 {
		t.Fatal(s.stats())
	}
}
func TestPartialDelivery(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["notesid"] == "b" {
			http.Error(w, "failure", 500)
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer h.Close()
	c := defaults()
	c.SendURL = h.URL
	c.PushEnabled = true
	c.Retries = 1
	c.Notes = []string{"a", "b"}
	s := newService(c, t.TempDir())
	defer s.cancel()
	s.process(&Alert{"test", "e", "s", "d", "content"})
	if s.st.Partial.Load() != 1 || s.st.Sent.Load() != 0 || s.st.Failed.Load() != 0 || s.st.RecipientOK.Load() != 1 || s.st.RecipientFailed.Load() != 1 {
		t.Fatal(s.stats())
	}
}
func TestSlowNotificationDoesNotBlockIngestion(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer h.Close()
	defer close(release)
	c := defaults()
	c.SendURL = h.URL
	c.PushEnabled = true
	c.Workers = 1
	c.Retries = 1
	c.Notes = []string{"a"}
	c.Timeout = 10
	s := newService(c, t.TempDir())
	defer s.cancel()
	s.engine.Store(mustEngine(t, wafRules(), c))
	s.startWorkers()
	for i := 0; i < 30; i++ {
		s.jobs <- incoming{Packet: Packet{strings.Replace(wafSample, "/login", fmt.Sprintf("/login%d", i), 1), "192.0.2.20", time.Now()}}
	}
	close(s.jobs)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("no push")
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.st.Parsed.Load() != 30 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.st.Parsed.Load() != 30 || s.st.Sent.Load() != 0 || len(s.notify) == 0 {
		t.Fatal(s.stats())
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "raw", time.Now().Format("2006-01-02")+".log"))
	if err != nil || strings.Count(string(raw), `"log_type":"attack"`) != 30 {
		t.Fatal("raw not preserved", err)
	}
	s.cancel() // queued notifications explicitly counted on shutdown
	// unblock server via deferred release; HTTP client's context cancellation releases workers.
	s.wg.Wait()
	if s.st.ShutdownDropped.Load() == 0 {
		t.Fatal(s.stats())
	}
}
func TestInFlightWindow(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	defer h.Close()
	c := defaults()
	c.SendURL = h.URL
	c.PushEnabled = true
	c.Retries = 1
	c.Notes = []string{"a"}
	s := newService(c, t.TempDir())
	defer s.cancel()
	d := Decision{Alert: &Alert{"test", "e", "s", "d", "content"}, Key: "key", Window: time.Millisecond}
	done := make(chan struct{})
	go func() { s.processRule(d); close(done) }()
	<-entered
	time.Sleep(10 * time.Millisecond)
	s.processRule(d)
	close(release)
	<-done
	if calls.Load() != 1 || s.st.Duplicates.Load() != 1 {
		t.Fatal(s.stats())
	}
}
func TestNotifyReady(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.sock")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	if err = notifyReady(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 64)
	n, _, err := conn.ReadFromUnix(b)
	if err != nil || string(b[:n]) != "READY=1" {
		t.Fatal(err, string(b[:n]))
	}
}
func TestStrictConfigAndRules(t *testing.T) {
	if _, err := parseConfig([]byte(`{"udp_port":9999,"udp_port":1234}`)); err == nil {
		t.Fatal("duplicate config")
	}
	if _, err := decodeRules([]byte(`{"parsers":[],"parsers":[]}`)); err == nil {
		t.Fatal("duplicate rules")
	}
	r := wafRules()
	r.Parsers[0].Type = "regex"
	r.Parsers[0].Pattern = `(?P<x>foo)(?P<x>bar)`
	if _, err := compileRules(r, defaults()); err == nil {
		t.Fatal("duplicate capture")
	}
}

func TestLegacySourceRestriction(t *testing.T) {
	c := defaults()
	c.LegacySourceIPs = []string{"192.0.2.9"}
	e := mustEngine(t, defaultRules(), c)
	p := Packet{"cpu_ratio=90%", "192.0.2.10", time.Now()}
	if ev, _ := e.Parse(p); ev != nil {
		t.Fatal("untrusted legacy")
	}
	p.addr = "192.0.2.9"
	if ev, status := e.Parse(p); ev == nil || status != "parsed" {
		t.Fatal(status)
	}
}
