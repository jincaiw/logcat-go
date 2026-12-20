package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestLabDetection(t *testing.T) {
	for _, tc := range []struct{ raw, op, src string }{
		{`{"client":{"ip":"192.0.2.1"},"name":"ok"}`, "json", "client.ip"},
		{"<134>Dec 17 10:20:30 Firewall attack_type=SQL注入;src=192.168.1.10;dst=10.0.0.1;level=high;action=deny", "kv", "src"},
		{`src=192.0.2.1 event="port down"`, "kv_quoted", "src"},
		{"CEF:0|D|D|1|1|down|5|src=192.0.2.1", "cef", "src"},
		{"LEEF:2.0|D|D|1|down|x5E|src=192.0.2.1", "leef", "src"},
	} {
		d := detectFormat([]string{tc.raw, tc.raw, "unrelated"})
		if d.Step.Op != tc.op || d.Mapping["src_ip"] != tc.src || d.Matched != 2 || len(d.Missed) != 1 || d.Missed[0] != 3 {
			t.Errorf("%+v", d)
		}
	}
	for _, s := range []string{"", strings.Repeat("a\n", 33), strings.Repeat("a", 65508), strings.Repeat("a", 262145)} {
		if _, err := sampleLines(s); err == nil {
			t.Fatal("sample size")
		}
	}
	if d := detectFormat([]string{`{"a":1,"a":2}`}); d.Matched > 0 {
		t.Fatal(d)
	}
}

func TestBuiltinParserEditorMatchesCustomViewAndProtectsDelete(t *testing.T) {
	rs := defaultRules()
	rs.BuiltinAdapters, _ = builtinAdapters(defaults(), rs)
	ed, err := makeEditor(rs, "/parsers", "ips", "edit")
	if err != nil {
		t.Fatal(err)
	}
	if ed.NoDelete == false || ed.Original != "ips" {
		t.Fatalf("unexpected built-in editor: %+v", ed)
	}
	custom, err := makeEditor(rs, "/parsers", "waf_example", "edit")
	if err != nil || custom.NoDelete {
		t.Fatalf("built-in and custom editor diverged: builtin=%+v custom=%+v err=%v", ed, custom, err)
	}
	builtinFields, customFields := map[string]bool{}, map[string]bool{}
	for _, f := range ed.Fields {
		builtinFields[f.Key] = true
	}
	for _, f := range custom.Fields {
		customFields[f.Key] = true
	}
	for key := range customFields {
		if key != "fallback_only" && !builtinFields[key] {
			t.Fatalf("built-in editor is missing shared field %s", key)
		}
	}
}
func TestLabGrok(t *testing.T) {
	for _, pat := range []string{"x", "%{IP:ip}%{IP:ip}", "%{UNKNOWN:a}", "%{IP:@base.foo}", "%{WORD:}"} {
		if _, err := compileGrok(ParseStep{Arg: pat}); err == nil {
			t.Error(pat)
		}
	}
	decode, err := compileGrok(ParseStep{Arg: "a.+ %%{literal} %{IP:src_ip} %{PORT:dst_port} %{WORD:event_name}"})
	if err != nil {
		t.Fatal(err)
	}
	if decode("a.+ %{literal} ::1 443 事件")["event_name"] != "事件" {
		t.Fatal("match")
	}
	for _, s := range []string{"a.+ %{literal} ABC 443 ok", "a.+ %{literal} ::1 70000 ok", "a123 %{literal} ::1 443 ok"} {
		if decode(s) != nil {
			t.Fatal(s)
		}
	}
}
func TestLabLibrary(t *testing.T) {
	for name, p := range parserLibrary() {
		if _, err := unpack(pretty(p)); err != nil {
			t.Fatal(name, err)
		}
		p.Info.Cases[0].Expect["src_ip"] = "unexpected"
		if _, err := unpack(pretty(p)); err == nil {
			t.Error("bad case", name)
		}
	}
	p := parserLibrary()["通用 JSON"]
	raw := pretty(p)
	for _, bad := range []string{strings.Replace(raw, `"schema": 1`, `"schema": 2`, 1), raw + "{}", `{"schema":1,` + raw[1:], `{"source_ips":["127.0.0.1"],` + raw[1:], strings.Repeat(" ", 131073)} {
		if _, err := unpack(bad); err == nil {
			t.Fatal("invalid package accepted")
		}
	}
	e := mustEngine(t, defaultRules(), defaults())
	for _, entry := range e.Rules.parserRegistry() {
		pack := packFor(e.lookupParser(entry.ID).ParserRule)
		raw := pretty(pack)
		if strings.Contains(raw, "192.0.2.20") || strings.Contains(raw, "source_ips") || strings.Contains(raw, "enabled") {
			t.Error("scope exported")
		}
		if _, err := unpack(raw); err != nil {
			t.Error(entry.ID, err)
		}
	}
}
func TestLabConflictAndIsolation(t *testing.T) {
	r := wafRules()
	e := mustEngine(t, r, defaults())
	f := url.Values{"edit_revision": {revision(e.Rules)}, "enabled": {"true"}, "id": {"newparser"}, "steps": {`[{"op":"json"}]`}, "device_type": {"WAF"}, "priority": {"100"}, "mapping": {"event_name = attack_name"}, "source_ips": {"192.0.2.20"}}
	next, err := updateEntity(e.Rules, "/parsers", f)
	if err != nil {
		t.Fatal(err)
	}
	draft := mustEngine(t, next, defaults())
	rows, _, err := trialBatch(e, draft, "newparser", "192.0.2.20", []string{wafSample, "{"})
	if err != nil || rows[0].Auto != "ambiguous" || rows[0].Fields["event_name"] != "SQL注入" || rows[1].Trace[0].Status != "failed" {
		t.Fatal(rows, err)
	}
	if e.lookupParser("newparser") != nil {
		t.Fatal("draft leaked")
	}
	next.Parsers[1].Priority = 101
	next.Parsers[1].SourceIPs = nil
	next.Devices = []Device{{ID: "device", IP: "192.0.2.20", Name: "gateway", Type: "WAF", ParserIDs: []string{"waf_example"}}}
	if err := attachParser(&next, "newparser", "device"); err != nil {
		t.Fatal(err)
	}
	d := mustEngine(t, next, defaults())
	rows, _, err = trialBatch(e, d, "newparser", "192.0.2.20", []string{wafSample})
	if err != nil || rows[0].Winner != "newparser" {
		t.Fatal(rows, err)
	}
}
func TestLabHTTP(t *testing.T) {
	dir := t.TempDir()
	s := newService(defaults(), dir)
	defer s.cancel()
	w := &Web{s: s, a: newAuth(credential("admin", "testpassword"), dir+"/admin.json")}
	k, _ := w.a.login("127.0.0.1", "admin", "testpassword")
	session, _ := w.a.session(k)
	before := s.engine.Load()
	call := func(method string, f url.Values, logged bool) int {
		req := httptest.NewRequest(method, "/parser-lab", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if logged {
			req.AddCookie(&http.Cookie{Name: "logcat_session", Value: k})
		}
		rec := httptest.NewRecorder()
		w.ServeHTTP(rec, req)
		return rec.Code
	}
	f := url.Values{"task": {"detect"}, "sample": {wafSample}}
	if call("GET", nil, false) != 303 || call("POST", f, true) != 403 {
		t.Fatal("auth")
	}
	f.Set("csrf", session.CSRF)
	if call("POST", f, true) != 400 {
		t.Fatal("stale")
	}
	f.Set("edit_revision", revision(before.Rules))
	if call("POST", f, true) != 200 || s.engine.Load() != before {
		t.Fatal("detect")
	}
	t.Setenv("LOGCAT_PARSER_MODEL", "")
	if _, err := askLocalModel(context.Background(), "test", "redacted"); err == nil {
		t.Fatal("disabled")
	}
	t.Setenv("LOGCAT_PARSER_MODEL", "demo")
	if _, err := askLocalModel(context.Background(), "test", ""); err == nil {
		t.Fatal("missing confirmation")
	}
}

type labTransport func(*http.Request) (*http.Response, error)

func (f labTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestLabModelResponse(t *testing.T) {
	t.Setenv("LOGCAT_PARSER_MODEL", "mock")
	for _, valid := range []bool{true, false} {
		raw, err := generatePack(context.Background(), "redacted-only", labTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "http://127.0.0.1:11434/api/generate" || req.Method != "POST" {
				t.Fatal(req.URL)
			}
			data, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(data), "redacted-only") {
				t.Fatal("missing sample")
			}
			out := pretty(parserLibrary()["通用 KV"])
			if !valid {
				out = `{"enabled":true,"schema":1}`
			}
			payload, _ := json.Marshal(map[string]string{"response": out})
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(payload)))}, nil
		}))
		if (err == nil) != valid || strings.Contains(raw, `"cases"`) {
			t.Fatal(valid, raw, err)
		}
	}
}

func TestLabHistoryAndRegression(t *testing.T) {
	d := t.TempDir()
	s := newService(defaults(), d)
	defer s.cancel()
	w := &Web{s: s, rules: d + "/rules.json"}
	p := parserLibrary()["通用 JSON"]
	r := defaultRules()
	r.Parsers = append(r.Parsers, ParserRule{ID: "demo", Info: &p.Info, Type: "pipeline", Steps: p.Steps, DeviceType: p.Device, Mapping: p.Mapping})
	if err := w.applyRules(r); err != nil {
		t.Fatal(err)
	}
	active := s.engine.Load()
	saved, _ := os.ReadFile(w.rules)
	next, err := decodeRules(saved)
	if err != nil {
		t.Fatal(err)
	}
	next.Parsers[1].Info.Cases = nil
	next.Parsers[1].Mapping["src_ip"] = "absent"
	if w.applyRules(next) == nil || s.engine.Load() != active {
		t.Fatal("old regression bypassed")
	}
	actual, _ := os.ReadFile(w.rules)
	if string(actual) != string(saved) {
		t.Fatal("changed disk")
	}
	next.Parsers[1].Mapping["src_ip"] = "src"
	next.Parsers[1].Info.Version = "2"
	if err := w.applyRules(next); err != nil {
		t.Fatal(err)
	}
	snapshot := w.previousPack(s.engine.Load().lookupParser("demo"))
	if snapshot == nil || snapshot.Pack.Info.Version != "1" || w.previousPack(active.lookupParser("demo")) != nil {
		t.Fatal("invalid previous version")
	}
}

func TestLabExample(t *testing.T) {
	b, err := os.ReadFile("../examples/parser-firewall-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unpack(string(b)); err != nil {
		t.Fatal(err)
	}
}
