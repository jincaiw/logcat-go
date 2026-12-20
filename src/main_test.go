package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParsers(t *testing.T) {
	c := defaults()
	ipslog := "<5> device_type=IPS;event=[40688]ARP攻击;src_addr=10.0.0.1;dst_addr=10.0.0.2;src_port=0;dst_port=443;danger_degree=3;pkt_data=secret"
	a := parse(ipslog, c)
	if a == nil || a.Title != "IPS告警[高危]: ARP攻击" || !strings.Contains(a.Content, "规则ID: 40688") || strings.Contains(a.Content, "secret") {
		t.Fatalf("IPS: %+v", a)
	}
	if parse(strings.Replace(ipslog, "danger_degree=3", "danger_degree=2", 1), c) != nil {
		t.Fatal("IPS threshold")
	}
	s := `skyeye|!192.0.2.10|!alarm|!{"access_time":"2026-12-15T01:02:03Z","hazard_rating":"严重","_origin":{"rule_name":"攻击行为: SQL注入 - extra","sip":"10.0.0.1","dip":"10.0.0.2","dport":443}}`
	a = parse(s, c)
	if a == nil || a.Title != "SkyEye告警[严重]: 攻击行为: SQL注入 - extra" || !strings.Contains(a.Content, time.Date(2026, 12, 15, 1, 2, 3, 0, time.UTC).Local().Format(time.DateTime)) || !strings.Contains(a.Content, "10.0.0.2:443") {
		t.Fatalf("sky: %+v", a)
	}
	c.SkyLevels = []string{"高危"}
	if parse(s, c) != nil {
		t.Fatal("sky threshold")
	}
	a = parse("device_type=IPS;cpu_ratio=81.9%;mem_heart_log=90/100", c)
	if a == nil || a.Title != "系统监控告警: CPU使用率 81%" {
		t.Fatalf("CPU: %+v", a)
	}
	a = parse("cpu_ratio=10%;mem_heart_log=90/100", c)
	if a == nil || a.Title != "系统监控告警: 内存使用率 90.0%" {
		t.Fatalf("memory: %+v", a)
	}
	if parse("cpu_ratio=0;mem_heart_log=-1", c) != nil {
		t.Fatal("invalid monitoring")
	}
}
func TestPush(t *testing.T) {
	var n atomic.Int32
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		if json.NewDecoder(r.Body).Decode(&m) != nil || m["notesid"] == "" || m["title"] != "test" || m["url"] == "" {
			t.Error("bad payload")
		}
		i := n.Add(1)
		if i == 1 {
			http.Error(w, "retry", 500)
			return
		}
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer h.Close()
	c := defaults()
	c.SendURL = h.URL
	c.PushEnabled = true
	c.Notes = []string{"a", "b"}
	c.Retries = 2
	s := newService(c, t.TempDir())
	defer s.cancel()
	a := &Alert{"test", "e", "s", "d", "content"}
	s.process(a)
	s.process(a)
	s.process(&Alert{"test", "f", "s", "d", "DSM"})
	if n.Load() != 3 || s.st.Sent.Load() != 1 || s.st.Duplicates.Load() != 1 || s.st.Filtered.Load() != 1 || s.st.RecipientOK.Load() != 2 {
		t.Fatal(s.stats())
	}
}
func TestWeb(t *testing.T) {
	d := t.TempDir()
	c := defaults()
	p := filepath.Join(d, "config.json")
	a := filepath.Join(d, "admin.json")
	if e := saveJSON(p, c); e != nil {
		t.Fatal(e)
	}
	cr := credential("admin", "password-12345")
	saveJSON(a, cr)
	s := newService(c, d)
	defer s.cancel()
	web := &Web{s: s, a: newAuth(cr, a), config: p}
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	web.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	web.ServeHTTP(w, httptest.NewRequest("GET", "/login", nil))
	cookie := w.Result().Cookies()[0]
	f := url.Values{"username": {"admin"}, "password": {"password-12345"}, "csrf": {cookie.Value}}
	r = httptest.NewRequest("POST", "/login", strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	web.ServeHTTP(w, r)
	if w.Code != 303 {
		t.Fatal("login", w.Code)
	}
	sess := w.Result().Cookies()[0]
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(sess)
	w = httptest.NewRecorder()
	web.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "运行总览") {
		t.Fatal("dashboard")
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]
	post := func(token string) int {
		c.CPU = 75
		b, _ := json.Marshal(c)
		f := url.Values{"csrf": {token}, "config": {string(b)}}
		r := httptest.NewRequest("POST", "/config", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(sess)
		w := httptest.NewRecorder()
		web.ServeHTTP(w, r)
		return w.Code
	}
	if post("bad") != 403 || post(csrf) != 200 {
		t.Fatal("CSRF/config")
	}
	b, _ := os.ReadFile(p)
	cc, e := parseConfig(b)
	if e != nil || cc.CPU != 75 {
		t.Fatal("config save")
	}
	if s.c.CPU != 80 {
		t.Fatal("running config should not change before restart")
	}
	rb, _ := json.Marshal(wafRules())
	rulePost := func(token, op, body string) *httptest.ResponseRecorder {
		f := url.Values{"csrf": {token}, "op": {op}, "rules": {body}, "sample": {wafSample}, "source": {"192.0.2.20"}}
		r := httptest.NewRequest("POST", "/rules", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(sess)
		w := httptest.NewRecorder()
		web.ServeHTTP(w, r)
		return w
	}
	if rulePost("bad", "save", string(rb)).Code != 403 {
		t.Fatal("rules CSRF")
	}
	before := s.engine.Load()
	if w := rulePost(csrf, "preview", string(rb)); w.Code != 200 || !strings.Contains(w.Body.String(), "测试完成") || s.engine.Load() != before {
		t.Fatal("preview")
	}
	if w := rulePost(csrf, "save", `{broken`); !strings.Contains(w.Body.String(), "规则校验失败") || s.engine.Load() != before {
		t.Fatal("invalid save")
	}
	if w := rulePost(csrf, "save", string(rb)); w.Code != 200 || !strings.Contains(w.Body.String(), "规则保存成功") || s.engine.Load() == before {
		t.Fatal("rule save")
	}
	if _, e := os.Stat(filepath.Join(d, "rules.json")); e != nil {
		t.Fatal(e)
	}
	if e := web.a.change("password-12345", "operator", "new-password-123"); e != nil {
		t.Fatal(e)
	}
	if _, ok := web.a.session(sess.Value); ok {
		t.Fatal("session not revoked")
	}
}
func TestConfig(t *testing.T) {
	c := defaults()
	c.WebAddr = "0.0.0.0:8080"
	if c.validate() != nil {
		t.Fatal("default remote web must be accepted")
	}
	c = defaults()
	c.UDPPort = 0
	if c.validate() == nil {
		t.Fatal("invalid port")
	}
	_ = time.Second
}
