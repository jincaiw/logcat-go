package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestConfigGroups(t *testing.T) {
	c := defaults()
	c.LegacySourceIPs = []string{"192.0.2.1"}
	c.SkyLevels = []string{"high", " medium "}
	seen := map[string]bool{}
	for path, specs := range configGroups {
		f := url.Values{"revision": {revision(fieldsFor(c, path))}}
		for _, x := range fieldsFor(c, path) {
			f.Set(x.Key, strings.ReplaceAll(x.Value, "\n", "\r\n"))
		}
		for _, x := range specs {
			if seen[x.Key] {
				t.Fatal("duplicate field", x.Key)
			}
			seen[x.Key] = true
		}
		out, e := patchConfig(c, path, f)
		if e != nil || !reflect.DeepEqual(out, c) {
			t.Fatalf("unchanged %s: %v %#v", path, e, out)
		}
	}
	for k := range configValues(c) {
		if !seen[k] && k != "legacy_source_ips" && k != "target_keywords_skyeye" && k != "target_keywords_ips" && !has(strings.Fields("ips_min_danger_degree skyeye_alert_levels cpu_alert_threshold mem_alert_threshold exclude_keywords md5_limit"), k) {
			t.Fatal("missing field", k)
		}
	}
	f := url.Values{"revision": {revision(fieldsFor(c, "/config"))}}
	for _, x := range fieldsFor(c, "/config") {
		f.Set(x.Key, x.Value)
	}
	f.Set("udp_port", "1514")
	f.Set("push_enabled", "true")
	out, e := patchConfig(c, "/config", f)
	expected := c
	expected.UDPPort = 1514
	if e != nil || !reflect.DeepEqual(out, expected) {
		t.Fatal("group overwrite", e)
	}
	if _, e = patchConfig(out, "/config", f); e == nil {
		t.Fatal("stale edit accepted")
	}
	f.Set("udp_port", "0")
	if _, e = patchConfig(c, "/config", f); e == nil {
		t.Fatal("invalid port accepted")
	}
}
func TestPageRoutesAndSectionSave(t *testing.T) {
	d := t.TempDir()
	c := defaults()
	p := filepath.Join(d, "config.json")
	a := filepath.Join(d, "admin.json")
	if e := saveJSON(p, c); e != nil {
		t.Fatal(e)
	}
	cr := credential("admin", "password-12345")
	s := newService(c, d)
	defer s.cancel()
	web := &Web{s: s, a: newAuth(cr, a), config: p}
	for _, n := range navigation {
		w := httptest.NewRecorder()
		web.ServeHTTP(w, httptest.NewRequest("GET", n.Path, nil))
		if w.Code != 303 {
			t.Fatal("unauthenticated", n.Path, w.Code)
		}
	}
	k, ok := web.a.login("127.0.0.1", "admin", "password-12345")
	if !ok {
		t.Fatal("login")
	}
	sess, _ := web.a.session(k)
	cookie := &http.Cookie{Name: "logcat_session", Value: k}
	request := func(method, path string, f url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(f.Encode()))
		r.AddCookie(cookie)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		web.ServeHTTP(w, r)
		if method == "POST" && w.Code == 303 && w.Header().Get("Location") == path {
			r = httptest.NewRequest("GET", path, nil)
			r.AddCookie(cookie)
			w = httptest.NewRecorder()
			web.ServeHTTP(w, r)
		}
		return w
	}
	os.WriteFile(filepath.Join(d, "error.log"), []byte("PRIVATELOGMARKER <script>BAD</script>"), 0600)
	for _, n := range navigation {
		w := request("GET", n.Path, nil)
		b := w.Body.String()
		if w.Code != 200 || !strings.Contains(b, "<h1>"+n.Title+"</h1>") || !strings.Contains(b, `href="`+n.Path+`" aria-current="page"`) || !strings.Contains(b, "</html>") || strings.Contains(b, "ZgotmplZ") {
			t.Fatal("page", n.Path, w.Code, b)
		}
		if n.Path != "/config" && strings.Contains(b, `name="web_addr"`) {
			t.Fatal("settings leaked into", n.Path)
		}
		if n.Path != "/rules" && strings.Contains(b, `name="sample"`) {
			t.Fatal("sample leaked into", n.Path)
		}
	}
	w := request("GET", "/logs?kind=error", nil)
	if !strings.Contains(w.Body.String(), "PRIVATELOGMARKER") || strings.Contains(w.Body.String(), "<script>BAD</script>") {
		t.Fatal("log rendering")
	}
	if strings.Contains(request("GET", "/", nil).Body.String(), "PRIVATELOGMARKER") {
		t.Fatal("log leaked into dashboard")
	}
	f := url.Values{"op": {"config"}, "csrf": {sess.CSRF}, "revision": {revision(fieldsFor(c, "/config"))}}
	for _, x := range fieldsFor(c, "/config") {
		f.Set(x.Key, x.Value)
	}
	f.Set("udp_port", "1514")
	if w = request("POST", "/config", f); w.Code != 200 || !strings.Contains(w.Body.String(), "配置保存成功") {
		t.Fatal("save input")
	}
	b, _ := os.ReadFile(p)
	newc, e := parseConfig(b)
	if e != nil || newc.UDPPort != 1514 || s.c.UDPPort != 9999 {
		t.Fatal("config change", e)
	}
	rs := s.engine.Load().Rules
	old := s.engine.Load()
	part := wafRules().Parsers
	f = url.Values{"op": {"rules"}, "csrf": {sess.CSRF}, "revision": {revision(rulePart(rs, "/parsers"))}, "part": {pretty(part)}}
	if w = request("POST", "/parsers", f); w.Code != 200 || !strings.Contains(w.Body.String(), "规则保存成功") {
		t.Fatal("save parsers", w.Body.String())
	}
	rnew := s.engine.Load().Rules
	if s.engine.Load() == old || !rnew.Parsers[0].Enabled || !reflect.DeepEqual(rnew.Alerts, rs.Alerts) || !reflect.DeepEqual(rnew.Templates, rs.Templates) {
		t.Fatal("other rules changed")
	}
	before := s.engine.Load()
	f.Set("part", "[]")
	f.Set("revision", revision(rulePart(rnew, "/parsers")))
	w = request("POST", "/parsers", f)
	if !strings.Contains(w.Body.String(), "规则保存失败") || s.engine.Load() != before {
		t.Fatal("broken reference saved")
	}
	f.Set("csrf", "bad")
	if request("POST", "/parsers", f).Code != 403 {
		t.Fatal("CSRF")
	}
	bb, _ := os.ReadFile(filepath.Join(d, "rules.json"))
	var disk RuleSet
	if e = json.Unmarshal(bb, &disk); e != nil || !reflect.DeepEqual(disk, rnew) {
		t.Fatal("rules not persisted", e)
	}
	if request("GET", "/unknown", nil).Code != 404 || request("POST", "/logs", url.Values{"csrf": {sess.CSRF}}).Code != 405 {
		t.Fatal("unknown/method")
	}
}

func TestSystemPreviewScope(t *testing.T) {
	c := defaults()
	c.LegacySourceIPs = []string{"192.0.2.123"}
	for _, dir := range []string{"", "/var/log/example"} {
		c.LogDir = dir
		var got map[string]json.RawMessage
		if err := json.Unmarshal([]byte(systemPreview(c)), &got); err != nil {
			t.Fatal(err)
		}
		keys := strings.Fields("udp_ip udp_port tcp_enabled tcp_port registered_only timezone web_addr tls_cert tls_key log_dir log_level log_backup_count raw_retention_days store_original store_received original_retention_days compress_archives disk_warn_percent disk_critical_percent log_max_bytes buffer_size max_connections queue_size")
		want := configValues(c)
		want["log_dir"], _ = json.Marshal(dir)
		if len(got) != len(keys) {
			t.Fatal("unexpected preview scope", got)
		}
		for _, key := range keys {
			if string(got[key]) != string(want[key]) || got[key] == nil {
				t.Errorf("incorrect preview for %s", key)
			}
		}
	}
}
