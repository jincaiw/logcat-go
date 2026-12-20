package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func deleteFixture(t *testing.T) RuleSet {
	t.Helper()
	r := defaultRules()
	p := r.Parsers[0]
	p.ID, p.Enabled, p.SourceIPs = "test_parser", true, nil
	r.Parsers = append(r.Parsers, p)
	r.Devices = []Device{{ID: "test_device", Name: "Device", IP: "192.0.2.31", Type: "WAF", Vendor: "Demo", Model: "M1", Group: "test_group", ParserIDs: []string{p.ID}}}
	r.Templates = append(r.Templates, MessageTemplate{"test_template", "{{.event_name}}", "{{.event_name}}"})
	a := r.Alerts[0]
	a.ID, a.ParserID, a.TemplateID, a.DeviceID = "test_alert", p.ID, "test_template", "test_device"
	r.Alerts = append(r.Alerts, a)
	r.ModelTemplates = []ModelTemplate{{"WAF", "Demo", "M1", "test_template"}}
	r = mustEngine(t, r, defaults()).Rules
	return r
}

func TestV175DeletePlans(t *testing.T) {
	r := deleteFixture(t)
	plan := func(path, id string, want int) *DeletePlan {
		t.Helper()
		p, e := planDelete(r, path, id)
		if e != nil || len(p.Blockers) != want {
			t.Fatalf("%s/%s want %d: %+v %v", path, id, want, p, e)
		}
		return p
	}
	p := plan("/input", "test_device", 2)
	if p.Allowed() || p.Blockers[0].Kind != "告警规则" || p.Blockers[1].Kind != "解析器" {
		t.Fatal(p)
	}
	plan("/parsers", "test_parser", 2)
	plan("/notifications", "test_template", 2)
	if !plan("/alerts", "test_alert", 0).Allowed() {
		t.Fatal("ordinary alert blocked")
	}
	for _, pair := range [][2]string{{"/alerts", "legacy:ips"}, {"/parsers", "ips"}, {"/notifications", "standard_event"}} {
		if plan(pair[0], pair[1], 0).Allowed() {
			t.Fatal("protected removable", pair)
		}
	}
	// Exact conditions and last group references remain protected even when
	// not expressed in the corresponding dedicated scope field.
	a := AlertRule{ID: "condition_rule", Conditions: []Condition{{Field: "device_group", Operator: "eq", Value: "test_group"}}, TemplateID: "standard_event"}
	r.Alerts = append(r.Alerts, a)
	plan("/input", "test_device", 3)
	a.ID = "condition_parser"
	a.Conditions = []Condition{{Field: "parser_id", Operator: "eq", Value: "test_parser"}}
	r.Alerts = append(r.Alerts, a)
	plan("/parsers", "test_parser", 3)
	a.ID = "condition_device"
	a.Conditions = []Condition{{Field: "device_id", Operator: "eq", Value: "test_device"}}
	r.Alerts = append(r.Alerts, a)
	plan("/input", "test_device", 4)
	r.BuiltinPolicies[0].TemplateID = "test_template"
	plan("/notifications", "test_template", 3)
	// Model binding remains even when no devices share that model.
	r.Devices = nil
	u, e := planUnbind(r, modelKey("WAF", "Demo", "M1"))
	if e != nil || !u.Allowed() || !strings.Contains(u.Warnings[0], "0 台") {
		t.Fatal(u, e)
	}
	next, e := clearModelTemplate(r, u.ID)
	if e != nil || len(next.ModelTemplates) != 0 || len(r.ModelTemplates) != 1 {
		t.Fatal(e)
	}
	if rejectImplicitDelete(r, next) == nil {
		t.Fatal("JSON bypass allowed")
	}
}

func TestV175BackupAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	r := deleteFixture(t)
	for i := 1; i <= 4; i++ {
		r.SchemaVersion = 2
		r.Devices[0].Name = string(rune('A' + i))
		if err := backupBeforeDelete(path, r); err != nil {
			t.Fatal(err)
		}
	}
	for i, name := range []string{"E", "D", "C"} {
		p := path + ".delete-backup." + string(rune('1'+i))
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		rr, e := decodeRules(b)
		if e != nil || rr.Devices[0].Name != name {
			t.Fatal(rr, e)
		}
		st, e := os.Stat(p)
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal(st, e)
		}
	}
	if _, err := os.Stat(path + ".delete-backup.4"); !os.IsNotExist(err) {
		t.Fatal("more than three backups")
	}
	if e := os.Remove(path + ".delete-backup.1"); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(path+".delete-backup.1", 0700); e != nil {
		t.Fatal(e)
	}
	if e := saveRules(path, r); e != nil {
		t.Fatal(e)
	}
	s := newService(defaults(), dir)
	defer s.cancel()
	s.engine.Store(mustEngine(t, r, defaults()))
	w := &Web{s: s, rules: path}
	before, _ := os.ReadFile(path)
	next := r
	next.Alerts = append([]AlertRule{}, r.Alerts[:len(r.Alerts)-1]...)
	if e := w.applyRulesWithBackup(next, true); e == nil {
		t.Fatal("backup failure did not block delete")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) || revision(s.engine.Load().Rules) != revision(r) {
		t.Fatal("active state mutated on backup failure")
	}
}

func TestV175DeleteHTTPGates(t *testing.T) {
	dir := t.TempDir()
	c := defaults()
	cfg := filepath.Join(dir, "config.json")
	rp := filepath.Join(dir, "rules.json")
	if e := saveJSON(cfg, c); e != nil {
		t.Fatal(e)
	}
	r := deleteFixture(t)
	if e := saveRules(rp, r); e != nil {
		t.Fatal(e)
	}
	s := newService(c, dir)
	defer s.cancel()
	s.engine.Store(mustEngine(t, r, c))
	w := &Web{s: s, config: cfg, rules: rp, a: newAuth(credential("admin", "testpassword"), filepath.Join(dir, "admin.json"))}
	k, ok := w.a.login("127.0.0.1", "admin", "testpassword")
	if !ok {
		t.Fatal("login")
	}
	sess, _ := w.a.session(k)
	request := func(method, path string, f url.Values, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(f.Encode()))
		if auth {
			req.AddCookie(&http.Cookie{Name: "logcat_session", Value: k})
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		w.ServeHTTP(out, req)
		return out
	}
	body := request("GET", "/input?delete=test_device", nil, true).Body.String()
	if !strings.Contains(body, "暂不能删除") || !strings.Contains(body, "test_parser") || strings.Contains(body, "确认删除</button>") {
		t.Fatal("blocked panel not rendered")
	}
	f := url.Values{"csrf": {sess.CSRF}, "original": {"test_device"}, "id": {"test_device"}, "edit_revision": {revision(r)}, "op": {"delete_entity"}, "confirm_delete": {"yes"}}
	unauth := request("POST", "/input", f, false)
	if unauth.Code != 303 || unauth.Header().Get("Location") != "/login" {
		t.Fatal("unauthenticated deletion passed", unauth.Code)
	}
	// The historical full JSON save endpoint cannot silently delete an item.
	draft := r
	draft.Alerts = nil
	for _, a := range r.Alerts {
		if a.ID != "test_alert" {
			draft.Alerts = append(draft.Alerts, a)
		}
	}
	legacy := request("POST", "/rules", url.Values{"csrf": {sess.CSRF}, "op": {"save"}, "rules": {pretty(draft)}, "revision": {revision(r)}}, true)
	if !strings.Contains(legacy.Body.String(), "JSON 保存不可隐式删除") || revision(s.engine.Load().Rules) != revision(r) {
		t.Fatal("legacy JSON deletion bypass")
	}
	out := request("POST", "/input", f, true)
	if !strings.Contains(out.Body.String(), "删除失败") || len(s.engine.Load().Rules.Devices) != 1 {
		t.Fatal("blocked direct POST")
	}
	f.Set("id", "test_alert")
	f.Set("original", "test_alert")
	f.Set("confirm_delete", "")
	if out = request("POST", "/alerts", f, true); !strings.Contains(out.Body.String(), "删除失败") {
		t.Fatal("no explicit confirmation rejected?")
	}
	f.Set("confirm_delete", "yes")
	f.Set("csrf", "bad")
	if out = request("POST", "/alerts", f, true); out.Code != 403 {
		t.Fatal("bad CSRF passed", out.Code)
	}
	f.Set("csrf", sess.CSRF)
	f.Set("edit_revision", "stale")
	if out = request("POST", "/alerts", f, true); !strings.Contains(out.Body.String(), "配置已变化") {
		t.Fatal("stale delete passed")
	}
	f.Set("edit_revision", revision(r))
	// GET is read only; no backups until successful destructive POST.
	if out = request("GET", "/alerts?delete=test_alert", nil, true); !strings.Contains(out.Body.String(), "确认删除") {
		t.Fatal("no confirmation")
	}
	if _, err := os.Stat(rp + ".delete-backup.1"); !os.IsNotExist(err) {
		t.Fatal("backup on preview")
	}
	if out = request("POST", "/alerts", f, true); out.Code != 303 {
		t.Fatalf("delete not redirected: %d %s", out.Code, out.Body.String())
	}
	for _, a := range s.engine.Load().Rules.Alerts {
		if a.ID == "test_alert" {
			t.Fatal("alert not deleted")
		}
	}
	if _, err := os.Stat(rp + ".delete-backup.1"); err != nil {
		t.Fatal(err)
	}
	if out = request("POST", "/alerts", f, true); !strings.Contains(out.Body.String(), "配置已变化") {
		t.Fatal("replay not rejected")
	}
}
