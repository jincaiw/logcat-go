package main

import (
	"archive/zip"
	"bufio"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const safeHdr = "<30>Dec 14 15:01:00 test-waf safeline_event[1]: "
const eid = "0123456789abcdef0123456789abcdef"

func safeJSON(extra string) string {
	return safeHdr + `{"scheme":"http","src_ip":"192.0.2.10","src_port":12345,"dst_ip":"192.0.2.20","dst_port":443,"req_start_time":1797260460000,"event_id":"` + eid + `","host":"example.test","method":"POST","url_path":"/login?token=DO_NOT_NOTIFY","req_header":"Authorization: DO_NOT_NOTIFY","req_body":"DO_NOT_NOTIFY"` + extra + `}`
}
func safePos() string {
	s := safeHdr + `"sync_safeline_detect_log" "42" 1797260460 "` + eid + `" "http" "192.0.2.10" "192.0.2.20" 12345 443 "info_leak" null "info_leak" "high" null "high" "allow" null "allow" "rule-test" null "rule-test" "" "" null "" "" null "" "" null "" "POST" "example.test" "/login" "`
	return s + strings.Repeat("X", 2048-len(s))
}
func setSafeRule(r RuleSet, enabled, partial bool) RuleSet {
	r.Alerts = append([]AlertRule(nil), r.Alerts...)
	for i := range r.Alerts {
		if r.Alerts[i].ID == safeLineRuleID {
			r.Alerts[i].Enabled = enabled
			r.Alerts[i].AllowPartial = partial
		}
	}
	return r
}

func TestV173SafeLineReplay(t *testing.T) {
	dir := os.Getenv("LOGCAT_REAL_LOGS")
	if dir == "" {
		t.Skip("raw logs not shipped")
	}
	z, err := zip.OpenReader(filepath.Join(dir, "waf-log.zip"))
	if os.IsNotExist(err) {
		z, err = zip.OpenReader(filepath.Join(dir, "waf-log(1).zip"))
	}
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	r := defaultRules()
	r.Devices = []Device{{ID: "test", Name: "WAF replay", IP: "192.0.2.30", Type: "WAF", ParserIDs: []string{safeLineID}}}
	base := mustEngine(t, r, defaults())
	normal := mustEngine(t, setSafeRule(base.Rules, true, false), defaults())
	opt := mustEngine(t, setSafeRule(base.Rules, true, true), defaults())
	count := map[string]int{}
	bad := map[string]int{}
	all, complete, allowed := 0, 0, 0
	unique := map[string]bool{}
	paired := map[string]map[string]bool{}
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rd, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(rd)
		sc.Buffer(make([]byte, 8192), 1024*1024)
		for sc.Scan() {
			s := strings.TrimSuffix(sc.Text(), "\r")
			if strings.TrimSpace(s) == "" {
				continue
			}
			all++
			p := Packet{s, "192.0.2.30", time.Now()}
			ev, st := opt.Parse(p)
			if ev == nil {
				kind := "json"
				if strings.Contains(s, `"sync_safeline_detect_log"`) {
					kind = "positional"
				}
				bad[kind+"/"+st]++
				continue
			}
			fields := ev.Fields
			count[fields["event_subtype"]+"/"+st+"/"+fields["event_kind"]]++
			if id := fields["event_id"]; id != "" {
				if paired[id] == nil {
					paired[id] = map[string]bool{}
				}
				paired[id][fields["event_subtype"]] = true
			}
			for _, key := range []string{"req_header", "rsp_header", "req_body", "rsp_body", "query_string", "session", "rsp_payload", "req_payload", "cookie", "password"} {
				if _, ok := fields[key]; ok {
					t.Fatal("sensitive field mapped", key)
				}
			}
			if len(base.Evaluate(*ev)) != 0 {
				t.Fatal("default policy enabled")
			}
			complete += len(normal.Evaluate(*ev))
			for _, decision := range opt.Evaluate(*ev) {
				allowed++
				unique[decision.Key] = true
				if fields["event_kind"] != "attack" || fields["action"] != "未知" {
					t.Fatal("incorrect severity or response action")
				}
			}
		}
		if err = sc.Err(); err != nil {
			t.Fatal(err)
		}
		rd.Close()
	}
	pairs := 0
	for _, p := range paired {
		if p["safeline_json"] && p["safeline_positional_42"] {
			pairs++
		}
	}
	t.Logf("total=%d counts=%v failures=%v complete-policy=%d opt-in-policy=%d unique-opt-in=%d paired-event-ids=%d", all, count, bad, complete, allowed, len(unique), pairs)
	if all != 7628 || len(bad) != 0 || complete != 2 || allowed != 128 || len(unique) != 126 || pairs != 127 {
		t.Fatalf("unexpected aggregate")
	}
}
func TestV173SafeLineRules(t *testing.T) {
	r := defaultRules()
	base := mustEngine(t, r, defaults())
	r = setSafeRule(base.Rules, true, false)
	e := mustEngine(t, r, defaults())
	now := time.Now()
	raw := safeJSON(`,"rsp_attack_type":"info_leak","rsp_risk_level":"high","req_action":"allow","rsp_rule_id":"rule-test","status_code":500`)
	ev, st := e.Parse(Packet{raw, "192.0.2.30", now})
	if st != "parsed" || ev == nil || ev.Fields["event_kind"] != "attack" || ev.Fields["request_action"] != "未阻断" || ev.Fields["action"] != "未知" || ev.Fields["uri"] != "/login" || ev.Fields["http_status"] != "500" {
		t.Fatal("JSON semantic mismatch", st)
	}
	a := e.Evaluate(*ev)
	if len(a) != 1 || strings.Contains(a[0].Alert.Content, "DO_NOT_NOTIFY") {
		t.Fatal("template mismatch")
	}
	pos, st := e.Parse(Packet{safePos(), "192.0.2.30", now})
	if pos == nil || st != "partial" || pos.Fields["severity_rank"] != "3" || len(e.Evaluate(*pos)) != 0 {
		t.Fatal("positional or default suppression", st)
	}
	e2 := mustEngine(t, setSafeRule(r, true, true), defaults())
	x, y := e2.Evaluate(*ev), e2.Evaluate(*pos)
	if len(x) != 1 || len(y) != 1 || x[0].Key != y[0].Key || !strings.Contains(y[0].Alert.Title, "部分解析") {
		t.Fatal("shared dedup or opt-in failure")
	}
	other, _ := e2.Parse(Packet{safePos(), "192.0.2.31", now})
	if other == nil || e2.Evaluate(*other)[0].Key == y[0].Key {
		t.Fatal("source collision")
	}
	obs, st := e2.Parse(Packet{safeJSON(""), "192.0.2.30", now})
	if st != "parsed" || obs.Fields["event_kind"] != "observation" || len(e2.Evaluate(*obs)) != 0 {
		t.Fatal("observation alerts")
	}
	cut := safeHdr + `{"scheme":"http","src_ip":"192.0.2.10","dst_ip":"192.0.2.20","req_body":"`
	cut += strings.Repeat("x", 2048-len(cut))
	obs, st = e2.Parse(Packet{cut, "192.0.2.30", now})
	if st != "partial" || obs.Fields["event_kind"] != "unknown" || len(e2.Evaluate(*obs)) != 0 {
		t.Fatal("unknown partial alerts", st)
	}
	for _, bad := range []string{strings.Replace(raw, `"scheme":"http"`, `"scheme":"http","scheme":"http"`, 1), strings.Replace(safePos(), `"42"`, `"43"`, 1), safeHdr + `{"scheme":"http","src_ip":"192.0.2.1",BAD}`} {
		if ev, st = e2.Parse(Packet{bad, "192.0.2.30", now}); ev != nil || st != "failed" {
			t.Fatal("malformed accepted", st)
		}
	}
	if ev, st = e2.Parse(Packet{strings.Replace(raw, "safeline_event", "other", 1), "192.0.2.30", now}); ev != nil || st == "parsed" {
		t.Fatal("wrong tag accepted", st)
	}
	// A payload keyword alone cannot spoof the adapter.
	if ev, st = e2.Parse(Packet{strings.Replace(raw, "safeline_event", "other", 1) + " safeline_event", "192.0.2.30", now}); ev != nil || st == "parsed" {
		t.Fatal("payload spoof", st)
	}
	// RFC5424 carries safeline_event via MSGID; verify independent envelope handling.
	rfc := "<30>1 2026-12-14T15:01:00+08:00 test waf 1 safeline_event - " + strings.TrimPrefix(raw, safeHdr)
	if ev, st = e2.Parse(Packet{rfc, "192.0.2.30", now}); ev == nil || st != "parsed" {
		t.Fatal("RFC5424 failure", st)
	}
	// Source allowlist and registered association respected.
	c := defaults()
	for i := range r.BuiltinAdapters {
		if r.BuiltinAdapters[i].ID == safeLineID {
			r.BuiltinAdapters[i].SourceIPs = []string{"192.0.2.30"}
		}
	}
	re := mustEngine(t, r, c)
	if ev, _ := re.Parse(Packet{raw, "192.0.2.31", now}); ev != nil {
		t.Fatal("unallowed source")
	}
	r.Devices = []Device{{ID: "w", Name: "registered", IP: "192.0.2.31", Type: "WAF", ParserIDs: []string{"ips"}}}
	re = mustEngine(t, r, c)
	if ev, _ := re.Parse(Packet{raw, "192.0.2.31", now}); ev != nil {
		t.Fatal("unassociated parser")
	}
	legacy := defaultRules()
	legacy.Parsers[0].Enabled = true
	legacy.Parsers[0].SourceIPs = []string{"192.0.2.30"}
	le := mustEngine(t, legacy, defaults())
	if ev, _ := le.Parse(Packet{raw, "192.0.2.30", now}); ev != nil {
		t.Fatal("legacy source parser exclusivity changed")
	}
	for i := range r.BuiltinAdapters {
		if r.BuiltinAdapters[i].ID == safeLineID {
			r.BuiltinAdapters[i].Enabled = false
		}
	}
	re = mustEngine(t, r, c)
	if ev, st := re.Parse(Packet{raw, "192.0.2.30", now}); ev != nil || st != "unmatched" {
		t.Fatal("disabled adapter fallback", st)
	}

}
func TestV173Migration(t *testing.T) {
	c := defaults()
	old := mustEngine(t, defaultRules(), c).Rules
	old.BuiltinAdapters = old.BuiltinAdapters[:3]
	old.Alerts = old.Alerts[:0]
	old.Templates = old.Templates[:0]
	old.Alerts = append(old.Alerts, defaultRules().Alerts[0])
	old.Templates = append(old.Templates, defaultRules().Templates[0])
	e := mustEngine(t, old, c)
	if !hasSafeLineAdapter(e.Rules) {
		t.Fatal("missing decoder")
	}
	rule := safeLinePolicy()
	f := url.Values{"edit_revision": {revision(e.Rules)}, "id": {rule.ID}, "original": {rule.ID}, "op": {"save_entity"}, "enabled": {"true"}, "parser_id": {safeLineID}, "conditions": {condText(rule.Conditions)}, "template_id": {rule.TemplateID}, "dedup_seconds": {"300"}, "dedup_fields": {"event_id"}, "local_filter": {"true"}, "allow_partial": {"true"}}
	next, err := updateEntity(e.Rules, "/alerts", f)
	if err != nil {
		t.Fatal(err)
	}
	ne := mustEngine(t, next, c)
	for _, a := range ne.Rules.Alerts {
		if a.ID == rule.ID {
			if !a.AllowPartial || !a.Enabled {
				t.Fatal("edit lost")
			}
			return
		}
	}
	t.Fatal(fmt.Sprint("missing policy"))
}
