package main

import (
	"strings"
	"testing"
	"time"
)

func TestEnvelopeMatrix171(t *testing.T) {
	for _, tc := range []struct {
		label, raw, format, body string
		want                     map[string]string
	}{
		{"bsd-day", `<134>Dec  1 14:30:00 router sshd[42]: port down`, "rfc3164", "port down", map[string]string{"@syslog.pri": "134", "@syslog.facility": "16", "@syslog.severity": "6", "@syslog.hostname": "router", "@syslog.app_name": "sshd", "@syslog.proc_id": "42", "@syslog.timestamp": "Dec  1 14:30:00"}},
		{"bsd-no-tag", `<0>Dec 16 14:30:00 router link down`, "rfc3164", "link down", nil},
		{"bsd-cef", `<134>Dec 16 14:30:00 host CEF:0|v|p|1|e|n|4|src=1.2.3.4`, "rfc3164", `CEF:0|v|p|1|e|n|4|src=1.2.3.4`, nil},
		{"bsd-cef-no-host", `Dec 16 14:30:00 CEF:0|v|p|1|e|n|4|`, "rfc3164-compatible", `CEF:0|v|p|1|e|n|4|`, nil},
		{"bsd-no-pri", `Dec 16 14:30:00 host app: test`, "rfc3164-compatible", "test", nil},
		{"5424-offset", `<191>1 2026-12-16T23:59:59.123456+08:00 host app 10 ID - payload`, "rfc5424", "payload", map[string]string{"@syslog.msg_id": "ID", "@syslog.severity": "7", "@syslog.version": "1"}},
		{"5424-nil", "<34>1 - - - - - - \ufeffhello", "rfc5424", "hello", nil},
		{"5424-structured", `<34>1 2026-12-16T00:00:00Z host app - - [meta a="x\]y" b="x\"y" c="x\\y"][example@32473 key="中文"] body`, "rfc5424", "body", map[string]string{"@syslog.sd.meta/a": "x]y", "@syslog.sd.meta/b": `x"y`, "@syslog.sd.meta/c": `x\y`, "@syslog.sd.example@32473/key": "中文"}},
		{"5424-sd-only", `<13>1 - h a - - [meta code="link"]`, "rfc5424", "", map[string]string{"@syslog.sd.meta/code": "link"}},
		{"5424-nil-only", `<13>1 - h a - - -`, "rfc5424", "", nil},
		{"leef-short", `<13>1 2026-12-16T00:00:00Z host LEEF:2.0|V|P|1|id|^|src=1.2.3.4`, "leef-syslog-compatible", `LEEF:2.0|V|P|1|id|^|src=1.2.3.4`, nil},
		{"pri-only", `<5> device_type=IPS;event=test`, "pri", "device_type=IPS;event=test", nil},
		{"raw", `{"event":"hello"}`, "raw", `{"event":"hello"}`, nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			e, err := decodeEnvelope(tc.raw)
			if err != nil || e.Format != tc.format || e.Body != tc.body {
				t.Fatalf("%+v %v", e, err)
			}
			for k, v := range tc.want {
				if e.Fields[k] != v {
					t.Fatalf("%s = %q; want %q", k, e.Fields[k], v)
				}
			}
		})
	}
	for _, raw := range []string{
		`<192>foo`, `<1234>foo`, `<34>2 2026-12-16T00:00:00Z h a - - - test`,
		`<34>1 2026-13-16T00:00:00Z h a - - - test`, `<34>1 2026-12-16T00:00:00+24:00 h a - - - test`,
		`<34>1 - h a - - [meta a="unclosed]`, `<34>1 - h a - - [meta x="a" x="b"]`, `<34>1 - h a - - [meta][meta]`, `<34>1 - h a - - [meta a="unescaped]"]`, `<34>1 - h a - - [meta]junk`, `<34>1 - h a - - bogus`,
		`<34>Dec 16 28:00:00 h a: body`,
	} {
		t.Run("reject:"+raw, func(t *testing.T) {
			if e, err := decodeEnvelope(raw); err == nil {
				t.Fatal(e)
			}
		})
	}
}

func TestNativeBodyFormats171(t *testing.T) {
	for _, tc := range []struct{ kind, raw, key, want string }{
		{"cef", `CEF:0|V\|Co|P|1|ID|port down|7|src=192.0.2.9 msg=file a\=b | x\nline dst=198.51.100.1`, "cef.vendor", "V|Co"},
		{"cef", `CEF:1|V|P|1|ID|port down|High|src=192.0.2.9 msg=file a\=b | x\nline dst=198.51.100.1`, "msg", "file a=b | x\nline"},
		{"cef", `CEF:0|V|P|1|ID|port down|7|msg=A  src=192.0.2.9`, "msg", "A "},
		{"cef", `CEF:0|V|P|1|ID|port down|7|`, "cef.name", "port down"},
		{"leef", "LEEF:1.0|V|P|1|ID|src=192.0.2.9\tmsg=port down", "msg", "port down"},
		{"leef", `LEEF:2.0|V|P|1|ID|^|src=192.0.2.9^msg=port down`, "src", "192.0.2.9"},
		{"leef", `LEEF:2.0|V|P|1|ID|x7c|src=192.0.2.9|msg=a=b`, "msg", "a=b"},
		{"leef", `LEEF:2.0|V|P|1|ID|0x5E|src=192.0.2.9^msg=port down`, "leef.event_id", "ID"},
		{"leef", `LEEF:2.0|V|P|1|ID|x|src=192.0.2.9xmsg=port down`, "msg", "port down"},
		{"kv_quoted", `src=192.0.2.9;msg="a;b=\"x\"";path='C:\\foo'`, "msg", `a;b="x"`},
	} {
		t.Run(tc.kind+":"+tc.raw, func(t *testing.T) {
			m := extract(compiledParser{ParserRule: ParserRule{Type: tc.kind, Separator: ";", Assignment: "="}}, envelope{Body: tc.raw, Format: "raw"})
			if m == nil || m[tc.key] != tc.want {
				t.Fatalf("%#v want %q", m, tc.want)
			}
		})
	}
	for _, tc := range []struct{ kind, raw string }{
		{"cef", `CEF:2|V|P|1|ID|name|7|`}, {"cef", `CEF:0|V|P|1|ID|name|7|src=a src=b`}, {"cef", `CEF:0|V|P|1|ID|name|7|msg=a=b`}, {"cef", `CEF:0|V|P|1|ID|name|7|msg=a\q`}, {"cef", `CEF:0|V|P|1|ID|name|7|cef.name=override`},
		{"leef", `LEEF:3.0|V|P|1|ID|`}, {"leef", `LEEF:2.0|V|P|1|ID|xINVALID|src=a`}, {"leef", `LEEF:2.0|V|P|1|ID|^|src=a^src=b`}, {"leef", `LEEF:2.0|V|P|1|ID|^|broken`},
		{"kv_quoted", `x="unterminated`}, {"kv_quoted", `x="a"suffix`}, {"kv_quoted", `x=1;x=2`},
	} {
		t.Run("reject:"+tc.raw, func(t *testing.T) {
			if m := extract(compiledParser{ParserRule: ParserRule{Type: tc.kind, Separator: ";", Assignment: "="}}, envelope{Body: tc.raw, Format: "raw"}); m != nil {
				t.Fatal(m)
			}
		})
	}
	if m := quotedKV(`src=192.0.2.9  msg="port down" path=C:\logs`, " ", "="); m["msg"] != "port down" || m["path"] != `C:\logs` {
		t.Fatal(m)
	}
	if m := extract(compiledParser{ParserRule: ParserRule{Type: "kv", Separator: ";", Assignment: "="}}, envelope{Body: `event="legacy"`, Format: "raw"}); m["event"] != `"legacy"` {
		t.Fatal("changed legacy kv", m)
	}
}

func TestNewFormatEndToEnd171(t *testing.T) {
	for _, tc := range []struct{ kind, raw, sourceField, want string }{
		{"cef", `<134>Dec 16 14:30:00 host CEF:0|V|P|1|ID|interface down|7|src=192.0.2.9`, "cef.name", "interface down"},
		{"leef", `<134>1 - host app - - - LEEF:2.0|V|P|1|link|^|src=192.0.2.9`, "leef.event_id", "link"},
		{"kv_quoted", `<134>Dec 16 14:30:00 host app: event="port down";src=192.0.2.9`, "event", "port down"},
		{"syslog", `<134>1 - host app - - [meta code="link"]`, "@syslog.sd.meta/code", "link"},
		{"syslog", `<134>Dec 16 14:30:00 host app: interface down`, "message", "interface down"},
	} {
		t.Run(tc.kind+":"+tc.sourceField, func(t *testing.T) {
			p := ParserRule{ID: "p", Enabled: true, Priority: 100, DeviceType: "switch", SourceIPs: []string{"192.0.2.20"}, Type: tc.kind, Separator: ";", Assignment: "=", Match: []Condition{{tc.sourceField, "exists", ""}}, Mapping: map[string]string{"event_name": tc.sourceField, "host": "@syslog.hostname"}, Required: []string{"event_name"}}
			r := RuleSet{Parsers: []ParserRule{p}, Alerts: []AlertRule{{ID: "a", Enabled: true, ParserID: "p", TemplateID: "standard_event", Conditions: []Condition{{"event_name", "exists", ""}}}}}
			e := mustEngine(t, r, defaults())
			ev, status := e.Parse(Packet{tc.raw, "192.0.2.20:1234", time.Now()})
			if status != "parsed" || ev.Fields["event_name"] != tc.want || ev.Fields["host"] != "host" || ev.DeviceIP != "192.0.2.20" || len(e.Evaluate(*ev)) != 1 {
				t.Fatal(ev, status)
			}
			if ev, _ := e.Parse(Packet{tc.raw, "192.0.2.21", time.Now()}); ev != nil {
				t.Fatal("source scope bypass")
			}
		})
	}
}

func TestDashboardCounters171(t *testing.T) {
	c := defaults()
	c.PushEnabled = false
	s := newService(c, t.TempDir())
	defer s.cancel()
	s.engine.Store(mustEngine(t, wafRules(), c))
	s.st.Received.Add(3)
	s.handlePacket(Packet{wafSample, "192.0.2.20", time.Now()})
	s.handlePacket(Packet{`{"bad":`, "192.0.2.20", time.Now()})
	s.handlePacket(Packet{`{"device_type":"unknown"}`, "192.0.2.20", time.Now()})
	s.processRule(<-s.notify)
	m := s.stats()
	for k, v := range map[string]uint64{"UDP 接收": 3, "解析成功": 1, "解析失败": 1, "未匹配": 1, "告警命中": 1, "WAF 告警命中": 1, "已处理告警": 1, "推送未启用": 1, "推送成功": 0} {
		if m[k] != v {
			t.Fatal(k, m)
		}
	}
	core, g, ex := dashboardStats(m, cap(s.jobs), cap(s.notify))
	if len(core) != 4 || len(g) != 3 || len(ex) != 1 || ex[0].Key != "解析失败" {
		t.Fatal(core, g, ex)
	}
	seen := map[string]bool{}
	for _, item := range core {
		seen[item.Key] = true
	}
	for _, group := range g {
		for _, item := range group.Items {
			if seen[item.Key] || strings.Contains(item.Key, "WAF") || item.Hint == "" {
				t.Fatal(item)
			}
			seen[item.Key] = true
			if item.Key == "接收队列积压" && item.Capacity != uint64(cap(s.jobs)) {
				t.Fatal(item)
			}
		}
	}
	if len(seen) != 26 || !seen["TCP 接收"] || !seen["UDP 接收"] || core[0].Value != 3 {
		t.Fatal("metric count", len(seen))
	}
}
