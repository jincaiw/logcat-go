package main

import (
	"net/url"
	"testing"
	"time"
)

func TestScopeReferences(t *testing.T) {
	r := registeredRules()
	r.Alerts[1].Enabled = false
	r.Alerts[1].ParserID = "waf_other"
	x := r.scopeLinks()
	if len(x.RuleDevices["group"]) != 2 || len(x.DeviceRules["c"]) != 1 || len(x.ParserDevices["waf_example"]) != 3 || len(x.RuleParsers["group"]) != 1 || x.DeviceRules["a"][1].State != "停用" {
		t.Fatal(x)
	}
	r.Channels = []Channel{{ID: "ops", Name: "ops"}}
	r.Alerts[1].Routes = []Route{{"ops", "standard_event"}}
	_, err := updateChannel(r, url.Values{"edit_revision": {revision(r)}, "op": {"delete_channel"}, "channel_id": {"ops"}, "original": {"ops"}, "confirm_delete": {"yes"}})
	if err == nil {
		t.Fatal("deleted referenced channel")
	}
}
func TestRegistrationGate(t *testing.T) {
	r := registeredRules()
	c := defaults()
	c.RegisteredOnly = true
	e := mustEngine(t, r, c)
	if ev, _ := e.Parse(Packet{wafSample, "192.0.2.31:9999", time.Now()}); ev == nil {
		t.Fatal("registered source blocked")
	}
	for _, strict := range []bool{false, true} {
		c.RegisteredOnly = strict
		e = mustEngine(t, wafRules(), c)
		ev, _ := e.Parse(Packet{wafSample, "192.0.2.20:9999", time.Now()})
		if (ev == nil) != strict {
			t.Fatal(strict)
		}
	}
}
