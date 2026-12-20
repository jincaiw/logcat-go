package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
)

func TestLiveNotifications(t *testing.T) {
	var calls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) }))
	defer mock.Close()
	c := defaults()
	c.PushEnabled = false
	c.SendURL = mock.URL
	c.Retries = 1
	c.Notes = []string{"local"}
	s := newService(c, t.TempDir())
	defer s.cancel()
	w := Web{s: s, config: filepath.Join(t.TempDir(), "config.json")}
	c.UDPPort = 1514
	form := url.Values{"op": {"push_switch"}, "enabled": {"true"}, "revision": {revision(fieldsFor(c, "/notifications"))}}
	if w.saveNotify(c, form) == nil || s.activeConfig().PushEnabled {
		t.Fatal("unconfirmed enable")
	}
	form.Set("confirm_send", "yes")
	if err := w.saveNotify(c, form); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(w.config)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := parseConfig(b)
	if err != nil || !saved.PushEnabled || saved.UDPPort != 1514 || s.activeConfig().UDPPort != 9999 {
		t.Fatal("configuration isolation")
	}
	if w.saveNotify(saved, form) == nil {
		t.Fatal("stale form")
	}
	d := Decision{RuleID: "rule", Alert: &Alert{Title: "test"}}
	s.processRule(d)
	rows := recentEntries[deliveryEntry](s.dir, "delivery", "", 512)
	if calls.Load() != 1 || len(rows) != 1 || rows[0].Status != "HTTP 503" || rows[0].Attempts != 1 || rows[0].Recipient != "local" {
		t.Fatal(rows)
	}
	saved.DefaultOff = true
	s.publishNotify(saved)
	s.processRule(d)
	if calls.Load() != 1 || recentEntries[deliveryEntry](s.dir, "delivery", "", 512)[0].Status != "渠道已停用" {
		t.Fatal("default off")
	}
	saved.PushEnabled = false
	s.publishNotify(saved)
	s.processRule(d)
	if calls.Load() != 1 || recentEntries[deliveryEntry](s.dir, "delivery", "", 512)[0].Status != "推送未启用" {
		t.Fatal("master off")
	}
	for i := 0; i < 520; i++ {
		s.record(d, strconv.Itoa(i), "test", 0)
	}
	rows = recentEntries[deliveryEntry](s.dir, "delivery", "", 512)
	if len(rows) != 512 || rows[0].Recipient != "519" || rows[511].Recipient != "8" {
		t.Fatal("history order")
	}
}

func TestAlertNamePreservesRouting(t *testing.T) {
	rs := mustEngine(t, wafRules(), defaults()).Rules
	a := rs.Alerts[0]
	form := url.Values{"op": {"save_entity"}, "edit_revision": {revision(rs)}, "original": {a.ID}}
	ed, err := makeEditor(rs, "/alerts", a.ID, "edit")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range ed.Fields {
		form.Set(field.Key, field.Value)
	}
	form.Set("name", "安全组高危告警")
	next, err := updateEntity(rs, "/alerts", form)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Alerts[0].Routes) != 0 || next.Alerts[0].TemplateID != a.TemplateID || next.Alerts[0].DisplayName() != "安全组高危告警" {
		t.Fatal("legacy routing changed")
	}
	form.Set("route_default", "standard_event")
	next, err = updateEntity(rs, "/alerts", form)
	if err != nil || !explicitRoutes(next.Alerts[0].Routes) {
		t.Fatal("explicit route not applied", err)
	}
}
