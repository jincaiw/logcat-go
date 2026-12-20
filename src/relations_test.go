package main

import (
	"strings"
	"testing"
)

func TestRouteIndex(t *testing.T) {
	r := RuleSet{Alerts: []AlertRule{{ID: "a", TemplateID: "base", Routes: []Route{{"default", "short"}, {"other", "short"}}}, {ID: "b", Enabled: true, TemplateID: "base"}}, Channels: []Channel{{ID: "other", Name: "运维", Enabled: true}}, ModelTemplates: []ModelTemplate{{Model: "A", TemplateID: "model"}}}
	idx := r.routeIndex(Channel{ID: "default", Name: "默认渠道"})
	if len(idx.Templates["short"]) != 1 || !strings.Contains(idx.Templates["short"][0].Detail, "运维") || !idx.Templates["short"][0].Disabled {
		t.Fatal(idx)
	}
	if len(idx.Templates["base"]) != 1 || len(idx.Templates["model"]) != 1 || len(idx.Channels["default"]) != 2 || !idx.Rules["b"][0].Disabled || idx.Rules["b"][0].Note == "" {
		t.Fatal(idx)
	}
}
