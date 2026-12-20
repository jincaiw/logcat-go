package main

import (
	"fmt"
	"net/url"
	"time"
)

// Publish only notification settings. Other saved edits still require restart.
func (s *Service) activeConfig() Config {
	if v := s.liveNotify.Load(); v != nil {
		return *v
	}
	return s.c
}
func (s *Service) publishNotify(c Config) {
	v := s.c
	v.PushEnabled, v.SendURL, v.Redirect, v.Notes, v.Timeout, v.Retries, v.DefaultOff = c.PushEnabled, c.SendURL, c.Redirect, c.Notes, c.Timeout, c.Retries, c.DefaultOff
	s.liveNotify.Store(&v)
}
func (c Config) defaultChannel() Channel {
	return Channel{ID: "default", Name: "默认渠道", Enabled: !c.DefaultOff, URL: c.SendURL, Redirect: c.Redirect, Notes: c.Notes, Timeout: c.Timeout, Retries: c.Retries}
}
func (c Channel) Host() string {
	u, e := url.Parse(c.URL)
	if e != nil {
		return "—"
	}
	return u.Hostname()
}

type deliveryEntry struct {
	Time, Rule, Channel, Recipient, Status string
	Attempts                               int
}

func (s *Service) record(d Decision, id, result string, attempts int) {
	entry := deliveryEntry{time.Now().Format(time.RFC3339), d.RuleID, fallback(d.ChannelName, "默认渠道"), id, result, attempts}
	s.deliveryMu.Lock()
	defer s.deliveryMu.Unlock()
	writeEntry(s.dir, "delivery", entry.Time[:10], entry, s.c.ErrorBytes)
}
func (c Config) skipReason(d Decision) string {
	if !c.PushEnabled {
		return "推送未启用"
	}
	if d.disabled() || d.channel == nil && c.DefaultOff {
		return "渠道已停用"
	}
	return ""
}
func (rs RuleSet) TemplateName(id string) string {
	if n := rs.TemplateNames[id]; n != "" {
		return n
	}
	return fallback(map[string]string{"standard_event": "通用告警", "logcat_original": "原始事件", "logcat_ips_event": "IPS 安全事件", "logcat_skyeye_event": "天眼安全事件", "logcat_security_behavior": "天眼安全行为", "logcat_safeline_event": "雷池 WAF 告警", "waf": "WAF 攻击告警"}[id], id)
}
func (w *Web) saveNotify(c Config, f url.Values) error {
	if f.Get("revision") != revision(fieldsFor(c, "/notifications")) {
		return fmt.Errorf("配置已变化，请刷新")
	}
	switch f.Get("op") {
	case "push_switch":
		if f.Get("enabled") != "true" && f.Get("enabled") != "false" {
			return fmt.Errorf("无效开关状态")
		}
		if f.Get("enabled") == "true" && f.Get("confirm_send") != "yes" {
			return fmt.Errorf("请确认开启真实推送")
		}
		c.PushEnabled = f.Get("enabled") == "true"
	case "save_default":
		ch := channelForm(f)
		c.SendURL, c.Redirect, c.Notes, c.Timeout, c.Retries, c.DefaultOff = ch.URL, ch.Redirect, ch.Notes, ch.Timeout, ch.Retries, !ch.Enabled
		if err := ch.validateSettings(); err != nil {
			return err
		}
	}
	if err := c.validate(); err != nil {
		return err
	}
	if err := saveJSON(w.config, c); err != nil {
		return err
	}
	w.s.publishNotify(c)
	return nil
}

func explicitRoutes(routes []Route) bool {
	for _, r := range routes {
		if r.TemplateID == "" {
			return false
		}
	}
	return len(routes) > 0
}

func (a AlertRule) ConditionSummary() string {
	if len(a.Conditions) == 0 {
		return ""
	}
	c := a.Conditions[0]
	key := fallback(map[string]string{"event_kind": "事件类型", "severity_rank": "风险等级", "event_name": "事件名称", "cpu_percent": "CPU", "memory_percent": "内存", "event_subtype": "事件子类型"}[c.Field], c.Field)
	op := fallback(map[string]string{"gte": "≥", "lte": "≤", "eq": "=", "ne": "≠", "contains": "包含", "exists": "存在"}[c.Operator], c.Operator)
	v := c.Value
	if c.Field == "event_kind" {
		v = fallback(map[string]string{"attack": "攻击", "monitor": "监控", "observation": "访问"}[v], v)
	}
	line := key + " " + op + " " + v
	if len(a.Conditions) > 1 {
		line += fmt.Sprintf(" 等 %d 项", len(a.Conditions))
	}
	return line
}
