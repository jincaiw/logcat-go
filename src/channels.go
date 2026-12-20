package main

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type Channel struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	URL      string   `json:"sendwbg_url"`
	Notes    []string `json:"notes_ids"`
	Redirect string   `json:"url_redirect"`
	Timeout  int      `json:"sendwbg_timeout"`
	Retries  int      `json:"retry_count"`
}
type Route struct {
	ChannelID  string `json:"channel_id"`
	TemplateID string `json:"template_id,omitempty"`
}

func (e *Engine) validateChannels() error {
	for id, name := range e.Rules.TemplateNames {
		if _, ok := e.templates[id]; !ok || len(name) > 128 {
			return fmt.Errorf("无效模板名称或引用 %s", id)
		}
	}
	for _, a := range e.Rules.Alerts {
		if len(a.Name) > 128 {
			return fmt.Errorf("规则名称过长")
		}
	}
	if len(e.Rules.Channels) > 32 {
		return fmt.Errorf("最多支持 32 个附加渠道")
	}
	e.channels = map[string]*Channel{"default": nil}
	for i := range e.Rules.Channels {
		ch := &e.Rules.Channels[i]
		if _, ok := e.channels[ch.ID]; ok || !idRE.MatchString(ch.ID) || strings.TrimSpace(ch.Name) == "" || len(ch.Name) > 128 {
			return fmt.Errorf("渠道 ID 重复、保留或名称无效")
		}
		if err := ch.validateSettings(); err != nil {
			return err
		}
		e.channels[ch.ID] = ch
	}
	check := func(id string, routes []Route) error {
		if routes != nil && len(routes) == 0 {
			return fmt.Errorf("规则 %s 的渠道列表不能为空", id)
		}
		seen := map[string]bool{}
		for _, r := range routes {
			if _, ok := e.channels[r.ChannelID]; !ok || seen[r.ChannelID] {
				return fmt.Errorf("规则 %s 引用了不存在或重复的渠道 %s", id, r.ChannelID)
			}
			if _, ok := e.templates[r.TemplateID]; r.TemplateID != "" && !ok {
				return fmt.Errorf("规则 %s 引用了不存在的模板 %s", id, r.TemplateID)
			}
			seen[r.ChannelID] = true
		}
		return nil
	}
	for _, a := range e.Rules.Alerts {
		if err := check(a.ID, a.Routes); err != nil {
			return err
		}
	}
	for _, a := range e.Rules.BuiltinPolicies {
		if err := check(a.ID, a.Routes); err != nil {
			return err
		}
	}
	return nil
}

// Missing routes and empty template IDs are the legacy representation.
func configuredRoutes(routes []Route) []Route {
	if len(routes) == 0 {
		return []Route{{ChannelID: "default"}}
	}
	return routes
}
func (r Route) resolveTemplate(base, model string) string {
	return fallback(r.TemplateID, fallback(model, base))
}
func (e *Engine) deliveries(ev Event, decisions []Decision) []Decision {
	var out []Decision
	model := e.modelTemplate(ev)
	for _, d := range decisions {
		for _, r := range configuredRoutes(d.routes) {
			x := d
			var exists bool
			x.channel, exists = e.channels[r.ChannelID]
			if !exists {
				continue
			}
			x.ChannelName = "默认渠道"
			if x.channel != nil {
				x.ChannelName = x.channel.Name + " · " + x.channel.ID
			}
			x.TemplateName = r.resolveTemplate(d.TemplateName, model)
			x.Alert = e.renderWithOriginal(x.TemplateName, ev, d.Alert)
			if x.Alert == nil {
				continue
			}
			// Old rules used a vendor card regardless of the selected body.
			// Explicit bindings always use their chosen template.
			legacyCard := len(d.routes) == 0 && !d.Builtin
			if ev.Fields["data_quality"] == "partial" {
				x.Alert.Title = "[部分解析] " + x.Alert.Title
				if !(ev.ParserID == "skyeye" && x.TemplateName == "logcat_original") {
					x.Alert.Content += "\n数据质量: 部分解析（原始报文截断）"
				}
			}
			if legacyCard && ev.ParserID == "skyeye" {
				x.Alert.Content = strings.Join(skyLines(ev.Fields), "\n")
			} else if legacyCard && e.isWAF(ev) && ev.Fields["event_kind"] == "attack" {
				x.Alert.Content = wafCard(ev.Fields)
			}
			if x.Key != "" && x.channel != nil {
				x.Key = x.channel.ID + "\x00" + x.Key
			}
			out = append(out, x)
		}
	}
	return out
}
func (d Decision) disabled() bool { return d.channel != nil && !d.channel.Enabled }
func usesTemplate(routes []Route, id string) bool {
	for _, r := range routes {
		if r.TemplateID == id {
			return true
		}
	}
	return false
}

func routeFields(rs RuleSet, routes []Route) []EditField {
	choices := []Choice{{"", "不推送"}, {"@inherit", "沿用规则或型号模板"}}
	for _, t := range templateCatalog(rs) {
		choices = append(choices, Choice{t.ID, rs.TemplateName(t.ID)})
	}
	var fields []EditField
	for _, ch := range append([]Channel{{ID: "default", Name: "默认渠道", Enabled: true}}, rs.Channels...) {
		value := ""
		if len(routes) == 0 && ch.ID == "default" {
			value = "@inherit"
		}
		for _, r := range routes {
			if r.ChannelID == ch.ID {
				value = fallback(r.TemplateID, "@inherit")
			}
		}
		label := ch.Name
		if ch.ID != "default" {
			label += fmt.Sprintf(" · %d 人", len(ch.Notes))
		}
		if !ch.Enabled {
			label += "（已停用）"
		}
		fields = append(fields, choice("route_"+ch.ID, label, value, "", choices...))
	}
	return fields
}
func readRoutes(rs RuleSet, f url.Values, old []Route) ([]Route, error) {
	if !f.Has("route_default") {
		return old, nil
	}
	var routes []Route
	for _, ch := range append([]Channel{{ID: "default"}}, rs.Channels...) {
		values := f["route_"+ch.ID]
		if len(values) != 1 {
			return nil, fmt.Errorf("渠道选项不完整，请刷新")
		}
		if t := values[0]; t != "" {
			if t == "@inherit" {
				t = ""
			}
			routes = append(routes, Route{ch.ID, t})
		}
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("请至少选择一个渠道，或停用告警规则")
	}
	return routes, nil
}

func updateChannel(rs RuleSet, f url.Values) (RuleSet, error) {
	if revision(rs) != f.Get("edit_revision") {
		return rs, fmt.Errorf("配置已变化，请刷新")
	}
	id := strings.TrimSpace(f.Get("channel_id"))
	idx := -1
	for i, ch := range rs.Channels {
		if ch.ID == id {
			idx = i
		}
	}
	if (idx < 0 && f.Get("original") != "") || (idx >= 0 && f.Get("original") != id) {
		return rs, fmt.Errorf("渠道 ID 重复或已变更")
	}
	rs.Channels = append([]Channel(nil), rs.Channels...)
	if f.Get("op") == "delete_channel" {
		if idx < 0 || f.Get("confirm_delete") != "yes" {
			return rs, fmt.Errorf("请确认删除渠道")
		}
		if refs := rs.routeIndex(Channel{ID: "default", Name: "默认渠道"}).Channels[id]; len(refs) > 0 {
			return rs, fmt.Errorf("渠道仍被 %d 条规则引用（如 %s），请先在告警管理中解除关联", len(refs), refs[0].Name)
		}
		rs.Channels = append(rs.Channels[:idx], rs.Channels[idx+1:]...)
		return rs, nil
	}
	ch := *channelForm(f)
	if idx < 0 {
		rs.Channels = append(rs.Channels, ch)
	} else {
		rs.Channels[idx] = ch
	}
	return rs, nil
}

func templateCatalog(rs RuleSet) []MessageTemplate {
	list := append([]MessageTemplate(nil), rs.Templates...)
	for _, preset := range []MessageTemplate{{"standard_event", "日志告警：{{.event_name}}", "设备：{{.device_name}} ({{.device_ip}})\n类型：{{.device_type}}\n事件：{{.event_name}}\n等级：{{.severity_rank}}\n源IP：{{.src_ip}}\n目的IP：{{.dst_ip}}\n网站：{{.host}}\n路径：{{.uri}}\n处置：{{.action}}\nCPU：{{.cpu_percent}}\n内存：{{.memory_percent}}"}, {"logcat_original", "{{.original_title}}", "{{.original_content}}"}} {
		found := false
		for _, t := range rs.Templates {
			if t.ID == preset.ID {
				found = true
			}
		}
		if !found {
			list = append(list, preset)
		}
	}
	return list
}

func channelForm(f url.Values) *Channel {
	id := strings.TrimSpace(f.Get("channel_id"))
	timeout, _ := strconv.Atoi(f.Get("timeout"))
	retries, _ := strconv.Atoi(f.Get("retries"))
	ch := Channel{ID: id, Name: strings.TrimSpace(f.Get("name")), Enabled: f.Get("enabled") == "true", URL: strings.TrimSpace(f.Get("endpoint")), Redirect: strings.TrimSpace(f.Get("redirect")), Notes: listText(f.Get("recipients")), Timeout: timeout, Retries: retries}
	return &ch
}

// One matched rule can create several delivery jobs.
func matchedRules(ds []Decision) int {
	if len(ds) < 2 {
		return len(ds)
	}
	type ruleKey struct {
		id      string
		builtin bool
	}
	seen := map[ruleKey]bool{}
	for _, d := range ds {
		seen[ruleKey{d.RuleID, d.Builtin}] = true
	}
	return len(seen)
}
func nextChannelID(channels []Channel) string {
	used := map[string]bool{}
	for _, ch := range channels {
		used[ch.ID] = true
	}
	for i := 1; ; i++ {
		id := fmt.Sprintf("channel_%03d", i)
		if !used[id] {
			return id
		}
	}
}

func (ch Channel) validateSettings() error {
	c := defaults()
	c.SendURL, c.Notes, c.Timeout, c.Retries = ch.URL, ch.Notes, ch.Timeout, ch.Retries
	if err := c.validate(); err != nil {
		return fmt.Errorf("渠道 %s：%w", ch.ID, err)
	}
	for _, raw := range []string{ch.URL, ch.Redirect} {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("渠道 %s 的接口或跳转地址无效", ch.ID)
		}
	}
	seen := map[string]bool{}
	for _, id := range ch.Notes {
		if seen[id] || strings.TrimSpace(id) != id || len(id) > 128 {
			return fmt.Errorf("渠道 %s 接收人重复或无效", ch.ID)
		}
		seen[id] = true
	}
	return nil
}
