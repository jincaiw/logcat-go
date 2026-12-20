package main

import (
	"net/url"
	"strings"
)

type recentFilter struct {
	Date, Query, Scope, Status string
	Scopes, Statuses           []string
	Total, Count               int
}

func (v *View) filterRecent(q url.Values) {
	f := recentFilter{Date: q.Get("date"), Query: strings.TrimSpace(q.Get("q")), Scope: q.Get("scope"), Status: q.Get("status")}
	scopes, statuses := map[string]bool{}, map[string]bool{}
	query := strings.ToLower(f.Query)
	match := func(at, scope, status string, fields ...string) bool {
		f.Total++
		scopes[scope] = true
		statuses[status] = true
		if !strings.HasPrefix(at, f.Date) || f.Scope != "" && scope != f.Scope || f.Status != "" && status != f.Status {
			return false
		}
		for _, s := range fields {
			if strings.Contains(strings.ToLower(s), query) {
				f.Count++
				return true
			}
		}
		return false
	}
	if v.LogKey == "unidentified" {
		scopes["已登记"], scopes["未登记"] = true, true
		for _, s := range []string{"解析成功", "部分解析", "解析失败", "未匹配", "匹配冲突"} {
			statuses[s] = true
		}
		out := v.Observations[:0]
		for _, x := range v.Observations {
			if match(x.Time, x.Registration, x.StatusLabel(), x.IP, x.Sample) {
				out = append(out, x)
			}
		}
		v.Observations = out
	} else {
		for _, s := range []string{"发送成功", "重复抑制", "关键词过滤", "推送未启用", "渠道已停用", "通知队列已满", "请求超时", "连接失败"} {
			statuses[s] = true
		}
		scopes["默认渠道"] = true
		for _, c := range v.Catalog.Channels {
			scopes[c.Name+" · "+c.ID] = true
		}
		out := v.DeliveryRows[:0]
		for _, x := range v.DeliveryRows {
			if match(x.Time, x.Channel, x.Status, x.Rule, x.Channel, x.Recipient, x.Status) {
				out = append(out, x)
			}
		}
		v.DeliveryRows = out
	}
	if f.Scope != "" {
		scopes[f.Scope] = true
	}
	if f.Status != "" {
		statuses[f.Status] = true
	}
	f.Scopes, f.Statuses = sortedKeys(scopes), sortedKeys(statuses)
	v.Recent = f
}
