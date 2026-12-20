package main

import (
	"net/url"
	"testing"
)

func TestRecentFilters(t *testing.T) {
	v := View{LogKey: "unidentified", Observations: []Observation{
		{Time: "2026-01-02T12:00:00Z", IP: "192.0.2.1", Registration: "未登记", Status: "failed", Sample: "Demo"},
		{Time: "2026-01-01T12:00:00Z", IP: "192.0.2.2", Registration: "未登记", Status: "failed", Sample: "Demo"},
	}}
	v.filterRecent(url.Values{"date": {"2026-01-02"}, "q": {"demo"}, "scope": {"未登记"}, "status": {"解析失败"}})
	if v.Recent.Total != 2 || v.Recent.Count != 1 || v.Observations[0].IP != "192.0.2.1" {
		t.Fatal(v.Recent)
	}
	v = View{LogKey: "delivery", DeliveryRows: []deliveryEntry{
		{Time: "2026-01-02 12:00:00", Channel: "默认渠道", Recipient: "123", Status: "HTTP 503"},
		{Time: "2026-01-02 12:00:00", Channel: "默认渠道", Recipient: "123", Status: "发送成功"},
	}}
	v.filterRecent(url.Values{"date": {"2026-01-02"}, "q": {"123"}, "scope": {"默认渠道"}, "status": {"HTTP 503"}})
	if v.Recent.Total != 2 || v.Recent.Count != 1 || v.DeliveryRows[0].Status != "HTTP 503" {
		t.Fatal(v.Recent)
	}
}
