package main

import (
	"testing"
	"time"
)

func TestTimezoneConfig(t *testing.T) {
	c, e := parseConfig([]byte("{}"))
	if e != nil || c.Timezone != "Asia/Shanghai" {
		t.Fatal(c.Timezone, e)
	}
	for _, bad := range []string{"", "Local", "Asia/Bad", "../UTC"} {
		if _, e := loadTimezone(bad); e == nil {
			t.Fatal(bad)
		}
	}
	for zone, want := range map[string]string{"Asia/Shanghai": "2026-12-18 01:00:00", "UTC": "2026-12-17 17:00:00", "America/New_York": "2026-12-17 12:00:00"} {
		loc, e := loadTimezone(zone)
		if e != nil || time.Date(2026, 12, 17, 17, 0, 0, 0, time.UTC).In(loc).Format(time.DateTime) != want {
			t.Fatal(zone, e)
		}
	}
	raw := "2026-12-17T17:00:00Z"
	want := time.Date(2026, 12, 17, 17, 0, 0, 0, time.UTC).Local().Format(time.DateTime)
	if displayRaw("["+raw+"] "+raw) != "["+want+"] "+raw || eventDisplayTime(raw) != want || parseTime(raw) != want || parseTime("2026-12-17T17:00:00") != "2026-12-17 17:00:00" {
		t.Fatal("time conversion")
	}
}
