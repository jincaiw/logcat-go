package main

import (
	"fmt"
	"strings"
	"time"
	_ "time/tzdata" // Keep IANA zones available on offline installations.
)

const defaultTimezone = "Asia/Shanghai"

func loadTimezone(name string) (*time.Location, error) {
	if name != "" && name != "Local" && len(name) <= 128 && !strings.ContainsAny(name, "\\\x00") {
		if loc, err := time.LoadLocation(name); err == nil {
			return loc, nil
		}
	}
	return nil, fmt.Errorf("时区无效，请填写 IANA 时区名称，例如 Asia/Shanghai 或 UTC")
}

func displayTime(value string) string {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t.Local().Format(time.DateTime)
	}
	return value
}

func eventDisplayTime(value string) string {
	if t := wafTime(value); t != "" {
		return t
	}
	return value
}

// Format only LogCat's receipt timestamp. Preserve the device payload.
func displayRaw(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "[") {
			continue
		}
		if stamp, rest, ok := strings.Cut(line[1:], "] "); ok {
			lines[i] = "[" + displayTime(stamp) + "] " + rest
		}
	}
	return strings.Join(lines, "\n")
}
