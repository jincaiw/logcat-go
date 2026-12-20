package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	Timezone        string   `json:"timezone"`
	RegisteredOnly  bool     `json:"registered_only"`
	DefaultOff      bool     `json:"default_channel_disabled"`
	TCPEnabled      bool     `json:"tcp_enabled"`
	TCPPort         int      `json:"tcp_port"`
	LegacySourceIPs []string `json:"legacy_source_ips,omitempty"`
	UDPIP           string   `json:"udp_ip"`
	UDPPort         int      `json:"udp_port"`
	BufferSize      int      `json:"buffer_size"`
	Workers         int      `json:"max_connections"`
	Queue           int      `json:"queue_size"`
	WebAddr         string   `json:"web_addr"`
	TLSCert         string   `json:"tls_cert"`
	TLSKey          string   `json:"tls_key"`
	LogDir          string   `json:"log_dir,omitempty"`
	LogLevel        string   `json:"log_level"`
	LogDays         int      `json:"log_backup_count"`
	StoreOriginal   bool     `json:"store_original"`
	StoreReceived   bool     `json:"store_received"`
	OriginalDays    int      `json:"original_retention_days"`
	CompressLogs    bool     `json:"compress_archives"`
	WarnFree        int      `json:"disk_warn_percent"`
	CriticalFree    int      `json:"disk_critical_percent"`
	RawDays         int      `json:"raw_retention_days"`
	ErrorBytes      int64    `json:"log_max_bytes"`
	PushEnabled     bool     `json:"push_enabled"`
	SendURL         string   `json:"sendwbg_url"`
	Timeout         int      `json:"sendwbg_timeout"`
	Retries         int      `json:"retry_count"`
	Notes           []string `json:"notes_ids"`
	Exclude         []string `json:"exclude_keywords"`
	Redirect        string   `json:"url_redirect"`
	MD5Limit        int      `json:"md5_limit"`
	SkyKeyword      string   `json:"target_keywords_skyeye"`
	IPSKeyword      string   `json:"target_keywords_ips"`
	IPSMin          int      `json:"ips_min_danger_degree"`
	SkyLevels       []string `json:"skyeye_alert_levels"`
	CPU             int      `json:"cpu_alert_threshold"`
	Mem             int      `json:"mem_alert_threshold"`
}

func defaults() Config {
	return Config{StoreOriginal: true, StoreReceived: true, OriginalDays: 30, CompressLogs: true, WarnFree: 20, CriticalFree: 10, Timezone: defaultTimezone, UDPIP: "0.0.0.0", UDPPort: 9999, TCPPort: 9999, BufferSize: 1048576, Workers: 100, Queue: 4096, WebAddr: "0.0.0.0:8080", LogLevel: "INFO", LogDays: 180, ErrorBytes: 10485760, SendURL: "https://notify.example.invalid/api/notify", Timeout: 3, Retries: 3, Notes: []string{"demo-recipient-a", "demo-recipient-b"}, Exclude: []string{"DSM", "HTTP代理行为", "Frp代理工具"}, Redirect: "https://console.example.invalid/alerts", MD5Limit: 20, SkyKeyword: "skyeye", IPSKeyword: "device_type=IPS", IPSMin: 3, CPU: 80, Mem: 80}
}
func (c Config) validate() error {
	if _, err := loadTimezone(c.Timezone); err != nil {
		return err
	}
	if len(c.LegacySourceIPs) > 256 {
		return fmt.Errorf("legacy_source_ips 最多256项")
	}
	for _, ip := range c.LegacySourceIPs {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("legacy_source_ips 无效IP %s", ip)
		}
	}
	if net.ParseIP(c.UDPIP) == nil || net.ParseIP(c.UDPIP).To4() == nil {
		return fmt.Errorf("udp_ip 必须是 IPv4 地址")
	}
	h, p, e := net.SplitHostPort(c.WebAddr)
	if e != nil || net.ParseIP(h) == nil || p == "" {
		return fmt.Errorf("web_addr 必须是 IP:端口")
	}
	a, e := net.ResolveTCPAddr("tcp", c.WebAddr)
	if e != nil || a.Port < 1 || a.Port > 65535 {
		return fmt.Errorf("Web 端口无效")
	}
	if c.TCPEnabled && a.Port == c.TCPPort && (a.IP.IsUnspecified() || a.IP.Equal(net.ParseIP(c.UDPIP)) || a.IP.To4() != nil && net.ParseIP(c.UDPIP).IsUnspecified()) {
		return fmt.Errorf("Syslog TCP 端口与 Web 监听冲突")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("TLS 证书与私钥必须同时配置")
	}
	for _, v := range []struct {
		name        string
		n, min, max int
	}{{"tcp_port", c.TCPPort, 1, 65535}, {"udp_port", c.UDPPort, 1, 65535}, {"buffer_size", c.BufferSize, 65535, 16777216}, {"max_connections", c.Workers, 1, 512}, {"queue_size", c.Queue, 1, 16384}, {"sendwbg_timeout", c.Timeout, 1, 300}, {"retry_count", c.Retries, 1, 8}, {"md5_limit", c.MD5Limit, 1, 1000}, {"ips_min_danger_degree", c.IPSMin, 1, 4}, {"cpu_alert_threshold", c.CPU, 0, 100}, {"mem_alert_threshold", c.Mem, 0, 100}, {"log_backup_count", c.LogDays, 1, 3650}, {"raw_retention_days", c.RawDays, 0, 3650}} {
		if v.n < v.min || v.n > v.max {
			return fmt.Errorf("%s 超出范围 %d–%d", v.name, v.min, v.max)
		}
	}
	if c.LogDir != "" && (!filepath.IsAbs(c.LogDir) || strings.ContainsAny(c.LogDir, "\x00\r\n")) {
		return fmt.Errorf("日志路径必须为绝对路径")
	}
	if !c.StoreOriginal && !c.StoreReceived {
		return fmt.Errorf("原始报文和接收记录至少保存一份")
	}
	if c.OriginalDays < 0 || c.OriginalDays > 3650 {
		return fmt.Errorf("原文保留天数应为 0–3650")
	}
	if c.CriticalFree < 1 || c.WarnFree > 99 || c.CriticalFree >= c.WarnFree {
		return fmt.Errorf("磁盘剩余空间阈值须满足 1 ≤ 严重 < 预警 ≤ 99")
	}
	if c.ErrorBytes < 1024 || c.ErrorBytes > 1<<30 {
		return fmt.Errorf("log_max_bytes 无效")
	}
	switch c.LogLevel {
	case "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL":
	default:
		return fmt.Errorf("log_level 无效")
	}
	u, e := url.Parse(c.SendURL)
	if e != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return fmt.Errorf("sendwbg_url 无效")
	}
	if len(c.Notes) == 0 || len(c.Notes) > 100 {
		return fmt.Errorf("notes_ids 必须为 1–100 项")
	}
	for _, s := range c.Notes {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("notes_ids 不可为空")
		}
	}
	for _, s := range c.Exclude {
		if s == "" {
			return fmt.Errorf("排除关键字不可为空")
		}
	}
	if strings.TrimSpace(c.SkyKeyword) == "" || strings.TrimSpace(c.IPSKeyword) == "" {
		return fmt.Errorf("识别关键字不可为空")
	}
	return nil
}
func validateTLS(c Config) error {
	if c.TLSCert != "" {
		_, err := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		return err
	}
	return nil
}
func parseConfig(b []byte) (Config, error) {
	c := defaults()
	if len(b) > 256<<10 {
		return c, fmt.Errorf("配置超过256KiB")
	}
	if _, err := strictObject(string(b)); err != nil {
		return c, err
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e := d.Decode(&c); e != nil {
		return c, e
	}
	if !json.Valid(b) {
		return c, fmt.Errorf("JSON 格式无效")
	}
	return c, c.validate()
}
func saveJSON(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	limit := 256 << 10
	if _, ok := v.(RuleSet); ok {
		limit = rulesLimit
	}
	if len(b)+1 > limit {
		return fmt.Errorf("配置保存后大小超限")
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".logcat-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(append(b, '\n')); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return nil
}

const rulesLimit = 512 << 10

func saveRules(path string, r RuleSet) error { return saveJSON(path, r) }

// Only migrate the historical default HTTP bind, never a custom bind or TLS configuration.
func migrateWebBind(path string) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	c, err := parseConfig(b)
	if err != nil {
		return false, err
	}
	if c.WebAddr != "127.0.0.1:8080" || c.TLSCert != "" {
		return false, nil
	}
	// Preserve the existing JSON fields, including omitted optional values.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return false, err
	}
	raw["web_addr"] = json.RawMessage(`"0.0.0.0:8080"`)
	return true, saveJSON(path, raw)
}
