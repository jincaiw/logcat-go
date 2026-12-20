package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

var bootID = token(16)

// Validate the saved files, not the possibly unsaved browser form.
func (w *Web) checkRestart() (Config, error) {
	var c Config
	b, err := os.ReadFile(w.config)
	if err != nil {
		return c, err
	}
	c, err = parseConfig(b)
	if err != nil {
		return c, err
	}
	if err = validateTLS(c); err != nil {
		return c, err
	}
	state := filepath.Dir(w.config)
	if _, err = loadCred(filepath.Join(state, "admin.json")); err != nil {
		return c, err
	}
	b, err = os.ReadFile(w.rules)
	if err != nil {
		return c, err
	}
	rs, err := decodeRules(b)
	if err != nil {
		return c, err
	}
	if _, err = compileRules(rs, c); err != nil {
		return c, err
	}
	dir, err := logDirectory(state, fallback(c.LogDir, w.fallbackLogDir))
	if err != nil {
		return c, err
	}
	if _, err = os.Stat(dir); err != nil {
		return c, err
	}
	if err = prepareLogDirectory(dir); err != nil {
		return c, err
	}
	if err = prepareCategories(dir); err != nil {
		return c, err
	}
	old := w.s.c
	if c.UDPPort != old.UDPPort || c.UDPIP != old.UDPIP {
		port := c.UDPPort
		if port == old.UDPPort {
			port = 0
		}
		l, e := net.ListenPacket("udp4", net.JoinHostPort(c.UDPIP, strconv.Itoa(port)))
		if e != nil {
			return c, e
		}
		l.Close()
	}
	// A port already held by this process will be released during shutdown.
	for _, addr := range []string{c.WebAddr, c.tcpAddress()} {
		if addr == "" || addr == "未启用" {
			continue
		}
		host, port, e := net.SplitHostPort(addr)
		if e != nil {
			return c, e
		}
		_, oldPort, _ := net.SplitHostPort(old.WebAddr)
		if addr == old.WebAddr || addr == old.tcpAddress() {
			continue
		}
		if port == oldPort || old.TCPEnabled && port == strconv.Itoa(old.TCPPort) {
			addr = net.JoinHostPort(host, "0")
		}
		l, e := net.Listen("tcp", addr)
		if e != nil {
			return c, e
		}
		l.Close()
	}
	return c, nil
}

func (w *Web) requestRestart(rw http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(rw, "仅支持 POST", 405)
		return
	}
	if r.PostForm.Get("confirm") != "restart" {
		http.Error(rw, "请确认重启", 400)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.restart == nil || w.restarting {
		http.Error(rw, "重启正在进行或不可用", 409)
		return
	}
	c, err := w.checkRestart()
	if err != nil {
		http.Error(rw, "重启前检查失败，请修正后重试。"+err.Error(), 400)
		return
	}
	w.restarting = true
	w.s.logger.write("INFO", "管理员通过系统设置请求重启应用")
	rw.Header().Set("X-Logcat-Boot", bootID)
	rw.WriteHeader(http.StatusAccepted)
	if c.WebAddr != w.s.c.WebAddr || (c.TLSCert == "") != (w.s.c.TLSCert == "") {
		scheme := "http"
		if c.TLSCert != "" {
			scheme = "https"
		}
		fmt.Fprintf(rw, "管理监听已更改为 %s://%s，请使用新的管理地址登录。", scheme, c.WebAddr)
	}
	close(w.restart)
}
