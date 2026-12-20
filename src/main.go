package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if e := run(); e != nil {
		log.Print(e)
		os.Exit(1)
	}
}
func run() error {
	dir := flag.String("state-dir", "/var/lib/logcat", "状态及配置目录")
	logDir := flag.String("log-dir", os.Getenv("LOGCAT_LOG_DIR"), "日志目录（绝对路径；默认状态目录下 logs）")
	clearLogs := flag.Bool("clear-log-directory", false, "清除 Web 日志路径覆盖，使用启动路径（停止服务后执行）")
	showAdmin := flag.Bool("admin-name", false, "显示管理员用户名（不显示密码或哈希）")
	showLogs := flag.Bool("log-directory", false, "显示有效日志目录")
	init := flag.Bool("init", false, "初始化配置与管理员")
	reset := flag.Bool("reset-password", false, "重置管理员密码（先停止服务）")
	check := flag.Bool("check-config", false, "校验现有配置及规则，不启动服务")
	migrate := flag.Bool("migrate-web-bind", false, "迁移旧版默认 HTTP 监听（先停止服务并备份配置）")
	showWeb := flag.Bool("web-address", false, "输出当前 Web URL（通配地址表示全部接口）")
	version := flag.Bool("version", false, "版本")
	flag.Parse()
	if *version {
		fmt.Println("LogCat Go " + versionName)
		return nil
	}
	if e := os.MkdirAll(*dir, 0700); e != nil {
		return e
	}
	cfg, cred := filepath.Join(*dir, "config.json"), filepath.Join(*dir, "admin.json")
	rulesPath := filepath.Join(*dir, "rules.json")
	if *clearLogs {
		b, err := os.ReadFile(cfg)
		if err != nil {
			return err
		}
		c, err := parseConfig(b)
		if err != nil {
			return err
		}
		if c.LogDir == "" {
			return nil
		}
		c.LogDir = ""
		return saveJSON(cfg, c)
	}
	effective := *logDir
	if b, err := os.ReadFile(cfg); err == nil && !*reset && !*showAdmin {
		c, err := parseConfig(b)
		if err != nil {
			return err
		}
		if c.LogDir != "" {
			effective = c.LogDir
		}
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	logs, e := logDirectory(*dir, effective)
	if e != nil {
		return e
	}
	if *showLogs {
		fmt.Println(logs)
		return nil
	}
	if *showAdmin {
		c, e := loadCred(cred)
		if e != nil {
			return e
		}
		fmt.Println(c.Username)
		return nil
	}
	if *migrate {
		changed, e := migrateWebBind(cfg)
		if e != nil {
			return e
		}
		if changed {
			fmt.Println("Web 监听已迁移: 127.0.0.1:8080 -> 0.0.0.0:8080")
		}
		return nil
	}
	if *init || *reset {
		if *init {
			if e := os.MkdirAll(logs, 0700); e != nil {
				return e
			}
			if _, e := os.Stat(cfg); os.IsNotExist(e) {
				if e = saveJSON(cfg, defaults()); e != nil {
					return e
				}
			} else if e != nil {
				return e
			}
			if _, e := os.Stat(rulesPath); os.IsNotExist(e) {
				if e = saveJSON(rulesPath, defaultRules()); e != nil {
					return e
				}
			} else if e != nil {
				return e
			}
			if _, e := os.Stat(cred); e == nil {
				_, e = loadCred(cred)
				return e
			} else if !os.IsNotExist(e) {
				return e
			}
		}
		p, e := initialPassword()
		if e != nil {
			return e
		}
		u := "admin"
		if *reset {
			if c, e := loadCred(cred); e == nil {
				u = c.Username
			} else if !os.IsNotExist(e) {
				return fmt.Errorf("管理员凭据无效，先备份并恢复 admin.json: %w", e)
			}
		}
		if e := saveJSON(cred, credential(u, p)); e != nil {
			return e
		}
		fmt.Printf("管理员用户名: %s\n初始/重置密码: %s\n请妥善保管，登录后修改。\n", u, p)
		return nil
	}
	b, e := os.ReadFile(cfg)
	if e != nil {
		return e
	}
	c, e := parseConfig(b)
	if e != nil {
		return e
	}
	// One running service per process. Set once before starting workers.
	time.Local, e = loadTimezone(c.Timezone)
	if e != nil {
		return e
	}
	if *showWeb {
		scheme := "http"
		if c.TLSCert != "" {
			scheme = "https"
		}
		fmt.Printf("%s://%s\n", scheme, c.WebAddr)
		return nil
	}
	r := defaultRules()
	if b, e := os.ReadFile(rulesPath); e == nil {
		r, e = decodeRules(b)
		if e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	eng, e := compileRules(r, c)
	if e != nil {
		return e
	}
	if *check {
		if e := validateTLS(c); e != nil {
			return e
		}
		if _, e := loadCred(cred); e != nil {
			return e
		}
		fmt.Println("配置及规则校验通过")
		return nil
	}
	cr, e := loadCred(cred)
	if e != nil {
		return e
	}
	if e := prepareLogDirectory(logs); e != nil {
		return fmt.Errorf("日志目录不可写 %s: %w", logs, e)
	}
	s := newService(c, logs)
	if s.storageErr != nil {
		s.cancel()
		return fmt.Errorf("日志分类目录不可用: %w", s.storageErr)
	}
	s.engine.Store(eng)
	defer s.cancel()
	defer s.client.CloseIdleConnections()
	a, e := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", c.UDPIP, c.UDPPort))
	if e != nil {
		return e
	}
	udp, e := net.ListenUDP("udp4", a)
	if e != nil {
		return e
	}
	defer udp.Close()
	if e = udp.SetReadBuffer(c.BufferSize * 2); e != nil {
		s.logger.write("WARNING", "设置 UDP 缓冲失败: %v", e)
	}
	var tcp net.Listener
	if c.TCPEnabled {
		tcp, e = net.Listen("tcp4", c.tcpAddress())
		if e != nil {
			return fmt.Errorf("Syslog TCP 监听失败: %w", e)
		}
		defer tcp.Close()
	}
	ln, e := net.Listen("tcp", c.WebAddr)
	if e != nil {
		return e
	}
	defer ln.Close()
	restart := make(chan struct{})
	srv := &http.Server{Handler: &Web{restart: restart, s: s, a: newAuth(cr, cred), config: cfg, rules: rulesPath, fallbackLogDir: *logDir}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if c.TLSCert != "" {
		cert, e := tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if e != nil {
			return e
		}
		srv.TLSConfig.Certificates = []tls.Certificate{cert}
		ln = tls.NewListener(ln, srv.TLSConfig)
	}
	s.startWorkers()
	errs := make(chan error, 3)
	stopInputs := s.startInputs(udp, tcp, errs)
	go func() { errs <- srv.Serve(ln) }()
	s.logger.write("INFO", "LogCat 启动 UDP=%s TCP=%s Web=%s 推送=%t", a, c.tcpAddress(), c.WebAddr, c.PushEnabled)
	if h, _, _ := net.SplitHostPort(c.WebAddr); c.TLSCert == "" && !net.ParseIP(h).IsLoopback() {
		s.logger.write("WARNING", "Web 使用明文 HTTP 且非本机监听；仅限可信管理网，建议启用 HTTPS")
	}
	maintenanceDone := make(chan struct{})
	maintenanceStop := make(chan struct{})
	go func() {
		defer close(maintenanceDone)
		timer := time.NewTicker(30 * time.Second)
		defer timer.Stop()
		for {
			s.prune()
			select {
			case <-maintenanceStop:
				return
			case <-timer.C:
			}
		}
	}()
	defer func() { close(maintenanceStop); s.cancel(); <-maintenanceDone }()
	if err := notifyReady(); err != nil {
		stopInputs()
		s.cancel()
		s.wg.Wait()
		_ = srv.Close()
		return err
	}
	sig, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reporter := newRuntimeLogReporter(time.Now(), s.stats())
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	var result error
	restarting := false
loop:
	for {
		select {
		case <-restart:
			restarting = true
			break loop
		case <-sig.Done():
			break loop
		case e := <-errs:
			result = e
			break loop
		case now := <-tick.C:
			if stats := s.stats(); reporter.due(now, stats) {
				s.logger.write("INFO", "运行统计: %s", compactRuntimeStats(stats))
			}
		}
	}
	stopInputs()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		_ = srv.Close()
	}
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		s.cancel()
		<-done
		s.logger.write("WARNING", "停止超时，剩余队列未处理")
	}
	if n := s.st.ShutdownDropped.Load(); n > 0 {
		s.logger.write("WARNING", "停止时未处理（日志+通知任务数）: %d", n)
	}
	s.logger.write("INFO", "LogCat 停止，最终运行统计: %s", compactRuntimeStats(s.stats()))
	if restarting && sig.Err() == nil {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		return syscall.Exec(exe, os.Args, os.Environ())
	}
	return result
}

// systemd Type=notify readiness only after listeners, TLS and rules are ready.
func notifyReady() error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	if strings.HasPrefix(path, "@") {
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_, err = c.Write([]byte("READY=1"))
	return err
}
