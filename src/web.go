package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Web struct {
	restart        chan struct{}
	restarting     bool
	s              *Service
	a              *Auth
	config         string
	fallbackLogDir string
	rules          string
	mu             sync.Mutex
	testMu         sync.Mutex
	lastTest       time.Time
}
type View struct {
	archiveView
	samplePreview
	StorageCommand, SavedDirectory, DefaultDirectory string
	Scope                                            scopeLinks
	RegisteredOnly                                   bool
	Relations                                        routeIndex
	Recent                                           recentFilter
	Catalog                                          RuleSet
	DeliveryRows                                     []deliveryEntry
	Tab                                              string
	Observations                                     []Observation
	ParserRows                                       []parserEntry
	BuiltinRev                                       string
	Models                                           []ModelRow
	TemplateChoices                                  []Choice
	LogFiles                                         []string
	LogRows                                          []ServiceLogRow
	LogNotice                                        string
	LogFile, OlderURL, NewerURL, LatestURL           string
	LogPageSize                                      int
	LogLines                                         int
	LogStart, LogEnd, LogSize                        int64
	SampleDevices                                    []Device
	SampleDevice                                     string
	SampleParsers                                    []Choice
	SampleParser                                     string
	Devices                                          []Device
	Edit                                             *Editor
	Delete                                           *DeletePlan
	EditRev, DeviceSearch                            string
	DeviceTotal                                      int

	Login                                                                   bool
	CSRF, Message, Config, Logs, Kind, Started, UDP, TCP, WebAddr, Username string
	Stats                                                                   []statGroup
	Sample, Source                                                          string
	Pending, Push                                                           bool
	Path, Title, Hint, Version, ConfigRev, RuleRev, Refresh                 string
	LogDate, Today, LogKey, LogDir                                          string
	Error                                                                   bool
	KeyStats, StatExceptions                                                []statItem
	StatsAt                                                                 string
	HasReceived                                                             bool
	Unmatched                                                               uint64
	ScopeWarnings                                                           []string
	ParserActive                                                            map[string]bool
	Sections                                                                []configSection
	ActiveValues                                                            map[string]string
	ConfigPending                                                           []string
	Nav                                                                     []navItem
	Fields                                                                  []formField
	Alerts                                                                  []AlertRule
	Templates                                                               []MessageTemplate
	Channels                                                                []Channel
	ChannelEdit                                                             *Channel
	ChannelOriginal                                                         string
	ChannelCopy                                                             bool
	BuiltinPolicies                                                         []BuiltinAlertPolicy
	Legacy                                                                  map[string]bool
}

// Embed the complete UI into the Go binary; no external assets or frontend runtime.
//
//go:embed web.html
var pageHTML string

//go:embed parser_lab.html
var parserLabHTML string

//go:embed admin.js
var coreJS string

//go:embed parser_lab.js
var labJS string
var adminJS = coreJS + "\n" + labJS

//go:embed archive.html
var archiveHTML string

var page = template.Must(template.New("page").Funcs(template.FuncMap{"lines": lines, "hasLine": func(s, v string) bool { return has(listText(s), v) }, "parserFormat": parserFormatLabel}).Parse(pageHTML + parserLabHTML + archiveHTML))

func (w *Web) cookie(rw http.ResponseWriter, name, v string, age int) {
	http.SetCookie(rw, &http.Cookie{Name: name, Value: v, Path: "/", HttpOnly: true, Secure: w.s.c.TLSCert != "", SameSite: http.SameSiteStrictMode, MaxAge: age})
}
func cv(r *http.Request, n string) string {
	c, e := r.Cookie(n)
	if e != nil {
		return ""
	}
	return c.Value
}
func same(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func render(rw http.ResponseWriter, v View) {
	var b bytes.Buffer
	if e := page.Execute(&b, v); e != nil {
		fmt.Println(e)
		http.Error(rw, "页面渲染失败", 500)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = rw.Write(b.Bytes())
}
func (w *Web) loginPage(rw http.ResponseWriter, msg, username string) {
	t := token(32)
	w.cookie(rw, "logcat_login", t, 600)
	render(rw, View{Login: true, CSRF: t, Message: msg, Username: username})
}
func (w *Web) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.Header().Set("X-Frame-Options", "DENY")
	rw.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	rw.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != "GET" && r.Method != "POST" {
		http.Error(rw, "method", 405)
		return
	}
	// Public static script contains only UI code, no user data. All business routes remain authenticated.
	if r.URL.Path == "/assets/admin.js" {
		if r.Method != "GET" {
			http.Error(rw, "method", 405)
			return
		}
		rw.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = io.WriteString(rw, adminJS)
		return
	}
	if r.Method == "POST" {
		r.Body = http.MaxBytesReader(rw, r.Body, 4<<20)
		if e := r.ParseForm(); e != nil {
			http.Error(rw, "invalid form", 400)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(rw, "forbidden", 403)
			return
		}
	}
	if r.URL.Path == "/login" {
		if r.Method == "GET" {
			rw.Header().Set("X-Logcat-Boot", bootID)
			w.loginPage(rw, "", "admin")
			return
		}
		if !same(cv(r, "logcat_login"), r.PostForm.Get("csrf")) {
			http.Error(rw, "CSRF", 403)
			return
		}
		u, p := r.PostForm.Get("username"), r.PostForm.Get("password")
		if len(u) > 64 || len(p) > 256 {
			http.Error(rw, "invalid credentials", 400)
			return
		}
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		k, reason := w.a.loginResult(ip, u, p)
		if reason != "" {
			w.loginPage(rw, reason, u)
			return
		}
		w.cookie(rw, "logcat_session", k, 28800)
		w.cookie(rw, "logcat_login", "", -1)
		http.Redirect(rw, r, "/", 303)
		return
	}
	k := cv(r, "logcat_session")
	ses, ok := w.a.session(k)
	if !ok {
		http.Redirect(rw, r, "/login", 303)
		return
	}
	if r.Method == "POST" && !same(ses.CSRF, r.PostForm.Get("csrf")) {
		http.Error(rw, "CSRF", 403)
		return
	}
	msg := ""
	path := r.URL.Path
	// Compatibility: old log links and password POST endpoint remain functional.
	if path == "/" && r.URL.Query().Get("kind") != "" {
		path = "/logs"
	}
	if path == "/password" {
		path = "/account"
	}
	if r.Method == "GET" {
		msg = w.a.takeFlash(k, path)
	}

	configFailed := false
	var storageErr error
	sample, source := "", ""
	var preview samplePreview
	fromArchive := r.Method == "POST" && r.PostForm.Get("op") == "from_archive" && (path == "/archive" || path == "/parsers" || path == "/rules")
	if fromArchive {
		var ok bool
		source, sample, ok = w.s.archiveAction(rw, r)
		if !ok {
			return
		}
	}
	switch r.URL.Path {
	case "/":
		if r.Method != "GET" {
			http.Error(rw, "method", 405)
			return
		}
	case "/parser-lab":
		w.parserAPI(rw, r)
		return
	case "/restart":
		w.requestRestart(rw, r)
		return
	case "/logout":
		if r.Method != "POST" {
			http.Error(rw, "method", 405)
			return
		}
		w.a.logout(k)
		w.cookie(rw, "logcat_session", "", -1)
		http.Redirect(rw, r, "/login", 303)
		return
	case "/input", "/alerts", "/notifications", "/parsers", "/config":
		if r.Method == "GET" {
			break
		}
		if fromArchive {
			break
		}
		if path == "/parsers" && r.PostForm.Get("op") == "from_diagnostic" {
			var diagErr error
			sample, source, diagErr = diagnosticSample(w.s.dir, r.PostForm.Get("day"), r.PostForm.Get("observation"))
			if diagErr != nil {
				msg = diagErr.Error()
			}
			break
		}
		if path == "/notifications" && r.PostForm.Get("op") == "test_notification" {
			msg = w.testNotification(r)
			w.a.setFlash(k, path, msg)
			http.Redirect(rw, r, path, 303)
			return
		}
		w.mu.Lock()
		if w.restarting {
			w.mu.Unlock()
			http.Error(rw, "应用重启中", 409)
			return
		}
		var err error
		op := r.PostForm.Get("op")
		if path == "/notifications" && (op == "push_switch" || op == "save_default") {
			b, e := os.ReadFile(w.config)
			if e == nil {
				var c Config
				c, e = parseConfig(b)
				if e == nil {
					e = w.saveNotify(c, r.PostForm)
				}
			}
			err = e
			if e != nil {
				msg = "保存失败：" + e.Error()
			} else {
				msg = "通知设置已保存并立即生效"
			}
		} else if op == "delete_entity" || op == "unbind_model" {
			current := w.s.engine.Load().Rules
			var plan *DeletePlan
			var next RuleSet
			id := r.PostForm.Get("id")
			if op == "unbind_model" {
				id = r.PostForm.Get("model_key")
			}
			if r.PostForm.Get("edit_revision") != revision(current) {
				err = fmt.Errorf("配置已变化，请核对最新关联后重新确认")
			} else if r.PostForm.Get("confirm_delete") != "yes" {
				err = fmt.Errorf("请从列表打开删除或解除绑定确认页面")
			} else if op == "unbind_model" {
				if path != "/notifications" {
					err = fmt.Errorf("无效操作")
				} else {
					plan, err = planUnbind(current, id)
					if err == nil {
						next, err = clearModelTemplate(current, id)
					}
				}
			} else if r.PostForm.Get("original") != id {
				err = fmt.Errorf("删除项与原标识不一致")
			} else {
				plan, err = planDelete(current, path, id)
				if err == nil && !plan.Allowed() {
					if plan.Protected != "" {
						err = fmt.Errorf("%s", plan.Protected)
					} else {
						err = fmt.Errorf("仍有 %d 项关联阻止删除，请先处理下方关联", len(plan.Blockers))
					}
				}
				if err == nil {
					next, err = updateEntity(current, path, r.PostForm)
				}
			}
			if err == nil {
				err = w.applyRulesWithBackup(next, true)
			}
			action := "删除"
			if op == "unbind_model" {
				action = "解除绑定"
			}
			if err == nil {
				msg = action + "成功，已生效：" + plan.Name
			} else {
				msg = action + "失败：" + err.Error()
			}
		} else if path == "/notifications" && (op == "save_channel" || op == "delete_channel") {
			next, e := updateChannel(w.s.engine.Load().Rules, r.PostForm)
			if e == nil {
				e = w.applyRulesWithBackup(next, op == "delete_channel")
			}
			err = e
			if err != nil {
				msg = "渠道操作失败：" + err.Error()
			} else {
				msg = "推送渠道已更新，已生效"
			}
		} else if path == "/notifications" && op == "model_template" {
			rs := w.s.engine.Load().Rules
			if r.PostForm.Get("edit_revision") != revision(rs) {
				err = fmt.Errorf("配置已变化，请刷新后重试")
			} else {
				next, e := decodeRules([]byte(pretty(rs)))
				if e == nil {
					key := r.PostForm.Get("model_key")
					tid := r.PostForm.Get("template_id")
					if tid == "" {
						if _, e := planUnbind(rs, key); e == nil {
							w.mu.Unlock()
							http.Redirect(rw, r, unbindLink(key), http.StatusSeeOther)
							return
						}
					}
					found := false
					for _, row := range modelRows(rs) {
						if row.Key == key {
							found = true
							bindings := []ModelTemplate{}
							for _, b := range next.ModelTemplates {
								if modelKey(b.Type, b.Vendor, b.Model) != key {
									bindings = append(bindings, b)
								}
							}
							if tid != "" {
								bindings = append(bindings, ModelTemplate{row.Type, row.Vendor, row.Model, tid})
							}
							next.ModelTemplates = bindings
							break
						}
					}
					if !found {
						e = fmt.Errorf("型号不存在")
					} else {
						e = w.applyRules(next)
					}
				}
				err = e
			}
			if err == nil {
				msg = "型号通知模板保存成功，已生效"
			} else {
				msg = "保存失败：" + err.Error()
			}
		} else if op == "save_entity" || path == "/parsers" && op == "reuse_parser" {
			active := w.s.engine.Load()
			var rs RuleSet
			var e error
			if op == "reuse_parser" {
				rs, e = reuseRules(active, r.PostForm, true)
			} else {
				r.PostForm.Del("reuse_id")
				rs, e = updateEntity(active.Rules, path, r.PostForm)
			}
			if e == nil && path == "/parsers" {
				e = checkLabSave(active, rs, r.PostForm)
			}
			if e == nil {
				e = w.applyRules(rs)
			}
			err = e
			if e == nil {
				msg = "规则保存成功，已生效"
			} else {
				msg = "规则保存失败：" + e.Error()
			}
		} else if r.PostForm.Get("op") == "toggle" {
			rs, e := toggleRule(w.s.engine.Load().Rules, path, r.PostForm.Get("id"), r.PostForm.Get("enabled"), r.PostForm.Get("revision"))
			if e == nil {
				e = w.applyRules(rs)
			}
			err = e
			if e == nil {
				msg = "规则保存成功，已生效"
			} else {
				msg = "规则保存失败：" + e.Error()
			}
		} else if r.PostForm.Get("op") == "rules" {
			if path != "/notifications" && path != "/parsers" {
				w.mu.Unlock()
				http.Error(rw, "invalid operation", 400)
				return
			}
			ruleDraft := r.PostForm.Get("part")
			current := w.s.engine.Load().Rules
			rs, e := patchRules(current, path, ruleDraft, r.PostForm.Get("revision"))
			if e == nil {
				e = rejectImplicitDelete(current, rs)
			}
			if e == nil {
				e = w.applyRules(rs)
			}
			err = e
			if err == nil {
				msg = "规则保存成功，已生效"
			} else {
				msg = "规则保存失败：" + err.Error()
			}
		} else if path == "/config" && r.PostForm.Get("op") == "" && r.PostForm.Get("config") != "" {
			// Historical full JSON API, retained for compatibility.
			c, e := parseConfig([]byte(r.PostForm.Get("config")))
			if e == nil {
				e = validateTLS(c)
			}
			if e == nil {
				if c.LogDir != w.s.c.LogDir || c.LogDir != "" {
					e = validateWebLogDirectory(filepath.Dir(w.config), w.fallbackLogDir, c.LogDir)
					storageErr = e
				}
				if e == nil {
					e = saveJSON(w.config, c)
				}
			}
			err = e
			if err == nil {
				msg = "配置保存成功。重启后生效。"
			} else {
				msg = "保存失败：" + err.Error()
			}
		} else if r.PostForm.Get("op") == "config" && len(configGroups[path]) > 0 {
			b, e := os.ReadFile(w.config)
			var c Config
			if e == nil {
				c, e = parseConfig(b)
			}
			if e == nil {
				c, e = patchConfig(c, path, r.PostForm)
			}
			if e == nil {
				e = validateTLS(c)
			}
			if e == nil {
				if c.LogDir != w.s.c.LogDir || c.LogDir != "" {
					e = validateWebLogDirectory(filepath.Dir(w.config), w.fallbackLogDir, c.LogDir)
					storageErr = e
				}
				if e == nil {
					e = saveJSON(w.config, c)
				}
			}
			err = e
			if err == nil {
				msg = "配置保存成功。重启后生效。"
			} else {
				msg = "保存失败：" + err.Error()
				configFailed = true
			}
		} else {
			w.mu.Unlock()
			http.Error(rw, "invalid operation", 400)
			return
		}
		w.mu.Unlock()
		if err == nil {
			if op == "delete_entity" {
				w.s.logger.write("INFO", "管理员删除配置: %s id=%s", path, r.PostForm.Get("id"))
			} else if op == "unbind_model" {
				w.s.logger.write("INFO", "管理员解除型号通知模板绑定")
			} else {
				w.s.logger.write("INFO", "管理员保存配置或规则: %s", path)
			}
			if r.PostForm.Get("op") != "" {
				w.a.setFlash(k, path, msg)
				dest := path
				if path == "/notifications" {
					switch op {
					case "save_entity", "delete_entity":
						dest += "?tab=templates"
					case "model_template", "unbind_model":
						dest += "?tab=models"
					}
				}
				http.Redirect(rw, r, dest, 303)
				return
			}
		}
	case "/logs", "/account":
		if r.Method != "GET" {
			http.Error(rw, "method", 405)
			return
		}
	case "/rules":
		if r.Method == "GET" {
			break
		}
		active := w.s.engine.Load()
		if fromArchive {
			msg = preview.run(active, w.s.activeConfig(), source, "", sample)
			break
		}
		sample = r.PostForm.Get("sample")
		source = strings.TrimSpace(r.PostForm.Get("source"))
		if id := r.PostForm.Get("device"); id != "" {
			if d, ok := active.deviceIDs[id]; ok {
				source = d.IP
			} else {
				msg = "请输入有效测试设备"
				break
			}
		}
		eng := active
		var err error
		if draft := r.PostForm.Get("rules"); draft != "" {
			var rs RuleSet
			rs, err = decodeRules([]byte(draft))
			if err == nil {
				eng, err = compileRules(rs, w.s.c)
			}
			if err != nil {
				msg = "规则校验失败：" + err.Error()
				break
			}
		}
		switch r.PostForm.Get("op") {
		case "preview":
			msg = preview.run(eng, w.s.activeConfig(), source, r.PostForm.Get("parser"), sample)
		case "save":
			w.mu.Lock()
			path := w.rules
			if path == "" {
				path = filepath.Join(filepath.Dir(w.config), "rules.json")
			}
			current := w.s.engine.Load().Rules
			if rev := r.PostForm.Get("revision"); rev != "" && rev != revision(current) {
				err = fmt.Errorf("规则已变化，请重新加载页面")
			} else if err = rejectImplicitDelete(current, eng.Rules); err == nil {
				err = w.saveCandidate(path, eng)
			}
			if err == nil {
				w.s.engine.Store(eng)
			}
			w.mu.Unlock()
			if err != nil {
				msg = "规则保存失败：" + err.Error()
			} else {
				msg = "规则保存成功，已生效"
				w.s.logger.write("INFO", "管理员保存解析及告警规则")
				if r.PostForm.Get("revision") != "" {
					w.a.setFlash(k, "/rules", msg)
					http.Redirect(rw, r, "/rules", 303)
					return
				}
			}
		default:
			http.Error(rw, "invalid operation", 400)
			return
		}
	case "/password":
		if r.Method != "POST" {
			http.Error(rw, "method", 405)
			return
		}
		old, u, p := r.PostForm.Get("old"), strings.TrimSpace(r.PostForm.Get("username")), r.PostForm.Get("password")
		if len(old) > 256 {
			http.Error(rw, "invalid password", 400)
			return
		}
		if p != r.PostForm.Get("confirm") {
			msg = "两次输入的新密码不一致"
		} else if e := w.a.change(old, u, p); e != nil {
			msg = e.Error()
		} else {
			w.s.logger.write("INFO", "管理员凭据已更新")
			w.cookie(rw, "logcat_session", "", -1)
			http.Redirect(rw, r, "/login", 303)
			return
		}
	default:
		http.NotFound(rw, r)
		return
	}
	w.mu.Lock()
	b, e := os.ReadFile(w.config)
	rs := w.s.engine.Load().Rules
	w.mu.Unlock()
	if e != nil {
		http.Error(rw, "config unavailable", 500)
		return
	}
	c, e := parseConfig(b)
	if e != nil {
		http.Error(rw, "config invalid", 500)
		return
	}
	activeConfig := w.s.activeConfig()
	v := View{Catalog: rs, Tab: r.URL.Query().Get("tab"), Path: path, Refresh: path, Version: versionName, Nav: navigation, CSRF: ses.CSRF, Message: msg, Pending: revision(c) != revision(activeConfig), Push: activeConfig.PushEnabled, Started: w.s.started.Format(time.DateTime), TCP: w.s.c.tcpAddress(), UDP: fmt.Sprintf("%s:%d", w.s.c.UDPIP, w.s.c.UDPPort), WebAddr: w.s.c.WebAddr, LogDir: w.s.dir}
	for _, item := range navigation {
		if item.Path == path {
			v.Title = item.Title
			v.Hint = item.Hint
		}
	}
	w.s.archiveStatus(&v)
	v.Error = strings.Contains(msg, "失败") || strings.Contains(msg, "错误") || strings.Contains(msg, "不一致") || strings.Contains(msg, "至少") || strings.HasPrefix(msg, "请输入")
	for _, n := range navigation {
		if len(configGroups[n.Path]) > 0 && revision(fieldsFor(c, n.Path)) != revision(fieldsFor(activeConfig, n.Path)) {
			v.ConfigPending = append(v.ConfigPending, n.Title)
		}
	}
	if path == "/" {
		stats := w.s.stats()
		v.KeyStats, v.Stats, v.StatExceptions = dashboardStats(stats, cap(w.s.jobs), cap(w.s.notify))
		v.HasReceived = stats["UDP 接收"]+stats["TCP 接收"] > 0
		v.Unmatched = stats["未匹配"]
		v.StatsAt = time.Now().Format(time.DateTime)
	}
	if path == "/logs" {
		v.Today = time.Now().Format("2006-01-02")
		v.LogDate = r.URL.Query().Get("date")
		if v.LogDate == "" {
			v.LogDate = v.Today
		}
		if _, err := time.Parse("2006-01-02", v.LogDate); err != nil || v.LogDate > v.Today {
			http.Error(rw, "无效日志日期", 400)
			return
		}
		v.LogKey = "service"
		v.Kind = "服务日志"
		name := "logcat-" + v.LogDate + ".log"
		switch r.URL.Query().Get("kind") {
		case "raw":
			v.LogKey = "raw"
			v.Kind = "原始日志"
			name = v.LogDate + ".log"
		case "delivery":
			v.LogKey = "delivery"
			v.Kind = "通知记录"
			v.DeliveryRows = recentEntries[deliveryEntry](w.s.dir, v.LogKey, r.URL.Query().Get("date"), 512)
		case "unidentified":
			v.LogKey = "unidentified"
			v.Kind = "设备识别诊断"
			v.Observations = recentEntries[Observation](w.s.dir, v.LogKey, r.URL.Query().Get("date"), 128)
		case "error":
			v.LogKey = "error"
			v.Kind = "错误日志"
			name = "error.log"
		}
		if v.LogKey == "delivery" || v.LogKey == "unidentified" {
			v.filterRecent(r.URL.Query())
			for i, x := range v.DeliveryRows {
				v.DeliveryRows[i].Time = displayTime(x.Time)
			}
			v.Refresh = r.URL.RequestURI()
		} else {
			v.LogPageSize = 100
			if x := r.URL.Query().Get("size"); x != "" {
				n, err := strconv.Atoi(x)
				if err != nil || (n != 50 && n != 100 && n != 200) {
					http.Error(rw, "无效分页大小", 400)
					return
				}
				v.LogPageSize = n
			}
			category := filepath.Join(w.s.dir, v.LogKey)
			v.LogFiles = logFiles(category, name)
			var indexed []string
			if v.LogKey == "raw" {
				indexed = indexedSegments(w.s.dir, name)
				seen := map[string]bool{}
				for _, n := range indexed {
					seen[n] = true
				}
				merged := append([]string{}, indexed...)
				for _, n := range v.LogFiles {
					if !seen[n] {
						merged = append(merged, n)
					}
				}
				v.LogFiles = merged
				v.RawMode = r.URL.Query().Get("view")
				if v.RawMode != "original" && v.RawMode != "received" {
					v.RawMode = "list"
				}
				v.RawSource = strings.TrimSpace(r.URL.Query().Get("source"))
				if len(v.RawSource) > 128 {
					http.Error(rw, "来源筛选过长", 400)
					return
				}
			}
			legacy := logFiles(w.s.dir, name)
			for _, old := range legacy {
				if has(v.LogFiles, old) {
					old = "旧版-" + old
				}
				v.LogFiles = append(v.LogFiles, old)
			}
			file := r.URL.Query().Get("file")
			resetCursor := false
			// A date change invalidates the previous date’s rotation selection.
			if loaded := r.URL.Query().Get("loaded_date"); v.LogKey != "error" && loaded != "" && loaded != v.LogDate {
				file = ""
				resetCursor = true
			}
			if file == "" && len(v.LogFiles) > 0 {
				file = v.LogFiles[0]
			}
			if file != "" && !has(v.LogFiles, file) {
				if _, ok := logSegment(file, name); !ok {
					http.Error(rw, "无效日志文件", 400)
					return
				}
				v.LogNotice = "原选文件已不存在或已轮转，已切换至可用的最新文件。"
				resetCursor = true
				file = ""
				if len(v.LogFiles) > 0 {
					file = v.LogFiles[0]
				}
			}
			v.LogFile = file
			q := url.Values{"kind": {v.LogKey}, "date": {v.LogDate}, "size": {strconv.Itoa(v.LogPageSize)}}
			if file != "" {
				q.Set("file", file)
			}
			if v.LogKey == "raw" {
				q.Set("view", v.RawMode)
				if v.RawSource != "" {
					q.Set("source", v.RawSource)
				}
			}
			v.LatestURL = "/logs?" + q.Encode()
			v.Refresh = v.LatestURL
			if file != "" {
				end := int64(-1)
				cursor := "end"
				if has(indexed, file) && r.URL.Query().Has("from") {
					cursor = "from"
				}
				if x := r.URL.Query().Get(cursor); x != "" && !resetCursor {
					n, err := strconv.ParseInt(x, 10, 64)
					if err != nil || n < 0 {
						http.Error(rw, "无效日志游标", 400)
						return
					}
					end = n
				}
				if has(indexed, file) {
					if err := v.archivePage(w.s.dir, w.s.engine.Load(), q, end, cursor == "from" && !resetCursor); err != nil {
						v.LogNotice = "归档记录不可用或校验失败，请检查文件和索引。"
					}
				} else {
					p := filepath.Join(category, file)
					if old := strings.TrimPrefix(file, "旧版-"); has(legacy, old) && (file != old || !has(logFiles(category, name), file)) {
						p = filepath.Join(w.s.dir, old)
					}
					lp, err := readLogPage(p, end, v.LogPageSize)
					if err != nil {
						v.LogNotice = "日志文件已轮转或无法读取，请刷新"
						v.Logs = ""
					} else {
						v.Logs = lp.Text
						if v.LogKey != "raw" {
							v.LogRows = serviceLogRows(lp.Text)
						} else {
							v.Logs = displayRaw(lp.Text)
							v.LogNotice = "历史文件没有记录边界索引，按原有文本展示。来源筛选和单条操作仅适用于索引记录。"
						}
						if lp.Text != "" {
							v.LogLines = strings.Count(strings.TrimSuffix(lp.Text, "\n"), "\n") + 1
						}
						v.LogStart = lp.Start
						v.LogEnd = lp.End
						v.LogSize = lp.Size
						if lp.Older {
							q.Set("end", strconv.FormatInt(lp.Start, 10))
							v.OlderURL = "/logs?" + q.Encode()
						}
						if lp.Newer {
							q.Set("end", strconv.FormatInt(newerLogEnd(p, lp.End, v.LogPageSize), 10))
							v.NewerURL = "/logs?" + q.Encode()
						}
						if lp.Size == 0 {
							v.LogNotice = "日志文件为空"
						}
					}
				}
			} else {
				v.LogNotice = "所选范围暂无日志"
			}

		}
	}
	if len(configGroups[path]) > 0 {
		v.Fields = fieldsFor(c, path)
		v.ConfigRev = revision(v.Fields)
		if configFailed && r.PostForm.Get("revision") == v.ConfigRev {
			for i := range v.Fields {
				if values := r.PostForm[v.Fields[i].Key]; len(values) == 1 {
					v.Fields[i].Value = values[0]
				}
			}
		}
	}
	v.RegisteredOnly = w.s.c.RegisteredOnly
	if path == "/input" || path == "/parsers" || path == "/alerts" || path == "/notifications" {
		if path == "/input" || path == "/parsers" || path == "/alerts" {
			v.Scope = rs.scopeLinks()
		}
		v.EditRev = revision(rs)
		if path == "/parsers" {
			if r.Method == "POST" && r.PostForm.Get("op") != "from_diagnostic" && v.Error {
				sample, source = r.PostForm.Get("sample"), r.PostForm.Get("test_ip")
			}
			v.Sample, v.Source = sample, source
		}
		v.DeviceSearch = r.URL.Query().Get("q")
		v.DeviceTotal = len(rs.Devices)
		for _, d := range rs.Devices {
			if v.DeviceSearch == "" || strings.Contains(strings.ToLower(d.ID+" "+d.Name+" "+d.IP+" "+d.Type+" "+d.Vendor+" "+d.Model+" "+d.Group), strings.ToLower(v.DeviceSearch)) {
				v.Devices = append(v.Devices, d)
			}
		}
		mode := r.URL.Query().Get("edit")
		id := r.URL.Query().Get("id")
		if delID := r.URL.Query().Get("delete"); delID != "" || (r.Method == "POST" && r.PostForm.Get("op") == "delete_entity" && v.Error) {
			if delID == "" {
				delID = r.PostForm.Get("id")
			}
			plan, e := planDelete(rs, path, delID)
			if e == nil {
				v.Delete = plan
			} else if v.Message == "" {
				v.Message = e.Error()
				v.Error = true
			}
		} else if path == "/notifications" {
			unbind := r.URL.Query().Get("unbind")
			if r.Method == "POST" && r.PostForm.Get("op") == "unbind_model" && v.Error {
				unbind = r.PostForm.Get("model_key")
			}
			if unbind != "" {
				plan, e := planUnbind(rs, unbind)
				if e == nil {
					v.Delete = plan
				} else if v.Message == "" {
					v.Message = e.Error()
					v.Error = true
				}
			}
		}
		if v.Delete == nil && (mode == "new" || mode == "edit" || mode == "copy" || path == "/parsers" && mode == "defaults") {
			ed, err := makeEditor(rs, path, id, mode)
			if err != nil {
				v.Message = err.Error()
				v.Error = true
			} else {
				if path == "/input" && mode == "new" {
					pid := r.URL.Query().Get("parser")
					if pid == "" || w.s.engine.Load().lookupParser(pid) != nil {
						for i := range ed.Fields {
							if ed.Fields[i].Key == "parser_ids" {
								ed.Fields[i].Value = pid
							}
							if ed.Fields[i].Key == "ip" && canonicalIP(r.URL.Query().Get("source")) != "" {
								ed.Fields[i].Value = r.URL.Query().Get("source")
							}
						}
					}
				}
				v.Edit = ed
			}
		}
		if r.Method == "POST" && (r.PostForm.Get("op") == "save_entity" || path == "/parsers" && r.PostForm.Get("op") == "reuse_parser") && v.Error {
			orig := r.PostForm.Get("original")
			mode := "new"
			if orig != "" {
				mode = "edit"
			}
			ed, err := makeEditor(rs, path, orig, mode)
			if err == nil {
				for i := range ed.Fields {
					f := &ed.Fields[i]
					if f.Kind == "multi" {
						f.Value = lines(r.PostForm[f.Key])
					} else {
						f.Value = r.PostForm.Get(f.Key)
					}
				}
				v.Edit = ed
				v.EditRev = r.PostForm.Get("edit_revision")
			}
		}
	}
	if path == "/parsers" || path == "/alerts" || path == "/notifications" {
		part := rulePart(rs, path)
		v.RuleRev = revision(part)
		v.ParserRows = rs.parserRegistry()
		v.BuiltinRev = revision(rs.BuiltinAdapters)
		for _, row := range modelRows(rs) {
			if v.DeviceSearch == "" || strings.Contains(strings.ToLower(row.Type+" "+row.Vendor+" "+row.Model), strings.ToLower(v.DeviceSearch)) {
				v.Models = append(v.Models, row)
			}
		}
		v.TemplateChoices = []Choice{{"", "使用告警规则默认模板"}, {"standard_event", "standard_event · 通用"}}
		for _, t := range templateCatalog(rs) {
			if t.ID != "standard_event" {
				v.TemplateChoices = append(v.TemplateChoices, Choice{t.ID, t.ID})
			}
		}

		v.ParserActive = map[string]bool{}
		for _, p := range v.ParserRows {
			v.ParserActive[p.ID] = p.Enabled
		}
		v.Alerts = rs.Alerts
		v.Templates = templateCatalog(rs)
		if path == "/alerts" || path == "/notifications" {
			v.Relations = rs.routeIndex(activeConfig.defaultChannel())
		}
		if path == "/notifications" {
			v.Channels = append([]Channel{activeConfig.defaultChannel()}, rs.Channels...)
			query, op := r.URL.Query(), r.PostForm.Get("op")
			if query.Has("channel") && v.Edit == nil && v.Delete == nil {
				id := query.Get("channel")
				if id == "" {
					v.ChannelEdit = &Channel{ID: nextChannelID(rs.Channels), Timeout: 3, Retries: 3}
				} else {
					for _, ch := range v.Channels {
						if ch.ID == id {
							x := ch
							v.ChannelEdit = &x
							v.ChannelOriginal = id
							if query.Has("copy") {
								v.ChannelCopy = true
								x.ID = nextChannelID(rs.Channels)
								x.Enabled = false
								x.Name += " 副本"
								v.ChannelOriginal = ""
							}
						}
					}
					if v.ChannelEdit == nil {
						v.Message, v.Error = "推送渠道不存在", true
					}
				}
			}
			if v.Error && (op == "save_channel" || op == "save_default") {
				v.ChannelOriginal = r.PostForm.Get("original")
				v.ChannelCopy = r.PostForm.Get("copy") == "1" && v.ChannelOriginal == ""
				v.ChannelEdit = channelForm(r.PostForm)
				if v.ChannelOriginal == "default" {
					v.ConfigRev = r.PostForm.Get("revision")
				}
				v.EditRev = r.PostForm.Get("edit_revision")
			}
			// Keep the list destination stable even when a failed POST loses the query string.
			switch {
			case v.ChannelEdit != nil:
				v.Tab = ""
			case query.Has("unbind") || op == "unbind_model" || op == "model_template":
				v.Tab = "models"
			case v.Edit != nil || v.Delete != nil || query.Has("delete") || op == "delete_entity":
				v.Tab = "templates"
			case query.Has("q"):
				v.Tab = "models"
			case v.Tab != "templates" && v.Tab != "models":
				v.Tab = ""
			}
			if v.Tab != "" {
				v.Refresh = path + "?tab=" + v.Tab
			}
		}
		v.Legacy = rs.LegacyAlerts
		v.BuiltinPolicies = rs.BuiltinPolicies
		v.ScopeWarnings = scopeWarnings(rs)
		if path == "/alerts" {
			v.Channels = append([]Channel{activeConfig.defaultChannel()}, rs.Channels...)
		}
		if v.Edit != nil && path == "/alerts" {
			for i, f := range v.Edit.Fields {
				if f.Key == "route_default" {
					label := fmt.Sprintf("默认渠道 · %d 人", len(activeConfig.Notes))
					if activeConfig.DefaultOff {
						label += "（停用）"
					}
					v.Edit.Fields[i].Label = label
				}
			}
		}
	}
	if path == "/rules" {
		v.RuleRev = revision(rs)
		if r.Method == "POST" && r.PostForm.Get("revision") != "" && !strings.Contains(msg, "规则保存成功") {
			v.RuleRev = r.PostForm.Get("revision")
		}
		v.SampleDevices = rs.Devices
		v.SampleDevice = r.PostForm.Get("device")
		v.SampleParsers = parserChoices(rs, true)
		v.SampleParser = r.PostForm.Get("parser")
		v.Sample, v.Source = sample, source
		v.samplePreview = preview
	}
	if path == "/config" {
		v.Config = systemPreview(c)
		v.DefaultDirectory, _ = logDirectory(filepath.Dir(w.config), w.fallbackLogDir)
		v.SavedDirectory, _ = logDirectory(filepath.Dir(w.config), fallback(c.LogDir, w.fallbackLogDir))
		if v.SavedDirectory == v.LogDir {
			v.StorageCommand = migrationCommand(storageErr, v.LogDir)
		}
		v.ActiveValues = make(map[string]string)
		saved := fieldsFor(c, path)
		for i, active := range fieldsFor(w.s.c, path) {
			if active.Key != "log_dir" && active.Value != saved[i].Value {
				value := active.Value
				if value == "" {
					value = "未设置"
				}
				v.ActiveValues[active.Key] = value
			}
		}
		remaining := v.Fields
		for _, group := range systemSections {
			n := len(group.Specs)
			v.Sections = append(v.Sections, configSection{group.Title, remaining[:n]})
			remaining = remaining[n:]
		}
	}
	w.a.mu.Lock()
	v.Username = w.a.cred.Username
	w.a.mu.Unlock()
	render(rw, v)

}

// Caller holds w.mu; validate the entire ruleset before atomically publishing.
func (w *Web) applyRules(rs RuleSet) error {
	return w.applyRulesWithBackup(rs, false)
}

func (w *Web) applyRulesWithBackup(rs RuleSet, backup bool) error {
	eng, err := compileRules(rs, w.s.c)
	if err != nil {
		return err
	}
	path := w.rules
	if path == "" {
		path = filepath.Join(filepath.Dir(w.config), "rules.json")
	}
	if backup {
		if err = backupBeforeDelete(path, w.s.engine.Load().Rules); err != nil {
			return fmt.Errorf("删除前规则备份失败，原配置保持不变：%w", err)
		}
	}
	if err = w.saveCandidate(path, eng); err != nil {
		return err
	}
	w.s.engine.Store(eng)
	return nil
}

// Send exactly one explicitly confirmed test message using active configuration only.
func (w *Web) testNotification(r *http.Request) string {
	id := r.PostForm.Get("recipient")
	c := w.s.activeConfig()
	ch := c.defaultChannel()
	if key := r.PostForm.Get("channel_id"); key != "" && key != "default" {
		target := w.s.engine.Load().channels[key]
		if target == nil {
			return "测试发送失败：渠道不存在"
		}
		ch = *target
	}

	if r.PostForm.Has("channel_id") && (r.PostForm.Get("edit_revision") != revision(w.s.engine.Load().Rules) || r.PostForm.Get("revision") != revision(fieldsFor(c, "/notifications"))) {
		return "测试发送失败：配置已变化，请刷新"
	}
	if r.PostForm.Get("confirm_send") != "yes" || !w.s.activeConfig().PushEnabled || !ch.Enabled || !has(ch.Notes, id) {
		return "测试发送失败：请启用推送并选择已生效接收人，确认真实发送"
	}
	if !w.testMu.TryLock() {
		return "测试发送失败：已有测试正在进行"
	}
	defer w.testMu.Unlock()
	if time.Since(w.lastTest) < 5*time.Second {
		return "测试发送失败：请间隔至少5秒"
	}
	w.lastTest = time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	a := &Alert{Title: "LogCat 通知测试（非真实告警）", Content: "管理员主动发起的通知连通性测试。"}
	ok := w.s.sendOnce(ctx, id, a, &ch) == ""
	w.s.logger.write("INFO", "管理员执行通知测试，成功=%t", ok)
	if ok {
		return "测试发送成功：接口已确认接收（不代表终端已读）"
	}
	return "测试发送失败：接口未确认成功或超时，请核查运行日志与通知配置"
}
func tail(p string) string {
	f, e := os.Open(p)
	if e != nil {
		if os.IsNotExist(e) {
			return "所选日期暂无日志"
		}
		return "日志无法读取"
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return "无法读取"
	}
	truncated := st.Size() > 65536
	if truncated {
		if _, e = f.Seek(-65536, io.SeekEnd); e != nil {
			return "无法读取"
		}
	}
	b, e := io.ReadAll(io.LimitReader(f, 65536))
	if e != nil {
		return "无法读取"
	}
	if truncated {
		return "[仅显示末尾 64 KiB，首行可能不完整]\n" + strings.ToValidUTF8(string(b), "�")
	}
	if len(b) == 0 {
		return "日志文件为空"
	}
	return strings.ToValidUTF8(string(b), "�")
}

func (w *Web) saveCandidate(path string, eng *Engine) error {
	if len(pretty(eng.Rules))+1 > rulesLimit {
		return fmt.Errorf("配置保存后大小超限")
	}
	if err := w.prepareParserChange(w.s.engine.Load(), eng); err != nil {
		return err
	}
	return saveRules(path, eng.Rules)
}
