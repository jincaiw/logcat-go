package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Counters struct {
	TCPReceived, TCPInvalid, TCPRejected                                                                                                                                                                                                                                      atomic.Uint64
	NotifyDropped, PartialParsed, Partial, ShutdownDropped, Parsed, ParseFailed, Unmatched, Ambiguous, WAFParsed, WAFAlerts, AlertMatched, DedupOverflow, Received, Dropped, RawErrors, Processed, Sent, Failed, Duplicates, Filtered, Disabled, RecipientOK, RecipientFailed atomic.Uint64
}
type Packet struct {
	text, addr string
	at         time.Time
}
type Service struct {
	storageErr      error
	liveNotify      atomic.Pointer[Config]
	deliveryMu      sync.Mutex
	observations    Observations
	c               Config
	dir             string
	st              Counters
	started         time.Time
	lastParseNotice atomic.Int64
	mu              sync.Mutex
	seen            [][32]byte
	builtinSeen     map[string][][32]byte
	legacyPending   map[[32]byte]bool
	pending         map[string]bool
	lastSweep       time.Time
	notify          chan Decision
	engine          atomic.Pointer[Engine]
	window          map[string]time.Time
	rawMu           sync.Mutex
	archive         archiveState
	client          *http.Client
	jobs            chan incoming
	wg              sync.WaitGroup
	ctx             context.Context
	cancel          context.CancelFunc
	logger          *DiskLog
}

func newService(c Config, dir string) *Service {
	ctx, cancel := context.WithCancel(context.Background())
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = 100
	tr.MaxIdleConnsPerHost = 20
	s := &Service{builtinSeen: map[string][][32]byte{}, window: make(map[string]time.Time), legacyPending: make(map[[32]byte]bool), pending: make(map[string]bool), notify: make(chan Decision, 1024), c: c, dir: dir, started: time.Now(), client: &http.Client{Timeout: time.Duration(c.Timeout) * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, jobs: make(chan incoming, c.Queue), ctx: ctx, cancel: cancel, logger: &DiskLog{dir: dir, c: c}}
	e, err := compileRules(defaultRules(), c)
	if err != nil {
		panic(err)
	}
	s.storageErr = prepareCategories(dir)
	if s.storageErr == nil {
		s.recoverArchive()
		s.checkDisk()
	}
	s.observations.root = dir
	s.observations.limit = c.ErrorBytes
	s.engine.Store(e)
	return s
}
func (s *Service) stats() map[string]uint64 {
	t := &s.st
	return map[string]uint64{"TCP 接收": t.TCPReceived.Load(), "TCP 报文异常": t.TCPInvalid.Load(), "TCP 连接拒绝": t.TCPRejected.Load(), "通知队列丢弃": t.NotifyDropped.Load(), "部分接收人成功": t.Partial.Load(), "停止时未处理": t.ShutdownDropped.Load(), "通知队列积压": uint64(len(s.notify)), "接收队列积压": uint64(len(s.jobs)), "解析成功": t.Parsed.Load(), "部分解析": t.PartialParsed.Load(), "解析失败": t.ParseFailed.Load(), "未匹配": t.Unmatched.Load(), "匹配冲突": t.Ambiguous.Load(), "WAF 解析成功": t.WAFParsed.Load(), "WAF 告警命中": t.WAFAlerts.Load(), "去重容量溢出": t.DedupOverflow.Load(), "UDP 接收": t.Received.Load(), "队列丢弃": t.Dropped.Load(), "原始日志写入失败": t.RawErrors.Load(), "告警命中": t.AlertMatched.Load(), "已处理告警": t.Processed.Load(), "推送成功": t.Sent.Load(), "推送失败": t.Failed.Load(), "重复告警": t.Duplicates.Load(), "关键字过滤": t.Filtered.Load(), "推送未启用": t.Disabled.Load(), "接收人成功": t.RecipientOK.Load(), "接收人失败": t.RecipientFailed.Load()}
}
func (s *Service) runUDP(conn *net.UDPConn) error {
	defer close(s.jobs)
	return s.receiveUDP(conn)
}
func (s *Service) receiveUDP(conn *net.UDPConn) error {
	buf := make([]byte, 65535)
	for {
		n, a, e := conn.ReadFromUDP(buf)
		if e != nil {
			return e
		}
		if n == 0 {
			continue
		}
		s.st.Received.Add(1)
		p := Packet{string(buf[:n]), a.String(), time.Now()}
		select {
		case s.jobs <- incoming{Packet: p}:
		default:
			s.st.Dropped.Add(1)
		}
	}
}
func (s *Service) startWorkers() {
	var ingest sync.WaitGroup
	recorded := make(chan recordedPacket, s.c.Workers)
	go s.recordBatches(recorded)
	for i := 0; i < s.c.Workers; i++ {
		ingest.Add(1)
		go func() {
			defer ingest.Done()
			for item := range recorded {
				p := item.Packet
				if s.ctx.Err() != nil {
					s.st.ShutdownDropped.Add(1)
					continue
				}
				ref := item.ref
				p.text = strings.TrimSpace(strings.ToValidUTF8(p.text, "�"))
				s.handleRecorded(p, ref)
			}
		}()
	}
	s.wg.Add(1)
	go func() { defer s.wg.Done(); ingest.Wait(); close(s.notify) }()
	ordinary := make(chan Decision)
	wafQueue := make(chan Decision, cap(s.notify))
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		defer close(ordinary)
		defer close(wafQueue)
		for d := range s.notify {
			if d.WAF {
				select {
				case wafQueue <- d:
				default:
					s.st.NotifyDropped.Add(1)
					s.record(d, "—", "通知队列已满", 0)
				}
			} else {
				ordinary <- d
			}
		}
	}()
	go s.sendWAFBatches(wafQueue)
	n := s.c.Workers
	if n > 8 {
		n = 8
	}
	for i := 0; i < n; i++ {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for d := range ordinary {
				if s.ctx.Err() != nil {
					s.st.ShutdownDropped.Add(1)
					continue
				}
				if d.Key == "" {
					s.processLegacy(d, d.RuleID, d.DeviceIP)
				} else {
					s.processRule(d)
				}
			}
		}()
	}
}
func (s *Service) handlePacket(p Packet) { s.handleRecorded(p, nil) }
func (s *Service) handleRecorded(p Packet, ref *rawRef) {
	e := s.engine.Load()
	ev, status := e.Parse(p)
	_, registered := e.devices[canonicalIP(sourceIP(p.addr))]
	s.observations.record(p, registered, status, ref)
	switch status {
	case "parsed":
		s.st.Parsed.Add(1)
	case "partial":
		s.st.PartialParsed.Add(1)
	case "failed":
		s.st.ParseFailed.Add(1)
	case "ambiguous":
		s.st.Ambiguous.Add(1)
	default:
		s.st.Unmatched.Add(1)
	}
	if ev == nil {
		if status == "failed" || status == "ambiguous" {
			now := time.Now().Unix()
			last := s.lastParseNotice.Load()
			if now-last >= 5 && s.lastParseNotice.CompareAndSwap(last, now) {
				s.logger.write("WARNING", "解析未成功 status=%s source=%s（同类诊断全局限速5秒，详情见原始日志与计数）", status, sourceIP(p.addr))
			}
		}
		return
	}
	waf := e.isWAF(*ev)
	if waf {
		s.st.WAFParsed.Add(1)
	}
	decisions := e.Evaluate(*ev)
	matched := uint64(matchedRules(decisions))
	s.st.AlertMatched.Add(matched)
	if waf {
		s.st.WAFAlerts.Add(matched)
	}
	for _, d := range decisions {
		d.DeviceIP = ev.DeviceIP
		select {
		case s.notify <- d:
		default:
			s.st.NotifyDropped.Add(1)
			s.record(d, "—", "通知队列已满", 0)
		}
	}
}
func filteredBy(d Decision) (string, bool) {
	for _, kw := range d.ExcludeKeywords {
		if strings.Contains(d.Alert.Content, kw) || !d.ContentOnly && strings.Contains(d.Alert.Event, kw) {
			return kw, true
		}
	}
	return "", false
}

type PreviewDecision struct {
	Decision
	Status        string `json:"decision"`
	FilterKeyword string `json:"filter_keyword,omitempty"`
	Dedup         string `json:"dedup"`
}

func previewDecisions(c Config, decisions []Decision) ([]PreviewDecision, int) {
	out := make([]PreviewDecision, 0, len(decisions))
	ready := 0
	for _, d := range decisions {
		p := PreviewDecision{Decision: d, Status: "符合发送条件（未实际发送）", Dedup: "不模拟实时去重"}
		if kw, ok := filteredBy(d); ok {
			p.Status = "关键词过滤"
			p.FilterKeyword = kw
		} else if reason := c.skipReason(d); reason != "" {
			p.Status = reason
		} else {
			ready++
		}
		out = append(out, p)
	}
	return out, ready
}
func (s *Service) processRule(d Decision) {
	s.st.Processed.Add(1)
	if _, ok := filteredBy(d); ok {
		s.st.Filtered.Add(1)
		s.record(d, "—", "关键词过滤", 0)
		return
	}
	if reason := s.activeConfig().skipReason(d); reason != "" {
		s.record(d, "—", reason, 0)
		s.st.Disabled.Add(1)
		return
	}
	reserved := false
	now := time.Now()
	if d.Window > 0 {
		s.mu.Lock()
		if s.pending[d.Key] || now.Before(s.window[d.Key]) {
			s.mu.Unlock()
			s.st.Duplicates.Add(1)
			s.record(d, "—", "重复抑制", 0)
			return
		}
		delete(s.window, d.Key)
		if len(s.window)+len(s.pending) >= 8192 && now.Sub(s.lastSweep) >= time.Second {
			for k, t := range s.window {
				if !now.Before(t) {
					delete(s.window, k)
				}
			}
			s.lastSweep = now
		}
		if len(s.window)+len(s.pending) < 8192 {
			s.pending[d.Key] = true
			reserved = true
		} else {
			s.st.DedupOverflow.Add(1)
		}
		s.mu.Unlock()
	}
	ok := s.send(d)
	if reserved {
		s.mu.Lock()
		delete(s.pending, d.Key)
		if ok {
			s.window[d.Key] = time.Now().Add(d.Window)
		}
		s.mu.Unlock()
	}
}
func (s *Service) process(a *Alert, scope ...string) {
	s.processLegacy(Decision{Alert: a, CountDedup: s.c.MD5Limit, ExcludeKeywords: s.c.Exclude, ContentOnly: true}, scope...)
}
func (s *Service) processLegacy(d Decision, scope ...string) {
	a := d.Alert
	s.st.Processed.Add(1)
	if _, ok := filteredBy(d); ok {
		s.st.Filtered.Add(1)
		s.record(d, "—", "关键词过滤", 0)
		return
	}
	if reason := s.activeConfig().skipReason(d); reason != "" {
		s.record(d, "—", reason, 0)
		s.st.Disabled.Add(1)
		return
	}
	if d.CountDedup == 0 {
		s.send(d)
		return
	}
	bucket := d.RuleID
	if d.channel != nil {
		bucket += ":" + d.channel.ID
		scope = append(scope, d.channel.ID)
	}
	b, _ := json.Marshal(append(append([]string{}, scope...), a.Event, a.SIP, a.DIP))
	h := sha256.Sum256(b)
	s.mu.Lock()
	if s.legacyPending[h] {
		s.mu.Unlock()
		s.st.Duplicates.Add(1)
		s.record(d, "—", "重复抑制", 0)
		return
	}
	seen := s.seen
	if d.Builtin {
		seen = s.builtinSeen[bucket]
	}
	for _, v := range seen {
		if v == h {
			s.mu.Unlock()
			s.st.Duplicates.Add(1)
			s.record(d, "—", "重复抑制", 0)
			return
		}
	}
	s.legacyPending[h] = true
	s.mu.Unlock()
	ok := s.send(d)
	s.mu.Lock()
	delete(s.legacyPending, h)
	if ok {
		if d.Builtin {
			seen = s.builtinSeen[bucket]
		} else {
			seen = s.seen
		}
		seen = append(seen, h)
		if len(seen) > d.CountDedup {
			seen = seen[len(seen)-d.CountDedup:]
		}
		if d.Builtin {
			s.builtinSeen[bucket] = seen
		} else {
			s.seen = seen
		}
	}
	s.mu.Unlock()
}
func (s *Service) send(d Decision) bool {
	ch := d.channel
	if ch == nil {
		v := s.activeConfig().defaultChannel()
		ch = &v
	}
	success := 0
	for _, id := range ch.Notes {
		if s.post(s.ctx, id, d, ch) {
			success++
			s.st.RecipientOK.Add(1)
		} else {
			s.st.RecipientFailed.Add(1)
		}
	}
	switch {
	case success == len(ch.Notes):
		s.st.Sent.Add(1)
	case success == 0:
		s.st.Failed.Add(1)
	default:
		s.st.Partial.Add(1)
	}
	return success > 0
}
func (s *Service) sendOnce(ctx context.Context, id string, a *Alert, ch *Channel) string {
	b, _ := json.Marshal(map[string]string{"title": a.Title, "content": a.Content, "url": ch.Redirect, "notesid": id})
	req, e := http.NewRequestWithContext(ctx, "POST", ch.URL, bytes.NewReader(b))
	if e != nil {
		return "请求地址无效"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "logcat-alert/"+versionName+"")
	client := *s.client
	client.Timeout = time.Duration(ch.Timeout) * time.Second
	resp, e := client.Do(req)
	if e != nil {
		if n, ok := e.(net.Error); ok && n.Timeout() {
			return "请求超时"
		}
		return "连接失败"
	}
	defer resp.Body.Close()
	var v struct {
		Status string `json:"status"`
	}
	err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if err != nil {
		return "接口响应格式错误"
	}
	if v.Status != "ok" {
		return "接口未确认成功"
	}
	return ""
}
func (s *Service) post(ctx context.Context, id string, d Decision, ch *Channel) bool {
	var failure string
	for i := 0; i < ch.Retries; i++ {
		if ctx.Err() != nil {
			return false
		}
		if reason := s.activeConfig().skipReason(d); reason != "" {
			s.record(d, id, reason, i)
			return false
		}
		failure = s.sendOnce(ctx, id, d.Alert, ch)
		if failure == "" {
			s.record(d, id, "发送成功", i+1)
			s.logger.write("INFO", "告警推送成功: %s 渠道=%s", id, ch.ID)
			return true
		}
		s.logger.write("WARNING", "告警推送失败，尝试 %d/%d: %s 渠道=%s", i+1, ch.Retries, id, ch.ID)
		if i+1 < ch.Retries {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(time.Second * time.Duration(1<<i)):
			}
		}
	}
	s.record(d, id, failure, ch.Retries)
	s.logger.write("ERROR", "告警推送最终失败: %s 渠道=%s", id, ch.ID)
	return false
}

type DiskLog struct {
	mu  sync.Mutex
	dir string
	c   Config
}

func (l *DiskLog) write(level, f string, a ...any) {
	rank := map[string]int{"DEBUG": 0, "INFO": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4}
	if rank[level] < rank[l.c.LogLevel] {
		return
	}
	line := fmt.Sprintf("%s [%s] %s\n", time.Now().Format(time.RFC3339), level, strings.ReplaceAll(fmt.Sprintf(f, a...), "\n", "\\n"))
	log.Print(strings.TrimSpace(line))
	l.mu.Lock()
	defer l.mu.Unlock()
	write := func(base string, bounded bool) {
		kind := "service"
		if bounded {
			kind = "error"
		}
		if err := appendRotated(filepath.Join(l.dir, kind), base, []byte(line), l.c.ErrorBytes, bounded); err != nil {
			log.Printf("service log write: %v", err)
		}
	}
	write("logcat-"+time.Now().Format("2006-01-02")+".log", false)
	if rank[level] >= 3 {
		write("error.log", true)
	}
}
func (s *Service) prune() {
	s.rawMu.Lock()
	s.recoverArchive()
	s.rawMu.Unlock()
	s.pruneArchive()
	s.logger.mu.Lock()
	defer s.logger.mu.Unlock()
	now := time.Now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	s.observations.mu.Lock()
	defer s.observations.mu.Unlock()
	s.deliveryMu.Lock()
	defer s.deliveryMu.Unlock()
	for _, kind := range []string{"", "service", "delivery", "unidentified"} {
		dir := filepath.Join(s.dir, kind)
		files, e := os.ReadDir(dir)
		if e != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			n := f.Name()
			days := s.c.RawDays
			if kind == "delivery" || kind == "unidentified" {
				days = s.c.LogDays
			}
			if kind != "" && (kind == "service") != strings.HasPrefix(n, "logcat-") {
				continue
			}
			if strings.HasPrefix(n, "logcat-") {
				n = strings.TrimPrefix(n, "logcat-")
				days = s.c.LogDays
			}
			if i := strings.Index(n, ".log"); i >= 0 {
				base := n[:i+4]
				if _, ok := logSegment(n, base); !ok {
					continue
				}
				n = base
			}
			if days == 0 || !strings.HasSuffix(n, ".log") {
				continue
			}
			d, e := time.ParseInLocation("2006-01-02", strings.TrimSuffix(n, ".log"), time.Local)
			if e == nil && d.Before(today.AddDate(0, 0, -(days-1))) {
				os.Remove(filepath.Join(dir, f.Name()))
			}
		}
	}
}

// Bound reordering latency for live UDP traffic. Flush the final batch on close.
func (s *Service) sendWAFBatches(queue <-chan Decision) {
	defer s.wg.Done()
	for first := range queue {
		batch := []Decision{first}
		timer := time.NewTimer(250 * time.Millisecond)
	collect:
		for len(batch) < 1024 {
			select {
			case d, ok := <-queue:
				if !ok {
					break collect
				}
				batch = append(batch, d)
			case <-timer.C:
				break collect
			}
		}
		timer.Stop()
		sort.SliceStable(batch, func(i, j int) bool { return batch[i].WAFTime < batch[j].WAFTime })
		// Keep chronological order within each destination. A retry on one
		// channel must not delay other destinations in the same batch.
		groups := map[string][]Decision{}
		for _, d := range batch {
			id := "default"
			if d.channel != nil {
				id = d.channel.ID
			}
			groups[id] = append(groups[id], d)
		}
		var wg sync.WaitGroup
		for _, group := range groups {
			wg.Add(1)
			go func(items []Decision) {
				defer wg.Done()
				for _, d := range items {
					if s.ctx.Err() != nil {
						s.st.ShutdownDropped.Add(1)
						continue
					}
					s.processRule(d)
				}
			}(group)
		}
		wg.Wait()
	}
}
