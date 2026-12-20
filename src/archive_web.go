package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type archiveRow struct {
	Time, Addr, IP, Name, Protocol, Body, Encoded, Key string
	Number                                             int64
	Registered, Text, Single                           bool
}
type archiveView struct {
	RawMode, RawSource string
	RawRows            []archiveRow
	Indexed            bool
	ArchiveStats       string
	DiskAlert          string
}

func (s *Service) archiveStatus(v *View) {
	a := &s.archive
	free := fmt.Sprintf("%d%%", a.free.Load())
	if a.free.Load() < 0 {
		free = "未知"
	}
	if level := a.level.Load(); level > 0 {
		v.DiskAlert = "日志磁盘空间" + []string{"", "预警", "严重不足"}[level] + "，剩余 " + free + "。请及时检查留存设置和磁盘容量。"
	}
	v.ArchiveStats = fmt.Sprintf("磁盘剩余 %s · 本次启动以来，原文写入 %d 条，接收记录 %d 条，已压缩 %d 个文件，已恢复 %d 条。待恢复 %d 字节。写入异常 %d 条，原文 / 接收 / 索引失败 %d / %d / %d，维护失败 %d 次。",
		free, a.written.Load(), a.rawWritten.Load(), a.compressed.Load(), a.repaired.Load(), a.pending.Load(), s.st.RawErrors.Load(), a.originalFailed.Load(), a.receivedFailed.Load(), a.indexFailed.Load(), a.maintenanceFailed.Load())
}
func indexedSegments(root, base string) []string {
	names := logFiles(filepath.Join(root, "index"), indexName(base))
	for i, n := range names {
		names[i] = strings.Replace(n, ".idx", ".log", 1)
	}
	sort.Slice(names, func(i, j int) bool {
		a, _ := logSegment(names[i], base)
		b, _ := logSegment(names[j], base)
		return a > b
	})
	return names
}

// A cursor always lies between complete records. Limit scan work even when
// searching for an absent source in a very large segment.
func (v *View) archivePage(root string, engine *Engine, q url.Values, end int64, forward bool) error {
	r, err := openSegment(root, v.LogFile)
	if err != nil {
		return err
	}
	defer r.close()
	v.Indexed = true
	if end < 0 || end > r.count {
		end = r.count
	}
	start, stop := end, end
	used := 0
	filter := strings.ToLower(v.RawSource)
	for scanned := 0; scanned < 4096 && len(v.RawRows) < v.LogPageSize; scanned++ {
		i := start - 1
		if forward {
			i = stop
		}
		if i < 0 || i >= r.count {
			break
		}
		e, err := r.entry(i)
		if err != nil {
			return err
		}
		if used+e.size+len(e.prefix())+1 > batchLimit {
			break
		}
		if forward {
			stop++
		} else {
			start--
		}
		ip := sourceIP(e.addr)
		device, ok := engine.devices[canonicalIP(ip)]
		if filter != "" && !strings.Contains(strings.ToLower(ip+" "+device.Name), filter) {
			continue
		}
		b, err := r.body(e)
		if err != nil {
			return err
		}
		used += len(b) + len(e.prefix()) + 1
		text := utf8.Valid(b) && bytes.IndexByte(b, 0) < 0
		row := archiveRow{Time: e.at.Local().Format("15:04:05.000"), IP: ip, Addr: e.addr, Protocol: e.protocol(), Name: device.Name, Registered: ok, Number: i, Key: rawHash(string(e.encode())), Body: strings.ToValidUTF8(string(b), "�"), Text: text, Single: text && !bytes.ContainsAny(b, "\r\n") && len(b) <= maxSyslog && len(bytes.TrimSpace(b)) > 0}
		if v.RawMode == "list" && text {
			row.Encoded = base64.StdEncoding.EncodeToString(b)
		}
		if v.RawMode == "received" {
			row.Body = e.prefix() + row.Body
		}
		v.RawRows = append(v.RawRows, row)
	}
	if !forward {
		slices.Reverse(v.RawRows)
	}
	v.LogLines = len(v.RawRows)
	if v.LogLines == 0 {
		v.LogNotice = "当前范围没有匹配记录，请调整来源或切换分页、文件。"
	}
	if v.RawMode != "list" {
		var text strings.Builder
		for _, row := range v.RawRows {
			text.WriteString(row.Body)
			text.WriteByte('\n')
		}
		v.Logs = text.String()
	}
	if start > 0 {
		q.Set("end", strconv.FormatInt(start, 10))
		v.OlderURL = "/logs?" + q.Encode()
		q.Del("end")
	}
	if stop < r.count {
		q.Set("from", strconv.FormatInt(stop, 10))
		v.NewerURL = "/logs?" + q.Encode()
	}
	return nil
}

// Only accept an indexed, authenticated selection. Never use a browser-supplied
// offset, payload, source address or filesystem path.
func (s *Service) selectedRecord(f url.Values) (string, []byte, error) {
	file := f.Get("segment")
	n, err := strconv.ParseInt(f.Get("row"), 10, 64)
	if err != nil {
		return "", nil, errCorrupt
	}
	r, err := openSegment(s.dir, file)
	if err != nil {
		return "", nil, err
	}
	defer r.close()
	e, err := r.entry(n)
	if err != nil || rawHash(string(e.encode())) != f.Get("key") {
		return "", nil, errCorrupt
	}
	b, err := r.body(e)
	return sourceIP(e.addr), b, err
}
func (s *Service) archiveAction(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	ip, b, err := s.selectedRecord(r.PostForm)
	if err != nil {
		http.Error(w, "报文已过期或校验失败，请刷新后重试", 409)
		return "", "", false
	}
	if r.URL.Path == "/archive" {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="original.log"`)
		w.Write(b)
		return "", "", false
	}
	if !utf8.Valid(b) || bytes.ContainsAny(b, "\r\n\x00") || len(b) > maxSyslog || len(bytes.TrimSpace(b)) == 0 {
		http.Error(w, "该记录不能作为单行样本，请下载原文核对", 400)
		return "", "", false
	}
	return ip, string(b), true
}
