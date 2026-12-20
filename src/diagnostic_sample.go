package main

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type rawRef struct {
	Offset  int64
	Size    int
	Hash    string
	Segment string `json:"segment,omitempty"`
	Row     int64  `json:"row,omitempty"`
}

func rawHash(s string) string     { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func (x Observation) Key() string { return revision(x) }
func (x Observation) Day() string {
	if len(x.Time) < 10 {
		return ""
	}
	return x.Time[:10]
}

func rawBody(line string, x Observation) (string, bool) {
	stamp, rest, ok := strings.Cut(line, "] ")
	if !ok || !strings.HasPrefix(stamp, "[") {
		return "", false
	}
	at, err := time.Parse(time.RFC3339Nano, stamp[1:])
	if err != nil || at.Format(time.RFC3339) != x.Time {
		return "", false
	}
	addr, text, ok := strings.Cut(rest, " ")
	if !ok || sourceIP(addr) != x.IP {
		return "", false
	}
	text = strings.TrimSpace(strings.ToValidUTF8(text, "�"))
	return text, diagnosticSummary(text) == x.Sample

}

// Re-resolve a listed diagnostic. Neither the file name nor the read offset
// comes from the browser. A rotated file is accepted only by exact digest.
func diagnosticSample(root, day, key string) (string, string, error) {
	fail := fmt.Errorf("原文读取失败，记录已过期、被清理或无法唯一定位。请粘贴完整报文。")
	if _, err := time.Parse("2006-01-02", day); err != nil {
		return "", "", fail
	}
	var x Observation
	for _, item := range recentEntries[Observation](root, "unidentified", day, 128) {
		if item.Key() == key && item.Day() == day {
			x = item
			break
		}
	}
	if x.IP == "" {
		return "", "", fail
	}
	if ref := x.Raw; ref != nil && ref.Segment != "" {
		r, err := openSegment(root, ref.Segment)
		if err != nil {
			return "", x.IP, fail
		}
		defer r.close()
		e, err := r.entry(ref.Row)
		if err != nil {
			return "", x.IP, fail
		}
		// The two copies have independent retention periods. Prefer the
		// canonical original and fall back to the received copy when the
		// shorter-lived copy has already been removed.
		data, err := r.body(e)
		if err != nil {
			return "", x.IP, fail
		}
		line := e.prefix() + string(data) + "\n"
		body, ok := rawBody(line, x)
		if !ok || rawHash(line) != ref.Hash || strings.ContainsAny(body, "\r\n") {
			return "", x.IP, fail
		}
		return body, x.IP, nil
	}
	dir := filepath.Join(root, "raw")
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return "", x.IP, fail
	}
	var found string
	budget := int64(64 << 20)
	for _, name := range logFiles(dir, day+".log") {
		path := filepath.Join(dir, name)
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if ref := x.Raw; ref != nil {
			if ref.Size <= 0 || ref.Size > 66000 || ref.Offset < 0 || ref.Offset > st.Size()-int64(ref.Size) {
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			b := make([]byte, ref.Size)
			_, err = f.ReadAt(b, ref.Offset)
			f.Close()
			if err != nil || rawHash(string(b)) != ref.Hash {
				continue
			}
			body, ok := rawBody(string(b), x)
			if !ok || strings.ContainsAny(body, "\r\n") {
				return "", x.IP, fmt.Errorf("原文含多行或摘要不符，请到原始日志核对并提供单行样本。")
			}
			return body, x.IP, nil
		}
		// Legacy diagnostics have only a second-resolution timestamp and prefix.
		budget -= st.Size()
		if budget < 0 {
			return "", x.IP, fail
		}
		f, err := os.Open(path)
		if err != nil {
			return "", x.IP, fail
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 4096), 66000)
		for sc.Scan() {
			if body, ok := rawBody(sc.Text(), x); ok {
				if found != "" && found != body {
					f.Close()
					return "", x.IP, fail
				}
				found = body
			}
		}
		f.Close()
		if sc.Err() != nil {
			return "", x.IP, fail
		}
	}
	if found != "" {
		return found, x.IP, nil
	}
	return "", x.IP, fail
}
