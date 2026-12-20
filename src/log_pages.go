package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func logSegment(name, base string) (int, bool) {
	if name == base {
		return 0, true
	}
	if !strings.HasPrefix(name, base+".") {
		return 0, false
	}
	s := strings.TrimPrefix(name, base+".")
	n, err := strconv.Atoi(s)
	return n, err == nil && n > 0 && strconv.Itoa(n) == s
}
func logFiles(dir, base string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := []string{}
	for _, f := range entries {
		if f.Type().IsRegular() {
			if _, ok := logSegment(f.Name(), base); ok {
				names = append(names, f.Name())
			}
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, _ := logSegment(names[i], base)
		b, _ := logSegment(names[j], base)
		if a == 0 {
			return b != 0
		}
		if b == 0 {
			return false
		}
		if base == "error.log" {
			return a < b
		}
		return a > b
	})
	return names
}

// Daily files keep every numbered segment until configured retention.
func appendRotated(dir, base string, data []byte, limit int64, bounded bool) error {
	return appendWithOffset(dir, base, data, limit, bounded, nil)
}
func appendWithOffset(dir, base string, data []byte, limit int64, bounded bool, offset *int64) error {
	path := filepath.Join(dir, base)
	st, err := os.Lstat(path)
	if err == nil {
		if !st.Mode().IsRegular() {
			return fmt.Errorf("日志目标不是普通文件")
		}
		if offset != nil {
			*offset = st.Size()
		}
		if st.Size() > 0 && st.Size()+int64(len(data)) > limit {
			if offset != nil {
				*offset = 0
			}
			if bounded {
				for i := 4; i >= 0; i-- {
					from := path
					if i > 0 {
						from = fmt.Sprintf("%s.%d", path, i)
					}
					to := fmt.Sprintf("%s.%d", path, i+1)
					if fi, e := os.Lstat(from); e == nil {
						if !fi.Mode().IsRegular() {
							return fmt.Errorf("轮转目标异常")
						}
						if e = os.Rename(from, to); e != nil {
							return e
						}
					} else if !os.IsNotExist(e) {
						return e
					}
				}
			} else {
				max := 0
				for _, n := range logFiles(dir, base) {
					i, _ := logSegment(n, base)
					if i > max {
						max = i
					}
				}
				if err = os.Rename(path, fmt.Sprintf("%s.%d", path, max+1)); err != nil {
					return err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	ce := f.Close()
	if err == nil {
		err = ce
	}
	return err
}

type LogPage struct {
	Text             string
	Start, End, Size int64
	Older, Newer     bool
}

// Read newest-first pages by byte cursor bounded to 512 KiB; no full-file scan.
// Each displayed page is chronological; if a historical single line exceeds
// the byte budget it is explicitly split rather than silently discarded.
func readLogPage(path string, end int64, lines int) (LogPage, error) {
	f, err := os.Open(path)
	if err != nil {
		return LogPage{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return LogPage{}, err
	}
	size := st.Size()
	if end < 0 || end > size {
		end = size
	}
	start := end - int64(512<<10)
	if start < 0 {
		start = 0
	}
	b := make([]byte, end-start)
	if len(b) > 0 {
		if _, err = f.ReadAt(b, start); err != nil && err != io.EOF {
			return LogPage{}, err
		}
	}
	n := 0
	pos := len(b)
	if pos > 0 && b[pos-1] == '\n' {
		pos--
	}
	for i := pos - 1; i >= 0; i-- {
		if b[i] == '\n' {
			n++
			if n == lines {
				start += int64(i + 1)
				b = b[i+1:]
				break
			}
		}
	}
	if n < lines && start > 0 {
		if i := bytes.IndexByte(b, '\n'); i >= 0 && i < len(b)-1 {
			start += int64(i + 1)
			b = b[i+1:]
		}
	}
	text := strings.ToValidUTF8(string(b), "�")
	if start > 0 && n < lines {
		text = "[较长日志按字节分页]\n" + text
	}
	return LogPage{text, start, end, size, start > 0, end < size}, nil
}

// Find the end of the next newer page, reading at most the same byte window.
func newerLogEnd(path string, at int64, lines int) int64 {
	f, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer f.Close()
	b := make([]byte, 512<<10)
	n, _ := f.ReadAt(b, at)
	if n == 0 {
		return -1
	}
	count := 0
	for i, v := range b[:n] {
		if v == '\n' {
			count++
			if count == lines {
				return at + int64(i+1)
			}
		}
	}
	if i := bytes.LastIndexByte(b[:n], '\n'); i >= 0 {
		return at + int64(i+1)
	}
	return at + int64(n)
}
