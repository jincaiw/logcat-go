package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var logKinds = []string{"service", "raw", "original", "index", "journal", "error", "unidentified", "delivery"}

func prepareCategories(root string) error {
	for _, kind := range logKinds {
		dir := filepath.Join(root, kind)
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		st, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("日志子目录必须是真实目录：%s", dir)
		}
		if err := prepareLogDirectory(dir); err != nil {
			return err
		}
	}
	return nil
}

// Called under the category's writer lock. JSON lines preserve multiline samples.
func writeEntry(root, kind, date string, entry any, limit int64) {
	if root == "" {
		return
	}
	b, err := json.Marshal(entry)
	if err == nil {
		err = appendRotated(filepath.Join(root, kind), date+".log", append(b, '\n'), limit, false)
	}
	if err != nil {
		log.Printf("%s 日志写入失败: %v", kind, err)
	}
}

// Read only the most recent rows, including rotated segments and earlier days.
func recentEntries[T any](root, kind, date string, limit int) []T {
	dir := filepath.Join(root, kind)
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type segment struct {
		name, day string
		number    int
	}
	var list []segment
	for _, f := range files {
		n := f.Name()
		if !f.Type().IsRegular() || len(n) < 14 || date != "" && n[:10] != date {
			continue
		}
		if _, e := time.Parse("2006-01-02", n[:10]); e != nil {
			continue
		}
		if i, ok := logSegment(n, n[:10]+".log"); ok {
			list = append(list, segment{n, n[:10], i})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.day != b.day {
			return a.day > b.day
		}
		if a.number == 0 || b.number == 0 {
			return a.number == 0 && b.number != 0
		}
		return a.number > b.number
	})
	var out []T
	for _, file := range list {
		end := int64(-1)
		for len(out) < limit {
			page, e := readLogPage(filepath.Join(dir, file.name), end, limit-len(out))
			if e != nil {
				break
			}
			lines := strings.Split(page.Text, "\n")
			for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
				var row T
				if json.Unmarshal([]byte(lines[i]), &row) == nil {
					out = append(out, row)
				}
			}
			if !page.Older || page.Start == end {
				break
			}
			end = page.Start
		}
		if len(out) == limit {
			break
		}
	}
	return out
}
