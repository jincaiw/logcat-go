package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Keep one local snapshot of the last edit, bound to the published content.
// Reading a snapshot only offers it for review, it never changes a live rule.
type parserSnapshot struct {
	Target string     `json:"target"`
	Saved  time.Time  `json:"saved"`
	Pack   parserPack `json:"pack"`
}

func (w *Web) snapshotPath(id string) string {
	path := w.rules
	if path == "" {
		path = filepath.Join(filepath.Dir(w.config), "rules.json")
	}
	return path + ".previous-" + revision(id)[:24]
}
func (w *Web) previousPack(cp *compiledParser) *parserSnapshot {
	if cp == nil {
		return nil
	}
	path := w.snapshotPath(cp.ID)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 256<<10 {
		return nil
	}
	b, err := os.ReadFile(path)
	var s parserSnapshot
	if err != nil || strictDecode(string(b), &s) != nil || s.Target != revision(packFor(cp.ParserRule)) {
		return nil
	}
	return &s
}
func (w *Web) prepareParserChange(old, next *Engine) error {
	for _, entry := range next.Rules.parserRegistry() {
		id := entry.ID
		prev := old.lookupParser(id)
		cp := next.lookupParser(id)
		if prev != nil && revision(packFor(prev.ParserRule)) == revision(packFor(cp.ParserRule)) {
			continue
		}
		if err := testUpdate(old, next, id); err != nil {
			return fmt.Errorf("解析器 %s：%w", id, err)
		}
		if prev == nil {
			continue
		}
		pack := packFor(prev.ParserRule)
		if len(pretty(pack)) > 128<<10 {
			continue
		} // Legacy rules can exceed the portable format.
		snap := parserSnapshot{revision(packFor(cp.ParserRule)), time.Now(), pack}
		if err := saveJSON(w.snapshotPath(id), snap); err != nil {
			return fmt.Errorf("保存解析器上一版失败：%w", err)
		}
	}
	return nil
}
