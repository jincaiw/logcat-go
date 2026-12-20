package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCategoryRetentionAndRestart(t *testing.T) {
	root := t.TempDir()
	c := defaults()
	c.ErrorBytes = 120
	c.LogDays = 1
	s := newService(c, root)
	defer s.cancel()
	if s.storageErr != nil {
		t.Fatal(s.storageErr)
	}
	now := time.Now()
	old := now.AddDate(0, 0, -3)
	for _, at := range []time.Time{old, now, now} {
		s.observations.record(Packet{"sample\n第二行", "192.0.2.1:9", at}, false, "unmatched", nil)
		s.record(Decision{RuleID: "test"}, "—", "推送未启用", 0)
	}
	s2 := newService(c, root)
	defer s2.cancel()
	entries := recentEntries[deliveryEntry](s2.dir, "delivery", "", 512)
	rows := recentEntries[Observation](s2.dir, "unidentified", "", 128)
	if len(entries) != 3 || len(rows) != 3 || rows[0].Sample != "sample\n第二行" {
		t.Fatal(entries, rows)
	}
	day := old.Format("2006-01-02")
	if len(recentEntries[Observation](root, "unidentified", day, 128)) != 1 {
		t.Fatal("date filter")
	}
	s2.prune()
	if len(recentEntries[Observation](root, "unidentified", "", 128)) != 2 {
		t.Fatal("retention")
	}
}
func TestRejectCategoryLink(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "raw")); err != nil {
		t.Skip(err)
	}
	if prepareCategories(root) == nil {
		t.Fatal("symlink accepted")
	}
}
