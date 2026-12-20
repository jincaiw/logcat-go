package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogDirectorySelection(t *testing.T) {
	state := t.TempDir()
	other := t.TempDir()
	def, err := logDirectory(state, "")
	if err != nil || def != filepath.Join(state, "logs") {
		t.Fatal(def, err)
	}
	custom, err := logDirectory(state, other)
	if err != nil || custom != other {
		t.Fatal(custom, err)
	}
	for _, bad := range []string{"relative", state, filepath.Dir(state), "/", "/tmp/x\nfoo"} {
		if _, err := logDirectory(state, bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if err := prepareLogDirectory(custom); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(custom)
	if len(entries) != 0 {
		t.Fatal("probe left files")
	}
	file := filepath.Join(other, "file")
	os.WriteFile(file, []byte("test"), 0600)
	if prepareLogDirectory(file) == nil {
		t.Fatal("file accepted as directory")
	}
}
func TestCustomStorageAndPrune(t *testing.T) {
	dir := t.TempDir()
	c := defaults()
	c.RawDays = 1
	c.LogDays = 1
	s := newService(c, dir)
	defer s.cancel()
	now := time.Now()
	s.raw(Packet{"custom raw", "127.0.0.1:1", now})
	s.logger.write("ERROR", "custom error")
	for i, n := range []string{now.Format("2006-01-02") + ".log", "logcat-" + now.Format("2006-01-02") + ".log", "error.log"} {
		b, e := os.ReadFile(filepath.Join(dir, []string{"raw", "service", "error"}[i], n))
		if e != nil || !strings.Contains(string(b), "custom") {
			t.Fatal(n, e)
		}
	}
	old := filepath.Join(dir, now.AddDate(0, 0, -2).Format("2006-01-02")+".log")
	os.WriteFile(old, []byte("old"), 0600)
	s.prune()
	if _, e := os.Stat(old); !os.IsNotExist(e) {
		t.Fatal("prune ignored custom dir")
	}
}
func TestLoginFailureReasons(t *testing.T) {
	a := newAuth(credential("operator", "Testpass8"), filepath.Join(t.TempDir(), "admin.json"))
	for i := 0; i < 5; i++ {
		if k, reason := a.loginResult("127.0.0.1", "operator", "wrong"); k != "" || !strings.Contains(reason, "用户名或密码错误") {
			t.Fatal(k, reason)
		}
	}
	if k, reason := a.loginResult("127.0.0.1", "operator", "Testpass8"); k != "" || !strings.Contains(reason, "频繁") {
		t.Fatal(k, reason)
	}
	if k, reason := a.loginResult("127.0.0.2", "operator", "Testpass8"); k == "" || reason != "" {
		t.Fatal(reason)
	}
}
