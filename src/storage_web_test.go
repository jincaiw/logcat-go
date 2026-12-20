package main

import (
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestDirectoryRemedies(t *testing.T) {
	d := "/app/logcat/logs"
	for errno, reason := range map[syscall.Errno]string{syscall.EROFS: "只读", syscall.EACCES: "权限不足", syscall.ENOENT: "不存在", syscall.ENOSPC: "空间"} {
		err := logAccessError(d, &os.PathError{Op: "open", Path: ".logcat-write-test-123", Err: errno})
		if !strings.Contains(err.Error(), reason) || strings.Contains(err.Error(), "write-test") {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/app/test;id", "/app/$(id)", "/app/../etc", "/etc/test", "/app/logs/child", "/app/logs", "/app/test\nid"} {
		if cmd := migrationCommand(logAccessError(path, syscall.EROFS), "/app/logs"); cmd != "" {
			t.Fatal(cmd)
		}
	}
}
