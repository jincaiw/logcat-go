package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Log storage is selected at process startup, independently of credential/config state.
func logDirectory(state, custom string) (string, error) {
	state, err := filepath.Abs(state)
	if err != nil {
		return "", err
	}
	if custom == "" {
		return filepath.Join(state, "logs"), nil
	}
	if !filepath.IsAbs(custom) || strings.ContainsAny(custom, "\x00\r\n") {
		return "", fmt.Errorf("日志目录必须是有效绝对路径")
	}
	p := filepath.Clean(custom)
	if p == state || p == "/" || strings.HasPrefix(state, p+string(filepath.Separator)) {
		return "", fmt.Errorf("日志目录不能是状态目录或其上级目录")
	}
	return p, nil
}

func prepareLogDirectory(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".logcat-write-test-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write([]byte("ok")); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Remove(name)
}

// The Web process must not gain filesystem privileges. Verify the actual
// service-account write access now, and do not create arbitrary system paths.
func validateWebLogDirectory(state, fallback, configured string) error {
	if configured == "" {
		configured = fallback
	}
	dir, err := logDirectory(state, configured)
	if err != nil {
		return err
	}
	state, _ = filepath.Abs(state)
	if dir != filepath.Join(state, "logs") && strings.HasPrefix(dir, state+string(filepath.Separator)) {
		return fmt.Errorf("请选择独立日志目录，不可使用配置目录的其他子目录")
	}
	// Retain the default directory and existing administrator-provisioned paths.
	if configured != "" {
		for _, p := range []string{"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/run", "/boot", "/root", "/home", "/var/lib", "/var/log", "/tmp", "/var/tmp"} {
			if dir == p || strings.HasPrefix(dir, p+"/") {
				// State's default or dedicated external subdirectory under /var/log
				if dir == filepath.Join(state, "logs") || p == "/var/log" && strings.HasPrefix(dir, "/var/log/logcat/") || dir == "/var/log/logcat" || dir == fallback {
					break
				}
				// Local testing and manually selected state roots under /tmp are allowed
				// only when the target is a sibling of the state directory.
				if p == "/tmp" && strings.HasPrefix(state, "/tmp/") && filepath.Dir(dir) == filepath.Dir(state) {
					break
				}
				return fmt.Errorf("不能使用系统目录；请由服务器管理员准备独立数据目录")
			}
		}
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return logAccessError(dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("日志路径指向文件，请选择目录：%s", dir)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if configured != "" && real != dir && dir != fallback && dir != filepath.Join(state, "logs") {
		return fmt.Errorf("请选择真实目录，不使用新的软链接")
	}
	if err := prepareLogDirectory(dir); err != nil {
		return logAccessError(dir, err)
	}
	return nil
}

// Keep temporary probe names out of the UI. Preserve errno for diagnosis.
type directoryProblem struct {
	dir, reason string
	cause       error
}

func (p *directoryProblem) Error() string { return p.reason + "（" + p.dir + "）" }
func (p *directoryProblem) Unwrap() error { return p.cause }
func logAccessError(dir string, err error) error {
	var reason string
	switch {
	case errors.Is(err, syscall.EROFS):
		reason = "日志目录只读。请检查磁盘挂载选项和 systemd 的 ReadWritePaths 授权"
	case errors.Is(err, os.ErrPermission):
		reason = "权限不足。请检查 logcat 账号能否进入父目录并写入目标目录"
	case errors.Is(err, os.ErrNotExist):
		reason = "日志目录不存在。请确认数据盘已挂载，并准备独立目录"
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return fmt.Errorf("日志目录空间或配额不足，请检查磁盘及可用文件数")
	default:
		return fmt.Errorf("日志目录不可写: %w", err)
	}
	return &directoryProblem{dir, reason, err}
}

// Only suggest a command for a dedicated data path. Never execute it from Web.
var migrationPath = regexp.MustCompile(`^/(app|data|mnt|srv|opt|media|var/log)/[a-zA-Z0-9_./-]+$`)

func migrationCommand(err error, active string) string {
	var problem *directoryProblem
	if !errors.As(err, &problem) {
		return ""
	}
	d := problem.dir
	if !migrationPath.MatchString(d) || filepath.Clean(d) != d || strings.HasPrefix(d+"/", active+"/") || strings.HasPrefix(active+"/", d+"/") {
		return ""
	}
	for parent := d; parent != "/"; parent = filepath.Dir(parent) {
		fi, e := os.Lstat(parent)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !fi.IsDir() {
			return ""
		}
	}
	if f, e := os.Open(d); e == nil {
		_, readErr := f.Readdirnames(1)
		f.Close()
		if readErr != io.EOF {
			return ""
		}
	} else if !os.IsNotExist(e) {
		return ""
	}
	return "sudo /usr/local/bin/logcat-storage " + d
}
