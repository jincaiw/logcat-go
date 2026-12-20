#!/bin/sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo '请使用 sudo ./install.sh'; exit 1; }
[ "$(uname -s)" = Linux ] || { echo '仅支持 Linux'; exit 1; }
[ -d /run/systemd/system ] || { echo '需要运行中的 systemd'; exit 1; }
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo '不支持该架构，请从 src 重新编译'; exit 1;; esac
keep_web=0
case "${1:-}" in '') ;; --keep-web-bind) keep_web=1;; *) echo '用法: ./install.sh [--keep-web-bind]' >&2; exit 1;; esac
[ "$#" -le 1 ] || exit 1
[ -x "bin/logcat-linux-$arch" ] || { echo "安装包未包含当前 Linux 架构二进制：${arch}；请下载对应架构安装包，或用 ./build-offline.sh 编译。" >&2; exit 1; }
command -v runuser >/dev/null
if ! id logcat >/dev/null 2>&1; then useradd --system --user-group --home-dir /var/lib/logcat --shell /usr/sbin/nologin logcat; fi
install -d -m 0700 -o logcat -g logcat /var/lib/logcat
# Never chmod/chown an existing log symlink or overwrite external storage configuration.
if [ ! -e /var/lib/logcat/logs ] && [ ! -L /var/lib/logcat/logs ]; then
  install -d -m 0700 -o logcat -g logcat /var/lib/logcat/logs
fi
install -d -m 0755 /usr/local/bin
stage=$(mktemp /usr/local/bin/.logcat-new.XXXXXX)
backup=''; active=0; enabled=0; stopped=0; replaced=0; committed=0; migrating=0; helpers=0
cleanup() {
  rc=$?
  trap - EXIT HUP INT TERM
  rm -f "$stage"
  if [ "$committed" -eq 0 ]; then
    if [ "$replaced" -eq 1 ]; then
      echo '安装启动失败，尝试回滚程序及服务配置。' >&2
      systemctl stop logcat.service || true
      systemctl disable logcat.service || true
      if [ -n "$backup" ] && [ -f "$backup/logcat" ]; then install -m 0755 "$backup/logcat" /usr/local/bin/logcat || rc=1; else rm -f /usr/local/bin/logcat || rc=1; fi
      if [ -n "$backup" ] && [ -f "$backup/logcat.service" ]; then install -m 0644 "$backup/logcat.service" /etc/systemd/system/logcat.service || rc=1; else rm -f /etc/systemd/system/logcat.service || rc=1; fi
      systemctl daemon-reload || rc=1
      if [ "$enabled" -eq 1 ]; then systemctl enable logcat.service || rc=1; fi
    fi
    if [ "$helpers" -eq 1 ]; then
      for n in logcat-storage logcat-reset-password; do
        if [ -n "$backup" ] && [ -f "$backup/$n" ]; then install -m 0755 "$backup/$n" "/usr/local/bin/$n" || rc=1; else rm -f "/usr/local/bin/$n" || rc=1; fi
      done
    fi
    if [ "$migrating" -eq 1 ]; then
      cp -p "$backup/config.json" /var/lib/logcat/config.json || { echo 'Web 配置恢复失败，请检查备份。' >&2; rc=1; }
    fi
    if [ "$active" -eq 1 ] && [ "$stopped" -eq 1 ]; then systemctl start logcat.service || { echo '旧服务恢复失败，请检查备份和 journalctl。' >&2; rc=1; }; fi
    [ "$rc" -ne 0 ] || rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
install -m 0755 "bin/logcat-linux-$arch" "$stage"
"$stage" -version
# An upgrade must never generate new credentials implicitly.
if [ -e /usr/local/bin/logcat ] || [ -e /etc/systemd/system/logcat.service ] || [ -e /var/lib/logcat/config.json ] || [ -e /var/lib/logcat/rules.json ]; then
  if [ ! -f /var/lib/logcat/admin.json ]; then
    echo '已有安装但管理员凭据缺失；拒绝自动重建。请恢复备份 admin.json 或显式重置密码后重试。' >&2
    exit 1
  fi
else
  runuser -u logcat -- "$stage" -init
fi
runuser -u logcat -- "$stage" -check-config
if systemctl is-active --quiet logcat.service; then active=1; stopped=1; systemctl stop logcat.service; fi
if systemctl is-enabled --quiet logcat.service; then enabled=1; fi
# Snapshot after stopping to avoid concurrent Web writes; validate again.
if [ -f /usr/local/bin/logcat ] || [ -f /etc/systemd/system/logcat.service ] || [ -f /var/lib/logcat/config.json ]; then
  backup=$(mktemp -d /var/lib/logcat-upgrade-backup.XXXXXX)
  chmod 0700 "$backup"
  if [ -f /usr/local/bin/logcat ]; then cp -p /usr/local/bin/logcat "$backup/logcat"; fi
  if [ -f /etc/systemd/system/logcat.service ]; then cp -p /etc/systemd/system/logcat.service "$backup/logcat.service"; fi
  for n in logcat-storage logcat-reset-password; do if [ -f "/usr/local/bin/$n" ]; then cp -p "/usr/local/bin/$n" "$backup/$n"; fi; done
  for n in config.json admin.json rules.json; do if [ -f "/var/lib/logcat/$n" ]; then cp -p "/var/lib/logcat/$n" "$backup/$n"; fi; done
  printf '升级前备份: %s\n' "$backup"
fi
# Explicitly migrate the previous default HTTP bind only; keep custom/TLS binds.
if [ "$keep_web" -eq 0 ]; then
  [ -n "$backup" ] && [ -f "$backup/config.json" ]
  migrating=1
  runuser -u logcat -- "$stage" -migrate-web-bind
fi
runuser -u logcat -- "$stage" -check-config
replaced=1
mv -f "$stage" /usr/local/bin/logcat
install -m 0644 logcat.service /etc/systemd/system/logcat.service
systemctl daemon-reload
# Type=notify waits for the new binary to bind UDP/Web and load TLS/rules.
systemctl start logcat.service
systemctl is-active --quiet logcat.service
systemctl enable logcat.service
helpers=1
# Install operator utilities only after the new service is ready.
install -m 0755 logcat-storage /usr/local/bin/logcat-storage
install -m 0755 logcat-reset-password /usr/local/bin/logcat-reset-password
committed=1
printf '当前管理员: %s\n' "$(runuser -u logcat -- /usr/local/bin/logcat -admin-name)"
printf '升级保留原密码；忘记密码可执行 sudo logcat-reset-password。\n'
systemctl status logcat.service --no-pager || true
web_url=$(runuser -u logcat -- /usr/local/bin/logcat -web-address)
printf '\nWeb 监听: %s\n' "$web_url"
case "$web_url" in
  http://0.0.0.0:*|https://0.0.0.0:*) printf '其他电脑请将 0.0.0.0 替换为服务器管理网 IP。\n';;
esac
case "$web_url" in http://*) printf '安全提示：HTTP 不加密，仅限可信管理网；请限制防火墙访问来源或配置 HTTPS。\n';; esac
printf 'UDP 默认: 9999\n配置: /var/lib/logcat/config.json\n规则: /var/lib/logcat/rules.json\n'
