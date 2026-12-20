#!/bin/sh
set -eu
[ "$(id -u)" -eq 0 ] || { echo '请使用 sudo ./uninstall.sh'; exit 1; }
systemctl disable --now logcat.service || true
rm -f /etc/systemd/system/logcat.service /usr/local/bin/logcat /usr/local/bin/logcat-storage /usr/local/bin/logcat-reset-password
systemctl daemon-reload
printf '程序已卸载，保留 /var/lib/logcat 配置、凭据、日志及 logcat 系统账号。\n'
printf '自定义日志及 systemd drop-in 保留，重新安装前请确认数据盘挂载正常。\n'
