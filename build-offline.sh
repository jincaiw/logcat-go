#!/bin/sh
# Build the Linux target locally with Go 1.23+; no module download.
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
GO=${GO:-go}
case "${1:-$(uname -m)}" in
 x86_64|amd64) arch=amd64;;
 aarch64|arm64) arch=arm64;;
 *) echo '用法: ./build-offline.sh [amd64|arm64]' >&2; exit 1;;
esac
[ "$#" -le 1 ] || exit 1
mkdir -p bin
cd src
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$GO" build -buildvcs=false -trimpath -ldflags='-s -w' -o "../bin/logcat-linux-$arch" .
echo "构建成功：bin/logcat-linux-${arch}；Linux 对应架构执行 sudo ./install.sh"
