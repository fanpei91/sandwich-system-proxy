#!/bin/bash
# 为 macOS 10.14 编译。
# 只能用 Go 1.20.x：Go 1.21 起要求 macOS 10.15+，二进制在 10.14 上无法启动。
set -e

GO=${GO:-/Users/fan/go/bin/go1.20.14}
VERSION=$(git describe --tags --always --dirty)

rm -f sandwich
GOFLAGS=-mod=mod GOPROXY=off "$GO" build -trimpath -ldflags "-s -w -X main.Version=$VERSION" -o sandwich .
echo "built sandwich ($VERSION)"
