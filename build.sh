#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds tgproxy for the most common platforms. Needs Go 1.24 or later (the
# latest supported release is recommended) and access to proxy.golang.org the
# first time.
set -eu
cd "$(dirname "$0")"
[ -f go.sum ] || { echo "go.sum missing: run 'go mod tidy' and commit it" >&2; exit 1; }
go mod verify
go vet ./...
go test -count=1 ./...
mkdir -p dist
for target in linux/amd64 linux/arm64 linux/arm windows/amd64 darwin/arm64; do
  os=${target%/*}; arch=${target#*/}
  out="dist/tgproxy-$os-$arch"
  [ "$arch" = "arm" ] && out="dist/tgproxy-$os-armv7"
  [ "$os" = "windows" ] && out="$out.exe"
  echo "-> $out"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch GOARM=7 go build -trimpath -ldflags "-s -w" -o "$out" .
done
( cd dist && sha256sum tgproxy-* > SHA256SUMS )
echo "Checksums in dist/SHA256SUMS"
