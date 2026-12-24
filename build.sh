#!/usr/bin/env bash
# Builds the release files into dist/. Usage: build.sh VERSION
# The same source and Go version give the same bytes.
set -euo pipefail
cd "$(dirname "$0")"
version=${1:?usage: build.sh VERSION}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.]+)?$ ]] || { echo "$version is not a version"; exit 2; }
rm -rf dist && mkdir dist
for target in linux/amd64 linux/arm64 windows/amd64 darwin/arm64; do
  name=dist/provefire-$version-${target/\//-}
  if [[ $target == windows/* ]]; then name+=.exe; fi
  CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -X main.version=$version" -o "$name" ./cmd/provefire
done
# The packages and the installers. The time in the packages is that of the source.
export VERSION=$version SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
for ARCH in amd64 arm64; do
  export ARCH BINARY=dist/provefire-$version-linux-$ARCH
  for kind in deb rpm; do
    go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2 package -f packaging/nfpm.yaml -p "$kind" -t "$BINARY.$kind" >/dev/null
  done
done
for f in install.sh install.ps1; do sed "s/@VERSION@/$version/g" "packaging/$f" > "dist/$f"; done
go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0 mod -licenses -json -output "dist/provefire-$version.cdx.json"
(cd dist && sha256sum -- * > SHA256SUMS)
