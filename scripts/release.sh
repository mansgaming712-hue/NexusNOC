#!/bin/sh
# Cross-compile NexusNOC release archives into dist/, with SHA256SUMS and an SBOM.
# Usage: scripts/release.sh VERSION LDFLAGS PLATFORM...   (run `make web` first)
set -eu
version=$1
ldflags=$2
shift 2
[ -f web/dist/index.html ] || { echo "web/dist is empty: run make web first" >&2; exit 1; }
mkdir -p dist
for p in "$@"; do
  os=${p%/*}
  arch=${p#*/}
  ext=
  [ "$os" = windows ] && ext=.exe
  name="nexusnoc_${version}_${os}_${arch}"
  echo "building $name"
  mkdir -p "dist/$name"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -tags timetzdata -ldflags "$ldflags" -o "dist/$name/nexusnoc$ext" ./cmd/nexusnoc
  cp LICENSE README.md "dist/$name/"
  mkdir -p "dist/$name/docs"
  cp docs/*.md "dist/$name/docs/"
  tar -C dist -czf "dist/$name.tar.gz" "$name"
  rm -r "dist/${name:?}"
done
go run ./tools/sbom "$version" > "dist/nexusnoc_${version}_sbom.cdx.json"
(cd dist && sha256sum ./*.tar.gz ./*.cdx.json > SHA256SUMS)
echo "done: dist/SHA256SUMS"
