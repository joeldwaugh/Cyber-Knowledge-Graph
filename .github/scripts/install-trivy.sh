#!/usr/bin/env bash
# Install the pinned Trivy binary and verify its published checksum.
# The GitHub Action is aquasecurity/trivy-action; this script pins the
# scanner binary the action would otherwise download at a floating version.
set -euo pipefail

TRIVY_VERSION="${TRIVY_VERSION:-0.77.0}"
dest="${1:-${GITHUB_WORKSPACE:-$PWD}/.tools}"
mkdir -p "$dest"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)
    asset="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
    sha256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
    ;;
  aarch64|arm64)
    asset="trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz"
    sha256="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"
    ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${asset}"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL -o "$tmpdir/$asset" "$url"
echo "${sha256}  ${tmpdir}/${asset}" | sha256sum -c -
tar -xzf "$tmpdir/$asset" -C "$tmpdir" trivy
install -m 0755 "$tmpdir/trivy" "${dest}/trivy"
"${dest}/trivy" --version
