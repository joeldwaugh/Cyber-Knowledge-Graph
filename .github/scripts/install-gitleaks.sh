#!/usr/bin/env bash
# Install the pinned gitleaks binary and verify its published checksum.
set -euo pipefail

GITLEAKS_VERSION="${GITLEAKS_VERSION:-8.30.1}"
dest="${1:-${GITHUB_WORKSPACE:-$PWD}/.tools}"
mkdir -p "$dest"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)
    asset="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
    sha256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    ;;
  aarch64|arm64)
    asset="gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz"
    sha256="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"
    ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${asset}"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL -o "$tmpdir/$asset" "$url"
echo "${sha256}  ${tmpdir}/${asset}" | sha256sum -c -
tar -xzf "$tmpdir/$asset" -C "$tmpdir" gitleaks
install -m 0755 "$tmpdir/gitleaks" "${dest}/gitleaks"
"${dest}/gitleaks" version
