#!/usr/bin/env bash
# Reproducibly fetches, SHA-256 verifies, and packs the Linux runtime payload
# (static nix 2.36.0, static proot 5.3.0, default flake-registry.json, fallback ca-bundle.crt)
# into `.cache/payload/nixi-payload-<arch>-linux.tar.gz`.
#
# Usage:
#   ./scripts/build-payload.sh [x86_64|aarch64] [OUT_DIR]
#
# Never touches `/nix` on the host machine.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Support both `./scripts/build-payload.sh x86_64 [out_dir]` and legacy `./scripts/build-payload.sh <out_dir>`.
case "${1:-x86_64}" in
    x86_64|aarch64)
        ARCH="${1:-x86_64}"
        OUT_DIR="${2:-$ROOT_DIR/.cache/payload}"
        ;;
    *)
        ARCH="x86_64"
        OUT_DIR="$1"
        ;;
esac

STAGE_DIR="$OUT_DIR/stage-$ARCH"
OUT_ARCHIVE="$OUT_DIR/nixi-payload-$ARCH-linux.tar.gz"
CACHE_DIR="$OUT_DIR/$ARCH"

UA='Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)'

# Pinned upstream artifacts + SHA-256 checksums
NIX_VERSION="2.36.0"
case "$ARCH" in
    x86_64)
        NIX_TAR_URL="https://github.com/containerbase/nix-prebuild/releases/download/2.36.0/nix-2.36.0-x86_64.tar.xz"
        NIX_TAR_SHA256="36061e1eac973118c5be2d1f9f6c41f3a9a86bf9b1d508bf49575f5aa2e68a5d"
        NIX_BIN_SHA256="d8bfa70cd62d40e7fe82aab7968493c76445c30eb71cd9364b053f7b19aca774"
        PROOT_URL="https://github.com/proot-me/proot/releases/download/v5.3.0/proot-v5.3.0-x86_64-static"
        PROOT_SHA256="d1eb20cb201e6df08d707023efb000623ff7c10d6574839d7bb42d0adba6b4da"
        ;;
    aarch64)
        NIX_TAR_URL="https://github.com/containerbase/nix-prebuild/releases/download/2.36.0/nix-2.36.0-aarch64.tar.xz"
        NIX_TAR_SHA256="897abd2503ee8d1825ac7758145feb3df1eb66c5e887b2f350d850832b37c9e2"
        NIX_BIN_SHA256="c585ca4778a907134d1f4f583096b89d188cfba70d5a55d8ba748b088baf50a5"
        PROOT_URL="https://github.com/proot-me/proot/releases/download/v5.3.0/proot-v5.3.0-aarch64-static"
        PROOT_SHA256="fa10b1a7818c2f5b1dcb5834450570c368c9ecf66d31521509621b95c4538a45"
        ;;
    *)
        echo "error: unsupported arch '$ARCH' (expected x86_64 or aarch64)" >&2
        exit 1
        ;;
esac

mkdir -p "$OUT_DIR" "$CACHE_DIR"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/etc"

# 1. Fetch & verify static Nix 2.36.0
if [ ! -f "$CACHE_DIR/nix" ] || ! printf '%s  %s\n' "$NIX_BIN_SHA256" "$CACHE_DIR/nix" | sha256sum -c --quiet -; then
    echo "Fetching static nix $NIX_VERSION ($ARCH)..."
    curl -fsSL -A "$UA" -o "$CACHE_DIR/nix-$NIX_VERSION-$ARCH.tar.xz" "$NIX_TAR_URL"
    printf '%s  %s\n' "$NIX_TAR_SHA256" "$CACHE_DIR/nix-$NIX_VERSION-$ARCH.tar.xz" | sha256sum -c -
    tar -xJf "$CACHE_DIR/nix-$NIX_VERSION-$ARCH.tar.xz" -C "$CACHE_DIR" "$NIX_VERSION/bin/nix"
    mv "$CACHE_DIR/$NIX_VERSION/bin/nix" "$CACHE_DIR/nix"
    rm -rf "$CACHE_DIR/$NIX_VERSION" "$CACHE_DIR/nix-$NIX_VERSION-$ARCH.tar.xz"
    printf '%s  %s\n' "$NIX_BIN_SHA256" "$CACHE_DIR/nix" | sha256sum -c -
fi

# 2. Fetch & verify static proot
if [ ! -f "$CACHE_DIR/proot" ] || ! printf '%s  %s\n' "$PROOT_SHA256" "$CACHE_DIR/proot" | sha256sum -c --quiet -; then
    echo "Fetching static proot ($ARCH)..."
    curl -fsSL -A "$UA" -o "$CACHE_DIR/proot" "$PROOT_URL"
    printf '%s  %s\n' "$PROOT_SHA256" "$CACHE_DIR/proot" | sha256sum -c -
fi

# 3. Stage payload files
install -m 0755 "$CACHE_DIR/nix" "$STAGE_DIR/bin/nix"
install -m 0755 "$CACHE_DIR/proot" "$STAGE_DIR/bin/proot"

cat > "$STAGE_DIR/etc/flake-registry.json" << 'JSON'
{
  "version": 2,
  "flakes": [
    {
      "from": {
        "type": "indirect",
        "id": "nixpkgs"
      },
      "to": {
        "type": "github",
        "owner": "NixOS",
        "repo": "nixpkgs",
        "ref": "nixpkgs-unstable"
      }
    }
  ]
}
JSON
chmod 0644 "$STAGE_DIR/etc/flake-registry.json"

CA_SRC=""
for candidate in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
    if [ -f "$candidate" ]; then
        CA_SRC="$candidate"
        break
    fi
done
if [ -z "$CA_SRC" ]; then
    echo "error: no host CA bundle found to embed as fallback ca-bundle.crt" >&2
    exit 1
fi
install -m 0644 "$CA_SRC" "$STAGE_DIR/ca-bundle.crt"

# 4. Pack deterministically into .tar.gz
tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
    -C "$STAGE_DIR" -czf "$OUT_ARCHIVE" bin/nix bin/proot etc/flake-registry.json ca-bundle.crt
rm -rf "$STAGE_DIR"

echo "Built payload archive: $OUT_ARCHIVE"
echo "NIXI_EMBEDDED_NIX_VERSION=$NIX_VERSION"
sha256sum "$OUT_ARCHIVE"
