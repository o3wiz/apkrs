#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF' >&2
Usage:
  render-formula.sh --version VERSION --checksums SHA256SUMS.txt [--output PATH]
  render-formula.sh --version VERSION --macos-arm64-sha256 SHA --macos-x86_64-sha256 SHA --linux-x86_64-sha256 SHA [--output PATH]
EOF
  exit 1
}

VERSION=""
CHECKSUMS_FILE=""
MACOS_ARM64_SHA256=""
MACOS_X86_64_SHA256=""
LINUX_X86_64_SHA256=""
OUTPUT_PATH=""

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || usage
      VERSION="${2#v}"
      shift 2
      ;;
    --checksums)
      [ $# -ge 2 ] || usage
      CHECKSUMS_FILE="$2"
      shift 2
      ;;
    --macos-arm64-sha256)
      [ $# -ge 2 ] || usage
      MACOS_ARM64_SHA256="$2"
      shift 2
      ;;
    --macos-x86_64-sha256)
      [ $# -ge 2 ] || usage
      MACOS_X86_64_SHA256="$2"
      shift 2
      ;;
    --linux-x86_64-sha256)
      [ $# -ge 2 ] || usage
      LINUX_X86_64_SHA256="$2"
      shift 2
      ;;
    --output)
      [ $# -ge 2 ] || usage
      OUTPUT_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage
      ;;
  esac
done

if [ -z "$VERSION" ]; then
  echo "Error: --version is required" >&2
  usage
fi

extract_sha256() {
  local file="$1"
  local artifact="$2"
  awk -v target="$artifact" '
    {
      name = $2
      sub(/^\*/, "", name)
      sub(/^.*\//, "", name)
      if (name == target) {
        print tolower($1)
        exit
      }
    }
  ' "$file"
}

if [ -n "$CHECKSUMS_FILE" ]; then
  if [ ! -f "$CHECKSUMS_FILE" ]; then
    echo "Error: checksums file not found: $CHECKSUMS_FILE" >&2
    exit 1
  fi
  MACOS_ARM64_ARTIFACT="apkrs-v${VERSION}-aarch64-apple-darwin.tar.gz"
  MACOS_X86_64_ARTIFACT="apkrs-v${VERSION}-x86_64-apple-darwin.tar.gz"
  LINUX_X86_64_ARTIFACT="apkrs-v${VERSION}-x86_64-unknown-linux-gnu.tar.gz"

  MACOS_ARM64_SHA256="$(extract_sha256 "$CHECKSUMS_FILE" "$MACOS_ARM64_ARTIFACT")"
  MACOS_X86_64_SHA256="$(extract_sha256 "$CHECKSUMS_FILE" "$MACOS_X86_64_ARTIFACT")"
  LINUX_X86_64_SHA256="$(extract_sha256 "$CHECKSUMS_FILE" "$LINUX_X86_64_ARTIFACT")"

  for pair in \
    "macos-arm64:${MACOS_ARM64_ARTIFACT}:${MACOS_ARM64_SHA256}" \
    "macos-x86_64:${MACOS_X86_64_ARTIFACT}:${MACOS_X86_64_SHA256}" \
    "linux-x86_64:${LINUX_X86_64_ARTIFACT}:${LINUX_X86_64_SHA256}"; do
    IFS=':' read -r _label artifact value <<< "$pair"
    if [ -z "$value" ]; then
      echo "Error: missing checksum for ${artifact} in ${CHECKSUMS_FILE}" >&2
      exit 1
    fi
  done
fi

validate_sha256() {
  local label="$1"
  local value="$2"
  if [[ ! "$value" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: invalid ${label} SHA-256 digest: '${value}'" >&2
    exit 1
  fi
}

MACOS_ARM64_SHA256="$(printf '%s' "$MACOS_ARM64_SHA256" | tr '[:upper:]' '[:lower:]')"
MACOS_X86_64_SHA256="$(printf '%s' "$MACOS_X86_64_SHA256" | tr '[:upper:]' '[:lower:]')"
LINUX_X86_64_SHA256="$(printf '%s' "$LINUX_X86_64_SHA256" | tr '[:upper:]' '[:lower:]')"

validate_sha256 "macos-arm64" "$MACOS_ARM64_SHA256"
validate_sha256 "macos-x86_64" "$MACOS_X86_64_SHA256"
validate_sha256 "linux-x86_64" "$LINUX_X86_64_SHA256"

render() {
  cat <<EOF
class Apkrs < Formula
  desc "Fast, full-featured pure-Rust tool for decoding and rebuilding Android APK files"
  homepage "https://github.com/o3wiz/apkrs"
  version "${VERSION}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/o3wiz/apkrs/releases/download/v#{version}/apkrs-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "${MACOS_ARM64_SHA256}"
    end

    on_intel do
      url "https://github.com/o3wiz/apkrs/releases/download/v#{version}/apkrs-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "${MACOS_X86_64_SHA256}"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/o3wiz/apkrs/releases/download/v#{version}/apkrs-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "${LINUX_X86_64_SHA256}"
    end
  end

  def install
    bin.install "apkrs"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/apkrs --version")
  end
end
EOF
}

if [ -n "$OUTPUT_PATH" ]; then
  mkdir -p "$(dirname "$OUTPUT_PATH")"
  render > "$OUTPUT_PATH"
else
  render
fi
