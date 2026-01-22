#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
APP_NAME="${APP_NAME:-web-text-transfer}"

mkdir -p "${DIST_DIR}"

if [[ "${SKIP_FRONTEND:-}" != "1" ]]; then
  echo "Building frontend..."
  pushd "${ROOT_DIR}/frontend" > /dev/null

  if [[ -f package-lock.json ]]; then
    npm ci
  else
    npm install
  fi

  npm run build

  EXPORT_DIR="${ROOT_DIR}/frontend/out"
  TARGET_DIR="${ROOT_DIR}/backend/static"
  if [[ -d "${EXPORT_DIR}" ]]; then
    rm -rf "${TARGET_DIR}"
    mkdir -p "${TARGET_DIR}"
    cp -R "${EXPORT_DIR}/." "${TARGET_DIR}/"
  else
    echo "Frontend export not found at ${EXPORT_DIR}" >&2
    exit 1
  fi
  popd > /dev/null
fi

if [[ "${SKIP_BACKEND:-}" != "1" ]]; then
  echo "Building backend cross-compilation binaries..."
  pushd "${ROOT_DIR}/backend" > /dev/null

  targets=(
    "linux/amd64"
    "linux/arm64"
    "linux/386"
    "darwin/amd64"
    "darwin/arm64"
    "windows/amd64"
    "windows/arm64"
    "windows/386"
    "freebsd/amd64"
    "freebsd/arm64"
    "openbsd/amd64"
    "openbsd/arm64"
    "linux/loong64"
    "linux/mips"
    "linux/mipsle"
    "linux/mips64"
    "linux/mips64le"
  )

  for target in "${targets[@]}"; do
    IFS="/" read -r goos goarch <<< "${target}"
    output="${DIST_DIR}/${APP_NAME}-${goos}-${goarch}"
    if [[ "${goos}" == "windows" ]]; then
      output+=".exe"
    fi
    echo "  -> ${goos}/${goarch}"
    CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" go build -trimpath -ldflags="-s -w" -o "${output}" .
  done

  popd > /dev/null

  if [[ -f "${ROOT_DIR}/config.toml" ]]; then
    cp "${ROOT_DIR}/config.toml" "${DIST_DIR}/config.toml"
  fi
fi

echo "Build complete. Output in ${DIST_DIR}."
