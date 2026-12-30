#!/usr/bin/env bash
set -euo pipefail

# Download checksum-pinned sqlite-jdbc from Maven Central into integrations/java/lib/
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/lib"
VERSION="${SQLITE_JDBC_VERSION:-3.55.0.0}"
JAR_NAME="sqlite-jdbc-${VERSION}.jar"
JAR_PATH="${LIB_DIR}/${JAR_NAME}"
SHA_FILE="${LIB_DIR}/${JAR_NAME}.sha256"
URL="https://repo1.maven.org/maven2/org/xerial/sqlite-jdbc/${VERSION}/${JAR_NAME}"

mkdir -p "${LIB_DIR}"

calc_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

calc_sha1() {
  if command -v sha1sum >/dev/null 2>&1; then
    sha1sum "$1" | awk '{print $1}'
  else
    shasum -a 1 "$1" | awk '{print $1}'
  fi
}

if [ ! -f "${JAR_PATH}" ]; then
  echo "Downloading ${URL} ..."
  curl -fSL --proto '=https' --tlsv1.2 --retry 3 "${URL}" -o "${JAR_PATH}.tmp"
  if [ -f "${SHA_FILE}" ]; then
    TMP_SHA="$(calc_sha256 "${JAR_PATH}.tmp")"
    EXPECTED_SHA="$(awk '{print $1}' "${SHA_FILE}")"
    if [ "${TMP_SHA}" != "${EXPECTED_SHA}" ]; then
      echo "ERROR: SHA-256 mismatch for downloaded ${JAR_NAME}!" >&2
      echo "  expected: ${EXPECTED_SHA}" >&2
      echo "  actual:   ${TMP_SHA}" >&2
      rm -f "${JAR_PATH}.tmp"
      exit 1
    fi
  fi
  mv "${JAR_PATH}.tmp" "${JAR_PATH}"
fi

ACTUAL_SHA="$(calc_sha256 "${JAR_PATH}")"

if [ -f "${SHA_FILE}" ]; then
  EXPECTED_SHA="$(awk '{print $1}' "${SHA_FILE}")"
  if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
    echo "ERROR: SHA-256 mismatch for ${JAR_NAME}!" >&2
    echo "  expected: ${EXPECTED_SHA}" >&2
    echo "  actual:   ${ACTUAL_SHA}" >&2
    exit 1
  fi
  echo "Verified ${JAR_NAME} (SHA-256: ${ACTUAL_SHA})"
else
  # Verify against Maven Central's published .sha1 if no pinned .sha256 exists yet
  REMOTE_SHA1="$(curl -fSL --proto '=https' --tlsv1.2 "${URL}.sha1" | awk '{print $1}')"
  LOCAL_SHA1="$(calc_sha1 "${JAR_PATH}")"
  if [ "${LOCAL_SHA1}" != "${REMOTE_SHA1}" ]; then
    echo "ERROR: Maven Central SHA-1 mismatch for ${JAR_NAME}!" >&2
    echo "  expected: ${REMOTE_SHA1}" >&2
    echo "  actual:   ${LOCAL_SHA1}" >&2
    rm -f "${JAR_PATH}"
    exit 1
  fi
  echo "${ACTUAL_SHA}  ${JAR_NAME}" > "${SHA_FILE}"
  echo "Downloaded and pinned ${JAR_NAME} (SHA-256: ${ACTUAL_SHA})"
fi
