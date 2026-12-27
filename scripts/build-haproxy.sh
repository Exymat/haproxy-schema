#!/usr/bin/env bash
# Build a DEBUG HAProxy binary for -dKall dumps and `haproxy -c` parity checks.
# Usage: build-haproxy.sh <version-label> <source-dir> [output-binary]
#
# <version-label> is the schema version (2.4, 3.5, 3.6-dev, ...). The build runs
# in <source-dir>, so point it at a native filesystem when using WSL.
# The binary defaults to haproxy_git/haproxy-<version-label>/haproxy, which is
# where generate-dkall.sh looks first.
#
# A 3.1 DEBUG binary crashes on most configurations, because its tree library
# traces every lookup. Set HAPROXY_DEBUG= (empty) and pass another output path to
# build one for `haproxy -c`.
#
# HAProxy only gained -dK in 2.6. For 2.4 and 2.5, apply the matching patch from
# scripts/patches/ first (see that directory's README).

set -euo pipefail

VERSION="${1:?version label required}"
SRC="${2:?source directory required}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MONOREPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT="${3:-${MONOREPO_ROOT}/haproxy_git/haproxy-${VERSION}/haproxy}"

BASE="${VERSION%-dev}"
MAJOR="${BASE%%.*}"
MINOR="${BASE#*.}"
at_least() { ((MAJOR > $1 || (MAJOR == $1 && MINOR >= $2))); }

OPTIONS=(USE_OPENSSL=1 USE_LUA=1 USE_ZLIB=1 USE_PCRE2=1 USE_PROMEX=1)
if at_least 2 9; then
  # Stock OpenSSL has no QUIC server API before 3.5; the compat layer registers
  # the same configuration keywords.
  OPTIONS+=(USE_QUIC=1 USE_QUIC_OPENSSL_COMPAT=1)
fi
if ! at_least 3 5; then
  # The OpenTracing filter was removed in 3.5.
  OPTIONS+=(USE_OT=1)
fi

cd "${SRC}"
make clean >/dev/null 2>&1 || true
make -j"$(nproc)" TARGET=linux-glibc DEBUG="${HAPROXY_DEBUG--DDEBUG}" "${OPTIONS[@]}"

mkdir -p "$(dirname "${OUT}")"
install -m 0755 haproxy "${OUT}"
echo "Installed ${OUT}"
"${OUT}" -v 2>&1 | head -n 1
