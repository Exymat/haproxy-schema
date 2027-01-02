#!/usr/bin/env bash
# Validate all upstream tests/conf and examples/*.cfg against version-matched schemas.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${TOOLS_ROOT}"
exec python3 -m haproxy_schema.validate_corpus "$@"
