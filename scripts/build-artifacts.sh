#!/usr/bin/env bash
# Clone the pinned HAProxy source of each version and build its artifacts into the
# extension that ships them: haproxy-vscode or haproxy-extra-versions.
# Usage: build-artifacts.sh <version> [version ...]
#
# HAProxy Enterprise artifacts (<version>r1) are built too when that release exists.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

query() { uv run python -c "from haproxy_schema.versions import *; print($1)"; }

for version in "$@"; do
  src="../haproxy_git/haproxy-${version}"
  if [[ ! -d "${src}" ]]; then
    ref="$(uv run python -c "import json; print(json.load(open('haproxy-releases.json'))['${version}'])")"
    # The development branch lives in the main repository, stable branches in their own.
    repo="haproxy-${version}"
    [[ "${version}" == *-dev ]] && repo="haproxy"
    mkdir -p ../haproxy_git
    git clone --depth 1 --branch "${ref}" "http://git.haproxy.org/git/${repo}.git" "${src}"
  fi

  extension="../$(query "extension_for('${version}')")"
  mkdir -p "${extension}/schemas" "${extension}/syntaxes"
  releases=("${version}")

  uv run haproxy-schema build --compact \
    --doc "${src}/doc/configuration.txt" \
    --dkall "haproxy_schema/dkall-${version}.txt" \
    --out "${extension}/schemas/haproxy-${version}.schema.json" \
    --language-data-out "${extension}/schemas/haproxy-${version}.language.json" \
    --grammar-out "${extension}/syntaxes/haproxy-${version}.tmLanguage.json" \
    --coverage-out "haproxy_schema/coverage-${version}.json" \
    --version "${version}"

  if [[ "$(query "'${version}' in CORE_HAPEE_BASES + EXTRA_HAPEE_BASES")" == "True" ]]; then
    release="${version}r1"
    releases+=("${release}")
    uv run haproxy-schema build-hapee --compact \
      --hapee-version "${release}" \
      --fetch \
      --dkall "haproxy_schema/dkall-${version}.txt" \
      --oss-doc "${src}/doc/configuration.txt" \
      --out "${extension}/schemas/haproxy-${release}.schema.json" \
      --language-data-out "${extension}/schemas/haproxy-${release}.language.json" \
      --grammar-out "${extension}/syntaxes/haproxy-${release}.tmLanguage.json" \
      --coverage-out "haproxy_schema/coverage-${release}.json"
  fi

  for release in "${releases[@]}"; do
    uv run haproxy-schema check-grammar --schema "${extension}/schemas/haproxy-${release}.schema.json"
  done
done
