#!/usr/bin/env bash
# Collect one matrix build into ci-artifacts/ for the Tests job.
# Usage: stage-ci-artifacts.sh <version>

set -euo pipefail

version="${1:?version is required}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stage="${root}/ci-artifacts"
parent="$(cd "${root}/.." && pwd)"

query() { uv run python -c "from haproxy_schema.versions import *; print($1)"; }

copy_release() {
  local release="$1"
  local extension="$2"
  mkdir -p "${stage}/${extension}/schemas" "${stage}/${extension}/syntaxes" "${stage}/coverage"
  cp "${parent}/${extension}/schemas/haproxy-${release}.schema.json" "${stage}/${extension}/schemas/"
  cp "${parent}/${extension}/schemas/haproxy-${release}.language.json" "${stage}/${extension}/schemas/"
  cp "${parent}/${extension}/syntaxes/haproxy-${release}.tmLanguage.json" "${stage}/${extension}/syntaxes/"
  if [[ -f "${root}/haproxy_schema/coverage-${release}.json" ]]; then
    cp "${root}/haproxy_schema/coverage-${release}.json" "${stage}/coverage/"
  fi
  if [[ -f "${root}/haproxy_schema/fixtures/hapee/hapee-${release}.html" ]]; then
    mkdir -p "${stage}/hapee"
    cp "${root}/haproxy_schema/fixtures/hapee/hapee-${release}.html" "${stage}/hapee/"
  fi
}

rm -rf "${stage}"
src="${parent}/haproxy_git/haproxy-${version}"
dest="${stage}/haproxy_git/haproxy-${version}"
mkdir -p "${dest}"
# Tests and catalog checks need docs, examples, conf files, parser sources, and sample headers.
for path in doc examples tests/conf src include; do
  if [[ -e "${src}/${path}" ]]; then
    mkdir -p "${dest}/$(dirname "${path}")"
    cp -a "${src}/${path}" "${dest}/${path}"
  fi
done

extension="$(query "extension_for('${version}')")"
copy_release "${version}" "${extension}"
if [[ "$(query "'${version}' in CORE_HAPEE_BASES + EXTRA_HAPEE_BASES")" == "True" ]]; then
  copy_release "${version}r1" "${extension}"
fi
