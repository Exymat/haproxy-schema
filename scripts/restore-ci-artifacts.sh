#!/usr/bin/env bash
# Restore matrix build outputs into the sibling layout expected by CI checks.
# Usage: restore-ci-artifacts.sh [stage-dir]

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stage="${1:-${root}/ci-artifacts}"
parent="$(cd "${root}/.." && pwd)"

if [[ ! -d "${stage}/haproxy_git" ]]; then
  echo "missing staged HAProxy sources: ${stage}/haproxy_git" >&2
  exit 1
fi

mkdir -p "${parent}/haproxy_git" "${parent}/haproxy-vscode" "${parent}/haproxy-extra-versions"
cp -a "${stage}/haproxy_git/." "${parent}/haproxy_git/"

for extension in haproxy-vscode haproxy-extra-versions; do
  if [[ -d "${stage}/${extension}" ]]; then
    mkdir -p "${parent}/${extension}"
    cp -a "${stage}/${extension}/." "${parent}/${extension}/"
  fi
done

if [[ -d "${stage}/coverage" ]]; then
  cp "${stage}/coverage/"coverage-*.json "${root}/haproxy_schema/"
fi
if [[ -d "${stage}/hapee" ]]; then
  mkdir -p "${root}/haproxy_schema/fixtures/hapee"
  cp "${stage}/hapee/"hapee-*.html "${root}/haproxy_schema/fixtures/hapee/"
fi
