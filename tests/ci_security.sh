#!/usr/bin/env bash
set -euo pipefail
tools=$(mktemp -d)
trap 'rm -f "$tools"/{actionlint,gitleaks,tool.tar.gz}; rmdir "$tools"' EXIT

fetch_tool() {
  local name=$1 url=$2 checksum=$3
  curl --fail --silent --show-error --location --proto '=https' --retry 3 --max-time 90 \
    "$url" -o "$tools/tool.tar.gz"
  echo "$checksum  $tools/tool.tar.gz" | sha256sum --check
  tar -xzf "$tools/tool.tar.gz" -C "$tools" "$name"
}

fetch_tool actionlint \
  https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
  8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
"$tools/actionlint"

# Avoid printing names or contents of potentially sensitive files.
if [[ -n $(git ls-files --cached --ignored --exclude-per-directory=.gitignore) ]]; then
  echo "Há arquivos rastreados que deveriam estar fora do Git." >&2
  exit 1
fi

fetch_tool gitleaks \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
"$tools/gitleaks" git --redact=100 --no-banner --log-opts=HEAD
