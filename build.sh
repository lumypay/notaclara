#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p work
# Record locally built image IDs. No registry or mutable tag is used at test time.
docker pull 'postgres:16.16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa'
docker build --iidfile work/runtime.id -t notaclara-runtime:20261222 .
if [[ ${S3_LAB:-0} == 1 ]]; then
  docker build --iidfile work/simulator.id -t notaclara-s3:3.8.1-r1 simulator
fi
