#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
source tests/images.sh
sim=$(image_id work/simulator.id)
: "${S3_STATE:?}" "${S3_WORKER_NAME:?}"
[[ -d "$S3_STATE" && "$S3_WORKER_NAME" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]+$ ]]
if [[ ${1:-} != once ]]; then
  while true; do
    if ! ./deploy/reference/s3-watch.sh once; then
      echo "external_monitor_unavailable" >&2
    fi
    sleep 30
  done
fi
  # A Docker daemon error must not be reported as a confirmed stop.
  id=$(docker ps -aq --no-trunc --filter "name=^/${S3_WORKER_NAME}$")
  stamp=down
  if [[ -n "$id" ]]; then
    stamp=$(docker inspect --type container -f '{{if eq .State.Status "running"}}{{.State.StartedAt}}{{else}}down{{end}}' "$id")
  fi
  docker run --pull=never --rm --network none --read-only --user 65532:65532 \
    --cap-drop ALL --security-opt no-new-privileges -v "$S3_STATE:/state" \
    -v "$PWD/s3_watch.py:/app/s3_watch.py:ro" -v "$PWD/s3_notify.py:/app/s3_notify.py:ro" \
    --entrypoint /opt/code/localstack/.venv/bin/python "$sim" -B /app/s3_watch.py "$stamp"
