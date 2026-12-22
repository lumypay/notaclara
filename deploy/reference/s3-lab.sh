#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
source tests/images.sh
sim=$(image_id work/simulator.id)
: "${S3_SIMULATOR:?}" "${BACKUP_DIR:?}" "${CONTROL_DIR:?}" "${PUBLIC_DIR:?}" "${RECOVERY_PUBLIC_DIR:?}" "${S3_STATE:?}"
[[ $(docker inspect -f '{{.HostConfig.NetworkMode}}' "$S3_SIMULATOR") == none ]]
[[ -d "$S3_STATE" ]]
py=/opt/code/localstack/.venv/bin/python
options=(--rm)
if [[ -n ${S3_WORKER_NAME:-} ]]; then options=(--name "$S3_WORKER_NAME" -d); fi
exec docker run --pull=never "${options[@]}" --network "container:$S3_SIMULATOR" \
  --read-only --tmpfs /tmp --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges \
  --health-cmd "$py -B /app/s3_worker.py health --state /state" \
  --health-interval 30s --health-timeout 10s --health-retries 2 \
  -e AWS_EC2_METADATA_DISABLED=true -w /app --entrypoint "$py" \
  -v "$PWD/s3_notify.py:/app/s3_notify.py:ro" -v "$PWD/s3_worker.py:/app/s3_worker.py:ro" -v "$PWD/s3_archive.py:/app/s3_archive.py:ro" \
  -v "$PWD/reference_backup.py:/app/reference_backup.py:ro" -v "$S3_STATE:/state" \
  --mount "type=bind,src=$PUBLIC_DIR/witness.pub,dst=/run/crl-reference/witness.pub,readonly" \
  -v "$RECOVERY_PUBLIC_DIR:/run/recovery-public:ro" \
  -v "$BACKUP_DIR:/reference-backups:ro" -v "$CONTROL_DIR:/reference-control:ro" \
  "$sim" -B /app/s3_worker.py lab --state /state
