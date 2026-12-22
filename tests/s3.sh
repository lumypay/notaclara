s3_test() {
  local sim; sim=$(image_id work/simulator.id)
  if [[ $1 == seed ]]; then
    s3id=$(docker run --pull=never --rm -d --network none -e SERVICES=s3 -e DISABLE_EVENTS=1 \
    -e AWS_EC2_METADATA_DISABLED=true -e LOCALSTACK_HOST=127.0.0.1:4566 "$sim")
  fi
  docker run --rm --pull=never --network "container:$s3id" --user 65532:65532 --read-only --tmpfs /tmp \
    -e AWS_EC2_METADATA_DISABLED=true -w /app --entrypoint /opt/code/localstack/.venv/bin/python \
    -v "$PWD/s3_notify.py:/app/s3_notify.py:ro" -v "$PWD/s3_worker.py:/app/s3_worker.py:ro" -v "$PWD/tests/s3_schedule.py:/app/s3_schedule.py:ro" \
    -v "$PWD/s3_archive.py:/app/s3_archive.py:ro" -v "$PWD/reference_backup.py:/app/reference_backup.py:ro" \
    -v "$PWD/tests/s3_lab.py:/app/test.py:ro" -v "$root/shared/witness.pub:/run/crl-reference/witness.pub:ro" \
    -v "$root/recipient:/run/recovery-public:ro" -v "$root/sealed:/reference-backups:ro" \
    -v "$root/control:/reference-control:ro" "$sim" -B /app/test.py "$1"
  if [[ $1 == seed ]]; then return; fi
  source tests/s3_watch.sh
  stop_one "$s3id"
  s3id=
}
