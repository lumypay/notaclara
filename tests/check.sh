#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source tests/images.sh
image=$(image_id work/runtime.id)
pg=$(docker run --pull=never --rm -d --network none --tmpfs /var/lib/postgresql/data -e POSTGRES_HOST_AUTH_METHOD=trust 'postgres:16.16-bookworm@sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa')
trap 'docker rm -f "$pg" >/dev/null' EXIT
for i in {1..30}; do
  docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres >/dev/null && break
  sleep 1
done
docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres
export TEST_ACCOUNT=$(uuidgen | tr A-Z a-z)
stop_one() { if [[ -n "$1" ]]; then docker rm -f "$1" >/dev/null || true; fi; }
source tests/reference.sh
if [[ ${S3_LAB:-0} == 1 ]]; then
  source tests/s3.sh
  root="$refroot/archive"
  snapshot() {
    docker run --pull=never --rm --network none --read-only \
      -v "$refroot/sealed:/a:ro" -v "$refroot/control:/b:ro" -v "$refroot/ipc/witness.pub:/pin:ro" \
      -v "$refroot/recipient:/keys:ro" -v "$root:/out" "$image" sh -ec '
        cd /out
        mkdir -p sealed control shared recipient
        cp /a/*.sealed sealed/
        cp /b/*.receipt control/
        cp /pin shared/witness.pub
        cp /keys/recipient.der recipient/
        chown -R 65532:65532 sealed control shared recipient'
  }
  snapshot
  s3_test seed
  docker run --pull=never --rm --network none --read-only "${reference_mount[@]}" \
    -v "$PWD:/lab:ro" -w /lab "$image" python -B -c 'from test_reference import record,witness
for _ in range(2): witness.advance(None,record())'
  snapshot
  export BACKUP_DIR="$root/sealed" CONTROL_DIR="$root/control" PUBLIC_DIR="$root/shared" RECOVERY_PUBLIC_DIR="$root/recipient"
  s3_test verify
fi
docker run --pull=never --rm --network "container:$pg" --read-only --tmpfs /tmp \
  -e TEST_ACCOUNT "${reference_mount[@]}" -v "$PWD:/lab:ro" -w /lab "$image" sh -ec '
    export PYTHONPATH=/lab
    python -B tests/fixture.py
    python -B tests/pg.py
    python -B -m unittest
  '
