# Sourced by check.sh. Only this run's disposable tmpfs directories are mounted.
refroot=$(mktemp -d /dev/shm/notaclara.XXXXXXXX)
witness_id=
source tests/retention.sh
cleanup_lab() {
  stop_one "${watchid:-}"
  stop_one "${s3id:-}"
  stop_retention
  if [[ -n "$witness_id" ]]; then docker rm -f "$witness_id" >/dev/null || true; fi
  docker rm -f "$pg" >/dev/null || true
  docker run --pull=never --rm --network none --read-only -v "$refroot:/scratch" "$image" \
    python -B -c 'import shutil,pathlib
for name in ("private","ipc","service","archive","writer","sealed","control","offline","recipient","sr","rr","watch"):
    path=pathlib.Path("/scratch")/name
    if path.is_dir(): shutil.rmtree(path)'
  rmdir "$refroot"
}
trap cleanup_lab EXIT
docker run --pull=never --rm --network none --read-only -v "$refroot:/scratch" "$image" mkdir -m 700 /scratch/private /scratch/ipc /scratch/service /scratch/archive /scratch/writer /scratch/sealed /scratch/control /scratch/offline /scratch/recipient /scratch/sr /scratch/rr
reader_mount=(-v "$refroot/ipc:/run/crl-reference:ro")
reference_mount=("${reader_mount[@]}" -v "$refroot/writer:/run/crl-writer:ro")
witness_args=(--pull=never --network none --read-only --cap-drop ALL
  -v "$refroot/private:/reference-private" -v "$refroot/ipc:/run/crl-reference"
  -v "$PWD/crl_reference.py:/witness.py:ro" -v "$PWD/reference_backup.py:/reference_backup.py:ro"
  -v "$refroot/sealed:/reference-backups:ro" -v "$refroot/control:/reference-control:ro"
  -v "$refroot/sr:/run/retain-sealed:ro" -v "$refroot/rr:/run/retain-receipt:ro"
  -v "$PWD/retention.py:/retention.py:ro"
  -v "$refroot/recipient:/run/recovery-public:ro")
docker run --rm "${witness_args[@]}" -v "$refroot/writer:/run/crl-writer" "$image" python -B /witness.py init
docker run --rm --pull=never --network none --read-only --cap-drop ALL \
  -v "$refroot/recipient:/run/recovery-public" -v "$refroot/offline:/recovery-key" \
  -v "$PWD/reference_backup.py:/reference_backup.py:ro" "$image" python -B /reference_backup.py keygen >/dev/null
REFERENCE_IMAGE="$image" BACKUP_DIR="$refroot/sealed" CONTROL_DIR="$refroot/control"
PUBLIC_DIR="$refroot/ipc" RECOVERY_PUBLIC_DIR="$refroot/recipient"
SEALED_SOCKET_DIR="$refroot/sr" RECEIPT_SOCKET_DIR="$refroot/rr"
retention_code=(-v "$PWD/retention.py:/retention.py:ro" -v "$PWD/retention_guard.py:/retention_guard.py:ro")
retention_script=/retention.py
start_retention
initial=$(docker run --rm "${witness_args[@]}" "$image" python -B /reference_backup.py inventory)
docker run --rm "${witness_args[@]}" "$image" python -B /reference_backup.py adopt "$initial" >/dev/null
start_witness() {
  witness_id=$(docker run --rm -d "${witness_args[@]}" "$image" python -B /witness.py serve)
  for i in {1..50}; do
    if docker exec "$witness_id" python -B -c 'import socket
s=socket.socket(socket.AF_UNIX)
s.connect("/run/crl-reference/reference.sock")' 2>/dev/null; then return; fi
    sleep .1
  done
  return 1
}
start_witness
