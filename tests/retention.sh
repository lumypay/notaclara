# Disposable isolated volumes supplied by the caller. No network and no signing keys.
retained_ids=()
stop_retention() {
  for id in "${retained_ids[@]}"; do docker rm -f "$id" >/dev/null || true; done
  retained_ids=()
}
start_retention() {
  local kind storage socket_dir id path
  for kind in sealed receipt; do
    local extra=()
    if [[ "$kind" == sealed ]]; then
      storage=$BACKUP_DIR
      socket_dir=$SEALED_SOCKET_DIR
    else
      storage=$CONTROL_DIR
      socket_dir=$RECEIPT_SOCKET_DIR
      extra=(-v "$BACKUP_DIR:/reference-backups:ro")
    fi
    path="/run/retain-$kind"
    id=$(docker run --rm -d --network none --pull=never --read-only --cap-drop ALL \
      --security-opt no-new-privileges --pids-limit 32 --entrypoint python \
      -v "$storage:/retained" -v "$socket_dir:$path" "${extra[@]}" \
      -v "$PUBLIC_DIR/witness.pub:/run/crl-reference/witness.pub:ro" \
      -v "$RECOVERY_PUBLIC_DIR:/run/recovery-public:ro" "${retention_code[@]}" \
      "$REFERENCE_IMAGE" -B "$retention_script" "$kind")
    retained_ids+=("$id")
    for i in {1..60}; do
      if docker exec "$id" python -B -c "import socket
s=socket.socket(socket.AF_UNIX);s.connect('$path/append.sock')" 2>/dev/null; then break; fi
      if [[ "$i" == 60 ]]; then echo "storage failed $kind" >&2; return 1; fi
      sleep .1
    done
  done
}
