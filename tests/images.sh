# Source from the distribution root.
image_id() {
  local id
  read -r id < "$1" || [[ -n "$id" ]] || return 1
  [[ $id =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  [[ $(docker image inspect -f '{{.Id}}' "$id") == "$id" ]] || return 1
  printf '%s\n' "$id"
}
