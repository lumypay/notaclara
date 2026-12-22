#!/bin/sh
set -eu
[ "$(ls /sys/class/net)" = lo ] || exit 1
umask 077
dir=/var/lib/localstack/cache
mkdir -p "$dir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -keyout "$dir/server.test.pem.key" -out "$dir/server.test.pem.crt" 2>/dev/null
cat "$dir/server.test.pem.key" "$dir/server.test.pem.crt" > "$dir/server.test.pem"
exec docker-entrypoint.sh "$@"
