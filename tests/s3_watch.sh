# Called after the scheduled buckets have been populated.
export S3_SIMULATOR="$s3id" S3_STATE="$refroot/watch" S3_WORKER_NAME="lcr-${s3id:0:12}"
mkdir "$S3_STATE"
docker run --pull=never --rm --network none --user 0 -v "$S3_STATE:/state" --entrypoint chown "$image" 65532:65532 /state
watch_once() { deploy/reference/s3-watch.sh once; }
wait_current() {
  for _ in {1..25}; do
    if watch_once | grep -Fq '"issues": []'; then return; fi
    sleep .3
  done
  docker logs "$watchid" | tail -5
  return 1
}
watchid=$(deploy/reference/s3-lab.sh)
wait_current
docker stop -t 2 "$watchid" >/dev/null
for _ in 1 2; do watch_once | grep -q container_down; done
# A stopped container can also disappear from the Docker inventory.
stop_one "$watchid"
watchid=
watch_once | grep -q container_down
watchid=$(deploy/reference/s3-lab.sh)
wait_current
watch_once | grep -Fq '"issues": []'
docker run --pull=never --rm --network none --read-only --user 65532:65532 -v "$S3_STATE:/state:ro" \
  --entrypoint /opt/code/localstack/.venv/bin/python "$sim" -B -c '
import json,sqlite3
db=sqlite3.connect("file:/state/inbox.sqlite?mode=ro",uri=True)
events=[json.loads(p) for p, in db.execute("SELECT payload FROM inbox ORDER BY rowid")]
assert [e["kind"] for e in events]==["failure","recovery"],events
assert events[0]["issues"]==["container_down"] and events[0]["incident"]==events[1]["incident"]
assert events[1]["generation"]==3
print("S3 external monitor: real stop, repeated probes, removal, replacement, one failure and one recovery OK")'
stop_one "$watchid"
watchid=
