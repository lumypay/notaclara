import os
import sys
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError, EndpointConnectionError
from s3_archive import replicate, b

if os.listdir("/sys/class/net") != ["lo"]:
    raise RuntimeError("offline only")
s = boto3.client("s3", endpoint_url="http://127.0.0.1:4566", region_name="us-east-1",
    aws_access_key_id="test", aws_secret_access_key="test",
    config=Config(signature_version="s3v4", proxies={}, retries={"max_attempts":0},
                  s3={"addressing_style":"path"}, connect_timeout=2, read_timeout=5))
for i in range(60):
    try:
        s.list_buckets()
        break
    except EndpointConnectionError:
        time.sleep(.5)

a, r = "synthetic-sealed", "synthetic-receipt"
if sys.argv[1] == "seed":
    for name in (a,r):
        s.create_bucket(Bucket=name, ObjectLockEnabledForBucket=True)
    assert replicate(s,a,r,30)[0] == 1
    print("S3 legacy pair OK")
    sys.exit(0)


def blocked(action, error=b.Blocked):
    try:
        action()
    except error:
        return
    raise AssertionError("unexpected success")


def run():
    return replicate(s,a,r,30)


from s3_schedule import exercise
exercise(s)

put = s.put_object
def lost(**kw):
    put(**kw)
    raise TimeoutError()


with patch.object(s,"put_object",lost):
    blocked(run,TimeoutError)
blocked(lambda: replicate(s,a,r,30,audit=True))
assert run()[0] == 3
with patch.object(s,"put_object",side_effect=AssertionError):
    assert run() == replicate(s,a,r,30,audit=True)
    blocked(lambda: replicate(s,a,r,31))
for bucket in (a,r):
    versions = s.list_object_versions(Bucket=bucket)["Versions"]
    assert len(versions) == 3
    address = dict(Bucket=bucket, Key=versions[0]["Key"], VersionId=versions[0]["VersionId"])
    for op in (lambda: s.delete_object(**address),
               lambda: s.put_object_retention(**address,Retention=dict(Mode="COMPLIANCE",
                   RetainUntilDate=datetime.now(timezone.utc)+timedelta(days=1)))):
        try:
            op()
        except ClientError as e:
            assert e.response["ResponseMetadata"]["HTTPStatusCode"] == 403
        else:
            raise AssertionError("lock bypass")
assert run()[0] == 3
with patch.object(s,"get_object_retention",return_value={"Retention":{"Mode":"GOVERNANCE"}}):
    blocked(run)
with patch.object(s,"put_object",side_effect=AssertionError):
    put(Bucket=a,Key=versions[0]["Key"].replace(".receipt",".sealed"),Body=b"unexpected")
    blocked(run)
# Isolate the marker case from the duplicate in the other bucket.
from s3_archive import inventory
prefix = address["Key"].rsplit("/",1)[0]+"/"
assert len(inventory(s,r,prefix,"receipt")) == 3
s.delete_object(Bucket=r,Key=address["Key"])
blocked(lambda: inventory(s,r,prefix,"receipt"))
blocked(run)
print("S3 compliance 3 pairs, lost ACK, audit, shortening, deletion and marker OK")
