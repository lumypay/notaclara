"""Replicate a stable reference archive using an injected boto3 S3 client."""
import base64
import hashlib
from datetime import datetime, timedelta, timezone
from contextlib import closing

import reference_backup as b
from reference_backup import check


def inventory(client, bucket, prefix, kind):
    check(client.get_bucket_versioning(Bucket=bucket).get("Status") == "Enabled")
    config = client.get_object_lock_configuration(Bucket=bucket)
    check(config["ObjectLockConfiguration"]["ObjectLockEnabled"] == "Enabled")
    versions = {}
    pages = client.get_paginator("list_object_versions")
    for page in pages.paginate(Bucket=bucket, Prefix=prefix):
        check(not page.get("DeleteMarkers"))
        for item in page.get("Versions", []):
            key, version = item["Key"], item["VersionId"]
            check(version and version != "null" and item["IsLatest"] and key not in versions)
            versions[key] = version
    for n in range(1, len(versions)+1):
        check(f"{prefix}{n:016d}.{kind}" in versions)
    return versions


def verify(client, address, content, duration):
    lock = client.get_object_retention(**address)["Retention"]
    check(lock["Mode"] == "COMPLIANCE")
    obj = client.get_object(**address)
    with closing(obj["Body"]) as stream:
        check(obj["VersionId"] == address["VersionId"])
        check(lock["RetainUntilDate"] >= obj["LastModified"] + duration)
        check(lock["RetainUntilDate"] > datetime.now(timezone.utc))
        check(obj["ContentLength"] == len(content) and stream.read(len(content)+1) == content)


def replicate(client, backups, receipts, days, *, audit=False):
    check(backups and receipts and backups != receipts and type(days) is int and days > 0)
    duration = timedelta(days=days)
    meta, _, _, digest = b.head()
    count = meta["number"]
    prefix = f'lcr/{meta["identity"]}/'
    stores = [(backups, "sealed", b.sealed), (receipts, "receipt", b.receipt)]
    history = [inventory(client, bucket, prefix, kind) for bucket, kind, _ in stores]
    left, right = map(len, history)
    check(right <= left <= count and left-right <= 1)
    check(not audit or right == count)
    previous = None
    for n in range(1, count+1):
        current = b.validate(n, previous)[3]
        check(b.read(b.receipt(n), 64) == current)
        if n == count:
            check(current == digest)
        previous = current.decode()
        for (bucket, kind, path), versions in zip(stores, history):
            key = f"{prefix}{n:016d}.{kind}"
            content = b.read(path(n))
            check((b.sha(content).encode() if kind == "sealed" else content) == current)
            if key not in versions:
                check(not audit)
                until = datetime.now(timezone.utc) + duration + timedelta(minutes=1)
                checksum = hashlib.md5(content, usedforsecurity=False).digest()
                result = client.put_object(
                    Bucket=bucket, Key=key, Body=content, IfNoneMatch="*",
                    ContentMD5=base64.b64encode(checksum).decode(),
                    ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until)
                version = result["VersionId"]
                check(version and version != "null")
                versions[key] = version
            verify(client, dict(Bucket=bucket, Key=key, VersionId=versions[key]), content, duration)
    for (bucket, kind, _), versions in zip(stores, history):
        check(inventory(client, bucket, prefix, kind) == versions)
    check(b.head()[3] == digest)
    return count, digest.decode()
