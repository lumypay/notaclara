"""Check both disposable images. Only PyPI names and versions go to OSV."""
import json
from pathlib import Path
import re
import subprocess
import time
import urllib.error
import urllib.request


def inventory(image, python):
    digest = Path("work", image + ".id").read_text().strip()
    if not re.fullmatch("sha256:[0-9a-f]{64}", digest):
        raise ValueError("Invalid local image ID")
    command = ["docker", "run", "--pull=never", "--rm", "--network", "none",
               "--read-only", "--entrypoint", python, digest, "-I", "-B", "-m", "pip",
               "--disable-pip-version-check", "--no-cache-dir"]
    subprocess.run(command + ["check"], check=True)
    data = subprocess.check_output(command + ["list", "--format=json"], timeout=90)
    packages = set()
    for item in json.loads(data):
        name, version = item["name"], item["version"]
        if not re.fullmatch(r"[\w.-]+", name, re.ASCII) or not re.fullmatch(
                r"[\w.+!-]+", version, re.ASCII):
            raise ValueError("Invalid package metadata")
        packages.add((re.sub("[-_.]+", "-", name.lower()), version))
    if not packages:
        raise ValueError("No package metadata")
    return packages


def check(packages):
    queries = [{"package": {"ecosystem": "PyPI", "name": name}, "version": version}
               for name, version in packages]
    request = urllib.request.Request("https://api.osv.dev/v1/querybatch",
                                     json.dumps({"queries": queries}).encode(),
                                     {"Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                results = json.load(response)["results"]
            break
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    failed = False
    for (name, version), result in zip(packages, results, strict=True):
        if not isinstance(result, dict) or set(result) - {"vulns", "next_page_token"}:
            raise ValueError("Unexpected OSV response")
        if result.get("vulns") or result.get("next_page_token"):
            print(name, version, [v["id"] for v in result.get("vulns", [])])
            failed = True
    if failed:
        raise SystemExit("OSV reported vulnerabilities")


if __name__ == "__main__":
    installed = inventory("runtime", "/usr/local/bin/python")
    installed.update(inventory("simulator", "/opt/code/localstack/.venv/bin/python"))
    check(sorted(installed))
    print(f"OSV OK: {len(installed)} distinct PyPI packages and versions")
