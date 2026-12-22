"""Validate the local XSD bundle before processing any fiscal XML."""
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

from lxml import etree as xml

ARCHIVE = Path(__file__).resolve().parent / "work/schema.zip"
DIGEST = "1674752917cda3f7d7ba318c4550e2dd9a1c5af93009680f24f42616db4529e3"


@lru_cache(maxsize=1)
def bundle():
    from io import BytesIO
    raw = ARCHIVE.read_bytes()
    if sha256(raw).hexdigest() != DIGEST:
        raise OSError("schema_digest")
    with ZipFile(BytesIO(raw)) as archive:
        return {Path(x).name: archive.read(x) for x in archive.namelist()
                if x.startswith("1.02/") and x.endswith(".xsd")}


class LocalOnly(xml.Resolver):
    def resolve(self, url, public_id, context):
        name = Path(url).name
        if name not in bundle():
            raise OSError("unknown_schema")
        return self.resolve_string(bundle()[name], context)


@lru_cache(maxsize=4)
def schema(path):
    name = Path(path).name
    if name not in bundle():
        raise OSError("unknown_schema")
    parser = xml.XMLParser(resolve_entities=False, no_network=True)
    parser.resolvers.add(LocalOnly())
    return xml.XMLSchema(xml.fromstring(bundle()[name], parser))


def parse_document(raw, name):
    root = xml.fromstring(raw, xml.XMLParser(resolve_entities=False, no_network=True))
    if root.getroottree().docinfo.doctype:
        raise ValueError("doctype")
    schema(name+"_v1.02.xsd").assertValid(root)
    return root
