"""Official source acquisition; no source access is performed inside an episode."""

import io
import urllib.request
import zipfile
from pathlib import Path

import yaml

from platform_reporting.common import PlatformError, digest, load, now, save
from platform_reporting.resources import resource_path


def fetch(lock_path, url=None):
    lock_path = Path(lock_path)
    registry = yaml.safe_load(resource_path("source_registry.yaml").read_text())["data_source"]
    archive_url = url or registry["archive_url"]
    with urllib.request.urlopen(archive_url, timeout=120) as response:
        data = response.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        raise PlatformError("INVALID_SOURCE", "Archive too large")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if [x.filename for x in entries] != [registry["expected_workbook"]]:
                raise PlatformError("INVALID_SOURCE", "Unexpected archive contents")
            info = entries[0]
            if info.file_size > 128 * 1024 * 1024 or info.is_dir():
                raise PlatformError("INVALID_SOURCE")
            workbook = archive.read(info)
        with zipfile.ZipFile(io.BytesIO(workbook)) as xlsx:
            if "xl/workbook.xml" not in xlsx.namelist():
                raise PlatformError("INVALID_SOURCE", "Invalid workbook")
    except zipfile.BadZipFile as exc:
        raise PlatformError("INVALID_SOURCE", "Expected ZIP and XLSX, not an HTML response") from exc
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    (lock_path.parent / "online-retail.zip").write_bytes(data)
    (lock_path.parent / "Online Retail.xlsx").write_bytes(workbook)
    result = {
        **registry,
        "acquisition_status": "downloaded",
        "acquired_utc": now(),
        "archive_sha256": digest(data),
        "workbook_sha256": digest(workbook),
        "archive_path": "online-retail.zip",
        "workbook_path": "Online Retail.xlsx",
    }
    save(lock_path, result)
    return result


def verify(lock_path):
    lock_path = Path(lock_path)
    value = load(lock_path)
    for key in ("archive", "workbook"):
        if digest((lock_path.parent / value[key + "_path"]).read_bytes()) != value[key + "_sha256"]:
            raise PlatformError("SOURCE_HASH_MISMATCH", key)
    return value
